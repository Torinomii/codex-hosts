//! Real loopback SSH and forwarding, with synthetic CLI data and credentials.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use russh::keys::ssh_key::{PrivateKey, private::Ed25519Keypair};
use russh::server::{self, Session};
use russh::{Channel, ChannelId, Preferred, cipher, kex, mac};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use super::*;

const PASSWORD: &str = "synthetic-probe-password";
const USER: &str = "probe-user";

#[derive(Default)]
struct Counts {
    authentications: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    accepted: AtomicUsize,
    refuse_connections_until: Mutex<Option<Instant>>,
    connections: AtomicUsize,
    forwarded: AtomicUsize,
    close_reused_shell: AtomicBool,
    single_shell: AtomicBool,
    reject_cli_shell: AtomicBool,
    cli_queries: AtomicUsize,
    device_mode: AtomicBool,
    device_shells: AtomicUsize,
    expire_terminal: tokio::sync::Notify,
    terminal_closed: tokio::sync::Notify,
}

struct Active(Arc<Counts>, bool);
impl Drop for Active {
    fn drop(&mut self) {
        if self.1 {
            self.0.connections.fetch_sub(1, Ordering::SeqCst);
        } else {
            self.0.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct SshHandler {
    counts: Arc<Counts>,
    channels: HashMap<ChannelId, Channel<server::Msg>>,
    workers: JoinSet<()>,
    delay: Duration,
    auth_delay: Duration,
    shell_requests: usize,
}

impl server::Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if user == USER && password == PASSWORD {
            tokio::time::sleep(self.auth_delay).await;
            self.counts.authentications.fetch_add(1, Ordering::SeqCst);
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.counts.forwarded.fetch_add(1, Ordering::SeqCst);
        if host == "blocked.internal" || !host.ends_with(".internal") {
            return Ok(());
        }
        let Ok(port) = u16::try_from(port) else {
            return Ok(());
        };
        // Connect and accept off the russh Session event loop so active forwarded
        // channels cannot fill the session's bounded channel and deadlock reply.accept().
        self.workers.spawn(async move {
            let Ok(mut socket) = TcpStream::connect(("127.0.0.1", port)).await else {
                return;
            };
            reply.accept().await;
            let mut tunnel = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut tunnel, &mut socket).await;
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        assert_eq!(command, b"hostname");
        session.channel_success(id)?;
        let channel = self.channels.remove(&id).unwrap();
        let counts = Arc::clone(&self.counts);
        let delay = self.delay;
        self.workers.spawn(async move {
            let active = counts.active.fetch_add(1, Ordering::SeqCst) + 1;
            counts.peak.fetch_max(active, Ordering::SeqCst);
            let _active = Active(counts, false);
            tokio::time::sleep(delay).await;
            if channel.data(&b"loopback-host\n"[..]).await.is_ok() {
                let _ = channel.exit_status(0).await;
                let _ = channel.close().await;
            }
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.counts.reject_cli_shell.swap(false, Ordering::SeqCst) {
            self.channels.remove(&id);
            return session.channel_failure(id);
        }
        session.channel_success(id)?;
        let stale = self.shell_requests > 0
            && (self.counts.single_shell.load(Ordering::SeqCst)
                || self.counts.close_reused_shell.swap(false, Ordering::SeqCst));
        self.shell_requests += 1;
        let mut channel = self.channels.remove(&id).unwrap();
        let counts = Arc::clone(&self.counts);
        self.workers.spawn(async move {
            if stale {
                channel.eof().await.unwrap();
                channel.close().await.unwrap();
                return;
            }
            if counts.device_mode.load(Ordering::SeqCst) {
                counts.device_shells.fetch_add(1, Ordering::SeqCst);
                channel.data(&b"Welcome\r\n<Core-01>"[..]).await.unwrap();
                let mut input = Vec::new();
                let mut prompt = "<Core-01>";
                loop {
                    let message = tokio::select! {
                        next = channel.wait() => next,
                        _ = counts.expire_terminal.notified() => {
                            channel.eof().await.unwrap();
                            channel.close().await.unwrap();
                            counts.terminal_closed.notify_one();
                            break;
                        }
                    };
                    match message {
                        Some(russh::ChannelMsg::Data { data }) => input.extend_from_slice(&data),
                        Some(russh::ChannelMsg::Close | russh::ChannelMsg::Eof) | None => {
                            counts.terminal_closed.notify_one();
                            break;
                        }
                        _ => continue,
                    }
                    if !input.ends_with(b"\r") && input != b"show debug ?" {
                        continue;
                    }
                    counts.cli_queries.fetch_add(1, Ordering::SeqCst);
                    let command = std::str::from_utf8(&input).unwrap().trim();
                    let reply = match command {
                        "show debug ?" => format!("{command}\r\n  <cr>\r\n{prompt}show debug "),
                        "show debug" => format!("{command}\r\n{prompt}"),
                        "show dp filter" => format!("{command}\r\n----\r\n====\r\n{prompt}"),
                        "display version" | "display clock" => {
                            format!("{command}\r\nreply to {command}\r\n{prompt}")
                        }
                        "system-view" | "return" => {
                            prompt = if command == "system-view" {
                                "[Core-01]"
                            } else {
                                "<Core-01>"
                            };
                            format!("{command}\r\n{prompt}")
                        }
                        "show logging" => "show logging\r\n%LINK-3-UPDOWN: sampled\r\n".into(),
                        "display stall" => continue,
                        "display bad" => {
                            "display bad\r\n% Unrecognized command\r\n<Core-01>".to_owned()
                        }
                        "display closed" => {
                            channel.eof().await.unwrap();
                            channel.close().await.unwrap();
                            break;
                        }
                        other => panic!("unexpected CLI input {other:?}"),
                    };
                    input.clear();
                    if channel.data(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
                return;
            }
            channel.data(&b"loopback# "[..]).await.unwrap();
            let mut query = Vec::new();
            while !query.ends_with(b"\r") {
                match channel.wait().await.unwrap() {
                    russh::ChannelMsg::Data { data } => query.extend_from_slice(&data),
                    russh::ChannelMsg::RequestPty { .. }
                    | russh::ChannelMsg::RequestShell { .. } => {}
                    other => panic!("expected CLI query, got {other:?}"),
                }
            }
            counts.cli_queries.fetch_add(1, Ordering::SeqCst);
            match query.as_slice() {
                b"show test\r" => {
                    channel
                        .data(&b"loopback# show test\r\nsynthetic result\r\nloopback# "[..])
                        .await
                        .unwrap();
                    channel.data(&b"\x1b[0m\r\n"[..]).await.unwrap();
                    let _ = channel.wait().await;
                }
                b"show incomplete\r" => {
                    channel
                        .data(&b"synthetic partial result\r\n"[..])
                        .await
                        .unwrap();
                    channel.eof().await.unwrap();
                    channel.close().await.unwrap();
                }
                b"show failure\r" => {
                    channel
                        .data(&b"show failure\r\npartial\r\nloopback# "[..])
                        .await
                        .unwrap();
                    channel.exit_status(1).await.unwrap();
                    let _ = channel.wait().await;
                }
                b"show redraw\r" => {
                    channel
                        .data(&b"loopback#\r\nshow redraw\r\nresult\r\nloopback# "[..])
                        .await
                        .unwrap();
                    let _ = channel.wait().await;
                }
                other => panic!("unexpected test query: {other:?}"),
            }
        });
        Ok(())
    }
}

struct SshServer {
    port: u16,
    fingerprint: String,
    counts: Arc<Counts>,
    task: tokio::task::JoinHandle<()>,
}

impl SshServer {
    fn start(delay: Duration) -> Self {
        Self::delayed(delay, Duration::ZERO)
    }

    fn delayed(delay: Duration, auth_delay: Duration) -> Self {
        Self::with_algorithms(delay, auth_delay, Preferred::default())
    }

    fn with_algorithms(delay: Duration, auth_delay: Duration, preferred: Preferred) -> Self {
        crate::ssh::runtime().block_on(async {
            let key = PrivateKey::new(Ed25519Keypair::from_seed(&[7; 32]).into(), "loopback probe fixture").unwrap();
            let fingerprint = key.public_key().fingerprint(russh::keys::HashAlg::Sha256).to_string();
            let config = Arc::new(server::Config { keys: vec![key], auth_rejection_time: Duration::ZERO, preferred, ..Default::default() });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let counts = Arc::new(Counts::default());
            let shared = Arc::clone(&counts);
            let task = tokio::spawn(async move {
                let mut sessions = JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            let (socket, _) = accepted.unwrap();
                            let counts = Arc::clone(&shared);
                            counts.accepted.fetch_add(1, Ordering::SeqCst);
                            if counts.refuse_connections_until.lock().unwrap()
                                .is_some_and(|until| Instant::now() < until)
                            {
                                continue;
                            }
                            let handler = SshHandler { counts: Arc::clone(&counts), channels: HashMap::new(), workers: JoinSet::new(), delay, auth_delay, shell_requests: 0 };
                            let config = Arc::clone(&config);
                            sessions.spawn(async move {
                                counts.connections.fetch_add(1, Ordering::SeqCst);
                                let _connection = Active(counts, true);
                                if let Ok(session) = server::run_stream(config, socket, handler).await { let _ = session.await; }
                            });
                        }
                        _ = sessions.join_next(), if !sessions.is_empty() => {}
                    }
                }
            });
            Self { port, fingerprint, counts, task }
        })
    }

    fn host(&self, alias: &str) -> HostProfile {
        HostProfile {
            alias: alias.into(),
            address: "127.0.0.1".into(),
            port: self.port,
            username: USER.into(),
            host_fingerprint: Some(self.fingerprint.clone()),
            host_key_algorithm: Some("ssh-ed25519".into()),
            ..Default::default()
        }
    }
}

impl Drop for SshServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn app(hosts: Vec<HostProfile>) -> HostsApp {
    let mut app = tests::metadata_test_app(&egui::Context::default(), "en", hosts[0].clone());
    app.store.hosts = hosts;
    app.editor = None;
    app
}

fn wait(app: &mut HostsApp) -> Duration {
    let start = Instant::now();
    while !app.tests_idle() {
        app.poll_tests();
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "GUI probes must finish"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    start.elapsed()
}

struct FakeBw {
    profile: crate::model::BitwardenProfile,
    log: PathBuf,
}
impl Drop for FakeBw {
    fn drop(&mut self) {
        crate::bitwarden::session::forget(self.profile.id).unwrap();
    }
}

fn configure_bw(app: &mut HostsApp, delay: u64) -> FakeBw {
    let profile = crate::model::BitwardenProfile {
        email: "probe@example.com".into(),
        folder_id: Some(Uuid::new_v4()),
        policy: crate::model::ReauthPolicy::Permanent,
        ..Default::default()
    };
    let directory = crate::bitwarden::session::data_dir(profile.id).unwrap();
    let executable = std::env::current_exe().unwrap();
    let cli = executable
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/fake_bw.exe");
    let items: Vec<_> = app
        .store
        .hosts
        .iter_mut()
        .map(|host| {
            host.vault = Some(VaultHostRef {
                provider: VaultProvider::Bitwarden,
                item_id: host.id,
                item_name: host.alias.clone(),
                revision_date: "2026-11-08T00:00:00.000Z".into(),
                external_id: None,
                metadata_complete: false,
            });
            json!({ "id": host.id, "type": 1, "name": host.alias, "folderId": profile.folder_id,
            "revisionDate": "2026-11-08T00:00:00.000Z", "login": { "username": host.username,
                "password": PASSWORD, "uris": [{"uri": super::item_uri(host)}] } })
        })
        .collect();
    fs::write(
        directory.join("fake-vault.json"),
        json!({"session": "fake-session", "items": items, "delay_ms": delay}).to_string(),
    )
    .unwrap();
    crate::bitwarden::session::store(
        &profile,
        &codex_hosts_bw::SessionKey::new("fake-session".into()),
    )
    .unwrap();
    crate::bitwarden::session::mark_synced(profile.id).unwrap();
    app.store.bitwarden.cli_path = Some(cli);
    app.store.bitwarden.profile = Some(profile.clone());
    app.store.save().unwrap();
    FakeBw {
        profile,
        log: directory.join("fake-bw.log"),
    }
}

fn configure_op(app: &mut HostsApp, stream: bool) -> PathBuf {
    use crate::onepassword::cli::test_support::{ACCOUNT, VAULT};
    let directory = crate::storage::data_directory().unwrap().join("fake-op");
    fs::create_dir(&directory).unwrap();
    let cli = directory.join("op.exe");
    let executable = std::env::current_exe().unwrap();
    fs::copy(
        executable
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("examples/fake_op.exe"),
        &cli,
    )
    .unwrap();
    let mut replaced = HashMap::new();
    for (index, host) in app.store.hosts.iter_mut().enumerate() {
        let external = format!("{:026}", index + 1);
        let key = crate::vault_hosts::ItemKey::onepassword(ACCOUNT, &external);
        replaced.insert(host.id, key.id);
        host.id = key.id;
        host.vault = Some(VaultHostRef {
            provider: VaultProvider::OnePassword,
            item_id: key.id,
            external_id: Some(external),
            item_name: host.alias.clone(),
            revision_date: "1".into(),
            metadata_complete: false,
        });
    }
    for host in &mut app.store.hosts {
        if let Some(jump) = host.jump_host {
            host.jump_host = Some(replaced[&jump]);
        }
    }
    let items: Vec<_> = app.store.hosts.iter().map(|host| json!({
        "id": host.vault().unwrap().external_id, "title": host.alias, "version": 1,
        "vault": {"id": VAULT, "name": "fake-op"}, "category": "LOGIN",
        "urls": [{"href": super::item_uri(host), "primary": true}],
        "fields": [{"purpose": "USERNAME", "value": host.username}, {"purpose": "PASSWORD", "value": PASSWORD}],
    })).collect();
    let path = directory.join("fake-op.json");
    fs::write(&path, json!({ "account": {"account_uuid": ACCOUNT, "url": "test.1password.com"},
        "vault": {"id": VAULT, "name": "fake-op"}, "items": items, "failures": [], "stream": stream }).to_string()).unwrap();
    app.store.onepassword.cli_path = Some(cli);
    app.store.onepassword.account = Some(crate::model::OnePasswordAccount {
        account_id: ACCOUNT.into(),
        vault_id: VAULT.into(),
        vault_name: "fake-op".into(),
        ..Default::default()
    });
    app.store.save().unwrap();
    path
}

fn op_calls(path: &Path) -> Vec<Value> {
    fs::read_to_string(path.with_file_name("fake-op-calls.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn state(app: &HostsApp, alias: &str) -> HostTestState {
    app.test_states[&app.store.find_alias(alias).unwrap().id]
}

#[test]
fn network_device_reuses_one_ssh_terminal_and_discards_uncertain_state() {
    if !tests::in_isolated_store(
        "ui::probe_tests::network_device_reuses_one_ssh_terminal_and_discards_uncertain_state",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    server.counts.device_mode.store(true, Ordering::SeqCst);
    let mut host = server.host("network");
    host.advanced.network_device = true;
    host.auth_persistence = AuthPersistence::Session;
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let profiles = app.store.hosts.clone();
    let limits = crate::ssh::OperationLimits {
        retain_sessions: true,
        total_timeout: Some(Duration::from_secs(12)),
        command_timeout: Some(Duration::from_secs(3)),
        ..Default::default()
    };
    run_device_test(async move {
        let hosts = &profiles;
        let host = &hosts[0];
        let probe = connection::probe_async(host, hosts, limits).await.unwrap();
        assert_eq!(probe.stdout, "<Core-01>");
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 0);
        let query = crate::ssh::CliQuery::new("display version".into(), None).unwrap();
        let (a, b) = tokio::join!(
            crate::ssh::execute_cli_query(host, hosts, &query, limits),
            connection::execute_with_input_async(host, hosts, "display clock", None, limits),
        );
        assert_eq!(a.unwrap().stdout, "reply to display version");
        assert_eq!(b.unwrap().stdout, "reply to display clock");
        let commands = ["system-view", "display version", "return"].map(String::from);
        let many = connection::execute_many_async(host, hosts, &commands, 16, limits)
            .await
            .unwrap();
        assert_eq!(many.status, "ok", "{:?}", many.results);
        assert_eq!(many.results[1].stdout, "reply to display version");
        assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 1);
        assert_eq!(server.counts.device_shells.load(Ordering::SeqCst), 1);
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 5);

        let commands = ["system-view", "display stall", "return"].map(String::from);
        let stalled = connection::execute_many_async(
            host,
            hosts,
            &commands,
            8,
            crate::ssh::OperationLimits {
                command_timeout: Some(Duration::from_millis(450)),
                ..limits
            },
        )
        .await
        .unwrap();
        assert_eq!(stalled.results[1].error_code, Some("COMMAND_TIMEOUT"));
        assert_eq!(stalled.results[2].status, "cancelled");
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 7);
        connection::probe_async(host, hosts, limits).await.unwrap();
        assert_eq!(server.counts.device_shells.load(Ordering::SeqCst), 2);
        let err = connection::execute_with_input_async(host, hosts, "display closed", None, limits)
            .await
            .unwrap_err();
        assert_eq!(err.code, "CLI_INCOMPLETE");
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 8);
        connection::probe_async(host, hosts, limits).await.unwrap();
        assert_eq!(server.counts.device_shells.load(Ordering::SeqCst), 3);
        assert_eq!(crate::ssh::disconnect_host(Some(host.id)), 1);
        connection::probe_async(host, hosts, limits).await.unwrap();
        assert_eq!(server.counts.device_shells.load(Ordering::SeqCst), 4);
        crate::ssh::disconnect_host(Some(host.id));
    });
}

// Poll the same nested vault/transport futures on the production SSH workers.
fn run_device_test(test: impl Future<Output = ()> + Send + 'static) {
    let runtime = crate::ssh::runtime();
    runtime.block_on(runtime.spawn(test)).unwrap();
}

#[test]
fn expired_terminals_and_bounded_log_samples_keep_only_the_ssh_transport() {
    if !tests::in_isolated_store(
        "ui::probe_tests::expired_terminals_and_bounded_log_samples_keep_only_the_ssh_transport",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    server.counts.device_mode.store(true, Ordering::SeqCst);
    let mut host = server.host("lab");
    host.advanced.network_device = true;
    host.auth_persistence = AuthPersistence::Session;
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let hosts = app.store.hosts.clone();
    run_device_test(async move {
        let host = &hosts[0];
        let limits = crate::ssh::OperationLimits {
            retain_sessions: true,
            command_timeout: Some(Duration::from_secs(3)),
            ..Default::default()
        };
        let closed = || {
            tokio::time::timeout(
                Duration::from_secs(3),
                server.counts.terminal_closed.notified(),
            )
        };
        connection::probe_async(host, &hosts, limits).await.unwrap();
        server.counts.expire_terminal.notify_one();
        closed().await.unwrap();
        let query = crate::ssh::CliQuery::new("show logging".into(), Some(1)).unwrap();
        let result = crate::ssh::execute_cli_query(host, &hosts, &query, limits)
            .await
            .unwrap();
        assert_eq!(result.stdout, "%LINK-3-UPDOWN: sampled");
        assert!(result.output_truncated);
        closed().await.unwrap();
        connection::probe_async(host, &hosts, limits).await.unwrap();
        assert_eq!(server.counts.device_shells.load(Ordering::SeqCst), 3);
        server.counts.expire_terminal.notify_one();
        closed().await.unwrap();
        let chain = crate::ssh::open_chain(host, &hosts, limits).await.unwrap();
        chain.close_device_terminal().await.unwrap();
        drop(chain);
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 1);
        assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 1);
        crate::ssh::disconnect_host(Some(host.id));
    });
}

#[test]
fn dedicated_device_tools_reopen_a_single_shell_transport_once_after_exec_many() {
    if !tests::in_isolated_store(
        "ui::probe_tests::dedicated_device_tools_reopen_a_single_shell_transport_once_after_exec_many",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    server.counts.device_mode.store(true, Ordering::SeqCst);
    server.counts.single_shell.store(true, Ordering::SeqCst);
    let mut host = server.host("single");
    host.advanced.network_device = true;
    host.auth_persistence = AuthPersistence::Session;
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let profiles = app.store.hosts.clone();
    run_device_test(async move {
        let host = &profiles[0];
        let limits = crate::ssh::OperationLimits {
            retain_sessions: true,
            command_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        for (iteration, trace) in [false, true].into_iter().enumerate() {
            let commands = ["display version".to_string()];
            let many = connection::execute_many_async(host, &profiles, &commands, 16, limits)
                .await
                .unwrap();
            assert_eq!(many.status, "ok");
            assert_eq!(
                server.counts.authentications.load(Ordering::SeqCst),
                iteration * 2 + 1
            );
            if trace {
                let result = Box::pin(crate::mcp::device_trace_fixture("single")).await;
                assert_eq!(result["status"], "checked", "{result}");
                assert_eq!(result["debug_empty"], true);
                assert_eq!(result["filters_empty"], true);
            } else {
                Box::pin(crate::mcp::device_help_fixture("single"))
                    .await
                    .unwrap();
            }
            assert_eq!(
                server.counts.authentications.load(Ordering::SeqCst),
                iteration * 2 + 2
            );
            crate::ssh::disconnect_host(Some(host.id));
        }
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 5);
    });
}

#[test]
fn device_help_discovers_vault_aliases_and_evicts_failed_sessions() {
    if !tests::in_isolated_store(
        "ui::probe_tests::device_help_discovers_vault_aliases_and_evicts_failed_sessions",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    server.counts.device_mode.store(true, Ordering::SeqCst);
    let mut host = server.host("lab");
    host.advanced.network_device = true;
    host.auth_persistence = AuthPersistence::Session;
    let mut app = app(vec![host, server.host("new-device")]);
    configure_op(&mut app, true);
    app.store.hosts.pop();
    app.store.save().unwrap();
    run_device_test(async move {
        let error = Box::pin(crate::mcp::device_help_fixture("new-device"))
            .await
            .unwrap_err();
        assert_eq!(error.code, "HOSTKEY_UNKNOWN");
        let store = HostStore::load().unwrap();
        assert!(store.find_alias("new-device").unwrap().is_vault_host());
        let host = store.find_alias("lab").unwrap();
        let limits = crate::ssh::OperationLimits {
            retain_sessions: true,
            command_timeout: Some(Duration::from_secs(3)),
            ..Default::default()
        };
        connection::probe_async(host, &store.hosts, limits)
            .await
            .unwrap();
        server.counts.reject_cli_shell.store(true, Ordering::SeqCst);
        let error = Box::pin(crate::mcp::device_help_fixture("lab"))
            .await
            .unwrap_err();
        assert_eq!(error.code, "CLI_SHELL_FAILED");
        assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 1);
        connection::probe_async(host, &store.hosts, limits)
            .await
            .unwrap();
        assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 2);
        crate::ssh::disconnect_host(Some(host.id));
    });
}

#[test]
fn network_device_telnet_reuses_login_and_never_sends_shell_markers() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    if !tests::in_isolated_store(
        "ui::probe_tests::network_device_telnet_reuses_login_and_never_sends_shell_markers",
    ) {
        return;
    }
    let listener = crate::ssh::runtime()
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let mut host = HostProfile {
        alias: "switch".into(),
        address: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
        username: USER.into(),
        protocol: Protocol::Telnet,
        auth_persistence: AuthPersistence::Session,
        ..Default::default()
    };
    host.advanced.network_device = true;
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let profiles = app.store.hosts.clone();
    let limits = crate::ssh::OperationLimits {
        retain_sessions: true,
        total_timeout: Some(Duration::from_secs(10)),
        command_timeout: Some(Duration::from_secs(3)),
        ..Default::default()
    };
    run_device_test(async move {
        let hosts = &profiles;
        let host = &hosts[0];
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            write.write_all(b"Username: ").await.unwrap();
            assert_eq!(lines.next_line().await.unwrap().unwrap(), USER);
            write.write_all(b"Password: ").await.unwrap();
            assert_eq!(lines.next_line().await.unwrap().unwrap(), PASSWORD);
            write.write_all(b"\r\nRuijie# ").await.unwrap();
            for command in ["show version", "show clock", "show version"] {
                assert_eq!(lines.next_line().await.unwrap().unwrap(), command);
                write
                    .write_all(format!("{command}\r\nok\r\nRuijie#").as_bytes())
                    .await
                    .unwrap();
            }
            assert!(lines.next_line().await.unwrap().is_none());
        });
        let probe = connection::probe_async(host, hosts, limits).await.unwrap();
        assert_eq!(probe.stdout, "Ruijie#");
        let mut invalid = host.clone();
        invalid.port = 1;
        let changed = connection::probe_async(
            &invalid,
            hosts,
            crate::ssh::OperationLimits {
                approved: true,
                ..limits
            },
        )
        .await
        .unwrap_err();
        assert_eq!(changed.code, "APPROVAL_TARGET_CHANGED");
        let commands = ["show version", "show clock"].map(String::from);
        let many = connection::execute_many_async(host, hosts, &commands, 8, limits)
            .await
            .unwrap();
        assert_eq!(many.status, "ok");
        let result =
            connection::execute_with_input_async(host, hosts, "show version", None, limits)
                .await
                .unwrap();
        assert_eq!(result.stdout, "ok");
        assert_eq!(crate::ssh::disconnect_host(Some(host.id)), 1);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    });
}

#[test]
fn network_device_reopens_only_a_stale_unsent_query_once() {
    if !tests::in_isolated_store(
        "ui::probe_tests::network_device_reopens_only_a_stale_unsent_query_once",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    server.counts.device_mode.store(true, Ordering::SeqCst);
    let mut host = HostProfile {
        auth_persistence: AuthPersistence::Session,
        ..server.host("cli-target")
    };
    host.advanced.network_device = true;
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let profiles = app.store.hosts.clone();
    run_device_test(async move {
        let host = &profiles[0];
        let limits = crate::ssh::OperationLimits {
            retain_sessions: true,
            total_timeout: Some(Duration::from_secs(12)),
            command_timeout: Some(Duration::from_secs(3)),
            ..Default::default()
        };
        let query = crate::ssh::CliQuery::new("display version".into(), None).unwrap();
        // Opening and retiring an idle shell leaves the underlying transport cached.
        connection::probe_async(host, &profiles, limits)
            .await
            .unwrap();
        let chain = crate::ssh::open_chain(host, &profiles, limits)
            .await
            .unwrap();
        chain.close_device_terminal().await.unwrap();
        drop(chain);
        server
            .counts
            .close_reused_shell
            .store(true, Ordering::SeqCst);
        let read = crate::ssh::execute_cli_query(host, &profiles, &query, limits)
            .await
            .unwrap();
        assert_eq!(read.stdout, "reply to display version");
        assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 2);
        assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 1);
        crate::ssh::disconnect_host(Some(host.id));
    });
}

#[test]
fn a_closed_reused_cli_shell_reconnects_only_before_the_query_is_sent() {
    if !tests::in_isolated_store(
        "ui::probe_tests::a_closed_reused_cli_shell_reconnects_only_before_the_query_is_sent",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    let host = HostProfile {
        auth_persistence: AuthPersistence::Session,
        ..server.host("cli-target")
    };
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let host = &app.store.hosts[0];

    let query = |command: &str| {
        let scope = Uuid::new_v4();
        let limits = crate::ssh::OperationLimits {
            total_timeout: Some(Duration::from_secs(10)),
            connect_timeout: Some(Duration::from_secs(3)),
            command_timeout: Some(Duration::from_secs(3)),
            batch_scope: Some(scope),
            retain_sessions: true,
            ..Default::default()
        };
        let result = crate::ssh::runtime().block_on(crate::ssh::execute_cli_query(
            host,
            &app.store.hosts,
            &crate::ssh::CliQuery::new(command.into(), None).unwrap(),
            limits,
        ));
        crate::ssh::finish_batch_scope(scope);
        result
    };
    assert_eq!(query("show test").unwrap().stdout, "synthetic result");
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 1);
    server
        .counts
        .close_reused_shell
        .store(true, Ordering::SeqCst);
    assert_eq!(query("show test").unwrap().stdout, "synthetic result");
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 2);
    assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 2);

    let error = query("show incomplete").unwrap_err();
    assert_eq!(error.code, "CLI_INCOMPLETE");
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 3);

    assert_eq!(query("show test").unwrap().stdout, "synthetic result");
    server.counts.reject_cli_shell.store(true, Ordering::SeqCst);
    let error = query("show test").unwrap_err();
    assert_eq!(error.code, "CLI_SHELL_FAILED");
    assert!(error.message.contains("rejected"));
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 3);
    assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 4);
    assert_eq!(query("show redraw").unwrap().stdout, "result");
    assert_eq!(query("show failure").unwrap_err().code, "CLI_REJECTED");
    assert_eq!(server.counts.cli_queries.load(Ordering::SeqCst), 6);
}

#[test]
fn legacy_ssh_opt_in_connects_on_the_first_attempt_and_checks_the_host_key() {
    if !tests::in_isolated_store(
        "ui::probe_tests::legacy_ssh_opt_in_connects_on_the_first_attempt_and_checks_the_host_key",
    ) {
        return;
    }
    let root = SshServer::start(Duration::ZERO);
    let target = SshServer::with_algorithms(
        Duration::ZERO,
        Duration::ZERO,
        Preferred {
            cipher: std::borrow::Cow::Borrowed(&[cipher::AES_128_CTR]),
            mac: std::borrow::Cow::Borrowed(&[mac::HMAC_SHA1]),
            ..Preferred::default()
        },
    );
    let old_target = SshServer::with_algorithms(
        Duration::ZERO,
        Duration::ZERO,
        Preferred {
            kex: std::borrow::Cow::Borrowed(&[kex::DH_G14_SHA1]),
            cipher: std::borrow::Cow::Borrowed(&[cipher::TRIPLE_DES_CBC]),
            mac: std::borrow::Cow::Borrowed(&[mac::HMAC_SHA1_ETM]),
            ..Preferred::default()
        },
    );
    let root_host = root.host("root");
    let direct = target.host("direct");
    let forwarded = HostProfile {
        address: "legacy.internal".into(),
        jump_host: Some(root_host.id),
        ..old_target.host("forwarded")
    };
    let mismatched = HostProfile {
        host_fingerprint: Some("SHA256:unexpected".into()),
        ..target.host("mismatched")
    };
    let mut app = app(vec![root_host, direct, forwarded, mismatched]);
    for host in &mut app.store.hosts[1..] {
        host.advanced.allow_legacy_ssh = true;
    }
    configure_op(&mut app, true);
    app.start_all_tests();
    wait(&mut app);

    for alias in ["root", "direct", "forwarded"] {
        assert_eq!(state(&app, alias), HostTestState::Succeeded, "{alias}");
    }
    assert_eq!(state(&app, "mismatched"), HostTestState::Failed);
    assert_eq!(root.counts.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(root.counts.forwarded.load(Ordering::SeqCst), 1);
    assert_eq!(target.counts.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(target.counts.authentications.load(Ordering::SeqCst), 1);
    assert_eq!(old_target.counts.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(old_target.counts.authentications.load(Ordering::SeqCst), 1);
}

#[test]
fn accepting_a_legacy_host_key_waits_before_automatically_retrying() {
    if !tests::in_isolated_store(
        "ui::probe_tests::accepting_a_legacy_host_key_waits_before_automatically_retrying",
    ) {
        return;
    }
    let _credentials = credentials::test_lock();
    let server = SshServer::with_algorithms(
        Duration::ZERO,
        Duration::ZERO,
        Preferred {
            cipher: std::borrow::Cow::Borrowed(&[cipher::AES_128_CTR]),
            mac: std::borrow::Cow::Borrowed(&[mac::HMAC_SHA1]),
            ..Preferred::default()
        },
    );
    let host = HostProfile {
        host_fingerprint: None,
        host_key_algorithm: None,
        ..server.host("legacy")
    };
    let mut app = app(vec![host]);
    configure_op(&mut app, false);
    let id = app.store.hosts[0].id;
    app.selected = Some(id);
    app.start_test_host(id);
    wait(&mut app);

    let legacy = app.legacy_ssh_prompt.as_ref().unwrap();
    assert_eq!(legacy.details.reason, "mac");
    assert_eq!(legacy.details.alias, "legacy");
    assert_eq!(legacy.details.hop_host_id, id);
    assert!(!legacy.details.is_jump);
    assert!(app.has_blocking_modal() && app.shortcuts_blocked());
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 0);
    assert!(
        !HostStore::load().unwrap().hosts[0]
            .advanced
            .allow_legacy_ssh
    );
    *server.counts.refuse_connections_until.lock().unwrap() = legacy.details.retry_not_before;
    app.editor = Some(HostEditor::load(app.store.hosts[0].clone()));
    app.editor.as_mut().unwrap().profile.description = "unsaved notes".into();
    app.apply_legacy_ssh_choice(true);
    let editor = app.editor.as_ref().unwrap();
    assert!(editor.profile.advanced.allow_legacy_ssh);
    assert!(editor.original.advanced.allow_legacy_ssh);
    assert_eq!(editor.profile.description, "unsaved notes");
    assert!(
        HostStore::load().unwrap().hosts[0]
            .advanced
            .allow_legacy_ssh
    );
    wait(&mut app);

    let prompt = app.fingerprint_prompt.as_ref().unwrap();
    let retry_not_before = prompt.retry_not_before.unwrap();
    assert!(retry_not_before > Instant::now());
    assert_eq!(state(&app, "legacy"), HostTestState::Testing);
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 0);

    *server.counts.refuse_connections_until.lock().unwrap() = Some(retry_not_before);
    app.apply_fingerprint_choice(true, &egui::Context::default());
    wait(&mut app);

    assert!(app.fingerprint_prompt.is_none());
    assert_eq!(state(&app, "legacy"), HostTestState::Succeeded);
    assert_eq!(server.counts.accepted.load(Ordering::SeqCst), 3);
    assert_eq!(server.counts.authentications.load(Ordering::SeqCst), 1);
}

#[test]
fn a_legacy_jump_requires_consent_and_only_updates_the_failing_hop() {
    if !tests::in_isolated_store(
        "ui::probe_tests::a_legacy_jump_requires_consent_and_only_updates_the_failing_hop",
    ) {
        return;
    }
    let jump = SshServer::with_algorithms(
        Duration::ZERO,
        Duration::ZERO,
        Preferred {
            kex: std::borrow::Cow::Borrowed(&[kex::DH_G14_SHA1]),
            ..Preferred::default()
        },
    );
    let destination = SshServer::start(Duration::ZERO);
    let root = jump.host("jump");
    let target = HostProfile {
        address: "dest.internal".into(),
        jump_host: Some(root.id),
        ..destination.host("target")
    };
    let mut app = app(vec![root, target]);
    configure_op(&mut app, false);
    let id = app.store.hosts[1].id;
    app.selected = Some(id);
    let profiles = app.store.hosts.clone();
    let jump_id = profiles[0].id;
    let runtime = crate::ssh::runtime();
    let error = runtime
        .block_on(runtime.spawn(async move {
            Box::pin(connection::probe_async(
                &profiles[1],
                &profiles,
                crate::ssh::OperationLimits::default(),
            ))
            .await
        }))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, "SSH_LEGACY_REQUIRED");
    assert_eq!(error.host_alias.as_deref(), Some("jump"));
    assert_eq!(jump.counts.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(destination.counts.accepted.load(Ordering::SeqCst), 0);
    app.finish_test(id, Err(error.clone()));
    app.apply_legacy_ssh_choice(false);
    assert_eq!(state(&app, "target"), HostTestState::Failed);
    assert!(app.tests_idle());
    assert!(
        !HostStore::load().unwrap().hosts[0]
            .advanced
            .allow_legacy_ssh
    );
    app.finish_test(id, Err(error));
    let prompt = app.legacy_ssh_prompt.as_ref().unwrap();
    assert!(prompt.details.is_jump);
    assert_eq!(prompt.details.reason, "kex");
    assert_eq!(prompt.details.hop_host_id, jump_id);
    app.apply_legacy_ssh_choice(true);
    wait(&mut app);
    let saved = HostStore::load().unwrap();
    assert!(saved.hosts[0].advanced.allow_legacy_ssh);
    assert!(!saved.hosts[1].advanced.allow_legacy_ssh);
    assert_eq!(state(&app, "target"), HostTestState::Succeeded);
    assert_eq!(jump.counts.accepted.load(Ordering::SeqCst), 2);
    assert_eq!(destination.counts.accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn multi_hop_tests_share_jumps_and_isolate_a_failed_forward() {
    if !tests::in_isolated_store(
        "ui::probe_tests::multi_hop_tests_share_jumps_and_isolate_a_failed_forward",
    ) {
        return;
    }
    let root = SshServer::start(Duration::ZERO);
    let middle = SshServer::start(Duration::ZERO);
    let target = SshServer::start(Duration::from_millis(150));
    let root_host = root.host("root");
    let middle_host = HostProfile {
        address: "middle.internal".into(),
        jump_host: Some(root_host.id),
        ..middle.host("middle")
    };
    let good_a = HostProfile {
        address: "target.internal".into(),
        jump_host: Some(middle_host.id),
        ..target.host("good-a")
    };
    let good_b = HostProfile {
        address: "target.internal".into(),
        jump_host: Some(middle_host.id),
        ..target.host("good-b")
    };
    let bad = HostProfile {
        address: "blocked.internal".into(),
        jump_host: Some(middle_host.id),
        ..target.host("blocked")
    };
    let mut app = app(vec![root_host, middle_host, good_a, bad, good_b]);
    let fixture = configure_op(&mut app, true);
    app.start_all_tests();
    wait(&mut app);
    for alias in ["root", "middle", "good-a", "good-b"] {
        assert_eq!(state(&app, alias), HostTestState::Succeeded, "{alias}");
    }
    assert_eq!(state(&app, "blocked"), HostTestState::Failed);
    assert_eq!(root.counts.authentications.load(Ordering::SeqCst), 1);
    assert_eq!(middle.counts.authentications.load(Ordering::SeqCst), 1);
    assert_eq!(target.counts.authentications.load(Ordering::SeqCst), 2);
    assert_eq!(root.counts.forwarded.load(Ordering::SeqCst), 1);
    assert_eq!(middle.counts.forwarded.load(Ordering::SeqCst), 3);
    let calls = op_calls(&fixture);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["args"][1], "list");
    assert_eq!(calls[1]["args"][1], "get");
    assert_eq!(calls[1]["args"].as_array().unwrap().last().unwrap(), "-");
}

#[test]
fn credential_preparation_and_each_jump_have_separate_time_budgets() {
    if !tests::in_isolated_store(
        "ui::probe_tests::credential_preparation_and_each_jump_have_separate_time_budgets",
    ) {
        return;
    }
    let _credentials = credentials::test_lock();
    let root = SshServer::delayed(Duration::ZERO, Duration::from_millis(170));
    let middle = SshServer::delayed(Duration::ZERO, Duration::from_millis(170));
    let target = SshServer::delayed(Duration::ZERO, Duration::from_millis(170));
    let root_host = root.host("root");
    let middle_host = HostProfile {
        address: "middle.internal".into(),
        jump_host: Some(root_host.id),
        ..middle.host("middle")
    };
    let target_host = HostProfile {
        address: "target.internal".into(),
        jump_host: Some(middle_host.id),
        ..target.host("target")
    };
    let id = target_host.id;
    let mut app = app(vec![root_host, middle_host, target_host]);
    let _fixture = configure_bw(&mut app, 500);
    let (sender, receiver) = mpsc::channel();
    let start = Instant::now();
    let _worker = connection::probes::start(
        Arc::new(app.store.hosts.clone()),
        vec![id],
        connection::probes::Limits {
            network: Duration::from_millis(400),
            ..Default::default()
        },
        move |_, result| {
            sender.send(result).unwrap();
        },
    );
    let outcome = receiver.recv_timeout(Duration::from_secs(8)).unwrap();
    let result = outcome.result.unwrap();
    assert_eq!(result.verified_host_keys.len(), 3);
    assert_eq!(result.stdout.trim(), "loopback-host");
    assert!(start.elapsed() > Duration::from_millis(900));
}

#[test]
fn cancelling_a_batch_releases_its_target_and_jump_connections() {
    if !tests::in_isolated_store(
        "ui::probe_tests::cancelling_a_batch_releases_its_target_and_jump_connections",
    ) {
        return;
    }
    let root = SshServer::start(Duration::ZERO);
    let target = SshServer::start(Duration::from_secs(60));
    let jump = root.host("jump");
    let host = HostProfile {
        address: "target.internal".into(),
        jump_host: Some(jump.id),
        ..target.host("target")
    };
    let mut app = app(vec![jump, host]);
    let _fixture = configure_op(&mut app, false);
    app.start_all_tests();
    let start = Instant::now();
    while target.counts.active.load(Ordering::SeqCst) == 0 {
        app.poll_tests();
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(2));
    }
    app.test_operations.clear();
    let start = Instant::now();
    while root.counts.connections.load(Ordering::SeqCst)
        + target.counts.connections.load(Ordering::SeqCst)
        != 0
    {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "cancelled SSH connections must close promptly"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a_new_test_operation_reads_changed_credentials_again() {
    if !tests::in_isolated_store(
        "ui::probe_tests::a_new_test_operation_reads_changed_credentials_again",
    ) {
        return;
    }
    let server = SshServer::start(Duration::ZERO);
    let mut app = app(vec![server.host("first"), server.host("second")]);
    let path = configure_op(&mut app, false);
    app.start_all_tests();
    wait(&mut app);
    assert_eq!(state(&app, "first"), HostTestState::Succeeded);
    let mut data: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    data["items"][0]["fields"][1]["value"] = json!("changed-synthetic-password");
    data["items"][0]["version"] = json!(2);
    fs::write(&path, data.to_string()).unwrap();
    app.start_all_tests();
    wait(&mut app);
    assert_eq!(state(&app, "first"), HostTestState::Failed);
    assert_eq!(state(&app, "second"), HostTestState::Succeeded);
    assert_eq!(op_calls(&path).len(), 4);
}

#[test]
fn thirteen_vault_hosts_use_one_read_and_parallel_network_probes() {
    if !tests::in_isolated_store(
        "ui::probe_tests::thirteen_vault_hosts_use_one_read_and_parallel_network_probes",
    ) {
        return;
    }
    let _credentials = credentials::test_lock();
    let server = SshServer::start(Duration::from_millis(180));
    let mut app = app((0..13)
        .map(|index| server.host(&format!("host-{index}")))
        .collect());
    let fixture = configure_bw(&mut app, 100);
    let serial_hosts = app.store.hosts.clone();
    // The existing unoptimized vault/SSH future needs the runtime's stack
    // size; the benchmark thread matches it instead of the test harness's 2 MiB.
    let serial = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let start = Instant::now();
            for host in &serial_hosts {
                crate::ssh::runtime()
                    .block_on(connection::probe_async(
                        host,
                        &serial_hosts,
                        crate::ssh::OperationLimits {
                            total_timeout: Some(Duration::from_secs(10)),
                            connect_timeout: Some(Duration::from_secs(10)),
                            command_timeout: Some(Duration::from_secs(10)),
                            ..Default::default()
                        },
                    ))
                    .unwrap();
            }
            start.elapsed()
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(
        fs::read_to_string(&fixture.log)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("get item"))
            .count(),
        13
    );
    fs::remove_file(&fixture.log).unwrap();
    server.counts.peak.store(0, Ordering::SeqCst);
    app.start_all_tests();
    let parallel = wait(&mut app);
    let failures: Vec<_> = app
        .test_states
        .iter()
        .filter(|(_, state)| **state != HostTestState::Succeeded)
        .collect();
    assert!(failures.is_empty(), "batch probe failures: {failures:?}");
    assert_eq!(app.test_states.len(), 13);
    let calls = fs::read_to_string(&fixture.log).unwrap();
    assert_eq!(
        calls
            .lines()
            .filter(|line| line.starts_with("list items"))
            .count(),
        1
    );
    assert!(!calls.lines().any(|line| line.starts_with("get item")));
    assert!(server.counts.peak.load(Ordering::SeqCst) >= 2);
    assert!(server.counts.peak.load(Ordering::SeqCst) <= 8);
    assert!(
        parallel * 2 < serial,
        "serial {serial:?}; parallel {parallel:?}"
    );
    println!(
        "Probe benchmark: 13 hosts, serial {serial:?}, parallel {parallel:?}, bulk CLI reads 1"
    );
}

#[test]
fn waiting_for_a_vault_does_not_block_an_independent_local_host() {
    if !tests::in_isolated_store(
        "ui::probe_tests::waiting_for_a_vault_does_not_block_an_independent_local_host",
    ) {
        return;
    }
    let _credentials = credentials::test_lock();
    let server = SshServer::start(Duration::ZERO);
    let mut app = app(vec![server.host("vault"), server.host("local")]);
    let _fixture = configure_bw(&mut app, 1500);
    let local = &mut app.store.hosts[1];
    local.vault = None;
    let local_id = local.id;
    let kind = credentials::login_password_kind(local);
    credentials::store(local_id, kind, PASSWORD).unwrap();
    let (sender, receiver) = mpsc::channel();
    let _worker = connection::probes::start(
        Arc::new(app.store.hosts.clone()),
        app.store.hosts.iter().map(|host| host.id).collect(),
        connection::probes::Limits {
            concurrency: 1,
            ..Default::default()
        },
        move |id, outcome| {
            sender.send((id, outcome.result)).unwrap();
        },
    );
    let first = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    credentials::delete(local_id, kind).unwrap();
    let second = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(first.0, local_id);
    assert!(first.1.is_ok());
    assert!(second.1.is_ok());
}

#[test]
fn a_large_batch_reuses_its_jump_without_exhausting_connection_capacity() {
    if !tests::in_isolated_store(
        "ui::probe_tests::a_large_batch_reuses_its_jump_without_exhausting_connection_capacity",
    ) {
        return;
    }
    let root = SshServer::start(Duration::ZERO);
    let target = SshServer::start(Duration::from_millis(30));
    let jump = root.host("jump");
    let mut hosts = vec![jump.clone()];
    hosts.extend((0..40).map(|index| HostProfile {
        address: "target.internal".into(),
        jump_host: Some(jump.id),
        ..target.host(&format!("target-{index}"))
    }));
    let mut app = app(hosts);
    let _fixture = configure_op(&mut app, false);
    app.start_all_tests();
    wait(&mut app);
    assert_eq!(app.test_states.len(), 41);
    let failures: Vec<_> = app
        .test_states
        .iter()
        .filter(|(_, state)| **state != HostTestState::Succeeded)
        .collect();
    assert!(failures.is_empty(), "batch probe failures: {failures:?}");
    assert_eq!(root.counts.authentications.load(Ordering::SeqCst), 1);
    assert_eq!(target.counts.authentications.load(Ordering::SeqCst), 40);
    assert!(target.counts.peak.load(Ordering::SeqCst) <= 8);
}

#[test]
fn fingerprint_consent_cannot_follow_a_changed_endpoint_or_detached_jump() {
    if !tests::in_isolated_store(
        "ui::probe_tests::fingerprint_consent_cannot_follow_a_changed_endpoint_or_detached_jump",
    ) {
        return;
    }
    let jump = HostProfile::new("jump".into());
    let target = HostProfile {
        jump_host: Some(jump.id),
        ..HostProfile::new("target".into())
    };
    let mut app = app(vec![jump.clone(), target.clone()]);
    app.store.save().unwrap();
    app.selected = Some(target.id);
    for detached in [false, true] {
        let mut error = RemoteFailure::new("HOSTKEY_UNKNOWN", "Untrusted jump host.");
        error.host_id = Some(jump.id);
        error.host_alias = Some(jump.alias.clone().into_boxed_str());
        error.host_key = Some(Box::new(crate::ssh::HostKeyFailure {
            observed_fingerprint: Some("SHA256:jump".into()),
            observed_endpoint: Some((
                if detached {
                    jump.address.clone()
                } else {
                    "other.invalid".into()
                },
                jump.port,
            )),
            ..Default::default()
        }));
        app.finish_test(target.id, Err(error));
        assert_eq!(state(&app, "target"), HostTestState::Testing);
        if detached {
            let mut external = HostStore::load().unwrap();
            external.hosts[1].jump_host = None;
            external.save().unwrap();
        }
        app.apply_fingerprint_choice(true, &egui::Context::default());
        assert!(app.fingerprint_prompt.is_some());
        assert!(
            HostStore::load().unwrap().hosts[0]
                .host_fingerprint
                .is_none()
        );
        assert!(app.tests_idle());
        app.apply_fingerprint_choice(false, &egui::Context::default());
        assert_eq!(state(&app, "target"), HostTestState::Failed);
    }
}

#[test]
fn a_jump_key_prompt_updates_the_failed_hop_and_retries_the_original_target() {
    if !tests::in_isolated_store(
        "ui::probe_tests::a_jump_key_prompt_updates_the_failed_hop_and_retries_the_original_target",
    ) {
        return;
    }
    let jump = HostProfile {
        alias: "jump".into(),
        address: "127.0.0.1".into(),
        port: 1,
        ..Default::default()
    };
    let target = HostProfile {
        alias: "target".into(),
        jump_host: Some(jump.id),
        ..Default::default()
    };
    let mut app = app(vec![jump.clone(), target.clone()]);
    app.store.save().unwrap();
    app.selected = Some(target.id);
    let mut error = RemoteFailure::new("HOSTKEY_UNKNOWN", "Untrusted jump host.");
    error.host_id = Some(jump.id);
    error.host_alias = Some("jump".into());
    error.host_key = Some(Box::new(crate::ssh::HostKeyFailure {
        observed_fingerprint: Some("SHA256:jump".into()),
        ..Default::default()
    }));
    app.finish_test(target.id, Err(error));
    let prompt = app.fingerprint_prompt.as_ref().unwrap();
    assert_eq!(prompt.host_id, jump.id);
    assert_eq!(prompt.retry_test, Some(target.id));
    let mut external = HostStore::load().unwrap();
    external.hosts[1].description = "external edit".into();
    external.save().unwrap();
    app.apply_fingerprint_choice(true, &egui::Context::default());
    assert_eq!(app.store.hosts[1].description, "external edit");
    assert_eq!(
        app.store.hosts[0].host_fingerprint.as_deref(),
        Some("SHA256:jump")
    );
    assert!(app.store.hosts[1].host_fingerprint.is_none());
    assert!(app.test_operations.contains_key(&target.id));
    assert!(!app.test_operations.contains_key(&jump.id));
    app.test_operations.clear();
}
