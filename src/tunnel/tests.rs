use std::future::Future;
use std::sync::atomic::Ordering::SeqCst;

use russh::keys::ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, private::Ed25519Keypair};
use russh::server::{self, Session};
use russh::{Channel, Disconnect};
use tokio::io::AsyncReadExt;
use tokio::sync::Barrier;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::*;
use crate::model::SshAuth;

const DEADLINE: Duration = Duration::from_secs(15);
const USER: &str = "tunnel-test";

struct Forwarder {
    key: PublicKey,
    destination: u16,
    auths: Arc<AtomicUsize>,
    workers: JoinSet<()>,
}

impl server::Handler for Forwarder {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        if user == USER && key.key_data() == self.key.key_data() {
            self.auths.fetch_add(1, SeqCst);
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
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
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, u32::from(self.destination));
        let Ok(mut tcp) = TcpStream::connect((host, self.destination)).await else {
            return Ok(());
        };
        reply.accept().await;
        self.workers.spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut channel.into_stream()).await;
        });
        Ok(())
    }
}

struct KeyFile {
    path: std::path::PathBuf,
    key: PublicKey,
}

impl KeyFile {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("codex-hosts-tunnel-{}", Uuid::new_v4()));
        let key =
            PrivateKey::new(Ed25519Keypair::from_seed(&[42; 32]).into(), "test client").unwrap();
        key.write_openssh_file(&path, LineEnding::LF).unwrap();
        Self {
            path,
            key: key.public_key().clone(),
        }
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        std::fs::remove_file(&self.path).unwrap();
    }
}

struct TestSsh {
    host: HostProfile,
    auths: Arc<AtomicUsize>,
    disconnect: CancellationToken,
    accept: JoinHandle<()>,
}

impl TestSsh {
    async fn new(alias: &str, client: &KeyFile, destination: u16, seed: u8) -> Self {
        let key = PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), alias).unwrap();
        let listener = listen().await;
        let host = HostProfile {
            alias: alias.into(),
            address: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            username: USER.into(),
            ssh_auth: SshAuth::PrivateKey,
            private_key_path: client.path.to_str().unwrap().into(),
            host_fingerprint: Some(key.public_key().fingerprint(HashAlg::Sha256).to_string()),
            ..HostProfile::default()
        };
        let config = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        let disconnect = CancellationToken::new();
        let token = disconnect.clone();
        let auths = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&auths);
        let key = client.key.clone();
        let accept = tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = listener.accept() => {
                        let (stream, _) = incoming.unwrap();
                        let handler = Forwarder {
                            key: key.clone(), destination,
                            auths: Arc::clone(&count), workers: JoinSet::new(),
                        };
                        let config = Arc::clone(&config);
                        let token = token.clone();
                        sessions.spawn(async move {
                            let session = server::run_stream(config, stream, handler).await.unwrap();
                            let handle = session.handle();
                            tokio::select! {
                                _ = token.cancelled() => {
                                    let _ = handle.disconnect(Disconnect::ByApplication, "test disconnect".into(), "".into()).await;
                                }
                                _ = session => {}
                            }
                        });
                    }
                    result = sessions.join_next(), if !sessions.is_empty() => result.unwrap().unwrap(),
                }
            }
        });
        Self {
            host,
            auths,
            disconnect,
            accept,
        }
    }
}

impl Drop for TestSsh {
    fn drop(&mut self) {
        self.disconnect.cancel();
        self.accept.abort();
    }
}

fn test_on_runtime(test: impl Future<Output = ()>) {
    ssh::runtime().block_on(async { timeout(DEADLINE, test).await.unwrap() });
}

async fn listen() -> TcpListener {
    TcpListener::bind((DEFAULT_LOOPBACK, 0)).await.unwrap()
}

fn spec(remote_port: u16) -> TunnelSpec {
    TunnelSpec {
        remote_port,
        ..TunnelSpec::default()
    }
}

fn limits() -> OperationLimits {
    OperationLimits {
        connect_timeout: Some(Duration::from_secs(4)),
        command_timeout: Some(Duration::from_millis(50)),
        retain_sessions: true,
        ..Default::default()
    }
}

async fn start(
    manager: &TunnelManager,
    host: &HostProfile,
    chain: &[HostProfile],
    spec: TunnelSpec,
) -> TunnelSnapshot {
    manager
        .start(host, chain, spec, limits(), &CancellationToken::new())
        .await
        .unwrap()
}

async fn wait_for(
    manager: &TunnelManager,
    id: Uuid,
    condition: impl Fn(&TunnelSnapshot) -> bool,
) -> TunnelSnapshot {
    loop {
        if let Some(snapshot) = manager
            .list()
            .into_iter()
            .find(|tunnel| tunnel.id == id && condition(tunnel))
        {
            return snapshot;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

#[test]
fn http_and_multimegabyte_payload_cross_a_pinned_jump_chain_with_live_counters() {
    test_on_runtime(async {
        let key = KeyFile::new();
        let remote = listen().await;
        let port = remote.local_addr().unwrap().port();
        let target = TestSsh::new("target", &key, port, 43).await;
        let jump = TestSsh::new("jump", &key, target.host.port, 44).await;
        let host = HostProfile {
            jump_host: Some(jump.host.id),
            ..target.host.clone()
        };
        let manager = TunnelManager::default();
        let tunnel = start(
            &manager,
            &host,
            &[jump.host.clone(), host.clone()],
            spec(port),
        )
        .await;
        assert!(tunnel.local_addr.ip().is_loopback());
        assert_ne!(tunnel.local_addr.port(), 0);
        assert_eq!(tunnel.verified_host_keys.len(), 2);
        assert_eq!(tunnel.verified_host_keys[0].host_id, jump.host.id);
        assert_eq!(tunnel.verified_host_keys[1].host_id, target.host.id);
        // The tunnel transport outlives the operation's command timeout.
        sleep(Duration::from_millis(100)).await;
        let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let body: Vec<_> = (0..(3 * 1024 * 1024))
            .map(|byte| (byte % 251) as u8)
            .collect();
        let mut expected =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        expected.extend_from_slice(&body);
        let mut client = TcpStream::connect(tunnel.local_addr).await.unwrap();
        client.write_all(request).await.unwrap();
        client.shutdown().await.unwrap();
        let (mut upstream, _) = remote.accept().await.unwrap();
        let mut received = vec![0; request.len()];
        upstream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        let live = wait_for(&manager, tunnel.id, |item| {
            item.bytes_tx == request.len() as u64
        })
        .await;
        assert_eq!(live.active_connections, 1);
        let ((), response) = tokio::join!(
            async {
                upstream.write_all(&expected).await.unwrap();
                upstream.shutdown().await.unwrap();
            },
            async {
                let mut response = Vec::new();
                client.read_to_end(&mut response).await.unwrap();
                response
            },
        );
        assert!(response == expected, "HTTP response or body differed");
        let stats = wait_for(&manager, tunnel.id, |item| item.active_connections == 0).await;
        assert_eq!(stats.total_connections, 1);
        assert_eq!(stats.bytes_tx, request.len() as u64);
        assert_eq!(stats.bytes_rx, expected.len() as u64);
        assert_eq!(manager.stop(tunnel.id), Some(true));
        assert_eq!(manager.stop(tunnel.id), Some(false));
        wait_for(&manager, tunnel.id, |item| {
            matches!(item.state, TunnelState::Stopped)
        })
        .await;
    });
}

#[test]
fn refused_destination_recovers_and_four_forwarded_connections_run_together() {
    test_on_runtime(async {
        let key = KeyFile::new();
        let remote = listen().await;
        let address = remote.local_addr().unwrap();
        drop(remote);
        let ssh = TestSsh::new("resilience", &key, address.port(), 45).await;
        let manager = TunnelManager::default();
        let tunnel = start(&manager, &ssh.host, &[], spec(address.port())).await;
        let mut refused = TcpStream::connect(tunnel.local_addr).await.unwrap();
        let result = refused.read(&mut [0]).await;
        assert!(matches!(result, Ok(0) | Err(_)));
        assert!(matches!(manager.list()[0].state, TunnelState::Running));
        assert_eq!(manager.list()[0].total_connections, 0);
        let listener = TcpListener::bind(address).await.unwrap();
        let barrier = Arc::new(Barrier::new(5));
        let mut clients = JoinSet::new();
        let mut remotes = JoinSet::new();
        for byte in 0..4 {
            let addr = tunnel.local_addr;
            clients.spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.write_u8(byte).await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), byte);
                client.shutdown().await.unwrap();
            });
        }
        for _ in 0..4 {
            let (mut remote, _) = listener.accept().await.unwrap();
            let barrier = Arc::clone(&barrier);
            remotes.spawn(async move {
                let byte = remote.read_u8().await.unwrap();
                barrier.wait().await;
                remote.write_u8(byte).await.unwrap();
                remote.shutdown().await.unwrap();
            });
        }
        let live = wait_for(&manager, tunnel.id, |item| item.active_connections == 4).await;
        assert_eq!(live.total_connections, 4);
        barrier.wait().await;
        while let Some(done) = clients.join_next().await {
            done.unwrap();
        }
        while let Some(done) = remotes.join_next().await {
            done.unwrap();
        }
        let complete = wait_for(&manager, tunnel.id, |item| item.active_connections == 0).await;
        assert_eq!((complete.bytes_tx, complete.bytes_rx), (4, 4));
        assert_eq!(manager.stop_all(), 1);
        wait_for(&manager, tunnel.id, |item| {
            matches!(item.state, TunnelState::Stopped)
        })
        .await;
    });
}

#[test]
fn per_call_tunnels_are_independent_and_release_their_listeners_on_stop_and_disconnect() {
    test_on_runtime(async {
        let key = KeyFile::new();
        let ssh = TestSsh::new("lifetime", &key, 1, 46).await;
        let manager = TunnelManager::default();
        let first = start(&manager, &ssh.host, &[], spec(1)).await;
        let second = start(&manager, &ssh.host, &[], spec(1)).await;
        assert_eq!(ssh.auths.load(SeqCst), 2);
        assert_eq!(manager.stop(first.id), Some(true));
        wait_for(&manager, first.id, |item| {
            matches!(item.state, TunnelState::Stopped)
        })
        .await;
        assert!(TcpStream::connect(first.local_addr).await.is_err());
        assert!(TcpListener::bind(first.local_addr).await.is_ok());
        assert!(matches!(manager.list()[1].state, TunnelState::Running));
        let third = start(&manager, &ssh.host, &[], spec(1)).await;
        assert_eq!(ssh.auths.load(SeqCst), 3);
        ssh.disconnect.cancel();
        for tunnel in [second, third] {
            wait_for(&manager, tunnel.id, |item| {
                matches!(
                    item.state,
                    TunnelState::Failed {
                        code: "TUNNEL_DISCONNECTED",
                        ..
                    }
                )
            })
            .await;
            assert!(TcpListener::bind(tunnel.local_addr).await.is_ok());
        }
    });
}

#[test]
fn occupied_ports_fail_before_authentication_and_cancelled_starts_release_the_listener() {
    test_on_runtime(async {
        let key = KeyFile::new();
        let ssh = TestSsh::new("unreached", &key, 1, 47).await;
        let occupied = listen().await;
        let addr = occupied.local_addr().unwrap();
        let manager = Arc::new(TunnelManager::default());
        let spec = TunnelSpec {
            local_port: addr.port(),
            ..spec(1)
        };
        let failure = manager
            .start(
                &ssh.host,
                &[],
                spec.clone(),
                limits(),
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(failure.code, "TUNNEL_BIND_FAILED");
        assert_eq!(ssh.auths.load(SeqCst), 0);
        drop(occupied);
        let silent = listen().await;
        let host = HostProfile {
            port: silent.local_addr().unwrap().port(),
            ..ssh.host.clone()
        };
        let id = host.id;
        let pending = {
            let manager = Arc::clone(&manager);
            tokio::spawn(async move {
                manager
                    .start(&host, &[], spec, limits(), &CancellationToken::new())
                    .await
            })
        };
        let (_held, _) = silent.accept().await.unwrap();
        assert!(TcpListener::bind(addr).await.is_err());
        assert_eq!(manager.stop_for_host(id), 1);
        assert_eq!(pending.await.unwrap().unwrap_err().code, "CANCELLED");
        assert!(TcpListener::bind(addr).await.is_ok());
        assert!(manager.list().is_empty());
    });
}

#[test]
fn validation_rejects_non_loopback_binds_invalid_destinations_and_telnet() {
    for local_bind in ["0.0.0.0", "192.168.1.10", "127.0.0.2", "::", "localhost"] {
        let spec = TunnelSpec {
            local_bind: local_bind.into(),
            ..spec(1)
        };
        assert_eq!(spec.validate().unwrap_err().code, "TUNNEL_INVALID_SPEC");
    }
    assert_eq!(spec(0).validate().unwrap_err().code, "TUNNEL_INVALID_SPEC");
    for remote_host in ["", "two words", "host\n", &"a".repeat(256)] {
        let spec = TunnelSpec {
            remote_host: remote_host.into(),
            ..spec(1)
        };
        assert_eq!(spec.validate().unwrap_err().code, "TUNNEL_INVALID_SPEC");
    }
    let ipv6 = TunnelSpec {
        local_bind: "::1".into(),
        remote_host: " localhost ".into(),
        ..spec(65535)
    };
    let (local, remote) = ipv6.validate().unwrap();
    assert_eq!(url_hint(local), "http://[::1]:0");
    assert_eq!(remote, "localhost");
    test_on_runtime(async {
        let telnet = HostProfile {
            protocol: Protocol::Telnet,
            ..Default::default()
        };
        let failure = TunnelManager::default()
            .start(&telnet, &[], spec(1), limits(), &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(failure.code, "UNSUPPORTED_PROTOCOL");
    });
}

#[test]
fn reservations_bound_unfinished_connections_and_recover_on_drop() {
    let manager = TunnelManager::default();
    let reservations: Vec<_> = (0..MAX_TUNNELS)
        .map(|_| {
            manager
                .reserve(vec![Uuid::nil()], vec!["h".into()])
                .unwrap()
        })
        .collect();
    assert!(
        matches!(manager.reserve(vec![Uuid::nil()], vec!["h".into()]), Err(error) if error.code == "TUNNEL_LIMIT")
    );
    drop(reservations);
    assert!(manager.reserve(vec![Uuid::nil()], vec!["h".into()]).is_ok());

    // Binding a tunnel through jump host J registers J on the
    // reservation before approval/connect so disconnecting J stops it.
    test_on_runtime(async {
        let jump = HostProfile {
            id: Uuid::new_v4(),
            alias: "jump-j".into(),
            protocol: Protocol::Ssh,
            ..Default::default()
        };
        let target = HostProfile {
            id: Uuid::new_v4(),
            alias: "target-t".into(),
            protocol: Protocol::Ssh,
            jump_host: Some(jump.id),
            ..Default::default()
        };
        let hosts = vec![jump.clone(), target.clone()];
        let manager = TunnelManager::default();
        let bound = manager.bind(&target, &hosts, spec(22)).await.unwrap();
        assert_eq!(manager.stop_for_host(jump.id), 1);
        assert!(bound.reservation.entry.cancel.is_cancelled());
        drop(bound);
    });
}
