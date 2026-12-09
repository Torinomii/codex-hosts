use super::*;
use crate::model::SshAuth;
use russh::ChannelId;
use russh::keys::ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, private::Ed25519Keypair};
use russh::server::{self, Session};
use russh::{Channel, ChannelStream};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

const PREFIX: &[u8] = b"/home";

#[derive(Default)]
struct Behavior {
    deny_subsystem: bool,
    short_read: Option<usize>,
    omit_size: bool,
    reorder_reads: bool,
    oversized_version: bool,
    read_delay: Duration,
    forward_to: Option<u16>,
    posix_rename: bool,
    reject_write: bool,
    write_delay: Duration,
    inject_rename_collision: bool,
    unsafe_entry: Option<&'static [u8]>,
    report_unknown_type: bool,
}

enum Entry {
    Directory,
    Symlink(Vec<u8>),
    File { bytes: Vec<u8>, permissions: u32 },
}

struct Remote {
    entries: Mutex<HashMap<Vec<u8>, Entry>>,
    opened: AtomicUsize,
    forwarded: AtomicUsize,
    subsystems: AtomicUsize,
    extended_renames: AtomicUsize,
    removes: AtomicUsize,
    behavior: Behavior,
}

impl Remote {
    fn new(behavior: Behavior) -> Self {
        let entries = HashMap::from([
            (b"/".to_vec(), Entry::Directory),
            (PREFIX.to_vec(), Entry::Directory),
        ]);
        Self {
            entries: Mutex::new(entries),
            opened: AtomicUsize::new(0),
            forwarded: AtomicUsize::new(0),
            subsystems: AtomicUsize::new(0),
            extended_renames: AtomicUsize::new(0),
            removes: AtomicUsize::new(0),
            behavior,
        }
    }

    fn insert(&self, path: &[u8], bytes: Vec<u8>) {
        self.entries.lock().unwrap().insert(
            path.to_vec(),
            Entry::File {
                bytes,
                permissions: 0o644,
            },
        );
    }

    fn check(&self, path: &[u8], bytes: &[u8], mode: u32) {
        let entries = self.entries.lock().unwrap();
        let Entry::File {
            bytes: actual,
            permissions,
        } = &entries[path]
        else {
            panic!("expected a remote file");
        };
        assert!(actual == bytes, "remote bytes differ");
        assert_eq!(*permissions, mode);
    }
}

struct Handler {
    authorized_key: PublicKey,
    remote: Arc<Remote>,
    channels: HashMap<ChannelId, Channel<server::Msg>>,
    workers: JoinSet<()>,
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        Ok(
            if user == "sftp-test" && key.key_data() == self.authorized_key.key_data() {
                server::Auth::Accept
            } else {
                server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            },
        )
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

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let channel = self.channels.remove(&id).unwrap();
        if name != "sftp" || self.remote.behavior.deny_subsystem {
            session.channel_failure(id)?;
        } else {
            session.channel_success(id)?;
            let remote = Arc::clone(&self.remote);
            self.workers.spawn(async move {
                serve_sftp(channel.into_stream(), &remote).await;
            });
        }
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
        if host != "127.0.0.1" || self.remote.behavior.forward_to.map(u32::from) != Some(port) {
            return Ok(());
        }
        let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port as u16)).await else {
            return Ok(());
        };
        self.remote.forwarded.fetch_add(1, Ordering::Relaxed);
        reply.accept().await;
        self.workers.spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut tcp).await;
        });
        Ok(())
    }
}

async fn serve_sftp(mut stream: ChannelStream<server::Msg>, remote: &Remote) {
    let Ok(init) = read_packet(&mut stream).await else {
        return;
    };
    assert_eq!(init, [INIT, 0, 0, 0, 3]);
    if remote.behavior.oversized_version {
        let _ = stream.write_u32(MAX_PACKET_SIZE as u32 + 1).await;
        return;
    }
    remote.subsystems.fetch_add(1, Ordering::Relaxed);
    let mut version = 3u32.to_be_bytes().to_vec();
    if remote.behavior.posix_rename {
        push_string(&mut version, POSIX_RENAME).unwrap();
        push_string(&mut version, b"1").unwrap();
    }
    if write_packet(&mut stream, VERSION, &version).await.is_err() {
        return;
    }
    let mut opened = None;
    let mut dir_sent = false;
    let mut initial_reads = Vec::new();
    let mut reorder = remote.behavior.reorder_reads;
    while let Ok(packet) = read_packet(&mut stream).await {
        let (kind, id, fields) = reply_fields(&packet).unwrap();
        let (response, payload) = respond(remote, &mut opened, &mut dir_sent, kind, id, fields);
        if kind == WRITE && !remote.behavior.write_delay.is_zero() {
            tokio::time::sleep(remote.behavior.write_delay).await;
        }
        if kind == READ {
            tokio::time::sleep(remote.behavior.read_delay).await;
            if reorder {
                initial_reads.push((response, payload));
                if initial_reads.len() == WINDOW {
                    reorder = false;
                    for (response, payload) in initial_reads.drain(..).rev() {
                        if write_packet(&mut stream, response, &payload).await.is_err() {
                            return;
                        }
                    }
                }
                continue;
            }
        }
        if write_packet(&mut stream, response, &payload).await.is_err() {
            return;
        }
    }
}

fn respond(
    remote: &Remote,
    opened: &mut Option<Vec<u8>>,
    dir_sent: &mut bool,
    kind: u8,
    id: u32,
    mut fields: Fields<'_>,
) -> (u8, Vec<u8>) {
    let mut reply = id.to_be_bytes().to_vec();
    let mut entries = remote.entries.lock().unwrap();
    let path = fields.string().unwrap();
    let path = if path == b"." && kind != REALPATH {
        PREFIX
    } else {
        path
    };
    let parent = |path: &[u8]| {
        path.iter().rposition(|byte| *byte == b'/').map_or_else(
            || PREFIX.to_vec(),
            |position| path[..position.max(1)].to_vec(),
        )
    };
    let handle = |path| assert_eq!(path, b"handle");
    let reply_kind = match kind {
        REALPATH => {
            assert_eq!(path, b".");
            reply.extend_from_slice(&1u32.to_be_bytes());
            push_string(&mut reply, PREFIX).unwrap();
            push_string(&mut reply, PREFIX).unwrap();
            reply.extend_from_slice(&0u32.to_be_bytes());
            NAME
        }
        OPEN => {
            remote.opened.fetch_add(1, Ordering::Relaxed);
            let flags = fields.u32().unwrap();
            let mode = parse_attrs(&mut fields).unwrap().permissions;
            if !entries.contains_key(path) {
                if flags & FXF_CREAT == 0 || !entries.contains_key(&parent(path)) {
                    return status_reply(reply, FX_NO_SUCH_FILE);
                }
                entries.insert(
                    path.to_vec(),
                    Entry::File {
                        bytes: Vec::new(),
                        permissions: mode.unwrap_or(0o644),
                    },
                );
            } else if flags & FXF_EXCL != 0 {
                return status_reply(reply, FX_FAILURE);
            } else if flags & FXF_TRUNC != 0 {
                let Entry::File { bytes, .. } = entries.get_mut(path).unwrap() else {
                    return status_reply(reply, FX_FAILURE);
                };
                bytes.clear();
            }
            *opened = Some(path.to_vec());
            push_string(&mut reply, b"handle").unwrap();
            HANDLE
        }
        CLOSE => {
            handle(path);
            assert!(opened.take().is_some());
            return status_reply(reply, FX_OK);
        }
        MKDIR => {
            parse_attrs(&mut fields).unwrap();
            let code = if entries.contains_key(path) {
                FX_FAILURE
            } else if entries.contains_key(&parent(path)) {
                entries.insert(path.to_vec(), Entry::Directory);
                FX_OK
            } else {
                FX_NO_SUCH_FILE
            };
            return status_reply(reply, code);
        }
        FSTAT | STAT | LSTAT => {
            let name = if kind == FSTAT {
                handle(path);
                opened.as_deref().unwrap()
            } else {
                path
            };
            let name = match entries.get(name) {
                Some(Entry::Symlink(to)) if kind == STAT => to,
                _ => name,
            };
            let (length, mode) = match entries.get(name) {
                Some(Entry::File { bytes, permissions }) => {
                    (bytes.len() as u64, 0o100000 | permissions)
                }
                Some(Entry::Directory) => (0, DIRECTORY | 0o755),
                Some(Entry::Symlink(to)) => (to.len() as u64, SYMLINK | 0o777),
                None => return status_reply(reply, FX_NO_SUCH_FILE),
            };
            let include_size = !remote.behavior.omit_size;
            let flags = ATTR_PERMISSIONS
                | ATTR_UID_GID
                | ATTR_TIMES
                | if include_size { ATTR_SIZE } else { 0 };
            reply.extend_from_slice(&flags.to_be_bytes());
            if include_size {
                reply.extend_from_slice(&length.to_be_bytes());
            }
            reply.extend_from_slice(&42u32.to_be_bytes());
            reply.extend_from_slice(&43u32.to_be_bytes());
            reply.extend_from_slice(&mode.to_be_bytes());
            reply.extend_from_slice(&100u32.to_be_bytes());
            reply.extend_from_slice(&200u32.to_be_bytes());
            ATTRS
        }
        READ | WRITE | FSETSTAT => {
            handle(path);
            let Entry::File { bytes, permissions } =
                entries.get_mut(opened.as_ref().unwrap()).unwrap()
            else {
                return status_reply(reply, FX_FAILURE);
            };
            if kind == FSETSTAT {
                *permissions = parse_attrs(&mut fields).unwrap().permissions.unwrap();
                return status_reply(reply, FX_OK);
            }
            let offset = fields.u64().unwrap() as usize;
            if kind == WRITE {
                if remote.behavior.reject_write {
                    return status_reply(reply, FX_PERMISSION_DENIED);
                }
                let data = fields.string().unwrap();
                assert!(data.len() <= CHUNK_SIZE);
                if offset + data.len() > bytes.len() {
                    bytes.resize(offset + data.len(), 0);
                }
                bytes[offset..offset + data.len()].copy_from_slice(data);
                return status_reply(reply, FX_OK);
            }
            let length = fields.u32().unwrap() as usize;
            assert!(length <= CHUNK_SIZE);
            if offset >= bytes.len() {
                return status_reply(reply, FX_EOF);
            }
            let size = length
                .min(remote.behavior.short_read.unwrap_or(length))
                .min(bytes.len() - offset);
            push_string(&mut reply, &bytes[offset..offset + size]).unwrap();
            DATA
        }
        SETSTAT => {
            let Some(Entry::File { permissions, .. }) = entries.get_mut(path) else {
                return status_reply(reply, FX_NO_SUCH_FILE);
            };
            *permissions = parse_attrs(&mut fields).unwrap().permissions.unwrap();
            return status_reply(reply, FX_OK);
        }
        RENAME | EXTENDED => {
            let from = if kind == EXTENDED {
                assert_eq!(path, POSIX_RENAME);
                remote.extended_renames.fetch_add(1, Ordering::Relaxed);
                fields.string().unwrap()
            } else {
                path
            };
            let to = fields.string().unwrap();
            if remote.behavior.inject_rename_collision && !entries.contains_key(to) {
                entries.insert(
                    to.to_vec(),
                    Entry::File {
                        bytes: b"racer".to_vec(),
                        permissions: 0o644,
                    },
                );
            }
            let exists = entries.get(to);
            if matches!(exists, Some(Entry::Directory)) || (kind == RENAME && exists.is_some()) {
                return status_reply(reply, FX_FAILURE);
            }
            let Some(entry) = entries.remove(from) else {
                return status_reply(reply, FX_NO_SUCH_FILE);
            };
            entries.insert(to.to_vec(), entry);
            return status_reply(reply, FX_OK);
        }
        REMOVE => {
            remote.removes.fetch_add(1, Ordering::Relaxed);
            if matches!(entries.get(path), Some(Entry::Directory)) {
                return status_reply(reply, FX_FAILURE);
            }
            return status_reply(
                reply,
                if entries.remove(path).is_some() {
                    FX_OK
                } else {
                    FX_NO_SUCH_FILE
                },
            );
        }
        OPENDIR => {
            if !matches!(entries.get(path), Some(Entry::Directory)) {
                return status_reply(reply, FX_NO_SUCH_FILE);
            }
            *opened = Some(path.to_vec());
            *dir_sent = false;
            push_string(&mut reply, b"handle").unwrap();
            HANDLE
        }
        READDIR => {
            handle(path);
            if *dir_sent {
                return status_reply(reply, FX_EOF);
            }
            *dir_sent = true;
            let dir = opened.as_ref().unwrap().as_slice();
            let mut children = Vec::new();
            children.extend([
                (b".".as_slice(), DIRECTORY, 0),
                (b"..".as_slice(), DIRECTORY, 0),
            ]);
            for (name, entry) in &*entries {
                if name.as_slice() == dir || parent(name) != dir {
                    continue;
                }
                let (kind, size) = match entry {
                    Entry::Directory => (DIRECTORY, 0),
                    Entry::Symlink(to) => (SYMLINK, to.len()),
                    Entry::File { bytes, permissions } => (REGULAR | permissions, bytes.len()),
                };
                children.push((
                    name.rsplit(|byte| *byte == b'/').next().unwrap(),
                    kind,
                    size,
                ));
            }
            if let Some(name) = remote.behavior.unsafe_entry {
                children.push((name, REGULAR, 0));
            }
            reply.extend_from_slice(&(children.len() as u32).to_be_bytes());
            for (name, mode, size) in children {
                push_string(&mut reply, name).unwrap();
                push_string(&mut reply, b"not shown").unwrap();
                let mut flags = ATTR_SIZE;
                if !remote.behavior.report_unknown_type {
                    flags |= ATTR_PERMISSIONS;
                }
                reply.extend_from_slice(&flags.to_be_bytes());
                reply.extend_from_slice(&(size as u64).to_be_bytes());
                if flags & ATTR_PERMISSIONS != 0 {
                    reply.extend_from_slice(&mode.to_be_bytes());
                }
            }
            NAME
        }
        _ => panic!("unexpected request type {kind}"),
    };
    fields.finish().unwrap();
    (reply_kind, reply)
}

fn status_reply(mut payload: Vec<u8>, code: u32) -> (u8, Vec<u8>) {
    payload.extend_from_slice(&code.to_be_bytes());
    push_string(&mut payload, b"fixture status").unwrap();
    push_string(&mut payload, b"").unwrap();
    (STATUS, payload)
}

struct Fixture {
    profile: HostProfile,
    remote: Arc<Remote>,
    server: JoinHandle<()>,
}

impl Fixture {
    async fn start(workspace: &Workspace, alias: &str, behavior: Behavior) -> Self {
        let key =
            PrivateKey::new(Ed25519Keypair::from_seed(&[11; 32]).into(), "sftp server").unwrap();
        let config = Arc::new(server::Config {
            keys: vec![key.clone()],
            auth_rejection_time: Duration::ZERO,
            ..Default::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let profile = HostProfile {
            alias: alias.into(),
            address: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            username: "sftp-test".into(),
            ssh_auth: SshAuth::PrivateKey,
            private_key_path: workspace.path("key").to_str().unwrap().into(),
            host_fingerprint: Some(key.public_key().fingerprint(HashAlg::Sha256).to_string()),
            ..Default::default()
        };
        let remote = Arc::new(Remote::new(behavior));
        let shared = Arc::clone(&remote);
        let authorized_key = workspace.key.public_key().clone();
        let server = tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (tcp, _) = accepted.unwrap();
                        let handler = Handler { authorized_key: authorized_key.clone(), remote: Arc::clone(&shared), channels: HashMap::new(), workers: JoinSet::new() };
                        let config = Arc::clone(&config);
                        sessions.spawn(async move {
                            if let Ok(session) = server::run_stream(config, tcp, handler).await {
                                let _ = session.await;
                            }
                        });
                    }
                    completed = sessions.join_next(), if !sessions.is_empty() => {
                        completed.unwrap().unwrap();
                    }
                }
            }
        });
        Self {
            profile,
            remote,
            server,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Workspace {
    root: PathBuf,
    key: PrivateKey,
}

impl Workspace {
    fn new() -> Self {
        let root =
            std::env::temp_dir().join(format!("codex-hosts-sftp-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let key = PrivateKey::new(
            Ed25519Keypair::from_seed(&[17; 32]).into(),
            "sftp test client",
        )
        .unwrap();
        key.write_openssh_file(root.join("key"), LineEnding::LF)
            .unwrap();
        Self { root, key }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn request(&self, direction: Direction, local: &str, remote: &str) -> TransferRequest {
        TransferRequest {
            direction,
            local_path: self.path(local),
            remote_path: remote.into(),
            overwrite: false,
            create_parents: false,
            mode: None,
            atomic: None,
            resume: false,
        }
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn streaming_test(test: impl AsyncFnOnce()) {
    let _credentials = crate::credentials::test_lock();
    ssh::runtime().block_on(test());
}

async fn run(
    fixture: &Fixture,
    request: TransferRequest,
) -> Result<FileTransferResult, RemoteFailure> {
    request
        .prepare(&fixture.profile)
        .await?
        .run(
            &fixture.profile,
            &[],
            test_limits(),
            &CancellationToken::new(),
            None,
        )
        .await
}

fn test_limits() -> OperationLimits {
    OperationLimits {
        total_timeout: Some(Duration::from_secs(45)),
        connect_timeout: Some(Duration::from_secs(5)),
        ..Default::default()
    }
}

fn binary_data(size: usize) -> Vec<u8> {
    let mut seed = 0x1234_5678u32;
    (0..size)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect()
}

fn verify(result: &FileTransferResult, data: &[u8]) {
    use std::fmt::Write as _;
    let sha = Sha256::digest(data)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        });
    assert_eq!(result.bytes_transferred, data.len() as u64);
    assert_eq!(result.sha256, sha);
    assert_eq!(result.status, "ok");
    assert_eq!(result.protocol, "sftp");
    assert_eq!(result.schema_version, 1);
}

#[test]
fn streams_sixteen_mib_of_binary_in_both_directions() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(&workspace, "large", Behavior::default()).await;
        let data = binary_data(16 * 1024 * 1024);
        fs::write(workspace.path("input"), &data).unwrap();
        let upload = workspace.request(Direction::Upload, "input", "~/binary");
        let result = run(&fixture, upload).await.unwrap();
        verify(&result, &data);
        assert_eq!(result.remote_path, "~/binary");
        fixture.remote.check(b"/home/binary", &data, 0o644);
        let download = workspace.request(Direction::Download, "output", "/home/binary");
        verify(&run(&fixture, download).await.unwrap(), &data);
        assert!(fs::read(workspace.path("output")).unwrap() == data);
    });
}

#[test]
fn short_out_of_order_reads_reassemble_an_unknown_size_without_gaps() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(
            &workspace,
            "short",
            Behavior {
                short_read: Some(13 * 1024),
                reorder_reads: true,
                omit_size: true,
                ..Behavior::default()
            },
        )
        .await;
        let data = binary_data(2 * 1024 * 1024 + 123);
        fixture.remote.insert(b"/home/short", data.clone());
        let download = workspace.request(Direction::Download, "output", "~/short");
        verify(&run(&fixture, download).await.unwrap(), &data);
        assert!(fs::read(workspace.path("output")).unwrap() == data);
    });
}

#[test]
fn empty_files_overwrite_policy_modes_and_parent_creation_work() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(&workspace, "options", Behavior::default()).await;
        fs::write(workspace.path("input"), []).unwrap();
        let upload = || workspace.request(Direction::Upload, "input", "~/first/second/empty");
        assert_eq!(
            run(&fixture, upload()).await.err().unwrap().code,
            "SFTP_NOT_FOUND"
        );
        let mut create = upload();
        create.create_parents = true;
        create.mode = Some(0o640);
        verify(&run(&fixture, create).await.unwrap(), &[]);
        fixture
            .remote
            .check(b"/home/first/second/empty", &[], 0o640);
        assert_eq!(
            run(&fixture, upload()).await.err().unwrap().code,
            "SFTP_ALREADY_EXISTS"
        );
        fixture.remote.insert(b"/home/first/second/empty", vec![55]);
        let mut replace = upload();
        replace.overwrite = true;
        replace.mode = Some(0o600);
        verify(&run(&fixture, replace).await.unwrap(), &[]);
        fixture
            .remote
            .check(b"/home/first/second/empty", &[], 0o600);

        let download = || {
            workspace.request(
                Direction::Download,
                "local/nested/output",
                "~/first/second/empty",
            )
        };
        assert_eq!(
            run(&fixture, download()).await.err().unwrap().code,
            "LOCAL_FILE_ERROR"
        );
        let mut create = download();
        create.create_parents = true;
        let result = run(&fixture, create).await.unwrap();
        verify(&result, &[]);
        assert_eq!(
            result.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let opened = fixture.remote.opened.load(Ordering::Relaxed);
        assert_eq!(
            run(&fixture, download()).await.err().unwrap().code,
            "SFTP_ALREADY_EXISTS"
        );
        assert_eq!(fixture.remote.opened.load(Ordering::Relaxed), opened);
        fs::write(workspace.path("local/nested/output"), b"old").unwrap();
        let mut replace = download();
        replace.overwrite = true;
        verify(&run(&fixture, replace).await.unwrap(), &[]);
        assert!(
            fs::read(workspace.path("local/nested/output"))
                .unwrap()
                .is_empty()
        );
        let directory = workspace.request(Direction::Download, "directory", "~");
        assert_eq!(
            run(&fixture, directory).await.err().unwrap().code,
            "SFTP_IS_DIRECTORY"
        );
    });
}

fn assert_no_parts(workspace: &Workspace) {
    assert!(fs::read_dir(&workspace.root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".codex-hosts-part-")
    }));
}

#[test]
fn cancellation_after_receiving_bytes_removes_the_part_and_preserves_the_destination() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(
            &workspace,
            "cancel",
            Behavior {
                read_delay: Duration::from_millis(4),
                ..Behavior::default()
            },
        )
        .await;
        fixture
            .remote
            .insert(b"/home/source", binary_data(4 * 1024 * 1024));
        fs::write(workspace.path("output"), b"old").unwrap();
        let mut download = workspace.request(Direction::Download, "output", "~/source");
        download.overwrite = true;
        let cancellation = CancellationToken::new();
        let cancel = cancellation.clone();
        let callback: ProgressCallback = Arc::new(move |progress| {
            if progress.bytes_transferred > 0 {
                assert!(progress.bytes_transferred < progress.total_bytes.unwrap());
                cancel.cancel();
            }
        });
        let result = download
            .prepare(&fixture.profile)
            .await
            .unwrap()
            .run(
                &fixture.profile,
                &[],
                test_limits(),
                &cancellation,
                Some(callback),
            )
            .await;
        assert_eq!(result.err().unwrap().code, "CANCELLED");
        assert_eq!(fs::read(workspace.path("output")).unwrap(), b"old");
        // A blocking local write already in flight owns the drop guard until it returns.
        let until = Instant::now() + Duration::from_secs(2);
        while fs::read_dir(&workspace.root).unwrap().count() > 2 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_no_parts(&workspace);
    });
}

#[test]
fn download_does_not_replace_a_destination_created_after_preflight() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(&workspace, "race", Behavior::default()).await;
        fixture.remote.insert(b"/home/source", b"remote".to_vec());
        let download = workspace.request(Direction::Download, "output", "~/source");
        let prepared = download.prepare(&fixture.profile).await.unwrap();
        fs::write(workspace.path("output"), b"concurrent").unwrap();
        let result = prepared
            .run(
                &fixture.profile,
                &[],
                test_limits(),
                &CancellationToken::new(),
                None,
            )
            .await;
        assert_eq!(result.err().unwrap().code, "SFTP_ALREADY_EXISTS");
        assert_eq!(fs::read(workspace.path("output")).unwrap(), b"concurrent");
        assert_no_parts(&workspace);
    });
}

#[test]
fn subsystem_refusal_and_oversized_packets_have_distinct_errors() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let disabled = Fixture::start(
            &workspace,
            "disabled",
            Behavior {
                deny_subsystem: true,
                ..Behavior::default()
            },
        )
        .await;
        let oversized = Fixture::start(
            &workspace,
            "oversized",
            Behavior {
                oversized_version: true,
                ..Behavior::default()
            },
        )
        .await;
        for (fixture, code) in [(&disabled, "SFTP_UNAVAILABLE"), (&oversized, "SFTP_FAILED")] {
            let download = workspace.request(Direction::Download, "output", "~/source");
            assert_eq!(run(fixture, download).await.err().unwrap().code, code);
        }
        assert_no_parts(&workspace);
    });
}

#[test]
fn the_explicit_deadline_cancels_the_transfer_without_publishing_a_file() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(
            &workspace,
            "deadline",
            Behavior {
                read_delay: Duration::from_secs(10),
                ..Behavior::default()
            },
        )
        .await;
        fixture.remote.insert(b"/home/source", b"remote".to_vec());
        let download = workspace.request(Direction::Download, "output", "~/source");
        let mut limits = test_limits();
        limits.total_timeout = Some(Duration::from_millis(700));
        let result = download
            .prepare(&fixture.profile)
            .await
            .unwrap()
            .run(
                &fixture.profile,
                &[],
                limits,
                &CancellationToken::new(),
                None,
            )
            .await;
        assert_eq!(result.err().unwrap().code, "SFTP_TIMEOUT");
        assert!(!workspace.path("output").exists());
        assert_no_parts(&workspace);
    });
}

#[tokio::test]
async fn idle_deadline_moves_when_transfer_makes_progress() {
    let (tx, rx) = watch::channel(Instant::now());
    let idle = Duration::from_millis(60);
    let waiter = tokio::spawn(wait_for_stall(rx, idle));
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        tx.send_replace(Instant::now());
        assert!(!waiter.is_finished());
    }
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn upload_and_download_follow_two_pinned_jump_hosts() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let mut target = Fixture::start(&workspace, "target", Behavior::default()).await;
        let mut middle = Fixture::start(
            &workspace,
            "middle",
            Behavior {
                forward_to: Some(target.profile.port),
                ..Behavior::default()
            },
        )
        .await;
        let first = Fixture::start(
            &workspace,
            "first",
            Behavior {
                forward_to: Some(middle.profile.port),
                ..Behavior::default()
            },
        )
        .await;
        middle.profile.jump_host = Some(first.profile.id);
        target.profile.jump_host = Some(middle.profile.id);
        let hosts = [
            first.profile.clone(),
            middle.profile.clone(),
            target.profile.clone(),
        ];
        let data = binary_data(320 * 1024 + 3);
        fs::write(workspace.path("input"), &data).unwrap();
        let limits = OperationLimits {
            retain_sessions: true,
            approved: true,
            ..test_limits()
        };
        for (direction, local) in [
            (Direction::Upload, "input"),
            (Direction::Download, "output"),
        ] {
            let request = workspace.request(direction, local, "~/through-jumps");
            let result = request
                .prepare(&target.profile)
                .await
                .unwrap()
                .run(
                    &target.profile,
                    &hosts,
                    limits,
                    &CancellationToken::new(),
                    None,
                )
                .await
                .unwrap();
            verify(&result, &data);
            assert_eq!(
                result
                    .verified_host_keys
                    .iter()
                    .map(|key| key.alias.as_str())
                    .collect::<Vec<_>>(),
                ["first", "middle", "target"]
            );
        }
        fixture_forwarded_twice(&first);
        fixture_forwarded_twice(&middle);
        assert!(fs::read(workspace.path("output")).unwrap() == data);
    });
}

fn fixture_forwarded_twice(fixture: &Fixture) {
    assert_eq!(fixture.remote.forwarded.load(Ordering::Relaxed), 2);
}

fn assert_no_upload_stages(remote: &Remote) {
    assert!(remote.entries.lock().unwrap().keys().all(|path| {
        !path
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap()
            .starts_with(b".codex-hosts-upload-")
    }));
}

#[test]
fn atomic_overwrite_selects_the_extension_or_remove_and_rename() {
    streaming_test(async || {
        let workspace = Workspace::new();
        fs::write(workspace.path("input"), b"new").unwrap();
        for extension in [true, false] {
            let fixture = Fixture::start(
                &workspace,
                "atomic",
                Behavior {
                    posix_rename: extension,
                    ..Default::default()
                },
            )
            .await;
            fixture.remote.insert(b"/home/target", b"old".to_vec());
            let mut request = workspace.request(Direction::Upload, "input", "~/target");
            request.overwrite = true;
            request.mode = Some(0o600);
            let result = run(&fixture, request).await.unwrap();
            verify(&result, b"new");
            assert_eq!(result.resolved_remote_path, "/home/target");
            fixture.remote.check(b"/home/target", b"new", 0o600);
            assert_eq!(
                fixture.remote.extended_renames.load(Ordering::Relaxed),
                usize::from(extension)
            );
            assert_eq!(
                fixture.remote.removes.load(Ordering::Relaxed),
                usize::from(!extension)
            );
            assert_no_upload_stages(&fixture.remote);
        }
    });
}

#[test]
fn write_failure_and_rename_collision_remove_the_stage_and_preserve_the_destination() {
    streaming_test(async || {
        let workspace = Workspace::new();
        fs::write(workspace.path("input"), binary_data(CHUNK_SIZE * 3)).unwrap();
        for reject in [true, false] {
            let fixture = Fixture::start(
                &workspace,
                "atomic-failure",
                Behavior {
                    reject_write: reject,
                    inject_rename_collision: !reject,
                    ..Default::default()
                },
            )
            .await;
            if reject {
                fixture.remote.insert(b"/home/target", b"old".to_vec());
            }
            let mut request = workspace.request(Direction::Upload, "input", "~/target");
            request.overwrite = reject;
            let error = run(&fixture, request).await.err().unwrap();
            assert_eq!(
                error.code,
                if reject {
                    "SFTP_PERMISSION_DENIED"
                } else {
                    "SFTP_ALREADY_EXISTS"
                }
            );
            assert!(!error.message.contains("fixture status"));
            fixture.remote.check(
                b"/home/target",
                if reject { b"old" } else { b"racer" },
                0o644,
            );
            assert_no_upload_stages(&fixture.remote);
        }
    });
}

#[test]
fn cancel_during_pipelined_atomic_upload_removes_the_stage_on_the_same_channel() {
    streaming_test(async || {
        let workspace = Workspace::new();
        fs::write(
            workspace.path("input"),
            binary_data(CHUNK_SIZE * (WINDOW + 4)),
        )
        .unwrap();
        let fixture = Fixture::start(
            &workspace,
            "cancel-upload",
            Behavior {
                write_delay: Duration::from_millis(5),
                ..Default::default()
            },
        )
        .await;
        fixture.remote.insert(b"/home/target", b"old".to_vec());
        let mut request = workspace.request(Direction::Upload, "input", "~/target");
        request.overwrite = true;
        let cancel = CancellationToken::new();
        let callback: ProgressCallback = {
            let cancel = cancel.clone();
            Arc::new(move |progress| {
                if progress.bytes_transferred > 0 {
                    cancel.cancel();
                }
            })
        };
        let result = request
            .prepare(&fixture.profile)
            .await
            .unwrap()
            .run(
                &fixture.profile,
                &[],
                test_limits(),
                &cancel,
                Some(callback),
            )
            .await;
        assert_eq!(result.err().unwrap().code, "CANCELLED");
        assert_no_upload_stages(&fixture.remote);
        fixture.remote.check(b"/home/target", b"old", 0o644);
        assert_eq!(fixture.remote.subsystems.load(Ordering::Relaxed), 1);
    });
}

fn full_digest(data: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(data)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        })
}

#[test]
fn upload_resume_reuses_the_prefix_hashes_the_whole_file_and_applies_mode() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(
            &workspace,
            "resume-up",
            Behavior {
                short_read: Some(8192),
                ..Default::default()
            },
        )
        .await;
        let data = binary_data(CHUNK_SIZE * 3 + 17);
        let partial = CHUNK_SIZE + 19;
        fs::write(workspace.path("source"), &data).unwrap();
        let resume = || {
            let mut request = workspace.request(Direction::Upload, "source", "~/target");
            request.resume = true;
            request.mode = Some(0o600);
            request
        };
        fixture
            .remote
            .insert(b"/home/target", data[..partial].to_vec());
        let result = run(&fixture, resume()).await.unwrap();
        assert_eq!(result.resumed_from_bytes, partial as u64);
        assert_eq!(result.bytes_transferred, (data.len() - partial) as u64);
        assert_eq!(result.sha256, full_digest(&data));
        fixture.remote.check(b"/home/target", &data, 0o600);
        let mut complete = resume();
        complete.mode = Some(0o640);
        let result = run(&fixture, complete).await.unwrap();
        assert_eq!(result.bytes_transferred, 0);
        assert_eq!(result.resumed_from_bytes, data.len() as u64);
        assert_eq!(result.sha256, full_digest(&data));
        fixture.remote.check(b"/home/target", &data, 0o640);

        for contents in [vec![0; partial], vec![0; data.len() + 1]] {
            fixture.remote.insert(b"/home/target", contents.clone());
            assert_eq!(
                run(&fixture, resume()).await.err().unwrap().code,
                "SFTP_RESUME_MISMATCH"
            );
            fixture.remote.check(b"/home/target", &contents, 0o644);
        }
        fixture
            .remote
            .entries
            .lock()
            .unwrap()
            .remove(b"/home/target".as_slice());
        verify(&run(&fixture, resume()).await.unwrap(), &data);
    });
}

#[test]
fn download_resume_keeps_mismatched_partials_and_publishes_complete_known_or_unknown_sizes() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let data = binary_data(CHUNK_SIZE * 2 + 13);
        let destination = workspace.path("target");
        let part = workspace.path(".target.codex-hosts-part");
        for omit_size in [false, true] {
            let fixture = Fixture::start(
                &workspace,
                "resume-down",
                Behavior {
                    omit_size,
                    short_read: Some(24 * 1024),
                    ..Default::default()
                },
            )
            .await;
            fixture.remote.insert(b"/home/source", data.clone());
            let resume = || {
                let mut request = workspace.request(Direction::Download, "target", "~/source");
                request.resume = true;
                request.overwrite = true;
                request
            };
            fs::write(&destination, b"old").unwrap();
            for contents in [vec![0; 71], vec![0; data.len() + 1]] {
                fs::write(&part, &contents).unwrap();
                assert_eq!(
                    run(&fixture, resume()).await.err().unwrap().code,
                    "SFTP_RESUME_MISMATCH"
                );
                assert_eq!(fs::read(&part).unwrap(), contents);
                assert_eq!(fs::read(&destination).unwrap(), b"old");
            }
            for prefix in [CHUNK_SIZE + 7, data.len()] {
                fs::write(&part, &data[..prefix]).unwrap();
                let result = run(&fixture, resume()).await.unwrap();
                assert_eq!(result.resumed_from_bytes, prefix as u64);
                assert_eq!(result.bytes_transferred, (data.len() - prefix) as u64);
                assert_eq!(result.sha256, full_digest(&data));
                assert_eq!(fs::read(&destination).unwrap(), data);
                assert!(!part.exists());
            }
        }
    });
}

#[test]
fn cancelled_resume_download_preserves_the_verified_prefix_for_the_next_call() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(
            &workspace,
            "resume-cancel",
            Behavior {
                read_delay: Duration::from_millis(4),
                ..Default::default()
            },
        )
        .await;
        let data = binary_data(CHUNK_SIZE * WINDOW * 2);
        let part = workspace.path(".target.codex-hosts-part");
        fs::write(&part, &data[..CHUNK_SIZE]).unwrap();
        fixture.remote.insert(b"/home/source", data.clone());
        let request = || {
            let mut request = workspace.request(Direction::Download, "target", "~/source");
            request.resume = true;
            request
        };
        let cancel = CancellationToken::new();
        let callback: ProgressCallback = {
            let cancel = cancel.clone();
            Arc::new(move |progress| {
                if progress.bytes_transferred > 0 {
                    cancel.cancel();
                }
            })
        };
        let operation = request().prepare(&fixture.profile).await.unwrap();
        let result = operation
            .run(
                &fixture.profile,
                &[],
                test_limits(),
                &cancel,
                Some(callback),
            )
            .await;
        assert_eq!(result.err().unwrap().code, "CANCELLED");
        assert!(!workspace.path("target").exists());
        let partial = fs::read(&part).unwrap();
        assert!(partial.len() > CHUNK_SIZE && partial.len() < data.len());
        assert_eq!(partial, data[..partial.len()]);
        let result = run(&fixture, request()).await.unwrap();
        assert_eq!(result.resumed_from_bytes, partial.len() as u64);
        assert_eq!(result.sha256, full_digest(&data));
        assert_eq!(fs::read(workspace.path("target")).unwrap(), data);
    });
}

#[test]
fn stat_follows_links_by_default_and_list_is_sorted_capped_and_counts_all_entries() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(&workspace, "inspect", Behavior::default()).await;
        fixture.remote.insert(b"/home/alpha", b"four".to_vec());
        fixture.remote.insert(b"/home/zulu", Vec::new());
        fixture.remote.entries.lock().unwrap().extend([
            (b"/home/dir".to_vec(), Entry::Directory),
            (
                b"/home/link".to_vec(),
                Entry::Symlink(b"/home/alpha".to_vec()),
            ),
        ]);
        let inspect = async |request: InspectionRequest, path: &str| {
            let result = request
                .run(
                    path.into(),
                    &fixture.profile,
                    &[],
                    test_limits(),
                    &CancellationToken::new(),
                )
                .await
                .unwrap();
            serde_json::to_value(result).unwrap()
        };
        let stat = inspect(
            InspectionRequest::Stat {
                follow_symlinks: true,
            },
            "~/link",
        )
        .await;
        assert_eq!(stat["entry_type"], "file");
        assert_eq!(stat["remote_path"], "~/link");
        assert_eq!(stat["resolved_remote_path"], "/home/link");
        assert_eq!(stat["size"], 4);
        assert_eq!(stat["permissions_octal"], "0644");
        assert_eq!(stat["uid"], 42);
        assert_eq!(stat["gid"], 43);
        assert_eq!(stat["atime_unix"], 100);
        assert_eq!(stat["mtime_unix"], 200);
        let link = inspect(
            InspectionRequest::Stat {
                follow_symlinks: false,
            },
            "~/link",
        )
        .await;
        assert_eq!(link["entry_type"], "symlink");
        let missing = inspect(
            InspectionRequest::Stat {
                follow_symlinks: false,
            },
            "~/missing",
        )
        .await;
        assert_eq!(missing["exists"], false);
        assert_eq!(missing["status"], "ok");
        let list = inspect(InspectionRequest::List { max_entries: 2 }, ".").await;
        assert_eq!(list["total_entries"], 4);
        assert_eq!(list["truncated"], true);
        assert_eq!(list["entries"][0]["name"], "dir");
        assert_eq!(list["entries"][1]["name"], "alpha");
        assert_eq!(list["verified_host_keys"].as_array().unwrap().len(), 1);
    });
}

fn directory_request(
    workspace: &Workspace,
    direction: Direction,
    local: &str,
    remote: &str,
) -> DirRequest {
    DirRequest {
        direction,
        local_path: workspace.path(local),
        remote_path: remote.into(),
        overwrite: false,
        skip_existing: true,
        create_parents: true,
        exclude: vec!["*.log".into(), ".git".into()],
        max_files: None,
        atomic: None,
        resume: false,
    }
}

async fn run_dir(
    fixture: &Fixture,
    request: DirRequest,
) -> Result<DirTransferResult, RemoteFailure> {
    request
        .prepare(&fixture.profile)
        .await?
        .run(
            &fixture.profile,
            &[],
            test_limits(),
            &CancellationToken::new(),
            None,
        )
        .await
}

#[test]
fn recursive_transfers_reuse_one_channel_and_respect_excludes_empty_dirs_links_and_skips() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(
            &workspace,
            "trees",
            Behavior {
                report_unknown_type: true,
                ..Default::default()
            },
        )
        .await;
        fs::create_dir_all(workspace.path("source/sub/empty")).unwrap();
        fs::create_dir_all(workspace.path("source/sub/.git")).unwrap();
        fs::write(workspace.path("source/sub/.git/ignored"), b"ignored").unwrap();
        fs::write(workspace.path("source/sub/out.log"), b"ignored").unwrap();
        fs::write(workspace.path("source/sub/data"), b"transfer").unwrap();
        fs::write(workspace.path("source/keep"), b"local").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("sub/data", workspace.path("source/local-link")).unwrap();
        fixture
            .remote
            .entries
            .lock()
            .unwrap()
            .insert(b"/home/tree".to_vec(), Entry::Directory);
        fixture
            .remote
            .insert(b"/home/tree/keep", b"remote".to_vec());
        let upload = run_dir(
            &fixture,
            directory_request(&workspace, Direction::Upload, "source", "~/tree"),
        )
        .await
        .unwrap();
        assert_eq!(upload.files_transferred, 1);
        assert_eq!(upload.files_skipped, 1);
        assert_eq!(upload.directories_created, 2);
        #[cfg(unix)]
        assert_eq!(upload.symlinks_skipped, 1);
        assert_eq!(fixture.remote.subsystems.load(Ordering::Relaxed), 1);
        fixture
            .remote
            .check(b"/home/tree/sub/data", b"transfer", 0o644);
        fixture.remote.check(b"/home/tree/keep", b"remote", 0o644);
        {
            let mut entries = fixture.remote.entries.lock().unwrap();
            assert!(!entries.contains_key(b"/home/tree/sub/out.log".as_slice()));
            assert!(!entries.contains_key(b"/home/tree/sub/.git".as_slice()));
            entries.insert(
                b"/home/tree/link".to_vec(),
                Entry::Symlink(b"/home/tree/sub/data".to_vec()),
            );
        }
        fixture
            .remote
            .insert(b"/home/tree/sub/server.log", b"exclude".to_vec());
        fs::create_dir(workspace.path("target")).unwrap();
        fs::write(workspace.path("target/keep"), b"preserved").unwrap();
        let download = run_dir(
            &fixture,
            directory_request(&workspace, Direction::Download, "target", "~/tree"),
        )
        .await
        .unwrap();
        assert_eq!(download.resolved_remote_path, "/home/tree");
        assert_eq!(download.files_transferred, 1);
        assert_eq!(download.files_skipped, 1);
        assert_eq!(download.directories_created, 2);
        assert_eq!(download.symlinks_skipped, 1);
        assert_eq!(download.bytes_transferred, 8);
        assert_eq!(fixture.remote.subsystems.load(Ordering::Relaxed), 2);
        assert_eq!(
            fs::read(workspace.path("target/sub/data")).unwrap(),
            b"transfer"
        );
        assert_eq!(
            fs::read(workspace.path("target/keep")).unwrap(),
            b"preserved"
        );
        assert!(workspace.path("target/sub/empty").is_dir());
        assert!(!workspace.path("target/sub/server.log").exists());
        assert!(!workspace.path("target/link").exists());
    });
}

#[test]
fn enumeration_rejects_unsafe_entry_names_and_file_limit_before_creating_destinations() {
    streaming_test(async || {
        let workspace = Workspace::new();
        for name in [
            b"../escaped".as_slice(),
            b"..\\escaped",
            b"",
            b"x\0y",
            b".",
            b"..",
        ] {
            let fixture = Fixture::start(
                &workspace,
                "unsafe",
                Behavior {
                    unsafe_entry: Some(name),
                    ..Default::default()
                },
            )
            .await;
            let request = directory_request(&workspace, Direction::Download, "target", "~");
            assert_eq!(
                run_dir(&fixture, request).await.err().unwrap().code,
                "SFTP_FAILED"
            );
            assert!(!workspace.path("target").exists());
        }
        let fixture = Fixture::start(&workspace, "limit", Behavior::default()).await;
        fs::create_dir_all(workspace.path("source")).unwrap();
        for name in ["one", "two"] {
            fs::write(workspace.path(&format!("source/{name}")), b"x").unwrap();
            fixture
                .remote
                .insert(format!("/home/{name}").as_bytes(), vec![1]);
        }
        for direction in [Direction::Upload, Direction::Download] {
            let mut request = if direction == Direction::Upload {
                directory_request(&workspace, direction, "source", "~/target")
            } else {
                directory_request(&workspace, direction, "target", "~")
            };
            request.max_files = Some(1);
            assert_eq!(
                run_dir(&fixture, request).await.err().unwrap().code,
                "SFTP_LIMIT"
            );
        }
        assert!(!workspace.path("target").exists());
        assert!(
            !fixture
                .remote
                .entries
                .lock()
                .unwrap()
                .contains_key(b"/home/target".as_slice())
        );
    });
}

#[test]
fn directories_and_conflicting_options_fail_before_data_is_opened() {
    streaming_test(async || {
        let workspace = Workspace::new();
        let fixture = Fixture::start(&workspace, "validation", Behavior::default()).await;
        fs::create_dir(workspace.path("dir")).unwrap();
        fs::write(workspace.path("file"), b"data").unwrap();
        let mut download = workspace.request(Direction::Download, "dir", "~/missing");
        download.overwrite = true;
        assert_eq!(
            download.prepare(&fixture.profile).await.err().unwrap().code,
            "SFTP_IS_DIRECTORY"
        );
        let mut upload = workspace.request(Direction::Upload, "file", "~");
        upload.overwrite = true;
        assert_eq!(
            run(&fixture, upload).await.err().unwrap().code,
            "SFTP_IS_DIRECTORY"
        );
        assert_eq!(fixture.remote.opened.load(Ordering::Relaxed), 0);
        let mut upload = workspace.request(Direction::Upload, "file", "~/target");
        upload.atomic = Some(true);
        upload.resume = true;
        assert_eq!(
            upload.prepare(&fixture.profile).await.err().unwrap().code,
            "SFTP_INVALID_OPTIONS"
        );
        let mut upload = workspace.request(Direction::Upload, "file", "~/newdir/");
        upload.create_parents = true;
        assert_eq!(
            upload.prepare(&fixture.profile).await.err().unwrap().code,
            "SFTP_IS_DIRECTORY"
        );
        assert!(
            !fixture
                .remote
                .entries
                .lock()
                .unwrap()
                .contains_key(b"/home/newdir".as_slice())
        );
        let mut dir = directory_request(&workspace, Direction::Upload, "dir", "~/tree");
        dir.overwrite = true;
        assert_eq!(
            dir.prepare(&fixture.profile).await.err().unwrap().code,
            "SFTP_INVALID_OPTIONS"
        );
        let mut upload_resume_skip =
            directory_request(&workspace, Direction::Upload, "dir", "~/tree");
        upload_resume_skip.resume = true;
        assert_eq!(
            upload_resume_skip
                .prepare(&fixture.profile)
                .await
                .err()
                .unwrap()
                .code,
            "SFTP_INVALID_OPTIONS"
        );
        let download_trailing = workspace.request(Direction::Download, "missing/", "~/missing");
        assert_eq!(
            download_trailing
                .prepare(&fixture.profile)
                .await
                .err()
                .unwrap()
                .code,
            "SFTP_IS_DIRECTORY"
        );
        let download_dot = workspace.request(Direction::Download, "missing/.", "~/missing");
        assert_eq!(
            download_dot
                .prepare(&fixture.profile)
                .await
                .err()
                .unwrap()
                .code,
            "SFTP_IS_DIRECTORY"
        );
        let mut download_resume_skip =
            directory_request(&workspace, Direction::Download, "dl_tree", "~/tree");
        download_resume_skip.resume = true;
        assert!(download_resume_skip.prepare(&fixture.profile).await.is_ok());
    });
}
