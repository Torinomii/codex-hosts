use std::collections::{HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh::client::{self, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{
    Algorithm, HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyBase64, load_secret_key,
};
use russh::{AlgorithmKind, ChannelMsg, Disconnect, Preferred, cipher, kex, mac};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;
use tokio_util::either::Either;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

use crate::credentials::{self, CredentialKind};
use crate::fido;
use crate::model::{HostProfile, Retention, SshAuth, chain_retention, resolve_ssh_chain};
use crate::vault_hosts;

mod cli;
pub(crate) use cli::Query as CliQuery;
pub(crate) use cli::config as cli_config;
pub(crate) use cli::device;
pub(crate) use cli::help::HelpTopic;
pub(crate) use cli::trace as cli_trace;
#[cfg(test)]
pub(crate) use cli::validate_query as validate_cli_query;
pub(crate) use cli::vpn as cli_vpn;

const MAX_CAPTURE_BYTES: usize = 1024 * 1024;
#[cfg(test)]
mod input_tests;
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
const MAX_AGENT_IDENTITIES: usize = 32;
const AGENT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_RETAINED_CONNECTIONS: usize = 16;
pub const MAX_RETAINED_CONNECTIONS: usize = 32;
pub const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const CONNECTION_REAPER_INTERVAL: Duration = Duration::from_secs(30);
/// Retained sessions send keepalives so NAT and idle-cutting middleboxes keep the
/// path open between calls; three misses count as a dead link.
const RETAINED_KEEPALIVE_MAX: usize = 3;
const LEGACY_SSH_RETRY_DELAY: Duration = Duration::from_secs(5);
#[cfg(windows)]
const WINDOWS_OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[derive(Debug, Clone, Copy, Default)]
pub struct OperationLimits {
    pub total_timeout: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    pub command_timeout: Option<Duration>,
    pub output_bytes: Option<usize>,
    pub batch_scope: Option<uuid::Uuid>,
    /// Only the MCP server keeps sessions between calls; the GUI never
    /// retains, whatever the profile says.
    pub retain_sessions: bool,
    /// Keep the transport alive for a long-lived channel, independent of retention.
    pub(crate) keepalive: bool,
    /// The user approved this call's hosts as the dialog showed them. A vault
    /// host whose item then moves its endpoint or login fails with
    /// `APPROVAL_TARGET_CHANGED` instead of connecting somewhere unapproved.
    pub approved: bool,
    /// True for all MCP tool calls (including dedicated non-retained SFTP and
    /// CLI-config transports) so vault admission always revalidates MCP
    /// visibility and approval settings; false for direct GUI actions.
    pub(crate) enforce_mcp_policy: bool,
}

pub const TOTAL_TIMEOUT_CODE: &str = "OPERATION_TIMEOUT";

#[derive(Debug, Clone, Serialize)]
pub struct RemoteResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) log_filter_result: Option<device::LogFilterResult>,
    pub status: &'static str,
    pub alias: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sudo_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub su_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_key_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_host_keys: Vec<VerifiedHostKey>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteCommandResult {
    pub index: usize,
    pub status: &'static str,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub(crate) execution: Option<device::Execution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<Box<str>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteManyResult {
    pub status: &'static str,
    pub alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) failure: Option<device::StepFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) trace_warning: Option<&'static str>,
    pub results: Vec<RemoteCommandResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_key_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_key_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_host_keys: Vec<VerifiedHostKey>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifiedHostKey {
    #[serde(skip_serializing)]
    pub host_id: uuid::Uuid,
    pub alias: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub verified_at_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentKeyInfo {
    pub fingerprint: String,
    pub algorithm: String,
    pub comment: String,
    pub certificate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteFailure {
    pub status: &'static str,
    pub code: &'static str,
    pub message: Box<str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_alias: Option<Box<str>>,
    /// Internal identity of a failed hop, so a GUI trust prompt edits that hop.
    #[serde(skip)]
    pub host_id: Option<uuid::Uuid>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<Box<HostKeyFailure>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) legacy_ssh_needed: Option<Box<LegacySshNeeded>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cli_progress: Option<Box<cli_config::Progress>>,
    #[serde(skip)]
    pub(crate) cli_reconnect: Option<Box<CliReconnect>>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CliReconnect {
    ShellClosedBeforeQuery,
    Retry { command_timeout: Option<Duration> },
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct HostKeyFailure {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_fingerprint: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_fingerprint: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_algorithm: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_algorithm: Option<Box<str>>,
    #[serde(skip)]
    pub(crate) observed_endpoint: Option<(String, u16)>,
    #[serde(skip)]
    pub(crate) retry_not_before: Option<Instant>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LegacySshNeeded {
    pub(crate) alias: String,
    pub(crate) address: String,
    pub(crate) port: u16,
    pub(crate) reason: &'static str,
    pub(crate) is_jump: bool,
    #[serde(skip)]
    pub(crate) hop_host_id: uuid::Uuid,
    #[serde(skip)]
    pub(crate) retry_not_before: Option<Instant>,
}

impl RemoteFailure {
    fn legacy_required(host: &HostProfile, reason: &'static str) -> Self {
        let category = match reason {
            "kex" => "KEX",
            "host_key" => "host key",
            "mac" => "MAC",
            _ => "cipher",
        };
        let mut failure = Self::new(
            "SSH_LEGACY_REQUIRED",
            format!(
                "The server requires legacy SSH algorithms ({category}), so enable Legacy SSH algorithms in the host's Advanced settings to connect."
            ),
        );
        failure.host_alias = Some(host.alias.clone().into_boxed_str());
        failure.host_id = Some(host.id);
        failure.legacy_ssh_needed = Some(Box::new(LegacySshNeeded {
            alias: host.alias.clone(),
            address: host.address.clone(),
            port: host.port,
            reason,
            is_jump: false,
            hop_host_id: host.id,
            retry_not_before: Some(Instant::now() + LEGACY_SSH_RETRY_DELAY),
        }));
        failure
    }

    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: "error",
            code,
            message: message.into().into_boxed_str(),
            host_alias: None,
            host_id: None,
            host_key: None,
            legacy_ssh_needed: None,
            cli_progress: None,
            cli_reconnect: None,
        }
    }

    fn host_key(
        host: &HostProfile,
        observed: ObservedHostKey,
        retry_not_before: Option<Instant>,
    ) -> Self {
        let expected = host
            .host_fingerprint
            .clone()
            .filter(|value| !value.is_empty())
            .map(String::into_boxed_str);
        Self {
            status: "error",
            code: if expected.is_some() {
                "HOSTKEY_MISMATCH"
            } else {
                "HOSTKEY_UNKNOWN"
            },
            message: if expected.is_some() {
                "The detected SSH host key differs from the trusted fingerprint."
            } else {
                "The SSH host key has not been trusted yet."
            }
            .into(),
            host_alias: Some(host.alias.clone().into_boxed_str()),
            host_id: Some(host.id),
            host_key: Some(Box::new(HostKeyFailure {
                expected_fingerprint: expected,
                observed_fingerprint: Some(observed.fingerprint.into_boxed_str()),
                expected_algorithm: host.host_key_algorithm.clone().map(String::into_boxed_str),
                observed_algorithm: Some(observed.algorithm.into_boxed_str()),
                observed_endpoint: Some((host.address.clone(), host.port)),
                retry_not_before,
            })),
            legacy_ssh_needed: None,
            cli_progress: None,
            cli_reconnect: None,
        }
    }
}

#[derive(Debug, Clone)]
struct ObservedHostKey {
    fingerprint: String,
    algorithm: String,
}

#[derive(Clone)]
pub(crate) struct ServerKeyObserver {
    observed: Arc<Mutex<Option<ObservedHostKey>>>,
}

impl client::Handler for ServerKeyObserver {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let presented = ObservedHostKey {
            fingerprint: server_public_key.fingerprint(HashAlg::Sha256).to_string(),
            algorithm: server_public_key.algorithm().to_string(),
        };
        let Ok(mut observed) = self.observed.lock() else {
            return Ok(false);
        };
        // The first key is compared with the pin once the handshake is done.
        // A re-key must present that same key, or the session ends.
        match observed.as_ref() {
            Some(first) => Ok(first.fingerprint == presented.fingerprint),
            None => {
                *observed = Some(presented);
                Ok(true)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    parent: Option<Box<SessionKey>>,
    probe_scope: Option<uuid::Uuid>,
    tunnel_scope: Option<uuid::Uuid>,
    host_id: uuid::Uuid,
    network_device: bool,
    allow_legacy_ssh: bool,
    login_password_id: Option<uuid::Uuid>,
    address: String,
    port: u16,
    username: String,
    auth: &'static str,
    private_key_path: String,
    private_key_version: Option<(u64, u64)>,
    agent_key_fingerprint: String,
    host_fingerprint: Option<String>,
    host_key_algorithm: Option<String>,
    /// The vault item (and Bitwarden session) this operation was admitted
    /// under; a session opened under another admission is not reused.
    vault: Option<vault_hosts::Admission>,
}

impl SessionKey {
    fn new(
        host: &HostProfile,
        parent: Option<&SessionKey>,
        admission: Option<&vault_hosts::Admission>,
    ) -> Self {
        let private_key_version = (host.ssh_auth == SshAuth::PrivateKey)
            .then(|| fs::metadata(host.private_key_path.trim()).ok())
            .flatten()
            .map(|metadata| {
                let modified = metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|duration| duration.as_secs())
                    .unwrap_or_default();
                (metadata.len(), modified)
            });
        Self {
            parent: parent.cloned().map(Box::new),
            probe_scope: vault_hosts::probe::scope(),
            tunnel_scope: None,
            host_id: host.id,
            network_device: host.advanced.network_device,
            allow_legacy_ssh: host.advanced.allow_legacy_ssh,
            login_password_id: host.login_password_id,
            address: host.address.trim().to_owned(),
            port: host.port,
            username: host.username.trim().to_owned(),
            auth: host.ssh_auth.stable_name(),
            private_key_path: host.private_key_path.trim().to_owned(),
            private_key_version,
            agent_key_fingerprint: host.agent_key_fingerprint.trim().to_owned(),
            host_fingerprint: host.host_fingerprint.clone(),
            host_key_algorithm: host.host_key_algorithm.clone(),
            vault: admission.cloned(),
        }
    }
}

struct PooledSession {
    key: SessionKey,
    terminal: AsyncMutex<Option<cli::Shell>>,
    handle: Arc<client::Handle<ServerKeyObserver>>,
    parent: Option<Arc<PooledSession>>,
    verified_host_key: VerifiedHostKey,
    auth_key_fingerprint: Option<String>,
    chain_ids: Vec<uuid::Uuid>,
}

struct PoolEntry {
    session: Arc<PooledSession>,
    last_used: Instant,
    /// `Some` keeps the session across tool calls (the host opted in); `None`
    /// entries are released after the call that used them.
    retention: Option<Retention>,
}

impl PoolEntry {
    /// Whether no call holds the session once `taken` sessions are gone. A
    /// jump hop is held by its pooled children, so it counts as free when
    /// every reference beyond the pool's own comes from sessions already
    /// being released; otherwise a per-call jump would linger, authenticated,
    /// until its child's disconnect completed and be reused by the next call.
    fn free_after(&self, taken: &[Arc<PooledSession>]) -> bool {
        let held_by_taken = taken
            .iter()
            .filter(|session| {
                session
                    .parent
                    .as_ref()
                    .is_some_and(|parent| Arc::ptr_eq(parent, &self.session))
            })
            .count();
        Arc::strong_count(&self.session) == 1 + held_by_taken
    }

    fn idle_expired(&self, now: Instant) -> bool {
        let limit = match self.retention {
            None => CONNECTION_IDLE_TIMEOUT,
            Some(Retention::Session) => return false,
            Some(Retention::Idle(limit)) => limit,
        };
        now.duration_since(self.last_used) >= limit
    }
}

#[derive(Default)]
struct PoolState {
    entries: HashMap<SessionKey, PoolEntry>,
    pending_connections: usize,
    blocked_reconnects: HashSet<(uuid::Uuid, SessionKey)>,
    batch_connections: HashSet<(uuid::Uuid, SessionKey)>,
    /// Optional per-scope set of host IDs shared across the batch (jump hops or
    /// repeated targets); unretained leaf targets not in this set can be
    /// evicted immediately upon lease drop to keep pool slots free.
    batch_shared_hosts: HashMap<uuid::Uuid, HashSet<uuid::Uuid>>,
    /// Recently finished batch scopes, preventing late worker completions from
    /// registering or inserting sessions against an already-cancelled scope.
    finished_batch_scopes: std::collections::VecDeque<uuid::Uuid>,
    global_revocation: u64,
    host_revocations: HashMap<uuid::Uuid, u64>,
}

impl PoolState {
    fn active_batch_keys(&self) -> HashSet<SessionKey> {
        self.batch_connections
            .iter()
            .map(|(_, key)| key.clone())
            .collect()
    }

    fn scope_finished(&self, scope: uuid::Uuid) -> bool {
        self.finished_batch_scopes.contains(&scope)
    }

    fn mark_scope_finished(&mut self, scope: uuid::Uuid) {
        if !self.finished_batch_scopes.contains(&scope) {
            if self.finished_batch_scopes.len() >= 512 {
                self.finished_batch_scopes.pop_front();
            }
            self.finished_batch_scopes.push_back(scope);
        }
    }

    /// Removes and returns the entries `include` selects that no call holds,
    /// freeing jump hops together with the children that held them.
    fn drain(&mut self, include: impl Fn(&PoolEntry) -> bool) -> Vec<Arc<PooledSession>> {
        self.drain_counting_retained(include).0
    }

    fn drain_counting_retained(
        &mut self,
        include: impl Fn(&PoolEntry) -> bool,
    ) -> (Vec<Arc<PooledSession>>, usize) {
        let mut taken: Vec<Arc<PooledSession>> = Vec::new();
        let mut retained = 0;
        loop {
            let keys = self
                .entries
                .iter()
                .filter(|(_, entry)| include(entry) && entry.free_after(&taken))
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>();
            if keys.is_empty() {
                break (taken, retained);
            }
            for key in keys {
                if let Some(entry) = self.entries.remove(&key) {
                    if entry.retention.is_some() {
                        retained += 1;
                    }
                    taken.push(entry.session);
                }
            }
        }
    }
}

#[derive(Default)]
struct SessionPool {
    state: Mutex<PoolState>,
    connection_locks: Mutex<HashMap<SessionKey, Weak<AsyncMutex<()>>>>,
}

struct ConnectionReservation {
    pool: Arc<SessionPool>,
    global_revocation: u64,
    host_revocations: Vec<(uuid::Uuid, u64)>,
}

impl Drop for ConnectionReservation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.pool.state.lock() {
            state.pending_connections = state.pending_connections.saturating_sub(1);
        }
    }
}

impl SessionPool {
    fn connection_lock(&self, key: &SessionKey) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .connection_locks
            .lock()
            .expect("SSH connection lock registry poisoned");
        locks.retain(|_, weak| weak.strong_count() > 0);
        if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(AsyncMutex::new(()));
        locks.insert(key.clone(), Arc::downgrade(&lock));
        lock
    }

    fn prune_locks(&self) {
        if let Ok(mut locks) = self.connection_locks.lock() {
            locks.retain(|_, weak| weak.strong_count() > 0);
        }
    }

    fn ready(
        &self,
        key: &SessionKey,
        batch_scope: Option<uuid::Uuid>,
        retention: Option<Retention>,
    ) -> Result<Option<Arc<PooledSession>>, RemoteFailure> {
        let mut state = self.state.lock().map_err(|_| {
            RemoteFailure::new("SSH_POOL_FAILED", "The SSH connection pool lock failed.")
        })?;
        if batch_scope.is_some_and(|scope| state.blocked_reconnects.contains(&(scope, key.clone())))
        {
            return Err(RemoteFailure::new(
                "SSH_BATCH_RECONNECT_BLOCKED",
                "The shared SSH connection was lost; this batch will not reconnect automatically.",
            ));
        }
        if batch_scope.is_some_and(|scope| state.scope_finished(scope)) {
            return Ok(None);
        }
        let now = Instant::now();
        let active_batch_keys = state.active_batch_keys();
        // Retire expired sessions (excluding active batch hops), superseded idle
        // logins (including ordinary SSH profiles whose endpoint, user, or
        // credential changed), and retained entries whose host policy no longer
        // permits reuse.
        let obsolete = state.drain(|entry| {
            let old = &entry.session.key;
            let same_scope = old.host_id == key.host_id
                && old.probe_scope == key.probe_scope
                && old.tunnel_scope == key.tunnel_scope;
            (entry.idle_expired(now) && !active_batch_keys.contains(old))
                || (same_scope
                    && entry.retention.is_some()
                    && (old != key || entry.retention != retention))
        });
        disconnect_sessions(obsolete);
        let closed_or_unusable = state.entries.get(key).is_some_and(|entry| {
            entry.session.handle.is_closed()
                || (entry.idle_expired(now)
                    && !active_batch_keys.contains(key)
                    && entry.free_after(&[]))
                || (retention.is_none() && entry.retention.is_some())
        });
        if closed_or_unusable {
            if let Some(entry) = state.entries.remove(key) {
                let was_closed = entry.session.handle.is_closed();
                let unleased = entry.free_after(&[]);
                // Never disconnect an active leased session mid-command or mid-tunnel;
                // once detached here, its last ChainLease will disconnect it cleanly.
                if was_closed || unleased {
                    disconnect_sessions(vec![entry.session]);
                }
                if was_closed
                    && let Some(scope) = batch_scope
                    && state.batch_connections.contains(&(scope, key.clone()))
                {
                    state.blocked_reconnects.insert((scope, key.clone()));
                    return Err(RemoteFailure::new(
                        "SSH_BATCH_RECONNECT_BLOCKED",
                        "The shared SSH connection was lost; this batch will not reconnect automatically.",
                    ));
                }
            }
            return Ok(None);
        }
        // Non-batch PerCall operations must never share or reuse a pooled session.
        if retention.is_none() && batch_scope.is_none() {
            return Ok(None);
        }
        let Some(entry) = state.entries.get_mut(key) else {
            return Ok(None);
        };
        entry.last_used = now;
        // The profile may have changed since the session was opened; the
        // current call's policy decides whether it stays after this call.
        entry.retention = retention;
        let session = Arc::clone(&entry.session);
        if let Some(scope) = batch_scope {
            state.batch_connections.insert((scope, key.clone()));
        }
        Ok(Some(session))
    }

    fn begin_connection(
        self: &Arc<Self>,
        chain_ids: &[uuid::Uuid],
    ) -> Result<(Vec<Arc<PooledSession>>, ConnectionReservation), RemoteFailure> {
        let now = Instant::now();
        let mut state = self.state.lock().map_err(|_| {
            RemoteFailure::new("SSH_POOL_FAILED", "The SSH connection pool lock failed.")
        })?;
        let active_batch_keys = state.active_batch_keys();
        let mut evicted = state.drain(|entry| {
            entry.idle_expired(now) && !active_batch_keys.contains(&entry.session.key)
        });

        while state.entries.len() + state.pending_connections >= DEFAULT_RETAINED_CONNECTIONS {
            let oldest = state
                .entries
                .iter()
                .filter(|(key, entry)| {
                    entry.retention.is_none()
                        && !active_batch_keys.contains(*key)
                        && entry.free_after(&evicted)
                })
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else {
                break;
            };
            if let Some(entry) = state.entries.remove(&oldest) {
                evicted.push(entry.session);
            }
        }

        // Only if the hard 32-slot ceiling would otherwise block a new
        // connection, fall back to evicting the oldest free unretained entry
        // (even if registered in an active batch) so large batches with many
        // distinct shared hops stay bounded instead of returning POOL_FULL.
        while state.entries.len() + state.pending_connections >= MAX_RETAINED_CONNECTIONS {
            let oldest = state
                .entries
                .iter()
                .filter(|(_, entry)| entry.retention.is_none() && entry.free_after(&evicted))
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone());
            let Some(oldest) = oldest else {
                break;
            };
            if let Some(entry) = state.entries.remove(&oldest) {
                evicted.push(entry.session);
            }
        }

        if state.entries.len() + state.pending_connections >= MAX_RETAINED_CONNECTIONS {
            return Err(RemoteFailure::new(
                "SSH_CONNECTION_POOL_FULL",
                format!(
                    "All {MAX_RETAINED_CONNECTIONS} SSH connection slots are currently in use."
                ),
            ));
        }
        state.pending_connections += 1;
        let global_revocation = state.global_revocation;
        let host_revocations = chain_ids
            .iter()
            .map(|&id| (id, state.host_revocations.get(&id).copied().unwrap_or(0)))
            .collect();
        drop(state);
        Ok((
            evicted,
            ConnectionReservation {
                pool: Arc::clone(self),
                global_revocation,
                host_revocations,
            },
        ))
    }

    fn finish_connection(
        &self,
        session: Result<Arc<PooledSession>, RemoteFailure>,
        retention: Option<Retention>,
        batch_scope: Option<uuid::Uuid>,
        poolable: bool,
        reservation: &ConnectionReservation,
    ) -> Result<Arc<PooledSession>, RemoteFailure> {
        let mut state = self.state.lock().map_err(|_| {
            RemoteFailure::new("SSH_POOL_FAILED", "The SSH connection pool lock failed.")
        })?;
        if poolable && let Ok(session) = &session {
            let scope_finished = batch_scope.is_some_and(|scope| state.scope_finished(scope));
            let mut ancestor_detached = false;
            let mut ancestor = session.parent.as_deref();
            while let Some(parent) = ancestor {
                let still_pooled = state
                    .entries
                    .get(&parent.key)
                    .is_some_and(|entry| std::ptr::eq(entry.session.as_ref(), parent));
                if !still_pooled {
                    ancestor_detached = true;
                    break;
                }
                ancestor = parent.parent.as_deref();
            }
            let revoked = scope_finished
                || ancestor_detached
                || state.global_revocation != reservation.global_revocation
                || reservation.host_revocations.iter().any(|&(id, epoch)| {
                    state.host_revocations.get(&id).copied().unwrap_or(0) != epoch
                });
            if !revoked {
                let keep_for_batch = batch_scope.is_some_and(|scope| {
                    state
                        .batch_shared_hosts
                        .get(&scope)
                        .is_none_or(|shared| shared.contains(&session.key.host_id))
                });
                if retention.is_some() || keep_for_batch {
                    state.entries.insert(
                        session.key.clone(),
                        PoolEntry {
                            session: Arc::clone(session),
                            last_used: Instant::now(),
                            retention,
                        },
                    );
                    if let Some(scope) = batch_scope
                        && keep_for_batch
                    {
                        state.batch_connections.insert((scope, session.key.clone()));
                    }
                }
            }
        }
        session
    }

    fn remove(&self, session: &Arc<PooledSession>) {
        if let Ok(mut state) = self.state.lock()
            && state
                .entries
                .get(&session.key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.session, session))
        {
            state.entries.remove(&session.key);
        }
    }

    /// Marks the sessions as used now; an idle limit therefore counts from
    /// the moment the call let go of them, not from when it picked them up.
    fn touch<'a>(&self, sessions: impl IntoIterator<Item = &'a Arc<PooledSession>>) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        for session in sessions {
            if let Some(entry) = state.entries.get_mut(&session.key)
                && Arc::ptr_eq(&entry.session, session)
            {
                entry.last_used = now;
            }
        }
    }

    fn start_batch_scope(&self, scope: uuid::Uuid, shared_hosts: HashSet<uuid::Uuid>) {
        if let Ok(mut state) = self.state.lock() {
            state.batch_shared_hosts.insert(scope, shared_hosts);
        }
    }

    fn block_reconnect(&self, scope: Option<uuid::Uuid>, key: &SessionKey) {
        if let Some(scope) = scope
            && let Ok(mut state) = self.state.lock()
            && !state.scope_finished(scope)
        {
            state.blocked_reconnects.insert((scope, key.clone()));
        }
    }

    /// Ends a batch: forgets its reconnect blocks and returns the unretained
    /// sessions the batch opened or used, removed from the pool so no later
    /// call can pick them up, whether the batch completed or was cancelled
    /// with its workers still holding them.
    fn finish_batch_scope(&self, scope: uuid::Uuid) -> Vec<Arc<PooledSession>> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        state.mark_scope_finished(scope);
        state.batch_shared_hosts.remove(&scope);
        state
            .blocked_reconnects
            .retain(|(blocked_scope, _)| *blocked_scope != scope);
        let keys = state
            .batch_connections
            .iter()
            .filter(|(batch_scope, _)| *batch_scope == scope)
            .map(|(_, key)| key.clone())
            .collect::<Vec<_>>();
        state
            .batch_connections
            .retain(|(batch_scope, _)| *batch_scope != scope);
        let mut released = Vec::new();
        for key in keys {
            let still_in_other_batch = state
                .batch_connections
                .iter()
                .any(|(_, other_key)| other_key == &key);
            let unretained = state
                .entries
                .get(&key)
                .is_some_and(|entry| entry.retention.is_none());
            if !still_in_other_batch
                && unretained
                && let Some(entry) = state.entries.remove(&key)
            {
                released.push(entry.session);
            }
        }
        released
    }

    /// Removes the sessions a finished call must not leave behind: those
    /// whose hop is not retained. Explicit, so a worker still holding a
    /// reference (an aborted task, an in-flight disconnect) cannot keep the
    /// session available to the next call. Sessions owned by an active batch
    /// scope stay pooled until that batch scope finishes.
    fn evict(&self, sessions: &[Arc<PooledSession>]) -> Vec<Arc<PooledSession>> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        let mut released = Vec::new();
        for session in sessions {
            let in_active_batch = state
                .batch_connections
                .iter()
                .any(|(_, key)| key == &session.key);
            let pooled = !in_active_batch
                && state
                    .entries
                    .get(&session.key)
                    .is_some_and(|entry| Arc::ptr_eq(&entry.session, session));
            if pooled && let Some(entry) = state.entries.remove(&session.key) {
                released.push(entry.session);
            }
        }
        released
    }

    /// Idle sessions whose chain includes the host (every session when
    /// `host_id` is `None`), removed from the pool; sessions a call still uses
    /// are also detached from future lookup so another call cannot re-retain
    /// them before the active call finishes.
    fn release(&self, host_id: Option<uuid::Uuid>) -> (Vec<Arc<PooledSession>>, usize) {
        let Ok(mut state) = self.state.lock() else {
            return (Vec::new(), 0);
        };
        match host_id {
            Some(id) => {
                let entry = state.host_revocations.entry(id).or_insert(0);
                *entry = entry.wrapping_add(1);
            }
            None => {
                state.global_revocation = state.global_revocation.wrapping_add(1);
            }
        }
        let matches = |entry: &PoolEntry| {
            host_id.is_none_or(|host_id| entry.session.chain_ids.contains(&host_id))
        };
        let (idle, retained_idle) = state.drain_counting_retained(matches);
        let active_keys = state
            .entries
            .iter()
            .filter(|(_, entry)| matches(entry))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let mut in_use = 0;
        for key in active_keys {
            if let Some(entry) = state.entries.remove(&key)
                && entry.retention.is_some()
            {
                in_use += 1;
            }
        }
        (idle, retained_idle + in_use)
    }

    fn invalidate_host(&self, host_id: uuid::Uuid) -> Vec<Arc<PooledSession>> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        let entry = state.host_revocations.entry(host_id).or_insert(0);
        *entry = entry.wrapping_add(1);
        let keys = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.session.chain_ids.contains(&host_id))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        keys.into_iter()
            .filter_map(|key| state.entries.remove(&key).map(|entry| entry.session))
            .collect()
    }

    fn take_unretained(&self) -> Vec<Arc<PooledSession>> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        let active_batch_keys: HashSet<SessionKey> = state
            .batch_connections
            .iter()
            .map(|(_, key)| key.clone())
            .collect();
        state.drain(|entry| {
            entry.retention.is_none() && !active_batch_keys.contains(&entry.session.key)
        })
    }

    fn idle_sessions(&self) -> Vec<Arc<PooledSession>> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let active_batch_keys = state.active_batch_keys();
        state.drain(|entry| {
            entry.idle_expired(now) && !active_batch_keys.contains(&entry.session.key)
        })
    }
}

/// The shared runtime that owns the connection pool; MCP mode serves on it so a
/// single runtime hosts both the transport and every pooled session.
pub(crate) fn runtime() -> &'static Runtime {
    ssh_runtime()
}

fn ssh_runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("codex-hosts-ssh")
            // A vault-host call nests the MCP handler, the provider CLI and
            // the connection on one worker; unoptimized builds need about
            // 3 MiB of stack for it, more than the 2 MiB default.
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .expect("creating the shared SSH runtime should succeed")
    })
}

fn session_pool() -> &'static Arc<SessionPool> {
    static POOL: OnceLock<Arc<SessionPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let pool = Arc::new(SessionPool::default());
        let weak = Arc::downgrade(&pool);
        ssh_runtime().spawn(async move {
            let mut interval = tokio::time::interval(CONNECTION_REAPER_INTERVAL);
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                for session in pool.idle_sessions() {
                    let _ = session
                        .handle
                        .disconnect(Disconnect::ByApplication, "idle timeout", "")
                        .await;
                }
                pool.prune_locks();
            }
        });
        pool
    })
}

fn hardware_auth_lock() -> &'static AsyncMutex<()> {
    static LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| AsyncMutex::new(()))
}

/// Keeps Windows named-mutex ownership (`WaitForSingleObject` and
/// `ReleaseMutex`) pinned to the exact same OS thread across async `.await`
/// points and task cancellations.
#[cfg(windows)]
struct CrossProcessHardwareGuard {
    release: Option<std::sync::mpsc::SyncSender<()>>,
    released: Option<std::sync::mpsc::Receiver<()>>,
}

#[cfg(windows)]
impl Drop for CrossProcessHardwareGuard {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(released) = self.released.take() {
            let _ = released.recv_timeout(Duration::from_secs(2));
        }
    }
}

/// Waits in short slices so a blocking wait abandoned by a cancelled or timed-out
/// caller stops instead of holding a thread until the mutex frees up.
#[cfg(windows)]
const HARDWARE_LOCK_WAIT_SLICE_MS: u32 = 500;

#[cfg(windows)]
async fn acquire_cross_process_hardware_lock() -> Result<CrossProcessHardwareGuard, RemoteFailure> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;

    struct Interest(Arc<AtomicBool>);
    impl Drop for Interest {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let abandoned = Arc::new(AtomicBool::new(false));
    let _interest = Interest(Arc::clone(&abandoned));
    type ReadyPayload = (
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    );
    let (ready_tx, ready_rx) =
        tokio::sync::oneshot::channel::<Result<ReadyPayload, RemoteFailure>>();
    std::thread::Builder::new()
        .name("codex-hosts-hw-lock".to_owned())
        .spawn(move || {
            let mutex_name = crate::storage::sandbox_mutex_name("codex-hosts-hardware-auth-v1");
            let name = mutex_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<_>>();
            let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
            if handle.is_null() {
                let _ = ready_tx.send(Err(RemoteFailure::new(
                    "HARDWARE_AUTH_LOCK_FAILED",
                    std::io::Error::last_os_error().to_string(),
                )));
                return;
            }
            loop {
                let wait = unsafe { WaitForSingleObject(handle, HARDWARE_LOCK_WAIT_SLICE_MS) };
                if wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED {
                    if abandoned.load(Ordering::Acquire) {
                        unsafe {
                            ReleaseMutex(handle);
                            CloseHandle(handle);
                        }
                        return;
                    }
                    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
                    let (released_tx, released_rx) = std::sync::mpsc::sync_channel::<()>(1);
                    if ready_tx.send(Ok((release_tx, released_rx))).is_ok() {
                        // Wait until CrossProcessHardwareGuard drops (or ready_rx
                        // drops on cancellation), then release on this same OS thread.
                        let _ = release_rx.recv();
                    }
                    unsafe {
                        ReleaseMutex(handle);
                        CloseHandle(handle);
                    }
                    let _ = released_tx.send(());
                    return;
                }
                if wait == WAIT_TIMEOUT && !abandoned.load(Ordering::Acquire) {
                    continue;
                }
                unsafe {
                    CloseHandle(handle);
                }
                let _ = ready_tx.send(Err(RemoteFailure::new(
                    "HARDWARE_AUTH_LOCK_FAILED",
                    if wait == WAIT_TIMEOUT {
                        "The caller stopped waiting for the hardware-authentication lock."
                            .to_owned()
                    } else {
                        format!(
                            "Windows hardware-authentication lock wait failed with code {wait}."
                        )
                    },
                )));
                return;
            }
        })
        .map_err(|error| RemoteFailure::new("HARDWARE_AUTH_LOCK_FAILED", error.to_string()))?;
    let (release, released) = ready_rx.await.map_err(|_| {
        RemoteFailure::new(
            "HARDWARE_AUTH_LOCK_FAILED",
            "The hardware-authentication lock thread exited unexpectedly.",
        )
    })??;
    Ok(CrossProcessHardwareGuard {
        release: Some(release),
        released: Some(released),
    })
}

#[cfg(not(windows))]
async fn acquire_cross_process_hardware_lock() -> Result<(), RemoteFailure> {
    Ok(())
}

pub fn invalidate_profile(host_id: uuid::Uuid) {
    crate::telnet::device::disconnect(Some(host_id));
    let sessions = session_pool().invalidate_host(host_id);
    for session in sessions {
        ssh_runtime().spawn(async move {
            let _ = session
                .handle
                .disconnect(Disconnect::ByApplication, "profile changed", "")
                .await;
        });
    }
}

pub fn start_batch_scope(scope: uuid::Uuid, shared_hosts: HashSet<uuid::Uuid>) {
    session_pool().start_batch_scope(scope, shared_hosts);
}

pub fn finish_batch_scope(scope: uuid::Uuid) {
    let pool = session_pool();
    disconnect_sessions(pool.finish_batch_scope(scope));
    pool.prune_locks();
}

fn host_may_require_interaction(host: &HostProfile) -> bool {
    match host.ssh_auth {
        SshAuth::SshAgent => true,
        SshAuth::PrivateKey => {
            let path = std::path::Path::new(host.private_key_path.trim());
            fido::looks_like_fido_handle(path)
                || load_secret_key(path, None).is_ok_and(|key| fido::is_security_key(&key))
        }
        SshAuth::Password => false,
    }
}

pub fn validate_stdin(stdin: Option<&str>) -> Result<(), RemoteFailure> {
    if stdin.is_some_and(|input| input.len() > MAX_STDIN_BYTES) {
        return Err(RemoteFailure::new(
            "STDIN_TOO_LARGE",
            "stdin exceeds the 1 MiB UTF-8 input limit.",
        ));
    }
    Ok(())
}

pub(crate) async fn execute_with_input_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    command: &str,
    stdin: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    validate_stdin(stdin)?;
    run_with_optional_timeout(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The complete SSH operation exceeded its time limit.",
        execute_async(profile, hosts, command, stdin, limits),
    )
    .await
}

pub(crate) async fn execute_many_bounded(
    profile: &HostProfile,
    hosts: &[HostProfile],
    commands: &[String],
    max_concurrency: usize,
    limits: OperationLimits,
) -> Result<RemoteManyResult, RemoteFailure> {
    run_with_optional_timeout(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The complete SSH multi-command operation exceeded its time limit.",
        execute_many_async(profile, hosts, commands, max_concurrency, limits),
    )
    .await
}

pub(crate) async fn execute_cli_query(
    profile: &HostProfile,
    hosts: &[HostProfile],
    command: &CliQuery,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    if profile.advanced.network_device {
        return device::one(profile, hosts, device::Request::Query(command), limits).await;
    }
    run_with_optional_timeout(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The complete SSH CLI query exceeded its time limit.",
        async {
            let first = execute_operation_async(
                profile,
                hosts,
                Command::CliQuery {
                    command,
                    reconnect: true,
                },
                limits,
            )
            .await;
            let Some(CliReconnect::Retry { command_timeout }) = first
                .as_ref()
                .err()
                .and_then(|error| error.cli_reconnect.as_deref())
                .copied()
            else {
                return first;
            };
            let audit =
                crate::logging::Span::new("ssh", "cli_shell_reconnect", Some(&profile.alias));
            let result = execute_operation_async(
                profile,
                hosts,
                Command::CliQuery {
                    command,
                    reconnect: false,
                },
                OperationLimits {
                    command_timeout,
                    ..limits
                },
            )
            .await;
            audit.finish(&result, || serde_json::json!({}));
            result
        },
    )
    .await
}

/// Disconnect every pooled session that no operation is using. MCP mode calls
/// this after each tool call so a long-lived process still authenticates once
/// per call unless a host opts into retention.
pub(crate) fn release_unused_connections() -> usize {
    disconnect_sessions(session_pool().take_unretained())
}

/// Disconnect every idle session, retained or not; a session a call is still
/// using loses its retention instead and closes when that call ends.
pub(crate) fn disconnect_all() -> usize {
    disconnect_host(None)
}

/// Disconnect every idle session whose chain includes the host (every session
/// when `host_id` is `None`); a session a call is still using loses its
/// retention instead and closes when that call ends, so an explicit
/// disconnect never cuts a running command.
pub(crate) fn disconnect_host(host_id: Option<uuid::Uuid>) -> usize {
    let (idle, retained_count) = session_pool().release(host_id);
    disconnect_sessions(idle);
    retained_count + crate::telnet::device::disconnect(host_id)
}

fn disconnect_sessions(sessions: Vec<Arc<PooledSession>>) -> usize {
    let count = sessions.len();
    for session in sessions {
        ssh_runtime().spawn(async move {
            let _ = session
                .handle
                .disconnect(Disconnect::ByApplication, "call finished", "")
                .await;
        });
    }
    count
}

pub(crate) async fn agent_identities_async() -> Result<Vec<AgentKeyInfo>, RemoteFailure> {
    let agents = tokio::time::timeout(AGENT_DISCOVERY_TIMEOUT, connect_local_agents())
        .await
        .map_err(|_| {
            RemoteFailure::new(
                "SSH_AGENT_TIMEOUT",
                "SSH Agent/Pageant identity discovery exceeded five seconds.",
            )
        })??;
    let mut seen = std::collections::HashSet::new();
    Ok(agents
        .into_iter()
        .flat_map(|agent| agent.identities)
        .filter(|identity| {
            seen.insert(
                identity
                    .public_key()
                    .fingerprint(HashAlg::Sha256)
                    .to_string(),
            )
        })
        .take(MAX_AGENT_IDENTITIES)
        .map(|identity| {
            let key = identity.public_key();
            let comment = identity.comment().to_owned();
            let public_key = matches!(&identity, AgentIdentity::PublicKey { .. })
                .then(|| format!("{} {}", key.algorithm(), key.public_key_base64()));
            AgentKeyInfo {
                fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
                algorithm: key.algorithm().to_string(),
                comment,
                certificate: matches!(&identity, AgentIdentity::Certificate { .. }),
                public_key,
            }
        })
        .collect())
}

async fn execute_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    command: &str,
    stdin: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    execute_operation_async(profile, hosts, Command::Raw { command, stdin }, limits).await
}

enum Command<'a> {
    Raw {
        command: &'a str,
        stdin: Option<&'a str>,
    },
    CliQuery {
        command: &'a CliQuery,
        reconnect: bool,
    },
    Sudo(crate::sudo::Launch),
    Su(crate::sudo::Launch<crate::su::AuthProtocol>),
}

pub async fn execute_sudo_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    program: &str,
    args: &[String],
    user: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    let launch = crate::sudo::launch(profile, program, args, user)?;
    run_with_optional_timeout(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The sudo operation timed out; remote execution may have started.",
        execute_operation_async(profile, hosts, Command::Sudo(launch), limits),
    )
    .await
}

pub async fn execute_su_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    program: &str,
    args: &[String],
    user: Option<&str>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    let launch = crate::su::launch(profile, program, args, user)?;
    run_with_optional_timeout(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The su operation timed out; remote execution may have started.",
        execute_operation_async(profile, hosts, Command::Su(launch), limits),
    )
    .await
}

async fn execute_operation_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    operation: Command<'_>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    let sudo_user = match &operation {
        Command::Sudo(launch) => Some(launch.user.clone()),
        _ => None,
    };
    let su_user = match &operation {
        Command::Su(launch) => Some(launch.user.clone()),
        _ => None,
    };
    let (sessions, verified_host_keys, auth_key_fingerprints) =
        connect_chain(profile, hosts, limits).await?;
    let reconnect_on_close = matches!(
        operation,
        Command::CliQuery {
            reconnect: true,
            ..
        }
    );
    let capture_budget = CaptureBudget::new(limits.output_bytes.unwrap_or(MAX_CAPTURE_BYTES));
    let command_started = Instant::now();
    let result = run_with_optional_timeout(
        limits.command_timeout,
        "COMMAND_TIMEOUT",
        "SSH authentication or remote command execution timed out.",
        async {
            let target = sessions.last().ok_or_else(|| {
                RemoteFailure::new("INVALID_HOST_CHAIN", "The SSH chain is empty.")
            })?;
            match operation {
                Command::Raw { command, stdin } => {
                    run_command(target.handle.as_ref(), command, stdin, &capture_budget).await
                }
                Command::CliQuery { command, .. } => {
                    cli::query(target.handle.as_ref(), command, &capture_budget).await
                }
                Command::Sudo(launch) => {
                    let effective_profile = sessions.target_profile.as_ref().unwrap_or(profile);
                    run_sudo_with(
                        target.handle.as_ref(),
                        launch,
                        &capture_budget,
                        ProfilePasswords {
                            profile: effective_profile,
                            method: PrivilegeMethod::Sudo,
                            vault_password: sessions.target_vault_password.as_ref(),
                        },
                    )
                    .await
                }
                Command::Su(launch) => {
                    let effective_profile = sessions.target_profile.as_ref().unwrap_or(profile);
                    run_sudo_with(
                        target.handle.as_ref(),
                        launch,
                        &capture_budget,
                        ProfilePasswords {
                            profile: effective_profile,
                            method: PrivilegeMethod::Su,
                            vault_password: sessions.target_vault_password.as_ref(),
                        },
                    )
                    .await
                }
            }
        },
    )
    .await;
    let command_result = match result {
        Ok(result) => result,
        Err(mut error) => {
            if let Some(target) = sessions.last() {
                session_pool().remove(target);
                let remaining = limits
                    .command_timeout
                    .map(|timeout| timeout.saturating_sub(command_started.elapsed()));
                if reconnect_on_close
                    && sessions.reused_target
                    && matches!(
                        error.cli_reconnect.as_deref(),
                        Some(CliReconnect::ShellClosedBeforeQuery)
                    )
                    && remaining != Some(Duration::ZERO)
                {
                    // Retire only this pooled target. The command has yet to
                    // be sent, so the next attempt can safely open a new shell.
                    error.cli_reconnect = Some(Box::new(CliReconnect::Retry {
                        command_timeout: remaining,
                    }));
                } else {
                    error.cli_reconnect = None;
                    session_pool().block_reconnect(limits.batch_scope, &target.key);
                }
            }
            return Err(error);
        }
    };
    Ok(RemoteResult {
        trace_warning: None,
        log_filter_result: None,
        status: if command_result.exit_code == 0 {
            "ok"
        } else {
            "remote_error"
        },
        alias: profile.alias.clone(),
        exit_code: command_result.exit_code,
        stdout: command_result.stdout,
        stderr: command_result.stderr,
        output_truncated: command_result.output_truncated,
        sudo_user,
        su_user,
        host_fingerprint: verified_host_keys
            .last()
            .map(|item| item.fingerprint.clone())
            .or_else(|| profile.host_fingerprint.clone()),
        host_key_algorithm: verified_host_keys.last().map(|item| item.algorithm.clone()),
        auth_key_fingerprint: auth_key_fingerprints.last().cloned().flatten(),
        verified_host_keys,
    })
}

async fn execute_many_async(
    profile: &HostProfile,
    hosts: &[HostProfile],
    commands: &[String],
    max_concurrency: usize,
    limits: OperationLimits,
) -> Result<RemoteManyResult, RemoteFailure> {
    let (sessions, verified_host_keys, auth_key_fingerprints) =
        connect_chain(profile, hosts, limits).await?;
    let target = sessions
        .last()
        .ok_or_else(|| RemoteFailure::new("INVALID_HOST_CHAIN", "The SSH chain is empty."))?;
    let target_session = Arc::clone(target);
    let capture_budget = CaptureBudget::new(limits.output_bytes.unwrap_or(MAX_CAPTURE_BYTES));
    let command_concurrency = max_concurrency.max(1).min(commands.len().max(1));
    let mut next = 0usize;
    let mut tasks = JoinSet::new();
    let mut results = (0..commands.len())
        .map(|index| RemoteCommandResult {
            index,
            execution: None,
            status: "cancelled",
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            output_truncated: false,
            error_code: Some("COMMAND_CANCELLED"),
            error_message: Some("The command did not start.".into()),
        })
        .collect::<Vec<_>>();

    while next < commands.len() || !tasks.is_empty() {
        while next < commands.len() && tasks.len() < command_concurrency {
            let index = next;
            next += 1;
            let command = commands[index].clone();
            let session = Arc::clone(&target_session);
            let budget = capture_budget.clone();
            tasks.spawn(async move {
                let result = run_with_optional_timeout(
                    limits.command_timeout,
                    "COMMAND_TIMEOUT",
                    "The remote command timed out.",
                    run_command(session.handle.as_ref(), &command, None, &budget),
                )
                .await;
                (index, result)
            });
        }
        let Some(joined) = tasks.join_next().await else {
            break;
        };
        let (index, result) = joined
            .map_err(|error| RemoteFailure::new("COMMAND_WORKER_FAILED", error.to_string()))?;
        results[index] = match result {
            Ok(result) => RemoteCommandResult {
                index,
                execution: None,
                status: if result.exit_code == 0 {
                    "ok"
                } else {
                    "remote_error"
                },
                exit_code: Some(result.exit_code),
                stdout: result.stdout,
                stderr: result.stderr,
                output_truncated: result.output_truncated,
                error_code: None,
                error_message: None,
            },
            Err(error) => {
                session_pool().remove(&target_session);
                session_pool().block_reconnect(limits.batch_scope, &target_session.key);
                RemoteCommandResult {
                    index,
                    execution: None,
                    status: "error",
                    exit_code: None,
                    stdout: String::new(),
                    stderr: String::new(),
                    output_truncated: false,
                    error_code: Some(error.code),
                    error_message: Some(error.message),
                }
            }
        };
    }
    let status = if results.iter().all(|result| result.status == "ok") {
        "ok"
    } else if results.iter().any(|result| result.status == "error") {
        "completed_with_errors"
    } else {
        "completed_with_remote_errors"
    };
    Ok(RemoteManyResult {
        failure: None,
        trace_warning: None,
        status,
        alias: profile.alias.clone(),
        results,
        host_fingerprint: verified_host_keys
            .last()
            .map(|item| item.fingerprint.clone())
            .or_else(|| profile.host_fingerprint.clone()),
        host_key_algorithm: verified_host_keys.last().map(|item| item.algorithm.clone()),
        auth_key_fingerprint: auth_key_fingerprints.last().cloned().flatten(),
        verified_host_keys,
    })
}

/// The chain a call is using, one entry per hop with the retention that hop
/// earned. Dropping it is what ends the call's use of the chain: every hop
/// gets its idle clock refreshed, and hops that are not retained are taken out
/// of the pool and disconnected right here, rather than left for a sweep to
/// discover, so the next call authenticates again no matter who still holds a
/// reference. Inside a batch the unretained hops stay until the batch scope
/// ends, because the batch shares them across its hosts. Hops are leased as
/// they are acquired, so a later hop failing or being cancelled still
/// releases the earlier ones.
struct ChainLease {
    hops: Vec<(Arc<PooledSession>, Option<Retention>)>,
    batch_scope: Option<uuid::Uuid>,
    reused_target: bool,
    /// The login password the target's vault admission read for this call,
    /// so sudo/su answer with it instead of reading the vault again (which
    /// under "every call" would ask for the master password a second time).
    /// Lives only as long as the lease, never in the pool.
    target_vault_password: Option<zeroize::Zeroizing<String>>,
    /// The freshly admitted target profile returned by `connect_chain` so
    /// post-connect sudo/su checks observe any revoked permissions.
    target_profile: Option<HostProfile>,
}

impl ChainLease {
    fn last(&self) -> Option<&Arc<PooledSession>> {
        self.hops.last().map(|(session, _)| session)
    }
}

impl Drop for ChainLease {
    fn drop(&mut self) {
        let pool = session_pool();
        pool.touch(self.hops.iter().map(|(session, _)| session));
        let mut dropped = if self.batch_scope.is_some() {
            Vec::new()
        } else {
            let released = self
                .hops
                .iter()
                .filter(|(_, retention)| retention.is_none())
                .map(|(session, _)| Arc::clone(session))
                .collect::<Vec<_>>();
            pool.evict(&released)
        };
        // Drain in reverse (target before jump) and atomically detect detached
        // sessions whose last Arc just dropped (no TOCTOU race, and zero refs
        // remain held by this lease before `take_unretained` runs).
        let mut handles_to_disconnect = Vec::new();
        for (session, _) in self.hops.drain(..).rev() {
            let mut current = session;
            while let Some(mut inner) = Arc::into_inner(current) {
                let next = inner.parent.take();
                handles_to_disconnect.push(inner.handle);
                match next {
                    Some(parent) => current = parent,
                    None => break,
                }
            }
        }
        if self.batch_scope.is_none() {
            dropped.extend(pool.take_unretained());
        }
        disconnect_sessions(dropped);
        for handle in handles_to_disconnect {
            ssh_runtime().spawn(async move {
                let _ = handle
                    .disconnect(Disconnect::ByApplication, "session released", "")
                    .await;
            });
        }
    }
}

/// Holds the target and all of its jump hops for the lifetime of a channel.
pub(crate) struct ConnectedChain {
    target: Arc<PooledSession>,
    lease: ChainLease,
    verified_host_keys: Vec<VerifiedHostKey>,
}

impl ConnectedChain {
    pub(crate) fn reused_target(&self) -> bool {
        self.lease.reused_target
    }

    /// Dedicated DCFOS tools require a clean PTY, including after interactive help.
    pub(crate) async fn close_device_terminal(&self) -> Result<(), RemoteFailure> {
        let mut slot = self.target.terminal.lock().await;
        if let Some(shell) = slot.take() {
            tokio::time::timeout(Duration::from_secs(1), shell.close())
                .await
                .map_err(|_| {
                    RemoteFailure::new(
                        "CLI_CLOSE_FAILED",
                        "Timed out closing the previous device terminal.",
                    )
                })??;
        }
        Ok(())
    }

    pub(crate) fn evict_target(&self) {
        session_pool().remove(&self.target);
    }

    pub(crate) fn target_handle(&self) -> &client::Handle<ServerKeyObserver> {
        &self.target.handle
    }

    pub(crate) fn verified_host_keys(&self) -> &[VerifiedHostKey] {
        &self.verified_host_keys
    }
}

pub(crate) async fn open_chain(
    host: &HostProfile,
    hosts: &[HostProfile],
    limits: OperationLimits,
) -> Result<ConnectedChain, RemoteFailure> {
    let (mut lease, verified_host_keys, _) = connect_chain(host, hosts, limits).await?;
    let target = lease
        .last()
        .cloned()
        .ok_or_else(|| RemoteFailure::new("INVALID_HOST_CHAIN", "The SSH chain is empty."))?;
    // A channel opened by this caller never needs the vault login password.
    lease.target_vault_password = None;
    Ok(ConnectedChain {
        target,
        lease,
        verified_host_keys,
    })
}

/// Connects (or reuses) every hop of the chain. A hop is retained only when it
/// and every hop before it keep sessions, with the strictest of those limits:
/// a retained jump host keeps its own session even when the target behind it
/// is per-call, and a per-call jump makes everything behind it per-call, since
/// a kept tunnel would let later calls skip that hop's authentication.
async fn connect_chain(
    host: &HostProfile,
    hosts: &[HostProfile],
    limits: OperationLimits,
) -> Result<(ChainLease, Vec<VerifiedHostKey>, Vec<Option<String>>), RemoteFailure> {
    let audit = crate::logging::Span::new("ssh", "open_chain", Some(&host.alias));
    let audit_metrics = |hops, reused| {
        serde_json::json!({
            "pool_reused": reused > 0, "reused_hops": reused, "hops": hops,
            "auth_method": host.ssh_auth.stable_name(),
        })
    };
    let Ok(chain) = resolve_ssh_chain(host, hosts) else {
        let outcome = Err(RemoteFailure::new(
            "INVALID_HOST_CHAIN",
            "The SSH host chain is invalid.",
        ));
        audit.finish(&outcome, || audit_metrics(0, 0));
        return outcome;
    };
    let mut reused = 0;
    let mut sessions = ChainLease {
        hops: Vec::with_capacity(chain.len()),
        batch_scope: limits.batch_scope,
        reused_target: false,
        target_vault_password: None,
        target_profile: None,
    };
    let mut admitted_chain: Vec<HostProfile> = Vec::with_capacity(chain.len());
    let mut verified_host_keys = Vec::with_capacity(chain.len());
    let mut auth_key_fingerprints = Vec::with_capacity(chain.len());
    let tunnel_scope = limits.keepalive.then(uuid::Uuid::new_v4);

    for (index, host) in chain.iter().enumerate() {
        let parent = sessions.last().cloned();
        let hop_audit = crate::logging::Span::new("ssh", "connect_hop", Some(&host.alias));
        let mut timings = HopTimings::default();
        let outcome = Box::pin(pooled_connection(
            host,
            &admitted_chain,
            parent.as_ref(),
            limits,
            tunnel_scope,
            &mut timings,
        ))
        .await;
        reused += usize::from(timings.pool_reused);
        hop_audit.finish(&outcome, || {
            serde_json::json!({
                "pool_reused": timings.pool_reused, "hops": index + 1,
                "auth_method": host.ssh_auth.stable_name(), "tcp_ms": timings.tcp,
                "handshake_ms": timings.handshake, "auth_ms": timings.auth,
                "legacy_ssh_fallback": timings.legacy_ssh_fallback,
            })
        });
        let ConnectedHop {
            session,
            vault_password,
            profile: admitted_host,
            retention,
        } = match outcome {
            Ok(connected) => connected,
            Err(mut error) => {
                if let Some(details) = &mut error.legacy_ssh_needed {
                    details.is_jump = index + 1 < chain.len();
                }
                let outcome = Err(error);
                audit.finish(&outcome, || audit_metrics(chain.len(), reused));
                return outcome;
            }
        };
        sessions.target_vault_password = vault_password;
        sessions.target_profile = Some(admitted_host.clone());
        sessions.reused_target = timings.pool_reused;
        let mut verified = session.verified_host_key.clone();
        verified.alias = admitted_host.alias.clone();
        admitted_chain.push(admitted_host);
        verified_host_keys.push(verified);
        auth_key_fingerprints.push(session.auth_key_fingerprint.clone());
        sessions.hops.push((session, retention));
    }
    let outcome = Ok((sessions, verified_host_keys, auth_key_fingerprints));
    audit.finish(&outcome, || audit_metrics(chain.len(), reused));
    outcome
}

struct ConnectedHop {
    session: Arc<PooledSession>,
    vault_password: Option<zeroize::Zeroizing<String>>,
    profile: HostProfile,
    retention: Option<Retention>,
}

struct AdmittedHop {
    profile: HostProfile,
    admission: Option<vault_hosts::Admission>,
    vault_login: Option<vault_hosts::VaultLogin>,
    vault_password: Option<zeroize::Zeroizing<String>>,
    retention: Option<Retention>,
    key: SessionKey,
}

fn same_hop_transport_config(a: &HostProfile, b: &HostProfile) -> bool {
    a.protocol == b.protocol
        && a.address.trim().eq_ignore_ascii_case(b.address.trim())
        && a.port == b.port
        && a.username.trim() == b.username.trim()
        && a.ssh_auth == b.ssh_auth
        && a.private_key_path.trim() == b.private_key_path.trim()
        && a.agent_key_fingerprint.trim() == b.agent_key_fingerprint.trim()
        && a.host_fingerprint == b.host_fingerprint
        && a.host_key_algorithm == b.host_key_algorithm
        && a.login_password_id == b.login_password_id
        && crate::model::same_vault_ref(a.vault.as_ref(), b.vault.as_ref())
        && a.advanced.allow_legacy_ssh == b.advanced.allow_legacy_ssh
        && a.advanced.network_device == b.advanced.network_device
        && a.auth_persistence == b.auth_persistence
}

fn validate_upstream_hops(
    store: &crate::storage::HostStore,
    admitted_prefix: &[HostProfile],
    limits: OperationLimits,
) -> Result<(), RemoteFailure> {
    for upstream in admitted_prefix {
        let current = store
            .hosts
            .iter()
            .find(|candidate| candidate.id == upstream.id)
            .ok_or_else(|| {
                RemoteFailure::new(
                    "ALIAS_NOT_FOUND",
                    format!(
                        "The jump host {} was removed from the store before connection completed.",
                        upstream.alias
                    ),
                )
            })?;
        if !store.serves(current) {
            let (code, name) = match current.vault_provider() {
                Some(crate::model::VaultProvider::OnePassword) => {
                    ("ONEPASSWORD_DISABLED", "1Password")
                }
                _ => ("BITWARDEN_DISABLED", "Bitwarden"),
            };
            return Err(RemoteFailure::new(
                code,
                format!("{name} was disabled in host settings before connection completed."),
            ));
        }
        if current.is_vault_host() != upstream.is_vault_host() {
            return Err(RemoteFailure::new(
                "PROFILE_INVALID",
                format!(
                    "The jump host {} changed credential store during admission. Retry the call.",
                    upstream.alias
                ),
            ));
        }
        vault_hosts::check_admitted_access(upstream, current, true, limits.approved)?;
        if !same_hop_transport_config(upstream, current) {
            return Err(RemoteFailure::new(
                "HOST_CHANGED",
                format!(
                    "The jump host {} changed while waiting for a connection. Retry the call.",
                    upstream.alias
                ),
            ));
        }
    }
    Ok(())
}

async fn admit_hop(
    host: &HostProfile,
    admitted_prefix: &[HostProfile],
    parent: Option<&Arc<PooledSession>>,
    limits: OperationLimits,
    tunnel_scope: Option<uuid::Uuid>,
) -> Result<Box<AdmittedHop>, RemoteFailure> {
    let mut admission = None;
    let mut vault_login = None;
    let mut vault_password = None;
    let profile = if host.is_vault_host() {
        let admitted = vault_hosts::admit(host).await?;
        vault_hosts::check_admitted_access(
            host,
            &admitted.host,
            limits.enforce_mcp_policy,
            limits.approved,
        )?;
        if limits.enforce_mcp_policy && !admitted_prefix.is_empty() {
            let store = crate::storage::HostStore::load()
                .map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))?;
            validate_upstream_hops(&store, admitted_prefix, limits)?;
        }
        admission = Some(admitted.admission);
        let refreshed = admitted.host;
        let login = admitted.login;
        // Handed to sudo/su only for the account the call was made for; an
        // item whose username moved meanwhile goes back to the vault check.
        if refreshed.username == host.username {
            vault_password = login.password().cloned();
        }
        vault_login = Some(login);
        refreshed
    } else if limits.enforce_mcp_policy {
        let store = crate::storage::HostStore::load()
            .map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))?;
        validate_upstream_hops(&store, admitted_prefix, limits)?;
        let current = store
            .hosts
            .iter()
            .find(|candidate| candidate.id == host.id)
            .ok_or_else(|| {
                RemoteFailure::new(
                    "ALIAS_NOT_FOUND",
                    format!(
                        "The host {} was removed from the store before connection completed.",
                        host.alias
                    ),
                )
            })?;
        if current.is_vault_host() {
            return Err(RemoteFailure::new(
                "PROFILE_INVALID",
                format!(
                    "The host {} moved to a password manager during admission. Retry the call.",
                    host.alias
                ),
            ));
        }
        vault_hosts::check_admitted_access(host, current, true, limits.approved)?;
        current.clone()
    } else {
        host.clone()
    };
    let retention = if limits.retain_sessions {
        chain_retention(admitted_prefix.iter().chain(std::iter::once(&profile)))
    } else {
        None
    };
    let mut key = SessionKey::new(
        &profile,
        parent.map(|session| &session.key),
        admission.as_ref(),
    );
    // A per-call tunnel holds its chain beyond the originating call. Isolate
    // those hops so another call can neither reuse nor release their sessions.
    key.tunnel_scope = tunnel_scope.filter(|_| retention.is_none());
    Ok(Box::new(AdmittedHop {
        profile,
        admission,
        vault_login,
        vault_password,
        retention,
        key,
    }))
}

enum RevalidationOutcome {
    Valid,
    ReAdmit(Box<HostProfile>),
}

/// Re-checks local store policy, upstream jump hops, trust pins, and vault
/// mirror endpoints after awaiting `connection_lock` without triggering a
/// second vault unlock prompt unless the vault endpoint or revision changed.
fn revalidate_hop_after_wait(
    shown: &HostProfile,
    hop: &mut AdmittedHop,
    admitted_prefix: &[HostProfile],
    parent: Option<&Arc<PooledSession>>,
    limits: OperationLimits,
    tunnel_scope: Option<uuid::Uuid>,
) -> Result<RevalidationOutcome, RemoteFailure> {
    let store = crate::storage::HostStore::load()
        .map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))?;
    validate_upstream_hops(&store, admitted_prefix, limits)?;
    let current = store
        .hosts
        .iter()
        .find(|candidate| candidate.id == shown.id)
        .ok_or_else(|| {
            RemoteFailure::new(
                "ALIAS_NOT_FOUND",
                format!(
                    "The host {} was removed from the store before connection completed.",
                    shown.alias
                ),
            )
        })?;
    if !store.serves(current) {
        let (code, name) = match current.vault_provider() {
            Some(crate::model::VaultProvider::OnePassword) => ("ONEPASSWORD_DISABLED", "1Password"),
            _ => ("BITWARDEN_DISABLED", "Bitwarden"),
        };
        return Err(RemoteFailure::new(
            code,
            format!("{name} was disabled in host settings before connection completed."),
        ));
    }
    if current.is_vault_host() != shown.is_vault_host() {
        return Err(RemoteFailure::new(
            "PROFILE_INVALID",
            format!(
                "The host {} changed credential store during admission. Retry the call.",
                shown.alias
            ),
        ));
    }
    vault_hosts::check_admitted_access(shown, current, true, limits.approved)?;
    if shown.is_vault_host() {
        let vault_target_changed = current.protocol != hop.profile.protocol
            || !current
                .address
                .trim()
                .eq_ignore_ascii_case(hop.profile.address.trim())
            || current.port != hop.profile.port
            || current.username.trim() != hop.profile.username.trim()
            || !crate::model::same_vault_ref(current.vault.as_ref(), hop.profile.vault.as_ref());
        if vault_target_changed {
            return Ok(RevalidationOutcome::ReAdmit(Box::new(current.clone())));
        }
    }
    hop.profile = current.clone();
    hop.retention = if limits.retain_sessions {
        chain_retention(admitted_prefix.iter().chain(std::iter::once(&hop.profile)))
    } else {
        None
    };
    hop.key = SessionKey::new(
        &hop.profile,
        parent.map(|session| &session.key),
        hop.admission.as_ref(),
    );
    hop.key.tunnel_scope = tunnel_scope.filter(|_| hop.retention.is_none());
    Ok(RevalidationOutcome::Valid)
}

async fn pooled_connection(
    host: &HostProfile,
    admitted_prefix: &[HostProfile],
    parent: Option<&Arc<PooledSession>>,
    limits: OperationLimits,
    tunnel_scope: Option<uuid::Uuid>,
    timings: &mut HopTimings,
) -> Result<ConnectedHop, RemoteFailure> {
    // A vault-backed host is admitted before the pool is consulted: the item
    // is read afresh (synced per the configured window), so the key and the
    // connection use the endpoint and account the vault holds now, and a
    // retained session is only reused while the vault is still unlocked and
    // the item unchanged.
    let mut hop = Box::pin(admit_hop(
        host,
        admitted_prefix,
        parent,
        limits,
        tunnel_scope,
    ))
    .await?;
    let mut readmissions = 0usize;
    let mut key_changes = 0usize;
    let _guard = loop {
        if hop.key.tunnel_scope.is_some() {
            break None;
        }
        if let Some(session) = session_pool().ready(&hop.key, limits.batch_scope, hop.retention)? {
            timings.pool_reused = true;
            return Ok(ConnectedHop {
                session,
                vault_password: hop.vault_password,
                profile: hop.profile,
                retention: hop.retention,
            });
        }
        let lock = session_pool().connection_lock(&hop.key);
        let guard = lock.lock_owned().await;
        if limits.enforce_mcp_policy {
            let previous_key = hop.key.clone();
            match revalidate_hop_after_wait(
                host,
                &mut hop,
                admitted_prefix,
                parent,
                limits,
                tunnel_scope,
            )? {
                RevalidationOutcome::ReAdmit(fresh_host) => {
                    drop(guard);
                    if readmissions >= 2 {
                        return Err(RemoteFailure::new(
                            "HOST_CHANGED",
                            format!(
                                "The vault host {} kept changing while waiting for a connection. Retry the call.",
                                host.alias
                            ),
                        ));
                    }
                    readmissions += 1;
                    hop = Box::pin(admit_hop(
                        &fresh_host,
                        admitted_prefix,
                        parent,
                        limits,
                        tunnel_scope,
                    ))
                    .await?;
                    vault_hosts::check_admitted_access(
                        host,
                        &hop.profile,
                        limits.enforce_mcp_policy,
                        limits.approved,
                    )?;
                    continue;
                }
                RevalidationOutcome::Valid if hop.key != previous_key => {
                    drop(guard);
                    if key_changes >= 8 {
                        return Err(RemoteFailure::new(
                            "HOST_CHANGED",
                            format!(
                                "The host {} kept changing while waiting for a connection. Retry the call.",
                                host.alias
                            ),
                        ));
                    }
                    key_changes += 1;
                    continue;
                }
                RevalidationOutcome::Valid => {}
            }
        }
        if let Some(session) = session_pool().ready(&hop.key, limits.batch_scope, hop.retention)? {
            timings.pool_reused = true;
            return Ok(ConnectedHop {
                session,
                vault_password: hop.vault_password,
                profile: hop.profile,
                retention: hop.retention,
            });
        }
        break Some(guard);
    };

    let mut chain_ids = parent
        .map(|session| session.chain_ids.clone())
        .unwrap_or_default();
    chain_ids.push(hop.profile.id);
    let pool = Arc::clone(session_pool());
    let (evicted, reservation) = pool.begin_connection(&chain_ids)?;
    for session in evicted {
        let _ = session
            .handle
            .disconnect(Disconnect::ByApplication, "LRU eviction", "")
            .await;
    }
    let connected = Box::pin(connect_one(
        &hop.profile,
        parent,
        hop.key.clone(),
        limits,
        hop.retention,
        hop.vault_login.take(),
        timings,
    ))
    .await;
    if let Err(error) = &connected {
        session_pool().block_reconnect(limits.batch_scope, &hop.key);
        if error.code == "JUMP_CHANNEL_FAILED"
            && let Some(parent) = parent.filter(|parent| parent.handle.is_closed())
        {
            session_pool().remove(parent);
            session_pool().block_reconnect(limits.batch_scope, &parent.key);
        }
    }
    let poolable = hop.retention.is_some() || limits.batch_scope.is_some();
    let result = pool.finish_connection(
        connected,
        hop.retention,
        limits.batch_scope,
        poolable,
        &reservation,
    );
    drop(reservation);
    result.map(|session| ConnectedHop {
        session,
        vault_password: hop.vault_password,
        profile: hop.profile,
        retention: hop.retention,
    })
}

#[derive(Default)]
struct HopTimings {
    pool_reused: bool,
    legacy_ssh_fallback: Option<&'static str>,
    tcp: Option<u64>,
    handshake: Option<u64>,
    auth: Option<u64>,
}

fn stage_start() -> Option<Instant> {
    crate::logging::is_enabled().then(Instant::now)
}

fn stage_ms(start: Option<Instant>) -> Option<u64> {
    start.map(|start| crate::logging::ms(start.elapsed()))
}

const LEGACY_KEX: &[kex::Name] = &[
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G14_SHA1,
    kex::DH_GEX_SHA1,
    kex::DH_G1_SHA1,
];
const LEGACY_HOST_KEYS: &[Algorithm] = &[Algorithm::Dsa];
const LEGACY_CIPHERS: &[cipher::Name] = &[
    cipher::AES_128_GCM,
    cipher::AES_256_CBC,
    cipher::AES_192_CBC,
    cipher::AES_128_CBC,
    cipher::TRIPLE_DES_CBC,
];
const LEGACY_MACS: &[mac::Name] = &[mac::HMAC_SHA1_ETM, mac::HMAC_SHA1];

fn legacy_ssh_can_bridge(kind: &AlgorithmKind, offered: &[String]) -> Option<&'static str> {
    fn overlaps(algorithms: &[impl AsRef<str>], offered: &[String]) -> bool {
        algorithms
            .iter()
            .any(|algorithm| offered.iter().any(|name| name == algorithm.as_ref()))
    }

    let reason = match kind {
        AlgorithmKind::Kex if overlaps(LEGACY_KEX, offered) => "kex",
        AlgorithmKind::Key if overlaps(LEGACY_HOST_KEYS, offered) => "host_key",
        AlgorithmKind::Cipher if overlaps(LEGACY_CIPHERS, offered) => "cipher",
        AlgorithmKind::Mac if overlaps(LEGACY_MACS, offered) => "mac",
        _ => return None,
    };
    Some(reason)
}

fn legacy_ssh_preferences_all() -> Preferred {
    fn append<T: Clone + PartialEq>(list: &mut Vec<T>, extra: &[T]) {
        for item in extra {
            if !list.contains(item) {
                list.push(item.clone());
            }
        }
    }
    let mut preferred = Preferred::default();
    append(preferred.kex.to_mut(), LEGACY_KEX);
    append(preferred.key.to_mut(), LEGACY_HOST_KEYS);
    append(preferred.cipher.to_mut(), LEGACY_CIPHERS);
    append(preferred.mac.to_mut(), LEGACY_MACS);
    preferred
}

async fn handshake_hop(
    host: &HostProfile,
    parent: Option<&Arc<PooledSession>>,
    limits: OperationLimits,
    retention: Option<Retention>,
    timings: &mut HopTimings,
) -> Result<(client::Handle<ServerKeyObserver>, ObservedHostKey), RemoteFailure> {
    // A retained session must survive quiet stretches between calls, so the
    // link is watched with keepalives instead of the first call's command timeout.
    let keepalive = retention.is_some() || limits.batch_scope.is_some() || limits.keepalive;
    let preferred = if host.advanced.allow_legacy_ssh {
        timings.legacy_ssh_fallback = Some("enabled");
        legacy_ssh_preferences_all()
    } else {
        Preferred::default()
    };
    let start = Instant::now();
    let stream = if let Some(parent) = parent {
        run_with_optional_timeout(
            limits.connect_timeout,
            "CONNECT_TIMEOUT",
            "Opening the SSH jump-host channel timed out.",
            async {
                parent
                    .handle
                    .channel_open_direct_tcpip(
                        host.address.clone(),
                        u32::from(host.port),
                        "127.0.0.1",
                        0,
                    )
                    .await
                    .map(|channel| Either::Left(channel.into_stream()))
                    .map_err(|error| RemoteFailure::new("JUMP_CHANNEL_FAILED", error.to_string()))
            },
        )
        .await
    } else {
        run_with_optional_timeout(
            limits.connect_timeout,
            "CONNECT_TIMEOUT",
            "The TCP connection timed out.",
            async {
                TcpStream::connect((host.address.as_str(), host.port))
                    .await
                    .map(|stream| {
                        let _ = stream.set_nodelay(true);
                        Either::Right(stream)
                    })
                    .map_err(|error| RemoteFailure::new("CONNECT_FAILED", error.to_string()))
            },
        )
        .await
    };
    timings.tcp = Some(crate::logging::ms(start.elapsed()));
    let stream = stream?;

    let config = Arc::new(client::Config {
        inactivity_timeout: if keepalive {
            None
        } else {
            limits.command_timeout
        },
        keepalive_interval: keepalive.then(|| host.advanced.keepalive()),
        keepalive_max: RETAINED_KEEPALIVE_MAX,
        nodelay: true,
        preferred,
        ..Default::default()
    });
    let observed = Arc::new(Mutex::new(None));
    let observer = ServerKeyObserver {
        observed: Arc::clone(&observed),
    };
    let start = Instant::now();
    let handshake = run_with_optional_timeout(
        limits.connect_timeout,
        "CONNECT_TIMEOUT",
        if parent.is_some() {
            "The SSH handshake through the jump host timed out."
        } else {
            "The SSH handshake timed out."
        },
        async { Ok(client::connect_stream(config, stream, observer).await) },
    )
    .await;
    timings.handshake = Some(crate::logging::ms(start.elapsed()));
    let session = handshake?.map_err(|error| {
        if !host.advanced.allow_legacy_ssh
            && let russh::Error::NoCommonAlgo { kind, theirs, .. } = &error
            && let Some(reason) = legacy_ssh_can_bridge(kind, theirs)
        {
            return RemoteFailure::legacy_required(host, reason);
        }
        RemoteFailure::new(
            "HANDSHAKE_FAILED",
            format!("{error} (stage=handshake, fresh SSH transport, legacy_enabled={}). No command sent.", host.advanced.allow_legacy_ssh),
        )
    })?;

    let detected = observed
        .lock()
        .map_err(|_| RemoteFailure::new("HOSTKEY_MISSING", "Cannot read the SSH host key."))?
        .clone()
        .ok_or_else(|| {
            RemoteFailure::new("HOSTKEY_MISSING", "The server did not provide a host key.")
        })?;
    Ok((session, detected))
}

async fn connect_one(
    host: &HostProfile,
    parent: Option<&Arc<PooledSession>>,
    key: SessionKey,
    limits: OperationLimits,
    retention: Option<Retention>,
    vault_login: Option<vault_hosts::VaultLogin>,
    timings: &mut HopTimings,
) -> Result<Arc<PooledSession>, RemoteFailure> {
    let (mut session, detected) = handshake_hop(host, parent, limits, retention, timings).await?;
    if host.host_fingerprint.as_deref() != Some(detected.fingerprint.as_str()) {
        let _ = session
            .disconnect(Disconnect::ByApplication, "host key rejected", "")
            .await;
        let retry_not_before = timings
            .legacy_ssh_fallback
            .map(|_| Instant::now() + LEGACY_SSH_RETRY_DELAY);
        return Err(RemoteFailure::host_key(host, detected, retry_not_before));
    }

    let start = stage_start();
    let auth_key_fingerprint = run_with_optional_timeout(
        if host_may_require_interaction(host) {
            vault_hosts::probe::auth_timeout().or(limits.connect_timeout)
        } else {
            limits.connect_timeout
        },
        "AUTH_TIMEOUT",
        "SSH authentication timed out.",
        authenticate(&mut session, host, vault_login),
    )
    .await;
    timings.auth = stage_ms(start);
    let auth_key_fingerprint = auth_key_fingerprint?;
    let mut chain_ids = parent
        .map(|session| session.chain_ids.clone())
        .unwrap_or_default();
    chain_ids.push(host.id);
    Ok(Arc::new(PooledSession {
        key,
        terminal: AsyncMutex::new(None),
        handle: Arc::new(session),
        parent: parent.cloned(),
        verified_host_key: VerifiedHostKey {
            host_id: host.id,
            alias: host.alias.clone(),
            fingerprint: detected.fingerprint,
            algorithm: detected.algorithm,
            verified_at_unix: unix_timestamp(),
        },
        auth_key_fingerprint,
        chain_ids,
    }))
}

async fn authenticate(
    session: &mut client::Handle<ServerKeyObserver>,
    host: &HostProfile,
    vault_login: Option<vault_hosts::VaultLogin>,
) -> Result<Option<String>, RemoteFailure> {
    match host.ssh_auth {
        SshAuth::Password => {
            let password = if host.is_vault_host() {
                // The admission read the item moments ago; only a missing
                // password goes back to the vault (which then reports it).
                let mut login = vault_login;
                match login
                    .as_mut()
                    .and_then(vault_hosts::VaultLogin::take_password)
                {
                    Some(password) => password,
                    None => vault_hosts::resolve_login_password(host, login).await?,
                }
            } else {
                credentials::load(host.id, credentials::login_password_kind(host))
                    .map_err(|error| {
                        RemoteFailure::new("CREDENTIAL_READ_FAILED", error.to_string())
                    })?
                    .ok_or_else(|| {
                        RemoteFailure::new(
                            "CREDENTIAL_MISSING",
                            format!(
                                "No password is saved for {}; open_host_editor for this alias lets the user add one.",
                                host.alias
                            ),
                        )
                    })?
            };
            authenticate_password(session, &host.username, password.as_str())
                .await
                .map(|()| None)
        }
        SshAuth::PrivateKey => {
            let passphrase = credentials::load(host.id, CredentialKind::KeyPassphrase)
                .map_err(|error| RemoteFailure::new("CREDENTIAL_READ_FAILED", error.to_string()))?;
            let key = load_secret_key(
                host.private_key_path.trim(),
                passphrase.as_ref().map(|value| value.as_str()),
            )
            .map_err(|error| {
                RemoteFailure::new(
                    "PRIVATE_KEY_LOAD_FAILED",
                    format!(
                        "Could not read the selected OpenSSH key or FIDO handle: {error}. Use the file-passphrase field only for an encrypted file; enter a hardware PIN only in the FIDO create/recover window."
                    ),
                )
            })?;
            let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
            if fido::is_security_key(&key) {
                // Only the signing/authentication prompt is serialized. Once a
                // session is authenticated, its channels can run concurrently.
                let _hardware_guard = hardware_auth_lock().lock().await;
                let _cross_process_guard = acquire_cross_process_hardware_lock().await?;
                let key = Arc::new(key);
                let public_key = key.public_key().clone();
                let mut signer = fido::FidoSigner::new(key)
                    .map_err(|error| RemoteFailure::new("FIDO_KEY_INVALID", error.to_string()))?;
                let result = session
                    .authenticate_publickey_with(
                        host.username.clone(),
                        public_key,
                        None,
                        &mut signer,
                    )
                    .await
                    .map_err(|error| {
                        RemoteFailure::new("FIDO_SIGNING_FAILED", error.to_string())
                    })?;
                return if result.success() {
                    Ok(Some(fingerprint))
                } else {
                    Err(RemoteFailure::new(
                        "FIDO_AUTH_REJECTED",
                        format!(
                            "The server did not accept the FIDO SSH public key for {}. Authorize the matching public key on that server, then retry.",
                            host.alias
                        ),
                    ))
                };
            }
            let hash = session
                .best_supported_rsa_hash()
                .await
                .map_err(|error| RemoteFailure::new("AUTH_FAILED", error.to_string()))?
                .flatten();
            let result = session
                .authenticate_publickey(
                    host.username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
                .map_err(|error| RemoteFailure::new("AUTH_FAILED", error.to_string()))?;
            if result.success() {
                Ok(Some(fingerprint))
            } else {
                Err(RemoteFailure::new(
                    "AUTH_FAILED",
                    format!(
                        "The server did not accept the selected OpenSSH public key for {}. Authorize the matching public key on that server, then retry.",
                        host.alias
                    ),
                ))
            }
        }
        SshAuth::SshAgent => authenticate_agent(session, host).await.map(Some),
    }
}

type DynamicAgentClient = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

struct LocalAgent {
    client: DynamicAgentClient,
    identities: Vec<AgentIdentity>,
}

#[cfg(windows)]
async fn connect_local_agents() -> Result<Vec<LocalAgent>, RemoteFailure> {
    let mut agents = Vec::new();
    let openssh_error = match AgentClient::connect_named_pipe(WINDOWS_OPENSSH_AGENT_PIPE).await {
        Ok(client) => {
            let mut client = client.dynamic();
            match client.request_identities().await {
                Ok(identities) => {
                    let message = if identities.is_empty() {
                        "no identities".to_owned()
                    } else {
                        "available".to_owned()
                    };
                    agents.push(LocalAgent { client, identities });
                    message
                }
                Err(error) => error.to_string(),
            }
        }
        Err(error) => error.to_string(),
    };

    let pageant_error = match AgentClient::connect_pageant().await {
        Ok(client) => {
            let mut client = client.dynamic();
            match client.request_identities().await {
                Ok(identities) => {
                    let message = if identities.is_empty() {
                        "no identities".to_owned()
                    } else {
                        "available".to_owned()
                    };
                    agents.push(LocalAgent { client, identities });
                    message
                }
                Err(error) => error.to_string(),
            }
        }
        Err(error) => error.to_string(),
    };
    if !agents.is_empty() {
        return Ok(agents);
    }
    Err(RemoteFailure::new(
        "SSH_AGENT_UNAVAILABLE",
        format!(
            "Windows OpenSSH Agent is unavailable ({openssh_error}); Pageant is unavailable ({pageant_error})."
        ),
    ))
}

#[cfg(not(windows))]
async fn connect_local_agents() -> Result<Vec<LocalAgent>, RemoteFailure> {
    Err(RemoteFailure::new(
        "SSH_AGENT_UNAVAILABLE",
        "SSH Agent/Pageant authentication is currently supported only on Windows.",
    ))
}

async fn authenticate_agent(
    session: &mut client::Handle<ServerKeyObserver>,
    host: &HostProfile,
) -> Result<String, RemoteFailure> {
    // Agent identities may be backed by Pageant or a hardware key. Keep the
    // authentication prompt lane single-file without limiting later channels.
    let _hardware_guard = hardware_auth_lock().lock().await;
    let _cross_process_guard = acquire_cross_process_hardware_lock().await?;
    let agents = connect_local_agents().await?;
    if agents.iter().all(|agent| agent.identities.is_empty()) {
        return Err(RemoteFailure::new(
            "SSH_AGENT_NO_KEYS",
            "Neither the running Windows OpenSSH Agent nor Pageant provided an identity.",
        ));
    }

    let requested = host.agent_key_fingerprint.trim();
    let mut matched_requested_key = requested.is_empty();
    let mut seen_fingerprints = HashSet::new();
    for mut agent in agents {
        for identity in agent.identities.into_iter().take(MAX_AGENT_IDENTITIES) {
            let public_key = identity.public_key();
            let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
            if !seen_fingerprints.insert(fingerprint.clone()) {
                continue;
            }
            if !requested.is_empty() && requested != fingerprint {
                continue;
            }
            matched_requested_key = true;
            let hash = if matches!(public_key.algorithm(), Algorithm::Rsa { .. }) {
                session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|error| {
                        RemoteFailure::new("SSH_AGENT_AUTH_FAILED", error.to_string())
                    })?
                    .flatten()
            } else {
                None
            };
            let result = match identity {
                AgentIdentity::PublicKey { key, .. } => {
                    session
                        .authenticate_publickey_with(
                            host.username.clone(),
                            key,
                            hash,
                            &mut agent.client,
                        )
                        .await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    session
                        .authenticate_certificate_with(
                            host.username.clone(),
                            certificate,
                            hash,
                            &mut agent.client,
                        )
                        .await
                }
            }
            .map_err(|error| RemoteFailure::new("SSH_AGENT_SIGNING_REJECTED", error.to_string()))?;
            if result.success() {
                return Ok(fingerprint);
            }
        }
    }

    if !matched_requested_key {
        Err(RemoteFailure::new(
            "SSH_AGENT_KEY_NOT_FOUND",
            format!(
                "The selected SSH Agent/Pageant identity is not currently exposed for {}.",
                host.alias
            ),
        ))
    } else {
        Err(RemoteFailure::new(
            "SSH_AGENT_AUTH_REJECTED",
            format!(
                "The server did not accept any identity exposed by SSH Agent/Pageant for {}.",
                host.alias
            ),
        ))
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn authenticate_password(
    session: &mut client::Handle<ServerKeyObserver>,
    username: &str,
    password: &str,
) -> Result<(), RemoteFailure> {
    if session
        .authenticate_password(username.to_owned(), password.to_owned())
        .await
        .map(|result| result.success())
        .unwrap_or(false)
    {
        return Ok(());
    }

    let mut response = session
        .authenticate_keyboard_interactive_start(username.to_owned(), None)
        .await
        .map_err(|error| RemoteFailure::new("AUTH_FAILED", error.to_string()))?;
    let mut password_sent = false;
    for _ in 0..8 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                return Err(RemoteFailure::new(
                    "AUTH_FAILED",
                    "The server rejected password authentication.",
                ));
            }
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = keyboard_interactive_answers(&prompts, password, &mut password_sent)?;
                response = session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|error| RemoteFailure::new("AUTH_FAILED", error.to_string()))?;
            }
        }
    }
    Err(RemoteFailure::new(
        "AUTH_FAILED",
        "The server sent too many keyboard-interactive prompts.",
    ))
}

/// Answers one keyboard-interactive round. The saved password goes to a single
/// hidden prompt, once: any other prompt (a one-time code, a retry after a
/// rejected password) must not receive it, since that would disclose it to the
/// wrong question or count against a lockout.
fn keyboard_interactive_answers(
    prompts: &[client::Prompt],
    password: &str,
    password_sent: &mut bool,
) -> Result<Vec<String>, RemoteFailure> {
    match prompts {
        [] => Ok(Vec::new()),
        [prompt] if !prompt.echo && !*password_sent => {
            *password_sent = true;
            Ok(vec![password.to_owned()])
        }
        _ => Err(RemoteFailure::new(
            "AUTH_FAILED",
            "The server rejected the password or asked for further keyboard-interactive input (such as a one-time code), which codex-hosts does not answer.",
        )),
    }
}

struct CommandResult {
    exit_code: i32,
    stdout: String,
    stderr: String,
    output_truncated: bool,
}

#[derive(Clone)]
struct CaptureBudget {
    remaining: Arc<AtomicUsize>,
}

impl CaptureBudget {
    fn new(bytes: usize) -> Self {
        Self {
            remaining: Arc::new(AtomicUsize::new(bytes)),
        }
    }

    fn remaining(&self) -> usize {
        self.remaining.load(Ordering::Acquire)
    }

    fn take(&self, requested: usize) -> usize {
        let mut available = self.remaining();
        loop {
            let taken = available.min(requested);
            match self.remaining.compare_exchange_weak(
                available,
                available - taken,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return taken,
                Err(current) => available = current,
            }
        }
    }
}

struct CloseCommandChannel(Option<Arc<russh::ChannelWriteHalf<client::Msg>>>);

impl Drop for CloseCommandChannel {
    fn drop(&mut self) {
        if let Some(writer) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // Cancelling a russh Channel does not close it. Only bounded close
            // cleanup is detached; the command's stdin sender is never detached.
            runtime.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), writer.close()).await;
            });
        }
    }
}

async fn run_command(
    session: &client::Handle<ServerKeyObserver>,
    command: &str,
    stdin: Option<&str>,
    budget: &CaptureBudget,
) -> Result<CommandResult, RemoteFailure> {
    let channel = session
        .channel_open_session()
        .await
        .map_err(|error| RemoteFailure::new("CHANNEL_OPEN_FAILED", error.to_string()))?;
    let (mut reader, writer) = channel.split();
    let writer = Arc::new(writer);
    let mut close_on_cancel = CloseCommandChannel(Some(Arc::clone(&writer)));
    writer
        .exec(true, command.as_bytes())
        .await
        .map_err(|error| RemoteFailure::new("REMOTE_EXEC_FAILED", error.to_string()))?;

    // Keep both directions in this future: timeouts drop input transmission too.
    // A remote command can fill stdout before reading any of its stdin.
    let send_input = async {
        if let Some(input) = stdin {
            writer.data(input.as_bytes()).await?;
            writer.eof().await?;
        }
        Ok::<(), russh::Error>(())
    };
    tokio::pin!(send_input);
    let mut input_done = stdin.is_none();
    let mut input_error = None;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = -1;
    let mut received_exit_status = false;
    let mut output_truncated = false;
    loop {
        let message = tokio::select! {
            result = &mut send_input, if !input_done && !received_exit_status => {
                input_done = true;
                input_error = result.err();
                continue;
            }
            message = reader.wait() => message,
        };
        let Some(message) = message else {
            close_on_cancel.0 = None;
            break;
        };
        match message {
            ChannelMsg::Data { data } => {
                output_truncated |= append_limited(&mut stdout, &data, budget)
            }
            ChannelMsg::ExtendedData { data, .. } => {
                output_truncated |= append_limited(&mut stderr, &data, budget)
            }
            ChannelMsg::ExitStatus { exit_status } => {
                received_exit_status = true;
                exit_code = i32::try_from(exit_status).unwrap_or(-1)
            }
            ChannelMsg::Failure => {
                return Err(RemoteFailure::new(
                    "REMOTE_EXEC_FAILED",
                    "The server rejected the exec request.",
                ));
            }
            ChannelMsg::Close => {
                close_on_cancel.0 = None;
                break;
            }
            _ => {}
        }
    }
    // An early remote exit is authoritative, even if it consumed only part of stdin.
    if !received_exit_status && (input_error.is_some() || !input_done) {
        return Err(RemoteFailure::new(
            "STDIN_WRITE_FAILED",
            "The SSH channel closed before stdin transmission completed.",
        ));
    }
    Ok(CommandResult {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        output_truncated,
    })
}

/// Answers the password prompt sudo or su raises inside the channel loop.
trait PasswordSupplier {
    async fn password_for(
        &mut self,
        username: &str,
    ) -> Result<zeroize::Zeroizing<String>, RemoteFailure>;
}

/// The runtime supplier: Credential Manager, or for a vault host the login
/// password this call's admission already read from its item.
struct ProfilePasswords<'a> {
    profile: &'a HostProfile,
    method: PrivilegeMethod,
    vault_password: Option<&'a zeroize::Zeroizing<String>>,
}

#[derive(Clone, Copy)]
enum PrivilegeMethod {
    Sudo,
    Su,
}

impl PasswordSupplier for ProfilePasswords<'_> {
    async fn password_for(
        &mut self,
        username: &str,
    ) -> Result<zeroize::Zeroizing<String>, RemoteFailure> {
        match self.method {
            PrivilegeMethod::Sudo => {
                crate::sudo::password_for_async(self.profile, username, self.vault_password).await
            }
            PrivilegeMethod::Su => {
                crate::su::password_for_async(self.profile, username, self.vault_password).await
            }
        }
    }
}

/// Tests script the prompt answers with a plain closure.
#[cfg(test)]
struct ScriptedPasswords<F>(F);

#[cfg(test)]
impl<F> PasswordSupplier for ScriptedPasswords<F>
where
    F: FnMut(&str) -> Result<zeroize::Zeroizing<String>, RemoteFailure>,
{
    async fn password_for(
        &mut self,
        username: &str,
    ) -> Result<zeroize::Zeroizing<String>, RemoteFailure> {
        (self.0)(username)
    }
}

#[cfg(test)]
async fn run_sudo<P, F>(
    session: &client::Handle<ServerKeyObserver>,
    launch: crate::sudo::Launch<P>,
    budget: &CaptureBudget,
    password_for: F,
) -> Result<CommandResult, RemoteFailure>
where
    P: crate::sudo::PasswordProtocol,
    F: FnMut(&str) -> Result<zeroize::Zeroizing<String>, RemoteFailure>,
{
    run_sudo_with(session, launch, budget, ScriptedPasswords(password_for)).await
}

async fn run_sudo_with<P, S>(
    session: &client::Handle<ServerKeyObserver>,
    mut launch: crate::sudo::Launch<P>,
    budget: &CaptureBudget,
    mut passwords: S,
) -> Result<CommandResult, RemoteFailure>
where
    P: crate::sudo::PasswordProtocol,
    S: PasswordSupplier,
{
    use crate::sudo::{Frame, Redactor};
    use std::pin::Pin;
    let channel = session
        .channel_open_session()
        .await
        .map_err(|error| RemoteFailure::new("CHANNEL_OPEN_FAILED", error.to_string()))?;
    let (mut reader, writer) = channel.split();
    let writer = Arc::new(writer);
    let mut close_on_cancel = CloseCommandChannel(Some(Arc::clone(&writer)));
    writer
        .exec(true, launch.command.as_bytes())
        .await
        .map_err(|error| RemoteFailure::new("REMOTE_EXEC_FAILED", error.to_string()))?;
    type Sender = Pin<Box<dyn Future<Output = Result<(), russh::Error>> + Send>>;
    let mut sender: Option<Sender> = None;
    let mut stdout_redactor = None::<Redactor>;
    let mut stderr_redactor = None::<Redactor>;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut truncated = false;
    let mut exit_code = None;
    loop {
        let message = tokio::select! {
            result = async { sender.as_mut().expect("guarded sender").await }, if sender.is_some() => {
                sender = None;
                result.map_err(|_| RemoteFailure::new(P::INPUT_FAILED, format!("The {} input channel failed; remote execution may have started.", P::NAME)))?;
                continue;
            }
            message = reader.wait() => message,
        };
        let Some(message) = message else {
            break;
        };
        match message {
            ChannelMsg::Data { data } => {
                let filtered = match &mut stdout_redactor {
                    Some(filter) => filter.feed(&data, false),
                    None => data.to_vec(),
                };
                truncated |= append_limited(&mut stdout, &filtered, budget);
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                // Parse protocol bytes even when the output budget is exhausted.
                let frames = launch.protocol.feed(&data)?;
                for frame in frames {
                    match frame {
                        Frame::Output(data) => {
                            let filtered = match &mut stderr_redactor {
                                Some(filter) => filter.feed(&data, false),
                                None => data,
                            };
                            truncated |= append_limited(&mut stderr, &filtered, budget);
                        }
                        Frame::Authenticate(username) if !launch.protocol.ready_seen() => {
                            let password = passwords.password_for(&username).await?;
                            crate::sudo::validate_password(&password).map_err(|e| {
                                RemoteFailure::new(
                                    P::INVALID_PASSWORD,
                                    e.message.replace("sudo", P::NAME),
                                )
                            })?;
                            stdout_redactor = Some(Redactor::new(&password));
                            stderr_redactor = Some(Redactor::new(&password));
                            let mut line = zeroize::Zeroizing::new(password.as_bytes().to_vec());
                            line.push(b'\n');
                            let writer = Arc::clone(&writer);
                            sender =
                                Some(Box::pin(async move { writer.data(line.as_slice()).await }));
                        }
                        Frame::Ready => {
                            // Drop any pending password write permanently before sending EOF.
                            // No caller stdin is accepted by this protocol.
                            drop(sender.take());
                            let writer = Arc::clone(&writer);
                            let ack = launch.ack.clone();
                            sender = Some(Box::pin(async move {
                                writer.data(ack.as_slice()).await?;
                                writer.eof().await
                            }));
                        }
                        Frame::Authenticate(_) => {}
                    }
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(i32::try_from(exit_status).unwrap_or(-1));
            }
            ChannelMsg::Failure => {
                return Err(RemoteFailure::new(
                    "REMOTE_EXEC_FAILED",
                    format!("The server rejected the {} exec request.", P::NAME),
                ));
            }
            ChannelMsg::Close => {
                close_on_cancel.0 = None;
                break;
            }
            _ => {}
        }
    }
    drop(sender);
    let tail = launch.protocol.finish();
    let stderr_tail = match &mut stderr_redactor {
        Some(filter) => filter.feed(&tail, true),
        None => tail,
    };
    truncated |= append_limited(&mut stderr, &stderr_tail, budget);
    if let Some(filter) = &mut stdout_redactor {
        truncated |= append_limited(&mut stdout, &filter.feed(&[], true), budget);
    }
    if !launch.protocol.ready_seen() {
        let detail: String = String::from_utf8_lossy(&stderr)
            .chars()
            .take(4096)
            .collect();
        return Err(RemoteFailure::new(
            P::START_FAILED,
            format!(
                "The {} READY marker was not received (exit status {exit_code:?}); execution cannot be confirmed. {detail}",
                P::NAME
            ),
        ));
    }
    let exit_code = exit_code.ok_or_else(|| RemoteFailure::new(P::CHANNEL_CLOSED, format!("The SSH channel closed after {} started without an exit status; execution may have completed.", P::NAME)))?;
    Ok(CommandResult {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        output_truncated: truncated,
    })
}

async fn run_with_optional_timeout<T, F>(
    duration: Option<Duration>,
    code: &'static str,
    message: &'static str,
    future: F,
) -> Result<T, RemoteFailure>
where
    F: Future<Output = Result<T, RemoteFailure>>,
{
    if let Some(duration) = duration {
        tokio::time::timeout(duration, future)
            .await
            .map_err(|_| RemoteFailure::new(code, message))?
    } else {
        future.await
    }
}

fn append_limited(output: &mut Vec<u8>, data: &[u8], budget: &CaptureBudget) -> bool {
    let taken = budget.take(data.len());
    output.extend_from_slice(&data[..taken]);
    taken < data.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_downgrade_on_unrelated_or_unsupported_algorithm_lists() {
        assert!(legacy_ssh_can_bridge(&AlgorithmKind::Mac, &["hmac-md5".into()]).is_none());
        assert!(legacy_ssh_can_bridge(&AlgorithmKind::Cipher, &["none".into()]).is_none());
        let fallback = legacy_ssh_preferences_all();
        let reason = legacy_ssh_can_bridge(&AlgorithmKind::Mac, &["hmac-sha1".into()]).unwrap();
        assert_eq!(reason, "mac");
        let preferred = Preferred::default();
        assert!(fallback.key.starts_with(&preferred.key));
        assert!(fallback.key.contains(&Algorithm::Dsa));
        assert!(fallback.mac.contains(&mac::HMAC_SHA1));
        assert!(fallback.cipher.contains(&cipher::TRIPLE_DES_CBC));
        assert!(fallback.kex.contains(&kex::DH_G1_SHA1));
        let mut host = HostProfile::default();
        let key = SessionKey::new(&host, None, None);
        host.advanced.allow_legacy_ssh = true;
        assert_ne!(key, SessionKey::new(&host, None, None));
        assert!(fallback.mac.starts_with(&preferred.mac));
        assert!(fallback.kex.starts_with(&preferred.kex));
        assert!(fallback.cipher.starts_with(&preferred.cipher));
    }

    #[test]
    fn a_rekey_must_present_the_host_key_checked_at_connect() {
        use client::Handler as _;
        let first = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINfwVIII2nJSe0Aa99Vovth3oJBqdje5CXG38MyCA0+L",
        )
        .unwrap();
        let other = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIErjaSqT/i32tua1ssClc448uE9QkYZIwSyqPlCtrb/Z",
        )
        .unwrap();
        let observed = Arc::new(Mutex::new(None));
        let mut observer = ServerKeyObserver {
            observed: Arc::clone(&observed),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert!(observer.check_server_key(&first).await.unwrap());
            assert!(observer.check_server_key(&first).await.unwrap());
            assert!(!observer.check_server_key(&other).await.unwrap());
        });
        let kept = observed.lock().unwrap().clone().unwrap();
        assert_eq!(
            kept.fingerprint,
            first.fingerprint(HashAlg::Sha256).to_string()
        );
    }

    #[test]
    fn total_timeout_cancels_the_wrapped_operation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(run_with_optional_timeout(
            Some(Duration::from_millis(1)),
            TOTAL_TIMEOUT_CODE,
            "timed out",
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(())
            },
        ));
        assert_eq!(result.unwrap_err().code, TOTAL_TIMEOUT_CODE);
    }

    #[test]
    fn legacy_failure_identifies_the_hop_without_serializing_internal_retry_state() {
        let host = HostProfile {
            alias: "router".into(),
            address: "lab.invalid".into(),
            port: 2222,
            ..Default::default()
        };
        let failure = RemoteFailure::legacy_required(&host, "kex");
        let value = serde_json::to_value(&failure).unwrap();
        assert_eq!(value["code"], "SSH_LEGACY_REQUIRED");
        assert_eq!(
            value["legacy_ssh_needed"],
            serde_json::json!({
                "alias": "router", "address": "lab.invalid", "port": 2222,
                "reason": "kex", "is_jump": false,
            })
        );
        assert!(failure.message.contains("Advanced"));
        assert!(
            failure
                .legacy_ssh_needed
                .unwrap()
                .retry_not_before
                .is_some()
        );
        let ordinary = RemoteFailure::new("HANDSHAKE_FAILED", "Handshake failed.");
        assert!(
            serde_json::to_value(ordinary)
                .unwrap()
                .get("legacy_ssh_needed")
                .is_none()
        );
    }

    #[test]
    fn host_key_error_keeps_the_flat_tool_protocol_fields() {
        let host = HostProfile {
            alias: "server".to_owned(),
            host_fingerprint: Some("SHA256:expected".to_owned()),
            host_key_algorithm: Some("ssh-ed25519".to_owned()),
            ..HostProfile::default()
        };
        let value = serde_json::to_value(RemoteFailure::host_key(
            &host,
            ObservedHostKey {
                fingerprint: "SHA256:observed".to_owned(),
                algorithm: "ssh-rsa".to_owned(),
            },
            Some(Instant::now() + LEGACY_SSH_RETRY_DELAY),
        ))
        .unwrap();
        assert_eq!(value["expected_fingerprint"], "SHA256:expected");
        assert_eq!(value["observed_fingerprint"], "SHA256:observed");
        assert_eq!(value["expected_algorithm"], "ssh-ed25519");
        assert_eq!(value["observed_algorithm"], "ssh-rsa");
        assert!(value.get("host_key").is_none());
        assert!(value.get("retry_not_before").is_none());
        assert!(
            value.get("host_id").is_none(),
            "hop identity stays internal"
        );
    }

    #[test]
    fn keyboard_interactive_sends_the_password_to_one_hidden_prompt_only() {
        let prompt = |text: &str, echo| client::Prompt {
            prompt: text.to_owned(),
            echo,
        };
        let mut sent = false;
        assert!(
            keyboard_interactive_answers(&[], "pw", &mut sent)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            keyboard_interactive_answers(&[prompt("Password: ", false)], "pw", &mut sent).unwrap(),
            ["pw"]
        );
        assert!(sent);
        // A second prompt is a retry or a second factor, never the password again.
        assert!(
            keyboard_interactive_answers(&[prompt("Password: ", false)], "pw", &mut sent).is_err()
        );
        let mut fresh = false;
        for prompts in [
            vec![prompt("Passcode or option (1-3): ", true)],
            vec![
                prompt("Password: ", false),
                prompt("Verification code: ", false),
            ],
        ] {
            assert_eq!(
                keyboard_interactive_answers(&prompts, "pw", &mut fresh)
                    .unwrap_err()
                    .code,
                "AUTH_FAILED"
            );
            assert!(!fresh);
        }
    }

    #[test]
    fn capture_limit_reports_discarded_bytes() {
        let budget = CaptureBudget::new(1);
        let mut output = vec![b'x'; MAX_CAPTURE_BYTES - 1];
        assert!(append_limited(&mut output, b"yz", &budget));
        assert_eq!(output.len(), MAX_CAPTURE_BYTES);
        assert_eq!(output.last(), Some(&b'y'));
    }

    #[test]
    fn shared_capture_budget_is_consumed_across_streams() {
        let budget = CaptureBudget::new(3);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        assert!(!append_limited(&mut stdout, b"ab", &budget));
        assert!(append_limited(&mut stderr, b"cd", &budget));
        assert_eq!(stdout, b"ab");
        assert_eq!(stderr, b"c");
    }

    #[test]
    fn connection_pool_limits_match_the_retention_contract() {
        assert_eq!(DEFAULT_RETAINED_CONNECTIONS, 16);
        assert_eq!(MAX_RETAINED_CONNECTIONS, 32);
        assert_eq!(CONNECTION_IDLE_TIMEOUT, Duration::from_secs(300));
    }

    #[test]
    fn hardware_and_agent_profiles_receive_interactive_time() {
        let mut hardware = HostProfile {
            ssh_auth: SshAuth::PrivateKey,
            private_key_path: "id_ecdsa_sk".to_owned(),
            ..HostProfile::default()
        };
        assert!(host_may_require_interaction(&hardware));
        hardware.private_key_path = "id_ed25519".to_owned();
        assert!(!host_may_require_interaction(&hardware));
        hardware.ssh_auth = SshAuth::SshAgent;
        assert!(host_may_require_interaction(&hardware));
    }

    #[test]
    fn batch_scope_blocks_reconnect_until_the_batch_finishes() {
        let pool = SessionPool::default();
        let host = HostProfile::default();
        let key = SessionKey::new(&host, None, None);
        let scope = uuid::Uuid::new_v4();
        pool.block_reconnect(Some(scope), &key);
        let Err(error) = pool.ready(&key, Some(scope), None) else {
            panic!("the blocked batch connection unexpectedly became available");
        };
        assert_eq!(error.code, "SSH_BATCH_RECONNECT_BLOCKED");
        pool.finish_batch_scope(scope);
        assert!(pool.ready(&key, Some(scope), None).unwrap().is_none());
    }

    #[test]
    fn concurrent_requests_for_one_jump_share_the_same_creation_lock() {
        let pool = SessionPool::default();
        let key = SessionKey::new(&HostProfile::default(), None, None);
        let first = pool.connection_lock(&key);
        let second = pool.connection_lock(&key);
        assert!(Arc::ptr_eq(&first, &second));
    }
}
