use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::model::{
    DEFAULT_LOOPBACK, HostProfile, PortForwardRule, Protocol, resolve_ssh_chain,
    validate_forward_endpoints,
};
use crate::ssh::{self, ConnectedChain, OperationLimits, RemoteFailure, VerifiedHostKey};

pub(crate) const MAX_TUNNELS: usize = 16;
pub(crate) const MAX_STREAMS_PER_TUNNEL: usize = 64;
const MAX_TUNNEL_HISTORY: usize = MAX_TUNNELS;

#[derive(Clone)]
pub(crate) struct TunnelSpec {
    pub(crate) local_bind: String,
    pub(crate) local_port: u16,
    pub(crate) remote_host: String,
    pub(crate) remote_port: u16,
    pub(crate) label: String,
}

impl Default for TunnelSpec {
    fn default() -> Self {
        Self {
            local_bind: DEFAULT_LOOPBACK.into(),
            local_port: 0,
            remote_host: DEFAULT_LOOPBACK.into(),
            remote_port: 0,
            label: String::new(),
        }
    }
}

impl TunnelSpec {
    pub(crate) fn validate(&self) -> Result<(SocketAddr, &str), RemoteFailure> {
        let (ip, host) =
            validate_forward_endpoints(&self.local_bind, &self.remote_host, self.remote_port)
                .map_err(|message| RemoteFailure::new("TUNNEL_INVALID_SPEC", message))?;
        Ok((SocketAddr::new(ip, self.local_port), host))
    }

    pub(crate) fn preset(&self) -> Result<PortForwardRule, RemoteFailure> {
        let (addr, host) = self.validate()?;
        Ok(PortForwardRule {
            id: Uuid::new_v4(),
            label: self.label.trim().into(),
            local_bind: addr.ip().to_string(),
            local_port: addr.port(),
            remote_host: host.into(),
            remote_port: self.remote_port,
        })
    }
}

impl From<&PortForwardRule> for TunnelSpec {
    fn from(rule: &PortForwardRule) -> Self {
        Self {
            local_bind: rule.local_bind.clone(),
            local_port: rule.local_port,
            remote_host: rule.remote_host.clone(),
            remote_port: rule.remote_port,
            label: rule.label.clone(),
        }
    }
}

pub(crate) fn require_ssh(host: &HostProfile) -> Result<(), RemoteFailure> {
    if host.protocol == Protocol::Ssh {
        Ok(())
    } else {
        Err(RemoteFailure::new(
            "UNSUPPORTED_PROTOCOL",
            "Port forwarding requires an SSH host.",
        ))
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum TunnelState {
    Running,
    Stopped,
    Failed {
        code: &'static str,
        message: Box<str>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TunnelSnapshot {
    pub(crate) id: Uuid,
    pub(crate) host_id: Uuid,
    pub(crate) host_alias: String,
    pub(crate) label: String,
    pub(crate) local_addr: SocketAddr,
    pub(crate) remote_host: String,
    pub(crate) remote_port: u16,
    pub(crate) state: TunnelState,
    pub(crate) active_connections: usize,
    pub(crate) total_connections: u64,
    pub(crate) bytes_tx: u64,
    pub(crate) bytes_rx: u64,
    pub(crate) verified_host_keys: Vec<VerifiedHostKey>,
}

impl TunnelSnapshot {
    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "tunnel_id": self.id, "local_addr": self.local_addr,
            "remote_addr": remote_address(&self.remote_host, self.remote_port),
            "total_connections": self.total_connections,
            "bytes_tx": self.bytes_tx, "bytes_rx": self.bytes_rx,
        })
    }
}

pub(crate) fn url_hint(local_addr: SocketAddr) -> String {
    format!("http://{local_addr}")
}

pub(crate) fn remote_address(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct TunnelEntry {
    id: Uuid,
    chain_host_ids: Mutex<Vec<Uuid>>,
    chain_host_aliases: Mutex<Vec<String>>,
    cancel: CancellationToken,
    done: watch::Sender<bool>,
    // During SSH setup, there is no published snapshot.
    snapshot: Mutex<Option<TunnelSnapshot>>,
    active: AtomicUsize,
    total: AtomicU64,
    tx: AtomicU64,
    rx: AtomicU64,
}

impl TunnelEntry {
    fn audit(
        &self,
        event: &'static str,
        status: &'static str,
        code: Option<&'static str>,
        elapsed: Option<Duration>,
    ) {
        if crate::logging::is_enabled()
            && let Some(snapshot) = self.snapshot()
        {
            crate::logging::record("tunnel", event, || {
                crate::logging::Fields {
                    host: Some(&snapshot.host_alias),
                    status: Some(status),
                    error_code: code,
                    duration_ms: elapsed.map(crate::logging::ms),
                    ..Default::default()
                }
                .with_metrics(snapshot.audit_metrics())
            });
        }
    }

    fn snapshot(&self) -> Option<TunnelSnapshot> {
        let mut snapshot = lock(&self.snapshot).clone()?;
        snapshot.active_connections = self.active.load(Relaxed);
        snapshot.total_connections = self.total.load(Relaxed);
        snapshot.bytes_tx = self.tx.load(Relaxed);
        snapshot.bytes_rx = self.rx.load(Relaxed);
        Some(snapshot)
    }

    fn involves(&self, host_id: Uuid) -> bool {
        lock(&self.chain_host_ids).contains(&host_id)
    }

    fn all_hosts_valid(&self, valid_ssh_ids: &HashSet<Uuid>) -> bool {
        lock(&self.chain_host_ids)
            .iter()
            .all(|id| valid_ssh_ids.contains(id))
    }

    fn live(&self) -> bool {
        lock(&self.snapshot)
            .as_ref()
            .is_none_or(|snapshot| matches!(snapshot.state, TunnelState::Running))
    }

    fn cancel(&self) -> bool {
        self.live() && !self.cancel.is_cancelled() && {
            self.audit("tunnel_stop", "completed", None, None);
            self.cancel.cancel();
            true
        }
    }

    async fn wait_done(&self) {
        let mut rx = self.done.subscribe();
        let _ = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|done| *done)).await;
    }
}

pub(crate) struct TunnelManager {
    entries: Mutex<Vec<Arc<TunnelEntry>>>,
    capacity: Arc<Semaphore>,
    on_change: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            capacity: Arc::new(Semaphore::new(MAX_TUNNELS)),
            on_change: None,
        }
    }
}

impl TunnelManager {
    pub(crate) fn with_notifier(on_change: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            capacity: Arc::new(Semaphore::new(MAX_TUNNELS)),
            on_change: Some(on_change),
        }
    }

    fn notify(&self) {
        if let Some(on_change) = &self.on_change {
            on_change();
        }
    }
    pub(crate) async fn start(
        &self,
        host: &HostProfile,
        hosts: &[HostProfile],
        spec: TunnelSpec,
        limits: OperationLimits,
        cancellation: &CancellationToken,
    ) -> Result<TunnelSnapshot, RemoteFailure> {
        let bound = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(cancelled()),
            bound = self.bind(host, hosts, spec) => bound?,
        };
        bound.connect(hosts, limits, cancellation).await
    }

    pub(crate) async fn bind<'a>(
        &'a self,
        host: &'a HostProfile,
        hosts: &[HostProfile],
        spec: TunnelSpec,
    ) -> Result<BoundTunnel<'a>, RemoteFailure> {
        let audit = crate::logging::Span::new("tunnel", "tunnel_start", Some(&host.alias));
        let mut outcome = self.bind_listener(host, hosts, spec).await;
        match &mut outcome {
            Ok(bound) => bound.audit = Some(audit),
            Err(_) => audit.finish(&outcome, || serde_json::Value::Null),
        }
        outcome
    }

    async fn bind_listener<'a>(
        &'a self,
        host: &'a HostProfile,
        hosts: &[HostProfile],
        spec: TunnelSpec,
    ) -> Result<BoundTunnel<'a>, RemoteFailure> {
        let (bind_addr, remote_host) = spec.validate()?;
        require_ssh(host)?;
        let (chain_ids, chain_aliases) = resolve_ssh_chain(host, hosts)
            .map(|chain| {
                (
                    chain.iter().map(|hop| hop.id).collect(),
                    chain
                        .iter()
                        .map(|hop| hop.alias.trim().to_ascii_lowercase())
                        .collect(),
                )
            })
            .unwrap_or_else(|_| (vec![host.id], vec![host.alias.trim().to_ascii_lowercase()]));
        let (reservation, permit) = self.reserve(chain_ids, chain_aliases)?;
        let listener = TcpListener::bind(bind_addr).await.map_err(|_| {
            RemoteFailure::new(
                "TUNNEL_BIND_FAILED",
                "The local forwarding address could not be bound.",
            )
        })?;
        let local_addr = listener.local_addr().map_err(|_| {
            RemoteFailure::new(
                "TUNNEL_BIND_FAILED",
                "The bound local forwarding address could not be read.",
            )
        })?;
        Ok(BoundTunnel {
            audit: None,
            host,
            listener,
            reservation,
            permit,
            label: spec.label.trim().into(),
            local_addr,
            remote_host: remote_host.into(),
            remote_port: spec.remote_port,
        })
    }

    fn reserve(
        &self,
        chain_host_ids: Vec<Uuid>,
        chain_host_aliases: Vec<String>,
    ) -> Result<(Reservation<'_>, OwnedSemaphorePermit), RemoteFailure> {
        let mut entries = lock(&self.entries);
        let permit = Arc::clone(&self.capacity)
            .try_acquire_owned()
            .map_err(|_| {
                RemoteFailure::new(
                    "TUNNEL_LIMIT",
                    format!("All {MAX_TUNNELS} tunnel slots are in use."),
                )
            })?;
        let mut history = 0;
        entries.reverse();
        entries.retain(|entry| {
            if entry.live() {
                return true;
            }
            history += 1;
            history <= MAX_TUNNEL_HISTORY
        });
        entries.reverse();
        let (done, _) = watch::channel(false);
        let entry = Arc::new(TunnelEntry {
            id: Uuid::new_v4(),
            chain_host_ids: Mutex::new(chain_host_ids),
            chain_host_aliases: Mutex::new(chain_host_aliases),
            cancel: CancellationToken::new(),
            done,
            snapshot: Mutex::new(None),
            active: AtomicUsize::new(0),
            total: AtomicU64::new(0),
            tx: AtomicU64::new(0),
            rx: AtomicU64::new(0),
        });
        entries.push(Arc::clone(&entry));
        Ok((
            Reservation {
                manager: self,
                entry,
            },
            permit,
        ))
    }

    pub(crate) fn list(&self) -> Vec<TunnelSnapshot> {
        lock(&self.entries)
            .iter()
            .filter_map(|entry| entry.snapshot())
            .collect()
    }

    pub(crate) fn list_with_hosts(&self) -> Vec<(Vec<Uuid>, Vec<String>, TunnelSnapshot)> {
        lock(&self.entries)
            .iter()
            .filter_map(|entry| {
                let snapshot = entry.snapshot()?;
                let hosts = lock(&entry.chain_host_ids).clone();
                let aliases = lock(&entry.chain_host_aliases).clone();
                Some((hosts, aliases, snapshot))
            })
            .collect()
    }

    pub(crate) fn running_count(&self) -> usize {
        lock(&self.entries)
            .iter()
            .filter(|entry| {
                lock(&entry.snapshot)
                    .as_ref()
                    .is_some_and(|snapshot| matches!(snapshot.state, TunnelState::Running))
            })
            .count()
    }

    pub(crate) fn stop(&self, id: Uuid) -> Option<bool> {
        let entries = lock(&self.entries);
        entries.iter().find(|entry| entry.id == id).map(|entry| {
            let stopped = entry.cancel();
            if stopped {
                self.notify();
            }
            stopped
        })
    }

    pub(crate) async fn stop_async(&self, id: Uuid) -> Option<bool> {
        let (entry, stopped) = {
            let entries = lock(&self.entries);
            let entry = entries.iter().find(|entry| entry.id == id).cloned()?;
            let stopped = entry.cancel();
            (entry, stopped)
        };
        if stopped {
            self.notify();
        }
        entry.wait_done().await;
        Some(stopped)
    }

    pub(crate) fn stop_for_host(&self, host_id: Uuid) -> usize {
        self.stop_matching(|entry| entry.involves(host_id))
    }

    pub(crate) async fn stop_for_host_ids_async(&self, host_id: Uuid) -> Vec<Uuid> {
        self.stop_matching_ids_async(|entry| entry.involves(host_id))
            .await
    }

    pub(crate) fn stop_unless_hosts_valid(&self, valid_ssh_ids: &HashSet<Uuid>) -> usize {
        self.stop_matching(|entry| !entry.all_hosts_valid(valid_ssh_ids))
    }

    pub(crate) fn stop_all(&self) -> usize {
        self.stop_matching(|_| true)
    }

    pub(crate) async fn stop_all_async(&self) -> usize {
        self.stop_matching_async(|_| true).await
    }

    pub(crate) async fn stop_all_ids_async(&self) -> Vec<Uuid> {
        self.stop_matching_ids_async(|_| true).await
    }

    pub(crate) async fn shutdown(&self) {
        let _ = self.stop_all_async().await;
    }

    fn stop_matching(&self, matches: impl Fn(&TunnelEntry) -> bool) -> usize {
        let stopped = lock(&self.entries)
            .iter()
            .filter(|entry| matches(entry) && entry.cancel())
            .count();
        if stopped > 0 {
            self.notify();
        }
        stopped
    }

    async fn stop_matching_async(&self, matches: impl Fn(&TunnelEntry) -> bool) -> usize {
        self.stop_matching_ids_async(matches).await.len()
    }

    async fn stop_matching_ids_async(&self, matches: impl Fn(&TunnelEntry) -> bool) -> Vec<Uuid> {
        let matched: Vec<_> = {
            let entries = lock(&self.entries);
            entries
                .iter()
                .filter(|entry| matches(entry))
                .map(|entry| {
                    let newly_stopped = entry.cancel();
                    (Arc::clone(entry), newly_stopped)
                })
                .collect()
        };
        let stopped_ids: Vec<Uuid> = matched
            .iter()
            .filter(|(_, newly)| *newly)
            .map(|(entry, _)| entry.id)
            .collect();
        if !stopped_ids.is_empty() {
            self.notify();
        }
        for (entry, _) in matched {
            entry.wait_done().await;
        }
        stopped_ids
    }

    pub(crate) fn dismiss(&self, id: Uuid) {
        lock(&self.entries).retain(|entry| entry.id != id || entry.live());
    }
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Holds the local port and the manager slot while the caller gets approval.
pub(crate) struct BoundTunnel<'a> {
    audit: Option<crate::logging::Span<'a>>,
    host: &'a HostProfile,
    listener: TcpListener,
    reservation: Reservation<'a>,
    permit: OwnedSemaphorePermit,
    label: String,
    local_addr: SocketAddr,
    remote_host: String,
    remote_port: u16,
}

impl BoundTunnel<'_> {
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) async fn cancelled(&self) -> RemoteFailure {
        self.reservation.entry.cancel.cancelled().await;
        cancelled()
    }

    pub(crate) async fn connect(
        mut self,
        hosts: &[HostProfile],
        mut limits: OperationLimits,
        cancellation: &CancellationToken,
    ) -> Result<TunnelSnapshot, RemoteFailure> {
        if let Ok(resolved) = resolve_ssh_chain(self.host, hosts) {
            let mut ids = lock(&self.reservation.entry.chain_host_ids);
            *ids = resolved.iter().map(|hop| hop.id).collect();
            let mut aliases = lock(&self.reservation.entry.chain_host_aliases);
            *aliases = resolved
                .iter()
                .map(|hop| hop.alias.trim().to_ascii_lowercase())
                .collect();
        }
        limits.keepalive = true;
        limits.command_timeout = None;
        let chain = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(cancelled()),
            error = self.cancelled() => Err(error),
            result = ssh::open_chain(self.host, hosts, limits) => result,
        };
        let chain = match chain {
            Ok(chain) => chain,
            Err(error) => {
                let outcome = Err(error);
                if let Some(audit) = self.audit.take() {
                    audit.finish(&outcome, || serde_json::Value::Null);
                }
                return outcome;
            }
        };
        let entry = Arc::clone(&self.reservation.entry);
        let on_change = self.reservation.manager.on_change.clone();
        let snapshot = TunnelSnapshot {
            id: entry.id,
            host_id: self.host.id,
            host_alias: self.host.alias.clone(),
            label: self.label,
            local_addr: self.local_addr,
            remote_host: self.remote_host,
            remote_port: self.remote_port,
            state: TunnelState::Running,
            active_connections: 0,
            total_connections: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            verified_host_keys: chain.verified_host_keys().to_vec(),
        };
        {
            let mut slot = lock(&entry.snapshot);
            if entry.cancel.is_cancelled() || cancellation.is_cancelled() {
                let outcome = Err(cancelled());
                if let Some(audit) = self.audit.take() {
                    audit.finish(&outcome, || snapshot.audit_metrics());
                }
                return outcome;
            }
            *slot = Some(snapshot.clone());
        }
        if let Some(audit) = self.audit.take() {
            audit.finish(&Ok(()), || snapshot.audit_metrics());
        }
        ssh::runtime().spawn(supervise(
            entry,
            self.listener,
            chain,
            snapshot.remote_host.clone(),
            snapshot.remote_port,
            self.permit,
            on_change,
        ));
        Ok(snapshot)
    }
}

struct Reservation<'a> {
    manager: &'a TunnelManager,
    entry: Arc<TunnelEntry>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let pending = lock(&self.entry.snapshot).is_none();
        if pending {
            lock(&self.manager.entries).retain(|entry| entry.id != self.entry.id);
            self.entry.done.send_replace(true);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn cancelled() -> RemoteFailure {
    RemoteFailure::new("CANCELLED", "Port forwarding was cancelled.")
}

async fn supervise(
    entry: Arc<TunnelEntry>,
    listener: TcpListener,
    chain: ConnectedChain,
    remote_host: String,
    remote_port: u16,
    _capacity: OwnedSemaphorePermit,
    on_change: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let started = std::time::Instant::now();
    let chain = Arc::new(chain);
    let permits = Arc::new(Semaphore::new(MAX_STREAMS_PER_TUNNEL));
    let mut streams = JoinSet::new();
    let mut check = tokio::time::interval(Duration::from_secs(1));
    let state = loop {
        tokio::select! {
            biased;
            _ = entry.cancel.cancelled() => break TunnelState::Stopped,
            _ = check.tick() => {
                if chain.target_handle().is_closed() {
                    break TunnelState::Failed {
                        code: "TUNNEL_DISCONNECTED",
                        message: "The SSH transport closed unexpectedly.".into(),
                    };
                }
            }
            _ = streams.join_next(), if !streams.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break TunnelState::Failed {
                        code: "TUNNEL_FAILED",
                        message: "The local forwarding listener failed.".into(),
                    },
                };
                let _ = stream.set_nodelay(true);
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    continue;
                };
                streams.spawn(forward(
                    Arc::clone(&entry),
                    Arc::clone(&chain),
                    stream,
                    peer,
                    remote_host.clone(),
                    remote_port,
                    permit,
                ));
            }
        }
    };
    drop(listener);
    entry.cancel.cancel();
    while streams.join_next().await.is_some() {}
    drop(chain);
    let (status, code) = match &state {
        TunnelState::Failed { code, .. } => ("failed", Some(*code)),
        _ => ("completed", None),
    };
    if let Some(snapshot) = lock(&entry.snapshot).as_mut() {
        snapshot.state = state;
    }
    entry.audit("tunnel_ended", status, code, Some(started.elapsed()));
    drop(_capacity);
    entry.done.send_replace(true);
    if let Some(on_change) = on_change {
        on_change();
    }
}

async fn forward(
    entry: Arc<TunnelEntry>,
    chain: Arc<ConnectedChain>,
    stream: TcpStream,
    peer: SocketAddr,
    host: String,
    port: u16,
    _permit: OwnedSemaphorePermit,
) {
    tokio::select! {
        biased;
        _ = entry.cancel.cancelled() => {}
        _ = async {
            let channel = chain.target_handle().channel_open_direct_tcpip(
                host, u32::from(port), peer.ip().to_string(), u32::from(peer.port())
            ).await?;
            let _active = ActiveConnection::new(&entry);
            let mut channel = channel.into_stream();
            let (mut local_read, local_write) = stream.into_split();
            let (mut remote_read, remote_write) = tokio::io::split(&mut channel);
            let mut sent = CountedWriter(remote_write, &entry.tx);
            let mut received = CountedWriter(local_write, &entry.rx);
            tokio::try_join!(
                async {
                    tokio::io::copy(&mut local_read, &mut sent).await?;
                    sent.shutdown().await
                },
                async {
                    tokio::io::copy(&mut remote_read, &mut received).await?;
                    received.shutdown().await
                },
            )?;
            Ok::<(), russh::Error>(())
        } => {}
    }
}

struct ActiveConnection<'a>(&'a AtomicUsize);

impl<'a> ActiveConnection<'a> {
    fn new(entry: &'a TunnelEntry) -> Self {
        entry.total.fetch_add(1, Relaxed);
        entry.active.fetch_add(1, Relaxed);
        Self(&entry.active)
    }
}

impl Drop for ActiveConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

struct CountedWriter<'a, W>(W, &'a AtomicU64);

impl<W: AsyncWrite + Unpin> AsyncWrite for CountedWriter<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write(context, bytes);
        if let Poll::Ready(Ok(written)) = result {
            self.1.fetch_add(written as u64, Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests;
