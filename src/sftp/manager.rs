use std::collections::VecDeque;
use std::sync::{Mutex, Weak};

use uuid::Uuid;

use super::*;

pub(crate) const MAX_BACKGROUND_TRANSFERS: usize = 16;
const MAX_HISTORY: usize = 32;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TransferKind {
    File,
    Directory,
}

pub(crate) struct TransferInfo {
    pub(crate) direction: Direction,
    pub(crate) kind: TransferKind,
    pub(crate) local_path: PathBuf,
    pub(crate) remote_path: String,
    pub(crate) total_bytes: Option<u64>,
    pub(crate) total_files: Option<usize>,
    pub(crate) audit: super::TransferAudit,
}

#[derive(Serialize)]
pub(crate) struct BackgroundTransferStarted {
    schema_version: u32,
    status: &'static str,
    pub(crate) transfer_id: Uuid,
    host_alias: String,
    direction: Direction,
    kind: TransferKind,
    local_path: PathBuf,
    remote_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total_files: Option<usize>,
}

#[derive(Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum TransferState {
    Connecting,
    Running,
    Completed,
    Cancelled,
    Failed {
        code: &'static str,
        message: Box<str>,
    },
}

impl TransferState {
    fn is_active(&self) -> bool {
        matches!(self, Self::Connecting | Self::Running)
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct TransferSnapshot {
    pub(crate) id: Uuid,
    #[serde(skip)]
    audit: super::TransferAudit,
    #[serde(skip)]
    chain_host_ids: Vec<Uuid>,
    #[serde(skip)]
    chain_host_aliases: Vec<String>,
    host_alias: String,
    direction: Direction,
    kind: TransferKind,
    local_path: PathBuf,
    remote_path: String,
    resolved_remote_path: Option<String>,
    state: TransferState,
    bytes_transferred: u64,
    resumed_from_bytes: u64,
    total_bytes: Option<u64>,
    percent: Option<f64>,
    bytes_per_sec: u64,
    eta_ms: Option<u64>,
    files_transferred: usize,
    total_files: Option<usize>,
    files_skipped: usize,
    directories_created: usize,
    symlinks_skipped: usize,
    current_file: Option<String>,
    sha256: Option<String>,
    duration_ms: u128,
    verified_host_keys: Vec<VerifiedHostKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<String>,
}

impl TransferSnapshot {
    pub(crate) fn chain_host_ids(&self) -> &[Uuid] {
        &self.chain_host_ids
    }

    pub(crate) fn chain_host_aliases(&self) -> &[String] {
        &self.chain_host_aliases
    }

    pub(crate) fn host_alias(&self) -> &str {
        &self.host_alias
    }

    pub(crate) fn verified_host_keys(&self) -> &[VerifiedHostKey] {
        &self.verified_host_keys
    }

    pub(crate) fn is_active(&self) -> bool {
        self.state.is_active()
    }

    fn audit_event(&self, event: &'static str, status: &str, error_code: Option<&str>) {
        crate::logging::record("sftp", event, || {
            let mut metrics = self.audit.metrics(true);
            if let Some(fields) = metrics.as_object_mut() {
                fields.extend([
                    ("transfer_id".into(), serde_json::json!(self.id)),
                    (
                        "bytes_transferred".into(),
                        serde_json::json!(self.bytes_transferred),
                    ),
                    (
                        "resumed_from_bytes".into(),
                        serde_json::json!(self.resumed_from_bytes),
                    ),
                    (
                        "bytes_per_sec".into(),
                        serde_json::json!(self.bytes_per_sec),
                    ),
                    (
                        "files_transferred".into(),
                        serde_json::json!(self.files_transferred),
                    ),
                    (
                        "files_skipped".into(),
                        serde_json::json!(self.files_skipped),
                    ),
                    (
                        "symlinks_skipped".into(),
                        serde_json::json!(self.symlinks_skipped),
                    ),
                    ("sha256".into(), serde_json::json!(self.sha256)),
                ]);
            }
            crate::logging::Fields {
                host: Some(&self.host_alias),
                status: Some(status),
                error_code,
                duration_ms: Some(u64::try_from(self.duration_ms).unwrap_or(u64::MAX)),
                ..Default::default()
            }
            .with_metrics(metrics)
        });
    }

    fn progress(&mut self, progress: TransferProgress) {
        self.state = TransferState::Running;
        self.resolved_remote_path = progress.resolved_remote_path;
        self.bytes_transferred = progress.bytes_transferred;
        self.resumed_from_bytes = progress.resumed_from_bytes;
        self.total_bytes = progress.total_bytes.or(self.total_bytes);
        self.duration_ms = progress.elapsed.as_millis();
        self.files_transferred = progress.files_transferred;
        self.total_files = progress.total_files.or(self.total_files);
        self.files_skipped = progress.files_skipped;
        self.directories_created = progress.directories_created;
        self.symlinks_skipped = progress.symlinks_skipped;
        self.current_file = progress.current_file;
        let handled = self
            .bytes_transferred
            .saturating_add(self.resumed_from_bytes);
        self.percent = self
            .total_bytes
            .filter(|total| *total > 0)
            .map(|total| (handled as f64 * 100.0 / total as f64).min(100.0));
        self.bytes_per_sec =
            (self.bytes_transferred as f64 / progress.elapsed.as_secs_f64().max(0.001)) as u64;
        self.eta_ms = self
            .total_bytes
            .filter(|_| self.bytes_per_sec > 0)
            .map(|total| {
                (total.saturating_sub(handled) as f64 * 1000.0 / self.bytes_per_sec as f64) as u64
            });
    }

    fn finish(&mut self, result: Result<TransferResult, RemoteFailure>, elapsed: Duration) {
        self.duration_ms = elapsed.as_millis();
        self.eta_ms = None;
        self.current_file = None;
        self.state = match result {
            Ok(result) => {
                self.verified_host_keys = result.verified_host_keys().to_vec();
                self.warning = result.warning().map(str::to_owned);
                match result {
                    TransferResult::File(file) => {
                        self.resolved_remote_path = Some(file.resolved_remote_path);
                        self.sha256 = Some(file.sha256);
                        self.bytes_transferred = file.bytes_transferred;
                        self.resumed_from_bytes = file.resumed_from_bytes;
                        self.files_transferred = 1;
                        self.total_bytes = Some(file.bytes_transferred + file.resumed_from_bytes);
                    }
                    TransferResult::Directory(dir) => {
                        self.resolved_remote_path = Some(dir.resolved_remote_path);
                        self.bytes_transferred = dir.bytes_transferred;
                        self.resumed_from_bytes = dir.resumed_from_bytes;
                        self.files_transferred = dir.files_transferred;
                        self.files_skipped = dir.files_skipped;
                        self.directories_created = dir.directories_created;
                        self.symlinks_skipped = dir.symlinks_skipped;
                    }
                }
                self.bytes_per_sec =
                    (self.bytes_transferred as f64 / elapsed.as_secs_f64().max(0.001)) as u64;
                self.percent = Some(100.0);
                TransferState::Completed
            }
            Err(error) if error.code == "CANCELLED" => {
                if let Some(detail) = error
                    .message
                    .strip_prefix("The SFTP operation was cancelled.")
                    .map(str::trim)
                    .filter(|note| !note.is_empty())
                {
                    self.warning = Some(match self.warning.take() {
                        Some(existing) => format!("{existing} {detail}"),
                        None => detail.to_owned(),
                    });
                }
                TransferState::Cancelled
            }
            Err(error) => TransferState::Failed {
                code: error.code,
                message: error.message,
            },
        };
    }
}

struct Entry {
    id: Uuid,
    cancel: CancellationToken,
    snapshot: watch::Sender<TransferSnapshot>,
    started: Instant,
}

#[derive(Clone)]
pub(crate) struct TransferHandle(Arc<Entry>);

impl TransferHandle {
    pub(crate) fn cancellation(&self) -> &CancellationToken {
        &self.0.cancel
    }

    pub(crate) fn progress_callback(&self) -> ProgressCallback {
        let entry = Arc::clone(&self.0);
        Arc::new(move |progress| {
            entry
                .snapshot
                .send_modify(|snapshot| snapshot.progress(progress))
        })
    }
}

#[derive(Default)]
struct Registry {
    // In creation order, with terminal IDs tracked independently in completion order.
    entries: Vec<Arc<Entry>>,
    history: VecDeque<Uuid>,
    active: usize,
}

#[derive(Default)]
pub(crate) struct TransferManager {
    registry: Arc<Mutex<Registry>>,
}

impl TransferManager {
    pub(crate) fn ensure_capacity(&self) -> Result<(), RemoteFailure> {
        if lock(&self.registry).active >= MAX_BACKGROUND_TRANSFERS {
            return Err(RemoteFailure::new(
                "TRANSFER_LIMIT",
                "All 16 background transfer slots are in use.",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn start<Fut>(
        &self,
        host_alias: String,
        info: TransferInfo,
        work: impl FnOnce(TransferHandle) -> Fut,
    ) -> Result<BackgroundTransferStarted, RemoteFailure>
    where
        Fut: Future<Output = Result<TransferResult, RemoteFailure>> + Send + 'static,
    {
        let ct = CancellationToken::new();
        self.start_with_hosts(host_alias, Vec::new(), Vec::new(), info, &ct, work)
    }

    pub(crate) fn start_with_hosts<Fut>(
        &self,
        host_alias: String,
        chain_host_ids: Vec<Uuid>,
        chain_host_aliases: Vec<String>,
        info: TransferInfo,
        request_ct: &CancellationToken,
        work: impl FnOnce(TransferHandle) -> Fut,
    ) -> Result<BackgroundTransferStarted, RemoteFailure>
    where
        Fut: Future<Output = Result<TransferResult, RemoteFailure>> + Send + 'static,
    {
        let mut registry = lock(&self.registry);
        if request_ct.is_cancelled() {
            return Err(RemoteFailure::new(
                "CANCELLED",
                "The SFTP transfer request was cancelled before registration.",
            ));
        }
        if registry.active >= MAX_BACKGROUND_TRANSFERS {
            return Err(RemoteFailure::new(
                "TRANSFER_LIMIT",
                "All 16 background transfer slots are in use.",
            ));
        }

        let id = Uuid::new_v4();
        let started = BackgroundTransferStarted {
            schema_version: crate::tool::SCHEMA_VERSION,
            status: "started",
            transfer_id: id,
            host_alias: host_alias.clone(),
            direction: info.direction,
            kind: info.kind,
            local_path: info.local_path.clone(),
            remote_path: info.remote_path.clone(),
            total_bytes: info.total_bytes,
            total_files: info.total_files,
        };
        let (snapshot, _) = watch::channel(TransferSnapshot {
            id,
            audit: info.audit,
            chain_host_ids,
            chain_host_aliases,
            host_alias,
            direction: info.direction,
            kind: info.kind,
            local_path: info.local_path,
            remote_path: info.remote_path,
            resolved_remote_path: None,
            state: TransferState::Connecting,
            bytes_transferred: 0,
            resumed_from_bytes: 0,
            total_bytes: info.total_bytes,
            percent: None,
            bytes_per_sec: 0,
            eta_ms: None,
            files_transferred: 0,
            total_files: info.total_files,
            files_skipped: 0,
            directories_created: 0,
            symlinks_skipped: 0,
            current_file: None,
            sha256: None,
            duration_ms: 0,
            verified_host_keys: Vec::new(),
            warning: None,
        });
        let entry = Arc::new(Entry {
            id,
            cancel: CancellationToken::new(),
            snapshot,
            started: Instant::now(),
        });
        registry.entries.push(Arc::clone(&entry));
        registry.active += 1;
        drop(registry);
        entry
            .snapshot
            .borrow()
            .audit_event("background_started", "started", None);
        let publication = Publication {
            registry: Arc::downgrade(&self.registry),
            entry,
            finished: false,
        };
        let task = work(TransferHandle(Arc::clone(&publication.entry)));
        let call_session = crate::bitwarden::detach_call_session();
        tokio::spawn(crate::bitwarden::with_owned_call_session(
            call_session,
            async move {
                let result = task.await;
                publication.finish(result);
            },
        ));
        Ok(started)
    }

    pub(crate) async fn status(
        &self,
        id: Uuid,
        wait: Duration,
        cancellation: &CancellationToken,
    ) -> Result<TransferSnapshot, RemoteFailure> {
        let entry = self.find(id)?;
        let mut snapshot = entry.snapshot.subscribe();
        if !wait.is_zero() {
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => {}
                _ = tokio::time::timeout(wait, snapshot.wait_for(|state| !state.state.is_active())) => {}
            }
        }
        Ok(entry.view())
    }

    pub(crate) fn list(&self, alias: Option<&str>) -> Vec<TransferSnapshot> {
        lock(&self.registry)
            .entries
            .iter()
            .rev()
            .filter(|entry| {
                alias.is_none_or(|alias| {
                    alias
                        .trim()
                        .eq_ignore_ascii_case(entry.snapshot.borrow().host_alias.trim())
                })
            })
            .map(|entry| entry.view())
            .collect()
    }

    pub(crate) fn cancel(&self, id: Option<Uuid>) -> Result<usize, RemoteFailure> {
        if let Some(id) = id {
            return Ok(usize::from(self.find(id)?.cancel()));
        }
        Ok(lock(&self.registry)
            .entries
            .iter()
            .filter(|entry| entry.cancel())
            .count())
    }

    pub(crate) async fn shutdown(&self) {
        let _ = self.cancel(None);
        let entries = lock(&self.registry).entries.clone();
        // Leave time for a cancelled upload to remove its stage before stdio exits.
        let _ = tokio::time::timeout(Duration::from_secs(4), async {
            for entry in entries {
                let _ = entry
                    .snapshot
                    .subscribe()
                    .wait_for(|snapshot| !snapshot.state.is_active())
                    .await;
            }
        })
        .await;
    }

    fn find(&self, id: Uuid) -> Result<Arc<Entry>, RemoteFailure> {
        lock(&self.registry)
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
            .ok_or_else(|| {
                RemoteFailure::new(
                    "TRANSFER_NOT_FOUND",
                    "The transfer ID is unknown to this server.",
                )
            })
    }
}

impl Drop for TransferManager {
    fn drop(&mut self) {
        let _ = self.cancel(None);
    }
}

impl Entry {
    fn view(&self) -> TransferSnapshot {
        let mut snapshot = self.snapshot.borrow().clone();
        if snapshot.state.is_active() {
            snapshot.duration_ms = self.started.elapsed().as_millis();
        }
        snapshot
    }

    fn cancel(&self) -> bool {
        // Serialize repeated cancellation requests with terminal publication.
        let mut cancelled = false;
        self.snapshot.send_if_modified(|snapshot| {
            if snapshot.state.is_active() && !self.cancel.is_cancelled() {
                self.cancel.cancel();
                cancelled = true;
                snapshot.audit_event("transfer_cancel", "cancelled", None);
            }
            false
        });
        cancelled
    }
}

struct Publication {
    registry: Weak<Mutex<Registry>>,
    entry: Arc<Entry>,
    finished: bool,
}

impl Publication {
    fn finish(mut self, result: Result<TransferResult, RemoteFailure>) {
        self.publish(result);
    }

    fn publish(&mut self, result: Result<TransferResult, RemoteFailure>) {
        self.finished = true;
        let registry = self.registry.upgrade();
        let mut registry = registry.as_deref().map(lock);
        self.entry.snapshot.send_modify(|snapshot| {
            snapshot.finish(result, self.entry.started.elapsed());
            let (status, code) = match &snapshot.state {
                TransferState::Cancelled => ("cancelled", Some("CANCELLED")),
                TransferState::Failed { code, .. } => ("failed", Some(*code)),
                _ => ("completed", None),
            };
            snapshot.audit_event("background_finished", status, code);
        });
        if let Some(registry) = registry.as_mut() {
            registry.active -= 1;
            registry.history.push_back(self.entry.id);
            if registry.history.len() > MAX_HISTORY
                && let Some(id) = registry.history.pop_front()
            {
                registry.entries.retain(|entry| entry.id != id);
            }
        }
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(Err(if self.entry.cancel.is_cancelled() {
                RemoteFailure::new("CANCELLED", "The SFTP operation was cancelled.")
            } else {
                failed("The background transfer ended unexpectedly.")
            }));
        }
    }
}

fn lock(registry: &Mutex<Registry>) -> std::sync::MutexGuard<'_, Registry> {
    registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> TransferInfo {
        TransferInfo {
            direction: Direction::Upload,
            kind: TransferKind::File,
            local_path: "file.bin".into(),
            remote_path: "~/target".into(),
            total_bytes: Some(8),
            total_files: Some(1),
            audit: super::super::TransferAudit::new(Direction::Upload, Some(true), false),
        }
    }

    async fn until_cancelled(transfer: TransferHandle) -> Result<TransferResult, RemoteFailure> {
        transfer.cancellation().cancelled().await;
        Err(RemoteFailure::new(
            "CANCELLED",
            "The test transfer was cancelled.",
        ))
    }

    #[tokio::test]
    async fn publishes_started_running_and_terminal_snapshots_to_waiters() {
        let manager = TransferManager::default();
        let (send_progress, progress) = tokio::sync::oneshot::channel();
        let (complete, completed) = tokio::sync::oneshot::channel();
        let started = manager
            .start("example".into(), info(), |handle| async move {
                let callback = handle.progress_callback();
                callback(TransferProgress {
                    bytes_transferred: 3,
                    resumed_from_bytes: 1,
                    elapsed: Duration::from_secs(1),
                    total_bytes: Some(8),
                    resolved_remote_path: Some("/home/target".into()),
                    ..Default::default()
                });
                send_progress.send(()).unwrap();
                completed.await.unwrap();
                Ok(TransferResult::File(FileTransferResult {
                    schema_version: 1,
                    status: "ok",
                    host_alias: "example".into(),
                    direction: Direction::Upload,
                    protocol: "sftp",
                    local_path: info().local_path,
                    remote_path: info().remote_path,
                    resolved_remote_path: "/home/target".into(),
                    bytes_transferred: 7,
                    resumed_from_bytes: 1,
                    sha256: "012345".into(),
                    duration_ms: 1000,
                    verified_host_keys: Vec::new(),
                    warning: None,
                }))
            })
            .unwrap();
        assert_eq!(started.status, "started");
        assert_eq!(started.total_bytes, Some(8));
        let id = started.transfer_id;
        progress.await.unwrap();
        let ct = CancellationToken::new();
        let running = manager
            .status(id, Duration::from_millis(1), &ct)
            .await
            .unwrap();
        assert!(matches!(running.state, TransferState::Running));
        assert_eq!(running.percent, Some(50.0));
        assert_eq!(running.bytes_per_sec, 3);
        assert_eq!(manager.list(Some(" EXAMPLE ")).len(), 1);
        ct.cancel();
        let early = manager
            .status(id, Duration::from_secs(60), &ct)
            .await
            .unwrap();
        assert!(early.state.is_active());
        complete.send(()).unwrap();
        let terminal = manager
            .status(id, Duration::from_secs(1), &CancellationToken::new())
            .await
            .unwrap();
        assert!(matches!(terminal.state, TransferState::Completed));
        assert_eq!(terminal.percent, Some(100.0));
        assert_eq!(terminal.sha256.as_deref(), Some("012345"));
        assert_eq!(terminal.resumed_from_bytes, 1);
        assert_eq!(manager.cancel(Some(id)).unwrap(), 0);
    }

    #[tokio::test]
    async fn capacity_cancel_and_history_stay_bounded_and_preserve_newest_first() {
        let manager = TransferManager::default();
        let mut ids = Vec::new();
        for _ in 0..MAX_BACKGROUND_TRANSFERS {
            ids.push(
                manager
                    .start("fixture".into(), info(), until_cancelled)
                    .unwrap()
                    .transfer_id,
            );
        }
        assert_eq!(manager.list(None)[0].id, *ids.last().unwrap());
        assert_eq!(
            manager
                .start("fixture".into(), info(), until_cancelled)
                .err()
                .unwrap()
                .code,
            "TRANSFER_LIMIT"
        );
        assert_eq!(manager.cancel(Some(ids[0])).unwrap(), 1);
        assert_eq!(manager.cancel(Some(ids[0])).unwrap(), 0);
        assert_eq!(manager.cancel(None).unwrap(), MAX_BACKGROUND_TRANSFERS - 1);
        let ct = CancellationToken::new();
        for id in &ids {
            let snapshot = manager
                .status(*id, Duration::from_secs(1), &ct)
                .await
                .unwrap();
            assert!(matches!(snapshot.state, TransferState::Cancelled));
        }
        for _ in 0..=MAX_HISTORY {
            let started = manager
                .start("retained".into(), info(), |_| async {
                    Err(failed("A test transfer failed."))
                })
                .unwrap();
            let snapshot = manager
                .status(started.transfer_id, Duration::from_secs(1), &ct)
                .await
                .unwrap();
            assert!(matches!(
                snapshot.state,
                TransferState::Failed {
                    code: "SFTP_FAILED",
                    ..
                }
            ));
        }
        assert_eq!(manager.list(Some("retained")).len(), MAX_HISTORY);
        assert_eq!(manager.list(None).len(), MAX_HISTORY);
        assert_eq!(
            manager.cancel(Some(ids[0])).unwrap_err().code,
            "TRANSFER_NOT_FOUND"
        );
        assert_eq!(
            manager
                .status(ids[0], Duration::ZERO, &ct)
                .await
                .err()
                .unwrap()
                .code,
            "TRANSFER_NOT_FOUND"
        );
    }

    #[tokio::test]
    async fn dropping_the_manager_signals_the_active_worker() {
        let manager = TransferManager::default();
        let (cancelled, observed) = tokio::sync::oneshot::channel();
        manager
            .start("fixture".into(), info(), |handle| async move {
                let result = until_cancelled(handle).await;
                cancelled.send(()).unwrap();
                result
            })
            .unwrap();
        drop(manager);
        tokio::time::timeout(Duration::from_secs(1), observed)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn round17_m14_pre_cancelled_request_never_registers_or_spawns_transfer() {
        let manager = TransferManager::default();
        let ct = CancellationToken::new();
        ct.cancel();
        let spawned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&spawned);
        let err = manager
            .start_with_hosts(
                "fixture".into(),
                vec![Uuid::new_v4()],
                vec!["fixture".into()],
                info(),
                &ct,
                move |handle| async move {
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    until_cancelled(handle).await
                },
            )
            .err()
            .unwrap();
        assert_eq!(err.code, "CANCELLED");
        assert!(manager.list(None).is_empty());
        tokio::task::yield_now().await;
        assert!(!spawned.load(std::sync::atomic::Ordering::SeqCst));
    }
}
