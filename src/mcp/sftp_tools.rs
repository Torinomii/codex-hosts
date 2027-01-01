use rmcp::RoleServer;
use rmcp::model::ProgressNotificationParam;
use rmcp::service::RequestContext;

use crate::sftp::manager::TransferManager;
use crate::sftp::{
    DirRequest, Direction, InspectionRequest, InspectionResult, ProgressCallback, TransferJob,
    TransferProgress, TransferRequest, TransferResult,
};

use super::*;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct UploadFileParams {
    /// Saved SSH host alias.
    pub(super) alias: String,
    /// Absolute local file path.
    pub(super) local_path: PathBuf,
    /// Remote path. ~ and ~/... resolve relative to the SFTP login directory.
    pub(super) remote_path: String,
    #[serde(default)]
    pub(super) overwrite: bool,
    #[serde(default)]
    pub(super) create_parents: bool,
    /// Optional integer POSIX permission bits.
    #[serde(default)]
    pub(super) mode: Option<u32>,
    /// Stage each upload before publishing. Defaults to true unless resuming.
    #[serde(default)]
    pub(super) atomic: Option<bool>,
    /// Validate and reuse an existing partial destination.
    #[serde(default)]
    pub(super) resume: bool,
    /// Return a transfer ID after validation and any required approval.
    #[serde(default)]
    pub(super) background: bool,
    #[serde(default)]
    pub(super) connect_timeout_ms: Option<u64>,
    /// Optional deadline after approval and queueing, in milliseconds.
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
}

impl From<UploadFileParams> for TransferCall {
    fn from(params: UploadFileParams) -> Self {
        Self {
            alias: params.alias,
            request: TransferJob::File(TransferRequest {
                direction: Direction::Upload,
                local_path: params.local_path,
                remote_path: params.remote_path,
                overwrite: params.overwrite,
                create_parents: params.create_parents,
                mode: params.mode,
                atomic: params.atomic,
                resume: params.resume,
            }),
            background: params.background,
            connect_timeout_ms: params.connect_timeout_ms,
            timeout_ms: params.timeout_ms,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct DownloadFileParams {
    /// Saved SSH host alias.
    pub(super) alias: String,
    /// Absolute local file path.
    pub(super) local_path: PathBuf,
    /// Remote path. ~ and ~/... resolve relative to the SFTP login directory.
    pub(super) remote_path: String,
    #[serde(default)]
    pub(super) overwrite: bool,
    #[serde(default)]
    pub(super) create_parents: bool,
    /// Validate and reuse an existing partial destination.
    #[serde(default)]
    pub(super) resume: bool,
    /// Return a transfer ID after validation and any required approval.
    #[serde(default)]
    pub(super) background: bool,
    #[serde(default)]
    pub(super) connect_timeout_ms: Option<u64>,
    /// Optional deadline after approval and queueing, in milliseconds.
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
}

impl From<DownloadFileParams> for TransferCall {
    fn from(params: DownloadFileParams) -> Self {
        Self {
            alias: params.alias,
            request: TransferJob::File(TransferRequest {
                direction: Direction::Download,
                local_path: params.local_path,
                remote_path: params.remote_path,
                overwrite: params.overwrite,
                create_parents: params.create_parents,
                mode: None,
                atomic: None,
                resume: params.resume,
            }),
            background: params.background,
            connect_timeout_ms: params.connect_timeout_ms,
            timeout_ms: params.timeout_ms,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct UploadDirParams {
    /// Saved SSH host alias.
    pub(super) alias: String,
    /// Absolute local directory path.
    pub(super) local_path: PathBuf,
    /// Remote path. ~ and ~/... resolve relative to the SFTP login directory.
    pub(super) remote_path: String,
    #[serde(default)]
    pub(super) overwrite: bool,
    /// Skip files already present at the destination.
    #[serde(default)]
    pub(super) skip_existing: bool,
    #[serde(default)]
    pub(super) create_parents: bool,
    /// Exclusion globs relative to the source root.
    #[serde(default)]
    pub(super) exclude: Vec<String>,
    /// Defaults to 2000 and is capped at 10000.
    #[serde(default)]
    pub(super) max_files: Option<usize>,
    /// Stage each upload before publishing. Defaults to true unless resuming.
    #[serde(default)]
    pub(super) atomic: Option<bool>,
    /// Validate and reuse an existing partial destination.
    #[serde(default)]
    pub(super) resume: bool,
    /// Return a transfer ID after validation and any required approval.
    #[serde(default)]
    pub(super) background: bool,
    #[serde(default)]
    pub(super) connect_timeout_ms: Option<u64>,
    /// Optional deadline after approval and queueing, in milliseconds.
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
}

impl From<UploadDirParams> for TransferCall {
    fn from(params: UploadDirParams) -> Self {
        Self {
            alias: params.alias,
            request: TransferJob::Directory(DirRequest {
                direction: Direction::Upload,
                local_path: params.local_path,
                remote_path: params.remote_path,
                overwrite: params.overwrite,
                create_parents: params.create_parents,
                skip_existing: params.skip_existing,
                exclude: params.exclude,
                max_files: params.max_files,
                atomic: params.atomic,
                resume: params.resume,
            }),
            background: params.background,
            connect_timeout_ms: params.connect_timeout_ms,
            timeout_ms: params.timeout_ms,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct DownloadDirParams {
    /// Saved SSH host alias.
    pub(super) alias: String,
    /// Absolute local directory path.
    pub(super) local_path: PathBuf,
    /// Remote path. ~ and ~/... resolve relative to the SFTP login directory.
    pub(super) remote_path: String,
    #[serde(default)]
    pub(super) overwrite: bool,
    /// Skip files already present at the destination.
    #[serde(default)]
    pub(super) skip_existing: bool,
    #[serde(default)]
    pub(super) create_parents: bool,
    /// Exclusion globs relative to the source root.
    #[serde(default)]
    pub(super) exclude: Vec<String>,
    /// Defaults to 2000 and is capped at 10000.
    #[serde(default)]
    pub(super) max_files: Option<usize>,
    /// Validate and reuse an existing partial destination.
    #[serde(default)]
    pub(super) resume: bool,
    /// Return a transfer ID after validation and any required approval.
    #[serde(default)]
    pub(super) background: bool,
    #[serde(default)]
    pub(super) connect_timeout_ms: Option<u64>,
    /// Optional deadline after approval and queueing, in milliseconds.
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
}

impl From<DownloadDirParams> for TransferCall {
    fn from(params: DownloadDirParams) -> Self {
        Self {
            alias: params.alias,
            request: TransferJob::Directory(DirRequest {
                direction: Direction::Download,
                local_path: params.local_path,
                remote_path: params.remote_path,
                overwrite: params.overwrite,
                create_parents: params.create_parents,
                skip_existing: params.skip_existing,
                exclude: params.exclude,
                max_files: params.max_files,
                atomic: None,
                resume: params.resume,
            }),
            background: params.background,
            connect_timeout_ms: params.connect_timeout_ms,
            timeout_ms: params.timeout_ms,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct StatParams {
    pub(super) alias: String,
    pub(super) remote_path: String,
    /// Defaults to true.
    #[serde(default)]
    pub(super) follow_symlinks: Option<bool>,
    #[serde(default)]
    pub(super) connect_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ListParams {
    pub(super) alias: String,
    pub(super) remote_path: String,
    /// Defaults to 1000 and is clamped to 1–5000.
    #[serde(default)]
    pub(super) max_entries: Option<usize>,
    #[serde(default)]
    pub(super) connect_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferStatusParams {
    /// Omit to list transfers in this server.
    #[serde(default)]
    pub(super) transfer_id: Option<Uuid>,
    /// Optional host filter when listing transfers.
    #[serde(default)]
    pub(super) alias: Option<String>,
    /// Wait for a single transfer to finish, up to 60000 milliseconds.
    #[serde(default)]
    pub(super) wait_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct TransferCancelParams {
    /// Omit to cancel all active transfers in this server.
    #[serde(default)]
    pub(super) transfer_id: Option<Uuid>,
}

pub(super) struct TransferCall {
    alias: String,
    request: TransferJob,
    background: bool,
    connect_timeout_ms: Option<u64>,
    timeout_ms: Option<u64>,
}

pub(super) async fn transfer(
    server: &Server,
    tool_name: &str,
    call: TransferCall,
    context: RequestContext<RoleServer>,
) -> CallToolResult {
    let (direction, remote) = match &call.request {
        TransferJob::File(request) => (request.direction, &request.remote_path),
        TransferJob::Directory(request) => (request.direction, &request.remote_path),
    };
    let mut activity = activity_for_path(tool_name, &call.alias, direction.name(), remote);
    activity.transfer = Some((call.request.audit(), call.background));
    let admitted = cancellable(context.ct.clone(), async {
        let (store, host) = tool::load_host(&call.alias).await?;
        let prepared = call.request.prepare(&host).await?;
        tool::validate_profile(&host)?;
        if call.background {
            server.transfers.ensure_capacity()?;
        }
        let approved = activity
            .authorize(crate::approval::Review::new(
                std::slice::from_ref(&host),
                &store.hosts,
                vec![prepared.review_summary()],
                None,
                None,
            )?)
            .await?;
        Ok((store, host, prepared, approved))
    })
    .await;
    let (store, host, prepared, approved) = match admitted {
        Ok(admitted) => admitted,
        Err(error) => return activity.finish(Err::<TransferResult, _>(error)),
    };
    let limits = sftp_limits(&host, call.connect_timeout_ms, call.timeout_ms, approved);
    if call.background {
        // Give a long-lived transfer its own transport so it cannot use up
        // session channels on the connection shared by foreground calls.
        let limits = OperationLimits {
            retain_sessions: false,
            keepalive: true,
            ..limits
        };
        let info = prepared.info();
        let mut audit = CallActivity::audit_only(tool_name, Some(&call.alias));
        if let Some(audit) = &mut audit.0 {
            audit.event.id = activity.event.id;
            audit.started = activity.started;
            audit.transfer = activity.transfer;
        }
        let (chain_host_ids, chain_host_aliases) =
            crate::model::resolve_ssh_chain(&host, &store.hosts)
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
        // Keep the activity available for an admission failure, then let the worker own it.
        let mut activity = Some(activity);
        let started = server.transfers.start_with_hosts(
            host.alias.clone(),
            chain_host_ids,
            chain_host_aliases,
            info,
            &context.ct,
            |handle| {
                let mut activity = activity
                    .take()
                    .expect("the admitted transfer has its call activity");
                activity.audit = false;
                async move {
                    activity.running();
                    let outcome = async {
                        let mut result = prepared
                            .run(
                                &host,
                                &store.hosts,
                                limits,
                                handle.cancellation(),
                                Some(handle.progress_callback()),
                                true,
                            )
                            .await?;
                        if let Err(error) = tool::merge_verified_host_keys(
                            &store.hosts,
                            result.verified_host_keys(),
                        )
                        .await
                        {
                            result.set_warning(format!(
                                "Transfer completed, but verified host-key metadata could not be saved: {}",
                                error.message
                            ));
                        }
                        Ok(result)
                    }
                    .await;
                    activity.record_async(&outcome).await;
                    ssh::release_unused_connections();
                    outcome
                }
            },
        );
        return match started {
            Ok(started) => {
                audit.record(
                    &Ok::<_, RemoteFailure>(&started),
                    |started| serde_json::json!({"transfer_id": started.transfer_id}),
                );
                tool_result(&started, false)
            }
            Err(error) => {
                if let Some(audit) = &mut audit.0 {
                    audit.finished = true;
                }
                activity
                    .expect("rejected transfer admission leaves the call activity")
                    .finish(Err::<TransferResult, _>(error))
            }
        };
    }
    let guard = cancellable(context.ct.clone(), async {
        Ok(server.gates.single_host(&host, &store.hosts, 1).await)
    })
    .await;
    let _guard = match guard {
        Ok(guard) => guard,
        Err(error) => return activity.finish(Err::<TransferResult, _>(error)),
    };
    activity.running();
    let (callback, _progress_guard) = progress_callback(&context)
        .map(|(callback, guard)| (Some(callback), Some(guard)))
        .unwrap_or((None, None));
    let outcome = async {
        let mut result = prepared
            .run(&host, &store.hosts, limits, &context.ct, callback, false)
            .await?;
        if let Err(error) =
            tool::merge_verified_host_keys(&store.hosts, result.verified_host_keys()).await
        {
            result.set_warning(format!(
                "Transfer completed, but verified host-key metadata could not be saved: {}",
                error.message
            ));
        }
        Ok(result)
    }
    .await;
    drop(_progress_guard);
    activity.finish(outcome)
}

pub(super) async fn inspect(
    server: &Server,
    call: (&str, &str, String, Option<u64>),
    request: InspectionRequest,
    ct: CancellationToken,
) -> CallToolResult {
    let (tool_name, alias, path, connect_timeout_ms) = call;
    let operation = match request {
        InspectionRequest::Stat {
            follow_symlinks: true,
        } => "stat",
        InspectionRequest::Stat {
            follow_symlinks: false,
        } => "lstat",
        InspectionRequest::List { .. } => "list",
    };
    let activity = activity_for_path(tool_name, alias, operation, &path);
    let outcome = cancellable(ct.clone(), async {
        let (store, host) = tool::load_host(alias).await?;
        request.validate(&host, &path)?;
        tool::validate_profile(&host)?;
        let approved = activity
            .authorize(crate::approval::Review::new(
                std::slice::from_ref(&host),
                &store.hosts,
                vec![format!("sftp {operation} {path:?}")],
                None,
                None,
            )?)
            .await?;
        let _guard = server.gates.single_host(&host, &store.hosts, 1).await;
        activity.running();
        let limits = sftp_limits(&host, connect_timeout_ms, None, approved);
        let result = request.run(path, &host, &store.hosts, limits, &ct).await?;
        tool::merge_verified_host_keys(&store.hosts, result.verified_host_keys()).await?;
        Ok(result)
    })
    .await;
    activity.finish(outcome)
}

pub(super) async fn status(
    manager: &TransferManager,
    params: TransferStatusParams,
    ct: &CancellationToken,
) -> CallToolResult {
    let audit = CallActivity::audit_only("transfer_status", params.alias.as_deref());
    if params.transfer_id.is_none() && params.wait_ms.is_some() {
        return audit.finish(
            Err::<serde_json::Value, _>(RemoteFailure::new(
                "SFTP_INVALID_OPTIONS",
                "wait_ms requires transfer_id.",
            )),
            |_| serde_json::Value::Null,
        );
    }
    if params.transfer_id.is_some() && params.alias.is_some() {
        return audit.finish(
            Err::<serde_json::Value, _>(RemoteFailure::new(
                "SFTP_INVALID_OPTIONS",
                "alias cannot be combined with transfer_id.",
            )),
            |_| serde_json::Value::Null,
        );
    }
    let load_visible = || -> Result<tool::VisibleHostSet, RemoteFailure> {
        let store = HostStore::load()
            .map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))?;
        Ok(tool::VisibleHostSet::from_store(&store))
    };
    let is_hidden = |snapshot: &crate::sftp::manager::TransferSnapshot,
                     visible: &tool::VisibleHostSet| {
        visible.hides_chain(
            snapshot.chain_host_ids(),
            snapshot.chain_host_aliases(),
            snapshot.host_alias(),
            snapshot.verified_host_keys(),
        )
    };
    let outcome = match params.transfer_id {
        Some(id) => {
            let initial_visible = load_visible();
            match initial_visible {
                Err(error) => Err(error),
                Ok(visible) => {
                    let pre = manager
                        .status(id, Duration::ZERO, ct)
                        .await
                        .and_then(|snapshot| {
                            if is_hidden(&snapshot, &visible) {
                                Err(RemoteFailure::new(
                                    "HOST_HIDDEN",
                                    "A host for this transfer is hidden from Codex in its profile.",
                                ))
                            } else {
                                Ok(())
                            }
                        });
                    match pre {
                        Err(error) => Err(error),
                        Ok(()) => {
                            let waited = manager
                                .status(
                                    id,
                                    Duration::from_millis(params.wait_ms.unwrap_or(0).min(60_000)),
                                    ct,
                                )
                                .await;
                            match waited {
                                Err(error) => Err(error),
                                Ok(transfer) => load_visible().and_then(|fresh_visible| {
                                    if is_hidden(&transfer, &fresh_visible) {
                                        Err(RemoteFailure::new(
                                            "HOST_HIDDEN",
                                            "A host for this transfer is hidden from Codex in its profile.",
                                        ))
                                    } else {
                                        Ok(serde_json::json!({"status": "ok", "transfer": transfer}))
                                    }
                                }),
                            }
                        }
                    }
                }
            }
        }
        None => load_visible().map(|visible| {
            let all = manager.list(None);
            let hidden_active = all
                .iter()
                .filter(|transfer| is_hidden(transfer, &visible) && transfer.is_active())
                .count();
            let visible_transfers: Vec<_> = manager
                .list(params.alias.as_deref())
                .into_iter()
                .filter(|transfer| !is_hidden(transfer, &visible))
                .collect();
            let mut body = serde_json::json!({"status": "ok", "transfers": visible_transfers});
            if hidden_active > 0
                && params.alias.is_none()
                && let Some(obj) = body.as_object_mut()
            {
                obj.insert(
                    "hidden_active_count".into(),
                    serde_json::json!(hidden_active),
                );
            }
            body
        }),
    };
    if ct.is_cancelled() && outcome.is_ok() {
        audit.record(
            &Err::<(), _>(RemoteFailure::new("CANCELLED", "The wait was cancelled.")),
            |_| serde_json::Value::Null,
        );
        finish(outcome)
    } else {
        audit.finish(outcome, |_| serde_json::Value::Null)
    }
}

pub(super) fn cancel(manager: &TransferManager, params: TransferCancelParams) -> CallToolResult {
    let audit = CallActivity::audit_only("transfer_cancel", None);
    let outcome = manager.cancel(params.transfer_id);
    audit.record(
        &outcome,
        |count| serde_json::json!({"cancelled": count, "transfer_id": params.transfer_id}),
    );
    finish(outcome.map(|cancelled| serde_json::json!({"status": "ok", "cancelled": cancelled})))
}

fn sftp_limits(
    host: &HostProfile,
    connect_ms: Option<u64>,
    timeout_ms: Option<u64>,
    approved: bool,
) -> OperationLimits {
    let mut limits = host_limits(host, connect_ms, None, approved);
    limits.command_timeout = None;
    limits.total_timeout = timeout_ms.map(tool::timeout_duration);
    limits
}

fn activity_for_path(tool: &str, alias: &str, operation: &str, path: &str) -> CallActivity {
    let mut activity = CallActivity::new(tool, [alias], "");
    activity.event.detail = Some(format!("{operation} {path:?}").chars().take(240).collect());
    activity
}

impl ActivityResult for TransferResult {
    fn audit_metrics(&self) -> serde_json::Value {
        self.audit_metrics()
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
    }
}

impl ActivityResult for InspectionResult {
    fn audit_metrics(&self) -> serde_json::Value {
        self.audit_metrics()
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
    }
}

struct ProgressGuard(tokio::task::JoinHandle<()>);

impl Drop for ProgressGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn progress_callback(
    context: &RequestContext<RoleServer>,
) -> Option<(ProgressCallback, ProgressGuard)> {
    let token = context.meta.get_progress_token()?;
    let peer = context.peer.clone();
    let ct = context.ct.clone();
    let (sender, mut receiver) = tokio::sync::watch::channel(TransferProgress::default());
    let task = tokio::spawn(async move {
        let mut last = None;
        loop {
            tokio::select! {
                biased;
                _ = ct.cancelled() => break,
                changed = receiver.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
            }
            let progress = receiver.borrow_and_update().clone();
            let bytes = progress
                .bytes_transferred
                .saturating_add(progress.resumed_from_bytes);
            if last.is_some_and(|last| bytes <= last) {
                continue;
            }
            last = Some(bytes);
            let mut update = ProgressNotificationParam::new(token.clone(), bytes as f64);
            if let Some(total) = progress.total_bytes {
                update = update.with_total(total.max(bytes) as f64);
            }
            if let Some(file) = progress.current_file {
                update = update.with_message(format!("{file:?}"));
            }
            if peer.notify_progress(update).await.is_err() {
                break;
            }
            tokio::select! {
                biased;
                _ = ct.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(300)) => {}
            }
        }
    });
    Some((
        Arc::new(move |progress| {
            sender.send_replace(progress);
        }),
        ProgressGuard(task),
    ))
}
