//! Bounded SFTP v3 transfers over an authenticated SSH channel.

mod dir;
mod file;
mod glob;
mod inspection;
pub(crate) mod manager;
mod protocol;

#[cfg(test)]
mod tests;

pub(crate) use dir::{DirRequest, DirTransferResult};
pub(crate) use inspection::{InspectionRequest, InspectionResult};
use protocol::*;

use std::fs::File;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::model::{HostProfile, Protocol};
use crate::ssh::{self, OperationLimits, RemoteFailure, VerifiedHostKey};

const CHUNK_SIZE: usize = 65_536;
const WINDOW: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(75);

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Direction {
    Upload,
    Download,
}

impl Direction {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

pub(crate) struct TransferRequest {
    pub(crate) direction: Direction,
    pub(crate) local_path: PathBuf,
    pub(crate) remote_path: String,
    pub(crate) overwrite: bool,
    pub(crate) create_parents: bool,
    pub(crate) mode: Option<u32>,
    pub(crate) atomic: Option<bool>,
    pub(crate) resume: bool,
}

pub(crate) enum TransferJob {
    File(TransferRequest),
    Directory(DirRequest),
}

pub(crate) enum PreparedJob {
    File(PreparedTransfer),
    Directory(dir::PreparedDir),
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum TransferResult {
    File(FileTransferResult),
    Directory(DirTransferResult),
}

impl TransferResult {
    pub(crate) fn audit_metrics(&self) -> serde_json::Value {
        match self {
            Self::File(file) => file.audit_metrics(),
            Self::Directory(dir) => transfer_log_metrics(
                dir.bytes_transferred,
                dir.resumed_from_bytes,
                dir.files_transferred,
                dir.files_skipped,
                dir.symlinks_skipped,
                None,
                dir.duration_ms,
            ),
        }
    }

    pub(crate) fn verified_host_keys(&self) -> &[VerifiedHostKey] {
        match self {
            Self::File(result) => &result.verified_host_keys,
            Self::Directory(result) => &result.verified_host_keys,
        }
    }

    pub(crate) fn set_warning(&mut self, warning: String) {
        let slot = match self {
            Self::File(result) => &mut result.warning,
            Self::Directory(result) => &mut result.warning,
        };
        match slot {
            Some(existing) => {
                existing.push(' ');
                existing.push_str(&warning);
            }
            None => *slot = Some(warning),
        }
    }

    pub(crate) fn warning(&self) -> Option<&str> {
        match self {
            Self::File(result) => result.warning.as_deref(),
            Self::Directory(result) => result.warning.as_deref(),
        }
    }
}

fn transfer_log_metrics(
    bytes: u64,
    resumed: u64,
    files: usize,
    skipped: usize,
    symlinks: usize,
    sha256: Option<&str>,
    duration: u128,
) -> serde_json::Value {
    serde_json::json!({
        "bytes_transferred": bytes, "resumed_from_bytes": resumed,
        "bytes_per_sec": (bytes as f64 * 1000.0 / duration.max(1) as f64) as u64,
        "files_transferred": files, "files_skipped": skipped, "symlinks_skipped": symlinks,
        "sha256": sha256,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct TransferAudit {
    direction: Direction,
    atomic: bool,
    resume: bool,
}

impl TransferAudit {
    fn new(direction: Direction, atomic: Option<bool>, resume: bool) -> Self {
        Self {
            direction,
            atomic: direction == Direction::Download || atomic.unwrap_or(!resume),
            resume,
        }
    }

    pub(crate) fn metrics(self, background: bool) -> serde_json::Value {
        serde_json::json!({
            "direction": self.direction, "atomic": self.atomic, "resume": self.resume,
            "background": background,
        })
    }
}

impl TransferJob {
    pub(crate) fn audit(&self) -> TransferAudit {
        match self {
            Self::File(r) => TransferAudit::new(r.direction, r.atomic, r.resume),
            Self::Directory(r) => TransferAudit::new(r.direction, r.atomic, r.resume),
        }
    }

    pub(crate) async fn prepare(self, host: &HostProfile) -> Result<PreparedJob, RemoteFailure> {
        match self {
            Self::File(request) => request.prepare(host).await.map(PreparedJob::File),
            Self::Directory(request) => request.prepare(host).await.map(PreparedJob::Directory),
        }
    }
}

impl PreparedJob {
    pub(crate) fn review_summary(&self) -> String {
        match self {
            Self::File(prepared) => prepared.review_summary(),
            Self::Directory(prepared) => prepared.review_summary(),
        }
    }

    pub(crate) fn info(&self) -> manager::TransferInfo {
        match self {
            Self::File(prepared) => {
                let request = &prepared.request;
                manager::TransferInfo {
                    direction: request.direction,
                    kind: manager::TransferKind::File,
                    local_path: request.local_path.clone(),
                    remote_path: request.remote_path.clone(),
                    total_bytes: prepared.source.as_ref().map(|(_, size)| *size),
                    total_files: Some(1),
                    audit: TransferAudit::new(request.direction, request.atomic, request.resume),
                }
            }
            Self::Directory(prepared) => prepared.info(),
        }
    }

    pub(crate) async fn run(
        self,
        host: &HostProfile,
        hosts: &[HostProfile],
        limits: OperationLimits,
        cancellation: &CancellationToken,
        callback: Option<ProgressCallback>,
        background: bool,
    ) -> Result<TransferResult, RemoteFailure> {
        let (event, options) = match &self {
            Self::File(prepared) => {
                let r = &prepared.request;
                (
                    if r.direction == Direction::Upload {
                        "upload_file"
                    } else {
                        "download_file"
                    },
                    TransferAudit::new(r.direction, r.atomic, r.resume),
                )
            }
            Self::Directory(prepared) => {
                let options = prepared.audit();
                (
                    if options.direction == Direction::Upload {
                        "upload_dir"
                    } else {
                        "download_dir"
                    },
                    options,
                )
            }
        };
        let audit = crate::logging::Span::new("sftp", event, Some(&host.alias));
        let outcome = match self {
            Self::File(prepared) => prepared
                .run(host, hosts, limits, cancellation, callback)
                .await
                .map(TransferResult::File),
            Self::Directory(prepared) => prepared
                .run(host, hosts, limits, cancellation, callback)
                .await
                .map(TransferResult::Directory),
        };
        audit.finish(&outcome, || {
            let mut metrics = options.metrics(background);
            if let Ok(result) = &outcome
                && let serde_json::Value::Object(result_metrics) = result.audit_metrics()
                && let Some(fields) = metrics.as_object_mut()
            {
                fields.extend(result_metrics);
            }
            metrics
        });
        outcome
    }
}

pub(crate) struct PreparedTransfer {
    request: TransferRequest,
    source: Option<(File, u64)>,
}

#[derive(Clone, Default)]
pub(crate) struct TransferProgress {
    pub(crate) bytes_transferred: u64,
    pub(crate) resumed_from_bytes: u64,
    pub(crate) total_bytes: Option<u64>,
    pub(crate) elapsed: Duration,
    pub(crate) files_transferred: usize,
    pub(crate) files_skipped: usize,
    pub(crate) total_files: Option<usize>,
    pub(crate) directories_created: usize,
    pub(crate) symlinks_skipped: usize,
    pub(crate) current_file: Option<String>,
    pub(crate) resolved_remote_path: Option<String>,
}

pub(crate) type ProgressCallback = Arc<dyn Fn(TransferProgress) + Send + Sync>;

#[derive(Serialize)]
pub(crate) struct FileTransferResult {
    pub(crate) schema_version: u32,
    pub(crate) status: &'static str,
    pub(crate) host_alias: String,
    pub(crate) direction: Direction,
    pub(crate) protocol: &'static str,
    pub(crate) local_path: PathBuf,
    pub(crate) remote_path: String,
    pub(crate) resolved_remote_path: String,
    pub(crate) bytes_transferred: u64,
    pub(crate) resumed_from_bytes: u64,
    pub(crate) sha256: String,
    pub(crate) duration_ms: u128,
    pub(crate) verified_host_keys: Vec<VerifiedHostKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) warning: Option<String>,
}

impl FileTransferResult {
    pub(crate) fn audit_metrics(&self) -> serde_json::Value {
        transfer_log_metrics(
            self.bytes_transferred,
            self.resumed_from_bytes,
            1,
            0,
            0,
            Some(&self.sha256),
            self.duration_ms,
        )
    }
}

fn require_ssh(host: &HostProfile) -> Result<(), RemoteFailure> {
    if host.protocol != Protocol::Ssh {
        return Err(RemoteFailure::new(
            "UNSUPPORTED_PROTOCOL",
            "SFTP requires an SSH host.",
        ));
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), RemoteFailure> {
    if path.is_empty() || path.contains('\0') {
        return Err(RemoteFailure::new(
            "SFTP_INVALID_PATH",
            "The remote path must be nonempty and must not contain NUL.",
        ));
    }
    Ok(())
}

fn validate_file_remote_path(path: &str) -> Result<(), RemoteFailure> {
    validate_path(path)?;
    if path == "~"
        || path == "."
        || path == ".."
        || path.ends_with('/')
        || path.ends_with("/.")
        || path.ends_with("/..")
    {
        return Err(is_directory());
    }
    Ok(())
}

fn validate_options(
    direction: Direction,
    atomic: Option<bool>,
    resume: bool,
    overwrite: bool,
    skip_existing: bool,
) -> Result<(), RemoteFailure> {
    if atomic == Some(true) && resume {
        return Err(RemoteFailure::new(
            "SFTP_INVALID_OPTIONS",
            "Atomic upload and resume cannot be combined.",
        ));
    }
    if overwrite && skip_existing {
        return Err(RemoteFailure::new(
            "SFTP_INVALID_OPTIONS",
            "Overwrite and skip_existing cannot be combined.",
        ));
    }
    if direction == Direction::Upload && skip_existing && resume {
        return Err(RemoteFailure::new(
            "SFTP_INVALID_OPTIONS",
            "Upload resume and skip_existing cannot be combined.",
        ));
    }
    Ok(())
}

fn is_directory() -> RemoteFailure {
    RemoteFailure::new(
        "SFTP_IS_DIRECTORY",
        "The file transfer path refers to a directory.",
    )
}

fn resume_mismatch() -> RemoteFailure {
    RemoteFailure::new(
        "SFTP_RESUME_MISMATCH",
        "The partial destination does not match the source at the resume boundary.",
    )
}

fn validate_file_local_path(path: &std::path::Path) -> Result<(), RemoteFailure> {
    if !path.is_absolute() {
        return Err(local_error("The local path must be an absolute file path."));
    }
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.ends_with(b"/")
        || raw.ends_with(b"\\")
        || raw.ends_with(b"/.")
        || raw.ends_with(b"\\.")
        || raw.ends_with(b"/..")
        || raw.ends_with(b"\\..")
        || path.file_name().is_none()
    {
        return Err(is_directory());
    }
    Ok(())
}

impl TransferRequest {
    pub(crate) async fn prepare(
        self,
        host: &HostProfile,
    ) -> Result<PreparedTransfer, RemoteFailure> {
        require_ssh(host)?;
        validate_file_remote_path(&self.remote_path)?;
        validate_options(
            self.direction,
            self.atomic,
            self.resume,
            self.overwrite,
            false,
        )?;
        validate_file_local_path(&self.local_path)?;
        local_task(move || {
            let source = match self.direction {
                Direction::Upload => Some(file::open_source(&self.local_path)?),
                Direction::Download => {
                    file::check_destination(&self.local_path, self.overwrite)?;
                    if self.local_path.file_name().is_none() {
                        return Err(local_error("The local path must be an absolute file path."));
                    }
                    None
                }
            };
            Ok(PreparedTransfer {
                request: self,
                source,
            })
        })
        .await
    }
}

impl PreparedTransfer {
    pub(crate) fn review_summary(&self) -> String {
        let request = &self.request;
        let mut summary =
            review_paths(request.direction, &request.local_path, &request.remote_path);
        if let Some((_, size)) = &self.source {
            summary.push_str(&format!(" ({})", format_bytes(*size as f64)));
        }
        if request.overwrite {
            summary.push_str(" [overwrite]");
        }
        if request.create_parents {
            summary.push_str(" [create parents]");
        }
        if request.resume {
            summary.push_str(" [resume]");
        }
        if request.direction == Direction::Upload
            && !request.atomic.unwrap_or(!request.resume)
            && !request.resume
        {
            summary.push_str(" [direct write]");
        }
        if let Some(mode) = request.mode {
            summary.push_str(&format!(" [mode {:04o}]", mode & 0o7777));
        }
        summary
    }

    pub(crate) async fn run(
        self,
        host: &HostProfile,
        hosts: &[HostProfile],
        limits: OperationLimits,
        cancellation: &CancellationToken,
        callback: Option<ProgressCallback>,
    ) -> Result<FileTransferResult, RemoteFailure> {
        let request = self.request;
        let remote = &request.remote_path;
        let local = &request.local_path;
        let session = run_session(
            host,
            hosts,
            limits,
            cancellation,
            callback,
            async |sftp, meter| {
                let path = sftp.expand_path(remote).await?;
                meter.progress.total_files = Some(1);
                meter.progress.current_file = Some(remote.clone());
                meter.progress.resolved_remote_path =
                    Some(String::from_utf8_lossy(&path).into_owned());
                meter.report();
                let sha256 = match self.source {
                    Some(source) => {
                        meter.set_total(Some(source.1));
                        if request.create_parents {
                            sftp.create_parents(&path).await?;
                        }
                        file::upload(
                            sftp,
                            &path,
                            source,
                            file::UploadOptions {
                                overwrite: request.overwrite,
                                mode: request.mode,
                                atomic: request.atomic.unwrap_or(!request.resume),
                                resume: request.resume,
                                no_symlinks: false,
                            },
                            meter,
                        )
                        .await?
                    }
                    None => {
                        let attrs = sftp.attrs(STAT, &path).await?;
                        if attrs.is_directory() {
                            return Err(is_directory());
                        }
                        meter.set_total(attrs.size);
                        let (sha256, temporary) = file::download(
                            sftp,
                            &path,
                            local,
                            attrs.size,
                            request.create_parents,
                            request.resume,
                            meter,
                        )
                        .await?;
                        temporary.publish(local, request.overwrite, meter).await?;
                        sha256
                    }
                };
                meter.progress.files_transferred = 1;
                meter.progress.current_file = None;
                Ok((String::from_utf8_lossy(&path).into_owned(), sha256))
            },
        )
        .await?;
        let (resolved_remote_path, sha256) = session.value;
        Ok(FileTransferResult {
            schema_version: crate::tool::SCHEMA_VERSION,
            status: "ok",
            host_alias: host.alias.clone(),
            direction: request.direction,
            protocol: "sftp",
            local_path: request.local_path,
            remote_path: request.remote_path,
            resolved_remote_path,
            bytes_transferred: session.progress.bytes_transferred,
            resumed_from_bytes: session.progress.resumed_from_bytes,
            sha256,
            duration_ms: session.progress.elapsed.as_millis(),
            verified_host_keys: session.verified_host_keys,
            warning: session.warning,
        })
    }
}

fn review_paths(direction: Direction, local: &std::path::Path, remote: &str) -> String {
    match direction {
        Direction::Upload => format!("sftp upload {local:?} -> {remote:?}"),
        Direction::Download => format!("sftp download {remote:?} -> {local:?}"),
    }
}

struct Session<T> {
    value: T,
    progress: TransferProgress,
    verified_host_keys: Vec<VerifiedHostKey>,
    warning: Option<String>,
}

async fn run_session<T>(
    host: &HostProfile,
    hosts: &[HostProfile],
    limits: OperationLimits,
    cancellation: &CancellationToken,
    callback: Option<ProgressCallback>,
    operation: impl AsyncFnOnce(&mut Sftp, &mut ProgressMeter) -> Result<T, RemoteFailure>,
) -> Result<Session<T>, RemoteFailure> {
    let started = Instant::now();
    let deadline = limits.total_timeout.map(|timeout| started + timeout);
    // The SSH handshake owns several large futures. Keep them out of the
    // per-file and recursive transfer futures that embed this session.
    let connect = Box::pin(ssh::open_chain(host, hosts, limits));
    let chain = interruptible(cancellation, deadline, connect).await?;
    let (activity, progress) = watch::channel(Instant::now());
    let mut sftp = interruptible(
        cancellation,
        deadline,
        with_idle(progress.clone(), Sftp::open(&chain, activity.clone())),
    )
    .await?;
    let mut meter = ProgressMeter {
        started,
        activity,
        callback,
        last_update: None,
        progress: TransferProgress::default(),
    };
    let work = Box::pin(operation(&mut sftp, &mut meter));
    let outcome = interruptible(cancellation, deadline, with_idle(progress, work)).await;
    match outcome {
        Ok(value) => {
            sftp.cleanup_published_backups().await;
            meter.report();
            Ok(Session {
                value,
                progress: meter.progress,
                verified_host_keys: chain.verified_host_keys().to_vec(),
                warning: sftp.take_warning(),
            })
        }
        Err(mut error) => {
            let mut notes = Vec::new();
            if let Some(note) = sftp.cleanup_stage().await {
                notes.push(note);
            }
            sftp.cleanup_published_backups().await;
            if let Some(note) = sftp.take_warning() {
                notes.push(note);
            }
            if !notes.is_empty() {
                error.message = format!("{} {}", error.message, notes.join(" ")).into();
            }
            meter.report();
            Err(error)
        }
    }
}

async fn interruptible<T>(
    cancellation: &CancellationToken,
    deadline: Option<Instant>,
    operation: impl Future<Output = Result<T, RemoteFailure>>,
) -> Result<T, RemoteFailure> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(RemoteFailure::new("CANCELLED", "The SFTP operation was cancelled.")),
        _ = wait_for_deadline(deadline) => Err(RemoteFailure::new("SFTP_TIMEOUT", "The SFTP operation deadline expired.")),
        result = operation => result,
    }
}

async fn with_idle<T>(
    progress: watch::Receiver<Instant>,
    operation: impl Future<Output = Result<T, RemoteFailure>>,
) -> Result<T, RemoteFailure> {
    tokio::select! {
        biased;
        _ = wait_for_stall(progress, IDLE_TIMEOUT) => Err(RemoteFailure::new("SFTP_TIMEOUT", "The SFTP operation stalled.")),
        result = operation => result,
    }
}

async fn wait_for_stall(mut progress: watch::Receiver<Instant>, idle: Duration) {
    loop {
        let deadline = *progress.borrow_and_update() + idle;
        tokio::select! {
            biased;
            changed = progress.changed() => {
                if changed.is_err() {
                    sleep_until(deadline).await;
                    return;
                }
            }
            _ = sleep_until(deadline) => return,
        }
    }
}

async fn wait_for_deadline(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

struct ProgressMeter {
    started: Instant,
    activity: watch::Sender<Instant>,
    callback: Option<ProgressCallback>,
    last_update: Option<Duration>,
    progress: TransferProgress,
}

impl ProgressMeter {
    fn set_total(&mut self, total: Option<u64>) {
        self.progress.total_bytes = total;
        self.report();
    }

    fn reuse(&mut self, bytes: u64) {
        self.progress.resumed_from_bytes += bytes;
        self.report();
    }

    fn advance(&mut self, bytes: usize) {
        self.progress.bytes_transferred += bytes as u64;
        self.note_activity();
        self.report_if_due();
    }

    fn note_activity(&self) {
        self.activity.send_replace(Instant::now());
    }

    fn report_if_due(&mut self) {
        if self
            .last_update
            .is_none_or(|last| self.started.elapsed() - last >= PROGRESS_INTERVAL)
        {
            self.report();
        }
    }

    fn report(&mut self) {
        let elapsed = self.started.elapsed();
        self.last_update = Some(elapsed);
        self.progress.elapsed = elapsed;
        if let Some(callback) = &self.callback {
            callback(self.progress.clone());
        }
    }
}

pub(crate) fn format_bytes(bytes: f64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let mut value = bytes;
    for unit in UNITS {
        if value < 1024.0 || unit == "EiB" {
            return if unit == "B" {
                format!("{value:.0} B")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1024.0;
    }
    unreachable!("the last byte unit always matches")
}

fn failed(message: &'static str) -> RemoteFailure {
    RemoteFailure::new("SFTP_FAILED", message)
}

fn malformed() -> RemoteFailure {
    failed("The server sent an invalid SFTP packet.")
}

fn local_error(message: impl Into<String>) -> RemoteFailure {
    RemoteFailure::new("LOCAL_FILE_ERROR", message)
}

fn already_exists() -> RemoteFailure {
    RemoteFailure::new(
        "SFTP_ALREADY_EXISTS",
        "The destination file already exists.",
    )
}

async fn local_task<T: Send + 'static>(
    task: impl FnOnce() -> Result<T, RemoteFailure> + Send + 'static,
) -> Result<T, RemoteFailure> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| local_error("The local file operation did not complete."))?
}
