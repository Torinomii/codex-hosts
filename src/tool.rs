use std::collections::{HashSet, VecDeque};
use std::io::{self, Write};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::task::JoinSet;

use crate::connection;
use crate::credentials::{self, CredentialKind};
use crate::fido::FidoKeyInfo;
use crate::model::{
    AuthPersistence, CredentialSource, HostFilter, HostProfile, Protocol, RemoteEnv, SshAuth,
    VaultProvider, normalize_tags,
};
use crate::ssh::{self, AgentKeyInfo, OperationLimits, RemoteFailure, VerifiedHostKey};
use crate::storage::HostStore;

pub(crate) const SCHEMA_VERSION: u32 = 1;
pub(crate) const DEFAULT_BATCH_CONCURRENCY: usize = 8;
pub(crate) const MAX_BATCH_CONCURRENCY: usize = 16;
pub(crate) const MAX_BATCH_HOSTS: usize = 256;
pub(crate) const MAX_BATCH_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_RESULT_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_EXEC_MANY_COMMANDS: usize = 64;
const MAX_ALIAS_BYTES: usize = 256;
pub(crate) const MAX_TOOL_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Serialize)]
pub(crate) struct HostSummary {
    pub(crate) alias: String,
    pub(crate) description: String,
    pub(crate) tags: Vec<String>,
    pub(crate) address: String,
    pub(crate) port: u16,
    pub(crate) username: String,
    pub(crate) protocol: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ssh_auth: Option<&'static str>,
    /// Where the login password lives (`credential_manager`, `bitwarden` or
    /// `onepassword`);
    /// absent for key and agent logins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) credential_source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) agent_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) jump_host: Option<String>,
    pub(crate) verified: bool,
    pub(crate) auth_persistence: AuthPersistence,
    pub(crate) network_device: bool,
    pub(crate) allow_legacy_ssh: bool,
    pub(crate) require_call_approval: bool,
    pub(crate) max_channels: usize,
    pub(crate) remote_env: RemoteEnv,
    /// Compatibility name: permission to supply passwords, not tool availability.
    pub(crate) sudo_enabled: bool,
    pub(crate) sudo_login_password_available: bool,
    pub(crate) sudo_credentials: Vec<SudoCredentialSummary>,
    /// Compatibility name: permission to supply passwords, not tool availability.
    pub(crate) su_enabled: bool,
    pub(crate) has_required_secret: bool,
    pub(crate) has_host_fingerprint: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) host_key_algorithm: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SudoCredentialSummary {
    pub(crate) username: String,
    pub(crate) has_password: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct ListResult {
    pub(crate) schema_version: u32,
    pub(crate) status: &'static str,
    pub(crate) hosts: Vec<HostSummary>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AgentIdentitiesResult {
    pub(crate) schema_version: u32,
    pub(crate) status: &'static str,
    pub(crate) identities: Vec<AgentKeyInfo>,
}

#[derive(Debug, Serialize)]
pub(crate) struct FidoIdentitiesResult {
    pub(crate) schema_version: u32,
    pub(crate) status: &'static str,
    pub(crate) helper_available: bool,
    pub(crate) identities: Vec<FidoKeyInfo>,
}

#[derive(Debug, Serialize)]
struct BatchSummary {
    requested: usize,
    succeeded: usize,
    remote_errors: usize,
    failed: usize,
    cancelled: usize,
}

#[derive(Debug, Serialize)]
pub(crate) struct BatchResult {
    schema_version: u32,
    status: &'static str,
    action: &'static str,
    duration_ms: u128,
    results: Vec<BatchItem>,
    summary: BatchSummary,
}

impl BatchResult {
    pub(crate) fn audit_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "requested": self.summary.requested, "succeeded": self.summary.succeeded,
            "remote_errors": self.summary.remote_errors, "failed": self.summary.failed,
            "cancelled": self.summary.cancelled,
            "duration_ms": u64::try_from(self.duration_ms).unwrap_or(u64::MAX),
        })
    }

    #[cfg(test)]
    pub(crate) fn failed_fixture() -> Self {
        let results = ["BATCH_CANCELLED", "CONNECT_FAILED", "COMMAND_TIMEOUT"]
            .map(|code| BatchItem::Failure(RemoteFailure::new(code, "Synthetic failure.")));
        Self {
            schema_version: SCHEMA_VERSION,
            status: "completed_with_errors",
            action: "batch_exec",
            duration_ms: 1,
            results: results.into(),
            summary: BatchSummary {
                requested: 3,
                succeeded: 0,
                remote_errors: 0,
                failed: 2,
                cancelled: 1,
            },
        }
    }

    pub(crate) fn first_error_code(&self) -> Option<&'static str> {
        self.results
            .iter()
            .find_map(|item| match item {
                BatchItem::Failure(error) if error.code != "BATCH_CANCELLED" => Some(error.code),
                _ => None,
            })
            .or_else(|| {
                self.results.iter().find_map(|item| match item {
                    BatchItem::Failure(error) => Some(error.code),
                    _ => None,
                })
            })
    }

    pub(crate) fn activity_summary(&self) -> (&'static str, usize, usize) {
        (self.status, self.summary.succeeded, self.summary.requested)
    }
}

#[derive(Debug, Clone)]
pub(crate) enum BatchAction {
    Probe,
    Exec(String),
    CliQuery(ssh::CliQuery),
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum BatchItem {
    Success(crate::ssh::RemoteResult),
    Failure(RemoteFailure),
}

impl BatchItem {
    fn status(&self) -> &'static str {
        match self {
            Self::Success(result) => result.status,
            Self::Failure(error) => error.status,
        }
    }
}

/// With `continue_on_error:false`, any host that is not `ok` stops new hosts
/// from starting: a failure, or a command that ran and exited non-zero.
fn stops_batch(item: &BatchItem, continue_on_error: bool) -> bool {
    !continue_on_error && item.status() != "ok"
}

struct BatchWorkResult {
    item: BatchItem,
    verified_host_keys: Vec<VerifiedHostKey>,
}

pub(crate) fn list_hosts(
    store: &HostStore,
    tags: Vec<String>,
) -> Result<ListResult, RemoteFailure> {
    let filter = HostFilter {
        search: String::new(),
        tags: normalize_tags(tags),
    };
    let mut hosts = Vec::with_capacity(store.hosts.len());
    for host in store
        .served_hosts()
        .filter(|host| !host.advanced.codex_hidden && filter.matches(host))
    {
        // A Credential Manager read that fails for one host should not hide
        // the whole list; that host simply reports no usable secret. A
        // vault-backed host counts by reference: the vault is never read here.
        let has_required_secret = match (host.protocol, host.ssh_auth) {
            (Protocol::Ssh, SshAuth::PrivateKey | SshAuth::SshAgent) => true,
            _ if host.is_vault_host() => true,
            _ => credentials::has(host.id, credentials::login_password_kind(host)).unwrap_or(false),
        };
        let os_shell = host.protocol == Protocol::Ssh && !host.advanced.network_device;
        hosts.push(HostSummary {
            alias: host.alias.clone(),
            description: host.description.clone(),
            tags: normalize_tags(&host.tags),
            address: host.address.clone(),
            port: host.port,
            username: host.username.clone(),
            protocol: host.protocol.stable_name(),
            ssh_auth: (host.protocol == Protocol::Ssh).then(|| host.ssh_auth.stable_name()),
            credential_source: host.credential_source().map(CredentialSource::stable_name),
            agent_key_fingerprint: (host.protocol == Protocol::Ssh
                && host.ssh_auth == SshAuth::SshAgent
                && !host.agent_key_fingerprint.trim().is_empty())
            .then(|| host.agent_key_fingerprint.clone()),
            jump_host: host
                .jump_host
                .and_then(|id| store.hosts.iter().find(|item| item.id == id))
                .map(|item| item.alias.clone()),
            verified: host.verified,
            auth_persistence: host.effective_auth_persistence(),
            network_device: host.advanced.network_device,
            allow_legacy_ssh: host.protocol == Protocol::Ssh && host.advanced.allow_legacy_ssh,
            require_call_approval: host.protocol == Protocol::Ssh
                && host.advanced.require_call_approval,
            max_channels: host.advanced.max_channels(),
            remote_env: if host.advanced.network_device {
                RemoteEnv::Auto
            } else {
                host.advanced.remote_env
            },
            sudo_enabled: os_shell && host.advanced.sudo.as_ref().is_some_and(|sudo| sudo.enabled),
            sudo_login_password_available: os_shell && crate::sudo::login_password_available(host),
            su_enabled: os_shell && host.advanced.su.as_ref().is_some_and(|su| su.enabled),
            sudo_credentials: host
                .advanced
                .sudo
                .as_ref()
                .filter(|_| !host.advanced.network_device)
                .map(|sudo| {
                    sudo.credentials
                        .iter()
                        .map(|credential| SudoCredentialSummary {
                            username: credential.username.clone(),
                            has_password: credentials::has(
                                host.id,
                                CredentialKind::SudoPassword(credential.id),
                            )
                            .unwrap_or(false),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            has_required_secret,
            has_host_fingerprint: host.host_fingerprint.is_some(),
            host_key_algorithm: host.host_key_algorithm.clone(),
        });
    }
    Ok(ListResult {
        schema_version: SCHEMA_VERSION,
        status: "ok",
        hosts,
    })
}

/// Per-host connect and command timeouts in milliseconds, resolved by the MCP
/// server from the call, then the host's Advanced defaults, then the global
/// defaults.
pub(crate) type BatchTimeouts =
    Arc<dyn Fn(&HostProfile) -> (Option<u64>, Option<u64>) + Send + Sync>;

pub(crate) struct BatchOptions {
    pub(crate) max_concurrency: Option<usize>,
    pub(crate) timeouts: BatchTimeouts,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) continue_on_error: bool,
}

/// Runs every host as a task on the caller's runtime. Dropping the returned
/// future (MCP cancellation) aborts the tasks, which closes their channels.
/// Hosts that opt into retention keep their sessions, as for single-host calls.
pub(crate) async fn execute_batch(
    store: HostStore,
    aliases: Vec<String>,
    action: BatchAction,
    options: BatchOptions,
    activity: &crate::mcp::CallActivity,
    gates: &crate::mcp::CallGates,
) -> Result<BatchResult, RemoteFailure> {
    let BatchOptions {
        max_concurrency,
        timeouts,
        timeout_ms,
        continue_on_error,
    } = options;
    let hosts = resolve_batch_hosts(&store, &aliases)?;
    let snapshot = Arc::new(store.hosts);
    let command = match &action {
        BatchAction::Probe => connection::probe_review(&hosts),
        BatchAction::Exec(command) if hosts.iter().any(|host| host.advanced.network_device) => {
            ssh::device::validate(command, None)?;
            command
        }
        BatchAction::Exec(command) => command,
        BatchAction::CliQuery(query) => query.command(),
    };
    let approved = activity
        .authorize(crate::approval::Review::new(
            &hosts,
            &snapshot,
            vec![command.into()],
            None,
            None,
        )?)
        .await?;
    let _guard = gates.batch().await;
    let concurrency = max_concurrency
        .unwrap_or(DEFAULT_BATCH_CONCURRENCY)
        .clamp(1, MAX_BATCH_CONCURRENCY)
        .min(hosts.len());
    let per_host_output_bytes =
        (MAX_BATCH_OUTPUT_BYTES / hosts.len()).min(MAX_SINGLE_RESULT_OUTPUT_BYTES);
    let batch_scope = uuid::Uuid::new_v4();
    // Clears the scope's pool bookkeeping even when the batch is cancelled.
    struct ScopeGuard(uuid::Uuid);
    impl Drop for ScopeGuard {
        fn drop(&mut self) {
            ssh::finish_batch_scope(self.0);
        }
    }
    let _scope_guard = ScopeGuard(batch_scope);
    let started_at = Instant::now();
    activity.running();
    let deadline = timeout_ms.map(|millis| started_at + timeout_duration(millis));
    let queue = Arc::new(Mutex::new(
        hosts
            .into_iter()
            .enumerate()
            .collect::<VecDeque<(usize, HostProfile)>>(),
    ));
    let results = Arc::new(Mutex::new(
        (0..aliases.len())
            .map(|_| None)
            .collect::<Vec<Option<BatchWorkResult>>>(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let action = Arc::new(action);

    let mut workers = JoinSet::new();
    for _ in 0..concurrency {
        let queue = Arc::clone(&queue);
        let results = Arc::clone(&results);
        let stop = Arc::clone(&stop);
        let snapshot = Arc::clone(&snapshot);
        let action = Arc::clone(&action);
        let timeouts = Arc::clone(&timeouts);
        workers.spawn(async move {
            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Some((index, host)) = queue.lock().ok().and_then(|mut queue| queue.pop_front())
                else {
                    break;
                };
                let total_timeout =
                    deadline.map(|value| value.saturating_duration_since(Instant::now()));
                let outcome = if total_timeout == Some(Duration::ZERO) {
                    Err(failure_for_alias(
                        &host.alias,
                        "BATCH_TIMEOUT",
                        "The whole-batch deadline expired before this host started.",
                    ))
                } else {
                    let (connect_timeout_ms, command_timeout_ms) = timeouts(&host);
                    let mut operation_limits =
                        limits(connect_timeout_ms, command_timeout_ms, total_timeout);
                    operation_limits.output_bytes = Some(per_host_output_bytes);
                    operation_limits.batch_scope = Some(batch_scope);
                    operation_limits.retain_sessions = true;
                    operation_limits.approved = approved;
                    match action.as_ref() {
                        BatchAction::Probe => {
                            connection::probe_async(&host, snapshot.as_slice(), operation_limits)
                                .await
                        }
                        BatchAction::Exec(command) => {
                            connection::execute_with_input_async(
                                &host,
                                snapshot.as_slice(),
                                command,
                                None,
                                operation_limits,
                            )
                            .await
                        }
                        BatchAction::CliQuery(command) => {
                            if host.protocol != Protocol::Ssh {
                                Err(RemoteFailure::new(
                                    "SSH_REQUIRED",
                                    "The device CLI query mode requires an SSH host.",
                                ))
                            } else {
                                ssh::execute_cli_query(&host, &snapshot, command, operation_limits)
                                    .await
                            }
                        }
                    }
                };
                let work_result = match outcome {
                    Ok(mut result) => {
                        limit_result_output(&mut result, per_host_output_bytes);
                        BatchWorkResult {
                            verified_host_keys: result.verified_host_keys.clone(),
                            item: BatchItem::Success(result),
                        }
                    }
                    Err(mut error) => {
                        if error.host_alias.is_none() {
                            error.host_alias = Some(host.alias.clone().into_boxed_str());
                        }
                        BatchWorkResult {
                            item: BatchItem::Failure(error),
                            verified_host_keys: Vec::new(),
                        }
                    }
                };
                if stops_batch(&work_result.item, continue_on_error) {
                    stop.store(true, Ordering::Release);
                }
                if let Ok(mut slots) = results.lock() {
                    slots[index] = Some(work_result);
                }
            }
        });
    }
    while let Some(joined) = workers.join_next().await {
        if let Err(error) = joined {
            return Err(RemoteFailure::new(
                "BATCH_INTERNAL_FAILED",
                error.to_string(),
            ));
        }
    }

    let mut verified_host_keys = Vec::new();
    let mut values = Vec::with_capacity(aliases.len());
    let mut summary = BatchSummary {
        requested: aliases.len(),
        succeeded: 0,
        remote_errors: 0,
        failed: 0,
        cancelled: 0,
    };
    let mut slots = Arc::try_unwrap(results)
        .map_err(|_| {
            RemoteFailure::new("BATCH_INTERNAL_FAILED", "Batch results are still shared.")
        })?
        .into_inner()
        .map_err(|_| RemoteFailure::new("BATCH_INTERNAL_FAILED", "Batch result lock failed."))?;
    for (index, slot) in slots.iter_mut().enumerate() {
        let Some(work_result) = slot.take() else {
            summary.cancelled += 1;
            values.push(BatchItem::Failure(failure_for_alias(
                &aliases[index],
                "BATCH_CANCELLED",
                "The batch stopped before this host started.",
            )));
            continue;
        };
        match work_result.item.status() {
            "ok" => summary.succeeded += 1,
            "remote_error" => summary.remote_errors += 1,
            _ => summary.failed += 1,
        }
        verified_host_keys.extend(work_result.verified_host_keys);
        values.push(work_result.item);
    }
    if matches!(action.as_ref(), BatchAction::Probe) && !verified_host_keys.is_empty() {
        merge_verified_host_keys(snapshot.as_slice(), &verified_host_keys).await?;
    }
    let status = if summary.failed == 0 && summary.cancelled == 0 {
        if summary.remote_errors == 0 {
            "ok"
        } else {
            "completed_with_remote_errors"
        }
    } else {
        "completed_with_errors"
    };
    let mut result = BatchResult {
        schema_version: SCHEMA_VERSION,
        status,
        action: match action.as_ref() {
            BatchAction::Probe => "batch_probe",
            BatchAction::Exec(_) | BatchAction::CliQuery(_) => "batch_exec",
        },
        duration_ms: started_at.elapsed().as_millis(),
        results: values,
        summary,
    };
    fit_batch_result_budget(&mut result, MAX_BATCH_OUTPUT_BYTES)?;
    Ok(result)
}

fn limit_result_output(result: &mut crate::ssh::RemoteResult, limit: usize) {
    let original_bytes = result.stdout.len().saturating_add(result.stderr.len());
    let stdout_limit = limit.min(result.stdout.len());
    truncate_utf8(&mut result.stdout, stdout_limit);
    let stderr_limit = limit.saturating_sub(result.stdout.len());
    truncate_utf8(&mut result.stderr, stderr_limit);
    result.output_truncated |=
        original_bytes > result.stdout.len().saturating_add(result.stderr.len());
}

#[derive(Default)]
struct CountingWriter {
    bytes: usize,
}

impl Write for CountingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buffer.len());
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialized_pretty_len(value: &impl Serialize) -> Result<usize, RemoteFailure> {
    let mut writer = CountingWriter::default();
    serde_json::to_writer_pretty(&mut writer, value)
        .map_err(|error| RemoteFailure::new("SERIALIZE_FAILED", error.to_string()))?;
    Ok(writer.bytes)
}

fn fit_batch_result_budget(result: &mut BatchResult, limit: usize) -> Result<(), RemoteFailure> {
    loop {
        let serialized = serialized_pretty_len(result)?;
        if serialized <= limit {
            return Ok(());
        }
        if !trim_largest_batch_output(result, serialized - limit) {
            return Err(RemoteFailure::new(
                "BATCH_RESULT_TOO_LARGE",
                "Batch metadata exceeded the final serialized-output budget.",
            ));
        }
    }
}

fn trim_largest_batch_output(result: &mut BatchResult, requested: usize) -> bool {
    let mut largest = None;
    for (index, item) in result.results.iter().enumerate() {
        let BatchItem::Success(item) = item else {
            continue;
        };
        for (stderr, value) in [(false, &item.stdout), (true, &item.stderr)] {
            if largest
                .as_ref()
                .is_none_or(|(_, _, length)| value.len() > *length)
            {
                largest = Some((index, stderr, value.len()));
            }
        }
    }
    let Some((index, stderr, length)) = largest.filter(|(_, _, length)| *length > 0) else {
        return false;
    };
    let BatchItem::Success(item) = &mut result.results[index] else {
        unreachable!();
    };
    let value = if stderr {
        &mut item.stderr
    } else {
        &mut item.stdout
    };
    truncate_utf8(value, length.saturating_sub(requested.min(length)));
    item.output_truncated = true;
    true
}

pub(crate) fn fit_many_result_budget(
    result: &mut crate::ssh::RemoteManyResult,
    limit: usize,
) -> Result<(), RemoteFailure> {
    loop {
        let serialized = serialized_pretty_len(result)?;
        if serialized <= limit {
            return Ok(());
        }
        if !trim_largest_many_output(result, serialized - limit) {
            return Err(RemoteFailure::new(
                "EXEC_MANY_RESULT_TOO_LARGE",
                "Multi-command metadata exceeded the final serialized-output budget.",
            ));
        }
    }
}

fn trim_largest_many_output(result: &mut crate::ssh::RemoteManyResult, requested: usize) -> bool {
    let mut largest = None;
    for (index, item) in result.results.iter().enumerate() {
        for (stderr, value) in [(false, &item.stdout), (true, &item.stderr)] {
            if largest
                .as_ref()
                .is_none_or(|(_, _, length)| value.len() > *length)
            {
                largest = Some((index, stderr, value.len()));
            }
        }
    }
    let Some((index, stderr, length)) = largest.filter(|(_, _, length)| *length > 0) else {
        return false;
    };
    let item = &mut result.results[index];
    let value = if stderr {
        &mut item.stderr
    } else {
        &mut item.stdout
    };
    truncate_utf8(value, length.saturating_sub(requested.min(length)));
    item.output_truncated = true;
    true
}

fn truncate_utf8(value: &mut String, limit: usize) {
    if value.len() <= limit {
        return;
    }
    let mut boundary = limit;
    while boundary > 0 && !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    value.truncate(boundary);
}

fn resolve_batch_hosts(
    store: &HostStore,
    aliases: &[String],
) -> Result<Vec<HostProfile>, RemoteFailure> {
    if aliases.is_empty() {
        return Err(RemoteFailure::new(
            "BATCH_ALIASES_REQUIRED",
            "Batch operations require an explicit, non-empty alias list.",
        ));
    }
    if aliases.len() > MAX_BATCH_HOSTS {
        return Err(RemoteFailure::new(
            "BATCH_TOO_LARGE",
            format!("A batch may contain at most {MAX_BATCH_HOSTS} hosts."),
        ));
    }
    let mut seen = HashSet::new();
    let mut resolved = Vec::with_capacity(aliases.len());
    for alias in aliases {
        validate_alias(alias)?;
        let normalized = alias.trim().to_ascii_lowercase();
        if normalized.is_empty() || !seen.insert(normalized) {
            return Err(RemoteFailure::new(
                "BATCH_ALIAS_INVALID",
                format!("The batch contains an empty or duplicate alias: {alias}."),
            ));
        }
        let host = find_host(store, alias)?.clone();
        validate_profile(&host)?;
        resolved.push(host);
    }
    Ok(resolved)
}

/// Records the host keys a call verified. The remote work has already
/// succeeded, so a store that another writer (the GUI, another call) holds
/// for a moment is retried briefly instead of failing the call.
pub(crate) async fn merge_verified_host_keys(
    snapshot: &[HostProfile],
    verified_host_keys: &[VerifiedHostKey],
) -> Result<(), RemoteFailure> {
    if verified_host_keys.is_empty() {
        return Ok(());
    }
    let mut attempt = 0;
    loop {
        match merge_verified_host_keys_once(snapshot, verified_host_keys) {
            Err(failure) if failure.is_busy() && attempt < STORE_BUSY_RETRIES => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(50 * u64::from(attempt))).await;
            }
            Err(MergeFailure::Read(error)) => {
                return Err(RemoteFailure::new("STORE_READ_FAILED", error.to_string()));
            }
            Err(MergeFailure::Write(error)) => {
                return Err(RemoteFailure::new("STORE_WRITE_FAILED", error.to_string()));
            }
            Ok(()) => return Ok(()),
        }
    }
}

/// Five retries wait 750 ms in all.
const STORE_BUSY_RETRIES: u32 = 5;

enum MergeFailure {
    Read(crate::storage::StorageError),
    Write(crate::storage::StorageError),
}

impl MergeFailure {
    /// Another writer holds the store or saved it between our load and save;
    /// loading again and merging again is safe.
    fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Write(
                crate::storage::StorageError::Changed
                    | crate::storage::StorageError::WriteBlocked(_)
            )
        )
    }
}

fn merge_verified_host_keys_once(
    snapshot: &[HostProfile],
    verified_host_keys: &[VerifiedHostKey],
) -> Result<(), MergeFailure> {
    // Concurrent calls in the MCP server each load, modify and save the store;
    // without this the store's revision check fails one of them after its
    // remote authentication already succeeded.
    let _merge = crate::storage::write_lock();
    let mut fresh = HostStore::load().map_err(MergeFailure::Read)?;
    let mut changed = false;
    for verified in verified_host_keys {
        let Some(old) = snapshot.iter().find(|host| host.id == verified.host_id) else {
            continue;
        };
        let Some(current) = fresh
            .hosts
            .iter_mut()
            .find(|host| host.id == verified.host_id)
        else {
            continue;
        };
        if !current.connection_details_equal(old)
            || current.host_fingerprint.as_deref() != Some(verified.fingerprint.as_str())
        {
            continue;
        }
        current.verified = true;
        current.host_key_algorithm = Some(verified.algorithm.clone());
        current.host_key_first_seen_unix = current
            .host_key_first_seen_unix
            .or(Some(verified.verified_at_unix));
        current.host_key_last_verified_unix = Some(
            current
                .host_key_last_verified_unix
                .unwrap_or_default()
                .max(verified.verified_at_unix),
        );
        changed = true;
    }
    if changed {
        fresh.save().map_err(MergeFailure::Write)?;
    }
    Ok(())
}

pub(crate) fn limits(
    connect_timeout_ms: Option<u64>,
    command_timeout_ms: Option<u64>,
    total_timeout: Option<Duration>,
) -> OperationLimits {
    OperationLimits {
        total_timeout,
        connect_timeout: connect_timeout_ms.map(timeout_duration),
        command_timeout: command_timeout_ms.map(timeout_duration),
        output_bytes: None,
        batch_scope: None,
        retain_sessions: false,
        keepalive: false,
        approved: false,
    }
}

pub(crate) fn timeout_duration(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds.min(MAX_TOOL_TIMEOUT_MS))
}

pub(crate) fn find_host<'a>(
    store: &'a HostStore,
    alias: &str,
) -> Result<&'a HostProfile, RemoteFailure> {
    let host = find_host_in(&store.hosts, alias)?;
    if !store.serves(host) {
        let (code, manager) = match host.vault_provider() {
            Some(VaultProvider::OnePassword) => ("ONEPASSWORD_DISABLED", "1Password"),
            _ => ("BITWARDEN_DISABLED", "Bitwarden"),
        };
        return Err(RemoteFailure::new(
            code,
            format!(
                "The host {alias} is defined in {manager}, which is switched off in codex-hosts."
            ),
        ));
    }
    Ok(host)
}

/// Loads the store and resolves `alias`, mirroring the Bitwarden folder
/// first when the alias is unknown (a host created in the vault moments ago)
/// — that read may ask for the master password, as the connection would.
pub(crate) async fn load_host(alias: &str) -> Result<(HostStore, HostProfile), RemoteFailure> {
    let store = load_store()?;
    let found = find_host(&store, alias).cloned();
    match found {
        Ok(host) => Ok((store, host)),
        Err(error) if error.code == "ALIAS_NOT_FOUND" => {
            if !crate::vault_hosts::discover(&store).await? {
                return Err(error);
            }
            let store = load_store()?;
            let host = find_host(&store, alias)?.clone();
            Ok((store, host))
        }
        Err(error) => Err(error),
    }
}

/// Loads the store for a batch, mirroring the Bitwarden folder first when
/// any alias is unknown.
pub(crate) async fn load_store_for_aliases(aliases: &[String]) -> Result<HostStore, RemoteFailure> {
    let store = load_store()?;
    let mut unknown = false;
    for alias in aliases {
        if let Err(error) = find_host(&store, alias) {
            if error.code != "ALIAS_NOT_FOUND" {
                return Err(error);
            }
            unknown |= store.find_alias(alias).is_none();
        }
    }
    if unknown && crate::vault_hosts::discover(&store).await? {
        return load_store();
    }
    Ok(store)
}

/// Loads the store for a listing, mirroring the Bitwarden folder first when
/// that costs nothing (a stored key that is not spent by being read).
pub(crate) async fn load_store_for_listing() -> Result<HostStore, RemoteFailure> {
    let store = load_store()?;
    // A locked vault or a failed sync leaves the listing on the mirrors.
    if crate::vault_hosts::refresh_quietly(&store).await {
        load_store()
    } else {
        Ok(store)
    }
}

fn load_store() -> Result<HostStore, RemoteFailure> {
    HostStore::load().map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))
}

pub(crate) fn find_host_in<'a>(
    hosts: &'a [HostProfile],
    alias: &str,
) -> Result<&'a HostProfile, RemoteFailure> {
    validate_alias(alias)?;
    let host = crate::model::find_alias(hosts, alias).ok_or_else(|| {
        RemoteFailure::new(
            "ALIAS_NOT_FOUND",
            format!("No saved host is named {alias}."),
        )
    })?;
    if host.advanced.codex_hidden {
        return Err(RemoteFailure::new(
            "HOST_HIDDEN",
            format!("The host {alias} is hidden from Codex in its profile."),
        ));
    }
    Ok(host)
}

pub(crate) fn validate_alias(alias: &str) -> Result<(), RemoteFailure> {
    if alias.trim().is_empty() || alias.len() > MAX_ALIAS_BYTES {
        return Err(RemoteFailure::new(
            "ALIAS_INVALID",
            format!("A host alias must contain 1 to {MAX_ALIAS_BYTES} UTF-8 bytes."),
        ));
    }
    Ok(())
}

pub(crate) fn validate_commands(commands: &[String]) -> Result<(), RemoteFailure> {
    if commands.is_empty() {
        return Err(RemoteFailure::new(
            "COMMANDS_REQUIRED",
            "exec_many requires a non-empty command list.",
        ));
    }
    if commands.len() > MAX_EXEC_MANY_COMMANDS {
        return Err(RemoteFailure::new(
            "TOO_MANY_COMMANDS",
            format!("exec_many accepts at most {MAX_EXEC_MANY_COMMANDS} commands."),
        ));
    }
    if commands.iter().any(|command| command.is_empty()) {
        return Err(RemoteFailure::new(
            "COMMAND_INVALID",
            "exec_many does not accept empty commands.",
        ));
    }
    Ok(())
}

pub(crate) fn validate_profile(profile: &HostProfile) -> Result<(), RemoteFailure> {
    if let Some(issue) = profile.validation_issue() {
        return Err(RemoteFailure::new(
            "PROFILE_INVALID",
            format!(
                "The saved host is invalid ({}); open_host_editor for this alias lets the user fix it.",
                issue.tool_label()
            ),
        ));
    }
    Ok(())
}

fn failure_for_alias(alias: &str, code: &'static str, message: impl Into<String>) -> RemoteFailure {
    let mut failure = RemoteFailure::new(code, message);
    failure.host_alias = Some(alias.to_owned().into_boxed_str());
    failure
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_merges_retry_only_while_another_writer_holds_the_store() {
        use crate::storage::StorageError;
        assert!(MergeFailure::Write(StorageError::Changed).is_busy());
        assert!(MergeFailure::Write(StorageError::WriteBlocked("busy".into())).is_busy());
        assert!(!MergeFailure::Write(StorageError::NoDataDirectory).is_busy());
        assert!(!MergeFailure::Read(StorageError::Changed).is_busy());
        assert!(!MergeFailure::Read(StorageError::NewerVersion(3)).is_busy());
    }

    #[test]
    fn hidden_hosts_are_invisible_and_unusable_for_codex() {
        let mut store = HostStore::default();
        let mut hidden = HostProfile {
            alias: "secret".into(),
            address: "10.0.0.1".into(),
            username: "u".into(),
            ..Default::default()
        };
        hidden.advanced.codex_hidden = true;
        store.hosts.push(hidden);
        store.hosts.push(HostProfile {
            alias: "open".into(),
            address: "10.0.0.2".into(),
            username: "u".into(),
            ..Default::default()
        });
        store.hosts[1].advanced.allow_legacy_ssh = true;
        let listed = list_hosts(&store, vec![]).unwrap();
        assert!(listed.hosts[0].allow_legacy_ssh);
        assert_eq!(listed.hosts.len(), 1);
        assert_eq!(listed.hosts[0].alias, "open");
        assert_eq!(listed.hosts[0].max_channels, 8);
        assert_eq!(find_host(&store, "secret").unwrap_err().code, "HOST_HIDDEN");
        assert_eq!(
            resolve_batch_hosts(&store, &["open".into(), "SECRET".into()])
                .unwrap_err()
                .code,
            "HOST_HIDDEN"
        );
    }

    #[test]
    fn discovery_filters_metadata_without_touching_excluded_credentials() {
        let mut store = HostStore::default();
        store.hosts.push(HostProfile {
            alias: "include".into(),
            description: "notes".into(),
            tags: vec!["Prod".into(), "web".into()],
            ssh_auth: SshAuth::SshAgent,
            ..Default::default()
        });
        store.hosts.push(HostProfile {
            alias: "exclude".into(),
            ..Default::default()
        });
        let result = list_hosts(&store, vec![" prod ".into(), "WEB".into()]).unwrap();
        assert_eq!(result.hosts.len(), 1);
        assert_eq!(result.hosts[0].description, "notes");
        assert_eq!(result.hosts[0].tags, ["Prod", "web"]);
    }

    #[test]
    fn stdin_contract_accepts_empty_input_and_rejects_oversized_utf8() {
        assert!(ssh::validate_stdin(None).is_ok());
        assert!(ssh::validate_stdin(Some("")).is_ok());
        let input = "中".repeat(ssh::MAX_STDIN_BYTES / 3 + 1);
        assert_eq!(
            ssh::validate_stdin(Some(&input)).unwrap_err().code,
            "STDIN_TOO_LARGE"
        );
    }

    #[test]
    fn rejects_implicit_all_host_batch() {
        let store = HostStore::default();
        let error = resolve_batch_hosts(&store, &[]).unwrap_err();
        assert_eq!(error.code, "BATCH_ALIASES_REQUIRED");
    }

    #[test]
    fn rejects_duplicate_batch_aliases_before_connecting() {
        let mut store = HostStore::default();
        let mut host = HostProfile::new("web-1".to_owned());
        host.address = "127.0.0.1".to_owned();
        host.username = "tester".to_owned();
        store.hosts.push(host);
        let aliases = vec!["web-1".to_owned(), "WEB-1".to_owned()];
        let error = resolve_batch_hosts(&store, &aliases).unwrap_err();
        assert_eq!(error.code, "BATCH_ALIAS_INVALID");
    }

    #[test]
    fn batch_output_budget_preserves_utf8_and_reports_truncation() {
        let mut result = crate::ssh::RemoteResult {
            trace_warning: None,
            log_filter_result: None,
            status: "ok",
            alias: "host-1".to_owned(),
            exit_code: 0,
            stdout: "测试-output".repeat(4),
            sudo_user: None,
            su_user: None,
            stderr: "error".repeat(4),
            output_truncated: false,
            host_fingerprint: None,
            host_key_algorithm: None,
            auth_key_fingerprint: None,
            verified_host_keys: Vec::new(),
        };
        limit_result_output(&mut result, 17);
        assert!(result.output_truncated);
        assert!(result.stdout.len() + result.stderr.len() <= 17);
        assert!(std::str::from_utf8(result.stdout.as_bytes()).is_ok());
        assert!(std::str::from_utf8(result.stderr.as_bytes()).is_ok());
    }

    #[test]
    fn stopping_batches_stop_after_a_non_zero_exit_as_well_as_a_failure() {
        let result = |status, exit_code| {
            BatchItem::Success(crate::ssh::RemoteResult {
                trace_warning: None,
                log_filter_result: None,
                status,
                alias: "host-1".to_owned(),
                exit_code,
                stdout: String::new(),
                sudo_user: None,
                su_user: None,
                stderr: String::new(),
                output_truncated: false,
                host_fingerprint: None,
                host_key_algorithm: None,
                auth_key_fingerprint: None,
                verified_host_keys: Vec::new(),
            })
        };
        let failure = BatchItem::Failure(failure_for_alias(
            "host-1",
            "CONNECT_FAILED",
            "The host refused the connection.",
        ));
        assert!(!stops_batch(&result("ok", 0), false));
        assert!(stops_batch(&result("remote_error", 1), false));
        assert!(stops_batch(&failure, false));
        for item in [result("ok", 0), result("remote_error", 1), failure] {
            assert!(
                !stops_batch(&item, true),
                "continue_on_error:true never stops"
            );
        }
    }

    #[test]
    fn batch_defaults_allow_eight_workers_and_cap_at_sixteen() {
        assert_eq!(DEFAULT_BATCH_CONCURRENCY, 8);
        assert_eq!(MAX_BATCH_CONCURRENCY, 16);
        assert_eq!(MAX_BATCH_HOSTS, 256);
    }

    #[test]
    fn final_batch_json_including_escaping_stays_inside_budget() {
        let make_result = |alias: &str| crate::ssh::RemoteResult {
            trace_warning: None,
            log_filter_result: None,
            status: "ok",
            alias: alias.to_owned(),
            exit_code: 0,
            stdout: "\\\"\n".repeat(2048),
            sudo_user: None,
            su_user: None,
            stderr: "测试".repeat(1024),
            output_truncated: false,
            host_fingerprint: Some("SHA256:example".to_owned()),
            host_key_algorithm: Some("ssh-ed25519".to_owned()),
            auth_key_fingerprint: None,
            verified_host_keys: Vec::new(),
        };
        let mut result = BatchResult {
            schema_version: SCHEMA_VERSION,
            status: "ok",
            action: "batch_exec",
            duration_ms: 1,
            results: vec![
                BatchItem::Success(make_result("one")),
                BatchItem::Success(make_result("two")),
            ],
            summary: BatchSummary {
                requested: 2,
                succeeded: 2,
                remote_errors: 0,
                failed: 0,
                cancelled: 0,
            },
        };
        fit_batch_result_budget(&mut result, 4096).unwrap();
        assert!(serialized_pretty_len(&result).unwrap() <= 4096);
        assert!(result.results.iter().any(|item| matches!(
            item,
            BatchItem::Success(output) if output.output_truncated
        )));
    }

    #[test]
    fn exec_many_requires_a_bounded_nonempty_command_list() {
        assert_eq!(
            validate_commands(&[]).unwrap_err().code,
            "COMMANDS_REQUIRED"
        );
        assert_eq!(
            validate_commands(&vec!["true".to_owned(); MAX_EXEC_MANY_COMMANDS + 1])
                .unwrap_err()
                .code,
            "TOO_MANY_COMMANDS"
        );
        assert!(validate_commands(&["hostname".to_owned(), "uptime".to_owned()]).is_ok());
    }

    #[test]
    fn tool_timeouts_are_capped_to_prevent_instant_overflow() {
        assert_eq!(
            timeout_duration(u64::MAX),
            Duration::from_millis(MAX_TOOL_TIMEOUT_MS)
        );
    }
}
