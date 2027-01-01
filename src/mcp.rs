//! MCP stdio server mode (`codex-hosts.exe --mcp`).
//!
//! Serves on the shared SSH runtime so one runtime owns both the transport and
//! the connection pool. Tool handlers must stay on the async path: calling a
//! `block_on` wrapper from here would panic inside the runtime.

mod cli_config;
mod cli_trace;
mod cli_vpn;
mod editor;
mod secrets;
mod sftp_tools;
pub(crate) mod supervisor;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{
    Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard,
    OwnedSemaphorePermit, RwLock, Semaphore,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::activity::NormalCallEvent;
use crate::connection;
use crate::fido;
use crate::model::{AuthPersistence, HostProfile, resolve_ssh_chain};
use crate::sftp::InspectionRequest;
use crate::sftp::manager::TransferManager;
#[cfg(test)]
use crate::sftp::{Direction, TransferRequest};
use crate::ssh::{self, OperationLimits, RemoteFailure};
use crate::storage::HostStore;
use crate::tool::{
    self, AgentIdentitiesResult, BatchAction, BatchOptions, DEFAULT_BATCH_CONCURRENCY,
    FidoIdentitiesResult, MAX_BATCH_CONCURRENCY, MAX_BATCH_OUTPUT_BYTES, SCHEMA_VERSION,
};
use crate::tunnel::{self, TunnelManager, TunnelSnapshot, TunnelSpec};
use sftp_tools::{
    DownloadDirParams, DownloadFileParams, ListParams, StatParams, TransferCancelParams,
    TransferStatusParams, UploadDirParams, UploadFileParams,
};

/// Authentication may involve a hardware touch or PIN, so the default leaves room for it.
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// A bounded default keeps an abandoned call from holding a host forever; Codex
/// passes an explicit value for anything longer.
pub(crate) const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Upper bound on tool calls in flight; per-host locks decide who may share a session.
const MAX_CONCURRENT_CALLS: usize = 4;

pub fn run() -> i32 {
    match crate::storage::owner_check() {
        crate::storage::OwnerCheck::Ok => {}
        crate::storage::OwnerCheck::Mismatch { owner, current } => {
            eprintln!(
                "codex-hosts --mcp: refusing to start: the host store is owned by {owner}, not by the current user {current}. Fix it with: {}",
                crate::storage::owner_repair_hint()
            );
            return 2;
        }
        crate::storage::OwnerCheck::Unavailable(reason) => {
            eprintln!("codex-hosts --mcp: could not verify the host store owner: {reason}");
        }
    }
    ssh::runtime().block_on(async {
        let server = Server::new();
        let tunnels = Arc::clone(&server.tunnels);
        let transfers = Arc::clone(&server.transfers);
        let service = match server.serve(rmcp::transport::stdio()).await {
            Ok(service) => service,
            Err(error) => {
                eprintln!("codex-hosts --mcp: initialize failed: {error}");
                return 2;
            }
        };
        let result = service.waiting().await;
        tunnels.shutdown().await;
        transfers.shutdown().await;
        match result {
            Ok(_) => 0,
            Err(error) => {
                eprintln!("codex-hosts --mcp: server task failed: {error}");
                2
            }
        }
    })
}

#[derive(Clone)]
struct Server {
    tool_router: ToolRouter<Self>,
    gates: Arc<CallGates>,
    tunnels: Arc<TunnelManager>,
    transfers: Arc<TransferManager>,
}

/// Serialises calls that would otherwise share one authenticated session
/// without the host having opted in: two calls on the same per-call host run
/// one after the other, batches run alone, retained hosts run concurrently.
pub(crate) struct CallGates {
    calls: Arc<Semaphore>,
    batch: Arc<RwLock<()>>,
    hosts: Mutex<HashMap<uuid::Uuid, Weak<AsyncMutex<()>>>>,
    /// Channels open on a retained host across concurrent calls, sized by the
    /// profile's `max_channels`.
    channels: Mutex<HashMap<uuid::Uuid, (Weak<Semaphore>, u32)>>,
}

pub(crate) struct CallGuard {
    _permit: OwnedSemaphorePermit,
    _batch: BatchGuard,
    _hosts: Vec<OwnedMutexGuard<()>>,
    _channels: Option<OwnedSemaphorePermit>,
}

#[allow(dead_code)] // held only for its drop
enum BatchGuard {
    Shared(OwnedRwLockReadGuard<()>),
    Exclusive(OwnedRwLockWriteGuard<()>),
}

impl CallGates {
    fn new() -> Self {
        Self {
            calls: Arc::new(Semaphore::new(MAX_CONCURRENT_CALLS)),
            batch: Arc::new(RwLock::new(())),
            hosts: Mutex::new(HashMap::new()),
            channels: Mutex::new(HashMap::new()),
        }
    }

    fn channel_budget(&self, host: &HostProfile, requested: u32) -> (Arc<Semaphore>, u32) {
        let mut budgets = self
            .channels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let limit = host.advanced.max_channels().max(1) as u32;
        let requested = requested.clamp(1, limit);
        if let Some((weak, capacity)) = budgets.get(&host.id)
            && let Some(budget) = weak.upgrade()
        {
            // A profile can change while calls still hold the old semaphore.
            // Serialize across that boundary. Waiting for the new (larger)
            // limit on the old semaphore would never complete.
            let permits = if *capacity == limit {
                requested
            } else {
                *capacity
            };
            return (budget, permits);
        }
        let budget = Arc::new(Semaphore::new(limit as usize));
        budgets.insert(host.id, (Arc::downgrade(&budget), limit));
        (budget, requested)
    }

    fn host_lock(&self, host_id: uuid::Uuid) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .hosts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(lock) = locks.get(&host_id).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(AsyncMutex::new(()));
        locks.insert(host_id, Arc::downgrade(&lock));
        lock
    }

    /// Per-host waits come before the global permit: a call queued behind a
    /// busy host (a hardware touch can take minutes) must not hold one of the
    /// few call slots that calls to other hosts need.
    async fn single_host(
        &self,
        target: &HostProfile,
        hosts: &[HostProfile],
        channels: u32,
    ) -> CallGuard {
        let mut per_call = resolve_ssh_chain(target, hosts)
            .map(|chain| chain.into_iter().cloned().collect::<Vec<_>>())
            .unwrap_or_else(|_| vec![target.clone()])
            .into_iter()
            .filter(|host| {
                host.advanced.network_device
                    || host.effective_auth_persistence() == AuthPersistence::PerCall
            })
            .map(|host| host.id)
            .collect::<Vec<_>>();
        per_call.sort_unstable();
        per_call.dedup();
        let mut guards = Vec::with_capacity(per_call.len());
        for host_id in per_call {
            guards.push(self.host_lock(host_id).lock_owned().await);
        }
        let (budget, channels) = self.channel_budget(target, channels);
        let channel_permit = budget
            .acquire_many_owned(channels)
            .await
            .expect("channel budget is never closed");
        let permit = self.permit().await;
        let batch = BatchGuard::Shared(Arc::clone(&self.batch).read_owned().await);
        CallGuard {
            _permit: permit,
            _batch: batch,
            _hosts: guards,
            _channels: Some(channel_permit),
        }
    }

    pub(crate) async fn batch(&self) -> CallGuard {
        let permit = self.permit().await;
        let batch = BatchGuard::Exclusive(Arc::clone(&self.batch).write_owned().await);
        CallGuard {
            _permit: permit,
            _batch: batch,
            _hosts: Vec::new(),
            _channels: None,
        }
    }

    async fn permit(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.calls)
            .acquire_owned()
            .await
            .expect("call semaphore is never closed")
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListHostsParams {
    /// Return only hosts carrying every one of these tags (case-insensitive).
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProbeParams {
    /// Saved host alias; matching ignores ASCII case and surrounding whitespace.
    alias: String,
    /// SSH connection and authentication phases, or TCP connection only for Telnet.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    /// Bounds the remote probe (device prompt or `hostname`) and, for Telnet, the login dialogue.
    #[serde(default)]
    command_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct DisconnectParams {
    /// Alias whose retained connections and active tunnels (including jump chains through it) to close; omit to close all.
    #[serde(default)]
    alias: Option<String>,
}

#[derive(Debug, Serialize)]
struct DisconnectResult {
    schema_version: u32,
    status: &'static str,
    disconnected: usize,
    stopped_tunnel_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExecParams {
    /// Saved host alias.
    alias: String,
    /// The exact command line to run on the remote host; sent as-is, never rewritten.
    command: String,
    /// SSH connection and authentication phases, or TCP connection only for Telnet.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    /// Bounds the remote command including the login dialogue for Telnet. Defaults to the host setting or 10 minutes.
    #[serde(default)]
    command_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExecStdinParams {
    /// Saved SSH host alias (Telnet has no separate input channel).
    alias: String,
    /// The exact command line to run on the remote host; sent as-is, never rewritten.
    command: String,
    /// Exact UTF-8 text written to the command's stdin (up to 1 MiB, no newline added), then EOF.
    stdin: String,
    /// Bounds connection and authentication.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    /// Bounds the remote command; when omitted, the host profile's default, else 10 minutes.
    #[serde(default)]
    command_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TunnelStartParams {
    /// Saved SSH host alias.
    alias: String,
    /// Destination port from 1 to 65535, reached from the SSH host.
    remote_port: u16,
    /// Destination as seen from the SSH host. Defaults to 127.0.0.1.
    #[serde(default)]
    remote_host: Option<String>,
    /// Local port. Zero (the default) asks the OS to choose.
    #[serde(default)]
    local_port: Option<u16>,
    /// Local loopback IP address. Defaults to 127.0.0.1 and also supports ::1.
    #[serde(default)]
    local_bind: Option<String>,
    /// Optional SSH connection and authentication stage timeout, in milliseconds.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
}

impl TunnelStartParams {
    fn spec(&self) -> TunnelSpec {
        let mut spec = TunnelSpec::default();
        if let Some(bind) = &self.local_bind {
            spec.local_bind.clone_from(bind);
        }
        if let Some(host) = &self.remote_host {
            spec.remote_host.clone_from(host);
        }
        spec.local_port = self.local_port.unwrap_or_default();
        spec.remote_port = self.remote_port;
        spec
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TunnelListParams {
    /// Optional host alias filter.
    #[serde(default)]
    alias: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TunnelStopParams {
    /// Tunnel UUID. Omit to stop all tunnels in this MCP server.
    #[serde(default)]
    tunnel_id: Option<Uuid>,
}

#[derive(Serialize)]
struct TunnelStarted {
    status: &'static str,
    tunnel_id: Uuid,
    host_alias: String,
    local_address: std::net::SocketAddr,
    remote_address: String,
    url_hint: String,
    verified_host_keys: Vec<ssh::VerifiedHostKey>,
}

#[derive(Serialize)]
struct TunnelsStopped {
    status: &'static str,
    stopped: usize,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExecManyParams {
    /// Saved SSH host alias, or a Telnet host with network_device enabled.
    alias: String,
    /// 1 to 64 commands. Network devices execute one CLI line at a time in order.
    commands: Vec<String>,
    /// Concurrent command channels on this host (1-16, default 8), capped by its max_channels.
    #[serde(default)]
    max_concurrency: Option<usize>,
    /// Bounds connection and authentication.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    /// Bounds each command; when omitted, the host profile's default, else 10 minutes.
    #[serde(default)]
    command_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BatchProbeParams {
    /// Explicit list of 1 to 256 saved host aliases; an empty list is rejected, never "all hosts".
    aliases: Vec<String>,
    /// Concurrent host workers (1-16, default 8), capped by the number of requested hosts.
    #[serde(default)]
    max_concurrency: Option<usize>,
    /// Bounds SSH connection and authentication phases, or just the TCP connection for Telnet.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    /// Bounds each host's probe (device prompt or `hostname`) and, for Telnet, its login dialogue.
    #[serde(default)]
    command_timeout_ms: Option<u64>,
    /// Optional shared execution deadline. Starts after batch admission and any required approval.
    #[serde(default)]
    batch_timeout_ms: Option<u64>,
    /// Keep going after a host fails (default true); false stops starting new hosts after the first error or non-zero exit.
    #[serde(default = "default_true")]
    continue_on_error: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BatchExecParams {
    /// Explicit list of 1 to 256 saved host aliases; an empty list is rejected, never "all hosts".
    aliases: Vec<String>,
    /// The same command line, sent exactly as given to every listed host.
    command: String,
    /// Open an SSH PTY shell and run a single device CLI show/display query. Network-device profiles always use the device CLI; regular SSH defaults to normal exec.
    #[serde(default)]
    ssh_cli: bool,
    /// Only with ssh_cli:true and show log/logging. Stop after 1–500 nonblank output
    /// lines per host, including headers. A capped sample sets output_truncated:true.
    #[serde(default)]
    ssh_cli_max_lines: Option<usize>,
    /// Concurrent host workers (1-16, default 8), capped by the number of requested hosts.
    #[serde(default)]
    max_concurrency: Option<usize>,
    /// Bounds SSH connection and authentication phases, or just the TCP connection for Telnet.
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    /// Bounds each host's command and, for Telnet, its login dialogue.
    #[serde(default)]
    command_timeout_ms: Option<u64>,
    /// Optional shared execution deadline. Starts after batch admission and any required approval.
    #[serde(default)]
    batch_timeout_ms: Option<u64>,
    /// Keep going after a host fails (default true); false stops starting new hosts after the first error or non-zero exit.
    #[serde(default = "default_true")]
    continue_on_error: bool,
}

fn default_true() -> bool {
    true
}

#[tool_router]
impl Server {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
            gates: Arc::new(CallGates::new()),
            tunnels: Arc::new(TunnelManager::default()),
            transfers: Arc::new(TransferManager::default()),
        }
    }

    #[tool(
        name = "disconnect",
        description = "Drop retained SSH and network-device Telnet sessions and stop active tunnels targeting or jumping through one alias (or all when omitted). Returns `disconnected` for retained sessions only (stopping tunnels on a per-call host still reports 0). Does not cancel background SFTP transfers. Safe to repeat.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn disconnect(&self, Parameters(params): Parameters<DisconnectParams>) -> CallToolResult {
        let audit = CallActivity::audit_only("disconnect", params.alias.as_deref());
        audit.finish(
            disconnect_hosts(&self.tunnels, params).await,
            |result| serde_json::json!({"disconnected": result.disconnected}),
        )
    }

    #[tool(
        name = "list_hosts",
        description = "List saved SSH/Telnet profiles and trust metadata. For local password hosts, has_required_secret is false for both a missing credential and a Credential Manager read failure. An unlisted vault alias can still resolve on the requested host operation.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_hosts(&self, Parameters(params): Parameters<ListHostsParams>) -> CallToolResult {
        let audit = CallActivity::audit_only("list_hosts", None);
        let store = tool::load_store_for_listing().await;
        audit.finish(
            store.and_then(|store| tool::list_hosts(&store, params.tags)),
            |_| serde_json::Value::Null,
        )
    }

    #[tool(
        name = "agent_identities",
        description = "List identities currently loaded in Windows OpenSSH Agent or Pageant.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn agent_identities(&self) -> CallToolResult {
        finish(
            ssh::agent_identities_async()
                .await
                .map(|identities| AgentIdentitiesResult {
                    schema_version: SCHEMA_VERSION,
                    status: "ok",
                    identities,
                }),
        )
    }

    #[tool(
        name = "fido_identities",
        description = "List OpenSSH FIDO handles (ECDSA-SK / Ed25519-SK) found on this machine and whether the FIDO helper is available.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn fido_identities(&self) -> CallToolResult {
        finish(Ok::<_, RemoteFailure>(FidoIdentitiesResult {
            schema_version: SCHEMA_VERSION,
            status: "ok",
            helper_available: fido::helper_available(),
            identities: fido::discover_handles(),
        }))
    }

    #[tool(
        name = "probe",
        description = "Authenticate and check the CLI prompt for a network device or run `hostname` on a regular host. Surfaces unknown/changed SSH host keys. Updates local `verified` metadata on success.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn probe(
        &self,
        Parameters(params): Parameters<ProbeParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("probe", [params.alias.as_str()], "probe");
        let outcome = cancellable(ct, probe_host(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "exec",
        description = "Run one command on a saved SSH or Telnet host and return its exit code and captured output (up to 1 MiB). The command is sent exactly as given. For network_device:true, send one CLI line. Check the output for device errors. On regular Telnet, exit_code is the status the remote shell prints, or 0 when it prints none, so also judge from the output. Never retry automatically: the command may not be idempotent.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn exec(
        &self,
        Parameters(params): Parameters<ExecParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("exec", [params.alias.as_str()], &params.command);
        let outcome = cancellable(ct, exec_host(&self.gates, params, None, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "exec_stdin",
        description = "Run one command on a saved SSH host with exact UTF-8 text on its stdin (for example `python3 -` with a script). The program text is opaque to policy review, which is why this is a separate tool. Same result shape and rules as exec.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn exec_stdin(
        &self,
        Parameters(params): Parameters<ExecStdinParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let ExecStdinParams {
            alias,
            command,
            stdin,
            connect_timeout_ms,
            command_timeout_ms,
        } = params;
        let activity = CallActivity::new("exec_stdin", [alias.as_str()], &command);
        let params = ExecParams {
            alias,
            command,
            connect_timeout_ms,
            command_timeout_ms,
        };
        let outcome = cancellable(ct, exec_host(&self.gates, params, Some(stdin), &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "upload_file",
        description = "Upload a file over native SFTP with atomic publication by default, optional resume, and background execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn upload_file(
        &self,
        Parameters(params): Parameters<UploadFileParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        sftp_tools::transfer(self, "upload_file", params.into(), context).await
    }

    #[tool(
        name = "download_file",
        description = "Download a file over native SFTP with optional resume and background execution. Returns the full-file SHA-256.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn download_file(
        &self,
        Parameters(params): Parameters<DownloadFileParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        sftp_tools::transfer(self, "download_file", params.into(), context).await
    }

    #[tool(
        name = "upload_dir",
        description = "Upload a directory tree over one SFTP connection, with exclusions, skip-existing, resume, and background execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn upload_dir(
        &self,
        Parameters(params): Parameters<UploadDirParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        sftp_tools::transfer(self, "upload_dir", params.into(), context).await
    }

    #[tool(
        name = "download_dir",
        description = "Download a directory tree over one SFTP connection, with exclusions, skip-existing, resume, and background execution.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn download_dir(
        &self,
        Parameters(params): Parameters<DownloadDirParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        sftp_tools::transfer(self, "download_dir", params.into(), context).await
    }

    #[tool(
        name = "sftp_stat",
        description = "Inspect remote SFTP metadata. A missing path returns exists:false.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn sftp_stat(
        &self,
        Parameters(params): Parameters<StatParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        sftp_tools::inspect(
            self,
            (
                "sftp_stat",
                &params.alias,
                params.remote_path,
                params.connect_timeout_ms,
            ),
            InspectionRequest::Stat {
                follow_symlinks: params.follow_symlinks.unwrap_or(true),
            },
            ct,
        )
        .await
    }

    #[tool(
        name = "sftp_list",
        description = "List remote SFTP directory entries, with directories first and a bounded result.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn sftp_list(
        &self,
        Parameters(params): Parameters<ListParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        sftp_tools::inspect(
            self,
            (
                "sftp_list",
                &params.alias,
                params.remote_path,
                params.connect_timeout_ms,
            ),
            InspectionRequest::List {
                max_entries: params.max_entries.unwrap_or(1000),
            },
            ct,
        )
        .await
    }

    #[tool(
        name = "transfer_status",
        description = "List background transfers or inspect and optionally wait for a single transfer by UUID.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn transfer_status(
        &self,
        Parameters(params): Parameters<TransferStatusParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        sftp_tools::status(&self.transfers, params, &ct).await
    }

    #[tool(
        name = "transfer_cancel",
        description = "Cancel a background transfer by UUID or cancel all active transfers in this server.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn transfer_cancel(
        &self,
        Parameters(params): Parameters<TransferCancelParams>,
    ) -> CallToolResult {
        sftp_tools::cancel(&self.transfers, params)
    }

    #[tool(
        name = "tunnel_start",
        description = "Start loopback-only TCP forwarding through a saved SSH host, with the host's normal approval policy. The destination is reached from the SSH host. The tunnel stays open in this MCP server until stopped, disconnected, or the server exits.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn tunnel_start(
        &self,
        Parameters(params): Parameters<TunnelStartParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("tunnel_start", [params.alias.as_str()], "");
        let outcome = start_tunnel(self, &params, &activity, &ct).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "tunnel_list",
        description = "List this MCP server's SSH tunnels, including their endpoints, state, connection counts and byte counters. Optionally filter by alias.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn tunnel_list(
        &self,
        Parameters(params): Parameters<TunnelListParams>,
    ) -> CallToolResult {
        let audit = CallActivity::audit_only("tunnel_list", params.alias.as_deref());
        let store = match load_store() {
            Ok(store) => store,
            Err(error) => {
                let response = tool_result(&error, true);
                audit.record(&Err::<(), _>(error), |_| serde_json::Value::Null);
                return response;
            }
        };
        let visible = tool::VisibleHostSet::from_store(&store);
        let all = self.tunnels.list_with_hosts();
        let mut hidden_active = 0usize;
        let mut tunnels = Vec::new();
        for (chain_ids, chain_aliases, tunnel) in all {
            if visible.hides_chain(
                &chain_ids,
                &chain_aliases,
                &tunnel.host_alias,
                &tunnel.verified_host_keys,
            ) {
                if matches!(tunnel.state, tunnel::TunnelState::Running) {
                    hidden_active += 1;
                }
                continue;
            }
            if params
                .alias
                .as_ref()
                .is_none_or(|alias| alias.trim().eq_ignore_ascii_case(tunnel.host_alias.trim()))
            {
                tunnels.push(tunnel);
            }
        }
        audit.record(
            &Ok::<_, RemoteFailure>(()),
            |_| serde_json::json!({"count": tunnels.len()}),
        );
        let mut body = serde_json::json!({"status": "ok", "tunnels": tunnels});
        if hidden_active > 0
            && params.alias.is_none()
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert(
                "hidden_active_count".into(),
                serde_json::json!(hidden_active),
            );
        }
        tool_result(&body, false)
    }

    #[tool(
        name = "tunnel_stop",
        description = "Stop a tunnel by UUID or stop all tunnels in this MCP server when the UUID is omitted.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn tunnel_stop(
        &self,
        Parameters(params): Parameters<TunnelStopParams>,
    ) -> CallToolResult {
        let snapshot = params.tunnel_id.and_then(|id| {
            self.tunnels
                .list()
                .into_iter()
                .find(|tunnel| tunnel.id == id)
        });
        let mut activity = CallActivity::new(
            "tunnel_stop",
            snapshot.iter().map(|tunnel| tunnel.host_alias.as_str()),
            "",
        );
        if let Some(snapshot) = snapshot {
            activity.event.detail = Some(tunnel_detail(&snapshot));
        }
        let stopped = match params.tunnel_id {
            Some(id) => match self.tunnels.stop_async(id).await {
                Some(true) => Ok(1),
                Some(false) => Ok(0),
                None => Err(RemoteFailure::new(
                    "TUNNEL_NOT_FOUND",
                    "The tunnel ID is unknown to this server.",
                )),
            },
            None => Ok(self.tunnels.stop_all_async().await),
        };
        activity.finish(stopped.map(|stopped| TunnelsStopped {
            status: "ok",
            stopped,
        }))
    }

    #[tool(
        name = "exec_sudo",
        description = "Run an absolute program with exact args as an explicit required `user` on a saved SSH host. Requires /usr/bin/sudo and /bin/sh permitted by sudoers. Saved-password supply (reusing SSH login password or an optional override) is controlled by host Advanced settings; passwordless sudo works when off. No PTY, stdin, or batch. For scripts use /bin/sh with args [\"-c\", \"...\"]. Never retry automatically.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn exec_sudo(
        &self,
        Parameters(params): Parameters<crate::sudo::Request>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let mut activity = CallActivity::new("exec_sudo", [params.alias.as_str()], &params.program);
        activity.event.detail = Some(crate::activity::single_line(&params.user));
        let outcome = cancellable(ct, exec_sudo_host(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "exec_su",
        description = "Run an absolute program with exact args as an explicit required target `user` on a saved SSH host. Authenticates the target user (never another user's SSH password); passwordless policies (e.g. root-to-user) work with password supply off. Requires util-linux /usr/bin/su, /usr/bin/env, and /bin/sh. No PTY, stdin, or batch. For scripts use /bin/sh with args [\"-c\", \"...\"]. Never retry automatically.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn exec_su(
        &self,
        Parameters(params): Parameters<crate::su::Request>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let mut activity = CallActivity::new("exec_su", [params.alias.as_str()], &params.program);
        activity.event.detail = Some(crate::activity::single_line(&params.user));
        let outcome = cancellable(ct, exec_su_host(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "ssh_cli_help",
        description = "Preview fixed DCFOS help offline. With request:true, open an isolated SSH PTY. Debug, undebug and DP help stay in execution mode. VPN topics enter global configuration mode. Send the fixed prefix and ? without Enter, then close. No debugging, free-form input, pager or confirmation replies.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn ssh_cli_help(
        &self,
        Parameters(params): Parameters<cli_vpn::HelpParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("ssh_cli_help", [params.alias.as_str()], "help");
        let outcome = cancellable(ct, cli_vpn::help(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "ssh_cli_trace_check",
        description = "Preview one IPv4 source, destination and UDP destination port 500 or 4500 offline. With verify:true read only complete show debug and show dp filter status. Never start tracing, change filters, read logs or return status bodies. An empty baseline alone is insufficient to enable tracing.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn ssh_cli_trace_check(
        &self,
        Parameters(params): Parameters<cli_trace::Params>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("ssh_cli_trace_check", [params.alias.as_str()], "check");
        let outcome = cancellable(ct, cli_trace::check(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "exec_cli_clear",
        description = "Preview a candidate DCFOS clear for exactly one IPv4 IKE peer, IPsec SA ID or session ID. Applying requires verified syntax, apply:true and matching live help. A fresh PTY may reconnect once before sending. Follows SSH call approval settings. Never replay or auto-confirm. Verify state read-only after interruption.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn exec_cli_clear(
        &self,
        Parameters(params): Parameters<cli_vpn::ClearParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("exec_cli_clear", [params.alias.as_str()], "clear");
        let outcome = cancellable(ct, cli_vpn::clear(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "exec_cli_config",
        description = "Preview one saved SSH device's ordered DCFOS NAT commands offline. With apply:true, follow the saved target and jump hosts' call approval settings and run one isolated PTY, checking every echo and mode prompt. Stops on unexpected responses. Never save, auto-confirm, retry or replay. Verify state read-only after any interruption.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn exec_cli_config(
        &self,
        Parameters(params): Parameters<cli_config::Params>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let activity = CallActivity::new("exec_cli_config", [params.alias.as_str()], "configure");
        let outcome = cancellable(ct, cli_config::execute(&self.gates, params, &activity)).await;
        activity.finish(outcome)
    }

    #[tool(
        name = "exec_many",
        description = "Run 1 to 64 commands. Network devices use one terminal in order. Return to the login prompt. Inspect failure.step (1-based), error_code, error_message and may_have_applied even when isError=false. For supported date-filtered logs, log_filter_result=no_match confirms empty output only. Unknown, truncated or incomplete output cannot establish absence. Stop and verify uncertain steps read-only. Never replay. No timed trace shutdown or cleanup guarantee. Regular SSH runs independent commands concurrently. Results keep input order.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn exec_many(
        &self,
        Parameters(params): Parameters<ExecManyParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let mut activity = CallActivity::new(
            "exec_many",
            [params.alias.as_str()],
            params.commands.first().map_or("", String::as_str),
        );
        activity.requested = Some(params.commands.len());
        let outcome = cancellable(
            context.ct,
            exec_many_host(&self.gates, params, &activity, &context.id),
        )
        .await;
        activity.finish(outcome)
    }

    #[tool(
        name = "open_host_editor",
        description = "Open the host editor window for one alias (prefilled with non-secret fields) so the user can enter secrets or confirm a reported host key. A new local alias can save on open; continue only on `saved` or `trusted`. For an unlisted alias, try the host operation first for vault discovery.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn open_host_editor(
        &self,
        Parameters(params): Parameters<editor::OpenHostEditorParams>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let audit = CallActivity::audit_only("open_host_editor", Some(&params.alias));
        let outcome = cancellable(ct, editor::open_host_editor(params)).await;
        if let Some(mut call) = audit.0 {
            call.prepare_terminal_event(&outcome);
        }
        finish(outcome)
    }

    #[tool(
        name = "temporary_secrets_open",
        description = "Declare memory-only secret field names (API keys, tokens) and open the app's masked editor for the user to fill them. Returns the session UUID and per-field readiness; values are never returned. Reuse fields that are already ready.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn temporary_secrets_open(
        &self,
        Parameters(params): Parameters<secrets::OpenParams>,
    ) -> CallToolResult {
        finish(secrets::flag_errors(secrets::open(params).await))
    }

    #[tool(
        name = "temporary_secrets_status",
        description = "Report readiness of the declared secret fields and the last operations in a temporary-secrets session.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn temporary_secrets_status(
        &self,
        Parameters(params): Parameters<secrets::StatusParams>,
    ) -> CallToolResult {
        finish(secrets::flag_errors(secrets::status(params).await))
    }

    #[tool(
        name = "temporary_secrets_run",
        description = "Run a trusted local program with declared memory-only secret fields injected into its environment by name. Waits for GUI approval if any referenced field requires approval. Returns `operation_id` to poll via `temporary_secrets_status`; child output is discarded.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn temporary_secrets_run(
        &self,
        Parameters(params): Parameters<secrets::RunParams>,
    ) -> CallToolResult {
        finish(secrets::flag_errors(secrets::run(params).await))
    }

    #[tool(
        name = "batch_probe",
        description = "Probe an explicit list of 1–256 saved hosts in input order. Never trusts host keys automatically; failures include observed key info for `open_host_editor`. Updates local `verified` metadata on success.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn batch_probe(
        &self,
        Parameters(params): Parameters<BatchProbeParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let activity = CallActivity::new(
            "batch_probe",
            params.aliases.iter().map(String::as_str),
            "probe",
        );
        let report = &activity;
        let request_id = context.id;
        let outcome = cancellable(context.ct, async move {
            let store = tool::load_store_for_aliases(&params.aliases).await?;
            tool::execute_batch(
                store,
                params.aliases,
                BatchAction::Probe,
                BatchOptions {
                    max_concurrency: params.max_concurrency,
                    timeouts: Arc::new(batch_timeouts(
                        params.connect_timeout_ms,
                        params.command_timeout_ms,
                    )),
                    timeout_ms: params.batch_timeout_ms,
                    continue_on_error: params.continue_on_error,
                    request_id,
                },
                report,
                &self.gates,
            )
            .await
        })
        .await;
        activity.finish(outcome)
    }

    #[tool(
        name = "batch_exec",
        description = "Run the same command concurrently across an explicit list of 1–256 saved hosts while preserving input order in results. Network devices use the CLI automatically. ssh_cli:true restricts SSH to one show/display query. Inspect per-host results before any retry; never replay completed hosts.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn batch_exec(
        &self,
        Parameters(params): Parameters<BatchExecParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let activity = CallActivity::new(
            "batch_exec",
            params.aliases.iter().map(String::as_str),
            &params.command,
        );
        let report = &activity;
        let request_id = context.id;
        let outcome = cancellable(context.ct, async move {
            let action = if params.ssh_cli {
                BatchAction::CliQuery(ssh::CliQuery::new(
                    params.command,
                    params.ssh_cli_max_lines,
                )?)
            } else if params.ssh_cli_max_lines.is_some() {
                return Err(RemoteFailure::new(
                    "INVALID_CLI_LIMIT",
                    "ssh_cli_max_lines requires ssh_cli:true.",
                ));
            } else {
                BatchAction::Exec(params.command)
            };
            let store = tool::load_store_for_aliases(&params.aliases).await?;
            tool::execute_batch(
                store,
                params.aliases,
                action,
                BatchOptions {
                    max_concurrency: params.max_concurrency,
                    timeouts: Arc::new(batch_timeouts(
                        params.connect_timeout_ms,
                        params.command_timeout_ms,
                    )),
                    timeout_ms: params.batch_timeout_ms,
                    continue_on_error: params.continue_on_error,
                    request_id,
                },
                report,
                &self.gates,
            )
            .await
        })
        .await;
        activity.finish(outcome)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Server {
    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        use rmcp::handler::server::tool::ToolCallContext;
        use rmcp::model::CallToolResponse;

        let audit = crate::logging::is_enabled().then(|| {
            (
                self.tool_router
                    .get(&request.name)
                    .map(|tool| tool.name.clone()),
                Instant::now(),
            )
        });
        let mut outcome = crate::bitwarden::scope_call_session(
            self.tool_router
                .call(ToolCallContext::new(self, request, context)),
        )
        .await;
        if let Ok(CallToolResponse::Complete(result)) = &mut outcome
            && result.is_error == Some(true)
            && result.structured_content.is_none()
        {
            let message = result
                .content
                .iter()
                .filter_map(|block| block.as_text().map(|text| text.text.as_str()))
                .collect::<Vec<_>>()
                .join(" ");
            let message = if message.trim().is_empty() {
                "Invalid tool arguments.".to_owned()
            } else {
                message
            };
            *result = tool_result(&RemoteFailure::new("INVALID_PARAMS", message), true);
        }
        if let Some((known_tool, started)) = audit {
            let code = match &outcome {
                Err(_) if known_tool.is_none() => Some("TOOL_NOT_FOUND"),
                Err(_) => Some("TOOL_DISPATCH_FAILED"),
                Ok(CallToolResponse::Complete(result))
                    if result.is_error == Some(true)
                        && result
                            .structured_content
                            .as_ref()
                            .and_then(|v| v.get("code"))
                            .and_then(serde_json::Value::as_str)
                            == Some("INVALID_PARAMS") =>
                {
                    Some("INVALID_PARAMS")
                }
                _ => None,
            };
            if let Some(code) = code {
                crate::logging::record(
                    "mcp",
                    known_tool.as_deref().unwrap_or("unknown_tool"),
                    || crate::logging::Fields {
                        call_id: Some(Uuid::new_v4()),
                        status: Some("failed"),
                        error_code: Some(code),
                        duration_ms: Some(crate::logging::ms(started.elapsed())),
                        ..Default::default()
                    },
                );
            }
        }
        outcome
    }

    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_tool_list_changed()
            .build();
        ServerConfig::new(capabilities)
            .with_server_info(
                Implementation::new("codex-hosts", env!("CARGO_PKG_VERSION")).with_title(concat!(
                    "Codex Hosts · ",
                    env!("CARGO_PKG_VERSION"),
                    " · device-cli/2"
                )),
            )
            .with_instructions(instructions())
    }
}

async fn probe_host(
    gates: &CallGates,
    params: ProbeParams,
    activity: &CallActivity,
) -> Result<ssh::RemoteResult, RemoteFailure> {
    let (store, host) = tool::load_host(&params.alias).await?;
    tool::validate_profile(&host)?;
    let approved = activity
        .authorize(crate::approval::Review::new(
            std::slice::from_ref(&host),
            &store.hosts,
            vec![connection::probe_review(std::slice::from_ref(&host)).into()],
            None,
            None,
        )?)
        .await?;
    let _guard = gates.single_host(&host, &store.hosts, 1).await;
    activity.running();
    let result = connection::probe_async(
        &host,
        &store.hosts,
        host_limits(
            &host,
            params.connect_timeout_ms,
            params.command_timeout_ms,
            approved,
        ),
    )
    .await?;
    tool::merge_verified_host_keys(&store.hosts, &result.verified_host_keys).await?;
    Ok(result)
}

async fn start_tunnel(
    server: &Server,
    params: &TunnelStartParams,
    activity: &CallActivity,
    ct: &CancellationToken,
) -> Result<TunnelStarted, RemoteFailure> {
    let spec = params.spec();
    let (_, remote) = spec.validate()?;
    let remote = tunnel::remote_address(remote, spec.remote_port);
    let operation = async {
        let (store, host) = tool::load_host(&params.alias).await?;
        tunnel::require_ssh(&host)?;
        tool::validate_profile(&host)?;
        let bound = server.tunnels.bind(&host, &store.hosts, spec).await?;
        let bound_local = bound.local_addr();
        let review = crate::approval::Review::new(
            std::slice::from_ref(&host),
            &store.hosts,
            vec![format!("ssh -L {bound_local}:{remote}")],
            None,
            None,
        )?;
        let (approved, _guard) = tokio::select! {
            biased;
            error = bound.cancelled() => return Err(error),
            result = async {
                let approved = activity.authorize(review).await?;
                let guard = server.gates.single_host(&host, &store.hosts, 1).await;
                Ok((approved, guard))
            } => result?,
        };
        activity.running();
        let limits = host_limits(&host, params.connect_timeout_ms, None, approved);
        let snapshot = bound.connect(&store.hosts, limits, ct).await?;
        let mut publication = TunnelPublication {
            manager: &server.tunnels,
            pending: Some(snapshot.id),
        };
        tool::merge_verified_host_keys(&store.hosts, &snapshot.verified_host_keys).await?;
        publication.pending = None;
        Ok(TunnelStarted {
            status: "ok",
            tunnel_id: snapshot.id,
            host_alias: snapshot.host_alias,
            local_address: snapshot.local_addr,
            remote_address: remote,
            url_hint: tunnel::url_hint(snapshot.local_addr),
            verified_host_keys: snapshot.verified_host_keys,
        })
    };
    tokio::select! {
        biased;
        _ = ct.cancelled() => Err(RemoteFailure::new("CANCELLED", "Port forwarding was cancelled.")),
        result = operation => result,
    }
}

/// An unreported listener must close if writing the verified keys fails or
/// the tool call is dropped while waiting for that write.
struct TunnelPublication<'a> {
    manager: &'a TunnelManager,
    pending: Option<Uuid>,
}

impl Drop for TunnelPublication<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.pending {
            self.manager.stop(id);
        }
    }
}

async fn exec_host(
    gates: &CallGates,
    params: ExecParams,
    stdin: Option<String>,
    activity: &CallActivity,
) -> Result<ssh::RemoteResult, RemoteFailure> {
    let (store, host) = tool::load_host(&params.alias).await?;
    tool::validate_profile(&host)?;
    ssh::validate_stdin(stdin.as_deref())?;
    if host.advanced.network_device {
        ssh::device::validate(&params.command, stdin.as_deref())?;
    }
    let approved = activity
        .authorize(crate::approval::Review::new(
            std::slice::from_ref(&host),
            &store.hosts,
            vec![params.command.clone()],
            stdin.as_deref(),
            None,
        )?)
        .await?;
    let _guard = gates.single_host(&host, &store.hosts, 1).await;
    activity.running();
    connection::execute_with_input_async(
        &host,
        &store.hosts,
        &params.command,
        stdin.as_deref(),
        host_limits(
            &host,
            params.connect_timeout_ms,
            params.command_timeout_ms,
            approved,
        ),
    )
    .await
}

async fn exec_many_host(
    gates: &CallGates,
    params: ExecManyParams,
    activity: &CallActivity,
    request_id: &rmcp::model::RequestId,
) -> Result<ssh::RemoteManyResult, RemoteFailure> {
    tool::validate_commands(&params.commands)?;
    let (store, host) = tool::load_host(&params.alias).await?;
    tool::validate_profile(&host)?;
    if host.advanced.network_device {
        for command in &params.commands {
            ssh::device::validate(command, None)?;
        }
    }
    let approved = activity
        .authorize(crate::approval::Review::new(
            std::slice::from_ref(&host),
            &store.hosts,
            params.commands.clone(),
            None,
            None,
        )?)
        .await?;
    let concurrency = params
        .max_concurrency
        .unwrap_or(DEFAULT_BATCH_CONCURRENCY)
        .clamp(1, MAX_BATCH_CONCURRENCY)
        .min(host.advanced.max_channels());
    let _guard = gates
        .single_host(&host, &store.hosts, concurrency as u32)
        .await;
    activity.running();
    let mut limits = host_limits(
        &host,
        params.connect_timeout_ms,
        params.command_timeout_ms,
        approved,
    );
    limits.output_bytes = Some(MAX_BATCH_OUTPUT_BYTES);
    let mut result =
        connection::execute_many_async(&host, &store.hosts, &params.commands, concurrency, limits)
            .await?;
    tool::fit_many_result_budget(&mut result, MAX_BATCH_OUTPUT_BYTES, request_id)?;
    Ok(result)
}

async fn exec_sudo_host(
    gates: &CallGates,
    params: crate::sudo::Request,
    activity: &CallActivity,
) -> Result<ssh::RemoteResult, RemoteFailure> {
    let (store, host) = tool::load_host(&params.alias).await?;
    tool::validate_profile(&host)?;
    let target = crate::sudo::validate(&host, &params.program, &params.args, Some(&params.user))?;
    let approved = activity
        .authorize(crate::approval::Review::new(
            std::slice::from_ref(&host),
            &store.hosts,
            vec![format!(
                "{} {}",
                params.program,
                serde_json::to_string(&params.args).unwrap_or_default()
            )],
            None,
            Some(target.clone()),
        )?)
        .await?;
    let _guard = gates.single_host(&host, &store.hosts, 1).await;
    activity.running();
    connection::execute_sudo_async(
        &host,
        &store.hosts,
        &params.program,
        &params.args,
        Some(&target),
        host_limits(
            &host,
            params.connect_timeout_ms,
            params.command_timeout_ms,
            approved,
        ),
    )
    .await
}

async fn exec_su_host(
    gates: &CallGates,
    params: crate::su::Request,
    activity: &CallActivity,
) -> Result<ssh::RemoteResult, RemoteFailure> {
    let (store, host) = tool::load_host(&params.alias).await?;
    tool::validate_profile(&host)?;
    let target = crate::su::validate(&host, &params.program, &params.args, Some(&params.user))?;
    let approved = activity
        .authorize(
            crate::approval::Review::new(
                std::slice::from_ref(&host),
                &store.hosts,
                vec![format!(
                    "{} {}",
                    params.program,
                    serde_json::to_string(&params.args).unwrap_or_default()
                )],
                None,
                None,
            )?
            .with_su_user(target.clone()),
        )
        .await?;
    let _guard = gates.single_host(&host, &store.hosts, 1).await;
    activity.running();
    connection::execute_su_async(
        &host,
        &store.hosts,
        &params.program,
        &params.args,
        Some(&target),
        host_limits(
            &host,
            params.connect_timeout_ms,
            params.command_timeout_ms,
            approved,
        ),
    )
    .await
}

/// Tracks one MCP call, including cancellation while waiting for approval or a slot.
pub(crate) struct CallActivity {
    event: NormalCallEvent,
    finished: bool,
    started: Instant,
    requested: Option<usize>,
    history: bool,
    audit: bool,
    transfer: Option<(crate::sftp::TransferAudit, bool)>,
}

struct AuditOnly(Option<CallActivity>);

impl AuditOnly {
    fn finish<T: Serialize>(
        self,
        outcome: Result<T, RemoteFailure>,
        metrics: impl FnOnce(&T) -> serde_json::Value,
    ) -> CallToolResult {
        self.record(&outcome, metrics);
        finish(outcome)
    }

    fn record<T>(
        self,
        outcome: &Result<T, RemoteFailure>,
        metrics: impl FnOnce(&T) -> serde_json::Value,
    ) {
        if let Some(call) = self.0 {
            call.record_plain(outcome, metrics);
        }
    }
}

impl CallActivity {
    fn new<'a>(tool: &str, hosts: impl IntoIterator<Item = &'a str>, command: &str) -> Self {
        Self {
            event: NormalCallEvent::new(Uuid::new_v4(), tool, hosts, command),
            finished: false,
            started: Instant::now(),
            requested: None,
            history: true,
            audit: true,
            transfer: None,
        }
    }

    fn audit_only(tool: &str, host: Option<&str>) -> AuditOnly {
        AuditOnly(crate::logging::is_enabled().then(|| {
            let mut call = Self::new(tool, host, "");
            call.history = false;
            call
        }))
    }

    fn record_plain<T>(
        mut self,
        outcome: &Result<T, RemoteFailure>,
        metrics: impl FnOnce(&T) -> serde_json::Value,
    ) {
        let mut event = self.event.clone();
        if let Err(error) = outcome {
            record_activity_failure(&mut event, error.code);
        } else {
            event.status = "completed".into();
        }
        self.record_audit(&event, || {
            outcome.as_ref().map_or(serde_json::Value::Null, metrics)
        });
        self.finished = true;
    }

    pub(crate) async fn authorize(
        &self,
        review: crate::approval::Review,
    ) -> Result<bool, RemoteFailure> {
        crate::approval::authorize(self.event.id, review).await
    }

    pub(crate) fn running(&self) {
        let mut event = self.event.clone();
        event.status = "running".into();
        report_activity(event);
    }

    fn finish<T: Serialize + ActivityResult>(
        mut self,
        outcome: Result<T, RemoteFailure>,
    ) -> CallToolResult {
        self.record(&outcome);
        finish(outcome)
    }

    fn record<T: ActivityResult>(&mut self, outcome: &Result<T, RemoteFailure>) {
        report_activity(self.prepare_terminal_event(outcome));
    }

    async fn record_async<T: ActivityResult>(&mut self, outcome: &Result<T, RemoteFailure>) {
        let event = self.prepare_terminal_event(outcome);
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            tokio::task::spawn_blocking(move || {
                crate::temporary_secrets::report_call_activity(event)
            }),
        )
        .await;
    }

    fn prepare_terminal_event<T: ActivityResult>(
        &mut self,
        outcome: &Result<T, RemoteFailure>,
    ) -> NormalCallEvent {
        let mut event = self.event.clone();
        match outcome {
            Ok(result) => result.record_activity(&mut event),
            Err(error) => record_activity_failure(&mut event, error.code),
        }
        if self.audit {
            self.record_audit(&event, || match outcome {
                Ok(result) => result.audit_metrics(),
                Err(_) => self.failure_metrics(&event),
            });
        }
        self.finished = true;
        event
    }

    fn record_audit(&self, event: &NormalCallEvent, metrics: impl FnOnce() -> serde_json::Value) {
        crate::logging::record("mcp", &event.tool, || {
            let mut metrics = metrics();
            if event.tool == "exec_many"
                && let Some(fields) = metrics.as_object_mut()
            {
                fields.insert(
                    "duration_ms".into(),
                    serde_json::json!(crate::logging::ms(self.started.elapsed())),
                );
            }
            if let Some((options, background)) = self.transfer
                && let serde_json::Value::Object(options) = options.metrics(background)
            {
                if let Some(fields) = metrics.as_object_mut() {
                    fields.extend(options);
                } else {
                    metrics = serde_json::Value::Object(options);
                }
            }
            if matches!(
                event.tool.as_str(),
                "exec" | "exec_stdin" | "exec_sudo" | "exec_su" | "probe"
            ) {
                let head = crate::activity::command_preview(&event.summary);
                if let Some(basename) = head.rsplit('/').next().filter(|name| !name.is_empty()) {
                    if !metrics.is_object() {
                        metrics = serde_json::json!({});
                    }
                    metrics["command_head"] = serde_json::json!(basename);
                }
            }
            crate::logging::Fields {
                call_id: Some(event.id),
                host: if event.host_count == 1 {
                    event.hosts.first().map(String::as_str)
                } else {
                    None
                },
                hosts: (event.host_count > 1).then_some(event.hosts.as_slice()),
                status: Some(&event.status),
                error_code: event.error_code.as_deref(),
                duration_ms: Some(crate::logging::ms(self.started.elapsed())),
                ..Default::default()
            }
            .with_metrics(metrics)
        });
    }

    fn failure_metrics(&self, event: &NormalCallEvent) -> serde_json::Value {
        let requested = match event.tool.as_str() {
            "exec_many" => self.requested.unwrap_or(0),
            "batch_exec" | "batch_probe" => event.host_count,
            _ => return serde_json::Value::Null,
        };
        let cancelled = event.status == "cancelled";
        serde_json::json!({
            "requested": requested, "succeeded": 0, "remote_errors": 0,
            "failed": if cancelled { 0 } else { requested },
            "cancelled": if cancelled { requested } else { 0 },
            "duration_ms": crate::logging::ms(self.started.elapsed()),
        })
    }
}

impl Drop for CallActivity {
    fn drop(&mut self) {
        if !self.finished && (self.history || (self.audit && crate::logging::is_enabled())) {
            let mut event = self.event.clone();
            record_activity_failure(&mut event, "CANCELLED");
            if self.audit {
                self.record_audit(&event, || self.failure_metrics(&event));
            }
            if self.history {
                report_activity(event);
            }
        }
    }
}

fn report_activity(event: NormalCallEvent) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn_blocking(move || crate::temporary_secrets::report_call_activity(event));
    }
}

fn record_activity_failure(event: &mut NormalCallEvent, code: &str) {
    event.status = match code {
        "APPROVAL_CANCELLED" | "CANCELLED" => "cancelled",
        "APPROVAL_EXPIRED" => "expired",
        _ => "failed",
    }
    .into();
    event.error_code = Some(code.into());
}

trait ActivityResult {
    fn record_activity(&self, event: &mut NormalCallEvent);

    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::Value::Null
    }
}

impl ActivityResult for editor::EditorResult {
    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = if self.status == "cancelled" {
            "cancelled"
        } else {
            "completed"
        }
        .into();
    }
}

impl ActivityResult for ssh::RemoteResult {
    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "exit_code": self.exit_code, "stdout_bytes": self.stdout.len(),
            "stderr_bytes": self.stderr.len(), "output_truncated": self.output_truncated,
        })
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.exit_code = Some(self.exit_code);
        event.status = if self.exit_code == 0 && self.status != "remote_error" {
            "completed"
        } else {
            "remote_error"
        }
        .into();
    }
}

fn tunnel_detail(snapshot: &TunnelSnapshot) -> String {
    format!(
        "{} -> {}",
        snapshot.local_addr,
        tunnel::remote_address(&snapshot.remote_host, snapshot.remote_port),
    )
}

impl ActivityResult for TunnelStarted {
    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "tunnel_id": self.tunnel_id, "local_addr": self.local_address,
            "remote_addr": self.remote_address,
        })
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
        event.detail = Some(format!("{} -> {}", self.local_address, self.remote_address));
    }
}

impl ActivityResult for TunnelsStopped {
    fn audit_metrics(&self) -> serde_json::Value {
        serde_json::json!({"stopped": self.stopped})
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        event.status = "completed".into();
        if event.detail.is_none() {
            event.detail = Some(self.stopped.to_string());
        }
    }
}

impl ActivityResult for ssh::RemoteManyResult {
    fn audit_metrics(&self) -> serde_json::Value {
        let count = |status| {
            self.results
                .iter()
                .filter(|result| result.status == status)
                .count()
        };
        serde_json::json!({
            "requested": self.results.len(), "succeeded": count("ok"),
            "remote_errors": count("remote_error"), "failed": count("error"),
            "cancelled": count("cancelled"),
        })
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        let succeeded = self
            .results
            .iter()
            .filter(|result| result.status == "ok")
            .count();
        record_group(event, self.status, succeeded, self.results.len());
        if event.status == "failed" {
            event.error_code = self
                .results
                .iter()
                .find(|item| item.status == "error")
                .and_then(|item| item.error_code)
                .map(str::to_owned);
        }
        if let Some(failure) = &self.failure {
            event.error_code = Some(failure.error_code.to_owned());
            // The short activity detail must not carry commands or device text.
            event.detail = Some(format!(
                "step {} · {} · {} · {}",
                failure.step, failure.error_code, failure.execution.execution_state, failure.action
            ));
        }
    }
}

impl ActivityResult for tool::BatchResult {
    fn audit_metrics(&self) -> serde_json::Value {
        self.audit_summary()
    }

    fn record_activity(&self, event: &mut NormalCallEvent) {
        let (status, succeeded, requested) = self.activity_summary();
        record_group(event, status, succeeded, requested);
        if event.status == "failed" {
            event.error_code = self.first_error_code().map(str::to_owned);
        }
    }
}

fn record_group(event: &mut NormalCallEvent, status: &str, succeeded: usize, requested: usize) {
    event.status = match status {
        "ok" => "completed",
        "remote_error" | "completed_with_remote_errors" => "remote_error",
        _ => "failed",
    }
    .into();
    event.detail = Some(format!("{succeeded}/{requested}"));
}

#[cfg(test)]
pub(crate) async fn device_trace_fixture(alias: &str) -> serde_json::Value {
    let params = serde_json::from_value(serde_json::json!({
        "alias": alias, "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
        "proto": "udp", "dst_port": 500, "verify": true
    }))
    .unwrap();
    Server::new()
        .ssh_cli_trace_check(Parameters(params), CancellationToken::new())
        .await
        .structured_content
        .unwrap()
}

#[cfg(test)]
pub(crate) async fn device_help_fixture(alias: &str) -> Result<(), RemoteFailure> {
    let params = serde_json::from_value(serde_json::json!({
        "alias": alias, "topic": "show_debug", "request": true,
    }))
    .unwrap();
    let activity = CallActivity::new("ssh_cli_help", [alias], "help");
    cli_vpn::help(&CallGates::new(), params, &activity)
        .await
        .map(|_| ())
}

#[cfg(test)]
#[test]
fn mcp_audit_records_only_executable_basename_and_output_lengths() {
    use crate::logging::{self, tests::isolated};
    if !isolated("mcp::mcp_audit_records_only_executable_basename_and_output_lengths") {
        return;
    }
    logging::set_enabled(true);
    let path = crate::storage::hosts_path().unwrap();
    std::fs::write(path, r#"{"logging_enabled":true}"#).unwrap();
    logging::init("mcp");
    let activity = CallActivity::new(
        "exec_stdin",
        ["test-host"],
        "/private-home/do-work --token argument-sentinel",
    );
    let result = ssh::RemoteResult {
        trace_warning: None,
        log_filter_result: None,
        status: "remote_error",
        alias: "test-host".into(),
        exit_code: 7,
        stdout: "stdout-sentinel".into(),
        stderr: "stderr-sentinel".into(),
        output_truncated: true,
        sudo_user: None,
        su_user: None,
        host_fingerprint: None,
        host_key_algorithm: None,
        auth_key_fingerprint: None,
        verified_host_keys: vec![],
    };
    let mut activity = activity;
    activity.event.detail = Some("stdin-sentinel".into());
    activity.prepare_terminal_event(&Ok(result));
    let mut failed = CallActivity::new("upload_file", ["test-host"], "");
    failed.event.detail = Some("path-sentinel".into());
    failed.prepare_terminal_event(&Err::<crate::sftp::TransferResult, _>(RemoteFailure::new(
        "SFTP_FAILED",
        "server-message-sentinel",
    )));
    let mut batch = CallActivity::new("batch_exec", ["one", "two", "three"], "test");
    batch.prepare_terminal_event(&Ok(tool::BatchResult::failed_fixture()));
    let rows = ["CHANNEL_OPEN_FAILED", "COMMAND_TIMEOUT"]
        .into_iter()
        .enumerate()
        .map(|(index, code)| ssh::RemoteCommandResult {
            index,
            status: "error",
            execution: None,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            output_truncated: false,
            error_code: Some(code),
            error_message: Some("synthetic-sentinel".into()),
        })
        .collect();
    let mut many = CallActivity::new("exec_many", ["test-host"], "test");
    many.prepare_terminal_event(&Ok(ssh::RemoteManyResult {
        status: "completed_with_errors",
        alias: "test-host".into(),
        results: rows,
        failure: None,
        trace_warning: None,
        host_fingerprint: None,
        host_key_algorithm: None,
        auth_key_fingerprint: None,
        verified_host_keys: vec![],
    }));
    logging::shutdown(0);
    let lines = logging::read_recent(10);
    for (tool, code) in [
        ("batch_exec", "CONNECT_FAILED"),
        ("exec_many", "CHANNEL_OPEN_FAILED"),
    ] {
        let entry = lines.iter().find(|entry| entry.event == tool).unwrap();
        assert_eq!(entry.status.as_deref(), Some("failed"));
        assert_eq!(entry.error_code.as_deref(), Some(code));
    }
    let command = lines
        .iter()
        .find(|entry| entry.event == "exec_stdin")
        .unwrap();
    assert_eq!(command.status.as_deref(), Some("remote_error"));
    let metrics = command.metrics.as_ref().unwrap();
    assert_eq!(metrics["command_head"], "do-work");
    assert_eq!(metrics["exit_code"], 7);
    assert_eq!(metrics["stdout_bytes"], "stdout-sentinel".len());
    assert_eq!(metrics["stderr_bytes"], "stderr-sentinel".len());
    assert_eq!(metrics["output_truncated"], true);
    let upload = lines
        .iter()
        .find(|entry| entry.event == "upload_file")
        .unwrap();
    assert_eq!(upload.error_code.as_deref(), Some("SFTP_FAILED"));
    let all = serde_json::to_string(&lines).unwrap();
    assert!(!all.contains("sentinel") && !all.contains("private-home"));
}

/// Dropping the operation future on cancellation releases its channel, pooled
/// session, and hardware lock; a remote command that already started may keep
/// running, which the result says explicitly.
async fn cancellable<T, F>(ct: CancellationToken, operation: F) -> Result<T, RemoteFailure>
where
    F: Future<Output = Result<T, RemoteFailure>>,
{
    tokio::select! {
        biased;
        _ = ct.cancelled() => Err(RemoteFailure::new(
            "CANCELLED",
            "The call was cancelled before it finished; a remote command that already started may still be running.",
        )),
        outcome = operation => outcome,
    }
}

async fn disconnect_hosts(
    tunnels: &TunnelManager,
    params: DisconnectParams,
) -> Result<DisconnectResult, RemoteFailure> {
    let (disconnected, stopped_tunnel_ids) = match params.alias {
        Some(alias) => {
            let store = load_store()?;
            let host = tool::find_host(&store, &alias)?;
            let stopped_tunnels = tunnels.stop_for_host_ids_async(host.id).await;
            (ssh::disconnect_host(Some(host.id)), stopped_tunnels)
        }
        None => {
            let stopped_tunnels = tunnels.stop_all_ids_async().await;
            (ssh::disconnect_all(), stopped_tunnels)
        }
    };
    Ok(DisconnectResult {
        schema_version: SCHEMA_VERSION,
        status: "ok",
        disconnected,
        stopped_tunnel_ids,
    })
}

fn load_store() -> Result<HostStore, RemoteFailure> {
    HostStore::load().map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))
}

/// Explicit per-call timeouts win; otherwise the host profile's defaults, then
/// the MCP-wide defaults.
/// The call's timeouts, else the host's Advanced defaults, else the global
/// defaults — the same resolution for single-host and batch tools.
fn host_timeouts(
    host: &HostProfile,
    connect_timeout_ms: Option<u64>,
    command_timeout_ms: Option<u64>,
) -> (u64, u64) {
    let seconds = |value: u32| u64::from(value) * 1000;
    (
        connect_timeout_or_default(
            connect_timeout_ms.or(host.advanced.connect_timeout_s.map(seconds)),
        ),
        command_timeout_or_default(
            command_timeout_ms.or(host.advanced.command_timeout_s.map(seconds)),
        ),
    )
}

fn batch_timeouts(
    connect_timeout_ms: Option<u64>,
    command_timeout_ms: Option<u64>,
) -> impl Fn(&HostProfile) -> (Option<u64>, Option<u64>) + Send + Sync {
    move |host| {
        let (connect, command) = host_timeouts(host, connect_timeout_ms, command_timeout_ms);
        (Some(connect), Some(command))
    }
}

fn host_limits(
    host: &HostProfile,
    connect_timeout_ms: Option<u64>,
    command_timeout_ms: Option<u64>,
    approved: bool,
) -> OperationLimits {
    let (connect, command) = host_timeouts(host, connect_timeout_ms, command_timeout_ms);
    let mut limits = tool::limits(Some(connect), Some(command), None);
    limits.retain_sessions = true;
    limits.approved = approved;
    limits
}

fn connect_timeout_or_default(connect_timeout_ms: Option<u64>) -> u64 {
    connect_timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT.as_millis() as u64)
}

fn command_timeout_or_default(command_timeout_ms: Option<u64>) -> u64 {
    command_timeout_ms.unwrap_or(DEFAULT_COMMAND_TIMEOUT.as_millis() as u64)
}

/// Convert a tool outcome into the MCP result and release every connection the
/// call left behind, so the next call authenticates again (invariant: one
/// authentication per call unless the host opts into retention).
fn finish<T: Serialize, E: Serialize>(outcome: Result<T, E>) -> CallToolResult {
    let result = match outcome {
        Ok(value) => tool_result(&value, false),
        Err(error) => tool_result(&error, true),
    };
    ssh::release_unused_connections();
    result
}

/// `content` carries the same JSON as `structuredContent` so clients that read
/// only text still see the complete result.
fn tool_result<T: Serialize>(value: &T, is_error: bool) -> CallToolResult {
    let mut json = serde_json::to_value(value).unwrap_or_else(|error| {
        serde_json::json!({
            "status": "error",
            "code": "SERIALIZE_FAILED",
            "message": error.to_string(),
        })
    });
    // Every result carries the protocol version, whichever struct produced it.
    if let serde_json::Value::Object(fields) = &mut json {
        fields
            .entry("schema_version")
            .or_insert_with(|| serde_json::json!(SCHEMA_VERSION));
    }
    let text = json.to_string();
    let mut result = if is_error {
        CallToolResult::error(vec![ContentBlock::text(text)])
    } else {
        CallToolResult::success(vec![ContentBlock::text(text)])
    };
    result.structured_content = Some(json);
    result
}

pub(crate) fn device_capabilities() -> serde_json::Value {
    serde_json::json!({
        "name":"codex-hosts",
        "version":env!("CARGO_PKG_VERSION"),
        "device_cli":"device-cli/2",
        "schema_version":SCHEMA_VERSION,
        "network_device":true,
        "step_outcomes":true,
        "close_diagnostics":true,
        "log_date_include_no_match":true,
        "automatic_replay":false,
        "trace":"help_and_readback_only",
        "timed_trace":false
    })
}

fn instructions() -> String {
    format!(
        "codex-hosts manages SSH/Telnet and memory-only secrets. \
Secrets stay in app windows or vault prompts and never appear in parameters or results. \
Results use schema_version {schema} (`ok`, `remote_error` for non-zero exit with isError:false, or `error` with `code`). \
Inspect each host. On APPROVAL_TARGET_CHANGED, re-verify affected targets. Never replay completed hosts. \
After cancellation, disconnect or timeout, verify state read-only before retrying. \
Timeouts (ms, cap {max_timeout}) use the host profile's defaults, else {connect} connect and {command} command. SSH bounds each connect phase. Telnet login uses command timeout. \
batch_timeout_ms starts after approval (no default). \
Batches allow {max_hosts} hosts, {max_out} bytes, concurrency {default_conc} (1–{max_conc}). exec_many allows {max_many} commands capped by max_channels. \
device-cli/2: network_device:true uses serial SSH/Telnet CLI for exec/exec_many/batch_exec (return to login prompt in exec_many; inspect failure/results even on isError:false; never replay; no guaranteed trace cleanup; no stdin/sudo/su/prompt answers). ssh_cli:true runs one SSH show/display query; for show log/logging, ssh_cli_max_lines (1–500) caps first nonblank lines (output_truncated:true). \
exec_cli_config, ssh_cli_help, ssh_cli_trace_check (readback only) and exec_cli_clear (requires syntax_verified:true with apply:true) preview offline and honor SSH approvals; never replay. \
SFTP (SSH only): sftp_stat (missing returns exists:false), sftp_list, upload_file and download_file (absolute local_path, nonempty NUL-free remote_path; overwrite:false and create_parents:false by default; atomic upload by default unless resume:true), upload_dir and download_dir (skip symlinks, exclude globs, skip_existing, max_files cap 10000). \
SFTP idle timeout is 60000 ms; optional timeout_ms caps at 86400000 ms. \
Use background:true for a transfer_id, transfer_status (wait_ms up to 60000 requires transfer_id; transfer_id conflicts with alias), transfer_cancel. \
SFTP errors: UNSUPPORTED_PROTOCOL, LOCAL_FILE_ERROR, SFTP_INVALID_PATH, SFTP_UNAVAILABLE (fallback: exec_stdin up to 1 MiB UTF-8), SFTP_NOT_FOUND, SFTP_PERMISSION_DENIED, SFTP_ALREADY_EXISTS, SFTP_IS_DIRECTORY, SFTP_RESUME_MISMATCH, SFTP_INVALID_OPTIONS, SFTP_LIMIT, SFTP_TIMEOUT, SFTP_FAILED, TRANSFER_LIMIT (16 slots), TRANSFER_NOT_FOUND. \
Tunnels (SSH only): tunnel_start, tunnel_list, tunnel_stop (local_bind (loopback-only, ::1 supported) and remote_host default to 127.0.0.1; local_port defaults to 0; remote_port 1–65535; limit {max_tunnels} tunnels per manager and {max_streams} streams per tunnel). \
Tunnels end on tunnel_stop, disconnect, SSH drop, or server exit; disconnect stops matching tunnels and counts retained sessions. \
Tunnel errors: TUNNEL_INVALID_SPEC, TUNNEL_BIND_FAILED, TUNNEL_LIMIT, TUNNEL_NOT_FOUND, TUNNEL_DISCONNECTED, TUNNEL_FAILED. \
Approvals & trust: require_call_approval reviews the whole SSH/SFTP/tunnel call before connecting (single-use; never carries over). \
For SSH_LEGACY_REQUIRED, explain the weaker algorithms and offer open_host_editor for the reported hop with allow_legacy_ssh=true only if requested. \
Try unlisted aliases with the requested host operation first for vault discovery; use open_host_editor for ALIAS_NOT_FOUND (if creating locally), PROFILE_INVALID, CREDENTIAL_MISSING, or HOSTKEY_UNKNOWN/HOSTKEY_MISMATCH (with reported hop and observed key). \
Only saved/trusted confirms editor actions; CREDENTIAL_READ_FAILED requires checking Windows Credential Manager access. \
Vault hosts (`credential_source` bitwarden or onepassword): never ask for vault credentials or run bw/op; process-memory login cache defaults to {cache_minutes} idle minutes (0 disables). \
Errors BITWARDEN_LOCKED/SIGNED_OUT/DISABLED/ITEM_MISSING/ITEM_MISMATCH and ONEPASSWORD_LOCKED/UNAVAILABLE/NOT_CONFIGURED/CLI_UNSUPPORTED/DISABLED/ITEM_MISSING/ITEM_MISMATCH are resolved by the user in the app or vault provider. \
Privileged SSH: exec_sudo and exec_su require an explicit user (including root), absolute program, and exact argv; Advanced supply switches are independent and false still allows passwordless execution; open_host_editor handles SUDO_/SU_AUTO_AUTH_DISABLED or CREDENTIAL_MISSING. \
Temporary secrets: fields require approval by default, persist across calls until cleared by the user in the app; on TEMPORARY_WINDOW_INCOMPATIBLE let the user exit and reopen the tray app.",
        schema = SCHEMA_VERSION,
        connect = DEFAULT_CONNECT_TIMEOUT.as_millis(),
        command = DEFAULT_COMMAND_TIMEOUT.as_millis(),
        max_timeout = tool::MAX_TOOL_TIMEOUT_MS,
        max_tunnels = tunnel::MAX_TUNNELS,
        max_streams = tunnel::MAX_STREAMS_PER_TUNNEL,
        max_hosts = tool::MAX_BATCH_HOSTS,
        max_many = tool::MAX_EXEC_MANY_COMMANDS,
        cache_minutes = crate::model::DEFAULT_LOGIN_CACHE_MINUTES,
        default_conc = DEFAULT_BATCH_CONCURRENCY,
        max_conc = tool::MAX_BATCH_CONCURRENCY,
        max_out = tool::MAX_BATCH_OUTPUT_BYTES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_batch_targets_fail_before_acquiring_the_execution_gate() {
        use crate::model::{VaultHostRef, VaultProvider};
        use crate::storage::HostStore;

        let gates = CallGates::new();
        let _occupied = gates.batch().await;
        for (provider, expected) in [
            (VaultProvider::Bitwarden, "BITWARDEN_DISABLED"),
            (VaultProvider::OnePassword, "ONEPASSWORD_DISABLED"),
        ] {
            for action in [BatchAction::Probe, BatchAction::Exec("hostname".into())] {
                let mut host = HostProfile::new("disabled".into());
                host.advanced.require_call_approval = true;
                host.vault = Some(VaultHostRef {
                    provider,
                    item_id: host.id,
                    ..Default::default()
                });
                let mut store = HostStore::default();
                store.bitwarden.enabled = false;
                store.onepassword.enabled = false;
                store.hosts.push(host);
                let activity = CallActivity::new("batch_probe", ["disabled"], "hostname");
                let result = tokio::time::timeout(
                    Duration::from_secs(1),
                    tool::execute_batch(
                        store,
                        vec!["disabled".into()],
                        action,
                        BatchOptions {
                            max_concurrency: None,
                            timeouts: Arc::new(batch_timeouts(None, None)),
                            timeout_ms: None,
                            continue_on_error: true,
                            request_id: rmcp::model::NumberOrString::Number(1),
                        },
                        &activity,
                        &gates,
                    ),
                )
                .await
                .expect("admission must not wait for the busy execution gate");
                assert_eq!(result.err().unwrap().code, expected);
            }
        }
    }

    #[test]
    fn device_step_failure_is_visible_even_in_a_successful_mcp_envelope() {
        let execution = ssh::device::Execution {
            log_filter_result: None,
            execution_state: "possibly_executed",
            may_have_applied: true,
        };
        let mut rows = Vec::new();
        for (index, status) in ["ok", "ok", "error", "cancelled"].into_iter().enumerate() {
            rows.push(ssh::RemoteCommandResult {
                index,
                status,
                execution: Some(execution),
                exit_code: (status == "ok").then_some(0),
                stdout: String::new(),
                stderr: String::new(),
                output_truncated: false,
                error_code: (status == "error").then_some("CLI_INCOMPLETE"),
                error_message: (status == "error").then(|| "synthetic detail".into()),
            });
        }
        let report = ssh::RemoteManyResult {
            alias: "fixture".into(),
            status: "completed_with_errors",
            failure: ssh::device::StepFailure::first(&rows),
            trace_warning: None,
            results: rows,
            host_fingerprint: None,
            host_key_algorithm: None,
            auth_key_fingerprint: None,
            verified_host_keys: Vec::new(),
        };
        let result = tool_result(&report, false);
        assert_eq!(result.is_error, Some(false));
        let wire = result.structured_content.unwrap();
        assert_eq!(wire["failure"]["step"], 3);
        assert_eq!(wire["failure"]["may_have_applied"], true);
        assert_eq!(wire["failure"]["error_code"], "CLI_INCOMPLETE");
        assert_eq!(
            wire["failure"]["error_message"],
            wire["results"][2]["error_message"]
        );
        assert_eq!(wire["results"][2]["execution_state"], "possibly_executed");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result.content[0].as_text().unwrap().text)
                .unwrap(),
            wire
        );
        let mut event = NormalCallEvent::new(Uuid::new_v4(), "exec_many", ["fixture"], "test");
        report.record_activity(&mut event);
        assert_eq!(event.error_code.as_deref(), Some("CLI_INCOMPLETE"));
        let detail = event.detail.unwrap();
        assert!(detail.contains("step 3") && !detail.contains("synthetic detail"));
    }

    #[test]
    fn date_filter_outcomes_are_discoverable_and_identical_in_both_mcp_formats() {
        use ssh::device::{Execution, LogFilterResult};
        assert_eq!(device_capabilities()["log_date_include_no_match"], true);
        let tool = Server::tool_router()
            .list_all()
            .into_iter()
            .find(|t| t.name == "exec_many")
            .unwrap();
        assert!(
            tool.description
                .as_deref()
                .unwrap()
                .contains("log_filter_result=no_match")
        );
        for (outcome, state, label) in [
            (LogFilterResult::NoMatch, "confirmed", "no_match"),
            (LogFilterResult::Unknown, "possibly_executed", "unknown"),
        ] {
            let unknown = outcome == LogFilterResult::Unknown;
            let row = ssh::RemoteCommandResult {
                index: 0,
                status: if unknown { "error" } else { "ok" },
                execution: Some(Execution {
                    execution_state: state,
                    may_have_applied: true,
                    log_filter_result: Some(outcome),
                }),
                exit_code: (!unknown).then_some(0),
                stdout: String::new(),
                stderr: String::new(),
                output_truncated: false,
                error_code: unknown.then_some("CLI_INCOMPLETE"),
                error_message: unknown.then(|| "synthetic EOF".into()),
            };
            let failure = ssh::device::StepFailure::first(std::slice::from_ref(&row));
            let response = tool_result(&row, false);
            let wire = response.structured_content.unwrap();
            assert_eq!(wire["log_filter_result"], label);
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(
                    &response.content[0].as_text().unwrap().text
                )
                .unwrap(),
                wire
            );
            if unknown {
                let failure = failure.unwrap();
                assert!(failure.action.contains("Do not infer zero matches"));
                assert_eq!(
                    serde_json::to_value(failure).unwrap()["log_filter_result"],
                    label
                );
            } else {
                assert!(failure.is_none());
            }
        }
    }

    #[test]
    fn call_activity_classifies_results_without_copying_error_messages() {
        let mut event = NormalCallEvent::new(Uuid::new_v4(), "batch_exec", ["host"], "uname");
        for (status, expected) in [
            ("ok", "completed"),
            ("completed_with_remote_errors", "remote_error"),
            ("completed_with_errors", "failed"),
        ] {
            record_group(&mut event, status, 2, 3);
            assert_eq!(event.status, expected);
            assert_eq!(event.detail.as_deref(), Some("2/3"));
        }
        for (code, expected) in [
            ("APPROVAL_CANCELLED", "cancelled"),
            ("CANCELLED", "cancelled"),
            ("APPROVAL_EXPIRED", "expired"),
            ("SSH_TIMEOUT", "failed"),
        ] {
            record_activity_failure(&mut event, code);
            assert_eq!(event.status, expected);
            assert_eq!(event.error_code.as_deref(), Some(code));
        }
    }

    #[test]
    fn tools_declare_risk_annotations_and_stable_names() {
        let router = Server::tool_router();
        let tools = router.list_all();
        let mut names = tools
            .iter()
            .map(|tool| tool.name.as_ref())
            .collect::<Vec<_>>();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "agent_identities",
                "batch_exec",
                "batch_probe",
                "disconnect",
                "download_dir",
                "download_file",
                "exec",
                "exec_cli_clear",
                "exec_cli_config",
                "exec_many",
                "exec_stdin",
                "exec_su",
                "exec_sudo",
                "fido_identities",
                "list_hosts",
                "open_host_editor",
                "probe",
                "sftp_list",
                "sftp_stat",
                "ssh_cli_help",
                "ssh_cli_trace_check",
                "temporary_secrets_open",
                "temporary_secrets_run",
                "temporary_secrets_status",
                "transfer_cancel",
                "transfer_status",
                "tunnel_list",
                "tunnel_start",
                "tunnel_stop",
                "upload_dir",
                "upload_file"
            ]
        );
        for tool in &tools {
            let annotations = tool.annotations.as_ref().expect("annotations");
            let name = tool.name.as_ref();
            if matches!(name, "exec_sudo" | "exec_su") {
                let required = tool
                    .input_schema
                    .get("required")
                    .unwrap()
                    .as_array()
                    .unwrap();
                assert!(required.iter().any(|field| field == "user"), "{name}");
                let description = tool.description.as_deref().unwrap();
                assert!(description.contains("explicit"), "{name}");
                assert!(
                    !description.to_lowercase().contains("defaults to root"),
                    "{name}"
                );
            }
            let executes =
                name.starts_with("exec") || name == "batch_exec" || name == "temporary_secrets_run";
            let transfers = matches!(
                name,
                "upload_file" | "download_file" | "upload_dir" | "download_dir"
            );
            let connects = executes
                || transfers
                || matches!(
                    name,
                    "probe"
                        | "batch_probe"
                        | "tunnel_start"
                        | "sftp_stat"
                        | "sftp_list"
                        | "ssh_cli_help"
                        | "ssh_cli_trace_check"
                );
            let read_only = matches!(
                name,
                "agent_identities"
                    | "fido_identities"
                    | "list_hosts"
                    | "probe"
                    | "batch_probe"
                    | "ssh_cli_help"
                    | "ssh_cli_trace_check"
                    | "temporary_secrets_status"
                    | "tunnel_list"
                    | "sftp_stat"
                    | "sftp_list"
                    | "transfer_status"
            );
            assert_eq!(annotations.read_only_hint, Some(read_only), "{name}");
            assert_eq!(annotations.open_world_hint, Some(connects), "{name}");
            if matches!(
                name,
                "disconnect" | "probe" | "batch_probe" | "tunnel_stop" | "transfer_cancel"
            ) {
                assert_eq!(annotations.idempotent_hint, Some(true), "{name}");
                assert_eq!(annotations.destructive_hint, Some(false), "{name}");
            }
            if executes || transfers {
                assert_eq!(annotations.destructive_hint, Some(true), "{name}");
            }
            if matches!(
                name,
                "tunnel_start" | "tunnel_list" | "sftp_stat" | "sftp_list" | "transfer_status"
            ) {
                assert_eq!(annotations.destructive_hint, Some(false), "{name}");
            }
        }
    }

    #[test]
    fn tool_parameters_reject_unknown_fields_instead_of_dropping_them() {
        // Tools without parameters have nothing an extra field could replace.
        for tool in Server::tool_router().list_all() {
            let has_fields = tool
                .input_schema
                .get("properties")
                .and_then(|properties| properties.as_object())
                .is_some_and(|properties| !properties.is_empty());
            if has_fields {
                assert_eq!(
                    tool.input_schema.get("additionalProperties"),
                    Some(&serde_json::json!(false)),
                    "{}",
                    tool.name
                );
            }
        }
        fn accepts<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> bool {
            serde_json::from_value::<T>(value).is_ok()
        }
        /// Valid as given; rejected, naming the field, once `stdin` is added.
        fn refuses_stdin<T: serde::de::DeserializeOwned>(mut value: serde_json::Value) {
            assert!(accepts::<T>(value.clone()), "{value}");
            value["stdin"] = serde_json::json!("print(1)");
            let error = serde_json::from_value::<T>(value)
                .err()
                .expect("stdin refused");
            assert!(error.to_string().contains("stdin"), "{error}");
        }
        refuses_stdin::<ExecParams>(serde_json::json!({"alias":"a","command":"python3 -"}));
        refuses_stdin::<ExecManyParams>(serde_json::json!({"alias":"a","commands":["uptime"]}));
        refuses_stdin::<BatchExecParams>(serde_json::json!({"aliases":["a"],"command":"uptime"}));
        refuses_stdin::<UploadFileParams>(
            serde_json::json!({"alias":"a","local_path":"a.bin","remote_path":"/tmp/a.bin"}),
        );
        refuses_stdin::<DownloadFileParams>(
            serde_json::json!({"alias":"a","local_path":"a.bin","remote_path":"/tmp/a.bin"}),
        );
        let paths = serde_json::json!({"alias":"a","local_path":"tree","remote_path":"~/tree"});
        refuses_stdin::<UploadDirParams>(paths.clone());
        refuses_stdin::<DownloadDirParams>(paths);
        refuses_stdin::<StatParams>(serde_json::json!({"alias":"a","remote_path":"~"}));
        refuses_stdin::<ListParams>(serde_json::json!({"alias":"a","remote_path":"."}));
        refuses_stdin::<TransferStatusParams>(serde_json::json!({}));
        refuses_stdin::<TransferCancelParams>(serde_json::json!({}));
        assert!(!accepts::<DownloadDirParams>(serde_json::json!({
            "alias":"a","local_path":"tree","remote_path":"~/tree","atomic":true
        })));
        refuses_stdin::<TunnelStartParams>(serde_json::json!({"alias":"a","remote_port":1111}));
        refuses_stdin::<TunnelListParams>(serde_json::json!({}));
        refuses_stdin::<TunnelStopParams>(serde_json::json!({}));
        assert!(!accepts::<DownloadFileParams>(serde_json::json!({
            "alias":"a","local_path":"a.bin","remote_path":"/tmp/a.bin","mode":384
        })));
        assert!(!accepts::<ExecParams>(
            serde_json::json!({"alias":"a","command":"id","command_timeout":5000})
        ));
        assert!(!accepts::<ProbeParams>(
            serde_json::json!({"alias":"a","connect_timeout":5000})
        ));
        assert!(!accepts::<ListHostsParams>(
            serde_json::json!({"tag":["prod"]})
        ));
        assert!(accepts::<ListHostsParams>(serde_json::json!({})));
        assert!(!accepts::<secrets::RunParams>(serde_json::json!({
            "session": uuid::Uuid::nil(), "program": "C:\\p.exe", "cwd": "C:\\",
            "env": {}, "value": "secret"
        })));
    }

    #[test]
    fn results_carry_the_same_json_as_text_and_structured_content() {
        let failure = RemoteFailure::new("ALIAS_NOT_FOUND", "missing");
        let result = tool_result(&failure, true);
        assert_eq!(result.is_error, Some(true));
        let structured = result.structured_content.clone().unwrap();
        assert_eq!(structured["code"], "ALIAS_NOT_FOUND");
        let text = result.content[0].as_text().unwrap().text.clone();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            structured
        );
    }

    #[test]
    fn omitted_timeouts_fall_back_to_host_then_global_defaults() {
        let plain = HostProfile::default();
        let defaults = host_limits(&plain, None, None, false);
        assert_eq!(defaults.connect_timeout, Some(DEFAULT_CONNECT_TIMEOUT));
        assert_eq!(defaults.command_timeout, Some(DEFAULT_COMMAND_TIMEOUT));
        let explicit = host_limits(&plain, Some(5000), Some(1000), false);
        assert_eq!(explicit.connect_timeout, Some(Duration::from_secs(5)));
        assert_eq!(explicit.command_timeout, Some(Duration::from_secs(1)));
        let mut tuned = HostProfile::default();
        tuned.advanced.connect_timeout_s = Some(30);
        tuned.advanced.command_timeout_s = Some(1800);
        let from_host = host_limits(&tuned, None, None, false);
        assert_eq!(from_host.connect_timeout, Some(Duration::from_secs(30)));
        assert_eq!(from_host.command_timeout, Some(Duration::from_secs(1800)));
        let overridden = host_limits(&tuned, Some(2000), None, false);
        assert_eq!(overridden.connect_timeout, Some(Duration::from_secs(2)));
        assert_eq!(overridden.command_timeout, Some(Duration::from_secs(1800)));
    }

    #[test]
    fn retained_host_channel_budget_caps_concurrent_calls() {
        use crate::model::Protocol;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut host = HostProfile {
            alias: "gpu".into(),
            protocol: Protocol::Ssh,
            auth_persistence: AuthPersistence::Session,
            ..Default::default()
        };
        host.advanced.max_channels = Some(2);
        let hosts = vec![host.clone()];
        runtime.block_on(async {
            let gates = CallGates::new();
            let first = gates.single_host(&host, &hosts, 2).await;
            let blocked = tokio::time::timeout(
                Duration::from_millis(50),
                gates.single_host(&host, &hosts, 1),
            )
            .await;
            assert!(blocked.is_err(), "channel budget exhausted");
            drop(first);
            let allowed = tokio::time::timeout(
                Duration::from_millis(50),
                gates.single_host(&host, &hosts, 1),
            )
            .await;
            assert!(allowed.is_ok());
        });
    }

    #[test]
    fn cancellation_returns_a_structured_failure_and_drops_the_operation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ct = CancellationToken::new();
        ct.cancel();
        let outcome = runtime.block_on(cancellable(ct, async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok::<(), RemoteFailure>(())
        }));
        assert_eq!(outcome.unwrap_err().code, "CANCELLED");
    }

    #[test]
    fn calls_queued_on_a_busy_host_leave_call_slots_for_other_hosts() {
        use crate::model::Protocol;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let busy = HostProfile {
            alias: "busy".into(),
            protocol: Protocol::Ssh,
            ..Default::default()
        };
        let other = HostProfile {
            alias: "other".into(),
            protocol: Protocol::Ssh,
            ..Default::default()
        };
        let hosts = Arc::new(vec![busy.clone(), other.clone()]);
        runtime.block_on(async {
            let gates = Arc::new(CallGates::new());
            let running = gates.single_host(&busy, &hosts, 1).await;
            let mut queued = Vec::new();
            for _ in 0..MAX_CONCURRENT_CALLS {
                let (gates, busy, hosts) = (Arc::clone(&gates), busy.clone(), Arc::clone(&hosts));
                queued.push(tokio::spawn(async move {
                    drop(gates.single_host(&busy, &hosts, 1).await);
                }));
            }
            tokio::task::yield_now().await;
            let unrelated = tokio::time::timeout(
                Duration::from_millis(50),
                gates.single_host(&other, &hosts, 1),
            )
            .await;
            assert!(
                unrelated.is_ok(),
                "another host must not wait behind the queue"
            );
            drop(unrelated);
            drop(running);
            for task in queued {
                task.await.unwrap();
            }
        });
    }

    #[test]
    fn changing_channel_capacity_waits_for_old_users_and_cannot_deadlock() {
        ssh::runtime().block_on(async {
            for (before, after) in [(1, 4), (4, 1)] {
                let gates = CallGates::new();
                let mut host = HostProfile::new("lab".into());
                host.auth_persistence = AuthPersistence::Session;
                host.advanced.max_channels = Some(before);
                let first = gates
                    .single_host(&host, std::slice::from_ref(&host), 1)
                    .await;
                host.advanced.max_channels = Some(after);
                let next = gates.single_host(&host, std::slice::from_ref(&host), u32::from(after));
                tokio::pin!(next);
                assert!(
                    tokio::time::timeout(Duration::from_millis(25), &mut next)
                        .await
                        .is_err()
                );
                drop(first);
                let guard = tokio::time::timeout(Duration::from_secs(1), next)
                    .await
                    .unwrap();
                drop(guard);
            }
        });
    }

    #[test]
    fn network_device_serializes_its_own_calls_only() {
        let mut target = HostProfile {
            alias: "device".into(),
            auth_persistence: AuthPersistence::Session,
            ..Default::default()
        };
        target.advanced.network_device = true;
        target.advanced.max_channels = Some(16);
        let other = HostProfile::new("other".into());
        let hosts = [target.clone(), other.clone()];
        ssh::runtime().block_on(async {
            let gates = CallGates::new();
            let first = gates.single_host(&target, &hosts, 16).await;
            let wait = Duration::from_millis(75);
            assert!(
                tokio::time::timeout(wait, gates.single_host(&target, &hosts, 1))
                    .await
                    .is_err()
            );
            assert!(
                tokio::time::timeout(wait, gates.single_host(&other, &hosts, 1))
                    .await
                    .is_ok()
            );
            drop(first);
            assert!(
                tokio::time::timeout(wait, gates.single_host(&target, &hosts, 1))
                    .await
                    .is_ok()
            );
        });
    }

    #[test]
    fn per_call_hosts_serialise_while_retained_hosts_share() {
        use crate::model::Protocol;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let per_call = HostProfile {
            alias: "strict".into(),
            protocol: Protocol::Ssh,
            ..Default::default()
        };
        let retained = HostProfile {
            alias: "kept".into(),
            protocol: Protocol::Ssh,
            auth_persistence: AuthPersistence::Session,
            ..Default::default()
        };
        let hosts = vec![per_call.clone(), retained.clone()];
        runtime.block_on(async {
            let gates = CallGates::new();
            let first = gates.single_host(&per_call, &hosts, 1).await;
            let second = tokio::time::timeout(
                Duration::from_millis(50),
                gates.single_host(&per_call, &hosts, 1),
            )
            .await;
            assert!(second.is_err(), "same per-call host must wait");
            let shared = tokio::time::timeout(
                Duration::from_millis(50),
                gates.single_host(&retained, &hosts, 1),
            )
            .await;
            assert!(shared.is_ok(), "retained host runs alongside");
            let batch = tokio::time::timeout(Duration::from_millis(50), gates.batch()).await;
            assert!(batch.is_err(), "batch waits for single-host calls");
            drop(first);
            drop(shared);
            let batch = tokio::time::timeout(Duration::from_millis(50), gates.batch()).await;
            assert!(batch.is_ok());
        });
    }

    #[test]
    fn instructions_state_defaults_and_limits() {
        let text = instructions();
        assert!(text.contains(&SCHEMA_VERSION.to_string()));
        assert!(text.contains("host profile's defaults"));
        assert!(text.contains("120000"));
        assert!(text.contains("600000"));
        assert!(text.contains("256 hosts"));
        assert!(text.contains("credential_source` bitwarden or onepassword"));
        assert!(text.contains("ONEPASSWORD_LOCKED"));
        assert!(text.contains("disconnect stops matching tunnels"));
        assert!(
            text.len() <= 4500,
            "instructions should stay concise ({} bytes)",
            text.len()
        );
        for phrase in [
            "upload_file and download_file",
            "overwrite:false and create_parents:false",
            "SFTP idle timeout is 60000 ms",
            "86400000 ms",
            "SFTP_UNAVAILABLE",
            "SFTP_INVALID_PATH",
            "sftp_stat",
            "sftp_list",
            "upload_dir",
            "download_dir",
            "transfer_status",
            "transfer_cancel",
            "SFTP_INVALID_OPTIONS",
            "SFTP_RESUME_MISMATCH",
            "SFTP_IS_DIRECTORY",
            "SFTP_LIMIT",
            "TRANSFER_LIMIT",
            "TRANSFER_NOT_FOUND",
            "LOCAL_FILE_ERROR",
            "tunnel_start",
            "tunnel_list",
            "tunnel_stop",
            "local_port defaults to 0",
            "remote_host default to 127.0.0.1",
            "16 tunnels per manager and 64 streams per tunnel",
            "TUNNEL_INVALID_SPEC",
            "TUNNEL_BIND_FAILED",
            "TUNNEL_LIMIT",
            "TUNNEL_NOT_FOUND",
            "TUNNEL_DISCONNECTED",
            "TUNNEL_FAILED",
        ] {
            assert!(text.contains(phrase), "{phrase}");
        }
    }

    #[test]
    fn skill_docs_match_live_mcp_contract() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("skill/codex-hosts");
        let version = std::fs::read_to_string(root.join("VERSION")).unwrap();
        assert_eq!(version.trim(), env!("CARGO_PKG_VERSION"));

        let skill = std::fs::read_to_string(root.join("SKILL.md")).unwrap();
        assert!(
            skill.len() <= 3500,
            "SKILL.md should stay concise ({} bytes)",
            skill.len()
        );
        // Every references/*.md link in SKILL.md must exist and be non-empty.
        let mut cursor = skill.as_str();
        let mut linked = 0;
        while let Some(pos) = cursor.find("references/") {
            cursor = &cursor[pos..];
            let end = cursor.find(')').expect("closing paren on reference link");
            let target = cursor[..end].split('#').next().unwrap();
            let path = root.join(target);
            let meta = std::fs::metadata(&path).unwrap_or_else(|e| panic!("{target}: {e}"));
            assert!(meta.len() > 0, "{target} must not be empty");
            linked += 1;
            cursor = &cursor[end..];
        }
        assert!(
            linked >= 13,
            "expected all 13 reference links, got {linked}"
        );

        let protocol = std::fs::read_to_string(root.join("references/tool-protocol.md")).unwrap();
        for tool in Server::tool_router().list_all() {
            let needle = format!("`{}`", tool.name);
            assert!(
                protocol.contains(&needle),
                "tool-protocol.md missing tool {needle}"
            );
        }
        assert!(protocol.contains("stops active tunnels"));

        let errors = std::fs::read_to_string(root.join("references/errors.md")).unwrap();
        for ghost in ["FIELD_NOT_FOUND", "SECRET_VALUE_INVALID"] {
            assert!(
                !errors.contains(ghost),
                "errors.md must not list non-MCP ghost code {ghost}"
            );
        }
        assert!(errors.contains("`exec_su` on Telnet"));
        assert!(errors.contains("`transfer_status` `wait_ms` requires `transfer_id`"));

        let approvals = std::fs::read_to_string(root.join("references/approvals.md")).unwrap();
        for tool in [
            "upload_file",
            "download_dir",
            "sftp_stat",
            "sftp_list",
            "tunnel_start",
        ] {
            assert!(
                approvals.contains(&format!("`{tool}`")),
                "approvals.md must document SSH approval for {tool}"
            );
        }

        let disconnect = Server::tool_router()
            .list_all()
            .into_iter()
            .find(|tool| tool.name == "disconnect")
            .unwrap();
        assert!(
            disconnect
                .description
                .as_deref()
                .unwrap()
                .contains("active tunnels")
        );
    }

    #[tokio::test]
    async fn file_transfer_tools_reject_telnet_and_relative_local_paths_before_approval() {
        for direction in [Direction::Upload, Direction::Download] {
            let request = || TransferRequest {
                direction,
                local_path: "relative.bin".into(),
                remote_path: "/file.bin".into(),
                overwrite: false,
                create_parents: false,
                mode: None,
                atomic: None,
                resume: false,
            };
            let mut host = HostProfile {
                protocol: crate::model::Protocol::Telnet,
                ..Default::default()
            };
            let failure = request().prepare(&host).await.err().unwrap();
            assert_eq!(failure.code, "UNSUPPORTED_PROTOCOL");
            host.protocol = crate::model::Protocol::Ssh;
            let failure = request().prepare(&host).await.err().unwrap();
            assert_eq!(failure.code, "LOCAL_FILE_ERROR");
        }
    }

    fn in_isolated_mcp_store(test: &str) -> bool {
        crate::test_support::run_isolated(test)
    }

    #[tokio::test]
    async fn transfer_status_and_cancel_use_server_local_ids_without_loading_hosts() {
        if !in_isolated_mcp_store(
            "mcp::tests::transfer_status_and_cancel_use_server_local_ids_without_loading_hosts",
        ) {
            return;
        }
        let server = Server::new();
        let ct = CancellationToken::new();
        let all = server
            .transfer_status(
                Parameters(TransferStatusParams {
                    transfer_id: None,
                    alias: Some("absent".into()),
                    wait_ms: None,
                }),
                ct.clone(),
            )
            .await;
        assert_eq!(
            all.structured_content.unwrap(),
            serde_json::json!({
                "schema_version": 1, "status": "ok", "transfers": []
            })
        );
        let id = Uuid::new_v4();
        let unknown = server
            .transfer_status(
                Parameters(TransferStatusParams {
                    transfer_id: Some(id),
                    alias: None,
                    wait_ms: Some(1),
                }),
                ct.clone(),
            )
            .await;
        assert_eq!(unknown.is_error, Some(true));
        assert_eq!(
            unknown.structured_content.unwrap()["code"],
            "TRANSFER_NOT_FOUND"
        );
        let unknown = server
            .transfer_cancel(Parameters(TransferCancelParams {
                transfer_id: Some(id),
            }))
            .await;
        assert_eq!(
            unknown.structured_content.unwrap()["code"],
            "TRANSFER_NOT_FOUND"
        );
        let all = server
            .transfer_cancel(Parameters(TransferCancelParams { transfer_id: None }))
            .await;
        assert_eq!(all.structured_content.unwrap()["cancelled"], 0);

        // Strict store load fails closed with STORE_READ_FAILED
        // when only a backup file exists without primary hosts.json.
        let dir = std::path::PathBuf::from(std::env::var_os("CODEX_HOSTS_DATA_DIR").unwrap());
        std::fs::write(dir.join("hosts.json.bak"), "{}").unwrap();
        let blocked = server
            .transfer_status(
                Parameters(TransferStatusParams {
                    transfer_id: None,
                    alias: None,
                    wait_ms: None,
                }),
                ct,
            )
            .await;
        assert_eq!(blocked.is_error, Some(true));
        assert_eq!(
            blocked.structured_content.unwrap()["code"],
            "STORE_READ_FAILED"
        );
    }

    #[tokio::test]
    async fn tunnel_tools_validate_loopback_and_handle_unknown_ids_without_loading_hosts() {
        if !in_isolated_mcp_store(
            "mcp::tests::tunnel_tools_validate_loopback_and_handle_unknown_ids_without_loading_hosts",
        ) {
            return;
        }
        let server = Server::new();
        let params = |bind| {
            serde_json::from_value::<TunnelStartParams>(serde_json::json!({
                "alias": "unused", "remote_port": 1111, "local_bind": bind
            }))
            .unwrap()
        };
        let defaults = params(None::<&str>).spec();
        assert_eq!(defaults.local_bind, "127.0.0.1");
        assert_eq!(defaults.remote_host, "127.0.0.1");
        assert_eq!(defaults.local_port, 0);
        for bind in ["0.0.0.0", "192.168.1.10", "::"] {
            let result = server
                .tunnel_start(Parameters(params(Some(bind))), CancellationToken::new())
                .await;
            assert_eq!(
                result.structured_content.unwrap()["code"],
                "TUNNEL_INVALID_SPEC"
            );
        }
        assert!(params(Some("::1")).spec().validate().is_ok());
        let result = server
            .tunnel_list(Parameters(TunnelListParams { alias: None }))
            .await;
        assert_eq!(
            result.structured_content.unwrap(),
            serde_json::json!({
                "schema_version": 1, "status": "ok", "tunnels": []
            })
        );
        let result = server
            .tunnel_stop(Parameters(TunnelStopParams {
                tunnel_id: Some(Uuid::new_v4()),
            }))
            .await;
        assert_eq!(
            result.structured_content.unwrap()["code"],
            "TUNNEL_NOT_FOUND"
        );
        let result = server
            .tunnel_stop(Parameters(TunnelStopParams { tunnel_id: None }))
            .await;
        assert_eq!(result.structured_content.unwrap()["stopped"], 0);

        // Strict store load fails closed with STORE_READ_FAILED
        // when only a backup file exists without primary hosts.json.
        let dir = std::path::PathBuf::from(std::env::var_os("CODEX_HOSTS_DATA_DIR").unwrap());
        std::fs::write(dir.join("hosts.json.bak"), "{}").unwrap();
        let blocked = server
            .tunnel_list(Parameters(TunnelListParams { alias: None }))
            .await;
        assert_eq!(blocked.is_error, Some(true));
        assert_eq!(
            blocked.structured_content.unwrap()["code"],
            "STORE_READ_FAILED"
        );
    }
}
