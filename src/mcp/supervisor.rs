//! The client keeps the same stdio pipes while idle workers change generations.
//! Only the handshake is replayable. Never retain tool arguments or replay a call.
use crate::binary::{BinaryStamp, watch_path};
use crate::{logging, storage};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Seek};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

const INIT_ID: &str = "__codex_hosts_reload_init__";
const PROBE_PREFIX: &str = "__codex_hosts_reload_probe_";
const GUI_PATH: &str = "CODEX_HOSTS_MCP_GUI_EXE";
const LIST_CHANGED: &str = r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#;
const FAILED_RELOAD_BACKOFF: Duration = Duration::from_secs(15);
const RECONCILE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn gui_executable() -> io::Result<PathBuf> {
    // A persistent tray holder must not be launched from a disposable worker.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--mcp-worker")
        && let Some(exe) = std::env::var_os(GUI_PATH)
    {
        return Ok(exe.into());
    }
    std::env::current_exe()
}

pub(crate) fn run() -> i32 {
    // Leave stdin untouched until the shadow, job and pipes are ready.
    if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        let result = runtime.block_on(async {
            let mut supervisor = Supervisor::start().await.ok()?;
            logging::init("mcp-supervisor");
            Some(
                supervisor
                    .serve(tokio::io::stdin(), tokio::io::stdout())
                    .await,
            )
        });
        runtime.shutdown_background();
        if let Some(result) = result {
            return if result.is_ok() { 0 } else { 2 };
        }
    }
    logging::init("mcp");
    super::run()
}

fn short_hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(s, "{byte:02x}");
    }
    s
}

fn audit(event: &'static str, old: BinaryStamp, new: BinaryStamp) {
    logging::record("mcp", event, || {
        logging::Fields::default().with_metrics(json!({
            "old_sha256": short_hex(&old.sha256),
            "new_sha256": short_hex(&new.sha256),
        }))
    });
}

#[derive(Default)]
struct Session {
    pending_initialize: Option<(String, Value)>,
    initialize: Option<Value>,
    initialized: Option<Value>,
    in_flight: HashMap<String, Pending>,
    active_tunnels: HashMap<String, HashSet<String>>,
    active_transfers: HashSet<String>,
    hidden_active_tunnels: usize,
    hidden_active_transfers: usize,
    /// Exact internal reconciliation probe IDs currently owned by the supervisor,
    /// so client requests with arbitrary IDs are never misclassified or swallowed.
    active_probe_ids: HashSet<String>,
    /// Remapped wire IDs for the rare case where a client request reuses an exact
    /// timed-out internal probe ID; maps worker wire key -> original client ID
    /// and original client JSON key -> worker wire ID string.
    remapped_to_client: HashMap<String, Value>,
    client_to_remapped: HashMap<String, String>,
    /// Set when a resource-creating request was cancelled before its response
    /// arrived, or after an alias-based disconnect or raced clear, blocking
    /// hot-reload until live worker state is reconciled.
    uncertain_resources: bool,
    deferred: Option<BinaryStamp>,
}

struct Pending {
    tool: Option<String>,
    // Never retain the rest of the tool arguments.
    selector: Option<String>,
    full_snapshot: bool,
    full_clear: bool,
}

fn tunnel_aliases(data: &Value, fallback: Option<&str>) -> HashSet<String> {
    let mut aliases = HashSet::new();
    let mut add = |alias: &str| {
        let alias = alias.trim();
        if !alias.is_empty() {
            aliases.insert(alias.to_ascii_lowercase());
        }
    };
    if let Some(alias) = data["host_alias"].as_str() {
        add(alias);
    }
    if let Some(alias) = fallback {
        add(alias);
    }
    if let Some(keys) = data["verified_host_keys"].as_array() {
        for key in keys {
            if let Some(alias) = key["alias"].as_str() {
                add(alias);
            }
        }
    }
    aliases
}

impl Session {
    fn idle_request(&self, message: &Value) -> bool {
        self.initialized.is_some()
            && self.in_flight.is_empty()
            && message.get("id").is_some_and(|id| !id.is_null())
            && message["method"].is_string()
    }

    fn request(&mut self, message: &Value) {
        let Some(method) = message["method"].as_str() else {
            return;
        };
        match method {
            "notifications/initialized" if self.initialize.is_some() => {
                self.initialized = Some(message.clone());
                return;
            }
            "notifications/cancelled" => {
                // rmcp suppresses responses for cancelled requests, so leaving a
                // cancelled ID in `in_flight` would block hot-reload forever. If
                // the cancelled request could have started a tunnel or transfer,
                // keep reload gated until a live worker snapshot reconciles it.
                if let Some(id) = message["params"]
                    .get("requestId")
                    .filter(|id| !id.is_null())
                    .map(Value::to_string)
                {
                    if let Some(removed) = self.in_flight.remove(&id)
                        && matches!(
                            removed.tool.as_deref(),
                            Some(
                                "tunnel_start"
                                    | "upload_file"
                                    | "download_file"
                                    | "upload_dir"
                                    | "download_dir"
                                    | "sftp_transfer"
                            )
                        )
                    {
                        self.uncertain_resources = true;
                    }
                    if self
                        .pending_initialize
                        .as_ref()
                        .is_some_and(|(pending_id, _)| *pending_id == id)
                    {
                        self.pending_initialize = None;
                    }
                }
                return;
            }
            _ => {}
        }
        let Some(id) = message
            .get("id")
            .filter(|id| !id.is_null())
            .map(Value::to_string)
        else {
            return;
        };
        if method == "initialize" && self.initialize.is_none() && self.pending_initialize.is_none()
        {
            self.pending_initialize = Some((id.clone(), message.clone()));
        }
        let params = &message["params"];
        let tool = if method == "tools/call" {
            params["name"].as_str()
        } else {
            None
        };
        let args = &params["arguments"];
        let selector = match tool {
            Some("tunnel_stop") => &args["tunnel_id"],
            Some("disconnect" | "tunnel_start" | "tunnel_list") => &args["alias"],
            Some(
                "transfer_status"
                | "transfer_cancel"
                | "sftp_transfer_status"
                | "sftp_transfer_wait"
                | "sftp_transfer_cancel",
            ) => &args["transfer_id"],
            _ => &Value::Null,
        };
        let full_snapshot = matches!(tool, Some("tunnel_list" | "transfer_status"))
            && selector.is_null()
            && args["alias"].is_null();
        let full_clear = matches!(tool, Some("tunnel_stop" | "disconnect")) && selector.is_null();
        self.in_flight.insert(
            id,
            Pending {
                tool: tool.map(str::to_owned),
                selector: selector
                    .as_str()
                    .map(|value| value.trim().to_ascii_lowercase()),
                full_snapshot,
                full_clear,
            },
        );
    }

    // A list or blanket stop already in flight may have been captured before
    // this start. Its omissions or clear cannot retire the newly published resource.
    fn invalidate_snapshots(&mut self, tool: &str) {
        for pending in self.in_flight.values_mut() {
            if pending.tool.as_deref() == Some(tool) {
                pending.full_snapshot = false;
            }
            if tool == "tunnel_list"
                && matches!(pending.tool.as_deref(), Some("tunnel_stop" | "disconnect"))
            {
                pending.full_clear = false;
            }
        }
    }

    /// Rewrites an outgoing client message's wire `id` (or `notifications/cancelled`
    /// `requestId`) when it collides with an unresolved timed-out internal probe ID,
    /// keeping the probe ID suppressed so a late probe response can never be delivered
    /// to the client.
    fn remap_client_message(&mut self, mut message: Value) -> Option<Value> {
        if message["method"].as_str() == Some("notifications/cancelled") {
            let req_key = message["params"]
                .get("requestId")
                .filter(|id| !id.is_null())
                .map(Value::to_string)?;
            let wire_id = self.client_to_remapped.get(&req_key)?;
            message["params"]["requestId"] = json!(wire_id);
            return Some(message);
        }
        let raw_id = message.get("id").and_then(Value::as_str)?;
        if !self.active_probe_ids.contains(raw_id) {
            return None;
        }
        let original = message["id"].clone();
        let original_key = original.to_string();
        let wire_id = loop {
            let base = format!("__codex_hosts_client_remap_{}", uuid::Uuid::new_v4());
            let base_len = json!(&base).to_string().len();
            // Pad wire ID so its JSON representation is at least as large as the
            // client's original ID; restoring the original ID can never push a
            // worker response past the 8 MiB stdio budget.
            let pad = original_key.len().saturating_sub(base_len);
            let candidate = if pad > 0 {
                format!("{base}{}", "0".repeat(pad))
            } else {
                base
            };
            let key = json!(&candidate).to_string();
            if !self.in_flight.contains_key(&key)
                && !self.active_probe_ids.contains(&candidate)
                && !self.remapped_to_client.contains_key(&key)
            {
                break candidate;
            }
        };
        let wire_key = json!(&wire_id).to_string();
        self.remapped_to_client.insert(wire_key, original);
        self.client_to_remapped
            .insert(original_key, wire_id.clone());
        message["id"] = json!(wire_id);
        Some(message)
    }

    fn restore_remapped_response(&mut self, message: &mut Value) -> bool {
        if message.get("method").is_some() {
            return false;
        }
        let Some(wire_key) = message.get("id").map(Value::to_string) else {
            return false;
        };
        let Some(original) = self.remapped_to_client.remove(&wire_key) else {
            return false;
        };
        self.client_to_remapped.remove(&original.to_string());
        message["id"] = original;
        true
    }

    fn take_internal_probe(&mut self, message: &Value) -> bool {
        message.get("method").is_none()
            && message["id"]
                .as_str()
                .is_some_and(|id| self.active_probe_ids.remove(id))
    }

    fn response(&mut self, message: &Value) {
        if message.get("method").is_some() {
            return;
        }
        let Some(id) = message.get("id").map(Value::to_string) else {
            return;
        };
        if self
            .pending_initialize
            .as_ref()
            .is_some_and(|(pending_id, _)| *pending_id == id)
            && let Some((_, init)) = self.pending_initialize.take()
            && message["result"].is_object()
            && message.get("error").is_none()
        {
            self.initialize = Some(init);
        }
        let Some(Pending {
            tool: Some(tool),
            selector,
            full_snapshot,
            full_clear,
        }) = self.in_flight.remove(&id)
        else {
            return;
        };
        let result = &message["result"];
        let data = &result["structuredContent"];
        let status = data["status"].as_str();
        if result["isError"] == true || message.get("error").is_some() {
            return;
        }
        match tool.as_str() {
            "tunnel_start" if status == Some("ok") => {
                if let Some(id) = data["tunnel_id"].as_str() {
                    self.invalidate_snapshots("tunnel_list");
                    self.active_tunnels.insert(
                        id.trim().to_ascii_lowercase(),
                        tunnel_aliases(data, selector.as_deref()),
                    );
                }
            }
            "tunnel_stop" if status == Some("ok") => {
                if let Some(id) = data["tunnel_id"].as_str().or(selector.as_deref()) {
                    self.active_tunnels.remove(&id.trim().to_ascii_lowercase());
                } else if full_clear {
                    self.active_tunnels.clear();
                    self.hidden_active_tunnels = 0;
                } else {
                    self.uncertain_resources = true;
                }
            }
            "disconnect" if status == Some("ok") => {
                if selector.is_none() {
                    if full_clear {
                        self.active_tunnels.clear();
                        self.hidden_active_tunnels = 0;
                    } else {
                        self.uncertain_resources = true;
                    }
                } else if let Some(ids) = data["stopped_tunnel_ids"].as_array() {
                    // Remove only the exact tunnel IDs the worker stopped by stable host ID.
                    for id in ids.iter().filter_map(Value::as_str) {
                        self.active_tunnels.remove(&id.trim().to_ascii_lowercase());
                    }
                } else if !self.active_tunnels.is_empty() || self.hidden_active_tunnels > 0 {
                    // Alias-based disconnect without stopped_tunnel_ids never guesses by
                    // historical alias; reconcile live tunnels before hot-reloading.
                    self.uncertain_resources = true;
                }
            }
            "tunnel_list" if status == Some("ok") => {
                if let Some(tunnels) = data["tunnels"].as_array() {
                    if full_snapshot {
                        self.active_tunnels.clear();
                        self.hidden_active_tunnels =
                            data["hidden_active_count"].as_u64().unwrap_or(0) as usize;
                    }
                    for tunnel in tunnels {
                        if let Some(id) = tunnel["id"].as_str() {
                            let id = id.trim().to_ascii_lowercase();
                            match tunnel["state"]["status"].as_str() {
                                Some("running") => {
                                    self.active_tunnels.insert(id, tunnel_aliases(tunnel, None));
                                }
                                Some("stopped" | "failed") => {
                                    self.active_tunnels.remove(&id);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            "sftp_transfer"
            | "sftp_transfer_status"
            | "sftp_transfer_wait"
            | "sftp_transfer_cancel"
            | "upload_file"
            | "download_file"
            | "upload_dir"
            | "download_dir"
            | "transfer_status"
            | "transfer_cancel" => {
                // The local tools report "started", then transfer.state.status.
                // A cancellation count alone does not mean the worker has finished.
                self.transfer(data, selector.as_deref());
                self.transfer(&data["transfer"], None);
                if let Some(transfers) = data["transfers"].as_array() {
                    if full_snapshot && status == Some("ok") {
                        self.active_transfers.clear();
                        self.hidden_active_transfers =
                            data["hidden_active_count"].as_u64().unwrap_or(0) as usize;
                    }
                    for item in transfers {
                        self.transfer(item, None);
                    }
                }
            }
            _ => {}
        }
    }

    fn transfer(&mut self, data: &Value, fallback: Option<&str>) {
        let Some(id) = data["transfer_id"]
            .as_str()
            .or(data["id"].as_str())
            .or(fallback)
        else {
            return;
        };
        let id = id.trim().to_ascii_lowercase();
        match data["state"]["status"].as_str().or(data["status"].as_str()) {
            Some("started" | "queued" | "connecting" | "running") => {
                if self.active_transfers.insert(id) {
                    self.invalidate_snapshots("transfer_status");
                }
            }
            Some("completed" | "failed" | "cancelled") => {
                self.active_transfers.remove(&id);
            }
            _ => {}
        }
    }

    fn can_reload(&mut self, old: BinaryStamp, new: BinaryStamp) -> bool {
        if old.sha256 == new.sha256 || !self.in_flight.is_empty() || self.initialized.is_none() {
            return false;
        }
        if self.active_tunnels.is_empty()
            && self.active_transfers.is_empty()
            && self.hidden_active_tunnels == 0
            && self.hidden_active_transfers == 0
            && !self.uncertain_resources
        {
            return true;
        }
        if self.deferred != Some(new) {
            self.deferred = Some(new);
            audit("hot_reload_deferred", old, new);
        }
        false
    }

    fn needs_reconcile(&self) -> bool {
        !self.active_transfers.is_empty()
            || !self.active_tunnels.is_empty()
            || self.hidden_active_transfers > 0
            || self.hidden_active_tunnels > 0
            || self.uncertain_resources
    }

    fn next_probe_id(&mut self, tool: &str, reserved_client_id: Option<&str>) -> String {
        loop {
            let candidate = format!("{PROBE_PREFIX}{tool}_{}", uuid::Uuid::new_v4());
            let json_key = json!(&candidate).to_string();
            if reserved_client_id != Some(candidate.as_str())
                && !self.in_flight.contains_key(&json_key)
                && !self.active_probe_ids.contains(&candidate)
            {
                self.active_probe_ids.insert(candidate.clone());
                return candidate;
            }
        }
    }
}

fn valid_probe_snapshot(tool: &str, message: &Value) -> bool {
    if message.get("error").is_some() || message["result"]["isError"] == true {
        return false;
    }
    let data = &message["result"]["structuredContent"];
    if data["status"].as_str() != Some("ok") {
        return false;
    }
    match tool {
        "transfer_status" => data["transfers"].is_array(),
        "tunnel_list" => data["tunnels"].is_array(),
        _ => false,
    }
}

async fn probe_worker_tool(
    worker: &mut Worker,
    tool: &str,
    session: &mut Session,
    out: &mut (impl AsyncWrite + Unpin),
    reserved_client_id: Option<&str>,
) -> bool {
    let id = session.next_probe_id(tool, reserved_client_id);
    let request = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": tool, "arguments": {} }
    });
    let Ok(()) = write_line(&mut worker.input, &request.to_string()).await else {
        session.active_probe_ids.remove(&id);
        return false;
    };
    session.request(&request);
    let expected = json!(&id);
    // Apply the reconciliation deadline ONLY to reading worker responses;
    // complete every forwarded notification frame outside any cancellable
    // timeout so a slow client output stream can never split a JSON line.
    let deadline = tokio::time::Instant::now() + RECONCILE_TIMEOUT;
    let mut result = false;
    loop {
        let line = match tokio::time::timeout_at(deadline, worker.output.next_line()).await {
            Ok(Ok(Some(line))) => line,
            _ => break,
        };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        if message["id"] == expected && message.get("method").is_none() {
            session.active_probe_ids.remove(&id);
            session.response(&message);
            result = valid_probe_snapshot(tool, &message);
            break;
        }
        if session.take_internal_probe(&message) {
            session.response(&message);
            continue;
        }
        if message.get("method").is_some() && write_line(out, &line).await.is_err() {
            break;
        }
    }
    session.in_flight.remove(&expected.to_string());
    result
}

async fn write_line(out: &mut (impl AsyncWrite + Unpin), line: &str) -> io::Result<()> {
    out.write_all(line.as_bytes()).await?;
    out.write_all(b"\n").await?;
    out.flush().await
}

async fn replay(
    session: &Session,
    input: &mut (impl AsyncWrite + Unpin),
    output: &mut Lines<BufReader<impl AsyncRead + Unpin>>,
) -> io::Result<()> {
    let Some(mut request) = session.initialize.clone() else {
        return Ok(());
    };
    request["id"] = json!(INIT_ID);
    write_line(input, &request.to_string()).await?;
    while let Some(line) = output.next_line().await? {
        let message: Value = serde_json::from_str(&line)?;
        if message["id"] != INIT_ID || message.get("method").is_some() {
            continue;
        }
        if !message["result"].is_object() || message.get("error").is_some() {
            return Err(io::Error::other("Worker rejected initialization"));
        }
        if let Some(ready) = &session.initialized {
            write_line(input, &ready.to_string()).await?;
        }
        return Ok(());
    }
    Err(io::Error::from(io::ErrorKind::UnexpectedEof))
}

#[cfg(windows)]
fn worker_job(child: &Child) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    let process = child
        .raw_handle()
        .ok_or_else(|| io::Error::other("Missing worker handle"))?;
    // SAFETY: the unnamed job has no inheritable handles. OwnedHandle closes it
    // on every return path, and the child process is borrowed throughout.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let owned = std::os::windows::io::OwnedHandle::from_raw_handle(job);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        // The independent tray holder explicitly requests breakaway.
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&info).cast(),
            std::mem::size_of_val(&info) as u32,
        ) == 0
            || AssignProcessToJobObject(job, process) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }
}

struct Shadow(PathBuf);

impl Drop for Shadow {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Shadow {
    fn copy(watch: &Path, dir: &Path, generation: u64, stamp: BinaryStamp) -> io::Result<Self> {
        let path = dir.join(format!(
            "mcp-worker-{}-{}-{generation}.exe",
            short_hex(&stamp.sha256),
            std::process::id()
        ));
        let mut source = File::open(watch)?;
        let mut dest = File::create_new(&path)?;
        let shadow = Self(path);
        io::copy(&mut source, &mut dest)?;
        dest.rewind()?;
        if BinaryStamp::read(dest)?.sha256 != stamp.sha256 {
            return Err(io::Error::other("Build changed during shadow copy"));
        }
        #[cfg(unix)]
        fs::set_permissions(&shadow.0, source.metadata()?.permissions())?;
        Ok(shadow)
    }
}

fn cleanup(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("mcp-worker-") || !name.ends_with(".exe") {
            continue;
        }
        // A concurrent supervisor may still be copying or about to spawn.
        #[cfg(windows)]
        if let Some(pid) = name.rsplit('-').nth(1).and_then(|s| s.parse::<u32>().ok())
            && pid != std::process::id()
            && process_exists(pid)
        {
            continue;
        }
        let _ = fs::remove_file(entry.path());
    }
}

#[cfg(windows)]
fn process_exists(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: the process handle is only queried and is closed before returning.
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return io::Error::last_os_error().kind() == io::ErrorKind::PermissionDenied;
        }
        let alive = WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
        CloseHandle(process);
        alive
    }
}

struct Worker {
    child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
    #[cfg(windows)]
    _job: std::os::windows::io::OwnedHandle,
}

impl Worker {
    async fn spawn(shadow: &Shadow, watch: &Path, session: &Session) -> io::Result<Self> {
        let mut command = Command::new(&shadow.0);
        #[cfg(not(test))]
        command.arg("--mcp-worker");
        #[cfg(test)]
        command
            .args(["--exact", tests::FIXTURE, "--nocapture", "--quiet"])
            .env("CODEX_HOSTS_ISOLATED_TEST", tests::FIXTURE);
        let mut child = command
            .env(GUI_PATH, watch)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        #[cfg(windows)]
        let job = match worker_job(&child) {
            Ok(job) => job,
            Err(error) => {
                let _ = child.kill().await;
                return Err(error);
            }
        };
        let input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("No worker stdin"))?;
        let output = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("No worker stdout"))?;
        let mut worker = Self {
            child,
            input,
            output: BufReader::new(output).lines(),
            #[cfg(windows)]
            _job: job,
        };
        let ready = timeout(Duration::from_secs(10), async {
            #[cfg(test)]
            tests::skip_harness(&mut worker.output).await?;
            replay(session, &mut worker.input, &mut worker.output).await
        })
        .await;
        if let Err(error) = ready.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
            worker.stop().await;
            return Err(error);
        }
        Ok(worker)
    }

    async fn stop(mut self) {
        drop(self.input);
        if !matches!(
            timeout(Duration::from_secs(2), self.child.wait()).await,
            Ok(Ok(_))
        ) {
            let _ = self.child.kill().await;
        }
    }
}

fn reads_worker_local_state(message: &Value) -> bool {
    message["method"].as_str() == Some("tools/call")
        && matches!(
            message["params"]["name"].as_str(),
            Some("transfer_status" | "transfer_cancel" | "tunnel_list" | "tunnel_stop")
        )
}

struct Supervisor {
    watch: PathBuf,
    dir: PathBuf,
    generation: u64,
    stamp: BinaryStamp,
    failed_stamp: Option<(BinaryStamp, Instant)>,
    worker: Option<Worker>,
    shadow: Shadow,
    session: Session,
}

impl Supervisor {
    async fn start() -> io::Result<Self> {
        let dir = storage::data_directory()
            .map_err(io::Error::other)?
            .join("runtime");
        Self::open(watch_path()?, dir).await
    }

    async fn open(watch: PathBuf, dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        cleanup(&dir);
        let stamp = BinaryStamp::check(&watch, None)?;
        let shadow = Shadow::copy(&watch, &dir, 1, stamp)?;
        let session = Session::default();
        let worker = Some(Worker::spawn(&shadow, &watch, &session).await?);
        Ok(Self {
            watch,
            dir,
            generation: 1,
            stamp,
            failed_stamp: None,
            worker,
            shadow,
            session,
        })
    }

    async fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.stop().await;
        }
    }

    async fn prepare(
        &mut self,
        message: &Value,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        if !self.session.in_flight.is_empty() {
            return Ok(());
        }
        let exited = match &mut self.worker {
            Some(worker) => worker.child.try_wait()?.is_some(),
            None => true,
        };
        if !exited && !self.session.idle_request(message) {
            return Ok(());
        }
        let cached = self
            .session
            .deferred
            .or(self.failed_stamp.map(|(stamp, _)| stamp))
            .unwrap_or(self.stamp);
        let new = BinaryStamp::check(&self.watch, Some(cached)).unwrap_or(self.stamp);
        if !exited
            && let Some((failed, failed_at)) = self.failed_stamp
            && failed.sha256 == new.sha256
        {
            if failed_at.elapsed() < FAILED_RELOAD_BACKOFF {
                self.failed_stamp = Some((new, failed_at));
                return Ok(());
            }
            self.failed_stamp = None;
        }
        if !exited && reads_worker_local_state(message) {
            // Let the current live worker answer queries for its own in-memory
            // transfer snapshots and tunnels before any hot reload replaces it.
            return Ok(());
        }
        if !exited
            && new.sha256 != self.stamp.sha256
            && self.session.initialized.is_some()
            && self.session.needs_reconcile()
            && let Some(worker) = self.worker.as_mut()
        {
            let client_id = message["id"].as_str();
            let mut transfers_ok = true;
            let mut tunnels_ok = true;
            if !self.session.active_transfers.is_empty()
                || self.session.hidden_active_transfers > 0
                || self.session.uncertain_resources
            {
                transfers_ok =
                    probe_worker_tool(worker, "transfer_status", &mut self.session, out, client_id)
                        .await;
            }
            if !self.session.active_tunnels.is_empty()
                || self.session.hidden_active_tunnels > 0
                || self.session.uncertain_resources
            {
                tunnels_ok =
                    probe_worker_tool(worker, "tunnel_list", &mut self.session, out, client_id)
                        .await;
            }
            if transfers_ok && tunnels_ok {
                self.session.uncertain_resources = false;
            }
        }
        if !exited && !self.session.can_reload(self.stamp, new) {
            if new.sha256 == self.stamp.sha256 {
                self.stamp = new;
                self.session.deferred = None;
                self.failed_stamp = None;
            }
            return Ok(());
        }
        if exited {
            self.session.active_tunnels.clear();
            self.session.active_transfers.clear();
            self.session.hidden_active_tunnels = 0;
            self.session.hidden_active_transfers = 0;
            self.session.active_probe_ids.clear();
            self.session.uncertain_resources = false;
        }
        self.generation += 1;
        // Keep the healthy worker and its retained sessions until a candidate
        // both starts and accepts the handshake. Only one worker gets tools.
        let candidate = Shadow::copy(&self.watch, &self.dir, self.generation, new);
        if let Ok(shadow) = candidate
            && let Ok(worker) = Worker::spawn(&shadow, &self.watch, &self.session).await
        {
            self.stop().await;
            self.worker = Some(worker);
            self.shadow = shadow;
            let previous = std::mem::replace(&mut self.stamp, new);
            self.session.deferred = None;
            self.failed_stamp = None;
            if self.session.initialized.is_some() {
                write_line(out, LIST_CHANGED).await?;
            }
            audit(
                if exited {
                    "worker_restarted"
                } else {
                    "hot_reload"
                },
                previous,
                new,
            );
        } else {
            if new.sha256 != self.stamp.sha256 {
                self.failed_stamp = Some((new, Instant::now()));
            }
            if exited {
                self.stop().await;
                self.worker = Some(Worker::spawn(&self.shadow, &self.watch, &self.session).await?);
            }
        }
        Ok(())
    }

    async fn serve(
        &mut self,
        input: impl AsyncRead + Unpin,
        mut out: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        let mut client = BufReader::new(input).lines();
        let result = self.forward(&mut client, &mut out).await;
        self.stop().await;
        result
    }

    async fn worker_lost(&mut self, out: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        self.stop().await;
        self.session.active_tunnels.clear();
        self.session.active_transfers.clear();
        self.session.hidden_active_tunnels = 0;
        self.session.hidden_active_transfers = 0;
        self.session.active_probe_ids.clear();
        self.session.uncertain_resources = false;
        self.session.pending_initialize = None;
        let mut remapped = std::mem::take(&mut self.session.remapped_to_client);
        self.session.client_to_remapped.clear();
        // Even a failed write may have delivered the full request to the worker.
        for (id, _) in self.session.in_flight.drain() {
            let id: Value = remapped
                .remove(&id)
                .map_or_else(|| serde_json::from_str(&id), Ok)?;
            let error = json!({"jsonrpc":"2.0","id":id,"error":{
                "code":-32603,"message":"Worker exited. Verify the outcome before retrying."
            }});
            write_line(out, &error.to_string()).await?;
        }
        Ok(())
    }

    async fn forward(
        &mut self,
        client: &mut Lines<BufReader<impl AsyncRead + Unpin>>,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        loop {
            tokio::select! {
                // Lines::next_line is cancellation-safe even for split frames.
                response = async {
                    match &mut self.worker {
                        Some(worker) => worker.output.next_line().await,
                        None => std::future::pending().await,
                    }
                } => {
                    // A killed worker can leave a partial frame or a broken pipe.
                    // Never pass corrupted JSON through to the client.
                    if let Ok(Some(line)) = response
                        && let Ok(mut message) = serde_json::from_str::<Value>(&line)
                    {
                        self.session.response(&message);
                        if !self.session.take_internal_probe(&message) {
                            if self.session.restore_remapped_response(&mut message) {
                                write_line(out, &message.to_string()).await?;
                            } else {
                                write_line(out, &line).await?;
                            }
                        }
                    } else {
                        self.worker_lost(out).await?;
                    }
                }
                line = client.next_line() => {
                    let Some(line) = line? else { return Ok(()) };
                    let message = serde_json::from_str(&line).unwrap_or(Value::Null);
                    self.prepare(&message, out).await?;
                    let (wire_message, wire_line) = match self.session.remap_client_message(message.clone()) {
                        Some(remapped) => {
                            let serialized = remapped.to_string();
                            (remapped, serialized)
                        }
                        None => (message, line),
                    };
                    let send_result = match self.worker.as_mut() {
                        Some(worker) => write_line(&mut worker.input, &wire_line).await,
                        None => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                    };
                    if send_result.is_ok() {
                        self.session.request(&wire_message);
                    } else {
                        if wire_message.get("id").is_some() {
                            self.session.request(&wire_message);
                        }
                        self.worker_lost(out).await?;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tokio::io::duplex;

    pub(super) const FIXTURE: &str = "mcp::supervisor::tests::worker_fixture";
    const E2E: &str =
        "mcp::supervisor::tests::real_workers_reload_and_reinitialize_on_the_same_pipes";

    fn initialize() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"isolated-supervisor-test","version":"1"}
        }})
    }

    fn ready() -> Value {
        json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
    }

    fn session() -> Session {
        let mut state = Session::default();
        state.request(&initialize());
        state.response(&json!({"id":1,"result":{}}));
        state.request(&ready());
        state
    }

    fn tool(state: &mut Session, name: &str, args: Value, result: Value) {
        state.request(
            &json!({"id":"a","method":"tools/call","params":{"name":name,"arguments":args}}),
        );
        state.response(&json!({"id":"a","result":{"structuredContent":result}}));
    }

    #[test]
    fn only_completed_handshakes_and_idle_requests_can_trigger_a_reload() {
        let ping = json!({"id":1,"method":"ping"});
        assert!(!Session::default().idle_request(&ping));
        let mut state = session();
        assert!(!state.idle_request(&ready()));
        assert!(state.idle_request(&ping));
        state.request(&ping);
        state.request(&json!({"id":"1","method":"tools/list"}));
        state.response(&json!({"id":1,"method":"ping"}));
        assert_eq!(state.in_flight.len(), 2);
        state.response(&json!({"id":1,"result":{}}));
        assert!(!state.idle_request(&ping));
        state.response(&json!({"id":"1","error":{"code":-32603}}));
        assert!(state.idle_request(&ping));
    }

    #[test]
    fn cancelled_requests_do_not_poison_hot_reload_and_failed_init_is_not_replayed() {
        let mut uninitialized = Session::default();
        uninitialized.request(&initialize());
        assert!(uninitialized.initialize.is_none());
        uninitialized.response(&json!({"id":1,"error":{"code":-32603}}));
        assert!(uninitialized.initialize.is_none());
        uninitialized.request(&ready());
        assert!(uninitialized.initialized.is_none());

        let mut state = session();
        let old = BinaryStamp::check(Path::new(file!()), None).unwrap();
        let mut new = old;
        new.sha256[0] ^= 1;
        state.request(
            &json!({"id":7,"method":"tools/call","params":{"name":"exec","arguments":{}}}),
        );
        assert!(!state.idle_request(&json!({"id":8,"method":"ping"})));
        state.request(&json!({
            "jsonrpc":"2.0",
            "method":"notifications/cancelled",
            "params":{"requestId":7,"reason":"user cancelled"}
        }));
        assert!(state.in_flight.is_empty());
        assert!(state.idle_request(&json!({"id":8,"method":"ping"})));
        assert!(state.can_reload(old, new));
        // A late response for an already-cancelled request must remain harmless.
        state.response(&json!({"id":7,"result":{"structuredContent":{"status":"ok"}}}));
        assert!(state.in_flight.is_empty());
    }

    #[test]
    fn only_successful_unfiltered_snapshots_retire_missing_resources() {
        let mut state = session();
        tool(
            &mut state,
            "tunnel_start",
            json!({"alias":"lab"}),
            json!({"status":"ok","tunnel_id":"old"}),
        );
        tool(
            &mut state,
            "upload_file",
            json!({}),
            json!({"status":"started","transfer_id":" OLD "}),
        );
        for (name, key) in [("tunnel_list", "tunnels"), ("transfer_status", "transfers")] {
            for alias in ["other", ""] {
                tool(
                    &mut state,
                    name,
                    json!({"alias":alias}),
                    json!({"status":"ok",key:[]}),
                );
            }
            tool(
                &mut state,
                name,
                json!({}),
                json!({"status":"error",key:[]}),
            );
            tool(&mut state, name, json!({}), json!({"status":"ok"}));
        }
        tool(
            &mut state,
            "transfer_status",
            json!({"transfer_id":"OTHER"}),
            json!({"status":"ok","transfers":[]}),
        );
        assert!(state.active_tunnels.contains_key("old"));
        assert_eq!(state.active_transfers, HashSet::from(["old".into()]));
        tool(
            &mut state,
            "tunnel_list",
            json!({}),
            json!({
                "status":"ok","tunnels":[{"id":"NEW","host_alias":"Lab","state":{"status":"running"}}]
            }),
        );
        tool(
            &mut state,
            "transfer_status",
            json!({}),
            json!({
                "status":"ok","transfers":[{"id":" New ","state":{"status":"running"}}]
            }),
        );
        assert_eq!(state.active_tunnels.len(), 1);
        assert!(state.active_tunnels["new"].contains("lab"));
        assert_eq!(state.active_transfers, HashSet::from(["new".into()]));
        tool(
            &mut state,
            "tunnel_list",
            json!({"alias":null}),
            json!({"status":"ok","tunnels":[]}),
        );
        tool(
            &mut state,
            "transfer_status",
            json!({}),
            json!({"status":"ok","transfers":[]}),
        );
        assert!(state.active_tunnels.is_empty());
        assert!(state.active_transfers.is_empty());
    }

    #[test]
    fn old_snapshots_do_not_discard_concurrent_starts_and_mixed_case_completion_releases_them() {
        let mut state = session();
        for (id, name) in [(2, "transfer_status"), (3, "tunnel_list")] {
            state.request(&json!({"id":id,"method":"tools/call","params":{"name":name}}));
        }
        tool(
            &mut state,
            "upload_dir",
            json!({}),
            json!({"status":"started","transfer_id":" A1 "}),
        );
        tool(
            &mut state,
            "tunnel_start",
            json!({}),
            json!({"status":"ok","tunnel_id":"T1"}),
        );
        state.response(
            &json!({"id":2,"result":{"structuredContent":{"status":"ok","transfers":[]}}}),
        );
        state
            .response(&json!({"id":3,"result":{"structuredContent":{"status":"ok","tunnels":[]}}}));
        assert!(state.active_tunnels.contains_key("t1"));
        assert!(state.active_transfers.contains("a1"));
        tool(
            &mut state,
            "transfer_status",
            json!({"transfer_id":"A1"}),
            json!({
                "status":"ok","transfer":{"id":"a1","state":{"status":"completed"}}
            }),
        );
        assert!(state.active_transfers.is_empty());
    }

    #[test]
    fn a_rejected_duplicate_initialize_does_not_destroy_the_replayable_handshake() {
        let mut state = session();
        state.request(&json!({"id":42,"method":"initialize","params":{}}));
        state.response(&json!({"id":42,"error":{"code":-32600}}));
        assert_eq!(state.initialize, Some(initialize()));
        assert_eq!(state.initialized, Some(ready()));
    }

    #[test]
    fn disconnecting_a_jump_host_releases_tunnels_using_that_hop() {
        let mut state = session();
        let old = BinaryStamp::check(Path::new(file!()), None).unwrap();
        let mut new = old;
        new.sha256[0] ^= 1;
        tool(
            &mut state,
            "tunnel_start",
            json!({"alias":"internal-db"}),
            json!({
                "status":"ok",
                "tunnel_id":"t-jump",
                "host_alias":"internal-db",
                "verified_host_keys":[
                    {"alias":"Bastion","fingerprint":"SHA256:a","algorithm":"ssh-ed25519","verified_at_unix":1},
                    {"alias":"internal-db","fingerprint":"SHA256:b","algorithm":"ssh-ed25519","verified_at_unix":1}
                ]
            }),
        );
        assert!(!state.can_reload(old, new));
        tool(
            &mut state,
            "disconnect",
            json!({"alias":"bastion"}),
            json!({"status":"ok","stopped_tunnel_ids":["t-jump"]}),
        );
        assert!(state.active_tunnels.is_empty());
        assert!(state.can_reload(old, new));
    }

    #[test]
    fn reload_waits_for_tunnels_and_all_background_transfer_formats() {
        let mut state = session();
        let old = BinaryStamp::check(Path::new(file!()), None).unwrap();
        let mut new = old;
        new.sha256[0] ^= 1;
        assert!(!state.can_reload(old, old));
        for alias in ["lab", "edge"] {
            tool(
                &mut state,
                "tunnel_start",
                json!({"alias":alias}),
                json!({"status":"ok","tunnel_id":alias}),
            );
        }
        assert!(!state.can_reload(old, new));
        assert_eq!(state.deferred, Some(new));
        tool(
            &mut state,
            "disconnect",
            json!({"alias":"LAB"}),
            json!({"status":"ok","stopped_tunnel_ids":["lab"]}),
        );
        assert_eq!(state.active_tunnels.len(), 1);
        tool(
            &mut state,
            "tunnel_stop",
            json!({"tunnel_id":"edge"}),
            json!({"status":"error"}),
        );
        assert!(!state.can_reload(old, new));
        tool(
            &mut state,
            "tunnel_stop",
            json!({"tunnel_id":"edge"}),
            json!({"status":"ok","stopped":1}),
        );
        assert!(state.can_reload(old, new));
        tool(
            &mut state,
            "tunnel_start",
            json!({}),
            json!({"status":"ok","tunnel_id":"x"}),
        );
        tool(
            &mut state,
            "upload_dir",
            json!({}),
            json!({"status":"started","transfer_id":"b"}),
        );
        tool(&mut state, "disconnect", json!({}), json!({"status":"ok"}));
        assert!(state.active_tunnels.is_empty());
        tool(
            &mut state,
            "transfer_cancel",
            json!({}),
            json!({"status":"ok","cancelled":1}),
        );
        assert!(!state.can_reload(old, new));
        tool(
            &mut state,
            "transfer_status",
            json!({}),
            json!({"status":"ok","transfers":[
                {"id":"b","state":{"status":"cancelled"}},{"id":"c","state":{"status":"connecting"}}
            ]}),
        );
        assert_eq!(state.active_transfers, HashSet::from(["c".into()]));
        tool(
            &mut state,
            "transfer_status",
            json!({}),
            json!({"status":"ok","transfer":{"id":"c","state":{"status":"completed"}}}),
        );
        for (method, terminal) in [
            ("sftp_transfer_status", "completed"),
            ("sftp_transfer_cancel", "cancelled"),
            ("sftp_transfer_wait", "failed"),
        ] {
            tool(
                &mut state,
                "sftp_transfer",
                json!({}),
                json!({"transfer_id":"t","status":"queued"}),
            );
            assert!(!state.can_reload(old, new));
            tool(
                &mut state,
                method,
                json!({"transfer_id":"t"}),
                json!({"status":terminal}),
            );
            assert!(state.can_reload(old, new));
        }
    }

    #[tokio::test]
    async fn replay_preserves_params_and_consumes_only_the_internal_handshake() {
        let state = session();
        let mut input = Vec::new();
        let bytes = format!(
            "{}\n{}\n{}\n",
            json!({"id":"other","result":{}}),
            json!({"id":INIT_ID,"result":{"capabilities":{}}}),
            json!({"id":2,"result":{}})
        );
        let mut output = BufReader::new(bytes.as_bytes()).lines();
        replay(&state, &mut input, &mut output).await.unwrap();
        let sent: Vec<Value> = String::from_utf8(input)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let mut init = initialize();
        init["id"] = json!(INIT_ID);
        assert_eq!(sent, [init, ready()]);
        assert!(
            output
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .contains("\"id\":2")
        );
        let error = format!("{}\n", json!({"id":INIT_ID,"error":{"code":-32603}}));
        let mut output = BufReader::new(error.as_bytes()).lines();
        assert!(replay(&state, &mut Vec::new(), &mut output).await.is_err());
    }

    // cargo test's executable is libtest. Only in an isolated child, switch
    // from its stdout preamble to the real rmcp stdio server.
    #[test]
    fn worker_fixture() {
        if std::env::var("CODEX_HOSTS_ISOLATED_TEST").as_deref() != Ok(FIXTURE) {
            return;
        }
        let dir = PathBuf::from(std::env::var_os("CODEX_HOSTS_DATA_DIR").unwrap());
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            exe.parent().unwrap().canonicalize().unwrap(),
            dir.join("runtime").canonicalize().unwrap()
        );
        println!("WORKER_READY");
        io::stdout().flush().unwrap();
        if dir.join("reject-candidate").exists() {
            std::process::exit(2);
        }
        let code = crate::mcp::run();
        fs::write(
            dir.join(exe.file_name().unwrap()).with_extension("exit"),
            code.to_string(),
        )
        .unwrap();
        std::process::exit(code);
    }

    pub(super) async fn skip_harness(lines: &mut Lines<BufReader<ChildStdout>>) -> io::Result<()> {
        while let Some(line) = lines.next_line().await? {
            if line.ends_with("WORKER_READY") {
                return Ok(());
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }

    #[test]
    fn real_workers_reload_and_reinitialize_on_the_same_pipes() {
        if std::env::var("CODEX_HOSTS_ISOLATED_TEST").as_deref() != Ok(E2E) {
            let dir = std::env::temp_dir().join(format!("mcp-reload-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&dir).unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", E2E, "--nocapture"])
                .env("CODEX_HOSTS_ISOLATED_TEST", E2E)
                .env("CODEX_HOSTS_DATA_DIR", &dir)
                .output()
                .unwrap();
            fs::remove_dir_all(dir).unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                timeout(Duration::from_secs(60), exercise_reload())
                    .await
                    .unwrap();
            });
    }

    async fn exercise_reload() {
        let dir = storage::data_directory().unwrap();
        let watch = dir.join("watched.exe");
        fs::copy(std::env::current_exe().unwrap(), &watch).unwrap();
        let runtime = dir.join("runtime");
        fs::create_dir(&runtime).unwrap();
        let stale = runtime.join("mcp-worker-stale.exe");
        fs::write(&stale, b"stale").unwrap();
        let mut supervisor = Supervisor::open(watch.clone(), runtime.clone())
            .await
            .unwrap();
        assert!(!stale.exists());
        let first = supervisor.shadow.0.clone();
        let first_exit = dir.join(first.file_name().unwrap()).with_extension("exit");
        let (mut tx, input) = duplex(8192);
        let (output, rx) = duplex(8192);
        let mut rx = BufReader::new(rx).lines();
        let client = async {
            write_line(&mut tx, &initialize().to_string())
                .await
                .unwrap();
            let response: Value =
                serde_json::from_str(&rx.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(response["id"], 1);
            assert_eq!(
                response["result"]["capabilities"]["tools"]["listChanged"],
                true
            );
            write_line(&mut tx, &ready().to_string()).await.unwrap();
            let ping = json!({"jsonrpc":"2.0","id":2,"method":"ping"});
            write_line(&mut tx, &ping.to_string()).await.unwrap();
            let reply: Value =
                serde_json::from_str(&rx.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(reply["id"], 2);
            assert!(first.exists());
            File::options()
                .append(true)
                .open(&watch)
                .unwrap()
                .write_all(b"generation two")
                .unwrap();
            let list = json!({"jsonrpc":"2.0","id":"next","method":"tools/list","params":{}});
            write_line(&mut tx, &list.to_string()).await.unwrap();
            assert_eq!(rx.next_line().await.unwrap().as_deref(), Some(LIST_CHANGED));
            let reply: Value =
                serde_json::from_str(&rx.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(reply["id"], "next");
            assert!(!reply["result"]["tools"].as_array().unwrap().is_empty());
            assert_eq!(fs::read_to_string(first_exit).unwrap(), "0");
            assert!(!first.exists());
            tx.shutdown().await.unwrap();
        };
        let (served, ()) = tokio::join!(supervisor.serve(input, output), client);
        served.unwrap();
        assert_eq!(supervisor.generation, 2);
        assert_eq!(supervisor.stamp, BinaryStamp::check(&watch, None).unwrap());
        let second = supervisor.shadow.0.clone();
        assert!(second.to_string_lossy().ends_with("-2.exe"));
        assert_eq!(
            fs::read_to_string(dir.join(second.file_name().unwrap()).with_extension("exit"))
                .unwrap(),
            "0"
        );
        drop(supervisor);
        assert!(!second.exists());

        // Reuse the isolated fixture to exercise a dead idle worker without
        // changing the watched build or sending an initialize from the client.
        let mut idle = Supervisor::open(watch, runtime).await.unwrap();
        idle.session = session();
        idle.worker.as_mut().unwrap().child.kill().await.unwrap();
        let ping = json!({"jsonrpc":"2.0","id":52,"method":"ping"});
        let mut notifications = Vec::new();
        idle.prepare(&ping, &mut notifications).await.unwrap();
        assert_eq!(notifications, format!("{LIST_CHANGED}\n").as_bytes());
        let worker = idle.worker.as_mut().unwrap();
        write_line(&mut worker.input, &ping.to_string())
            .await
            .unwrap();
        let reply: Value =
            serde_json::from_str(&worker.output.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], 52);
        assert!(reply.get("result").is_some());
        let healthy = worker.child.id().unwrap();
        fs::write(dir.join("reject-candidate"), b"").unwrap();
        File::options()
            .append(true)
            .open(&idle.watch)
            .unwrap()
            .write_all(b"rejected candidate")
            .unwrap();
        notifications.clear();
        idle.prepare(&ping, &mut notifications).await.unwrap();
        assert!(notifications.is_empty());
        assert!(idle.failed_stamp.is_some());
        let worker = idle.worker.as_mut().unwrap();
        assert_eq!(worker.child.id(), Some(healthy));
        write_line(&mut worker.input, &ping.to_string())
            .await
            .unwrap();
        let reply: Value =
            serde_json::from_str(&worker.output.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], 52);
        assert!(reply.get("result").is_some());
        idle.session
            .request(&json!({"id":"sent","method":"tools/call","params":{"name":"exec"}}));
        idle.session.active_transfers.insert("lost".into());
        let mut errors = Vec::new();
        idle.worker_lost(&mut errors).await.unwrap();
        let error: Value = serde_json::from_slice(&errors).unwrap();
        assert_eq!(error["id"], "sent");
        assert_eq!(error["error"]["code"], -32603);
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Verify")
        );
        assert!(idle.session.in_flight.is_empty());
        assert!(idle.session.active_transfers.is_empty());
        assert_eq!(idle.session.initialize, Some(initialize()));
    }

    #[test]
    fn alias_disconnect_requires_reconciliation_and_probe_validation_is_strict() {
        let mut session = Session::default();
        session
            .active_tunnels
            .insert("t1".into(), HashSet::from(["lab".to_owned()]));
        // Alias-based disconnect must not blindly drop tracked tunnels (alias may have been reused).
        session.request(&json!({
            "id": 10,
            "method": "tools/call",
            "params": { "name": "disconnect", "arguments": { "alias": "lab" } }
        }));
        session.response(&json!({
            "id": 10,
            "result": { "structuredContent": { "status": "ok", "disconnected": 1 }, "isError": false }
        }));
        assert!(session.active_tunnels.contains_key("t1"));
        assert!(session.uncertain_resources);
        assert!(session.needs_reconcile());

        // Malformed empty probe response cannot clear uncertainty.
        assert!(!valid_probe_snapshot(
            "transfer_status",
            &json!({"id": "__codex_hosts_reload_probe_transfer_status_1", "result": {}})
        ));
        assert!(valid_probe_snapshot(
            "transfer_status",
            &json!({"id": "__codex_hosts_reload_probe_transfer_status_1", "result": {"structuredContent": {"status": "ok", "transfers": []}, "isError": false}})
        ));
        // Client requests whose ID merely shares PROBE_PREFIX are never swallowed.
        assert!(!session.take_internal_probe(&json!({
            "id": "__codex_hosts_reload_probe_client",
            "result": {}
        })));
        let sent_id = session.next_probe_id("tunnel_list", None);
        assert!(session.take_internal_probe(&json!({
            "id": sent_id,
            "result": {}
        })));
        // A timed-out probe ID reused by a client request is remapped on the wire so
        // even a late probe response arriving BEFORE the client response is swallowed
        // and only the real client response reaches the client under its original ID.
        let timed_out_id = session.next_probe_id("transfer_status", None);
        let client_req = json!({
            "id": timed_out_id,
            "method": "tools/list",
            "params": {}
        });
        let remapped = session.remap_client_message(client_req).unwrap();
        let wire_id = remapped["id"].as_str().unwrap().to_owned();
        assert_ne!(wire_id, timed_out_id);
        assert!(
            json!(&wire_id).to_string().len() >= json!(&timed_out_id).to_string().len(),
            "remapped wire ID must be at least as long as original ID on the wire"
        );
        session.request(&remapped);
        // Late probe response arrives first -> swallowed!
        let late_probe = json!({"id": timed_out_id, "result": {"probe": true}});
        session.response(&late_probe);
        assert!(session.take_internal_probe(&late_probe));
        // Real client response arrives second -> NOT swallowed and restored to original ID!
        let mut client_resp = json!({"id": wire_id, "result": {"tools": []}});
        session.response(&client_resp);
        assert!(!session.take_internal_probe(&client_resp));
        assert!(session.restore_remapped_response(&mut client_resp));
        assert_eq!(client_resp["id"], json!(timed_out_id));
        assert!(!session.take_internal_probe(&json!({
            "id": 10,
            "result": {}
        })));

        // Concurrent tunnel_start during stop-all invalidates the blanket clear.
        let mut raced = Session::default();
        raced
            .active_tunnels
            .insert("a".into(), HashSet::from(["lab".to_owned()]));
        raced.request(&json!({
            "id": 1,
            "method": "tools/call",
            "params": { "name": "tunnel_stop", "arguments": {} }
        }));
        raced.request(&json!({
            "id": 2,
            "method": "tools/call",
            "params": { "name": "tunnel_start", "arguments": { "alias": "edge" } }
        }));
        raced.response(&json!({
            "id": 2,
            "result": { "structuredContent": { "status": "ok", "tunnel_id": "b" }, "isError": false }
        }));
        raced.response(&json!({
            "id": 1,
            "result": { "structuredContent": { "status": "ok", "stopped": 1 }, "isError": false }
        }));
        assert!(raced.active_tunnels.contains_key("b"));
        assert!(raced.uncertain_resources);

        // Worker-local state queries are answered by the live worker
        // before any pending hot reload replaces it.
        for tool_name in [
            "transfer_status",
            "transfer_cancel",
            "tunnel_list",
            "tunnel_stop",
        ] {
            assert!(reads_worker_local_state(&json!({
                "id": 99,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": {} }
            })));
        }
        assert!(!reads_worker_local_state(&json!({
            "id": 100,
            "method": "tools/call",
            "params": { "name": "list_hosts", "arguments": {} }
        })));
        assert!(!reads_worker_local_state(&json!({
            "id": 101,
            "method": "ping"
        })));
    }
}
