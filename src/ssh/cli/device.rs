//! Network-device calls lease one interactive terminal, including across MCP calls.
//! The terminal is out of the cache for the entire transaction. Dropping a
//! future, losing the prompt or stopping mid-page cannot publish a dirty CLI.
use serde::Serialize;
use std::time::{Duration, Instant};

use tokio::time::timeout;

use super::{
    CaptureBudget, ChannelMsg, ErrorKind, PAGER_PAUSE, Query, RemoteFailure, Shell, TerminalLine,
    append_limited, classify_error, device_prompt, open_shell, pager_prompt, query_error,
    read_query,
};
use crate::model::{HostProfile, Protocol};
use crate::ssh::{
    CliReconnect, CommandResult, MAX_CAPTURE_BYTES, OperationLimits, RemoteCommandResult,
    RemoteManyResult, RemoteResult, TOTAL_TIMEOUT_CODE, connect_chain, run_with_optional_timeout,
    session_pool,
};

use super::QUIET;
pub(super) const PAGER_STALL_TIMEOUT: Duration = Duration::from_secs(3);
const VERIFY: &str = "The attempted step may have taken effect. Verify independently with a read-only check. Do not replay.";
const FILTER_UNKNOWN: &str =
    "The log filter result is unknown. Do not infer zero matches or replay the query.";
const TRACE_WARNING: &str = "Trace shutdown and filter cleanup are unverified. Diagnostics may still be active. A client timeout does not stop device tracing. Check status independently and read-only. Do not replay or remove unrelated filters.";

/// A negative result requires a complete device response. Neither variant
/// makes a claim about the retention period or completeness of stored logs.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LogFilterResult {
    NoMatch,
    Unknown,
}

/// Describes protocol evidence, never a claim about persisted device state.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub(crate) struct Execution {
    pub(crate) execution_state: &'static str,
    pub(crate) may_have_applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) log_filter_result: Option<LogFilterResult>,
}

impl Execution {
    const fn new(execution_state: &'static str, may_have_applied: bool) -> Self {
        Self {
            execution_state,
            may_have_applied,
            log_filter_result: None,
        }
    }
    const CONFIRMED: Self = Self::new("confirmed", true);
    const UNKNOWN: Self = Self::new("possibly_executed", true);
    const REJECTED: Self = Self::new("rejected", false);
    const NOT_SENT: Self = Self::new("not_sent", false);
    const CANCELLED: Self = Self::new("cancelled", false);
}

fn trace_warning(request: Request<'_>) -> Option<&'static str> {
    let touches_trace = |line: &str| {
        let mut words = line.split_ascii_whitespace();
        words
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("debug") || v.eq_ignore_ascii_case("undebug"))
            && words.next().is_some_and(|v| v.eq_ignore_ascii_case("dp"))
    };
    match request {
        Request::Many(lines) if lines.iter().any(|line| touches_trace(line)) => Some(TRACE_WARNING),
        Request::Exec(line) if touches_trace(line) => Some(TRACE_WARNING),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StepFailure {
    pub(crate) step: usize,
    pub(crate) index: usize,
    pub(crate) error_code: &'static str,
    pub(crate) error_message: Box<str>,
    #[serde(flatten)]
    pub(crate) execution: Execution,
    pub(crate) action: &'static str,
}

impl StepFailure {
    pub(crate) fn first(rows: &[RemoteCommandResult]) -> Option<Self> {
        let row = rows
            .iter()
            .find(|r| matches!(r.status, "error" | "remote_error"))?;
        let execution = row.execution?;
        Some(Self {
            step: row.index + 1,
            index: row.index,
            error_code: row.error_code?,
            error_message: row.error_message.clone()?,
            execution,
            action: if execution.log_filter_result == Some(LogFilterResult::Unknown) {
                FILTER_UNKNOWN
            } else if execution.may_have_applied {
                VERIFY
            } else {
                "Stopped. Verify prior steps independently. Do not replay the batch."
            },
        })
    }
}

#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
pub(crate) enum Request<'a> {
    Probe,
    Exec(&'a str),
    Many(&'a [String]),
    Query(&'a Query),
}

fn can_retry_startup(
    request: Request<'_>,
    reused: bool,
    retried: bool,
    failure: &RemoteFailure,
    remaining: Option<Duration>,
) -> bool {
    matches!(request, Request::Query(_))
        && reused
        && !retried
        && matches!(
            failure.cli_reconnect.as_deref(),
            Some(CliReconnect::ShellClosedBeforeQuery)
        )
        && remaining != Some(Duration::ZERO)
}

pub(crate) fn validate(command: &str, stdin: Option<&str>) -> Result<(), RemoteFailure> {
    if stdin.is_some() {
        return Err(RemoteFailure::new(
            "STDIN_UNSUPPORTED",
            "A device terminal has no separate stdin channel.",
        ));
    }
    if command.is_empty()
        || command.len() > 1024
        || command.trim() != command
        || command.contains('?')
        || command.chars().any(char::is_control)
    {
        return Err(RemoteFailure::new(
            "INVALID_CLI_COMMAND",
            "Provide one complete device command per line (1–1024 bytes), without controls, surrounding whitespace or interactive help.",
        ));
    }
    Ok(())
}

pub(crate) async fn one(
    host: &HostProfile,
    hosts: &[HostProfile],
    request: Request<'_>,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    let batch = execute(host, hosts, request, limits).await?;
    Ok(single_result(batch))
}

fn single_result(mut batch: RemoteManyResult) -> RemoteResult {
    let item = batch.results.pop().expect("one device result");
    RemoteResult {
        status: item.status,
        trace_warning: batch.trace_warning.map(str::to_owned),
        log_filter_result: item.execution.and_then(|e| e.log_filter_result),
        alias: batch.alias,
        exit_code: item.exit_code.expect("single errors returned directly"),
        stdout: item.stdout,
        stderr: item.stderr,
        output_truncated: item.output_truncated,
        sudo_user: None,
        su_user: None,
        host_fingerprint: batch.host_fingerprint,
        host_key_algorithm: batch.host_key_algorithm,
        auth_key_fingerprint: batch.auth_key_fingerprint,
        verified_host_keys: batch.verified_host_keys,
    }
}

pub(crate) async fn execute(
    host: &HostProfile,
    hosts: &[HostProfile],
    request: Request<'_>,
    limits: OperationLimits,
) -> Result<RemoteManyResult, RemoteFailure> {
    if let Request::Many(lines) = request {
        crate::tool::validate_commands(lines)?;
        for line in lines {
            validate(line, None)?;
        }
    }
    run_with_optional_timeout(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The device operation timed out. Check device state before retrying.",
        async {
            let mut result = RemoteManyResult {
                status: "ok",
                alias: host.alias.clone(),
                failure: None,
                trace_warning: trace_warning(request),
                results: Vec::new(),
                host_fingerprint: None,
                host_key_algorithm: None,
                auth_key_fingerprint: None,
                verified_host_keys: Vec::new(),
            };
            let batch = match host.protocol {
                Protocol::Ssh => {
                    crate::telnet::device::disconnect(Some(host.id));
                    let mut retried = false;
                    let mut limits = limits;
                    loop {
                    // Keep nested vault-provider futures off the call stack,
                    // especially when several operations are joined.
                    let (sessions, keys, auth) =
                        Box::pin(connect_chain(host, hosts, limits)).await?;
                    let target = sessions.last().ok_or_else(|| {
                        RemoteFailure::new("INVALID_HOST_CHAIN", "The SSH chain is empty.")
                    })?;
                    result.host_fingerprint = keys
                        .last()
                        .map(|item| item.fingerprint.clone())
                        .or_else(|| host.host_fingerprint.clone());
                    result.host_key_algorithm = keys.last().map(|item| item.algorithm.clone());
                    result.auth_key_fingerprint = auth.last().cloned().flatten();
                    result.verified_host_keys = keys;
                    let mut slot = target.terminal.lock().await;
                    let started = Instant::now();
                    let run = async {
                        let (mut shell, reused) = bounded(limits, async {
                            if let Some(mut cached) = slot.take() {
                                if idle(&mut SshTerminal {
                                    shell: &mut cached,
                                    reused: true,
                                })
                                .await
                                {
                                    return Ok((cached, true));
                                }
                                let _ = timeout(Duration::from_secs(1), cached.close()).await;
                            }
                            open_shell(&target.handle, 2048)
                                .await
                                .map(|shell| (shell, false))
                        })
                        .await.map_err(|mut e| {
                            let transport = if sessions.reused_target { "reused" } else { "fresh" };
                            e.message = format!("{} (stage=terminal_startup, {transport} SSH connection, retried={retried}). No command sent.",e.message).into();
                            e
                        })?;
                        if let Request::Query(query) = request
                            && query.max_lines.is_some()
                        {
                            // Sampling may end without a prompt. Never retain this PTY.
                            let budget = CaptureBudget::new(
                                limits.output_bytes.unwrap_or(MAX_CAPTURE_BYTES),
                            );
                            let item = bounded(
                                limits,
                                read_query(
                                    &mut shell.reader,
                                    &shell.writer,
                                    &shell.prompt,
                                    query,
                                    &budget,
                                ),
                            )
                            .await;
                            let _ = timeout(Duration::from_secs(1), shell.close()).await;
                            return Ok(Batch {
                                results: vec![completed(0, item?)],
                                reusable: false,
                            });
                        }
                        let prompt = shell.prompt.clone();
                        let mut terminal = SshTerminal {
                            shell: &mut shell,
                            reused,
                        };
                        let batch = transact(&mut terminal, &prompt, request, limits).await?;
                        if batch.reusable {
                            *slot = Some(shell);
                        } else {
                            let _ = timeout(Duration::from_secs(1), shell.close()).await;
                        }
                        Ok(batch)
                    }
                    .await;
                    if run.is_err() || target.handle.is_closed() {
                        session_pool().remove(target);
                        let remaining = limits.command_timeout.map(|t| t.saturating_sub(started.elapsed()));
                        if let Err(error) = &run
                            && can_retry_startup(request, sessions.reused_target, retried, error, remaining) {
                            // Same approved call, same chain and fingerprint checks. The
                            // failed lease and terminal lock drop before reconnecting.
                            limits.command_timeout = remaining;
                            retried = true;
                            continue;
                        }
                        session_pool().block_reconnect(limits.batch_scope, &target.key);
                    }
                    break run?;
                    }
                }
                Protocol::Telnet => {
                    Box::pin(crate::telnet::device::execute(host, request, limits)).await?
                }
            };
            result.results = batch.results;
            result.failure = StepFailure::first(&result.results);
            if result.results.iter().any(|item| item.status == "error") {
                result.status = "completed_with_errors";
            } else if result.results.iter().any(|item| item.status != "ok") {
                result.status = "completed_with_remote_errors";
            }
            Ok(result)
        },
    )
    .await.map_err(|mut e| {
        if let Some(warning) = trace_warning(request) {
            e.message = format!("{} {warning}", e.message).into();
        }
        e
    })
}

pub(crate) async fn bounded<T>(
    limits: OperationLimits,
    future: impl Future<Output = Result<T, RemoteFailure>>,
) -> Result<T, RemoteFailure> {
    run_with_optional_timeout(
        limits.command_timeout,
        "COMMAND_TIMEOUT",
        "Device CLI timed out. The terminal was discarded. Verify state before retrying.",
        future,
    )
    .await
}

// Per-command counters only. Never carry a command, a prompt or device text
// across the error boundary. Bytes are counted before capture truncation.
#[derive(Default)]
pub(crate) struct ReadProgress {
    stage: &'static str,
    received: usize,
    output_lines: usize,
    pages: usize,
    echoed: bool,
    clipped: bool,
    complete: bool,
}

impl ReadProgress {
    // Only a clean EOF after a fully delimited, echoed response can replace the
    // quiet wait. An exit status, abrupt close or partial prompt cannot.
    fn end(
        &self,
        event: Option<ChannelMsg>,
        reused: bool,
    ) -> Result<Option<Vec<u8>>, RemoteFailure> {
        if self.complete && matches!(event, Some(ChannelMsg::Eof)) {
            Ok(None)
        } else {
            Err(self.incomplete(event, reused))
        }
    }

    fn incomplete(&self, event: Option<ChannelMsg>, reused: bool) -> RemoteFailure {
        // Report the first terminating event. In particular ExitStatus is not
        // proof of EOF, and even a zero status cannot replace a stable prompt.
        let event = match event {
            Some(ChannelMsg::Eof) => "SSH EOF".to_owned(),
            Some(ChannelMsg::Close) => "SSH close".to_owned(),
            None => "end of SSH channel".to_owned(),
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                format!("SSH exit status {exit_status}")
            }
            Some(ChannelMsg::ExitSignal { .. }) => "SSH exit signal".to_owned(),
            Some(_) => "unexpected SSH channel event".to_owned(),
        };
        let pty = if reused { "reused" } else { "fresh" };
        RemoteFailure::new(
            "CLI_INCOMPLETE",
            format!(
                "Device response incomplete ({event}, {pty} PTY, stage={}, echo={}, received {} terminal bytes, {} complete output lines, advanced {} pages, clipped={}). Do not replay.",
                self.stage, self.echoed, self.received, self.output_lines, self.pages, self.clipped,
            ),
        )
    }
}

pub(crate) trait Terminal {
    async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure>;
    async fn read_response(&mut self, _: &ReadProgress) -> Result<Option<Vec<u8>>, RemoteFailure> {
        self.read().await.map(Some)
    }
    async fn write(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure>;
    fn ending(&self) -> &'static str;
}

struct SshTerminal<'a> {
    shell: &'a mut Shell,
    reused: bool,
}

impl Terminal for SshTerminal<'_> {
    async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
        self.read_response(&ReadProgress::default())
            .await?
            .ok_or_else(mismatch)
    }

    async fn read_response(
        &mut self,
        progress: &ReadProgress,
    ) -> Result<Option<Vec<u8>>, RemoteFailure> {
        loop {
            match self.shell.reader.wait().await {
                Some(ChannelMsg::Data { data }) => return Ok(Some(data.to_vec())),
                Some(ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. }) => {}
                Some(ChannelMsg::ExtendedData { .. } | ChannelMsg::Failure) => {
                    return Err(RemoteFailure::new(
                        "CLI_REJECTED",
                        "The device reported a CLI diagnostic.",
                    ));
                }
                event => return progress.end(event, self.reused),
            }
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure> {
        self.shell
            .writer
            .data(bytes)
            .await
            .map_err(|error| RemoteFailure::new("CLI_WRITE_FAILED", error.to_string()))
    }

    fn ending(&self) -> &'static str {
        "\r"
    }
}

// Inspect already queued input without typing a newline into a possible
// confirmation. An idle logout or an unsolicited dialogue invalidates reuse.
pub(crate) async fn idle(io: &mut impl Terminal) -> bool {
    timeout(Duration::from_millis(5), io.read()).await.is_err()
}

pub(crate) struct Batch {
    pub(crate) results: Vec<RemoteCommandResult>,
    pub(crate) reusable: bool,
}

fn completed_with_execution(
    index: usize,
    item: CommandResult,
    rejection: Option<ErrorKind>,
) -> RemoteCommandResult {
    let rejected = item.exit_code != 0;
    let execution = if rejected {
        match rejection {
            Some(ErrorKind::Runtime) => Execution::UNKNOWN,
            _ => Execution::REJECTED,
        }
    } else {
        Execution::CONFIRMED
    };
    RemoteCommandResult {
        index,
        execution: Some(execution),
        status: if item.exit_code == 0 {
            "ok"
        } else {
            "remote_error"
        },
        exit_code: Some(item.exit_code),
        stdout: item.stdout,
        stderr: item.stderr,
        output_truncated: item.output_truncated,
        error_code: rejected.then_some("CLI_REJECTED"),
        error_message: rejected
            .then(|| "The device returned a command error. No later lines were sent.".into()),
    }
}

fn completed(index: usize, item: CommandResult) -> RemoteCommandResult {
    completed_with_execution(index, item, None)
}

pub(crate) async fn transact(
    io: &mut impl Terminal,
    initial: &str,
    request: Request<'_>,
    limits: OperationLimits,
) -> Result<Batch, RemoteFailure> {
    transact_with_first_timeout(io, initial, request, limits, limits.command_timeout).await
}

pub(crate) async fn transact_with_first_timeout(
    io: &mut impl Terminal,
    initial: &str,
    request: Request<'_>,
    limits: OperationLimits,
    first_step_timeout: Option<Duration>,
) -> Result<Batch, RemoteFailure> {
    let budget = CaptureBudget::new(limits.output_bytes.unwrap_or(MAX_CAPTURE_BYTES));
    let mut batch = Batch {
        results: Vec::new(),
        reusable: true,
    };
    let commands = match request {
        Request::Probe => {
            let mut stdout = Vec::new();
            let output_truncated = append_limited(&mut stdout, initial.as_bytes(), &budget);
            batch.results.push(completed(
                0,
                CommandResult {
                    exit_code: 0,
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::new(),
                    output_truncated,
                },
            ));
            return Ok(batch);
        }
        Request::Many(lines) => lines.iter().map(String::as_str).collect(),
        Request::Exec(line) => vec![line],
        Request::Query(query) => vec![query.command()],
    };
    let mut prompt = initial.to_owned();
    let mut closed = false;
    for (index, command) in commands.iter().enumerate() {
        if !batch.reusable {
            batch.results.push(RemoteCommandResult {
                index,
                execution: Some(Execution::CANCELLED),
                status: "cancelled",
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                output_truncated: false,
                error_code: Some("COMMAND_CANCELLED"),
                error_message: Some(
                    "A previous device command failed. This line was not sent.".into(),
                ),
            });
            continue;
        }
        // Only classifies an existing device command. This never creates or
        // authorizes a pipe in the restricted SSH query path.
        let date_filter = !matches!(request, Request::Query(_)) && date_log_filter(command);
        let mut attempted = false;
        let step_limits = if index == 0 {
            OperationLimits {
                command_timeout: first_step_timeout,
                ..limits
            }
        } else {
            limits
        };
        let outcome = bounded(step_limits, async {
            if closed || (index > 0 && !idle(io).await) {
                return Err(RemoteFailure::new(
                    "CLI_NOT_SENT",
                    "The previous response ended the terminal or more input arrived between steps. This line was not sent.",
                ));
            }
            attempted = true;
            let (item, rejection, next, ended) =
                exchange(io, initial, &prompt, command, &budget, date_filter).await?;
            closed = ended;
            if item.exit_code == 0 && index + 1 == commands.len() && next != initial {
                return Err(RemoteFailure::new(
                    "CLI_VIEW_NOT_RESTORED",
                    "The command changed the CLI view. The terminal was closed. Include the explicit return to the login prompt in exec_many. Do not replay changes.",
                ));
            }
            prompt = next;
            Ok((item, rejection))
        }).await;
        let outcome = outcome.map_err(|mut error| {
            if attempted && !matches!(request, Request::Query(_)) {
                let advice = if date_filter { FILTER_UNKNOWN } else { VERIFY };
                error.message = format!(
                    "{} {advice}",
                    error.message.trim_end_matches(" Do not replay.")
                )
                .into();
            }
            error
        });
        let mut item = match outcome {
            Ok((item, rejection)) => completed_with_execution(index, item, rejection),
            Err(error) if matches!(request, Request::Many(_)) => RemoteCommandResult {
                index,
                execution: Some(if attempted {
                    Execution::UNKNOWN
                } else {
                    Execution::NOT_SENT
                }),
                status: "error",
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                output_truncated: false,
                error_code: Some(error.code),
                error_message: Some(error.message),
            },
            Err(error) => return Err(error),
        };
        if date_filter
            && attempted
            && let Some(execution) = &mut item.execution
        {
            execution.log_filter_result = if item.status != "ok" || item.output_truncated {
                Some(LogFilterResult::Unknown)
            } else if item.stdout.is_empty() {
                // Only exchange can accept an empty body, before output budgeting.
                Some(LogFilterResult::NoMatch)
            } else {
                None
            };
        }
        batch.reusable = item.status == "ok";
        batch.results.push(item);
    }
    batch.reusable &= !closed;
    Ok(batch)
}

// Huawei HA prefixes must remain identical throughout an operation.
pub(super) fn without_role(prompt: &str) -> &str {
    ["HRP_M", "HRP_S", "HRP_A", "HRP_B"]
        .iter()
        .find_map(|prefix| prompt.strip_prefix(prefix))
        .unwrap_or(prompt)
}

// Keep configuration prompts out of the login parser. Only a view belonging
// to this device is a candidate after an explicit command has been sent.
fn same_device<'a>(initial: &str, line: &'a [u8]) -> Option<&'a str> {
    let text = std::str::from_utf8(line).ok()?.trim();
    if text == initial {
        return Some(text);
    }
    if let Some(prefix) = initial.strip_suffix(" >")
        && prefix.starts_with('[')
        && prefix.ends_with(']')
        && let Some(rest) = text.strip_prefix(prefix)
        && rest.starts_with(" /")
        && rest.ends_with('>')
    {
        return Some(text);
    }
    let body = without_role(initial);
    if let Some(name) = body.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        let role = &initial[..initial.len() - body.len()];
        let view = text
            .strip_prefix(role)?
            .strip_prefix('[')?
            .strip_suffix(']')?;
        let suffix = view.trim_start_matches(['~', '*']).strip_prefix(name)?;
        if suffix.is_empty() || suffix.starts_with('-') {
            return Some(text);
        }
    } else {
        let name = initial.strip_suffix(['#', '>'])?;
        let suffix = text.strip_prefix(name)?;
        if matches!(suffix, "#" | ">") || (suffix.starts_with("(config") && suffix.ends_with(")#"))
        {
            return Some(text);
        }
    }
    None
}

/// Unambiguous configuration-view markers that should never be accepted as
/// banner prose or ordinary output: Junos `[edit ...]`, Huawei/H3C dirty
/// views `[~Host]` / `[*Host]`, and Cisco/DCN/Ruijie `Host(config...)#`.
pub(super) fn is_unambiguous_config_view_prompt(text: &str) -> bool {
    let body = without_role(text);
    if let Some(inner) = body.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner == "edit" || inner.starts_with("edit ") {
            return true;
        }
        if let Some(host) = inner.strip_prefix(['~', '*']) {
            return host.bytes().any(|b| b.is_ascii_alphanumeric())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-:@/".contains(&b));
        }
        return false;
    }
    if let Some(before_end) = text.strip_suffix(")#")
        && let Some((host, mode)) = before_end.split_once('(')
    {
        return mode.to_ascii_lowercase().starts_with("config")
            && host.bytes().any(|b| b.is_ascii_alphanumeric())
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:@/".contains(&b));
    }
    false
}

/// True for configuration-view prompts at rest, including clean Huawei/H3C
/// `[Host]` system views and generic `Host(mode)#` prompts.
pub(super) fn is_config_view_prompt(text: &str) -> bool {
    if is_unambiguous_config_view_prompt(text) {
        return true;
    }
    let body = without_role(text);
    if let Some(inner) = body.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.bytes().any(|b| b.is_ascii_alphanumeric())
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:@/".contains(&b));
    }
    if let Some(before_end) = text.strip_suffix(")#")
        && let Some((host, mode)) = before_end.split_once('(')
    {
        return !mode.is_empty()
            && host.bytes().any(|b| b.is_ascii_alphanumeric())
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:@/".contains(&b));
    }
    false
}

pub(super) fn needs_reply(line: &[u8]) -> bool {
    needs_reply_line(line, true, true)
}

pub(super) fn needs_reply_completed(line: &[u8]) -> bool {
    needs_reply_line(line, false, true)
}

fn needs_reply_line(
    line: &[u8],
    allow_bare_credential: bool,
    include_credential_labels: bool,
) -> bool {
    if pager_prompt(line) {
        return false;
    }
    let lower = String::from_utf8_lossy(line.trim_ascii()).to_ascii_lowercase();
    let value = lower.trim_end_matches([' ', ':', '?']);
    let plain = value.trim_end_matches(['.', '!']);
    let without_default_choice = value
        .rsplit_once('[')
        .filter(|(_, tail)| {
            tail.ends_with(']')
                && matches!(
                    &tail[..tail.len() - 1],
                    "y" | "n" | "yes" | "no" | "a" | "c"
                )
        })
        .map(|(head, _)| head.trim_end_matches([' ', ':', '?']))
        .unwrap_or(value);
    [
        "[y/n]",
        "[yes/no]",
        "(y/n)",
        "(yes/no)",
        "[confirm]",
        "[y/n/c]",
        "[y/n/a]",
    ]
    .iter()
    .any(|suffix| value.ends_with(suffix) || without_default_choice.ends_with(suffix))
        || (include_credential_labels
            && ["password", "passcode", "username", "login"]
                .iter()
                .any(|word| {
                    (allow_bare_credential && value == *word)
                        || (lower.ends_with([':', '?'])
                            && value.strip_suffix(word).is_some_and(|prefix| {
                                prefix.is_empty()
                                    || !prefix.ends_with(|c: char| c.is_ascii_alphanumeric())
                            }))
                }))
        || value.contains("[y/n](")
        || value.contains("[yes/no](")
        || plain.ends_with("press enter to continue")
        || plain.ends_with("press any key to continue")
}

/// Whether a settled line looks like a generic credential challenge ending
/// with `:` or `?` (such as `Passcode:`, `Enter Password:`, `Username:`,
/// `Login:`), using a word boundary before the keyword.
pub(crate) fn is_credential_challenge_line(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    if !lower.ends_with([':', '?']) {
        return false;
    }
    let stem = lower.trim_end_matches([' ', ':', '?']);
    ["password", "passcode", "username", "login"]
        .iter()
        .any(|word| {
            stem.strip_suffix(word).is_some_and(|prefix| {
                prefix.is_empty() || !prefix.ends_with(|c: char| c.is_ascii_alphanumeric())
            })
        })
}

pub(super) fn check_startup(line: &[u8]) -> Result<(), RemoteFailure> {
    check_startup_line(line, true, false, true)
}

pub(super) fn check_startup_completed(line: &[u8]) -> Result<(), RemoteFailure> {
    check_startup_line(line, false, true, true)
}

pub(super) fn check_startup_telnet(line: &[u8]) -> Result<(), RemoteFailure> {
    check_startup_line(line, false, false, false)
}

pub(super) fn check_startup_completed_telnet(line: &[u8]) -> Result<(), RemoteFailure> {
    check_startup_line(line, false, true, false)
}

fn check_startup_line(
    line: &[u8],
    allow_bare_credential: bool,
    only_unambiguous_config: bool,
    include_credential_labels: bool,
) -> Result<(), RemoteFailure> {
    if std::str::from_utf8(line.trim_ascii()).is_ok_and(is_unsolicited_notification) {
        return Ok(());
    }
    if needs_reply_line(line, allow_bare_credential, include_credential_labels) {
        return Err(interaction());
    }
    let is_config = if only_unambiguous_config {
        is_unambiguous_config_view_prompt
    } else {
        is_config_view_prompt
    };
    if std::str::from_utf8(line.trim_ascii()).is_ok_and(is_config) {
        return Err(RemoteFailure::new(
            "CLI_PROMPT_MISMATCH",
            "The login prompt is already in a configuration view.",
        ));
    }
    Ok(())
}

pub(crate) struct LoginWatcher {
    startup: super::Startup,
    line: TerminalLine,
}

impl LoginWatcher {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self {
            startup: super::Startup::default(),
            line: TerminalLine::new(2048),
        }
    }

    pub(crate) fn for_telnet() -> Self {
        Self {
            startup: super::Startup::for_telnet(),
            line: TerminalLine::new(2048),
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> Result<bool, RemoteFailure> {
        self.startup.push(&mut self.line, data)?;
        Ok(self.startup.settling(&self.line))
    }

    pub(crate) fn finish(self) -> Result<String, RemoteFailure> {
        self.startup.finish(&self.line)
    }
}

#[cfg(test)]
pub(crate) fn login_prompt(bytes: &[u8]) -> Result<Option<String>, RemoteFailure> {
    let mut watcher = LoginWatcher::new();
    watcher.push(bytes)?;
    check_startup(&watcher.line.bytes)?;
    Ok(watcher.startup.prompt.filter(|_| watcher.line.settled()))
}

fn interaction() -> RemoteFailure {
    RemoteFailure::new(
        "CLI_INTERACTION_REQUIRED",
        "The terminal requested confirmation or credentials. No response was sent.",
    )
}

fn mismatch() -> RemoteFailure {
    RemoteFailure::new(
        "CLI_PROMPT_MISMATCH",
        "The device did not return the expected CLI view. No further lines were sent.",
    )
}

fn check_transition(
    initial: &str,
    previous: &str,
    next: &str,
    command: &str,
) -> Result<(), RemoteFailure> {
    let words: Vec<String> = command
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    let tokens: Vec<&str> = words.iter().map(String::as_str).collect();
    let valid = match tokens.as_slice() {
        ["en"] | ["enable"] => {
            previous.ends_with('>') && next.ends_with('#') && !next.ends_with(")#")
        }
        ["disable"] => previous.ends_with('#') && next.ends_with('>'),
        ["sys"] | ["system-view"] | ["system-view", "immediately"] | ["system-view", "share"] => {
            previous == initial && without_role(next).starts_with('[') && next.ends_with(']')
        }
        ["configure", "terminal" | "term"]
        | ["config", "t" | "term" | "terminal"]
        | ["conf", "t" | "term" | "terminal"]
        | ["conf"]
        | ["config"] => next.contains("(config"),
        ["configure"] | ["configure", "exclusive" | "private"] => {
            next.contains("(config")
                || (previous.ends_with('>')
                    && previous.contains('@')
                    && next.ends_with('#')
                    && !next.ends_with(")#"))
        }
        ["end"] => next.ends_with('#') && !next.ends_with(")#"),
        ["return"] => next == initial,
        ["quit"] | ["exit"] => previous != next,
        _ if previous == next => true,
        _ => {
            (without_role(previous).starts_with('[')
                && previous.ends_with(']')
                && without_role(next).starts_with('[')
                && next.ends_with(']'))
                || (previous.ends_with(")#") && next.ends_with(")#"))
                || (tokens
                    .first()
                    .is_some_and(|w| w.starts_with('/') || *w == "..")
                    && initial.ends_with("] >")
                    && previous.ends_with('>')
                    && next.ends_with('>'))
        }
    };
    if valid { Ok(()) } else { Err(mismatch()) }
}

// Only recognize framed syslog records, never arbitrary '%' diagnostics.
// Preserve actual log rows when the operator explicitly asks for logs.
pub(crate) fn is_unsolicited_notification(line: &str) -> bool {
    fn tag(s: &str) -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    }
    fn timestamp(s: &str) -> bool {
        s.len() == 19
            && s.bytes().zip(b"0000-00-00 00:00:00").all(|(b, mask)| {
                if *mask == b'0' {
                    b.is_ascii_digit()
                } else {
                    b == *mask
                }
            })
    }
    fn trap(field: &str) -> bool {
        // Huawei (`%%01...`) and H3C Comware (`%%10...`) structured trap/syslog prefixes.
        let rest = field
            .strip_prefix("%%01")
            .or_else(|| field.strip_prefix("%%10"));
        let Some(rest) = rest else {
            return false;
        };
        let Some((module, tail)) = rest.split_once('/') else {
            return false;
        };
        let Some((severity, event)) = tail.split_once('/') else {
            return false;
        };
        let Some((mnemonic, _)) = event.split_once(':') else {
            return false;
        };
        tag(module)
            && matches!(severity.as_bytes(), [b'0'..=b'7'])
            && !mnemonic.is_empty()
            && mnemonic
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
    }
    let line = line.trim();
    if let Some(stamp) = line.get(..19)
        && timestamp(stamp)
        && let Some(rest) = line[19..].strip_prefix(',')
    {
        let Some((header, _)) = rest.trim_start().split_once(':') else {
            return false;
        };
        let Some((kind, source)) = header.split_once(' ') else {
            return false;
        };
        let Some((level, module)) = source.trim_start().split_once('@') else {
            return false;
        };
        return !kind.is_empty()
            && kind.bytes().all(|b| b.is_ascii_alphabetic())
            && !level.is_empty()
            && level.bytes().all(|b| b.is_ascii_uppercase())
            && !module.is_empty()
            && module
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    }
    // A timestamp may itself start with '%' and a log body can contain
    // arbitrary percent signs. Only inspect the tag at a field boundary.
    fn syslog(field: &str) -> bool {
        let Some((header, _)) = field.strip_prefix('%').and_then(|s| s.split_once(':')) else {
            return false;
        };
        let mut fields = header.splitn(3, '-');
        fields.next().is_some_and(tag)
            && fields
                .next()
                .is_some_and(|s| matches!(s.as_bytes(), [b'0'..=b'7']))
            && fields.next().is_some_and(tag)
    }
    if syslog(line) || trap(line) {
        return true;
    }
    let first = line.trim_start_matches(['*', '%', '.']);
    let month = first.split_ascii_whitespace().next().unwrap_or_default();
    let dated = matches!(
        month,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    ) && first.split_ascii_whitespace().any(|part| {
        part.as_bytes().get(..8).is_some_and(|time| {
            time.iter().enumerate().all(|(i, b)| {
                if matches!(i, 2 | 5) {
                    *b == b':'
                } else {
                    b.is_ascii_digit()
                }
            })
        })
    });
    (dated || first.get(..19).is_some_and(timestamp))
        && first
            .split_ascii_whitespace()
            .any(|field| syslog(field) || trap(field))
}

// Explicit, literal dates only. No regex, quoted expressions, ranges,
// arbitrary log arguments, or additional pipeline stages.
fn date_log_filter(command: &str) -> bool {
    if !command.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return false;
    }
    let Some((source, filter)) = command.split_once('|') else {
        return false;
    };
    let mut source = source.split_ascii_whitespace();
    if !source
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("show"))
        || !source
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("log") || s.eq_ignore_ascii_case("logging"))
        || source.next().is_some_and(|s| {
            !["event", "traffic", "debug"]
                .iter()
                .any(|kind| s.eq_ignore_ascii_case(kind))
        })
        || source.next().is_some()
    {
        return false;
    }
    let mut filter = filter.split_ascii_whitespace();
    if !filter
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("include"))
    {
        return false;
    }
    let Some(date) = filter.next() else {
        return false;
    };
    if filter.next().is_some()
        || date.len() != 10
        || !date.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 4 | 7) {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return false;
    }
    // All three slices are bounded ASCII decimal strings.
    let (Ok(year), Ok(month), Ok(day)) = (
        date[..4].parse::<u16>(),
        date[5..7].parse::<u8>(),
        date[8..].parse::<u8>(),
    ) else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return false,
    };
    year != 0 && (1..=last).contains(&day)
}

// Compare bytes, including across physical line breaks inside a UTF-8 sequence.
// Only a run of ASCII spaces at a wrap boundary may be elided.
pub(super) fn advance_echo(
    raw: &[u8],
    previous: &str,
    command: &str,
    clipped: bool,
    matched: &mut usize,
) -> bool {
    if clipped {
        return false;
    }
    let mut remaining = &command.as_bytes()[*matched..];
    let mut part = raw;
    if *matched == 0 {
        part = part.trim_ascii_start();
        if let Some(tail) = part.strip_prefix(previous.as_bytes()) {
            part = tail.trim_ascii_start();
        }
    } else if !remaining.starts_with(part) {
        let leading = |bytes: &[u8]| bytes.iter().take_while(|&&b| b == b' ').count();
        let omitted = leading(remaining).saturating_sub(leading(part));
        remaining = &remaining[omitted..];
    }
    if part.is_empty() {
        return false;
    }
    if part.trim_ascii_end() == remaining {
        *matched = command.len();
    } else if remaining.starts_with(part) {
        *matched = command.len() - (remaining.len() - part.len());
    } else {
        return false;
    }
    true
}

async fn exchange(
    io: &mut impl Terminal,
    initial: &str,
    previous: &str,
    command: &str,
    budget: &CaptureBudget,
    date_filter: bool,
) -> Result<(CommandResult, Option<ErrorKind>, String, bool), RemoteFailure> {
    io.write(format!("{command}{}", io.ending()).as_bytes())
        .await?;
    let mut terminal = TerminalLine::new(budget.remaining().clamp(2048, MAX_CAPTURE_BYTES));
    let mut stdout = Vec::new();
    let mut progress = ReadProgress::default();
    let mut clipped = false;
    let mut rejection: Option<ErrorKind> = None;
    let mut awaiting_page = false;
    let mut page_deadline: Option<tokio::time::Instant> = None;
    let mut missing_echo_at: Option<tokio::time::Instant> = None;
    let mut interaction_at: Option<tokio::time::Instant> = None;
    let mut interaction_fragment: Option<Vec<u8>> = None;
    let mut finished_prompt: Option<String> = None;
    let mut ended = false;
    let mut stale_prompt = false;
    let mut notification_seen = false;
    let mut ambiguous_empty = false;
    let mut before_echo = 0;
    let mut echo_matched = 0usize;
    let source = command.split_once('|').map_or(command, |(s, _)| s);
    let mut words = source.split_ascii_whitespace();
    let query = matches!(
        words.next().map(str::to_ascii_lowercase).as_deref(),
        Some("show" | "display")
    );
    let logs = super::is_log_query(command);
    let next = loop {
        let active = terminal.bytes.trim_ascii();
        let active_prompt = if terminal.clipped || active.is_empty() {
            None
        } else {
            same_device(initial, active)
        };
        if let (Some(prev), Some(curr)) = (finished_prompt.as_deref(), active_prompt)
            && prev != curr
        {
            return Err(mismatch());
        }
        let prompt = if active.is_empty() {
            finished_prompt.as_deref()
        } else {
            active_prompt
        };
        let pager = terminal.settled() && pager_prompt(active);
        let interaction_pending = !terminal.clipped && needs_reply(active);
        let foreign = !terminal.clipped
            && (device_prompt(active).is_some()
                || std::str::from_utf8(active).is_ok_and(is_config_view_prompt));
        progress.stage = if prompt.is_some() {
            "prompt_settling"
        } else if interaction_pending {
            "interaction_pending"
        } else if pager {
            "pager_pending"
        } else if foreign {
            "unexpected_prompt"
        } else if awaiting_page {
            "after_page_advance"
        } else if progress.received == 0 {
            "before_first_byte"
        } else if progress.echoed && progress.output_lines == 0 && active.is_empty() {
            "after_echo"
        } else {
            "reading_output"
        };
        progress.clipped = clipped || terminal.clipped;
        let delimited = (active.is_empty() && finished_prompt.is_some())
            || (!active.is_empty() && terminal.bytes.last().is_some_and(u8::is_ascii_whitespace));
        progress.complete = prompt.is_some()
            && progress.echoed
            && !progress.clipped
            && !awaiting_page
            && !notification_seen
            && delimited
            && terminal.settled();
        let settle = if prompt == Some(previous) && progress.echoed && progress.output_lines == 0 {
            // A redraw following just the echo is weak evidence. In particular,
            // don't let an early empty redraw hide delayed status rows.
            Duration::from_millis(400)
        } else {
            QUIET
        };
        if progress.echoed {
            missing_echo_at = None;
        } else if prompt.is_some() {
            missing_echo_at
                .get_or_insert_with(|| tokio::time::Instant::now() + super::MISSING_ECHO_TIMEOUT);
        }
        if interaction_pending {
            if interaction_fragment.as_deref() != Some(active) {
                interaction_fragment = Some(active.to_vec());
                interaction_at = Some(tokio::time::Instant::now() + QUIET);
            }
        } else {
            interaction_fragment = None;
            interaction_at = None;
        }
        #[derive(Clone, Copy)]
        enum ExchangeDeadline {
            Interaction,
            Pager,
            Prompt,
            Foreign,
            MissingEcho,
            PageStall,
        }
        let now = tokio::time::Instant::now();
        let next_deadline = [
            interaction_at.map(|at| (at, ExchangeDeadline::Interaction)),
            pager.then_some((now + PAGER_PAUSE, ExchangeDeadline::Pager)),
            prompt.map(|_| (now + settle, ExchangeDeadline::Prompt)),
            foreign.then_some((now + settle, ExchangeDeadline::Foreign)),
            missing_echo_at.map(|at| (at, ExchangeDeadline::MissingEcho)),
            page_deadline
                .filter(|_| prompt.is_none())
                .map(|at| (at, ExchangeDeadline::PageStall)),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(at, _)| *at);
        let data = if let Some((at, kind)) = next_deadline {
            let waited = if tokio::time::Instant::now() >= at {
                None
            } else {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(at) => None,
                    res = io.read_response(&progress) => Some(res),
                }
            };
            match waited {
                Some(res) => res?,
                None => match kind {
                    ExchangeDeadline::Interaction => return Err(interaction()),
                    ExchangeDeadline::Pager => {
                        if !progress.echoed || finished_prompt.is_some() {
                            return Err(mismatch());
                        }
                        super::check_page_progress(progress.pages, awaiting_page)?;
                        io.write(b" ").await?;
                        progress.pages += 1;
                        awaiting_page = true;
                        page_deadline = Some(tokio::time::Instant::now() + PAGER_STALL_TIMEOUT);
                        terminal.clear();
                        continue;
                    }
                    ExchangeDeadline::MissingEcho => {
                        return Err(RemoteFailure::new(
                            "CLI_ECHO_MISSING",
                            "The terminal returned to its prompt without echoing the CLI command.",
                        ));
                    }
                    ExchangeDeadline::PageStall => {
                        return Err(RemoteFailure::new(
                            "CLI_PAGER_STALLED",
                            "The device pager stopped making progress.",
                        ));
                    }
                    ExchangeDeadline::Prompt | ExchangeDeadline::Foreign => {
                        if !terminal.settled() {
                            return Err(mismatch());
                        }
                        if !progress.echoed
                            && echo_matched == 0
                            && prompt == Some(previous)
                            && !stale_prompt
                        {
                            // A delayed redraw can precede the next echo. Never let it
                            // acknowledge this step, even after the normal quiet wait.
                            // `missing_echo_at` stays armed so silence fails promptly.
                            stale_prompt = true;
                            terminal.clear();
                            finished_prompt = None;
                            continue;
                        }
                        break prompt.ok_or_else(mismatch)?.to_owned();
                    }
                },
            }
        } else {
            io.read_response(&progress).await?
        };
        let Some(data) = data else {
            ended = true;
            break prompt.ok_or_else(mismatch)?.to_owned();
        };
        progress.received = progress.received.saturating_add(data.len());
        for byte in data {
            // A terminal rewrite can erase a row before it is counted. Never
            // report a negative match on that evidence, even after a prompt.
            let complete_line = terminal.feed(byte);
            if date_filter {
                ambiguous_empty |= terminal.clipped || terminal.overwritten;
            }
            if !complete_line {
                continue;
            }
            let line = terminal.bytes.trim_ascii();
            if !line.is_empty() {
                let text = String::from_utf8_lossy(line);
                if echo_matched > 0 && !progress.echoed {
                    if advance_echo(
                        &terminal.bytes,
                        previous,
                        command,
                        terminal.clipped,
                        &mut echo_matched,
                    ) {
                        if echo_matched == command.len() {
                            finished_prompt = None;
                            progress.echoed = true;
                        }
                    } else {
                        return Err(RemoteFailure::new(
                            "CLI_ECHO_MISSING",
                            "Unexpected terminal output before the command echo.",
                        ));
                    }
                } else if !terminal.clipped
                    && let Some(candidate) = same_device(initial, line)
                {
                    if !progress.echoed && candidate != previous {
                        return Err(RemoteFailure::new(
                            "CLI_ECHO_MISSING",
                            "Unexpected view before command echo.",
                        ));
                    }
                    if progress.echoed
                        && finished_prompt
                            .as_deref()
                            .is_some_and(|prev| prev != candidate)
                    {
                        return Err(mismatch());
                    }
                    ambiguous_empty |= !progress.echoed || finished_prompt.is_some();
                    awaiting_page = false;
                    page_deadline = None;
                    finished_prompt = Some(candidate.to_owned());
                } else {
                    let is_notification = !terminal.clipped
                        && is_unsolicited_notification(&text)
                        && (!logs || !progress.echoed || finished_prompt.is_some());
                    if !progress.echoed
                        && !is_notification
                        && advance_echo(
                            &terminal.bytes,
                            previous,
                            command,
                            terminal.clipped,
                            &mut echo_matched,
                        )
                    {
                        if echo_matched == command.len() {
                            finished_prompt = None;
                            progress.echoed = true;
                        }
                    } else if is_notification {
                        if !progress.echoed {
                            before_echo += 1;
                            if before_echo > 16 {
                                return Err(RemoteFailure::new(
                                    "CLI_ECHO_MISSING",
                                    "Too many notifications arrived before the command echo.",
                                ));
                            }
                        }
                        notification_seen = true;
                    } else {
                        if !progress.echoed {
                            return Err(RemoteFailure::new(
                                "CLI_ECHO_MISSING",
                                "Unexpected terminal output before the command echo.",
                            ));
                        }
                        if !terminal.clipped
                            && !is_unsolicited_notification(&text)
                            && needs_reply_completed(&terminal.bytes)
                        {
                            return Err(interaction());
                        }
                        let is_junos_hierarchy = initial.contains('@')
                            && initial.ends_with('>')
                            && (text == "[edit]"
                                || (text.starts_with("[edit ") && text.ends_with(']')));
                        if !terminal.clipped
                            && !is_unsolicited_notification(&text)
                            && !is_junos_hierarchy
                            && (is_unambiguous_config_view_prompt(&text)
                                || (!line.starts_with(b"<") && device_prompt(line).is_some())
                                || (!query && device_prompt(line).is_some()))
                        {
                            return Err(mismatch());
                        }
                        if finished_prompt.is_some() && !query_error(&text) {
                            return Err(RemoteFailure::new(
                                "CLI_UNEXPECTED_OUTPUT",
                                "Unclassified data followed the device prompt.",
                            ));
                        }
                        finished_prompt = None;
                        awaiting_page = false;
                        page_deadline = None;
                        progress.output_lines = progress.output_lines.saturating_add(1);
                        if !(logs && is_unsolicited_notification(&text))
                            && let Some(kind) = classify_error(&text)
                        {
                            rejection = Some(match (rejection, kind) {
                                (Some(ErrorKind::Runtime), _) | (_, ErrorKind::Runtime) => {
                                    ErrorKind::Runtime
                                }
                                _ => ErrorKind::Definitive,
                            });
                        }
                        clipped |= terminal.clipped
                            | append_limited(&mut stdout, &terminal.bytes, budget)
                            | append_limited(&mut stdout, b"\n", budget);
                    }
                }
            } else if !stdout.is_empty() {
                clipped |= append_limited(&mut stdout, b"\n", budget);
            }
            terminal.clear();
        }
    };
    let output = String::from_utf8_lossy(&stdout).trim_end().to_owned();
    if !progress.echoed {
        return Err(RemoteFailure::new(
            "CLI_ECHO_MISSING",
            "The terminal never echoed the attempted command.",
        ));
    }
    if rejection.is_none() {
        check_transition(initial, previous, &next, command)?;
        if query && output.is_empty() {
            let clean_filter = date_filter
                && previous == initial
                && progress.output_lines == 0
                && !notification_seen
                && !stale_prompt
                && !ambiguous_empty
                && (finished_prompt.is_none() || terminal.bytes.trim_ascii().is_empty())
                && terminal.settled();
            if clipped
                || progress.pages != 0
                || next != previous
                || !(command.eq_ignore_ascii_case("show debug") || clean_filter)
            {
                return Err(RemoteFailure::new(
                    "CLI_EMPTY_RESPONSE",
                    "A prompt returned, but the empty output is not a verified negative result.",
                ));
            }
        }
    }
    Ok((
        CommandResult {
            exit_code: i32::from(rejection.is_some()),
            stdout: output,
            stderr: String::new(),
            output_truncated: clipped,
        },
        rejection,
        next,
        ended,
    ))
}
