use super::{
    Arc, CaptureBudget, ChannelMsg, CliReconnect, CloseCommandChannel, CommandResult,
    RemoteFailure, ServerKeyObserver, append_limited, client,
};

pub(crate) mod config;
pub(crate) mod device;
pub(crate) mod help;
pub(crate) mod trace;
pub(crate) mod vpn;

const QUIET: std::time::Duration = std::time::Duration::from_millis(180);
const PAGER_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Debug, Clone)]
pub(crate) struct Query {
    command: String,
    max_lines: Option<usize>,
}

impl Query {
    pub(crate) fn new(command: String, max_lines: Option<usize>) -> Result<Self, RemoteFailure> {
        validate_query(&command)?;
        if let Some(limit) = max_lines {
            let mut words = command.split_ascii_whitespace();
            if !(1..=500).contains(&limit)
                || words.next() != Some("show")
                || !matches!(words.next(), Some("log" | "logging"))
            {
                return Err(RemoteFailure::new(
                    "INVALID_CLI_LIMIT",
                    "ssh_cli_max_lines requires a show log or show logging query and a limit from 1 to 500.",
                ));
            }
        }
        Ok(Self { command, max_lines })
    }

    pub(crate) fn command(&self) -> &str {
        &self.command
    }
}

pub(super) fn is_log_query(command: &str) -> bool {
    let source = command.split_once('|').map_or(command, |(s, _)| s);
    let mut words = source.split_ascii_whitespace();
    matches!(
        words.next().map(str::to_ascii_lowercase).as_deref(),
        Some("show" | "display")
    ) && matches!(
        words.next().map(str::to_ascii_lowercase).as_deref(),
        Some("log" | "logging" | "logbuffer" | "logfile" | "trapbuffer" | "syslog" | "logs")
    )
}

pub(crate) fn validate_query(command: &str) -> Result<(), RemoteFailure> {
    let mut words = command.split_ascii_whitespace();
    if command.len() <= 1024
        && command == command.trim()
        && matches!(words.next(), Some("show" | "display"))
        && words.next().is_some()
        && command
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" ._:/-".contains(&byte))
    {
        return Ok(());
    }
    Err(RemoteFailure::new(
        "INVALID_CLI_QUERY",
        "SSH CLI mode accepts a single show or display query with plain arguments.",
    ))
}

pub(super) async fn query(
    session: &client::Handle<ServerKeyObserver>,
    query: &Query,
    budget: &CaptureBudget,
) -> Result<CommandResult, RemoteFailure> {
    let Shell {
        mut reader,
        writer,
        prompt,
        _close_on_cancel,
    } = open_shell(session, 2048).await?;
    read_query(&mut reader, &writer, &prompt, query, budget).await
}

pub(super) struct Shell {
    reader: russh::ChannelReadHalf,
    writer: Arc<russh::ChannelWriteHalf<client::Msg>>,
    prompt: String,
    _close_on_cancel: CloseCommandChannel,
}

impl Shell {
    pub(super) async fn close(mut self) -> Result<(), RemoteFailure> {
        self.writer
            .close()
            .await
            .map_err(|error| RemoteFailure::new("CLI_CLOSE_FAILED", error.to_string()))?;
        self._close_on_cancel.0 = None;
        Ok(())
    }
}

#[derive(Default)]
struct Startup {
    bytes: usize,
    prompt: Option<String>,
    provisional: bool,
    ambiguous_config: bool,
    /// Defer completed credential labels (`Username:`, `Password:`, etc.) to
    /// the settled Telnet authentication detector while retaining immediate
    /// handling of explicit interactive confirmations and config-view prompts.
    defer_credential_labels: bool,
}

impl Startup {
    fn for_telnet() -> Self {
        Self {
            defer_credential_labels: true,
            ..Self::default()
        }
    }

    fn push(&mut self, line: &mut TerminalLine, data: &[u8]) -> Result<(), RemoteFailure> {
        self.bytes = self.bytes.saturating_add(data.len());
        if self.bytes > 64 * 1024 {
            return Err(RemoteFailure::new(
                "OUTPUT_LIMIT",
                "Device login banner exceeded 64 KiB.",
            ));
        }
        // A packet ending at '#' can be the prefix of a longer banner line.
        // Re-evaluate the visible line as more bytes arrive.
        if self.provisional {
            self.prompt = None;
            self.provisional = false;
        }
        for &byte in data {
            if line.feed(byte) {
                self.observe(line)?;
                line.clear();
            }
        }
        if let Some(prompt) = line.prompt(None) {
            self.prompt = Some(prompt.to_owned());
            self.provisional = true;
            self.ambiguous_config = false;
        }
        Ok(())
    }

    fn settling(&self, line: &TerminalLine) -> bool {
        let check = if self.defer_credential_labels {
            device::check_startup_telnet(&line.bytes)
        } else {
            device::check_startup(&line.bytes)
        };
        self.prompt.is_some() || self.ambiguous_config || check.is_err()
    }

    fn finish(self, line: &TerminalLine) -> Result<String, RemoteFailure> {
        if self.defer_credential_labels {
            device::check_startup_telnet(&line.bytes)?;
        } else {
            device::check_startup(&line.bytes)?;
        }
        if self.prompt.is_none() && self.ambiguous_config {
            return Err(RemoteFailure::new(
                "CLI_PROMPT_MISMATCH",
                "The login prompt is already in a configuration view.",
            ));
        }
        self.prompt
            .filter(|_| line.settled() && (self.provisional || line.bytes.trim_ascii().is_empty()))
            .ok_or_else(|| {
                RemoteFailure::new("CLI_INCOMPLETE", "The login terminal did not settle.")
            })
    }

    fn observe(&mut self, line: &TerminalLine) -> Result<(), RemoteFailure> {
        if self.defer_credential_labels {
            device::check_startup_completed_telnet(&line.bytes)?;
        } else {
            device::check_startup_completed(&line.bytes)?;
        }
        if let Some(prompt) = line.prompt(None) {
            self.prompt = Some(prompt.to_owned());
            self.ambiguous_config = false;
        } else if std::str::from_utf8(line.bytes.trim_ascii())
            .is_ok_and(device::is_config_view_prompt)
        {
            if self.prompt.is_some() {
                return Err(RemoteFailure::new(
                    "CLI_PROMPT_MISMATCH",
                    "The login prompt is already in a configuration view.",
                ));
            }
            self.ambiguous_config = true;
        }
        Ok(())
    }
}

async fn open_shell(
    session: &client::Handle<ServerKeyObserver>,
    columns: u32,
) -> Result<Shell, RemoteFailure> {
    let channel = session
        .channel_open_session()
        .await
        .map_err(|error| RemoteFailure::new("CHANNEL_OPEN_FAILED", error.to_string()))?;
    let (mut reader, writer) = channel.split();
    let writer = Arc::new(writer);
    let _close_on_cancel = CloseCommandChannel(Some(Arc::clone(&writer)));
    writer
        .request_pty(true, "vt100", columns, 512, 0, 0, &[])
        .await
        .map_err(|error| RemoteFailure::new("CLI_PTY_FAILED", error.to_string()))?;
    loop {
        match reader.wait().await {
            Some(ChannelMsg::Success) => break,
            Some(ChannelMsg::Failure | ChannelMsg::Close | ChannelMsg::Eof) | None => {
                return Err(RemoteFailure::new(
                    "CLI_PTY_FAILED",
                    "The device did not accept an SSH terminal.",
                ));
            }
            _ => {}
        }
    }
    writer
        .request_shell(true)
        .await
        .map_err(|error| RemoteFailure::new("CLI_SHELL_FAILED", error.to_string()))?;

    let mut startup = Startup::default();
    let mut line = TerminalLine::new(2048);
    let mut deadline = None;
    loop {
        let message = if let Some(end) = deadline {
            let now = tokio::time::Instant::now();
            let quiet = now + std::time::Duration::from_millis(250);
            match tokio::time::timeout_at(quiet.min(end), reader.wait()).await {
                _ if tokio::time::Instant::now() >= end && quiet > end => {
                    return Err(RemoteFailure::new(
                        "CLI_INCOMPLETE",
                        "The login terminal did not settle.",
                    ));
                }
                Ok(message) => message,
                Err(_) => break,
            }
        } else {
            reader.wait().await
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                startup.push(&mut line, &data)?;
                if startup.settling(&line) {
                    deadline.get_or_insert_with(|| {
                        tokio::time::Instant::now() + std::time::Duration::from_millis(1500)
                    });
                }
            }
            Some(ChannelMsg::Failure) => {
                return Err(RemoteFailure::new(
                    "CLI_SHELL_FAILED",
                    "The device rejected the SSH shell request.",
                ));
            }
            event @ (Some(ChannelMsg::Close | ChannelMsg::Eof | ChannelMsg::ExitStatus { .. })
            | None) => {
                let reason = match event {
                    Some(ChannelMsg::Close) => "SSH close".to_owned(),
                    Some(ChannelMsg::Eof) => "SSH EOF".to_owned(),
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        format!("SSH exit status {exit_status}")
                    }
                    _ => "end of channel".to_owned(),
                };
                let startup_bytes = startup.bytes;
                let mut error = RemoteFailure::new(
                    "CLI_SHELL_FAILED",
                    format!(
                        "The SSH shell closed before presenting a device prompt (stage=initial_prompt, {reason}, {startup_bytes} bytes). No CLI command sent."
                    ),
                );
                if !matches!(event, Some(ChannelMsg::ExitStatus { .. })) {
                    error.cli_reconnect = Some(Box::new(CliReconnect::ShellClosedBeforeQuery));
                }
                return Err(error);
            }
            _ => {}
        }
    }

    let prompt = startup.finish(&line)?;
    Ok(Shell {
        reader,
        writer,
        prompt,
        _close_on_cancel,
    })
}

/// Bounded grace period when a device settles on a prompt before echoing the
/// submitted CLI query (allowing preliminary prompt redraws without waiting
/// for the full command timeout when a peer suppresses command echo).
const MISSING_ECHO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

trait QueryChannel {
    async fn wait(&mut self) -> Option<ChannelMsg>;
    async fn write_data(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure>;
}

struct RusshQueryChannel<'a> {
    reader: &'a mut russh::ChannelReadHalf,
    writer: &'a russh::ChannelWriteHalf<client::Msg>,
}

impl QueryChannel for RusshQueryChannel<'_> {
    async fn wait(&mut self) -> Option<ChannelMsg> {
        self.reader.wait().await
    }

    async fn write_data(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure> {
        self.writer
            .data(bytes)
            .await
            .map_err(|error| RemoteFailure::new("CLI_WRITE_FAILED", error.to_string()))
    }
}

async fn read_query(
    reader: &mut russh::ChannelReadHalf,
    writer: &russh::ChannelWriteHalf<client::Msg>,
    prompt: &str,
    query: &Query,
    budget: &CaptureBudget,
) -> Result<CommandResult, RemoteFailure> {
    let mut channel = RusshQueryChannel { reader, writer };
    read_query_with(&mut channel, prompt, query, budget, MISSING_ECHO_TIMEOUT).await
}

async fn read_query_with(
    channel: &mut impl QueryChannel,
    prompt: &str,
    query: &Query,
    budget: &CaptureBudget,
    missing_echo_timeout: std::time::Duration,
) -> Result<CommandResult, RemoteFailure> {
    let command = query.command();
    channel
        .write_data(format!("{command}\r").as_bytes())
        .await?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // A small output allowance must not clip the command echo or its prompt.
    let mut terminal = TerminalLine::new(budget.remaining().max(2048));
    let mut sample = query.max_lines.map(LogSample::new);
    let mut output_truncated = false;
    let mut echoed = false;
    let mut echo_matched = 0usize;
    let mut saw_error = false;
    let mut saw_interaction = false;
    let mut trailing_error = false;
    let mut received = 0_usize;
    let mut received_lines = 0usize;
    let mut pages = 0_usize;
    let mut remote_exit = None;
    let mut awaiting_page = false;
    let mut page_at = None;
    let mut stall_at = None;
    let mut prompt_at = None;
    let mut missing_echo_at = None;
    let mut interaction_at = None;
    let mut interaction_fragment: Option<Vec<u8>> = None;
    #[derive(Clone, Copy)]
    enum QueryDeadline {
        Interaction,
        Prompt,
        MissingEcho,
        Page,
    }
    loop {
        let next_deadline = [
            interaction_at.map(|at| (at, QueryDeadline::Interaction)),
            prompt_at.map(|at| (at, QueryDeadline::Prompt)),
            missing_echo_at.map(|at| (at, QueryDeadline::MissingEcho)),
            page_at
                .or_else(|| if prompt_at.is_some() { None } else { stall_at })
                .map(|at| (at, QueryDeadline::Page)),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(at, _)| *at);
        let waited: Option<Option<ChannelMsg>> = if let Some((at, _)) = next_deadline {
            if tokio::time::Instant::now() >= at {
                None
            } else {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(at) => None,
                    message = channel.wait() => Some(message),
                }
            }
        } else {
            Some(channel.wait().await)
        };
        let Some(message) = waited else {
            match next_deadline.map(|(_, kind)| kind) {
                Some(QueryDeadline::Interaction) => {
                    return Err(RemoteFailure::new(
                        "CLI_INTERACTION_REQUIRED",
                        "The terminal requested confirmation or credentials during the CLI query.",
                    ));
                }
                Some(QueryDeadline::Prompt) => break,
                Some(QueryDeadline::MissingEcho) => {
                    return Err(RemoteFailure::new(
                        "CLI_ECHO_MISSING",
                        "The terminal returned to its prompt without echoing the CLI query.",
                    ));
                }
                Some(QueryDeadline::Page) => {
                    check_page_progress(pages, awaiting_page)?;
                    terminal.clear();
                    channel.write_data(&b" "[..]).await?;
                    pages += 1;
                    awaiting_page = true;
                    page_at = None;
                    stall_at = Some(tokio::time::Instant::now() + device::PAGER_STALL_TIMEOUT);
                    continue;
                }
                None => continue,
            }
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                received = received.saturating_add(data.len());
                received_lines =
                    received_lines.saturating_add(data.iter().filter(|&&b| b == b'\n').count());
                let event = if let Some(sample) = &mut sample {
                    let event = sample.read(
                        &mut terminal,
                        &data,
                        prompt,
                        command,
                        budget,
                        &mut awaiting_page,
                    )?;
                    if sample.remaining == 0 {
                        // Close this query channel via the existing guard. Do not
                        // send a pager key, carriage return or another command.
                        break;
                    }
                    event
                } else {
                    terminal.read(&data, Some(prompt), |line, clipped, after_prompt| {
                        let trimmed = line.trim_ascii();
                        if !trimmed.is_empty() {
                            let text = String::from_utf8_lossy(trimmed);
                            let is_notice = device::is_unsolicited_notification(&text);
                            if after_prompt {
                                if !is_notice {
                                    if device::needs_reply_completed(line) {
                                        saw_interaction = true;
                                    } else if query_error(&text) {
                                        trailing_error = true;
                                    }
                                }
                                return true;
                            }
                            if !echoed {
                                let cmd = command.trim();
                                if device::advance_echo(
                                    line,
                                    prompt,
                                    cmd,
                                    clipped,
                                    &mut echo_matched,
                                ) {
                                    if echo_matched == cmd.len() {
                                        echoed = true;
                                    }
                                } else {
                                    if !is_notice && device::needs_reply_completed(line) {
                                        saw_interaction = true;
                                    }
                                    if echo_matched > 0 {
                                        echo_matched = 0;
                                    }
                                }
                            } else {
                                let log_row = is_log_query(command) && is_notice;
                                if log_row || !is_notice {
                                    awaiting_page = false;
                                }
                                if !is_notice && device::needs_reply_completed(line) {
                                    saw_interaction = true;
                                }
                                if !log_row && query_error(&text) {
                                    saw_error = true;
                                }
                            }
                        } else if after_prompt {
                            return true;
                        }
                        output_truncated |= clipped
                            | append_limited(&mut stdout, line, budget)
                            | append_limited(&mut stdout, b"\n", budget);
                        echoed
                    })
                };
                if saw_interaction {
                    return Err(RemoteFailure::new(
                        "CLI_INTERACTION_REQUIRED",
                        "The terminal requested confirmation or credentials during the CLI query.",
                    ));
                }
                if trailing_error {
                    return Err(RemoteFailure::new(
                        "CLI_REJECTED",
                        "The device returned a CLI error after its prompt.",
                    ));
                }
                prompt_at = None;
                if !awaiting_page {
                    stall_at = None;
                }
                let query_echoed = sample.as_ref().map_or(echoed, |s| s.echoed);
                if query_echoed {
                    missing_echo_at = None;
                } else if terminal.saw_prompt || matches!(event, Some(TerminalEvent::Prompt)) {
                    // Preserve the absolute missing-echo deadline across
                    // redraws and unrelated lines until real echo arrives.
                    missing_echo_at
                        .get_or_insert_with(|| tokio::time::Instant::now() + missing_echo_timeout);
                }
                let trimmed_active = terminal.bytes.trim_ascii();
                let active_interaction = !terminal.clipped
                    && !trimmed_active.is_empty()
                    && !std::str::from_utf8(trimmed_active)
                        .is_ok_and(device::is_unsolicited_notification)
                    && device::needs_reply(&terminal.bytes);
                match event {
                    Some(TerminalEvent::Prompt) => {
                        page_at = None;
                        interaction_at = None;
                        interaction_fragment = None;
                        if query_echoed {
                            prompt_at = Some(tokio::time::Instant::now() + QUIET);
                        }
                    }
                    Some(TerminalEvent::Pager) => {
                        interaction_at = None;
                        interaction_fragment = None;
                        if sample.is_none() && !echoed {
                            return Err(RemoteFailure::new(
                                "CLI_ECHO_MISSING",
                                "The terminal paged before echoing the CLI query.",
                            ));
                        }
                        // Let a following packet finish a printed line before
                        // treating a marker at the packet boundary as a pause.
                        let at = tokio::time::Instant::now() + PAGER_PAUSE;
                        page_at = Some(page_at.map_or(at, |old| old.min(at)));
                    }
                    None => {
                        page_at = None;
                        if active_interaction {
                            // Wait for the quiet settle period before treating an
                            // unterminated fragment (e.g. split "Login" + " succeeded")
                            // as an interactive challenge, without renewing the
                            // deadline when the same trimmed fragment is redrawn.
                            if interaction_fragment.as_deref() != Some(trimmed_active) {
                                interaction_fragment = Some(trimmed_active.to_vec());
                                interaction_at = Some(tokio::time::Instant::now() + QUIET);
                            }
                        } else {
                            interaction_at = None;
                            interaction_fragment = None;
                        }
                    }
                }
            }
            Some(ChannelMsg::ExtendedData { data, .. }) => {
                if sample.is_some() && !data.is_empty() {
                    return Err(RemoteFailure::new(
                        "CLI_REJECTED",
                        "The device reported a diagnostic during the log query.",
                    ));
                }
                output_truncated |= append_limited(&mut stderr, &data, budget);
            }
            Some(ChannelMsg::Failure | ChannelMsg::ExitSignal { .. }) => {
                return Err(RemoteFailure::new(
                    "CLI_REJECTED",
                    "The device rejected the CLI query.",
                ));
            }
            Some(ChannelMsg::ExitStatus { exit_status }) if exit_status != 0 => {
                return Err(RemoteFailure::new(
                    "CLI_REJECTED",
                    "The CLI query returned a nonzero exit status.",
                ));
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => remote_exit = Some(exit_status),
            ending @ (Some(ChannelMsg::Close | ChannelMsg::Eof) | None) => {
                let ending = match ending {
                    Some(ChannelMsg::Eof) => "SSH EOF",
                    Some(ChannelMsg::Close) => "SSH close",
                    _ => "end of SSH channel",
                };
                let exit = remote_exit.map_or_else(
                    || "exit status unavailable".to_owned(),
                    |code| format!("exit status {code}"),
                );
                return Err(RemoteFailure::new(
                    "CLI_INCOMPLETE",
                    format!(
                        "The device closed the SSH shell before returning to its prompt (stage=query_response, {ending}, {exit}, received {received} terminal bytes, advanced {pages} pages, {received_lines} complete terminal lines). Do not replay."
                    ),
                ));
            }
            _ => {}
        }
    }

    if let Some(sample) = sample {
        return sample.finish();
    }
    let transcript = String::from_utf8_lossy(&stdout);
    let output = strip_echo_checked(&transcript, prompt, command).ok_or_else(|| {
        RemoteFailure::new(
            "CLI_ECHO_MISSING",
            "The terminal never echoed the CLI query.",
        )
    })?;
    let rejected = output.is_empty() || saw_error || output.lines().any(query_error);
    Ok(CommandResult {
        exit_code: i32::from(rejected),
        stdout: output.to_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        output_truncated,
    })
}

fn check_page_progress(pages: usize, awaiting_page: bool) -> Result<(), RemoteFailure> {
    if awaiting_page || pages >= 4096 {
        return Err(RemoteFailure::new(
            "CLI_PAGER_STALLED",
            "The device pager stopped making progress.",
        ));
    }
    Ok(())
}

fn strip_echo_checked<'a>(transcript: &'a str, prompt: &str, command: &str) -> Option<&'a str> {
    let output = transcript.trim();
    // Login notices can arrive after the initial prompt but before the echo.
    let mut remaining = output;
    let mut matched = 0;
    let command = command.trim();
    let mut notices = 0;
    while notices <= 16 {
        let (line, tail) = remaining.split_once('\n').unwrap_or((remaining, ""));
        if device::advance_echo(line.as_bytes(), prompt, command, false, &mut matched) {
            if matched == command.len() {
                return Some(tail.trim());
            }
        } else if matched > 0 {
            return None;
        } else {
            notices += 1;
        }
        if tail.is_empty() {
            break;
        }
        remaining = tail;
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ErrorKind {
    /// Definitive syntax or authorization rejection before applying state.
    Definitive,
    /// Runtime/save/action failure where prior or partial state may have applied.
    Runtime,
}

fn is_stat_counter(line: &str) -> bool {
    if let Some((label, value)) = line.split_once(':') {
        let trimmed_value = value.trim();
        let numeric = !trimmed_value.is_empty()
            && trimmed_value
                .bytes()
                .all(|b| b.is_ascii_digit() || b" ,./%".contains(&b))
            && trimmed_value.bytes().any(|b| b.is_ascii_digit());
        let stat_word = label.split_ascii_whitespace().any(|w| {
            matches!(
                w,
                "packet"
                    | "packets"
                    | "frame"
                    | "frames"
                    | "errors"
                    | "count"
                    | "counters"
                    | "drops"
                    | "octets"
                    | "bytes"
            )
        });
        return numeric && stat_word;
    }
    false
}

pub(super) fn classify_error(line: &str) -> Option<ErrorKind> {
    let lower = line.trim().to_ascii_lowercase();
    if let Some(after_caret) = lower.strip_prefix('^')
        && after_caret.starts_with('-')
    {
        // DCFOS / StoneOS inline caret diagnostics, e.g. `^-----unrecognized keyword ...`.
        let caret_text = after_caret.trim_start_matches('-').trim_start();
        if [
            "invalid",
            "unrecognized",
            "incomplete",
            "ambiguous",
            "unknown",
            "wrong",
            "syntax",
            "error",
            "too many",
            "command rejected",
        ]
        .iter()
        .any(|word| {
            caret_text
                .strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':', '.']))
        }) {
            return Some(ErrorKind::Definitive);
        }
    }
    let has_percent = lower.starts_with('%');
    let after_percent = lower.trim_start_matches('%').trim_start();
    let (has_error_prefix, body) = if let Some(rest) = after_percent.strip_prefix("error:") {
        (true, rest.trim_start())
    } else if let Some(rest) = after_percent.strip_prefix("error -") {
        (true, rest.trim_start())
    } else {
        (false, after_percent)
    };
    let explicit_wrapper = has_percent || has_error_prefix;
    if !explicit_wrapper && is_stat_counter(&lower) {
        return None;
    }
    if [
        "syntax error",
        "command rejected",
        "wrong parameter",
        "too many parameters",
        "permission denied",
        "access denied",
        "authorization failed",
        "command authorization failed",
        "not authorized",
        "insufficient privilege",
        "configuration is locked",
        "configuration mode is locked",
        "the configuration is locked",
        "the system view is locked",
        "invalid command",
        "invalid input",
        "invalid parameter",
        "invalid argument",
        "invalid syntax",
        "unknown command",
        "unrecognized command",
        "ambiguous command",
        "incomplete command",
        "command parse error",
        "bad command name ",
    ]
    .iter()
    .any(|prefix| body.starts_with(prefix))
    {
        return Some(ErrorKind::Definitive);
    }
    if explicit_wrapper
        && [
            "invalid",
            "unrecognized",
            "incomplete",
            "ambiguous",
            "unknown",
            "wrong",
            "syntax",
            "too many",
            "command rejected",
            "authorization failed",
            "permission denied",
            "access denied",
            "bad",
            "illegal",
        ]
        .iter()
        .any(|word| {
            body.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':', '.']))
        })
    {
        return Some(ErrorKind::Definitive);
    }
    if ["failed to ", "command fail."]
        .iter()
        .any(|prefix| body.starts_with(prefix))
    {
        return Some(ErrorKind::Runtime);
    }
    // MikroTik RouterOS runtime failure prefix: `failure: <reason>` (never numeric counters).
    if let Some(rest) = body.strip_prefix("failure: ")
        && !rest.trim().is_empty()
        && !rest.trim().bytes().all(|b| b.is_ascii_digit())
    {
        return Some(ErrorKind::Runtime);
    }
    if has_error_prefix
        || (has_percent
            && body
                .strip_prefix("error")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':', '.'])))
    {
        return Some(ErrorKind::Runtime);
    }
    None
}

fn query_error(line: &str) -> bool {
    classify_error(line).is_some()
}

// Sampling is opt-in. Count only complete visible lines following the exact
// echo, so a login notice or a split line never satisfies a small request.
struct LogSample {
    remaining: usize,
    echoed: bool,
    echo_matched: usize,
    notices: usize,
    pending_caret: Option<Vec<u8>>,
    stdout: Vec<u8>,
}

impl LogSample {
    fn new(remaining: usize) -> Self {
        Self {
            remaining,
            echoed: false,
            echo_matched: 0,
            notices: 0,
            pending_caret: None,
            stdout: Vec::new(),
        }
    }

    fn emit_line(&mut self, line: &[u8], budget: &CaptureBudget) -> Result<(), RemoteFailure> {
        if budget.take(line.len() + 1) != line.len() + 1 {
            return Err(Self::too_large());
        }
        self.stdout.extend_from_slice(line);
        self.stdout.push(b'\n');
        self.remaining -= 1;
        Ok(())
    }

    fn read(
        &mut self,
        terminal: &mut TerminalLine,
        data: &[u8],
        prompt: &str,
        command: &str,
        budget: &CaptureBudget,
        awaiting_page: &mut bool,
    ) -> Result<Option<TerminalEvent>, RemoteFailure> {
        let mut error = None;
        let event = terminal.read(data, Some(prompt), |line, clipped, after_prompt| {
            if self.remaining == 0 || error.is_some() {
                return self.echoed;
            }
            if after_prompt {
                let trimmed = line.trim_ascii();
                if !trimmed.is_empty() {
                    let text = String::from_utf8_lossy(trimmed);
                    if !device::is_unsolicited_notification(&text) {
                        if device::needs_reply_completed(line) {
                            error = Some(RemoteFailure::new(
                                "CLI_INTERACTION_REQUIRED",
                                "The terminal requested confirmation or credentials during the log query.",
                            ));
                        } else if query_error(&text) {
                            error = Some(RemoteFailure::new(
                                "CLI_REJECTED",
                                "The device returned a CLI error after its prompt.",
                            ));
                        }
                    }
                }
                return self.echoed;
            }
            if clipped {
                error = Some(Self::too_large());
                return self.echoed;
            }
            if line.trim_ascii().is_empty() {
                return self.echoed;
            }
            *awaiting_page = false;
            let trimmed = line.trim_ascii();
            let text = String::from_utf8_lossy(trimmed);
            if !self.echoed {
                let command = command.trim();
                if device::advance_echo(line, prompt, command, clipped, &mut self.echo_matched) {
                    self.echoed = self.echo_matched == command.len();
                } else if !device::is_unsolicited_notification(&text)
                    && device::needs_reply_completed(line)
                {
                    error = Some(RemoteFailure::new(
                        "CLI_INTERACTION_REQUIRED",
                        "The terminal requested confirmation or credentials during the log query.",
                    ));
                } else if self.echo_matched != 0 {
                    error = Some(Self::missing_echo());
                } else {
                    self.notices += 1;
                    if self.notices > 16 {
                        error = Some(Self::missing_echo());
                    }
                }
                return self.echoed;
            }
            if !device::is_unsolicited_notification(&text) && device::needs_reply_completed(line) {
                error = Some(RemoteFailure::new(
                    "CLI_INTERACTION_REQUIRED",
                    "The terminal requested confirmation or credentials during the log query.",
                ));
                return true;
            }
            // Hold a standalone syntax caret (`^`) until the next line disambiguates
            // whether the device is printing an error banner or a real log line.
            if self.stdout.is_empty() && self.pending_caret.is_none() && trimmed == b"^" {
                self.pending_caret = Some(line.to_vec());
                return true;
            }
            if self.stdout.is_empty()
                && !device::is_unsolicited_notification(&text)
                && query_error(&text)
            {
                self.pending_caret = None;
                error = Some(RemoteFailure::new(
                    "CLI_REJECTED",
                    "The device returned a CLI error during the log query.",
                ));
                return true;
            }
            if let Some(caret) = self.pending_caret.take() {
                if let Err(err) = self.emit_line(&caret, budget) {
                    error = Some(err);
                    return true;
                }
                if self.remaining == 0 {
                    return true;
                }
            }
            if let Err(err) = self.emit_line(line, budget) {
                error = Some(err);
                return true;
            }
            true
        });
        if let Some(error) = error {
            return Err(error);
        }
        // An active prompt can still be the prefix of a prompt-prefixed echo
        // split across packets. finish() verifies the echo after settling.
        if !self.echoed && matches!(event, Some(TerminalEvent::Pager)) {
            return Err(Self::missing_echo());
        }
        Ok(event)
    }

    fn too_large() -> RemoteFailure {
        RemoteFailure::new(
            "OUTPUT_LIMIT",
            "The requested log lines exceeded the output budget.",
        )
    }

    fn missing_echo() -> RemoteFailure {
        RemoteFailure::new(
            "CLI_ECHO_MISSING",
            "The log query echo was not confirmed. No sample was returned.",
        )
    }

    fn finish(self) -> Result<CommandResult, RemoteFailure> {
        if !self.echoed {
            return Err(Self::missing_echo());
        }
        if self.pending_caret.is_some() {
            return Err(RemoteFailure::new(
                "CLI_INCOMPLETE",
                "Could not disambiguate a standalone syntax marker during the log query.",
            ));
        }
        Ok(CommandResult {
            exit_code: i32::from(self.stdout.is_empty()),
            stdout: String::from_utf8_lossy(&self.stdout).trim_end().to_owned(),
            stderr: String::new(),
            output_truncated: self.remaining == 0,
        })
    }
}

enum TerminalEvent {
    Prompt,
    Pager,
}

#[derive(Default)]
enum Escape {
    #[default]
    Plain,
    Start,
    Intermediate,
    Osc,
    OscTerminator,
    Csi(u16, bool),
}

// Keep the visible line while escape sequences, backspaces and carriage
// returns redraw it. Prompt recognition must keep working after capture fills.
struct TerminalLine {
    bytes: Vec<u8>,
    cursor: usize,
    limit: usize,
    clipped: bool,
    // Sticky until the next line. A visually blank line can hide erased data.
    overwritten: bool,
    escape: Escape,
    response_started: bool,
    completed_prompt: bool,
    saw_prompt: bool,
}

impl TerminalLine {
    fn settled(&self) -> bool {
        matches!(self.escape, Escape::Plain) && !self.clipped
    }

    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            cursor: 0,
            limit,
            clipped: false,
            overwritten: false,
            escape: Escape::Plain,
            response_started: false,
            completed_prompt: false,
            saw_prompt: false,
        }
    }

    fn read(
        &mut self,
        chunk: &[u8],
        expected: Option<&str>,
        // Returns true once the query response has begun. Before that point
        // a standalone prompt may be a redraw preceding the command echo.
        mut finished_line: impl FnMut(&[u8], bool, bool) -> bool,
    ) -> Option<TerminalEvent> {
        for &byte in chunk {
            if self.feed(byte) {
                if self.prompt(expected).is_some() {
                    self.completed_prompt = true;
                    self.saw_prompt = true;
                } else {
                    let after_prompt = self.completed_prompt && self.response_started;
                    if !after_prompt {
                        self.completed_prompt = false;
                    }
                    self.response_started |= finished_line(&self.bytes, self.clipped, after_prompt);
                }
                self.clear();
            }
        }
        if self.prompt(expected).is_some() {
            self.saw_prompt = true;
            return Some(TerminalEvent::Prompt);
        }
        if self.completed_prompt
            && (expected.is_none() || self.response_started)
            && self.settled()
            && self.bytes.trim_ascii().is_empty()
        {
            return Some(TerminalEvent::Prompt);
        }
        // A pager waits on the active line. A printed line containing a
        // marker is ordinary output and should never cause a keystroke.
        if expected.is_some()
            && !self.completed_prompt
            && self.settled()
            && pager_prompt(&self.bytes)
        {
            return Some(TerminalEvent::Pager);
        }
        None
    }

    fn prompt(&self, expected: Option<&str>) -> Option<&str> {
        if !self.settled() || self.bytes.len() > 256 {
            return None;
        }
        let prompt = device_prompt(&self.bytes)?;
        expected
            .is_none_or(|value| value == prompt)
            .then_some(prompt)
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.cursor = 0;
        self.clipped = false;
        self.overwritten = false;
    }

    fn feed(&mut self, byte: u8) -> bool {
        self.escape = match std::mem::take(&mut self.escape) {
            Escape::Plain => match byte {
                b'\n' => return true,
                b'\r' => {
                    self.cursor = 0;
                    Escape::Plain
                }
                8 => {
                    self.cursor = self.cursor.saturating_sub(1);
                    Escape::Plain
                }
                27 => Escape::Start,
                b'\t' | 0x20..=0xff if byte != 127 => {
                    self.overwritten |= self.cursor < self.bytes.len();
                    if self.cursor < self.limit {
                        if self.cursor >= self.bytes.len() {
                            self.bytes.resize(self.cursor + 1, b' ');
                        }
                        self.bytes[self.cursor] = byte;
                    } else {
                        self.clipped = true;
                    }
                    self.cursor = self.cursor.saturating_add(1);
                    Escape::Plain
                }
                _ => Escape::Plain,
            },
            Escape::Start if byte == b'[' => Escape::Csi(0, false),
            Escape::Start if byte == b']' => Escape::Osc,
            Escape::Osc | Escape::OscTerminator if byte == 7 => Escape::Plain,
            Escape::OscTerminator if byte == b'\\' => Escape::Plain,
            Escape::Osc | Escape::OscTerminator if byte == 27 => Escape::OscTerminator,
            Escape::Osc | Escape::OscTerminator => Escape::Osc,
            Escape::Start | Escape::Intermediate if (0x20..=0x2f).contains(&byte) => {
                Escape::Intermediate
            }
            // Cursor movement and erase use only the first CSI parameter.
            Escape::Csi(value, _) if byte == b';' => Escape::Csi(value, true),
            Escape::Csi(value, false) if byte.is_ascii_digit() => Escape::Csi(
                value
                    .saturating_mul(10)
                    .saturating_add(u16::from(byte - b'0')),
                false,
            ),
            Escape::Csi(value, _) if byte == b'K' => {
                self.overwritten |=
                    !self.bytes.is_empty() && (value != 0 || self.cursor < self.bytes.len());
                match value {
                    0 => {
                        if self.cursor <= self.bytes.len() {
                            self.bytes.truncate(self.cursor);
                            self.clipped = false;
                        }
                    }
                    1 => {
                        let end = self.cursor.saturating_add(1).min(self.bytes.len());
                        self.bytes[..end].fill(b' ');
                    }
                    2 => {
                        self.bytes.clear();
                        self.clipped = false;
                    }
                    _ => {}
                }
                Escape::Plain
            }
            Escape::Csi(value, _) if byte == b'D' => {
                self.cursor = self.cursor.saturating_sub(usize::from(value.max(1)));
                Escape::Plain
            }
            csi @ Escape::Csi(..) if (0x20..=0x3f).contains(&byte) => csi,
            _ => Escape::Plain,
        };
        false
    }
}

fn pager_prompt(line: &[u8]) -> bool {
    let mut text = line.trim_ascii();
    if text.len() > 128 {
        return false;
    }
    // Strip optional Cisco ASA / FTD `<--- More --->` angle wrapper.
    if let Some(inner) = text.strip_prefix(b"<").and_then(|s| s.strip_suffix(b">")) {
        text = inner.trim_ascii();
    }
    // Strip only exact, allowlisted vendor pager tails so unknown text never triggers a Space.
    if let Some(prefix) = strip_exact_pager_tail(text) {
        text = prefix;
    }
    if let Some(open) = text.iter().rposition(|byte| *byte == b'(')
        && let Some(percent) = text[open + 1..].strip_suffix(b"%)")
        && !percent.is_empty()
        && percent.iter().all(u8::is_ascii_digit)
    {
        text = text[..open].trim_ascii_end();
    }
    let leading = text.iter().take_while(|byte| **byte == b'-').count();
    let trailing = text.iter().rev().take_while(|byte| **byte == b'-').count();
    if !(leading >= 2 && trailing >= 2 && leading + trailing < text.len()) {
        return false;
    }
    let body = text[leading..text.len() - trailing].trim_ascii();
    if body.eq_ignore_ascii_case(b"more") {
        return true;
    }
    // Juniper / F5 / Check Point: `---(more)---` or `---(more 42%)---`.
    if let Some(inner) = body.strip_prefix(b"(").and_then(|s| s.strip_suffix(b")")) {
        let inner = inner.trim_ascii();
        if inner.eq_ignore_ascii_case(b"more") {
            return true;
        }
        if let Some(rest) = strip_ascii_prefix_ci(inner, b"more")
            && rest.first().is_some_and(u8::is_ascii_whitespace)
            && let Some(pct) = rest.trim_ascii().strip_suffix(b"%")
            && !pct.is_empty()
            && pct.iter().all(u8::is_ascii_digit)
        {
            return true;
        }
    }
    // ZTE / Raisecom exact pager hint: `--More(CTRL+C break)--`.
    body.eq_ignore_ascii_case(b"more(ctrl+c break)")
}

fn strip_ascii_prefix_ci<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = bytes.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then_some(&bytes[prefix.len()..])
}

fn strip_exact_pager_tail(text: &[u8]) -> Option<&[u8]> {
    let lower = text.to_ascii_lowercase();
    for tail in [
        b", next page: space, next line: enter, quit: control-c" as &[u8],
        b" or (q)uit",
        b" (q to quit)",
        b" (press 'q' to quit)",
        b" press any key to continue",
    ] {
        if lower.ends_with(tail) {
            return Some(text[..text.len() - tail.len()].trim_ascii_end());
        }
    }
    None
}

fn device_prompt(line: &[u8]) -> Option<&str> {
    let prompt = std::str::from_utf8(line).ok()?.trim();
    // MikroTik RouterOS prompt: `[user@identity] >` (never ends with `]`).
    if let Some(inner) = prompt.strip_prefix('[').and_then(|s| s.strip_suffix("] >")) {
        let valid = inner.contains('@')
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:@/".contains(&b))
            && inner
                .split_once('@')
                .is_some_and(|(u, h)| !u.is_empty() && !h.is_empty());
        return valid.then_some(prompt);
    }
    let body = device::without_role(prompt);
    let name = if let Some(name) = body.strip_prefix('<') {
        name.strip_suffix('>')?
    } else {
        prompt.strip_suffix(['#', '>'])?
    };
    (name.bytes().any(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-:@/".contains(&byte)))
    .then_some(prompt)
}

#[cfg(test)]
mod log_sample_tests {
    use super::*;

    const ECHO: &str = "show logging traffic";

    // Pure in-memory terminal replay. No transport, host store, or SSH writes.
    fn replay(
        limit: usize,
        bytes: usize,
        chunks: &[&[u8]],
    ) -> Result<CommandResult, RemoteFailure> {
        let mut terminal = TerminalLine::new(bytes.max(256));
        let mut sample = LogSample::new(limit);
        let budget = CaptureBudget::new(bytes);
        let mut waiting = false;
        for data in chunks {
            let event = sample.read(&mut terminal, data, "lab#", ECHO, &budget, &mut waiting)?;
            if sample.remaining == 0 || matches!(event, Some(TerminalEvent::Prompt)) {
                return sample.finish();
            }
            if matches!(event, Some(TerminalEvent::Pager)) {
                terminal.clear();
                waiting = true;
            }
        }
        Err(RemoteFailure::new(
            "CLI_INCOMPLETE",
            "No prompt or sample boundary.",
        ))
    }

    #[test]
    fn terminal_waits_for_split_controls_and_consumes_both_osc_terminators() {
        for title in ["\x1b]0;title\x07", "\x1b]2;title\x1b\\"] {
            let mut line = TerminalLine::new(256);
            for byte in title.bytes() {
                assert!(line.read(&[byte], None, |_, _, _| false).is_none());
            }
            assert!(line.bytes.is_empty());
            assert!(
                line.read(b"\x1b[32mhost# \x1b", None, |_, _, _| false)
                    .is_none()
            );
            assert!(matches!(
                line.read(b"[0m", None, |_, _, _| false),
                Some(TerminalEvent::Prompt)
            ));
            assert_eq!(line.prompt(None), Some("host#"));
        }
        let mut line = TerminalLine::new(256);
        line.read(b"abc\x1b[1;2DZ", None, |_, _, _| false);
        assert_eq!(line.bytes, b"abZ");
        for punctuation in ["--->", "---#", "<--->"] {
            assert_eq!(device_prompt(punctuation.as_bytes()), None);
        }
    }

    #[test]
    fn startup_checks_each_line_tracks_redraws_and_bounds_the_whole_banner() {
        let mut startup = Startup::default();
        let mut line = TerminalLine::new(2048);
        startup.push(&mut line, b"old# ").unwrap();
        startup
            .push(&mut line, b"\r\n%LINK-3-UPDOWN: up\r\nnew#\x1b")
            .unwrap();
        assert!(!line.settled());
        startup.push(&mut line, b"[0m ").unwrap();
        assert_eq!(startup.prompt.as_deref(), Some("new#"));
        assert_eq!(
            startup
                .push(&mut line, &vec![b'x'; 65536])
                .unwrap_err()
                .code,
            "OUTPUT_LIMIT"
        );
        for banner in [
            "Password:\r\nlab#",
            "lab#\r\n[lab]\r\n",
            "lab#\r\nContinue [y/n]",
        ] {
            assert!(device::login_prompt(banner.as_bytes()).is_err());
        }
    }

    #[test]
    fn query_echo_diagnostics_and_pager_require_real_evidence() {
        assert_eq!(
            strip_echo_checked("notice\nlab# show version\nready", "lab#", "show version"),
            Some("ready")
        );
        assert_eq!(
            strip_echo_checked("no echo here\nready", "lab#", "show version"),
            None
        );
        assert!(!query_error("Error packets: 0"));
        assert!(!query_error("ports failed to receive: 0"));
        assert!(!query_error("Invalid input packets: 0"));
        assert!(!query_error("Invalid syntax errors: 0"));
        assert!(!query_error("failure: 0"));
        assert!(!query_error("^"));
        assert!(!query_error("^-----"));
        assert!(!query_error("^-----interface up"));
        for error in [
            "% invalid",
            "% unrecognized",
            "% incomplete",
            "% ambiguous",
            "% unknown",
            "% error",
            "Error - no route",
            "failed to open",
            "syntax error",
            "command rejected",
            "authorization failed",
            "permission denied",
            "access denied",
            "                      ^-----unrecognized keyword bad_cmd",
            "                     ^-----incomplete command",
            "                      ^-----ambiguous keyword c",
            "^---invalid parameter",
            "command parse error before 'foo'",
            "Command parse error: 1",
            "% Error: 5",
            "Error: Failed to save configuration",
            "% Error: Failed to save configuration",
            "Command fail. Return code -61",
            "bad command name foo (line 1 column 1)",
            "Invalid syntax.",
            "failure: dns name does not exist",
        ] {
            assert!(query_error(error), "{error}");
        }
        assert_eq!(
            classify_error("Command parse error: 1"),
            Some(ErrorKind::Definitive)
        );
        assert_eq!(classify_error("% Error: 5"), Some(ErrorKind::Runtime));
        assert_eq!(
            classify_error("Error: Failed to save configuration"),
            Some(ErrorKind::Runtime)
        );
        assert_eq!(
            classify_error("% Error: Failed to save configuration"),
            Some(ErrorKind::Runtime)
        );
        assert_eq!(
            classify_error("Error: Unrecognized command found at '^' position."),
            Some(ErrorKind::Definitive)
        );
        assert_eq!(
            classify_error("failure: dns name does not exist"),
            Some(ErrorKind::Runtime)
        );
        assert_eq!(
            classify_error("Failed to save configuration"),
            Some(ErrorKind::Runtime)
        );
        assert_eq!(
            classify_error("% Invalid input detected"),
            Some(ErrorKind::Definitive)
        );
        for pager in [
            "--More--",
            "---- More ----",
            "---- More ---- (67%)",
            "<--- More --->",
            "---(more)---",
            "---(more 42%)---",
            "--More(CTRL+C break)--",
            "-- MORE --, next page: Space, next line: Enter, quit: Control-C",
            "--More-- or (q)uit",
            "--More-- (q to quit)",
            "--More-- press any key to continue",
        ] {
            assert!(pager_prompt(pager.as_bytes()), "{pager}");
        }
        for not_pager in [
            "----",
            "--More-- unexpected text",
            "--More(details)--",
            "--More-- or (q)uit unexpected text",
            "--More-- press any key to abort",
            "---(more 42%)--- extra",
            "---(notmore)---",
            "<--- not more --->",
        ] {
            assert!(!pager_prompt(not_pager.as_bytes()), "{not_pager}");
        }
        assert_eq!(
            device_prompt(b"[admin@MikroTik] >"),
            Some("[admin@MikroTik] >")
        );
        assert_eq!(device_prompt(b"[no-at-sign] >"), None);
        assert_eq!(device_prompt(b"Port #"), None);
        assert!(check_page_progress(4095, false).is_ok());
        for (pages, waiting) in [(4096, false), (1, true)] {
            assert_eq!(
                check_page_progress(pages, waiting).unwrap_err().code,
                "CLI_PAGER_STALLED"
            );
        }
    }

    #[test]
    fn a_prompt_prefix_or_wrapped_echo_is_not_a_log_row() {
        let mut sample = LogSample::new(1);
        let mut terminal = TerminalLine::new(2048);
        let budget = CaptureBudget::new(10);
        let mut waiting = false;
        for part in ["lab#", " show log\r\nging\r\ntraffic\r\n", "row\r\n"] {
            sample
                .read(
                    &mut terminal,
                    part.as_bytes(),
                    "lab#",
                    ECHO,
                    &budget,
                    &mut waiting,
                )
                .unwrap();
        }
        assert_eq!(sample.finish().unwrap().stdout, "row");
        assert_eq!(
            strip_echo_checked("notice\nlab# show log\nging\ntraffic\nrow", "lab#", ECHO),
            Some("row")
        );
        assert_eq!(
            replay(1, 1024, &[b"show log\r\nwrong\r\nlab#"])
                .err()
                .unwrap()
                .code,
            "CLI_ECHO_MISSING"
        );
        let mut terminal = TerminalLine::new(2048);
        assert!(
            terminal
                .read(b"lab#\r\n--More--", Some("lab#"), |_, _, _| panic!())
                .is_none()
        );
    }

    #[test]
    fn a_redrawn_prompt_before_the_echo_does_not_hide_the_response() {
        let result = replay(
            5,
            1024,
            &[b"notice\r\nlab#\r\nshow logging traffic\r\nfirst\r\nlab#\r\nlater\r\n"],
        )
        .unwrap();
        assert_eq!(result.stdout, "first");
        assert!(!result.output_truncated);
    }

    #[test]
    fn real_syslog_and_later_error_records_are_sampled() {
        let output = replay(4, 1024, &[
            b"show logging traffic\r\n%LINK-3-UPDOWN: Error: offline\r\nError: record\r\nlab#\r\n",
        ]).unwrap();
        assert_eq!(
            output.stdout,
            "%LINK-3-UPDOWN: Error: offline\nError: record"
        );
        assert_eq!(output.exit_code, 0);
    }

    #[test]
    fn log_limit_is_opt_in_and_does_not_expand_the_query_grammar() {
        for command in [
            "show logging traffic filter-nat dst-port 443",
            "show log event",
        ] {
            let query = Query::new(command.into(), Some(500)).unwrap();
            assert_eq!(query.command(), command);
        }
        for command in [
            "show version",
            "display log",
            "show logins",
            "show logging ?",
            "show logging | include x",
            "show logging\nsave",
            "configure",
        ] {
            assert!(Query::new(command.into(), Some(2)).is_err());
        }
        for limit in [0, 501, usize::MAX] {
            assert!(Query::new(ECHO.into(), Some(limit)).is_err());
        }
        assert!(Query::new("show version".into(), None).is_ok());
    }

    #[test]
    fn sample_is_bounded_on_a_large_stream_without_a_returning_prompt() {
        let mut stream = format!("{ECHO}\r\n");
        for n in 1..=12_000 {
            use std::fmt::Write as _;
            write!(stream, "row-{n} {}\r\n", "x".repeat(96)).unwrap();
        }
        let chunks = stream.as_bytes().chunks(127).collect::<Vec<_>>();
        let result = replay(500, 64 * 1024, &chunks).unwrap();
        assert!(result.output_truncated);
        assert_eq!(result.stdout.lines().count(), 500);
        assert!(
            result
                .stdout
                .lines()
                .last()
                .unwrap()
                .starts_with("row-500 ")
        );
        assert!(result.stdout.len() < 64 * 1024);
    }

    #[test]
    fn sample_stops_before_later_lines_or_a_pager_in_the_same_packet() {
        let result = replay(
            2,
            128,
            &[
                b"login notice\r\nlab# show log",
                b"ging traffic\r\n\r\n\x1b[32mheader\x1b[0m\r\nfirst",
                b" row\r\nsecond row\r\n--More--",
            ],
        )
        .unwrap();
        assert_eq!(result.stdout, "header\nfirst row");
        assert!(result.output_truncated);
        assert_eq!(result.exit_code, 0);
    }

    #[test]
    fn pages_short_output_and_utf8_packet_boundaries_are_handled() {
        let result = replay(
            20,
            128,
            &[
                b"show logging traffic\r\nfirst\r\n--Mo",
                b"re--",
                b"\r\x1b[2K\xe6\x97",
                b"\xa5\xe5\xbf\x97\r\nla",
                b"b# ",
            ],
        )
        .unwrap();
        assert_eq!(result.stdout, "first\n日志");
        assert!(!result.output_truncated);
    }

    #[test]
    fn never_count_notices_errors_or_incomplete_lines_as_a_log_sample() {
        for (data, code) in [
            (&b"notice\r\nlab# "[..], "CLI_ECHO_MISSING"),
            (b"notice\r\n--More--", "CLI_ECHO_MISSING"),
            (b"show logging traffic\r\nunfinished", "CLI_INCOMPLETE"),
            (
                b"show logging traffic\r\n% Invalid input\r\nlab# ",
                "CLI_REJECTED",
            ),
            (
                b"show logging traffic\r\n                     ^\r\n% Invalid input detected\r\nlab# ",
                "CLI_REJECTED",
            ),
            (
                b"show logging traffic\r\n                     ^\r\nlab# ",
                "CLI_INCOMPLETE",
            ),
            (
                b"show logging traffic\r\nError: invalid option\r\n",
                "CLI_REJECTED",
            ),
            (
                b"show logging traffic\r\n[confirm]\r\n",
                "CLI_INTERACTION_REQUIRED",
            ),
            (
                b"show logging traffic\r\nsynthetic long row\r\n",
                "OUTPUT_LIMIT",
            ),
        ] {
            let error = replay(1, 8, &[data]).err().unwrap();
            assert_eq!(error.code, code);
            assert!(!error.message.contains("synthetic"));
        }
        // When a larger sample has not yet filled, trailing diagnostics or interactions after the prompt are rejected.
        let trailing = replay(
            5,
            1024,
            &[b"show logging traffic\r\nrow\r\nlab#\r\n% Invalid input\r\n"],
        )
        .err()
        .unwrap();
        assert_eq!(trailing.code, "CLI_REJECTED");
        let trailing_confirm = replay(
            5,
            1024,
            &[b"show logging traffic\r\nrow\r\nlab#\r\n[confirm]\r\n"],
        )
        .err()
        .unwrap();
        assert_eq!(trailing_confirm.code, "CLI_INTERACTION_REQUIRED");

        // Split packet boundary on a word like "Login" + " succeeded" must never false-trigger interaction.
        let split_ok = replay(
            1,
            1024,
            &[b"show logging traffic\r\nLogin", b" succeeded\r\nlab# "],
        )
        .unwrap();
        assert_eq!(split_ok.stdout, "Login succeeded");

        // Pre-echo completed interaction markers (e.g. `[confirm]` before command echo) must be rejected.
        let pre_echo_confirm = replay(
            5,
            1024,
            &[b"[confirm]\r\nshow logging traffic\r\nrow\r\nlab# "],
        )
        .err()
        .unwrap();
        assert_eq!(pre_echo_confirm.code, "CLI_INTERACTION_REQUIRED");

        // Unsampled redraw: a pre-echo notice followed by a redrawn prompt before
        // the real command echo must not terminate capture early.
        let mut term = TerminalLine::new(2048);
        let mut echoed = false;
        let mut echo_matched = 0;
        let mut captured = Vec::new();
        let mut saw_prompt = false;
        let event = term.read(
            b"notice\r\nlab#\r\nshow version\r\nv1\r\nlab# ",
            Some("lab#"),
            |line, clipped, after_prompt| {
                if after_prompt {
                    return true;
                }
                if !echoed {
                    if device::advance_echo(
                        line,
                        "lab#",
                        "show version",
                        clipped,
                        &mut echo_matched,
                    ) {
                        if echo_matched == "show version".len() {
                            echoed = true;
                        }
                    } else if echo_matched > 0 {
                        echo_matched = 0;
                    }
                }
                captured.extend_from_slice(line);
                captured.push(b'\n');
                echoed
            },
        );
        if matches!(event, Some(TerminalEvent::Prompt)) {
            saw_prompt = true;
        }
        assert!(echoed && saw_prompt);
        let text = String::from_utf8_lossy(&captured);
        assert_eq!(
            strip_echo_checked(&text, "lab#", "show version"),
            Some("v1")
        );

        // A preliminary completed prompt redraw (`notice\r\nlab#\r\n`)
        // in its own chunk before echo must NOT emit TerminalEvent::Prompt or
        // trigger an early completion timer.
        let mut split_term = TerminalLine::new(2048);
        let mut split_echoed = false;
        let mut split_matched = 0;
        let mut split_captured = Vec::new();
        let first_event = split_term.read(b"notice\r\nlab#\r\n", Some("lab#"), |line, c, a| {
            if a {
                return true;
            }
            if !split_echoed
                && device::advance_echo(line, "lab#", "show version", c, &mut split_matched)
                && split_matched == "show version".len()
            {
                split_echoed = true;
            }
            split_captured.extend_from_slice(line);
            split_captured.push(b'\n');
            split_echoed
        });
        assert!(first_event.is_none());
        assert!(!split_echoed);
        let second_event = split_term.read(
            b"show version\r\nv1\r\nlab# ",
            Some("lab#"),
            |line, c, a| {
                if a {
                    return true;
                }
                if !split_echoed
                    && device::advance_echo(line, "lab#", "show version", c, &mut split_matched)
                    && split_matched == "show version".len()
                {
                    split_echoed = true;
                }
                split_captured.extend_from_slice(line);
                split_captured.push(b'\n');
                split_echoed
            },
        );
        assert!(matches!(second_event, Some(TerminalEvent::Prompt)));
        assert!(split_echoed);
        assert_eq!(
            strip_echo_checked(
                &String::from_utf8_lossy(&split_captured),
                "lab#",
                "show version"
            ),
            Some("v1")
        );
        // Sampled replay also succeeds across split chunks when chunk 1 ends in `lab#\r\n`.
        let split_sample = replay(
            5,
            1024,
            &[
                b"notice\r\nlab#\r\n",
                b"show logging traffic\r\nfirst\r\nlab# ",
            ],
        )
        .unwrap();
        assert_eq!(split_sample.stdout, "first");

        // Unified log-query detection covers all
        // keywords (including logfile, syslog, logs, and piped filters).
        assert!(is_log_query("show logging"));
        assert!(is_log_query("display logbuffer"));
        assert!(is_log_query("display logfile | include LINK"));
        assert!(is_log_query("show syslog"));
        assert!(is_log_query("show logs | last 20"));
        assert!(!is_log_query("show version"));
    }

    #[tokio::test]
    async fn missing_query_echo_fails_within_bounded_grace_while_redraw_succeeds() {
        use std::collections::VecDeque;
        use std::time::Duration;

        struct FakeQueryChannel {
            steps: VecDeque<(Duration, Vec<u8>)>,
        }

        impl QueryChannel for FakeQueryChannel {
            async fn wait(&mut self) -> Option<ChannelMsg> {
                let Some((delay, bytes)) = self.steps.pop_front() else {
                    std::future::pending::<()>().await;
                    unreachable!()
                };
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Some(ChannelMsg::Data { data: bytes.into() })
            }

            async fn write_data(&mut self, _: &[u8]) -> Result<(), RemoteFailure> {
                Ok(())
            }
        }

        let query = Query::new(ECHO.to_owned(), Some(1)).unwrap();
        let budget = CaptureBudget::new(4096);
        // Missing query echo returns CLI_ECHO_MISSING promptly
        // instead of hanging until the outer 10-minute timeout.
        let mut no_echo = FakeQueryChannel {
            steps: VecDeque::from([(Duration::ZERO, b"notice\r\nlab# ".to_vec())]),
        };
        let err = match read_query_with(
            &mut no_echo,
            "lab#",
            &query,
            &budget,
            Duration::from_millis(60),
        )
        .await
        {
            Err(err) => err,
            Ok(_) => panic!("expected CLI_ECHO_MISSING"),
        };
        assert_eq!(err.code, "CLI_ECHO_MISSING");

        // A preliminary prompt redraw followed by the real echo succeeds.
        let mut redraw_then_echo = FakeQueryChannel {
            steps: VecDeque::from([
                (Duration::ZERO, b"lab# ".to_vec()),
                (
                    Duration::from_millis(15),
                    b"show logging traffic\r\nentry-1\r\nlab# ".to_vec(),
                ),
            ]),
        };
        let res = read_query_with(
            &mut redraw_then_echo,
            "lab#",
            &query,
            &budget,
            Duration::from_millis(200),
        )
        .await
        .unwrap();
        assert_eq!(res.stdout, "entry-1");

        // Completed prompt with CRLF and a prompt followed by
        // unrelated notice text must both keep the absolute missing-echo
        // deadline armed and return CLI_ECHO_MISSING promptly.
        for steps in [
            VecDeque::from([(Duration::ZERO, b"lab#\r\n".to_vec())]),
            VecDeque::from([
                (Duration::ZERO, b"lab# ".to_vec()),
                (Duration::from_millis(15), b"notice\r\n".to_vec()),
            ]),
        ] {
            let mut ch = FakeQueryChannel { steps };
            let err = match tokio::time::timeout(
                Duration::from_millis(400),
                read_query_with(&mut ch, "lab#", &query, &budget, Duration::from_millis(60)),
            )
            .await
            .expect("must settle within bounded grace")
            {
                Err(err) => err,
                Ok(_) => panic!("expected CLI_ECHO_MISSING"),
            };
            assert_eq!(err.code, "CLI_ECHO_MISSING");
        }

        // Repeated space redraws of an unterminated `Login`
        // fragment must not renew interaction settlement indefinitely or block
        // the absolute missing-echo deadline.
        struct RedrawLoginChannel {
            sent_initial: bool,
        }
        impl QueryChannel for RedrawLoginChannel {
            async fn wait(&mut self) -> Option<ChannelMsg> {
                if !self.sent_initial {
                    self.sent_initial = true;
                    return Some(ChannelMsg::Data {
                        data: b"lab#\r\nLogin".as_slice().into(),
                    });
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                Some(ChannelMsg::Data {
                    data: b" ".as_slice().into(),
                })
            }

            async fn write_data(&mut self, _: &[u8]) -> Result<(), RemoteFailure> {
                Ok(())
            }
        }
        let unsampled = Query::new("show version".to_owned(), None).unwrap();
        let mut redraw = RedrawLoginChannel {
            sent_initial: false,
        };
        let err = match tokio::time::timeout(
            Duration::from_millis(500),
            read_query_with(
                &mut redraw,
                "lab#",
                &unsampled,
                &budget,
                Duration::from_millis(80),
            ),
        )
        .await
        .expect("space redraws must not postpone missing-echo or interaction settlement")
        {
            Err(err) => err,
            Ok(_) => panic!("expected CLI_ECHO_MISSING"),
        };
        assert_eq!(err.code, "CLI_ECHO_MISSING");

        // After advancing a pager, a valid prompt arriving just
        // before the 3s pager-stall deadline suspends the stall deadline so
        // prompt settlement finishes cleanly instead of returning CLI_PAGER_STALLED.
        struct AfterPagerChannel {
            sent_first: bool,
            paged_at: Option<tokio::time::Instant>,
            sent_prompt: bool,
        }
        impl QueryChannel for AfterPagerChannel {
            async fn wait(&mut self) -> Option<ChannelMsg> {
                if !self.sent_first {
                    self.sent_first = true;
                    return Some(ChannelMsg::Data {
                        data: b"show version\r\nv1\r\n--More--".as_slice().into(),
                    });
                }
                if let Some(at) = self.paged_at
                    && !self.sent_prompt
                {
                    tokio::time::sleep_until(at + Duration::from_millis(2900)).await;
                    self.sent_prompt = true;
                    return Some(ChannelMsg::Data {
                        data: b"\r\x1b[2Klab# ".as_slice().into(),
                    });
                }
                std::future::pending::<()>().await;
                unreachable!()
            }

            async fn write_data(&mut self, data: &[u8]) -> Result<(), RemoteFailure> {
                if data == b" " {
                    self.paged_at = Some(tokio::time::Instant::now());
                }
                Ok(())
            }
        }
        let mut delayed_prompt = AfterPagerChannel {
            sent_first: false,
            paged_at: None,
            sent_prompt: false,
        };
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            read_query_with(
                &mut delayed_prompt,
                "lab#",
                &unsampled,
                &budget,
                Duration::from_secs(2),
            ),
        )
        .await
        .expect("delayed prompt after pager advance must settle")
        .unwrap();
        assert_eq!(res.stdout, "v1");
    }
}
