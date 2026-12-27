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

pub(crate) fn validate_query(command: &str) -> Result<(), RemoteFailure> {
    let mut words = command.split_ascii_whitespace();
    if command.len() <= 1024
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
}

impl Startup {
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
        }
        Ok(())
    }

    fn settling(&self, line: &TerminalLine) -> bool {
        self.prompt.is_some() || device::check_startup(&line.bytes).is_err()
    }

    fn finish(self, line: &TerminalLine) -> Result<String, RemoteFailure> {
        device::check_startup(&line.bytes)?;
        self.prompt
            .filter(|_| line.settled() && (self.provisional || line.bytes.trim_ascii().is_empty()))
            .ok_or_else(|| {
                RemoteFailure::new("CLI_INCOMPLETE", "The login terminal did not settle.")
            })
    }

    fn observe(&mut self, line: &TerminalLine) -> Result<(), RemoteFailure> {
        device::check_startup(&line.bytes)?;
        if let Some(prompt) = line.prompt(None) {
            self.prompt = Some(prompt.to_owned());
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

async fn read_query(
    reader: &mut russh::ChannelReadHalf,
    writer: &russh::ChannelWriteHalf<client::Msg>,
    prompt: &str,
    query: &Query,
    budget: &CaptureBudget,
) -> Result<CommandResult, RemoteFailure> {
    let command = query.command();
    writer
        .data(format!("{command}\r").as_bytes())
        .await
        .map_err(|error| RemoteFailure::new("CLI_WRITE_FAILED", error.to_string()))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // A small output allowance must not clip the command echo or its prompt.
    let mut terminal = TerminalLine::new(budget.remaining().max(2048));
    let mut sample = query.max_lines.map(LogSample::new);
    let mut output_truncated = false;
    let mut received = 0_usize;
    let mut received_lines = 0usize;
    let mut pages = 0_usize;
    let mut remote_exit = None;
    let mut awaiting_page = false;
    let mut page_at = None;
    let mut stall_at = None;
    let mut prompt_at = None;
    loop {
        let message = if let Some(at) = prompt_at {
            match tokio::time::timeout_at(at, reader.wait()).await {
                Ok(message) => message,
                Err(_) => break,
            }
        } else if let Some(at) = page_at.or(stall_at) {
            match tokio::time::timeout_at(at, reader.wait()).await {
                Ok(message) => message,
                Err(_) => {
                    check_page_progress(pages, awaiting_page)?;
                    terminal.clear();
                    writer.data(&b" "[..]).await.map_err(|error| {
                        RemoteFailure::new("CLI_WRITE_FAILED", error.to_string())
                    })?;
                    pages += 1;
                    awaiting_page = true;
                    page_at = None;
                    stall_at = Some(tokio::time::Instant::now() + device::PAGER_STALL_TIMEOUT);
                    continue;
                }
            }
        } else {
            reader.wait().await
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
                    terminal.read(&data, Some(prompt), |line, clipped| {
                        if !line.trim_ascii().is_empty() {
                            awaiting_page = false;
                        }
                        output_truncated |= clipped
                            | append_limited(&mut stdout, line, budget)
                            | append_limited(&mut stdout, b"\n", budget);
                        !line.trim_ascii().is_empty()
                    })
                };
                prompt_at = None;
                if !awaiting_page {
                    stall_at = None;
                }
                match event {
                    Some(TerminalEvent::Prompt) => {
                        page_at = None;
                        prompt_at = Some(tokio::time::Instant::now() + QUIET);
                    }
                    Some(TerminalEvent::Pager) => {
                        // Let a following packet finish a printed line before
                        // treating a marker at the packet boundary as a pause.
                        let at = tokio::time::Instant::now() + PAGER_PAUSE;
                        page_at = Some(page_at.map_or(at, |old| old.min(at)));
                    }
                    None => page_at = None,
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
    let output = strip_echo(&transcript, prompt, command);
    let rejected = output.is_empty() || output.lines().any(query_error);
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

fn strip_echo<'a>(transcript: &'a str, prompt: &str, command: &str) -> &'a str {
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
                return tail.trim();
            }
        } else if matched > 0 {
            break;
        } else {
            notices += 1;
        }
        if tail.is_empty() {
            break;
        }
        remaining = tail;
    }
    output
}

fn query_error(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    let text = lower.trim_start_matches('%').trim_start();
    if lower.starts_with('%')
        && [
            "invalid",
            "unrecognized",
            "incomplete",
            "ambiguous",
            "unknown",
            "error",
        ]
        .iter()
        .any(|word| {
            text.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':']))
        })
    {
        return true;
    }
    [
        "error:",
        "error -",
        "syntax error",
        "command rejected",
        "wrong parameter",
        "too many parameters",
        "permission denied",
        "access denied",
        "authorization failed",
        "command authorization failed",
        "insufficient privilege",
        "configuration is locked",
        "configuration mode is locked",
        "the configuration is locked",
        "the system view is locked",
        "failed to ",
        "invalid command",
        "invalid input",
        "unknown command",
        "unrecognized command",
        "ambiguous command",
        "incomplete command",
    ]
    .iter()
    .any(|prefix| text.starts_with(prefix))
}

// Sampling is opt-in. Count only complete visible lines following the exact
// echo, so a login notice or a split line never satisfies a small request.
struct LogSample {
    remaining: usize,
    echoed: bool,
    echo_matched: usize,
    notices: usize,
    stdout: Vec<u8>,
}

impl LogSample {
    fn new(remaining: usize) -> Self {
        Self {
            remaining,
            echoed: false,
            echo_matched: 0,
            notices: 0,
            stdout: Vec::new(),
        }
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
        let event = terminal.read(data, Some(prompt), |line, clipped| {
            if self.remaining == 0 || error.is_some() {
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
            let text = String::from_utf8_lossy(line.trim_ascii());
            if !self.echoed {
                let command = command.trim();
                if device::advance_echo(line, prompt, command, clipped, &mut self.echo_matched) {
                    self.echoed = self.echo_matched == command.len();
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
            if self.stdout.is_empty()
                && !device::is_unsolicited_notification(&text)
                && query_error(&text)
            {
                error = Some(RemoteFailure::new(
                    "CLI_REJECTED",
                    "The device returned a CLI error during the log query.",
                ));
                return true;
            }
            if budget.take(line.len() + 1) != line.len() + 1 {
                error = Some(Self::too_large());
                return true;
            }
            self.stdout.extend_from_slice(line);
            self.stdout.push(b'\n');
            self.remaining -= 1;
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
        }
    }

    fn read(
        &mut self,
        chunk: &[u8],
        expected: Option<&str>,
        // Returns true once the query response has begun. Before that point
        // a standalone prompt may be a redraw preceding the command echo.
        mut finished_line: impl FnMut(&[u8], bool) -> bool,
    ) -> Option<TerminalEvent> {
        for &byte in chunk {
            if self.feed(byte) {
                if self.prompt(expected).is_some() {
                    self.completed_prompt = true;
                } else if !self.completed_prompt || !self.response_started {
                    self.completed_prompt = false;
                    self.response_started |= finished_line(&self.bytes, self.clipped);
                }
                self.clear();
            }
        }
        if self.prompt(expected).is_some()
            || (self.completed_prompt && self.settled() && self.bytes.trim_ascii().is_empty())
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
    if let Some(open) = text.iter().rposition(|byte| *byte == b'(')
        && let Some(percent) = text[open + 1..].strip_suffix(b"%)")
        && !percent.is_empty()
        && percent.iter().all(u8::is_ascii_digit)
    {
        text = text[..open].trim_ascii_end();
    }
    let leading = text.iter().take_while(|byte| **byte == b'-').count();
    let trailing = text.iter().rev().take_while(|byte| **byte == b'-').count();
    leading >= 2
        && trailing >= 2
        && leading + trailing < text.len()
        && text[leading..text.len() - trailing]
            .trim_ascii()
            .eq_ignore_ascii_case(b"more")
}

fn device_prompt(line: &[u8]) -> Option<&str> {
    let prompt = std::str::from_utf8(line).ok()?.trim();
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
                assert!(line.read(&[byte], None, |_, _| false).is_none());
            }
            assert!(line.bytes.is_empty());
            assert!(
                line.read(b"\x1b[32mhost# \x1b", None, |_, _| false)
                    .is_none()
            );
            assert!(matches!(
                line.read(b"[0m", None, |_, _| false),
                Some(TerminalEvent::Prompt)
            ));
            assert_eq!(line.prompt(None), Some("host#"));
        }
        let mut line = TerminalLine::new(256);
        line.read(b"abc\x1b[1;2DZ", None, |_, _| false);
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
            strip_echo("notice\nlab# show version\nready", "lab#", "show version"),
            "ready"
        );
        assert!(!query_error("Error packets: 0"));
        assert!(!query_error("ports failed to receive: 0"));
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
        ] {
            assert!(query_error(error), "{error}");
        }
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
            strip_echo("notice\nlab# show log\nging\ntraffic\nrow", "lab#", ECHO),
            "row"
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
                .read(b"lab#\r\n--More--", Some("lab#"), |_, _| panic!())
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
                b"show logging traffic\r\nError: invalid option\r\n",
                "CLI_REJECTED",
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
    }
}
