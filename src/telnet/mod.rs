use std::future::Future;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::credentials;
use crate::model::{HostProfile, Protocol};
use crate::ssh::{OperationLimits, RemoteFailure, RemoteResult, TOTAL_TIMEOUT_CODE};

mod auth;
pub(crate) mod device;
#[cfg(test)]
mod tests;

use auth::{
    LoginPrompts, active_line_matches, check_login_failure_completed,
    check_login_failure_with_prompts, crlf_ga_line_matches, login_prompts, render_lines,
    strip_echoed_request,
};
#[cfg(test)]
use auth::{check_login_failure, matches_prompt_line, render_active_line};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const GA: u8 = 249;
const SE: u8 = 240;
const NAWS: u8 = 31;
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// The markers that frame one call's output. The random tag keeps output that
/// merely contains a marker (a log of an earlier call, this program's source)
/// from ending the capture. Each is sent split by an empty shell quote so a
/// terminal that echoes typed input never reproduces the contiguous marker;
/// only the shell's `echo` prints it.
struct Markers {
    begin: String,
    end: String,
    begin_source: String,
    end_source: String,
}

impl Markers {
    fn new() -> Self {
        Self::with_tag(&uuid::Uuid::new_v4().simple().to_string())
    }

    fn with_tag(tag: &str) -> Self {
        Self {
            begin: format!("__CODEX_HOSTS_BEGIN_{tag}__"),
            end: format!("__CODEX_HOSTS_END_{tag}__"),
            begin_source: format!("__CODEX_HOSTS_BEG''IN_{tag}__"),
            end_source: format!("__CODEX_HOSTS_E''ND_{tag}__"),
        }
    }
}

/// After the password, `login` discards typed-ahead input, so the command is
/// sent only once the server has gone quiet (or stayed silent) for this long.
const SHELL_SETTLE: Duration = Duration::from_millis(500);
const SHELL_SILENT_LIMIT: Duration = Duration::from_secs(3);

pub(crate) async fn execute_bounded(
    profile: &HostProfile,
    command: &str,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    bounded(
        limits.total_timeout,
        TOTAL_TIMEOUT_CODE,
        "The complete Telnet operation exceeded its time limit.",
        execute_async(profile, command, limits),
    )
    .await
}

struct Login<'a> {
    profile: std::borrow::Cow<'a, HostProfile>,
    admission: Option<crate::vault_hosts::Admission>,
    password: zeroize::Zeroizing<String>,
}

async fn prepare(
    profile: &HostProfile,
    limits: OperationLimits,
) -> Result<Login<'_>, RemoteFailure> {
    // A vault-backed host is admitted first, like SSH: the item is read afresh,
    // so the password goes only to the endpoint the item holds now.
    if profile.is_vault_host() {
        let crate::vault_hosts::AdmittedLogin {
            host,
            mut login,
            admission,
        } = crate::vault_hosts::admit(profile).await?;
        crate::vault_hosts::check_admitted_access(
            profile,
            &host,
            limits.enforce_mcp_policy,
            limits.approved,
        )?;
        if host.protocol != Protocol::Telnet {
            return Err(RemoteFailure::new(
                "PROFILE_INVALID",
                format!(
                    "The password manager item for {} no longer describes a Telnet host; run the call again.",
                    profile.alias
                ),
            ));
        }
        let password = match login.take_password() {
            Some(password) => password,
            None => crate::vault_hosts::resolve_login_password(&host, Some(login)).await?,
        };
        Ok(Login {
            profile: std::borrow::Cow::Owned(host),
            admission: Some(admission),
            password,
        })
    } else if limits.enforce_mcp_policy {
        let store = crate::storage::HostStore::load()
            .map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))?;
        let current = store
            .hosts
            .iter()
            .find(|candidate| candidate.id == profile.id)
            .ok_or_else(|| {
                RemoteFailure::new(
                    "ALIAS_NOT_FOUND",
                    format!(
                        "The host {} was removed from the store before connection completed.",
                        profile.alias
                    ),
                )
            })?;
        if current.is_vault_host() || current.protocol != Protocol::Telnet {
            return Err(RemoteFailure::new(
                "PROFILE_INVALID",
                format!(
                    "The host {} changed protocol or credential store during admission. Retry the call.",
                    profile.alias
                ),
            ));
        }
        crate::vault_hosts::check_admitted_access(profile, current, true, limits.approved)?;
        let password = credentials::load(current.id, credentials::login_password_kind(current))
            .map_err(|error| RemoteFailure::new("CREDENTIAL_READ_FAILED", error.to_string()))?
            .ok_or_else(|| {
                RemoteFailure::new(
                    "CREDENTIAL_MISSING",
                    format!(
                        "No password is saved for {}; open_host_editor for this alias lets the user add one.",
                        current.alias
                    ),
                )
            })?;
        Ok(Login {
            profile: std::borrow::Cow::Owned(current.clone()),
            admission: None,
            password,
        })
    } else {
        let password =
            credentials::load(profile.id, credentials::login_password_kind(profile))
                .map_err(|error| RemoteFailure::new("CREDENTIAL_READ_FAILED", error.to_string()))?
                .ok_or_else(|| {
                    RemoteFailure::new(
                        "CREDENTIAL_MISSING",
                        format!(
                            "No password is saved for {}; open_host_editor for this alias lets the user add one.",
                            profile.alias
                        ),
                    )
                })?;
        Ok(Login {
            profile: std::borrow::Cow::Borrowed(profile),
            admission: None,
            password,
        })
    }
}

async fn connect(
    profile: &HostProfile,
    limits: OperationLimits,
) -> Result<TcpStream, RemoteFailure> {
    let stream = bounded(
        limits.connect_timeout,
        "CONNECT_TIMEOUT",
        "The Telnet TCP connection timed out.",
        async {
            TcpStream::connect((profile.address.as_str(), profile.port))
                .await
                .map_err(|error| RemoteFailure::new("CONNECT_FAILED", error.to_string()))
        },
    )
    .await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn execute_async(
    profile: &HostProfile,
    command: &str,
    limits: OperationLimits,
) -> Result<RemoteResult, RemoteFailure> {
    device::disconnect(Some(profile.id));
    let login = prepare(profile, limits).await?;
    let profile = login.profile.as_ref();
    let mut stream = connect(profile, limits).await?;
    let (output, exit_status) = bounded(
        limits.command_timeout,
        "COMMAND_TIMEOUT",
        "Telnet authentication or remote command execution timed out.",
        run_session(
            &mut stream,
            &profile.username,
            login.password.as_str(),
            command,
            &login_prompts(profile),
        ),
    )
    .await?;
    // A shell that prints no status after the end marker keeps the old 0.
    let exit_code = exit_status.unwrap_or(0);
    Ok(RemoteResult {
        trace_warning: None,
        log_filter_result: None,
        status: if exit_code == 0 { "ok" } else { "remote_error" },
        alias: profile.alias.clone(),
        exit_code,
        stdout: output,
        stderr: String::new(),
        // Output over the capture limit fails with OUTPUT_LIMIT instead.
        output_truncated: false,
        sudo_user: None,
        su_user: None,
        host_fingerprint: None,
        host_key_algorithm: None,
        auth_key_fingerprint: None,
        verified_host_keys: Vec::new(),
    })
}

async fn authenticate(
    stream: &mut TcpStream,
    username: &str,
    password: &str,
    prompts: &LoginPrompts,
    mut parser: TelnetParser,
) -> Result<TelnetParser, RemoteFailure> {
    let mut transcript = Vec::new();
    let login = prompts.login.iter().map(String::as_str).collect::<Vec<_>>();
    read_until(stream, &mut parser, &mut transcript, &login).await?;
    stream
        .write_all(format!("{username}\r\n").as_bytes())
        .await
        .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))?;
    transcript.clear();
    let password_prompts = prompts
        .password
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    read_until(stream, &mut parser, &mut transcript, &password_prompts).await?;
    stream
        .write_all(password.as_bytes())
        .await
        .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))?;
    stream
        .write_all(b"\r\n")
        .await
        .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))?;
    Ok(parser)
}

async fn run_session(
    stream: &mut TcpStream,
    username: &str,
    password: &str,
    command: &str,
    prompts: &LoginPrompts,
) -> Result<(String, Option<i32>), RemoteFailure> {
    let mut parser =
        authenticate(stream, username, password, prompts, TelnetParser::default()).await?;
    let mut transcript = Vec::new();
    wait_for_shell(stream, &mut parser, &mut transcript, prompts).await?;

    let markers = Markers::new();
    let request = request_line(command, &markers);
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))?;
    transcript.clear();
    let exit_status = read_until_output(
        stream,
        &mut parser,
        &mut transcript,
        request.trim_end(),
        &markers,
        prompts,
    )
    .await?;
    Ok((
        extract_output(&String::from_utf8_lossy(&transcript), &markers),
        exit_status,
    ))
}

/// Reads until the line carrying the end marker is complete and returns the
/// exit status printed after it, if any. Anything the server says before the
/// begin marker is printed, other than the echo of our own request line, came
/// from the login program, so a login-failure message there ends the call.
async fn read_until_output(
    stream: &mut TcpStream,
    parser: &mut TelnetParser,
    transcript: &mut Vec<u8>,
    request: &str,
    markers: &Markers,
    prompts: &LoginPrompts,
) -> Result<Option<i32>, RemoteFailure> {
    let request = request.to_ascii_lowercase();
    let begin = markers.begin.to_ascii_lowercase();
    let mut begin_seen = false;
    let mut reprompt_deadline: Option<tokio::time::Instant> = None;
    // Only the unsearched tail (plus a marker's length of overlap) is scanned
    // per read, so a large output costs linear time.
    let mut end_search_from = 0;
    let mut end_at = None;
    let mut raw = [0_u8; 4096];
    let check_pre_begin_auth = |transcript: &[u8],
                                begin_seen: bool,
                                include_partial_echo: bool|
     -> Result<(), RemoteFailure> {
        if !begin_seen {
            let raw_text = String::from_utf8_lossy(transcript);
            let lowercase = raw_text.to_ascii_lowercase();
            let before_output = lowercase.find(&begin);
            let rendered =
                render_lines(raw_text[..before_output.unwrap_or(raw_text.len())].as_bytes());
            let server_said = strip_echoed_request(&rendered, &request, include_partial_echo);
            check_login_failure_with_prompts(server_said.as_bytes(), Some(prompts))?;
        }
        Ok(())
    };
    loop {
        if !begin_seen
            && let Some(deadline) = reprompt_deadline
            && tokio::time::Instant::now() >= deadline
        {
            check_pre_begin_auth(transcript, begin_seen, true)?;
            reprompt_deadline = None;
        }
        let read_result = if !begin_seen && let Some(deadline) = reprompt_deadline {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => None,
                res = stream.read(&mut raw) => Some(res),
            }
        } else {
            Some(stream.read(&mut raw).await)
        };
        let Some(res) = read_result else {
            check_pre_begin_auth(transcript, begin_seen, true)?;
            reprompt_deadline = None;
            continue;
        };
        let count = match res {
            Ok(count) => count,
            Err(error) => {
                check_pre_begin_auth(transcript, begin_seen, false)?;
                return Err(RemoteFailure::new("TELNET_READ_FAILED", error.to_string()));
            }
        };
        if count == 0 {
            check_pre_begin_auth(transcript, begin_seen, false)?;
            // The status is complete even if the server hung up right after it,
            // provided the begin marker was actually observed.
            if begin_seen
                && let Some(status) =
                    end_at.and_then(|at| end_status(transcript, at, markers, true))
            {
                return Ok(status);
            }
            return Err(RemoteFailure::new(
                "TELNET_CLOSED",
                "The Telnet server closed the connection.",
            ));
        }
        let parsed = parser.consume(&raw[..count]);
        if !parsed.replies.is_empty() {
            stream
                .write_all(&parsed.replies)
                .await
                .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))?;
        }
        if parsed.data.is_empty() {
            // Control-only Telnet traffic (e.g. IAC NOP) adds no display text
            // and must not postpone re-prompt settlement.
            continue;
        }
        let remaining = MAX_CAPTURE_BYTES.saturating_sub(transcript.len());
        transcript.extend_from_slice(&parsed.data[..parsed.data.len().min(remaining)]);
        if !begin_seen {
            let raw_text = String::from_utf8_lossy(transcript);
            let lowercase = raw_text.to_ascii_lowercase();
            let before_output = lowercase.find(&begin);
            let rendered =
                render_lines(raw_text[..before_output.unwrap_or(raw_text.len())].as_bytes());
            let server_said = strip_echoed_request(&rendered, &request, true);
            // Process pre-begin authentication evidence BEFORE accepting any
            // end marker that arrived in the same chunk. Once `begin` marks the
            // final boundary of the authentication prefix, evaluate the entire
            // prefix (including an unterminated failure directly before `begin`).
            if before_output.is_some() {
                check_login_failure_with_prompts(server_said.as_bytes(), Some(prompts))?;
                begin_seen = true;
                reprompt_deadline = None;
            } else {
                check_login_failure_completed(server_said.as_bytes(), Some(prompts))?;
                reprompt_deadline =
                    check_login_failure_with_prompts(server_said.as_bytes(), Some(prompts))
                        .is_err()
                        .then(|| tokio::time::Instant::now() + PROMPT_SETTLE);
            }
        }
        if begin_seen {
            if end_at.is_none() {
                end_at = find_bytes(transcript, markers.end.as_bytes(), end_search_from);
                end_search_from = transcript.len().saturating_sub(markers.end.len() - 1);
            }
            if let Some(status) = end_at.and_then(|at| end_status(transcript, at, markers, false)) {
                return Ok(status);
            }
        }
        if transcript.len() >= MAX_CAPTURE_BYTES {
            return Err(RemoteFailure::new(
                "OUTPUT_LIMIT",
                "Telnet output exceeded the one-megabyte safety limit.",
            ));
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| from + position)
}

/// The status the shell printed right after the end marker at `end_at`, once
/// that line is complete: `Some(Some(code))`, or `Some(None)` when the line
/// carries no digits (a shell without `$?`). `None` while digits may still follow.
fn end_status(
    transcript: &[u8],
    end_at: usize,
    markers: &Markers,
    closed: bool,
) -> Option<Option<i32>> {
    let rest = &transcript[end_at + markers.end.len()..];
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if digits == rest.len() && !closed {
        return None;
    }
    Some(
        std::str::from_utf8(&rest[..digits])
            .ok()
            .and_then(|digits| digits.parse().ok()),
    )
}

/// One line when possible, so an interactive shell prints no prompt between
/// the markers and the command's output; a multi-line command (or one ending
/// in `&` or `;`, which the joining `;` would break) falls back to one line per
/// statement. `$?` after the end marker reports the command's exit status.
fn request_line(command: &str, markers: &Markers) -> String {
    let trimmed = command.trim_end();
    let Markers {
        begin_source,
        end_source,
        ..
    } = markers;
    if trimmed.contains(['\r', '\n', '#']) || trimmed.ends_with(['&', ';']) {
        format!("echo {begin_source}\r\n{command}\r\necho {end_source}$?\r\n")
    } else {
        format!("echo {begin_source}; {trimmed}; echo {end_source}$?\r\n")
    }
}

/// Everything the command printed between the two markers, ignoring echoed
/// input and prompts around them.
fn extract_output(transcript: &str, markers: &Markers) -> String {
    let after_begin = transcript
        .rsplit_once(markers.begin.as_str())
        .map(|(_, value)| value)
        .unwrap_or(transcript);
    let before_end = after_begin
        .split_once(markers.end.as_str())
        .map(|(value, _)| value)
        .unwrap_or(after_begin);
    before_end.trim_matches(['\r', '\n', ' ']).to_owned()
}

/// Reads the post-login output (MOTD, prompt) until the server pauses, then
/// returns so the command is not typed ahead into a queue `login` flushes. A
/// rejected password is reported instead of waiting for the command timeout.
async fn wait_for_shell(
    stream: &mut TcpStream,
    parser: &mut TelnetParser,
    transcript: &mut Vec<u8>,
    prompts: &LoginPrompts,
) -> Result<(), RemoteFailure> {
    let mut raw = [0_u8; 4096];
    let mut deadline = tokio::time::Instant::now() + SHELL_SILENT_LIMIT;
    loop {
        if tokio::time::Instant::now() >= deadline {
            check_login_failure_with_prompts(transcript, Some(prompts))?;
            return Ok(());
        }
        let read_result = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => None,
            res = stream.read(&mut raw) => Some(res),
        };
        let Some(res) = read_result else {
            check_login_failure_with_prompts(transcript, Some(prompts))?;
            return Ok(());
        };
        match res {
            Err(error) => {
                check_login_failure_with_prompts(transcript, Some(prompts))?;
                return Err(RemoteFailure::new("TELNET_READ_FAILED", error.to_string()));
            }
            Ok(0) => {
                check_login_failure_with_prompts(transcript, Some(prompts))?;
                return Err(RemoteFailure::new(
                    "TELNET_CLOSED",
                    "The Telnet server closed the connection after the password.",
                ));
            }
            Ok(count) => {
                let parsed = parser.consume(&raw[..count]);
                if !parsed.replies.is_empty() {
                    stream.write_all(&parsed.replies).await.map_err(|error| {
                        RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string())
                    })?;
                }
                if parsed.data.is_empty() {
                    continue;
                }
                let remaining = MAX_CAPTURE_BYTES.saturating_sub(transcript.len());
                transcript.extend_from_slice(&parsed.data[..parsed.data.len().min(remaining)]);
                check_login_failure_completed(transcript, Some(prompts))?;
                if transcript.len() >= MAX_CAPTURE_BYTES {
                    return Err(RemoteFailure::new(
                        "OUTPUT_LIMIT",
                        "Telnet output exceeded the one-megabyte safety limit.",
                    ));
                }
                deadline = tokio::time::Instant::now() + SHELL_SETTLE;
            }
        }
    }
}

/// Quiet settling period required after a Telnet login/password prompt match
/// (matching `SHELL_SETTLE`) so split banner lines (e.g. `Password:` followed
/// by ` expires in 7 days\r\n`) never trigger premature credential writes.
const PROMPT_SETTLE: Duration = Duration::from_millis(500);

async fn read_until(
    stream: &mut TcpStream,
    parser: &mut TelnetParser,
    transcript: &mut Vec<u8>,
    needles: &[&str],
) -> Result<(), RemoteFailure> {
    let mut raw = [0_u8; 4096];
    let mut settled_at: Option<tokio::time::Instant> = None;
    loop {
        if let Some(deadline) = settled_at
            && tokio::time::Instant::now() >= deadline
        {
            if active_line_matches(transcript, needles) {
                return Ok(());
            }
            settled_at = None;
        }
        let read_result = if let Some(deadline) = settled_at {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => None,
                res = stream.read(&mut raw) => Some(res),
            }
        } else {
            Some(stream.read(&mut raw).await)
        };
        let Some(res) = read_result else {
            if active_line_matches(transcript, needles) {
                return Ok(());
            }
            settled_at = None;
            continue;
        };
        let count =
            res.map_err(|error| RemoteFailure::new("TELNET_READ_FAILED", error.to_string()))?;
        if count == 0 {
            return Err(RemoteFailure::new(
                "TELNET_CLOSED",
                "The Telnet server closed the connection.",
            ));
        }
        let parsed = parser.consume(&raw[..count]);
        if !parsed.replies.is_empty() {
            stream
                .write_all(&parsed.replies)
                .await
                .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))?;
        }
        if parsed.data.is_empty() {
            // Control-only Telnet traffic (e.g. IAC NOP) adds no display text
            // and must not postpone settlement of an already matched prompt.
            // Explicit `IAC GA` confirms readiness immediately.
            if parsed.saw_ga
                && (active_line_matches(transcript, needles)
                    || crlf_ga_line_matches(transcript, needles))
            {
                return Ok(());
            }
            continue;
        }
        let remaining = MAX_CAPTURE_BYTES.saturating_sub(transcript.len());
        transcript.extend_from_slice(&parsed.data[..parsed.data.len().min(remaining)]);
        if transcript.len() >= MAX_CAPTURE_BYTES {
            return Err(RemoteFailure::new(
                "OUTPUT_LIMIT",
                "Telnet output exceeded the one-megabyte safety limit.",
            ));
        }
        if parsed.saw_ga
            && (active_line_matches(transcript, needles)
                || crlf_ga_line_matches(transcript, needles))
        {
            return Ok(());
        }
        settled_at = active_line_matches(transcript, needles)
            .then(|| tokio::time::Instant::now() + PROMPT_SETTLE);
    }
}

#[derive(Default)]
struct TelnetParser {
    state: ParserState,
    /// True immediately after a data `CR` (`\r`) so RFC 854 `CR NUL` padding
    /// is consumed cleanly even across TCP packet boundaries or IAC commands.
    after_cr: bool,
    naws: Option<(u16, u16)>,
    naws_enabled: bool,
}

#[derive(Default)]
enum ParserState {
    #[default]
    Data,
    Command,
    Option(u8),
    Subnegotiation,
    SubnegotiationCommand,
}

struct ParsedChunk {
    data: Vec<u8>,
    replies: Vec<u8>,
    saw_ga: bool,
}

impl TelnetParser {
    fn device() -> Self {
        Self {
            state: ParserState::Data,
            after_cr: false,
            naws: Some((2048, 512)),
            naws_enabled: false,
        }
    }

    fn consume(&mut self, bytes: &[u8]) -> ParsedChunk {
        let mut data = Vec::with_capacity(bytes.len());
        let mut replies = Vec::new();
        let mut saw_ga = false;
        for byte in bytes.iter().copied() {
            self.state = match self.state {
                ParserState::Data if byte == IAC => ParserState::Command,
                ParserState::Data => {
                    if self.after_cr {
                        self.after_cr = false;
                        if byte == 0x00 {
                            continue;
                        }
                    }
                    saw_ga = false;
                    if byte == b'\r' {
                        self.after_cr = true;
                    }
                    data.push(byte);
                    ParserState::Data
                }
                ParserState::Command if byte == IAC => {
                    self.after_cr = false;
                    saw_ga = false;
                    data.push(IAC);
                    ParserState::Data
                }
                ParserState::Command if byte == GA => {
                    saw_ga = true;
                    ParserState::Data
                }
                ParserState::Command if matches!(byte, DO | DONT | WILL | WONT) => {
                    ParserState::Option(byte)
                }
                ParserState::Command if byte == SB => ParserState::Subnegotiation,
                ParserState::Command => ParserState::Data,
                ParserState::Option(command) => {
                    // Repeated requests for the current state need no reply.
                    // In particular, never acknowledge a refusal with another refusal.
                    if command == DO && byte == NAWS && self.naws_enabled {
                        // The advertised dimensions are fixed for this terminal.
                    } else if command == DO
                        && byte == NAWS
                        && let Some((cols, rows)) = self.naws
                    {
                        self.naws_enabled = true;
                        replies.extend_from_slice(&[IAC, WILL, NAWS, IAC, SB, NAWS]);
                        for part in [cols.to_be_bytes(), rows.to_be_bytes()] {
                            for value in part {
                                replies.push(value);
                                if value == IAC {
                                    replies.push(IAC);
                                }
                            }
                        }
                        replies.extend_from_slice(&[IAC, SE]);
                    } else if command == DONT && byte == NAWS && self.naws_enabled {
                        self.naws_enabled = false;
                        replies.extend_from_slice(&[IAC, WONT, NAWS]);
                    } else if matches!(command, DO | WILL) {
                        replies.extend_from_slice(&[
                            IAC,
                            if command == DO { WONT } else { DONT },
                            byte,
                        ]);
                    }
                    ParserState::Data
                }
                ParserState::Subnegotiation if byte == IAC => ParserState::SubnegotiationCommand,
                ParserState::Subnegotiation => ParserState::Subnegotiation,
                ParserState::SubnegotiationCommand if byte == SE => ParserState::Data,
                ParserState::SubnegotiationCommand => ParserState::Subnegotiation,
            };
        }
        ParsedChunk {
            data,
            replies,
            saw_ga,
        }
    }
}

async fn bounded<T, F>(
    duration: Option<Duration>,
    code: &'static str,
    message: &'static str,
    future: F,
) -> Result<T, RemoteFailure>
where
    F: Future<Output = Result<T, RemoteFailure>>,
{
    if let Some(duration) = duration {
        tokio::time::timeout(duration, future)
            .await
            .map_err(|_| RemoteFailure::new(code, message))?
    } else {
        future.await
    }
}
