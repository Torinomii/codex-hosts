//! Pure, table-driven Telnet prompt rendering and authentication outcome
//! classification: distinguishes credential re-prompts and explicit login
//! failures from post-login banners, redrawn prompts, and historical
//! failure-counter summaries across Unix and multi-vendor network devices.

use crate::model::HostProfile;
use crate::ssh::RemoteFailure;

/// Text a login program prints when it rejects the credentials; `login`
/// delays it by a few seconds, so it can arrive after the command was sent.
const LOGIN_FAILURE_TEXTS: [&str; 11] = [
    "login incorrect",
    "authentication failed",
    "authentication failure",
    "access denied",
    "% bad passwords",
    "% bad password",
    "login failed",
    "error: failed to pass the authentication",
    "invalid username or password",
    "error: password error",
    "invalid login",
];

const DEFAULT_LOGIN_PROMPTS: &[&str] = &["login:", "username:", "user:"];
const DEFAULT_PASSWORD_PROMPTS: &[&str] = &["password:"];

pub(super) struct LoginPrompts {
    pub(super) login: Vec<String>,
    pub(super) password: Vec<String>,
}

/// Profile overrides replace the default prompt list; an empty override keeps
/// the defaults so a half-filled form never makes a login impossible.
pub(super) fn login_prompts(profile: &HostProfile) -> LoginPrompts {
    let custom = profile.advanced.telnet_prompts.as_ref();
    let pick = |value: Option<&str>, defaults: &[&str]| -> Vec<String> {
        match value.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value) => vec![value.to_owned()],
            None => defaults.iter().map(|value| (*value).to_owned()).collect(),
        }
    };
    LoginPrompts {
        login: pick(custom.map(|c| c.login.as_str()), DEFAULT_LOGIN_PROMPTS),
        password: pick(
            custom.map(|c| c.password.as_str()),
            DEFAULT_PASSWORD_PROMPTS,
        ),
    }
}

pub(super) fn matches_prompt_line(line: &str, needle: &str) -> bool {
    if line == needle {
        return true;
    }
    let Some(head) = line.strip_suffix(needle) else {
        return false;
    };
    if !head.ends_with(char::is_whitespace) {
        return false;
    }
    // Never accept multi-word prose (e.g. `Never share your password:`) or
    // arbitrary English words (e.g. `Forgot password:`) before a prompt suffix.
    // Exact matches (including multi-word custom prompts) already returned above.
    let prefix = head.trim();
    if prefix.is_empty() || prefix.contains(char::is_whitespace) {
        return false;
    }
    if matches!(
        prefix,
        "enter"
            | "login"
            | "user"
            | "local"
            | "vty"
            | "console"
            | "enable"
            | "radius"
            | "tacacs"
            | "aaa"
            | "telnet"
            | "ssh"
            | "system"
            | "switch"
            | "router"
            | "device"
            | "account"
            | "admin"
    ) {
        return true;
    }
    // Possessive user prompt (e.g. `admin's password:`, `root@host's password:`).
    if let Some(owner) = prefix.strip_suffix("'s") {
        return !owner.is_empty()
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:@/".contains(&b));
    }
    // Linux/BSD telnetd emits `<hostname> login:` before `login:` only.
    if needle == "login:"
        && !matches!(
            prefix,
            "last" | "failed" | "invalid" | "wrong" | "forgot" | "your" | "my" | "the" | "no"
        )
    {
        return prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    }
    false
}

/// Renders a single raw active line applying carriage-return (`\r`),
/// backspace (`\x08`), and ANSI CSI erase-in-line (`\x1b[K`, `\x1b[0K`,
/// `\x1b[1K`, `\x1b[2K`) semantics while stripping all other ANSI/OSC escapes,
/// so redrawn prompts like `Checking...\r\x1b[2KPassword: ` match reliably.
pub(super) fn render_active_line(raw: &[u8]) -> String {
    let mut line: Vec<u8> = Vec::with_capacity(raw.len());
    let mut cursor: usize = 0;
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            0x00 => {
                // Ignore NVT CR-NUL padding bytes if present in raw transcripts.
                i += 1;
            }
            b'\r' => {
                cursor = 0;
                i += 1;
            }
            0x08 => {
                cursor = cursor.saturating_sub(1);
                i += 1;
            }
            0x1b => {
                i += 1;
                if i >= raw.len() {
                    break;
                }
                match raw[i] {
                    b'[' => {
                        i += 1;
                        let params_start = i;
                        while i < raw.len() && !(0x40..=0x7e).contains(&raw[i]) {
                            i += 1;
                        }
                        if i < raw.len() {
                            let final_byte = raw[i];
                            let params = &raw[params_start..i];
                            i += 1;
                            if final_byte == b'K' {
                                match params {
                                    b"" | b"0" => line.truncate(cursor),
                                    b"1" => {
                                        let end = cursor.saturating_add(1).min(line.len());
                                        for byte in &mut line[..end] {
                                            *byte = b' ';
                                        }
                                    }
                                    b"2" => {
                                        // Per ECMA-48 / VT100, CSI 2K erases the
                                        // entire line without moving the cursor.
                                        line.clear();
                                    }
                                    _ => {}
                                }
                            } else if final_byte == b'D' {
                                let count = std::str::from_utf8(params)
                                    .ok()
                                    .and_then(|s| s.split(';').next())
                                    .and_then(|s| s.parse::<usize>().ok())
                                    .unwrap_or(1)
                                    .max(1);
                                cursor = cursor.saturating_sub(count);
                            }
                        }
                    }
                    b']' => {
                        i += 1;
                        while i < raw.len() {
                            if raw[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if raw[i] == 0x1b && i + 1 < raw.len() && raw[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    0x20..=0x2f => {
                        while i < raw.len() && (0x20..=0x2f).contains(&raw[i]) {
                            i += 1;
                        }
                        if i < raw.len() {
                            i += 1;
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            byte => {
                if cursor < line.len() {
                    line[cursor] = byte;
                } else {
                    while line.len() < cursor {
                        line.push(b' ');
                    }
                    line.push(byte);
                }
                cursor += 1;
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&line).into_owned()
}

pub(super) fn render_lines(raw: &[u8]) -> String {
    let mut rendered = String::with_capacity(raw.len());
    for (idx, part) in raw.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            rendered.push('\n');
        }
        rendered.push_str(&render_active_line(part));
    }
    rendered
}

/// Matches prompts only on the active (last) line so historical banner lines
/// such as `Last login: yesterday` or prose such as `Never share your password:`
/// never trigger early credential writes.
pub(super) fn active_line_matches(transcript: &[u8], needles: &[&str]) -> bool {
    let last = transcript
        .rsplit(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    let line = render_active_line(last).trim().to_ascii_lowercase();
    needles
        .iter()
        .any(|needle| matches_prompt_line(&line, &needle.to_ascii_lowercase()))
}

/// Recognizes an exact prompt immediately preceding a single terminating
/// CRLF/LF when the server explicitly signalled readiness with `IAC GA`.
pub(super) fn crlf_ga_line_matches(transcript: &[u8], needles: &[&str]) -> bool {
    let Some(before_newline) = transcript
        .strip_suffix(b"\r\n")
        .or_else(|| transcript.strip_suffix(b"\n"))
    else {
        return false;
    };
    active_line_matches(before_newline, needles)
}

/// Strips our echoed request from pre-begin output, handling both complete
/// echoes (normalizing `\r\n`/`\r` to `\n`) and fragmented multiline echoes
/// where only a prefix of `request` has arrived so far. Partial-prefix
/// matching only anchors at index 0 or right after a line/prompt delimiter so
/// real login failure phrases ending in `'e'` are never truncated.
pub(super) fn strip_echoed_request(
    before_begin: &str,
    request: &str,
    strip_partial_prefix: bool,
) -> String {
    let norm_text = before_begin.replace("\r\n", "\n").replace('\r', "");
    let norm_req = request
        .replace("\r\n", "\n")
        .replace('\r', "")
        .to_ascii_lowercase();
    if norm_req.is_empty() {
        return norm_text;
    }
    let folded_text = norm_text.to_ascii_lowercase();
    if let Some(pos) = folded_text.find(&norm_req) {
        let mut stripped = String::with_capacity(norm_text.len() - norm_req.len());
        stripped.push_str(&norm_text[..pos]);
        stripped.push_str(&norm_text[pos + norm_req.len()..]);
        return stripped;
    }
    if strip_partial_prefix {
        for (pos, _) in norm_text.char_indices() {
            let at_boundary = pos == 0
                || matches!(
                    norm_text.as_bytes()[pos - 1],
                    b'\n' | b' ' | b'\t' | b'$' | b'#' | b'>' | b'%' | b':'
                );
            if at_boundary && norm_req.starts_with(&folded_text[pos..]) {
                return norm_text[..pos].to_owned();
            }
        }
    }
    norm_text
}

#[cfg(test)]
pub(super) fn check_login_failure(transcript: &[u8]) -> Result<(), RemoteFailure> {
    check_login_failure_with_prompts(transcript, None)
}

pub(super) fn check_login_failure_with_prompts(
    transcript: &[u8],
    prompts: Option<&LoginPrompts>,
) -> Result<(), RemoteFailure> {
    check_login_failure_inner(transcript, prompts, true)
}

/// Checks only completed lines (before the final newline) for re-prompts while
/// still rejecting explicit failure phrases immediately, so split post-login
/// banners (e.g. `User:` followed 250 ms later by ` admin\r\nRouter# `) do not
/// trigger false `AUTH_FAILED` before the line finishes.
pub(super) fn check_login_failure_completed(
    transcript: &[u8],
    prompts: Option<&LoginPrompts>,
) -> Result<(), RemoteFailure> {
    check_login_failure_inner(transcript, prompts, false)
}

fn is_numeric_summary_value(value: &str, allow_nonzero: bool) -> bool {
    let value = value.trim().trim_end_matches('.');
    let (is_zero, mut rest) = if let Some(after) = value
        .strip_prefix("none")
        .or_else(|| value.strip_prefix("n/a"))
        .or_else(|| value.strip_prefix('-'))
        .filter(|r| r.is_empty() || !r.as_bytes()[0].is_ascii_alphanumeric())
    {
        if !allow_nonzero {
            return false;
        }
        (false, after.trim_start())
    } else {
        let digit_end = value.bytes().take_while(u8::is_ascii_digit).count();
        if digit_end == 0 {
            return false;
        }
        let digits = &value[..digit_end];
        let after_digits = &value[digit_end..];
        if !after_digits.is_empty() && after_digits.as_bytes()[0].is_ascii_alphanumeric() {
            return false;
        }
        let zero = digits.bytes().all(|b| b == b'0');
        let mut after = after_digits.trim_start();
        for unit in ["times", "time", "attempts", "attempt"] {
            if let Some(after_unit) = after.strip_prefix(unit)
                && (after_unit.is_empty() || !after_unit.as_bytes()[0].is_ascii_alphanumeric())
            {
                after = after_unit.trim_start();
                break;
            }
        }
        (zero, after)
    };
    let has_trailing_historical = if rest.is_empty() {
        false
    } else if let Some(after_hist) = strip_historical_qualifier(rest) {
        rest = after_hist.trim_end_matches('.');
        true
    } else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    allow_nonzero || is_zero || has_trailing_historical
}

fn is_duration_qualifier(text: &str) -> bool {
    let text = text.trim();
    let digit_end = text.bytes().take_while(u8::is_ascii_digit).count();
    if digit_end == 0 {
        return false;
    }
    let unit = text[digit_end..].trim();
    matches!(
        unit,
        "s" | "sec"
            | "secs"
            | "second"
            | "seconds"
            | "m"
            | "min"
            | "mins"
            | "minute"
            | "minutes"
            | "h"
            | "hr"
            | "hrs"
            | "hour"
            | "hours"
            | "d"
            | "day"
            | "days"
            | "w"
            | "wk"
            | "wks"
            | "week"
            | "weeks"
    )
}

fn is_summary_parenthetical(qualifier: &str) -> bool {
    let q = qualifier.trim();
    if q.is_empty() || q.contains('(') {
        return false;
    }
    if matches!(
        q,
        "total"
            | "history"
            | "today"
            | "recent"
            | "all time"
            | "last login"
            | "since boot"
            | "since reboot"
            | "since login"
    ) || is_duration_qualifier(q)
    {
        return true;
    }
    if let Some(rest) = q
        .strip_prefix("last ")
        .or_else(|| q.strip_prefix("past "))
        .or_else(|| q.strip_prefix("in last "))
        .or_else(|| q.strip_prefix("in the last "))
        .or_else(|| q.strip_prefix("in past "))
        .or_else(|| q.strip_prefix("in the past "))
    {
        return is_duration_qualifier(rest)
            || matches!(
                rest.trim(),
                "hour" | "day" | "week" | "month" | "session" | "boot" | "reboot"
            );
    }
    if let Some(rest) = q.strip_prefix("since ") {
        return matches!(
            rest.trim(),
            "last login"
                | "last successful login"
                | "last boot"
                | "last reboot"
                | "boot"
                | "reboot"
                | "startup"
                | "reset"
                | "yesterday"
                | "midnight"
        );
    }
    false
}

fn strip_historical_qualifier(text: &str) -> Option<&str> {
    let text = text.trim_start();
    if let Some(inside) = text.strip_prefix('(')
        && let Some((qualifier, rest_after_paren)) = inside.split_once(')')
        && is_summary_parenthetical(qualifier)
    {
        return Some(rest_after_paren.trim_start());
    }
    let rest = text.strip_prefix("since ")?;
    for anchor in [
        "last successful login",
        "last login",
        "last boot",
        "last reboot",
        "boot",
        "reboot",
        "startup",
        "reset",
        "yesterday",
        "midnight",
    ] {
        if let Some(after) = rest.strip_prefix(anchor)
            && (after.is_empty() || !after.as_bytes()[0].is_ascii_alphanumeric())
        {
            return Some(after.trim_start());
        }
    }
    None
}

fn has_summary_value_after_separator(text: &str) -> bool {
    if let Some(after_sep) = text
        .strip_prefix(':')
        .or_else(|| text.strip_prefix('='))
        .or_else(|| {
            text.strip_prefix("is")
                .filter(|r| r.starts_with(char::is_whitespace))
        })
    {
        return is_numeric_summary_value(after_sep, true);
    }
    is_numeric_summary_value(text, true)
}

/// Returns true when the text after a failure phrase forms a post-login
/// counter summary (e.g. ` count: 0`, `(s): 0 times`, `: 0`,
/// ` since last login: 0`) rather than an explicit authentication rejection
/// (e.g. ` count exceeded`, ` count (since last login): 3 (limit reached)`,
/// `: too many attempts since last login`).
fn is_failure_count_summary(rest: &str) -> bool {
    let (plural_optional, rest) = match rest.strip_prefix("(s)") {
        Some(after) => (true, after),
        None => (false, rest),
    };
    let tail = rest.trim_start();
    if let Some(after_sep) = tail.strip_prefix(':').or_else(|| tail.strip_prefix('='))
        && is_numeric_summary_value(after_sep, plural_optional)
    {
        return true;
    }
    if let Some(after_hist) = strip_historical_qualifier(tail) {
        return has_summary_value_after_separator(after_hist);
    }
    const COUNT_NOUNS: [&str; 8] = [
        "count", "counts", "counter", "counters", "times", "attempts", "total", "number",
    ];
    let Some(after_noun) = COUNT_NOUNS.iter().find_map(|noun| {
        let remainder = tail.strip_prefix(noun)?;
        (remainder.is_empty() || !remainder.as_bytes()[0].is_ascii_alphanumeric())
            .then_some(remainder)
    }) else {
        return false;
    };
    let mut after = after_noun.trim_start();
    if let Some(after_hist) = strip_historical_qualifier(after) {
        after = after_hist;
    }
    has_summary_value_after_separator(after)
}

fn starts_with_failure_phrase(candidate: &str, phrase: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(phrase) else {
        return false;
    };
    // Require a word boundary so post-login summary banners like
    // "Authentication failures since last login: 0" never match, and exclude
    // singular counter banners like "Authentication failure count: 0".
    if rest.is_empty() {
        return true;
    }
    if rest.as_bytes()[0].is_ascii_alphanumeric() {
        return false;
    }
    !is_failure_count_summary(rest)
}

fn strip_one_auth_prefix(line: &str) -> Option<&str> {
    const PREFIXES: [&str; 12] = [
        "error",
        "radius",
        "tacacs+",
        "tacacs",
        "aaa",
        "pam",
        "ldap",
        "kerberos",
        "auth",
        "authentication",
        "telnetd",
        "telnet",
    ];
    PREFIXES.iter().find_map(|prefix| {
        if let Some(after) = line.strip_prefix(prefix)
            && let Some(rest) = after.trim_start().strip_prefix(':')
        {
            let rest = rest.trim_start();
            return (!rest.is_empty()).then_some(rest);
        }
        if let Some(inside) = line.strip_prefix('[')
            && let Some(after) = inside.strip_prefix(prefix)
            && let Some(after_bracket) = after.strip_prefix(']')
        {
            let rest = after_bracket.trim_start();
            let rest = rest.strip_prefix(':').map_or(rest, str::trim_start);
            return (!rest.is_empty()).then_some(rest);
        }
        None
    })
}

fn matches_anchored_failure(trimmed: &str) -> bool {
    let mut current = trimmed;
    for _ in 0..3 {
        if LOGIN_FAILURE_TEXTS
            .iter()
            .any(|text| starts_with_failure_phrase(current, text))
        {
            return true;
        }
        let stripped = current.trim_start_matches(['%', '*', '!', ' ']);
        if stripped != current
            && LOGIN_FAILURE_TEXTS
                .iter()
                .any(|text| starts_with_failure_phrase(stripped, text))
        {
            return true;
        }
        let Some(next) = strip_one_auth_prefix(stripped) else {
            return false;
        };
        current = next;
    }
    false
}

fn check_login_failure_inner(
    transcript: &[u8],
    prompts: Option<&LoginPrompts>,
    after_settle: bool,
) -> Result<(), RemoteFailure> {
    let ended_with_newline = transcript.ends_with(b"\n");
    let default_reprompts = DEFAULT_LOGIN_PROMPTS
        .iter()
        .chain(DEFAULT_PASSWORD_PROMPTS.iter())
        .copied();
    let raw_rendered_lines: Vec<String> = transcript
        .split(|&b| b == b'\n')
        .map(|part| render_active_line(part).trim().to_owned())
        .collect();
    let rendered_lines: Vec<String> = raw_rendered_lines
        .iter()
        .map(|line| line.to_ascii_lowercase())
        .collect();
    let last_raw_index = rendered_lines.len().saturating_sub(1);
    let last_meaningful_index = raw_rendered_lines.iter().rposition(|line| {
        !line.is_empty() && !crate::ssh::device::is_unsolicited_notification(line)
    });
    for (index, line) in rendered_lines.iter().enumerate() {
        let trimmed = line.as_str();
        if trimmed.is_empty() || trimmed.starts_with("last ") {
            continue;
        }
        let line_complete = ended_with_newline || index < last_raw_index;
        let failure_match = (after_settle || line_complete) && matches_anchored_failure(trimmed);
        // Re-prompt matching runs ONLY on the final meaningful rendered line
        // after settlement so historical banner headings (e.g. `User:\r\nadmin\r\nRouter# `)
        // never cause false authentication failures, while redrawn prompts
        // (`Checking...\r\x1b[2KPassword: `) are caught consistently.
        let reprompt_match = after_settle
            && last_meaningful_index == Some(index)
            && (default_reprompts
                .clone()
                .any(|prompt| matches_prompt_line(trimmed, prompt))
                || crate::ssh::device::is_credential_challenge_line(trimmed)
                || prompts.is_some_and(|p| {
                    p.login
                        .iter()
                        .chain(p.password.iter())
                        .map(|prompt| prompt.to_ascii_lowercase())
                        .any(|prompt| matches_prompt_line(trimmed, &prompt))
                }));
        if failure_match || reprompt_match {
            return Err(RemoteFailure::new(
                "AUTH_FAILED",
                "The Telnet server rejected the user name or password.",
            ));
        }
    }
    Ok(())
}
