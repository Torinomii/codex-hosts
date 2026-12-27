//! A single reviewed DCFOS NAT session. There is deliberately no raw-input,
//! pager, confirmation, save, reconnect or replay path here.
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;

use super::{
    ChannelMsg, RemoteFailure, ServerKeyObserver, Shell, TerminalLine, client, open_shell,
};

const MAX_STEPS: usize = 32;
const PROMPT_QUIET: Duration = Duration::from_millis(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Exec,
    Config,
    Vrouter,
}

impl Mode {
    fn suffix(self) -> &'static str {
        match self {
            Self::Exec => "#",
            Self::Config => "(config)#",
            Self::Vrouter => "(config-vrouter)#",
        }
    }
}

pub(crate) struct Plan {
    commands: Vec<String>,
    modes: Vec<Mode>,
    digest: String,
}

impl Plan {
    pub(crate) fn parse(commands: Vec<String>) -> Result<Self, RemoteFailure> {
        if !(1..=MAX_STEPS).contains(&commands.len()) {
            return Err(RemoteFailure::new(
                "INVALID_CLI_PLAN",
                "Expected 1 to 32 device commands.",
            ));
        }
        let mut modes = Vec::with_capacity(commands.len());
        let mut mode = Mode::Exec;
        for (index, command) in commands.iter().enumerate() {
            let invalid = || {
                RemoteFailure::new(
                    "INVALID_CLI_PLAN",
                    format!(
                        "Step {} is outside the supported DCFOS NAT syntax or mode. No commands were sent.",
                        index + 1
                    ),
                )
            };
            let words = tokens(command).ok_or_else(invalid)?;
            mode = match (mode, words.as_slice()) {
                (Mode::Exec, ["configure"]) if index == 0 => Mode::Config,
                (Mode::Config, ["ip", "vrouter", _]) => Mode::Vrouter,
                (Mode::Vrouter, ["dnatrule" | "snatrule", _, ..]) => Mode::Vrouter,
                (Mode::Vrouter, ["no", "dnatrule" | "snatrule", "id", id])
                    if id.parse::<u32>().is_ok_and(|value| value > 0) =>
                {
                    Mode::Vrouter
                }
                (Mode::Vrouter, ["exit"]) => Mode::Config,
                (Mode::Config, ["exit"]) => Mode::Exec,
                (Mode::Vrouter | Mode::Config, ["end"]) => Mode::Exec,
                _ => return Err(invalid()),
            };
            modes.push(mode);
        }
        use std::fmt::Write as _;
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(commands.join("\n").as_bytes()) {
            write!(&mut digest, "{byte:02x}").expect("formatting hex into a String cannot fail");
        }
        Ok(Self {
            commands,
            modes,
            digest,
        })
    }

    pub(crate) fn commands(&self) -> &[String] {
        &self.commands
    }

    pub(crate) fn preview(&self, call_id: Uuid, alias: &str) -> Report {
        Report {
            status: "preview",
            alias: alias.to_owned(),
            progress: Progress {
                call_id,
                plan_sha256: self.digest.clone(),
                total: self.commands.len(),
                completed: 0,
                attempted_step: None,
                rule_ids: Vec::new(),
            },
            expected_modes: self.modes.clone(),
        }
    }

    pub(crate) async fn run(
        &self,
        session: &client::Handle<ServerKeyObserver>,
        alias: &str,
        call_id: Uuid,
        budget: Duration,
    ) -> Result<Report, RemoteFailure> {
        let deadline = Instant::now() + budget;
        let mut shell = timeout_at(deadline, open_shell(session, 2048))
            .await
            .map_err(|_| {
                RemoteFailure::new(
                    "COMMAND_TIMEOUT",
                    "Timed out waiting for the initial CLI prompt. No commands were sent.",
                )
            })??;
        let result = self.run_steps(&mut shell, alias, call_id, deadline).await;
        let _ = timeout(Duration::from_secs(1), shell.close()).await;
        result
    }

    async fn run_steps(
        &self,
        shell: &mut Shell,
        alias: &str,
        call_id: Uuid,
        deadline: Instant,
    ) -> Result<Report, RemoteFailure> {
        let name = shell
            .prompt
            .strip_suffix('#')
            .filter(|name| !name.starts_with('<'))
            .ok_or_else(|| {
                RemoteFailure::new(
                    "CLI_PROMPT_MISMATCH",
                    "Expected a privileged device prompt. No commands were sent.",
                )
            })?
            .to_owned();

        let mut report = self.preview(call_id, alias);
        for (index, (command, mode)) in self.commands.iter().zip(&self.modes).enumerate() {
            let step = index + 1;
            let expected = format!("{name}{}", mode.suffix());
            let audit = |status, code| {
                crate::logging::record("ssh", "cli_config_step", || {
                    crate::logging::Fields {
                        call_id: Some(call_id),
                        host: Some(alias),
                        status: Some(status),
                        error_code: code,
                        ..Default::default()
                    }
                    .with_metrics(serde_json::json!({
                        "step": step, "total": self.commands.len(), "mode": mode,
                        "plan_sha256": self.digest,
                    }))
                });
            };
            if Instant::now() >= deadline {
                let mut error = RemoteFailure::new(
                    "COMMAND_TIMEOUT",
                    "The CLI deadline elapsed before the next step. Check device state before any further action.",
                );
                error.cli_progress = Some(Box::new(report.progress));
                return Err(error);
            }
            audit("started", None);
            report.progress.attempted_step = Some(step);
            let outcome = timeout_at(
                deadline,
                send_step(
                    shell,
                    command,
                    &expected,
                    step,
                    &mut report.progress.rule_ids,
                ),
            )
            .await
            .unwrap_or(Err(("COMMAND_TIMEOUT", "response_timeout")));
            if let Err((code, reason)) = outcome {
                audit("failed", Some(code));
                let mut error = RemoteFailure::new(
                    code,
                    format!(
                        "Stopped at step {step} after {index} confirmed steps (reason={reason}). This step may have taken effect. Check state read-only. Do not replay."
                    ),
                );
                error.cli_progress = Some(Box::new(report.progress));
                return Err(error);
            }
            audit("completed", None);
            report.progress.completed = step;
            report.progress.attempted_step = None;
            shell.prompt = expected;
        }
        report.status = "ok";
        Ok(report)
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Progress {
    call_id: Uuid,
    plan_sha256: String,
    total: usize,
    pub(crate) completed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempted_step: Option<usize>,
    rule_ids: Vec<RuleId>,
}

#[derive(Clone, Debug, Serialize)]
struct RuleId {
    step: usize,
    kind: &'static str,
    id: u32,
}

#[derive(Debug, Serialize)]
pub(crate) struct Report {
    pub(crate) status: &'static str,
    alias: String,
    #[serde(flatten)]
    pub(crate) progress: Progress,
    expected_modes: Vec<Mode>,
}

// Double quotes can group object names. No escapes, controls, operators,
// continuation characters, interactive help, or open quotes across steps.
fn tokens(mut line: &str) -> Option<Vec<&str>> {
    if line.is_empty()
        || line.len() > 1024
        || line.trim() != line
        || !line
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" ._:/-,@\"".contains(&c))
    {
        return None;
    }
    let mut words = Vec::new();
    while !line.is_empty() {
        let end = if let Some(rest) = line.strip_prefix('"') {
            let end = rest.find('"')?;
            if rest[..end].trim().is_empty() {
                return None;
            }
            end + 2
        } else {
            let end = line.find(' ').unwrap_or(line.len());
            if line[..end].contains('"') {
                return None;
            }
            end
        };
        let (word, rest) = line.split_at(end);
        if !rest.is_empty() && !rest.starts_with(' ') {
            return None;
        }
        if matches!(
            word.trim_matches('"').to_ascii_lowercase().as_str(),
            "save"
                | "write"
                | "copy"
                | "commit"
                | "reboot"
                | "reload"
                | "password"
                | "passphrase"
                | "secret"
                | "key"
                | "token"
                | "community"
                | "private-key"
                | "pre-shared-key"
        ) {
            return None;
        }
        words.push(word);
        line = rest.trim_start_matches(' ');
    }
    Some(words)
}

fn assigned_id(text: &str, command: &str, step: usize) -> Option<RuleId> {
    let kind = match command.split_ascii_whitespace().next()? {
        "dnatrule" => "dnat",
        "snatrule" => "snat",
        _ => return None,
    };
    let lower = text.to_ascii_lowercase();
    let (label, number) = lower.split_once('=')?;
    let label = label.trim_end();
    if label != "rule id" && label != format!("{kind} rule id") {
        return None;
    }
    let number = number.trim().trim_end_matches('.');
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let id = number.parse().ok()?;
    (id > 0).then_some(RuleId { step, kind, id })
}

pub(super) async fn checked_line(
    shell: &mut Shell,
    command: &str,
    expected: &str,
) -> Result<(), (&'static str, &'static str)> {
    send_step(shell, command, expected, 1, &mut Vec::new()).await
}

async fn send_step(
    shell: &mut Shell,
    command: &str,
    expected: &str,
    step: usize,
    ids: &mut Vec<RuleId>,
) -> Result<(), (&'static str, &'static str)> {
    shell
        .writer
        .data(format!("{command}\r").as_bytes())
        .await
        .map_err(|_| ("CLI_WRITE_FAILED", "line_write"))?;
    let mut line = TerminalLine::new(2048);
    let mut echoed = false;
    let mut prompt = false;
    let mut notices = 0;
    loop {
        // A prompt can be split, or followed by another packet containing an
        // error. Consume the whole response, including the tail of each packet.
        let active = line.bytes.trim_ascii();
        let candidate = line.settled() && echoed && active == expected.as_bytes();
        let interactive = super::pager_prompt(active)
            || super::device::needs_reply(active)
            || active.ends_with(b"?")
            || active.ends_with(b":");
        let unexpected = active.ends_with(b"#")
            || active.ends_with(b">")
            || (active.starts_with(b"[") && active.ends_with(b"]"));
        let message = if prompt || candidate || interactive || unexpected {
            match timeout(PROMPT_QUIET, shell.reader.wait()).await {
                Ok(message) => message,
                Err(_) if !line.settled() => return Err(("CLI_INCOMPLETE", "partial_control")),
                Err(_) if interactive => {
                    return Err(("CLI_INTERACTION_REQUIRED", "interactive_prompt"));
                }
                Err(_) if prompt && !active.is_empty() => {
                    return Err(("CLI_UNEXPECTED_OUTPUT", "after_prompt"));
                }
                Err(_) if !candidate && unexpected => {
                    return Err(("CLI_PROMPT_MISMATCH", "unexpected_view"));
                }
                Err(_) => return Ok(()),
            }
        } else {
            shell.reader.wait().await
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                for &byte in data.iter() {
                    if line.feed(byte) {
                        let text = std::str::from_utf8(line.bytes.trim_ascii())
                            .map_err(|_| ("CLI_UNEXPECTED_OUTPUT", "invalid_encoding"))?;
                        if !text.is_empty() {
                            if super::device::is_unsolicited_notification(text) {
                                notices += 1;
                                if notices > 16 {
                                    return Err(("CLI_UNEXPECTED_OUTPUT", "notice_limit"));
                                }
                                line.clear();
                                continue;
                            }
                            if super::device::needs_reply(text.as_bytes())
                                || super::pager_prompt(text.as_bytes())
                                || text.ends_with('?')
                            {
                                return Err(("CLI_INTERACTION_REQUIRED", "interactive_line"));
                            }
                            if prompt {
                                return Err((classify(text), "after_prompt"));
                            }
                            if !echoed
                                && (text == command
                                    || text
                                        .strip_prefix(&shell.prompt)
                                        .is_some_and(|s| s.trim_start() == command))
                            {
                                echoed = true;
                            } else if echoed && text == expected {
                                prompt = true;
                            } else if echoed
                                && let Some(assigned) = assigned_id(text, command, step)
                            {
                                if ids.last().is_some_and(|item| item.step == step) {
                                    return Err(("CLI_UNEXPECTED_OUTPUT", "duplicate_rule_id"));
                                }
                                ids.push(assigned);
                            } else if !echoed || !matches!(text, "OK" | "Success" | "Success.") {
                                return Err((
                                    classify(text),
                                    if echoed { "after_echo" } else { "before_echo" },
                                ));
                            }
                        }
                        line.clear();
                    }
                    if line.clipped {
                        return Err(("CLI_UNEXPECTED_OUTPUT", "line_limit"));
                    }
                }
            }
            Some(ChannelMsg::ExtendedData { .. } | ChannelMsg::Failure) => {
                return Err(("CLI_REJECTED", "channel_diagnostic"));
            }
            Some(ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err(("CLI_INCOMPLETE", "channel_ended")),
        }
    }
}

fn classify(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if line.ends_with('#') || line.ends_with('>') {
        "CLI_PROMPT_MISMATCH"
    } else if line.starts_with('%')
        || [
            "error",
            "invalid",
            "fail",
            "denied",
            "unknown",
            "incomplete",
            "ambiguous",
            "not found",
            "unrecognized",
        ]
        .iter()
        .any(|part| lower.contains(part))
    {
        "CLI_REJECTED"
    } else {
        "CLI_UNEXPECTED_OUTPUT"
    }
}
