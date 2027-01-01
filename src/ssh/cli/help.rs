//! Non-submitting SSH context help. Each request owns a fresh PTY.
//! Exec topics never enter configuration mode or use a line writer.
use super::{
    ChannelMsg, RemoteFailure, ServerKeyObserver, Shell, TerminalLine, client, open_shell,
    pager_prompt, vpn,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ExecTopic {
    Debug,
    DebugDp,
    DebugDpFilter,
    DebugDpFilterProto,
    DebugDpBasic,
    UndebugDp,
    UndebugDpFilter,
    UndebugDpFilterId,
    UndebugDpBasic,
    ShowDp,
    ShowDebug,
    ShowLogging,
    ShowLoggingDebug,
}

impl ExecTopic {
    fn prefix(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::DebugDp => "debug dp",
            Self::DebugDpFilter => "debug dp filter",
            Self::DebugDpFilterProto => "debug dp filter proto",
            Self::DebugDpBasic => "debug dp basic",
            Self::UndebugDp => "undebug dp",
            Self::UndebugDpFilter => "undebug dp filter",
            Self::UndebugDpFilterId => "undebug dp filter id",
            Self::UndebugDpBasic => "undebug dp basic",
            Self::ShowDp => "show dp",
            Self::ShowDebug => "show debug",
            Self::ShowLogging => "show logging",
            Self::ShowLoggingDebug => "show logging debug",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(untagged)]
pub(crate) enum HelpTopic {
    Exec(ExecTopic),
    Config(vpn::Topic),
}

impl HelpTopic {
    pub(crate) fn keys(self) -> String {
        match self {
            Self::Exec(topic) => format!("{} ?", topic.prefix()),
            Self::Config(topic) => topic.help(),
        }
    }

    pub(crate) fn review(self) -> Vec<String> {
        match self {
            Self::Exec(_) => vec![self.keys()],
            Self::Config(_) => vec!["configure".to_owned(), self.keys()],
        }
    }

    pub(crate) async fn read_help(
        self,
        session: &client::Handle<ServerKeyObserver>,
    ) -> Result<Vec<String>, RemoteFailure> {
        match self {
            Self::Exec(topic) => {
                // open_shell accepts only a plain execution prompt, never a mode suffix.
                let shell = open_shell(session, 160).await?;
                read(shell, topic.prefix()).await
            }
            Self::Config(topic) => topic.read_help(session).await,
        }
    }
}

pub(super) async fn read(
    mut shell: Shell,
    prefix: &'static str,
) -> Result<Vec<String>, RemoteFailure> {
    let bytes = format!("{prefix} ?");
    shell
        .writer
        .data(bytes.as_bytes())
        .await
        .map_err(|_| RemoteFailure::new("CLI_WRITE_FAILED", "Could not request context help."))?;
    let mut response = HelpResponse::new();
    let mut prompt_seen = false;
    loop {
        // A packet boundary is never an end marker. Let the original prompt
        // settle for every topic, including split redraws and trailing options.
        let message = if prompt_seen {
            match tokio::time::timeout(std::time::Duration::from_millis(120), shell.reader.wait())
                .await
            {
                Ok(message) => message,
                Err(_) => break,
            }
        } else {
            shell.reader.wait().await
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                prompt_seen = response.push(&data, &shell.prompt, prefix)?;
            }
            Some(ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err(incomplete()),
        }
    }
    // Do not let the next operation inherit the unfinished input.
    shell.writer.close().await.map_err(|_| incomplete())?;
    shell._close_on_cancel.0 = None;
    Ok(response.lines)
}

fn incomplete() -> RemoteFailure {
    RemoteFailure::new(
        "CLI_HELP_INCOMPLETE",
        "Help did not return a complete, bounded response in the original mode. No help text was submitted as a command.",
    )
}

struct HelpResponse {
    terminal: TerminalLine,
    echoed: bool,
    bytes: usize,
    lines: Vec<String>,
    finished: bool,
    notices: usize,
}

impl HelpResponse {
    fn new() -> Self {
        Self {
            terminal: TerminalLine::new(512),
            echoed: false,
            bytes: 0,
            lines: Vec::new(),
            finished: false,
            notices: 0,
        }
    }

    fn push(&mut self, data: &[u8], prompt: &str, prefix: &str) -> Result<bool, RemoteFailure> {
        let redraw = |line: &str| {
            line.strip_prefix(prompt)
                .is_some_and(|tail| tail.trim().is_empty() || tail.trim() == prefix)
        };
        self.bytes = self.bytes.saturating_add(data.len());
        if self.bytes > 16 * 1024 {
            return Err(incomplete());
        }
        for &byte in data {
            if self.terminal.feed(byte) {
                let line = std::str::from_utf8(self.terminal.bytes.trim_ascii())
                    .map_err(|_| incomplete())?;
                if !line.is_empty() {
                    if super::device::is_unsolicited_notification(line) {
                        self.notices += 1;
                        if self.notices > 16 {
                            return Err(incomplete());
                        }
                    } else if self.finished {
                        return Err(incomplete());
                    } else if !self.echoed {
                        let echo = line.strip_prefix(prompt).unwrap_or(line).trim();
                        if echo.strip_suffix('?').unwrap_or(echo).trim_end() != prefix {
                            return Err(incomplete());
                        }
                        self.echoed = true;
                    } else if redraw(line) && !self.lines.is_empty() {
                        self.finished = true;
                    } else if self.lines.len() >= 64
                        || line.starts_with(prompt)
                        || super::query_error(line)
                        || line.starts_with('%')
                        || line.ends_with('#')
                        || (!line.starts_with('<')
                            && super::device_prompt(line.as_bytes()).is_some())
                        || super::device::is_unambiguous_config_view_prompt(line)
                        || pager_prompt(line.as_bytes())
                        || super::device::needs_reply(line.as_bytes())
                        || line.to_ascii_lowercase().starts_with("error:")
                    {
                        return Err(incomplete());
                    } else {
                        self.lines.push(line.to_owned());
                    }
                }
                self.terminal.clear();
            }
            if self.terminal.clipped {
                return Err(incomplete());
            }
        }
        let visible = self.terminal.bytes.trim_ascii();
        // Credentials and confirmations are checked on completed lines above.
        // A partial keyword or hostname can itself look like a login prompt.
        // An unterminated interaction cannot finish help and never gets a reply.
        if pager_prompt(visible) {
            return Err(incomplete());
        }
        // Firmware may redraw either the prompt or the pending command buffer.
        Ok(self.terminal.settled()
            && self.echoed
            && !self.lines.is_empty()
            && ((self.finished && visible.is_empty())
                || (!self.finished && std::str::from_utf8(visible).is_ok_and(redraw))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_ip_help_accepts_split_redraws_but_never_a_confirmation_as_an_option() {
        let prefix = vpn::Topic::ClearIsakmpSaAfterIp.prefix();
        let prompt = "login(config)#";
        let message = format!("{prompt} {prefix} ?\r\n  <cr>\r\n\x1b[32m{prompt}\x1b[0m {prefix} ");
        for split in 0..=message.len() {
            let mut response = HelpResponse::new();
            let (first, rest) = message.as_bytes().split_at(split);
            response.push(first, prompt, prefix).unwrap();
            assert!(response.push(rest, prompt, prefix).unwrap());
            assert_eq!(response.lines, ["<cr>"]);
        }
        let mut response = HelpResponse::new();
        let pending = format!("{prefix} ?\r\nProceed [y/n]");
        assert!(!response.push(pending.as_bytes(), prompt, prefix).unwrap());
        assert!(
            response
                .push(b"\r\nlogin(config)#", prompt, prefix)
                .is_err()
        );
    }

    #[test]
    fn same_help_at_every_packet_boundary_including_terminal_redraws() {
        for tail in [
            "lab#",
            "lab#\r\n",
            "lab# debug dp\r\n",
            "\x1b[0mlab# \x1b[0m\r\n",
        ] {
            let data = format!("lab# debug dp ?\r\n  basic   status\r\n{tail}");
            for split in 0..=data.len() {
                let mut reply = HelpResponse::new();
                let _ = reply
                    .push(&data.as_bytes()[..split], "lab#", "debug dp")
                    .unwrap();
                assert!(
                    reply
                        .push(&data.as_bytes()[split..], "lab#", "debug dp")
                        .unwrap()
                );
                assert_eq!(reply.lines, ["basic   status"]);
            }
        }
    }

    #[test]
    fn pushed_events_around_help_are_bounded_even_across_packets() {
        let notice = "2026-12-14 17:55:31, Event WARNING@MGMT: signed in\r\n";
        let mut reply = HelpResponse::new();
        let data = format!("{notice}debug dp ?\r\nbasic\r\nlab#\r\n{notice}");
        for byte in data.bytes() {
            reply.push(&[byte], "lab#", "debug dp").unwrap();
        }
        assert!(reply.push(b"", "lab#", "debug dp").unwrap());
        assert_eq!(reply.lines, ["basic"]);
        assert!(
            reply
                .push(notice.repeat(15).as_bytes(), "lab#", "debug dp")
                .is_err()
        );
    }

    #[test]
    fn no_extra_options_or_partial_terminal_control_after_prompt() {
        let mut reply = HelpResponse::new();
        assert!(
            reply
                .push(b"debug dp ?\r\nbasic\r\nlab#", "lab#", "debug dp")
                .unwrap()
        );
        assert!(!reply.push(b"\x1b[", "lab#", "debug dp").unwrap());
        assert!(
            reply
                .push(b"0m\r\nall\r\nlab#", "lab#", "debug dp")
                .is_err()
        );
        for line in ["wrong ?", "debug dp basic ?"] {
            assert!(
                HelpResponse::new()
                    .push(
                        format!("{line}\r\nbasic\r\nlab#").as_bytes(),
                        "lab#",
                        "debug dp"
                    )
                    .is_err()
            );
        }
        // Foreign completed prompt alongside a valid option must be rejected.
        assert!(
            HelpResponse::new()
                .push(
                    b"login(config)# clear isakmp sa ?\r\nother>\r\n  A.B.C.D  Peer IP\r\nlogin(config)#",
                    "login(config)#",
                    "clear isakmp sa"
                )
                .is_err()
        );
    }
}
