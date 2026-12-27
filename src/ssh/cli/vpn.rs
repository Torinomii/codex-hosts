//! Fixed, non-submitting context help and one-target DCFOS maintenance.
//! An incomplete help response never authorizes an execution.
use std::net::Ipv4Addr;
use std::time::Duration;

use super::{RemoteFailure, ServerKeyObserver, client, config, open_shell};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Topic {
    ClearIsakmpSa,
    /// Help only. The documentation address is fixed and takes no target.
    ClearIsakmpSaAfterIp,
    ClearIpsecSa,
    ShowSession,
    ShowSessionId,
    ClearSession,
    ClearSessionId,
}

#[derive(Clone, Copy, Debug, Deserialize, schemars::JsonSchema)]
pub(crate) enum ClearTopic {
    #[serde(rename = "clear_isakmp_sa")]
    IsakmpSa,
    #[serde(rename = "clear_ipsec_sa")]
    IpsecSa,
    #[serde(rename = "clear_session_id")]
    SessionId,
}

impl From<ClearTopic> for Topic {
    fn from(topic: ClearTopic) -> Self {
        match topic {
            ClearTopic::IsakmpSa => Self::ClearIsakmpSa,
            ClearTopic::IpsecSa => Self::ClearIpsecSa,
            ClearTopic::SessionId => Self::ClearSessionId,
        }
    }
}

impl Topic {
    pub(super) fn prefix(self) -> &'static str {
        match self {
            Self::ClearIsakmpSa => "clear isakmp sa",
            Self::ClearIsakmpSaAfterIp => "clear isakmp sa 192.0.2.1",
            Self::ClearIpsecSa => "clear ipsec sa",
            Self::ShowSession => "show session",
            Self::ShowSessionId => "show session id",
            Self::ClearSession => "clear session",
            Self::ClearSessionId => "clear session id",
        }
    }

    pub(crate) fn help(self) -> String {
        format!("{} ?", self.prefix())
    }

    pub(crate) async fn read_help(
        self,
        session: &client::Handle<ServerKeyObserver>,
    ) -> Result<Vec<String>, RemoteFailure> {
        super::help::read(config_shell(session).await?, self.prefix()).await
    }
}

async fn config_shell(
    session: &client::Handle<ServerKeyObserver>,
) -> Result<super::Shell, RemoteFailure> {
    let mut shell = open_shell(session, 160).await?;
    let name = shell
        .prompt
        .strip_suffix('#')
        .filter(|n| !n.starts_with('<'))
        .ok_or_else(|| {
            RemoteFailure::new(
                "CLI_PROMPT_MISMATCH",
                "An SSH device execution prompt is required.",
            )
        })?;
    let expected = format!("{name}(config)#");
    config::checked_line(&mut shell, "configure", &expected)
        .await
        .map_err(|(code, reason)| {
            RemoteFailure::new(
                code,
                format!("Could not confirm global configuration mode (stage=configure, reason={reason}). No VPN operation was sent."),
            )
        })?;
    shell.prompt = expected;
    Ok(shell)
}

fn number(text: &str, hex: bool) -> Option<u32> {
    if hex && let Some(digits) = text.strip_prefix("0x") {
        if digits.len() > 8 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return u32::from_str_radix(digits, 16).ok();
    }
    text.parse::<u32>()
        .ok()
        .filter(|value| value.to_string() == text)
}

pub(crate) struct Target {
    topic: Topic,
    argument: String,
}

impl Target {
    pub(crate) fn new(topic: Topic, target: String) -> Result<Self, RemoteFailure> {
        let valid = match topic {
            Topic::ClearIsakmpSa => target.parse::<Ipv4Addr>().is_ok_and(|ip| {
                ip.to_string() == target
                    && !ip.is_unspecified()
                    && !ip.is_broadcast()
                    && !ip.is_multicast()
                    && !ip.is_loopback()
                    && (1..224).contains(&ip.octets()[0])
            }),
            Topic::ClearIpsecSa | Topic::ClearSessionId => {
                number(&target, matches!(topic, Topic::ClearIpsecSa)).is_some_and(|n| n > 0)
            }
            _ => false,
        };
        if !valid {
            return Err(RemoteFailure::new(
                "INVALID_CLI_TARGET",
                "Expected one explicit IPv4 peer or a positive decimal ID, with 0x hexadecimal also accepted for clear_ipsec_sa.",
            ));
        }
        Ok(Self {
            topic,
            argument: target,
        })
    }

    pub(crate) fn command(&self) -> String {
        format!("{} {}", self.topic.prefix(), self.argument)
    }

    // Require a typed next argument. A literal "id", free-form prose or
    // <cr> alone does not prove a positional target is accepted.
    fn supported(&self, lines: &[String]) -> bool {
        if matches!(self.topic, Topic::ClearSessionId) {
            // Some DCFOS builds omit the range. Only this single field and
            // exact description identify the positive decimal ID checked by new().
            // Never let a second line (even a valid range) override ambiguity.
            let [line] = lines else {
                return false;
            };
            let line = line.trim_matches([' ', '\t']);
            if let Some(description) = line.strip_prefix("NUMBER") {
                return description.starts_with([' ', '\t'])
                    && description.trim_start_matches([' ', '\t']) == "Session ID value";
            }
        }
        lines
            .iter()
            .filter_map(|line| line.split_ascii_whitespace().next())
            .any(|token| {
                let token = token
                    .strip_prefix('<')
                    .and_then(|s| s.strip_suffix('>'))
                    .unwrap_or(token);
                if matches!(self.topic, Topic::ClearIsakmpSa) {
                    return token.eq_ignore_ascii_case("A.B.C.D");
                }
                let Some((low, high)) = token.split_once('-') else {
                    return false;
                };
                let (Some(low), Some(high), Some(value)) = (
                    number(low, true),
                    number(high, true),
                    number(&self.argument, true),
                ) else {
                    return false;
                };
                (low..=high).contains(&value)
            })
    }

    pub(crate) async fn verify_help(
        &self,
        session: &client::Handle<ServerKeyObserver>,
    ) -> Result<(), RemoteFailure> {
        let hints = self.topic.read_help(session).await?;
        if !self.supported(&hints) {
            return Err(RemoteFailure::new(
                "CLI_SYNTAX_UNVERIFIED",
                "Context help did not confirm the required target type and range. Nothing was submitted.",
            ));
        }
        Ok(())
    }

    pub(crate) async fn apply_verified(
        &self,
        session: &client::Handle<ServerKeyObserver>,
    ) -> Result<(), RemoteFailure> {
        // Never press Enter on the help channel. A fresh PTY gets only the
        // validated, fully targeted line. No retries or confirmation answers.
        let mut shell = config_shell(session).await?;
        let expected = shell.prompt.clone();
        let result = config::checked_line(&mut shell, &self.command(), &expected).await.map_err(|(code, reason)| {
            RemoteFailure::new(code, format!("The targeted operation may have taken effect (reason={reason}). Verify state read-only and do not replay."))
        });
        let _ = tokio::time::timeout(Duration::from_secs(1), shell.close()).await;
        result
    }

    #[cfg(test)]
    pub(crate) async fn execute(
        &self,
        session: &client::Handle<ServerKeyObserver>,
    ) -> Result<(), RemoteFailure> {
        self.verify_help(session).await?;
        self.apply_verified(session).await
    }
}

pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests;
