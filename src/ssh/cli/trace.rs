//! Execution-mode readback only. An empty baseline is necessary, but does
//! not establish exclusive ownership or a payload-free firmware trace mode.
use super::{
    ChannelMsg, RemoteFailure, ServerKeyObserver, Shell, client, open_shell, pager_prompt,
};
use std::time::Duration;

#[derive(Clone, Copy)]
enum Check {
    Debug,
    Filters,
}

impl Check {
    fn command(self) -> &'static str {
        match self {
            Self::Debug => "show debug",
            Self::Filters => "show dp filter",
        }
    }
}

pub(crate) fn review() -> [String; 2] {
    [Check::Debug, Check::Filters].map(|check| check.command().to_owned())
}

fn incomplete() -> RemoteFailure {
    RemoteFailure::new(
        "CLI_TRACE_INCOMPLETE",
        "Could not verify a complete, unpaged status response in the original mode. No trace changes were sent.",
    )
}

/// Deliberately fail closed on terminal rewrites, unknown data, paging and
/// truncation. Never route a device status body into MCP output or audit logs.
fn parse(check: Check, prompt: &str, bytes: &[u8]) -> Result<bool, RemoteFailure> {
    let text = std::str::from_utf8(bytes).map_err(|_| incomplete())?;
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .peekable();
    let mut notices = 0;
    while lines
        .peek()
        .is_some_and(|line| super::device::is_unsolicited_notification(line))
    {
        lines.next();
        notices += 1;
        if notices > 16 {
            return Err(incomplete());
        }
    }
    let echo = lines.next().ok_or_else(incomplete)?.trim_end();
    if echo != check.command()
        && echo.strip_prefix(prompt).map(str::trim_start) != Some(check.command())
    {
        return Err(incomplete());
    }
    loop {
        let tail = lines.next_back().ok_or_else(incomplete)?;
        if tail == prompt {
            break;
        }
        if notices >= 16 || !super::device::is_unsolicited_notification(tail) {
            return Err(incomplete());
        }
        notices += 1;
    }
    let mut dashes = false;
    let mut equals = false;
    let mut other = false;
    for line in lines {
        if super::query_error(line)
            || line.starts_with('%')
            || line.ends_with(['#', '>'])
            || pager_prompt(line.as_bytes())
            || line.ends_with('?')
        {
            return Err(incomplete());
        }
        if line.len() >= 3 && line.bytes().all(|c| c == b'-') {
            dashes = true;
        } else if line.len() >= 3 && line.bytes().all(|c| c == b'=') {
            equals = true;
        } else {
            other = true;
        }
    }
    match check {
        Check::Debug => Ok(!(dashes || equals || other)),
        Check::Filters if other => Ok(false),
        Check::Filters if dashes && equals => Ok(true),
        Check::Filters => Err(incomplete()),
    }
}

fn prompt_received(bytes: &[u8], prompt: &str) -> Result<bool, RemoteFailure> {
    let mut notices = 0;
    for line in bytes.rsplit(|b| *b == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if !std::str::from_utf8(line).is_ok_and(super::device::is_unsolicited_notification) {
            return Ok(line == prompt.as_bytes());
        }
        notices += 1;
        if notices > 16 {
            return Err(incomplete());
        }
    }
    Ok(false)
}

async fn check(shell: &mut Shell, kind: Check) -> Result<bool, RemoteFailure> {
    shell
        .writer
        .data(format!("{}\r", kind.command()).as_bytes())
        .await
        .map_err(|_| incomplete())?;
    let mut bytes = Vec::<u8>::new();
    loop {
        let message = if prompt_received(&bytes, &shell.prompt)? {
            // A split error, a premature EOF or more text invalidates the prompt.
            match tokio::time::timeout(Duration::from_millis(150), shell.reader.wait()).await {
                Err(_) => return parse(kind, &shell.prompt, &bytes),
                Ok(message) => message,
            }
        } else {
            shell.reader.wait().await
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                if bytes.len().saturating_add(data.len()) > 16 * 1024 {
                    return Err(incomplete());
                }
                for &byte in data.iter() {
                    if (bytes.last() == Some(&b'\r') && byte != b'\n')
                        || !matches!(byte, b' '..=b'~' | b'\n' | b'\r' | b'\t')
                    {
                        return Err(incomplete());
                    }
                    bytes.push(byte);
                }
                let tail = bytes
                    .rsplit(|b| *b == b'\n')
                    .next()
                    .unwrap_or_default()
                    .trim_ascii();
                if !std::str::from_utf8(tail).is_ok_and(super::device::is_unsolicited_notification)
                    && (pager_prompt(tail)
                        || tail.ends_with(b"?")
                        || (tail.ends_with(b"#") && tail != shell.prompt.as_bytes()))
                {
                    return Err(incomplete());
                }
            }
            Some(ChannelMsg::Success | ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err(incomplete()),
        }
    }
}

pub(crate) async fn baseline(
    session: &client::Handle<ServerKeyObserver>,
) -> Result<(bool, bool), RemoteFailure> {
    let mut shell = open_shell(session, 160).await?;
    let result = async {
        let debug_empty = check(&mut shell, Check::Debug).await?;
        let filters_empty = check(&mut shell, Check::Filters).await?;
        Ok((debug_empty, filters_empty))
    }
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(1), shell.close()).await;
    result
}

#[cfg(test)]
mod simulation;
