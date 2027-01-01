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
            || super::device::needs_reply_completed(line.as_bytes())
            || super::device::is_unambiguous_config_view_prompt(line)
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

enum TailDisposition {
    Normal,
    PendingPromptPrefix,
    Reject,
}

fn classify_trace_tail(tail: &[u8], prompt: &str) -> TailDisposition {
    if std::str::from_utf8(tail).is_ok_and(super::device::is_unsolicited_notification) {
        return TailDisposition::Normal;
    }
    if pager_prompt(tail)
        || tail.ends_with(b"?")
        || (tail.ends_with(b"#") && tail != prompt.as_bytes())
    {
        return TailDisposition::Reject;
    }
    if super::device::needs_reply_completed(tail) {
        if !tail.is_empty() && tail.len() < prompt.len() && prompt.as_bytes().starts_with(tail) {
            return TailDisposition::PendingPromptPrefix;
        }
        // An unterminated credential-looking suffix ending in `:` (such as
        // `Login:` before ` enabled\r\n`) may be ordinary output split across
        // packets; arm the short pending-tail deadline instead of rejecting
        // immediately, while completed challenges still fail on settlement.
        if tail.ends_with(b":")
            && std::str::from_utf8(tail).is_ok_and(super::device::is_credential_challenge_line)
        {
            return TailDisposition::PendingPromptPrefix;
        }
        return TailDisposition::Reject;
    }
    if super::device::needs_reply(tail) {
        // Bare credential words (`Login`, `Password`, `Username`, `Passcode`)
        // without a colon or newline may be ordinary text split across packets;
        // settle briefly before rejecting as an interactive challenge.
        return TailDisposition::PendingPromptPrefix;
    }
    TailDisposition::Normal
}

trait TraceReader {
    async fn wait(&mut self) -> Option<ChannelMsg>;
}

impl TraceReader for russh::ChannelReadHalf {
    async fn wait(&mut self) -> Option<ChannelMsg> {
        russh::ChannelReadHalf::wait(self).await
    }
}

async fn check(shell: &mut Shell, kind: Check) -> Result<bool, RemoteFailure> {
    shell
        .writer
        .data(format!("{}\r", kind.command()).as_bytes())
        .await
        .map_err(|_| incomplete())?;
    check_messages(&shell.prompt, kind, &mut shell.reader).await
}

async fn check_messages(
    prompt: &str,
    kind: Check,
    reader: &mut impl TraceReader,
) -> Result<bool, RemoteFailure> {
    let mut bytes = Vec::<u8>::new();
    let mut prompt_deadline: Option<tokio::time::Instant> = None;
    let mut prefix_deadline: Option<tokio::time::Instant> = None;
    let mut pending_tail: Option<Vec<u8>> = None;
    loop {
        let message = if let Some(at) = prompt_deadline {
            if tokio::time::Instant::now() >= at {
                return parse(kind, prompt, &bytes);
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(at) => return parse(kind, prompt, &bytes),
                message = reader.wait() => message,
            }
        } else if let Some(at) = prefix_deadline {
            if tokio::time::Instant::now() >= at {
                return Err(incomplete());
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(at) => return Err(incomplete()),
                message = reader.wait() => message,
            }
        } else {
            reader.wait().await
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                if data.is_empty() {
                    continue;
                }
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
                prompt_deadline = None;
                let tail = bytes
                    .rsplit(|b| *b == b'\n')
                    .next()
                    .unwrap_or_default()
                    .trim_ascii();
                match classify_trace_tail(tail, prompt) {
                    TailDisposition::Normal => {
                        prefix_deadline = None;
                        pending_tail = None;
                        if prompt_received(&bytes, prompt)? {
                            prompt_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_millis(150));
                        }
                    }
                    TailDisposition::PendingPromptPrefix => {
                        if pending_tail.as_deref() != Some(tail) {
                            pending_tail = Some(tail.to_vec());
                            prefix_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_millis(150));
                        }
                    }
                    TailDisposition::Reject => return Err(incomplete()),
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

#[cfg(test)]
mod round2_tests {
    use super::*;

    #[test]
    fn trace_parser_rejects_completed_interactive_confirmations() {
        assert!(
            parse(Check::Debug, "lab#", b"show debug\r\n[confirm]\r\nlab#").is_err(),
            "confirmation challenge must not be interpreted as active debug state"
        );
    }

    #[tokio::test]
    async fn trace_accepts_prompt_named_login_split_across_messages_and_rejects_stall() {
        use std::collections::VecDeque;

        struct QueueReader(VecDeque<Vec<u8>>);
        impl TraceReader for QueueReader {
            async fn wait(&mut self) -> Option<ChannelMsg> {
                match self.0.pop_front() {
                    Some(bytes) => Some(ChannelMsg::Data { data: bytes.into() }),
                    None => {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                }
            }
        }

        let mut split = QueueReader(VecDeque::from([
            b"show debug\r\nlogin".to_vec(),
            b"# ".to_vec(),
        ]));
        assert!(
            check_messages("login#", Check::Debug, &mut split)
                .await
                .unwrap()
        );

        let mut stalled = QueueReader(VecDeque::from([b"show debug\r\nlogin".to_vec()]));
        let err = check_messages("login#", Check::Debug, &mut stalled)
            .await
            .unwrap_err();
        assert_eq!(err.code, "CLI_TRACE_INCOMPLETE");

        // Repeated non-data channel messages must not restart the
        // prefix-settlement deadline.
        struct NoisyPrefixReader {
            sent_data: bool,
        }
        impl TraceReader for NoisyPrefixReader {
            async fn wait(&mut self) -> Option<ChannelMsg> {
                if !self.sent_data {
                    self.sent_data = true;
                    return Some(ChannelMsg::Data {
                        data: b"show debug\r\nlogin".as_slice().into(),
                    });
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                Some(ChannelMsg::WindowAdjusted { new_size: 65_536 })
            }
        }
        let mut noisy = NoisyPrefixReader { sent_data: false };
        let err = tokio::time::timeout(
            Duration::from_millis(600),
            check_messages("login#", Check::Debug, &mut noisy),
        )
        .await
        .expect("window adjustments must not postpone CLI_TRACE_INCOMPLETE")
        .unwrap_err();
        assert_eq!(err.code, "CLI_TRACE_INCOMPLETE");

        // Bare credential word split across packets in ordinary
        // output (`Login` + ` events enabled\r\nlab#`) settles and parses
        // identically to single-packet delivery.
        let mut split_output = QueueReader(VecDeque::from([
            b"show debug\r\nLogin".to_vec(),
            b" events enabled\r\nlab# ".to_vec(),
        ]));
        assert!(
            !check_messages("lab#", Check::Debug, &mut split_output)
                .await
                .unwrap(),
            "non-empty debug output starting with split 'Login' should parse cleanly"
        );

        // Credential-looking prefix ending in `:` split across
        // packets (`Login:` + ` enabled\r\nlab# `) settles and parses
        // identically to single-packet delivery, while a stalled `Login:`
        // still fails closed with CLI_TRACE_INCOMPLETE.
        let mut split_colon = QueueReader(VecDeque::from([
            b"show debug\r\nLogin:".to_vec(),
            b" enabled\r\nlab# ".to_vec(),
        ]));
        assert!(
            !check_messages("lab#", Check::Debug, &mut split_colon)
                .await
                .unwrap(),
            "split 'Login:' followed by ordinary output should parse cleanly"
        );
        let mut stalled_colon = QueueReader(VecDeque::from([b"show debug\r\nLogin:".to_vec()]));
        assert_eq!(
            check_messages("lab#", Check::Debug, &mut stalled_colon)
                .await
                .unwrap_err()
                .code,
            "CLI_TRACE_INCOMPLETE"
        );

        // Compound words ending in a credential keyword such as
        // `AutoLogin:` split across packets must parse identically to a single
        // packet without failing as an interactive challenge.
        let mut split_compound = QueueReader(VecDeque::from([
            b"show debug\r\nAutoLogin:".to_vec(),
            b" enabled\r\nlab# ".to_vec(),
        ]));
        assert!(
            !check_messages("lab#", Check::Debug, &mut split_compound)
                .await
                .unwrap(),
            "split 'AutoLogin:' must not be rejected as a credential challenge"
        );
    }
}
