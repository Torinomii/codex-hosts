use super::super::{ChannelMsg, help::HelpTopic};
use super::*;
use russh::keys::ssh_key::{PrivateKey, private::Ed25519Keypair};
use russh::server::{self, Session};
use russh::{Channel, ChannelId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::task::JoinSet;

#[test]
fn target_accepts_only_one_canonical_peer_or_bounded_id() {
    for (topic, text) in [
        (Topic::ClearIsakmpSa, "192.0.2.8"),
        (Topic::ClearIpsecSa, "4294967295"),
        (Topic::ClearIpsecSa, "0xffffffff"),
        (Topic::ClearIpsecSa, "0x0A"),
        (Topic::ClearSessionId, "1"),
        (Topic::ClearSessionId, "4294967295"),
    ] {
        assert_eq!(
            Target::new(topic, text.into()).unwrap().command(),
            format!("{} {text}", topic.prefix())
        );
    }
    for topic in [
        Topic::ClearIsakmpSa,
        Topic::ClearIpsecSa,
        Topic::ClearSessionId,
    ] {
        for text in [
            "",
            "0",
            "*",
            "any",
            "all",
            "1 2",
            "1-2",
            "1,2",
            "+1",
            "-1",
            "1\n",
            "1;end",
            "0x0",
            "0x",
            "0x100000000",
            "4294967296",
            "192.0.2.1/32",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1 192.0.2.2",
            "192.0.2.1\r",
            "192.0.2.1?",
            " 1",
        ] {
            assert!(
                Target::new(topic, text.into()).is_err(),
                "{topic:?} {text:?}"
            );
        }
    }
    assert!(Target::new(Topic::ClearSessionId, "0x01".into()).is_err());
    assert!(Target::new(Topic::ClearSessionId, "042".into()).is_err());
    for topic in [
        Topic::ShowSession,
        Topic::ShowSessionId,
        Topic::ClearSession,
    ] {
        assert!(Target::new(topic, "123".into()).is_err());
    }
}

#[test]
fn session_id_number_requires_exactly_one_unambiguous_hint() {
    let session = Target::new(Topic::ClearSessionId, "42".into()).unwrap();
    let sa = Target::new(Topic::ClearIpsecSa, "42".into()).unwrap();
    let peer = Target::new(Topic::ClearIsakmpSa, "192.0.2.8".into()).unwrap();
    let hint = "NUMBER    Session ID value";
    for line in [
        hint,
        "NUMBER Session ID value",
        "  NUMBER\tSession ID value  ",
    ] {
        assert!(session.supported(&[line.into()]));
        assert!(!sa.supported(&[line.into()]));
        assert!(!peer.supported(&[line.into()]));
    }
    assert!(!session.supported(&[]));
    for line in [
        "",
        "NUMBER",
        "<NUMBER> Session ID value",
        "number Session ID value",
        "NUMBERS Session ID value",
        "NUMBERSession ID value",
        "NUMBER Session id value",
        "NUMBER Session ID values",
        "NUMBER Session ID value.",
        "NUMBER Session ID value all",
        "NUMBER Session  ID value",
        "NUMBER Session ID value\n<cr>",
        "NUMBER SA ID value",
        "<1-41> Session ID value",
        "<43-100> Session ID value",
    ] {
        assert!(!session.supported(&[line.into()]), "{line:?}");
    }
    for extra in [hint, "all", "<cr>", "<1-100> id", "<1-41> id"] {
        assert!(!session.supported(&[hint.into(), extra.into()]));
        assert!(!session.supported(&[extra.into(), hint.into()]));
    }
    assert!(session.supported(&["<42-42> Session ID value".into()]));
}

#[test]
fn evidence_must_be_a_matching_typed_argument_in_the_correct_range() {
    let sa = Target::new(Topic::ClearIpsecSa, "0x20".into()).unwrap();
    let peer = Target::new(Topic::ClearIsakmpSa, "192.0.2.12".into()).unwrap();
    for hint in [
        "<cr>",
        "all",
        "id <1-40>",
        "name A.B.C.D",
        "1-31",
        "<33-40>",
    ] {
        assert!(!sa.supported(&[hint.to_owned()]));
        assert!(!peer.supported(&[hint.to_owned()]));
    }
    assert!(sa.supported(&["<1-4294967295> ID".into()]));
    assert!(peer.supported(&["A.B.C.D peer address".into()]));
    assert!(!peer.supported(&["<1-100> ID".into()]));
}

// Each entry is all client data received on one PTY, including teardown.
// A duplex memory stream keeps these tests independent of TCP and real hosts.
type Transcript = Arc<Mutex<Vec<Vec<u8>>>>;
struct Device {
    channels: HashMap<ChannelId, Channel<server::Msg>>,
    workers: JoinSet<()>,
    transcript: Transcript,
    terminal_ended: Arc<tokio::sync::Notify>,
    hint: &'static str,
    confirm: bool,
}

impl server::Handler for Device {
    type Error = russh::Error;
    async fn auth_none(&mut self, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }
    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)
    }
    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        let mut channel = self.channels.remove(&id).unwrap();
        let record = Arc::clone(&self.transcript);
        let terminal_ended = self.terminal_ended.clone();
        let index = {
            let mut state = record.lock().unwrap();
            state.push(Vec::new());
            state.len() - 1
        };
        let hint = self.hint;
        let confirm = self.confirm;
        self.workers.spawn(async move {
            if hint == "PUSHED" {
                channel.data(&b"\x1b[32mold# \x1b"[..]).await.unwrap();
                channel
                    .data(&b"[0m\r\nlab# \r\n%SYS-5-LOGIN: signed in\r\n"[..])
                    .await
                    .unwrap();
            } else {
                channel.data(&b"lab# "[..]).await.unwrap();
            }
            let mut input = Vec::new();
            let mut mode = "lab#";
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        record.lock().unwrap()[index].extend_from_slice(&data);
                        input.extend_from_slice(&data);
                        let response = match input.as_slice() {
                            b"show debug\r" | b"show dp filter\r" => {
                                let debug = input == b"show debug\r";
                                let line = std::str::from_utf8(&input).unwrap();
                                if hint == "PUSHED" {
                                    let _ = channel.data(&b"%SYS-5-NOTICE: event\r\n"[..]).await;
                                }
                                let _ = channel.data(format!("{line}\n").as_bytes()).await;
                                let body = match (debug, hint) {
                                    (true, "DEBUG_ACTIVE") => "another module\r\n",
                                    (true, "NO_DEBUG_PROMPT") => {
                                        let _ = channel.close().await;
                                        break;
                                    }
                                    (true, "PAGER") => "--More--\r\n",
                                    (true, "OVERFLOW") => {
                                        let _ = channel
                                            .data(vec![b'-'; 16 * 1024 + 1].as_slice())
                                            .await;
                                        break;
                                    }
                                    (true, "MODE_CHANGE") => "lab(config)#\r\n",
                                    (true, "ERASE") => "active\r\x1b[K\r\n",
                                    (true, _) => "",
                                    (false, "NO_FILTER_PROMPT") => {
                                        let _ = channel.data(&b"------\r\n======\r\n"[..]).await;
                                        let _ = channel.close().await;
                                        break;
                                    }
                                    (false, "MISSING_RULE") => "-------\r\n",
                                    (false, "FILTER_ACTIVE") => "------\r\nid 12\r\n======\r\n",
                                    (false, _) => "------\r\n======\r\n",
                                };
                                if hint == "PUSHED" {
                                    format!("{body}{mode} \r\n%SYS-5-NOTICE: event\r\n")
                                } else {
                                    format!("{body}{mode} ")
                                }
                            }
                            b"configure\r" => {
                                mode = "lab(config)#";
                                match hint {
                                    "PUSHED" => {
                                        for part in [
                                            "2026-12-14 17:55:31, Event WARNING@MGMT:",
                                            " login\r\nlab#",
                                            "configure\r\nlab(config)#\r\n%LINK-3-UPDOWN:",
                                        ] {
                                            let _ = channel.data(part.as_bytes()).await;
                                        }
                                        " updated\r\n".into()
                                    }
                                    "FLOOD" => "%SYS-5-NOTICE: event\r\n".repeat(17),
                                    "INVALID_MODE_ENCODING" => {
                                        let _ = channel
                                            .data(&b"configure\r\n\xff\r\nlab(config)# "[..])
                                            .await;
                                        input.clear();
                                        continue;
                                    }
                                    "LONG_MODE_LINE" => {
                                        format!("configure\r\n{}\r\n{mode} ", "x".repeat(2049))
                                    }
                                    "BEFORE_ECHO" => format!("notice\r\nconfigure\r\n{mode} "),
                                    "AFTER_ECHO" => format!("configure\r\nnotice\r\n{mode} "),
                                    "OTHER_PROMPT" => "configure\r\nother(config)# ".into(),
                                    "REJECT_MODE" => "configure\r\n% Invalid input\r\nlab# ".into(),
                                    "CONFIRM_LINE" => {
                                        format!("configure\r\nContinue [y/n]\r\n{mode} ")
                                    }
                                    "CONFIRM_MODE" => "configure\r\nContinue [y/n]".into(),
                                    "PAGE_MODE" => "configure\r\n--More--".into(),
                                    _ => format!("configure\r\n{mode} "),
                                }
                            }
                            line if line.ends_with(b"?") => {
                                let line = std::str::from_utf8(line).unwrap();
                                if hint == "CLOSE_WITH_PENDING_LINE" {
                                    let _ = channel.close().await;
                                    break;
                                }
                                if hint == "SPLIT_EXTRA_OPTION" {
                                    let first =
                                        format!("{line}\r\nNUMBER Session ID value\r\n{mode} ");
                                    let _ = channel.data(first.as_bytes()).await;
                                    let _ =
                                        channel.data(b"\r\nall\r\nlab(config)# ".as_slice()).await;
                                    input.clear();
                                    continue;
                                }
                                let echo = if hint == "BAD_ECHO" {
                                    "unrelated"
                                } else {
                                    line
                                };
                                format!("{echo}\r\n{hint}\r\n{mode} {}", line.trim_end_matches('?'))
                            }
                            line if line.ends_with(b"\r") => {
                                let line = std::str::from_utf8(line).unwrap();
                                let prompt = if confirm {
                                    "Proceed [y/n]"
                                } else {
                                    "lab(config)# "
                                };
                                format!("{line}\n{prompt}")
                            }
                            _ => continue,
                        };
                        let _ = channel.data(response.as_bytes()).await;
                        input.clear();
                    }
                    ChannelMsg::Close | ChannelMsg::Eof => break,
                    _ => {}
                }
            }
            terminal_ended.notify_one();
        });
        Ok(())
    }
}

async fn fixture(
    hint: &'static str,
    confirm: bool,
) -> (client::Handle<ServerKeyObserver>, Transcript) {
    let (client, transcript, _) = fixture_with_teardown(hint, confirm).await;
    (client, transcript)
}

async fn fixture_with_teardown(
    hint: &'static str,
    confirm: bool,
) -> (
    client::Handle<ServerKeyObserver>,
    Transcript,
    Arc<tokio::sync::Notify>,
) {
    let transcript = Transcript::default();
    let terminal_ended = Arc::new(tokio::sync::Notify::new());
    let device = Device {
        channels: HashMap::new(),
        workers: JoinSet::new(),
        transcript: transcript.clone(),
        terminal_ended: terminal_ended.clone(),
        hint,
        confirm,
    };
    let (left, right) = tokio::io::duplex(64 * 1024);
    let key =
        PrivateKey::new(Ed25519Keypair::from_seed(&[7; 32]).into(), "in-memory test").unwrap();
    let config = Arc::new(server::Config {
        keys: vec![key],
        ..Default::default()
    });
    tokio::spawn(async move {
        let session = server::run_stream(config, left, device).await.unwrap();
        let _ = session.await;
    });
    let observer = ServerKeyObserver {
        observed: Arc::new(Mutex::new(None)),
    };
    let mut client = client::connect_stream(Arc::new(client::Config::default()), right, observer)
        .await
        .unwrap();
    assert!(client.authenticate_none("test").await.unwrap().success());
    (client, transcript, terminal_ended)
}

#[tokio::test]
async fn trace_status_needs_both_complete_responses_and_never_writes_diagnostics() {
    use super::super::trace;
    for (hint, expected, second) in [
        ("EMPTY", Some((true, true)), true),
        ("PUSHED", Some((true, true)), true),
        ("DEBUG_ACTIVE", Some((false, true)), true),
        ("FILTER_ACTIVE", Some((true, false)), true),
        ("NO_DEBUG_PROMPT", None, false),
        ("NO_FILTER_PROMPT", None, true),
        ("MISSING_RULE", None, true),
        ("MODE_CHANGE", None, false),
        ("ERASE", None, false),
        ("PAGER", None, false),
        ("OVERFLOW", None, false),
    ] {
        let (client, transcript) = fixture(hint, false).await;
        let result = tokio::time::timeout(Duration::from_secs(3), trace::baseline(&client))
            .await
            .unwrap();
        assert_eq!(result.as_ref().ok().copied(), expected, "{hint}");
        if let Err(error) = result {
            assert_eq!(error.code, "CLI_TRACE_INCOMPLETE");
        }
        let keys = if second {
            "show debug\rshow dp filter\r"
        } else {
            "show debug\r"
        };
        assert_eq!(
            *transcript.lock().unwrap(),
            [keys.as_bytes().to_vec()],
            "{hint}"
        );
    }
}

#[tokio::test]
async fn exec_help_owns_one_pty_and_only_sends_the_selected_keys() {
    let (client, transcript) = fixture("basic   forwarding outcome", false).await;
    let mut expected = Vec::new();
    for (name, keys) in [
        ("debug", "debug ?"),
        ("debug_dp", "debug dp ?"),
        ("debug_dp_filter", "debug dp filter ?"),
        ("debug_dp_filter_proto", "debug dp filter proto ?"),
        ("debug_dp_basic", "debug dp basic ?"),
        ("undebug_dp", "undebug dp ?"),
        ("undebug_dp_filter", "undebug dp filter ?"),
        ("undebug_dp_filter_id", "undebug dp filter id ?"),
        ("undebug_dp_basic", "undebug dp basic ?"),
        ("show_dp", "show dp ?"),
        ("show_debug", "show debug ?"),
        ("show_logging", "show logging ?"),
        ("show_logging_debug", "show logging debug ?"),
    ] {
        let topic: HelpTopic = serde_json::from_value(serde_json::json!(name)).unwrap();
        assert_eq!(topic.review(), [keys]);
        assert_eq!(topic.keys(), keys);
        let hints = tokio::time::timeout(Duration::from_secs(3), topic.read_help(&client))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hints, ["basic   forwarding outcome"]);
        expected.push(keys.as_bytes().to_vec());
    }
    assert_eq!(*transcript.lock().unwrap(), expected);
    for name in [
        "debug dp",
        "debug_dp\n",
        "debug_dp_all",
        "undebug_all",
        "show_debug;save",
        "clear_debug",
        "debug_dp_packet",
        "debug_dp_basic ?",
    ] {
        assert!(serde_json::from_value::<HelpTopic>(serde_json::json!(name)).is_err());
    }
}

#[tokio::test]
async fn exec_help_never_answers_a_pager_or_submits_on_error_or_close() {
    for hint in [
        "--More--",
        "BAD_ECHO",
        "CLOSE_WITH_PENDING_LINE",
        "% Invalid input",
        "lab(config)#",
    ] {
        let (client, transcript) = fixture(hint, false).await;
        let topic: HelpTopic =
            serde_json::from_value(serde_json::json!("undebug_dp_basic")).unwrap();
        let error = tokio::time::timeout(Duration::from_secs(3), topic.read_help(&client))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, "CLI_HELP_INCOMPLETE");
        assert_eq!(
            *transcript.lock().unwrap(),
            [b"undebug dp basic ?".to_vec()]
        );
    }
}

#[tokio::test]
async fn after_ip_help_ends_one_pty_at_the_question_mark_even_on_errors() {
    let topic = HelpTopic::Config(Topic::ClearIsakmpSaAfterIp);
    let keys = "clear isakmp sa 192.0.2.1 ?";
    assert_eq!(topic.keys(), keys);
    assert!(Target::new(Topic::ClearIsakmpSaAfterIp, "192.0.2.1".into()).is_err());
    assert!(Target::new(Topic::ClearIsakmpSa, "192.0.2.1 500".into()).is_err());
    assert!(super::super::device::validate(keys, None).is_err());
    assert!(super::super::validate_query(keys).is_err());
    for (hint, expected, help_sent) in [
        ("<cr>", None, true),
        ("port  synthetic option\r\n<cr>", None, true),
        ("--More--", Some("CLI_HELP_INCOMPLETE"), true),
        ("Proceed [y/n]", Some("CLI_HELP_INCOMPLETE"), true),
        ("BAD_ECHO", Some("CLI_HELP_INCOMPLETE"), true),
        ("CLOSE_WITH_PENDING_LINE", Some("CLI_HELP_INCOMPLETE"), true),
        ("SPLIT_EXTRA_OPTION", Some("CLI_HELP_INCOMPLETE"), true),
        ("OTHER_PROMPT", Some("CLI_PROMPT_MISMATCH"), false),
        ("CONFIRM_MODE", Some("CLI_INTERACTION_REQUIRED"), false),
        ("REJECT_MODE", Some("CLI_REJECTED"), false),
    ] {
        let (client, transcript, ended) = fixture_with_teardown(hint, false).await;
        let result = tokio::time::timeout(Duration::from_secs(3), topic.read_help(&client))
            .await
            .unwrap();
        assert_eq!(result.as_ref().err().map(|e| e.code), expected, "{hint}");
        if let Ok(hints) = result {
            assert_eq!(hints, hint.lines().collect::<Vec<_>>());
        }
        // Inspect all data after teardown, including the error/cancel close guard.
        tokio::time::timeout(Duration::from_secs(2), ended.notified())
            .await
            .unwrap();
        let expected_bytes = if help_sent {
            b"configure\rclear isakmp sa 192.0.2.1 ?".as_slice()
        } else {
            b"configure\r".as_slice()
        };
        assert_eq!(
            *transcript.lock().unwrap(),
            [expected_bytes.to_vec()],
            "{hint}"
        );
    }
}

#[tokio::test]
async fn exact_help_bytes_have_no_enter_no_pager_reply_and_no_cleanup_text() {
    let (client, transcript) = fixture("A.B.C.D    IPv4 argument", false).await;
    let mut expected = Vec::new();
    for topic in [
        Topic::ClearIsakmpSa,
        Topic::ClearIpsecSa,
        Topic::ClearSession,
        Topic::ClearSessionId,
        Topic::ShowSession,
        Topic::ShowSessionId,
    ] {
        let hints = tokio::time::timeout(Duration::from_secs(3), topic.read_help(&client))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hints, ["A.B.C.D    IPv4 argument"]);
        expected.push(format!("configure\r{} ?", topic.prefix()).into_bytes());
    }
    assert_eq!(*transcript.lock().unwrap(), expected);
    let (client, transcript) = fixture("--More--", false).await;
    assert!(
        tokio::time::timeout(
            Duration::from_secs(3),
            Topic::ClearIsakmpSa.read_help(&client)
        )
        .await
        .unwrap()
        .is_err()
    );
    assert_eq!(
        *transcript.lock().unwrap(),
        [b"configure\rclear isakmp sa ?".to_vec()]
    );
}

#[tokio::test]
async fn config_waits_for_split_prompt_echo_and_bounded_pushed_events() {
    for hint in ["PUSHED", "FLOOD"] {
        let (client, transcript) = fixture(hint, false).await;
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            Topic::ShowSession.read_help(&client),
        )
        .await
        .unwrap();
        if hint == "PUSHED" {
            assert_eq!(result.unwrap(), ["PUSHED"]);
            assert_eq!(
                *transcript.lock().unwrap(),
                [b"configure\rshow session ?".to_vec()]
            );
        } else {
            assert_eq!(result.unwrap_err().code, "CLI_UNEXPECTED_OUTPUT");
            assert_eq!(*transcript.lock().unwrap(), [b"configure\r".to_vec()]);
        }
    }
}

#[tokio::test]
async fn mode_diagnostics_stop_before_help_and_never_reply_or_clear() {
    for (hint, code) in [
        ("BEFORE_ECHO", "CLI_UNEXPECTED_OUTPUT"),
        ("AFTER_ECHO", "CLI_UNEXPECTED_OUTPUT"),
        ("INVALID_MODE_ENCODING", "CLI_UNEXPECTED_OUTPUT"),
        ("LONG_MODE_LINE", "CLI_UNEXPECTED_OUTPUT"),
        ("OTHER_PROMPT", "CLI_PROMPT_MISMATCH"),
        ("REJECT_MODE", "CLI_REJECTED"),
        ("CONFIRM_LINE", "CLI_INTERACTION_REQUIRED"),
        ("CONFIRM_MODE", "CLI_INTERACTION_REQUIRED"),
        ("PAGE_MODE", "CLI_INTERACTION_REQUIRED"),
    ] {
        let (client, transcript) = fixture(hint, false).await;
        let error = tokio::time::timeout(
            Duration::from_secs(3),
            Topic::ShowSessionId.read_help(&client),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.code, code, "{hint}");
        let reason = match hint {
            "BEFORE_ECHO" => "before_echo",
            "AFTER_ECHO" | "REJECT_MODE" => "after_echo",
            "INVALID_MODE_ENCODING" => "invalid_encoding",
            "LONG_MODE_LINE" => "line_limit",
            "OTHER_PROMPT" => "unexpected_view",
            "CONFIRM_LINE" => "interactive_line",
            _ => "interactive_prompt",
        };
        assert!(
            error.message.contains(&format!("reason={reason}")),
            "{hint} {}",
            error.message
        );
        assert!(!error.message.contains("notice") && !error.message.contains("lab#"));
        assert_eq!(
            *transcript.lock().unwrap(),
            [b"configure\r".to_vec()],
            "{hint}"
        );
        assert!(!error.message.contains("notice"));
    }
}

#[tokio::test]
async fn session_id_extra_packet_after_a_prompt_never_opens_an_execution_pty() {
    let (client, transcript) = fixture("SPLIT_EXTRA_OPTION", false).await;
    let target = Target::new(Topic::ClearSessionId, "42".into()).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(3), target.execute(&client))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, "CLI_HELP_INCOMPLETE");
    assert_eq!(
        *transcript.lock().unwrap(),
        [b"configure\rclear session id ?".to_vec()]
    );
}

#[tokio::test]
async fn execution_help_never_accepts_an_extra_packet_after_a_prompt() {
    let (client, transcript) = fixture("SPLIT_EXTRA_OPTION", false).await;
    let topic: super::super::help::HelpTopic =
        serde_json::from_value(serde_json::json!("debug_dp")).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), topic.read_help(&client))
        .await
        .unwrap();
    assert_eq!(result.unwrap_err().code, "CLI_HELP_INCOMPLETE");
    assert_eq!(*transcript.lock().unwrap(), [b"debug dp ?".to_vec()]);
}

#[tokio::test]
async fn targeted_lines_use_a_second_pty_and_stop_at_confirmation_or_ambiguous_help() {
    for (topic, argument, hint, confirm, error) in [
        (
            Topic::ClearIsakmpSa,
            "192.0.2.8",
            "A.B.C.D peer",
            false,
            None,
        ),
        (
            Topic::ClearIpsecSa,
            "0xffffffff",
            "<1-4294967295> id",
            false,
            None,
        ),
        (
            Topic::ClearSessionId,
            "42",
            "NUMBER    Session ID value",
            false,
            None,
        ),
        (
            Topic::ClearSessionId,
            "42",
            "NUMBER\tSession ID value",
            true,
            Some("CLI_INTERACTION_REQUIRED"),
        ),
        (
            Topic::ClearSessionId,
            "42",
            "NUMBER Session ID value\r\n<1-100> id",
            false,
            Some("CLI_SYNTAX_UNVERIFIED"),
        ),
        (
            Topic::ClearSessionId,
            "42",
            "NUMBER Session ID range",
            false,
            Some("CLI_SYNTAX_UNVERIFIED"),
        ),
        (
            Topic::ClearIpsecSa,
            "42",
            "NUMBER Session ID value",
            false,
            Some("CLI_SYNTAX_UNVERIFIED"),
        ),
        (
            Topic::ClearSessionId,
            "42",
            "<1-100> id",
            true,
            Some("CLI_INTERACTION_REQUIRED"),
        ),
        (
            Topic::ClearSessionId,
            "42",
            "<cr>",
            false,
            Some("CLI_SYNTAX_UNVERIFIED"),
        ),
    ] {
        let (client, transcript) = fixture(hint, confirm).await;
        let target = Target::new(topic, argument.into()).unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(4), target.execute(&client))
            .await
            .unwrap();
        assert_eq!(outcome.err().map(|e| e.code), error);
        let mut expected = vec![format!("configure\r{} ?", topic.prefix()).into_bytes()];
        if error != Some("CLI_SYNTAX_UNVERIFIED") {
            expected.push(format!("configure\r{} {argument}\r", topic.prefix()).into_bytes());
        }
        assert_eq!(*transcript.lock().unwrap(), expected);
    }
}
