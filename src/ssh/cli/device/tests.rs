use super::*;
use std::collections::VecDeque;

#[derive(Default)]
struct Fixture {
    responses: VecDeque<Vec<Vec<u8>>>,
    pending: VecDeque<Vec<u8>>,
    writes: Vec<Vec<u8>>,
    disconnect: Option<(Option<ChannelMsg>, bool)>,
}

impl Fixture {
    fn reply(&mut self, chunks: &[&str]) {
        self.responses
            .push_back(chunks.iter().map(|s| s.as_bytes().to_vec()).collect());
    }
}

impl Terminal for Fixture {
    async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
        match self.pending.pop_front() {
            Some(data) => Ok(data),
            None => std::future::pending().await,
        }
    }

    async fn read_response(
        &mut self,
        progress: &ReadProgress,
    ) -> Result<Option<Vec<u8>>, RemoteFailure> {
        if self.pending.is_empty()
            && self.responses.is_empty()
            && let Some((event, reused)) = self.disconnect.take()
        {
            return progress.end(event, reused);
        }
        self.read().await.map(Some)
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure> {
        assert!(self.pending.is_empty());
        self.writes.push(bytes.to_vec());
        self.pending
            .extend(self.responses.pop_front().expect("unexpected input"));
        Ok(())
    }

    fn ending(&self) -> &'static str {
        "\r"
    }
}

fn limits() -> OperationLimits {
    OperationLimits {
        command_timeout: Some(Duration::from_secs(1)),
        ..Default::default()
    }
}

const DATE_QUERY: &str = "show logging traffic | include 2024-02-29";

#[test]
fn date_include_is_a_result_classifier_only_and_never_expands_restricted_queries() {
    for command in [
        DATE_QUERY,
        "show log | include 2000-02-29",
        "show logging | include 2025-12-31",
        "SHOW LOG EVENT | INCLUDE 2030-04-30",
        "show logging debug|include 2023-01-01",
    ] {
        assert!(date_log_filter(command), "{command}");
        for limit in [None, Some(5)] {
            assert_eq!(
                Query::new(command.into(), limit).err().unwrap().code,
                "INVALID_CLI_QUERY"
            );
        }
    }
    for command in [
        "show log",
        "show debug",
        "show logging traffic",
        "show version | include 2024-02-29",
        "show logging unknown | include 2024-02-29",
        "display log | include 2024-02-29",
        "show log event count | include 2024-02-29",
        "show log | exclude 2024-02-29",
        "show log | include",
        "show log | include 2024-02-29 | include x",
        "show log | include 2024-02-29;save",
        "show log\n| include 2024-02-29",
    ] {
        assert!(!date_log_filter(command), "{command}");
    }
    for date in [
        "0000-01-01",
        "2024-00-01",
        "2024-13-01",
        "1900-02-29",
        "2023-02-29",
        "2024-04-31",
        "2024-01-00",
        "2024-1-01",
        "2024-02",
        "2024/01/01",
        "2024-01-0.",
        "\"2024-01-01\"",
        "2024-01-01 2024-01-02",
        "2024-01-01.*",
        "*",
        "２０２４-01-01",
    ] {
        assert!(
            !date_log_filter(&format!("show log | include {date}")),
            "{date}"
        );
    }
}

#[tokio::test]
async fn complete_date_filter_without_rows_is_explicit_and_does_not_cancel_the_next_query() {
    let mut io = Fixture::default();
    io.reply(&[
        "lab#show logging traf",
        "fic | include 2024-02-29\r",
        "\n\r\nla",
        "b# ",
    ]);
    io.reply(&["show clock\r\n12:00\r\nlab#"]);
    io.reply(&[DATE_QUERY, "\r\n\x1b[32mlab#\x1b[0m\r\n"]);
    let lines = [DATE_QUERY, "show clock", DATE_QUERY].map(String::from);
    let batch = transact(&mut io, "lab#", Request::Many(&lines), limits())
        .await
        .unwrap();
    assert!(batch.reusable);
    assert!(StepFailure::first(&batch.results).is_none());
    let wire = serde_json::to_value(&batch.results).unwrap();
    for i in [0, 2] {
        assert_eq!(wire[i]["status"], "ok");
        assert_eq!(wire[i]["exit_code"], 0);
        assert_eq!(wire[i]["execution_state"], "confirmed");
        assert_eq!(wire[i]["log_filter_result"], "no_match");
        assert_eq!(wire[i]["stdout"], "");
        assert_eq!(wire[i]["output_truncated"], false);
        assert!(wire[i].get("error_code").is_none());
    }
    assert!(wire[1].get("log_filter_result").is_none());
    assert_eq!(
        io.writes,
        lines
            .iter()
            .map(|s| format!("{s}\r").into_bytes())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn incomplete_filter_never_claims_no_match_or_replays_even_after_complete_rows() {
    for (tail, event) in [
        ("", Some(ChannelMsg::Eof)),
        ("lab", Some(ChannelMsg::Close)),
        ("lab#", Some(ChannelMsg::Eof)),
        ("lab# ", Some(ChannelMsg::ExitStatus { exit_status: 0 })),
        ("2024-02-29 synthetic row\r\n", None),
    ] {
        let mut io = Fixture::default();
        io.reply(&[DATE_QUERY, "\r\n", tail]);
        io.disconnect = Some((event, true));
        let lines = [DATE_QUERY, "show clock"].map(String::from);
        let batch = transact(&mut io, "lab#", Request::Many(&lines), limits())
            .await
            .unwrap();
        assert!(!batch.reusable);
        let error = serde_json::to_value(StepFailure::first(&batch.results).unwrap()).unwrap();
        assert_eq!(error["step"], 1);
        assert_eq!(error["error_code"], "CLI_INCOMPLETE");
        assert_eq!(error["log_filter_result"], "unknown");
        assert!(
            error["error_message"]
                .as_str()
                .unwrap()
                .contains("Do not infer zero matches")
        );
        assert!(!error.to_string().contains("2024-02-29"));
        assert_eq!(batch.results[1].status, "cancelled");
        assert_eq!(io.writes, [format!("{DATE_QUERY}\r").into_bytes()]);
    }
}

#[tokio::test]
async fn date_filter_needs_an_unambiguous_echo_and_prompt_without_paging() {
    let lines = [DATE_QUERY, "show clock"].map(String::from);
    for (before, after, expected) in [
        ("lab#\r\n", "lab#", "CLI_EMPTY_RESPONSE"),
        ("", "--More--", "CLI_EMPTY_RESPONSE"),
        ("", "lab(config)#", "CLI_PROMPT_MISMATCH"),
        ("", "lab", "COMMAND_TIMEOUT"),
        ("unrelated\r\n", "lab#", "CLI_ECHO_MISSING"),
    ] {
        let mut io = Fixture::default();
        io.reply(&[before, DATE_QUERY, "\r\n", after]);
        let mut writes = vec![format!("{DATE_QUERY}\r").into_bytes()];
        if after == "--More--" {
            io.reply(&["\r\x1b[2Klab#"]);
            writes.push(vec![b' ']);
        }
        let mut options = limits();
        if expected == "COMMAND_TIMEOUT" {
            options.command_timeout = Some(Duration::from_millis(50));
        }
        let batch = transact(&mut io, "lab#", Request::Many(&lines), options)
            .await
            .unwrap();
        let error = StepFailure::first(&batch.results).unwrap();
        assert_eq!(error.error_code, expected, "{before:?} {after:?}");
        assert_eq!(
            error.execution.log_filter_result,
            Some(LogFilterResult::Unknown)
        );
        assert_eq!(batch.results[1].status, "cancelled");
        assert_eq!(io.writes, writes);
    }
}

#[tokio::test]
async fn matching_rows_truncation_and_ambiguous_filter_responses_never_become_negative_results() {
    let row = "2024-02-29 12:00:00, Event INFO@TEST: entry";
    for (body, limit, expected) in [
        (row, 128, "ok"),
        (row, 0, "CLI_EMPTY_RESPONSE"),
        (row, 4, "ok"),
        ("% Invalid input", 128, "CLI_REJECTED"),
        ("lab#\r\n%SYS-5-NOTICE: test", 128, "CLI_EMPTY_RESPONSE"),
        ("lab#", 128, "CLI_EMPTY_RESPONSE"),
        ("hidden\r\x1b[2K", 128, "CLI_EMPTY_RESPONSE"),
        ("hidden\r      ", 128, "CLI_EMPTY_RESPONSE"),
        ("hidden\x1b[1K", 128, "CLI_EMPTY_RESPONSE"),
    ] {
        let mut io = Fixture::default();
        io.reply(&[DATE_QUERY, "\r\n", body, "\r\nlab#"]);
        let commands = [DATE_QUERY.to_owned()];
        let mut opts = limits();
        opts.output_bytes = Some(limit);
        let batch = transact(&mut io, "lab#", Request::Many(&commands), opts)
            .await
            .unwrap();
        let result = &batch.results[0];
        assert_eq!(
            result.error_code.unwrap_or(result.status),
            expected,
            "{body}"
        );
        let wire = serde_json::to_value(result).unwrap();
        assert_ne!(wire["log_filter_result"], "no_match");
        if limit == 4 {
            assert!(result.output_truncated);
            assert_eq!(wire["log_filter_result"], "unknown");
        } else if expected == "ok" {
            assert_eq!(result.stdout, row);
        }
    }
}

#[tokio::test]
async fn unverified_empty_logs_still_stop_and_single_result_preserves_verified_no_match() {
    for line in [
        "show log",
        "show logging traffic | include x",
        "show logging | include 2023-02-29",
        "show version | include 2024-02-29",
    ] {
        let mut io = Fixture::default();
        io.reply(&[line, "\r\nlab#"]);
        let commands = [line, "show clock"].map(String::from);
        let batch = transact(&mut io, "lab#", Request::Many(&commands), limits())
            .await
            .unwrap();
        assert_eq!(batch.results[0].error_code, Some("CLI_EMPTY_RESPONSE"));
        assert_eq!(batch.results[1].status, "cancelled");
        assert_eq!(io.writes.len(), 1);
    }
    let mut io = Fixture::default();
    io.reply(&[DATE_QUERY, "\r\nlab#\r\n"]);
    io.disconnect = Some((Some(ChannelMsg::Eof), false));
    let batch = transact(&mut io, "lab#", Request::Exec(DATE_QUERY), limits())
        .await
        .unwrap();
    assert!(!batch.reusable);
    let single = single_result(RemoteManyResult {
        status: "ok",
        alias: "lab".into(),
        failure: None,
        trace_warning: None,
        results: batch.results,
        host_fingerprint: None,
        host_key_algorithm: None,
        auth_key_fingerprint: None,
        verified_host_keys: vec![],
    });
    assert_eq!(
        serde_json::to_value(single).unwrap()["log_filter_result"],
        "no_match"
    );
}

#[test]
fn startup_reconnect_only_for_unsent_read_only_on_a_stale_lease_once() {
    let query = Query::new("show fixture".into(), None).unwrap();
    let read = Request::Query(&query);
    let mut error = RemoteFailure::new("CLI_SHELL_FAILED", "synthetic");
    assert!(!can_retry_startup(read, true, false, &error, None));
    error.cli_reconnect = Some(Box::new(CliReconnect::ShellClosedBeforeQuery));
    assert!(can_retry_startup(read, true, false, &error, None));
    assert!(!can_retry_startup(read, false, false, &error, None));
    assert!(!can_retry_startup(read, true, true, &error, None));
    assert!(!can_retry_startup(
        read,
        true,
        false,
        &error,
        Some(Duration::ZERO)
    ));
    for request in [
        Request::Exec("show fixture"),
        Request::Many(&[]),
        Request::Probe,
    ] {
        assert!(!can_retry_startup(request, true, false, &error, None));
    }
}

#[test]
fn only_framed_vendor_notifications_are_ignored() {
    for line in [
        "%LINK-3-UPDOWN: port 100% busy",
        "*Dec 14 17:55:31: %LINK-3-UPDOWN: changed",
        "%Dec 14 17:55:31:2026 lab %SYS-5-LOGIN_OK: signed in",
        "2026-12-14 17:55:31 lab %SYS-5-LOGIN_OK: signed in",
        "Dec 14 2026 17:55:31 lab %%01SHELL/4/LOGIN: signed in",
        "%%01SHELL/4/LOGIN: signed in",
        "%Dec 28 01:36:39:123 2026 H3C %%10SHELL/5/SHELL_LOGIN: admin logged in",
        "%%10SHELL/5/SHELL_LOGIN: admin logged in",
        "2026-12-14 17:55:31, Alarm CRITICAL@AUTH: failed",
        "2026-12-14 17:55:31, Threat INFO@MODULE_1: event",
    ] {
        assert!(is_unsolicited_notification(line), "{line}");
    }
    for line in [
        "% Invalid input",
        "foo %LINK-3-UPDOWN: changed",
        "Error: invalid argument %%01SHELL/4/LOGIN: rejected",
        "%%01SHELL/9/BAD_SEVERITY: test",
        "%%99SHELL/5/UNSUPPORTED: test",
        "%%10SHELL/5/: empty mnemonic",
        "%%xxSHELL/4/BAD_CODE: test",
        "%BAD-8-LOG: test",
        "2026-12-14 17:55:31, Event warning@MGMT: test",
        "2026-12-14 17:55:31, Event WARNING@: test",
        "Error: no permission",
    ] {
        assert!(!is_unsolicited_notification(line), "{line}");
    }
}

#[tokio::test]
async fn notifications_and_config_rows_do_not_confuse_command_framing() {
    let event = "2026-12-14 17:55:31, Event WARNING@MGMT: signed in";
    let config = "authentication-mode password\r\n login\r\n[Board Properties]\r\n[Slot 0]\r\n[V200R003C00]\r\n<none>\r\n)#\r\nError packets: 0";
    for (command, content) in [
        ("display current-configuration", config),
        ("show logging", event),
    ] {
        let transcript = format!(
            "{event}\r\n{command}\r\n{content}\r\n%LINK-3-UPDOWN: event\r\nlab#\r\n{event}\r\n"
        );
        let mut io = Fixture::default();
        io.reply(&[&transcript]);
        let batch = transact(&mut io, "lab#", Request::Exec(command), limits())
            .await
            .unwrap();
        let row = &batch.results[0];
        assert_eq!(row.status, "ok");
        if command == "show logging" {
            assert_eq!(row.stdout, format!("{event}\n%LINK-3-UPDOWN: event"));
        } else {
            assert_eq!(row.stdout, config.replace('\r', ""));
        }
    }
}

#[tokio::test]
async fn no_rejection_is_attributed_without_echo_even_in_a_notification_flood() {
    for prefix in [
        "% Invalid input\r\n".to_owned(),
        "%SYS-5-NOTICE: event\r\n".repeat(17),
    ] {
        let mut io = Fixture::default();
        io.reply(&[&prefix, "configure\r\nlab(config)#"]);
        let lines = ["configure".to_owned()];
        let batch = transact(&mut io, "lab#", Request::Many(&lines), limits())
            .await
            .unwrap();
        assert_eq!(batch.results[0].execution, Some(Execution::UNKNOWN));
        assert_eq!(batch.results[0].error_code, Some("CLI_ECHO_MISSING"));
    }
}

#[test]
fn credential_questions_require_prompt_syntax_and_view_aliases_are_explicit() {
    for statement in [
        "authentication-mode password",
        "no login",
        "set username",
        "foo passcode",
    ] {
        assert!(!needs_reply(statement.as_bytes()));
    }
    for prompt in [
        "Password",
        "Enter password:",
        "Login?",
        "Username:",
        "Confirm (yes/no)",
        "Continue [y/n/c]",
        "Overwrite file? [Y/N/A]:",
        "Do you want to continue? (y/n) [n]:",
        "Press any key to continue...",
        "Press Enter to continue.",
    ] {
        assert!(needs_reply(prompt.as_bytes()), "{prompt}");
    }
    for command in ["sys", "system-view immediately", "system-view share"] {
        check_transition("<Core>", "<Core>", "[Core]", command).unwrap();
    }
    for command in [
        "conf",
        "conf t",
        "conf term",
        "config t",
        "config terminal",
        "configure term",
        "configure  terminal",
        "configure exclusive",
        "configure private",
    ] {
        check_transition("lab#", "lab#", "lab(config)#", command).unwrap();
    }
    // Double-space commands cannot bypass transition validation.
    assert!(check_transition("lab#", "lab#", "lab#", "configure  terminal").is_err());
    // Cisco `configure terminal` from user EXEC `>` must not accept privileged EXEC `#`.
    assert!(check_transition("edge>", "edge>", "edge#", "configure terminal").is_err());
    // Juniper Junos & Palo Alto PAN-OS transition `user@host>` -> `user@host#` -> `user@host>`.
    for command in ["configure", "configure private", "configure exclusive"] {
        check_transition("admin@edge>", "admin@edge>", "admin@edge#", command).unwrap();
    }
    check_transition("admin@edge>", "admin@edge#", "admin@edge>", "exit").unwrap();
    check_transition("edge>", "edge>", "edge#", "en").unwrap();
}

#[test]
fn a_single_command_keeps_the_trace_warning_on_the_wire() {
    let batch = RemoteManyResult {
        status: "ok",
        alias: "lab".into(),
        failure: None,
        trace_warning: trace_warning(Request::Exec("debug dp basic")),
        results: vec![completed(
            0,
            CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                output_truncated: false,
            },
        )],
        host_fingerprint: None,
        host_key_algorithm: None,
        auth_key_fingerprint: None,
        verified_host_keys: vec![],
    };
    assert_eq!(
        serde_json::to_value(single_result(batch)).unwrap()["trace_warning"],
        TRACE_WARNING
    );
}

#[test]
fn generic_trace_is_never_a_verified_cleanup() {
    for line in [
        "debug dp basic",
        "DEBUG DP drop",
        "undebug dp basic",
        "undebug dp filter id 73",
    ] {
        let commands = ["show fixture".to_owned(), line.to_owned()];
        let warning = trace_warning(Request::Many(&commands)).unwrap();
        assert!(warning.contains("unverified") && warning.contains("Do not replay"));
    }
    assert!(trace_warning(Request::Exec("show debug")).is_none());
}

#[tokio::test]
async fn device_third_step_uncertain_and_wire_summary_never_replay() {
    for (third, event, expected) in [
        ("fixture-step\r\n", Some(ChannelMsg::Eof), "CLI_INCOMPLETE"),
        (
            "fixture-step\r\nlab(config-demo)#",
            Some(ChannelMsg::Close),
            "CLI_INCOMPLETE",
        ),
        ("fixture-step\r\nother#", None, "CLI_PROMPT_MISMATCH"),
        (
            "fixture-step\r\nContinue [y/n]",
            None,
            "CLI_INTERACTION_REQUIRED",
        ),
        (
            "fixture-step\r\n%SYS-5-NOTICE: private\r\n",
            None,
            "COMMAND_TIMEOUT",
        ),
    ] {
        let mut io = Fixture::default();
        io.reply(&["configure\r\nlab(config)#"]);
        io.reply(&["demo-view\r\nlab(config-demo)#"]);
        io.reply(&[third]);
        io.disconnect = event.map(|e| (Some(e), false));
        let lines = [
            "configure",
            "demo-view",
            "fixture-step",
            "end",
            "show fixture",
        ]
        .map(String::from);
        let batch = transact(&mut io, "lab#", Request::Many(&lines), limits())
            .await
            .unwrap();
        assert!(!batch.reusable);
        assert_eq!(
            io.writes,
            lines[..3]
                .iter()
                .map(|s| format!("{s}\r").into_bytes())
                .collect::<Vec<_>>()
        );
        let failure = StepFailure::first(&batch.results).unwrap();
        let wire = serde_json::to_value(&failure).unwrap();
        assert_eq!(wire["step"], 3);
        assert_eq!(wire["index"], 2);
        assert_eq!(wire["error_code"], expected);
        assert_eq!(wire["may_have_applied"], true);
        assert_eq!(wire["execution_state"], "possibly_executed");
        assert!(
            wire["error_message"]
                .as_str()
                .unwrap()
                .contains("Do not replay")
        );
        assert!(!wire.to_string().contains("private"));
        assert_eq!(batch.results[1].execution, Some(Execution::CONFIRMED));
        assert!(
            batch.results[3..]
                .iter()
                .all(|x| x.status == "cancelled" && x.execution == Some(Execution::CANCELLED))
        );
    }
}

#[tokio::test]
async fn clean_eof_requires_delimited_echo_and_prompt_and_prevents_further_writes() {
    for (reply, confirmed) in [
        ("show test\r\nrow\r\nlab#\r\n", true),
        ("show test\r\nrow\r\nlab# ", true),
        ("show test\r\nrow\r\nlab#", false),
        ("show test\r\nrow\r\nla", false),
        ("lab#\r\n", false),
        ("show test\r\nrow\r\nlab#\r\nextra", false),
    ] {
        let mut io = Fixture::default();
        io.reply(&[reply]);
        io.disconnect = Some((Some(ChannelMsg::Eof), false));
        let lines = ["show test", "later", "never"].map(String::from);
        let batch = transact(&mut io, "lab#", Request::Many(&lines), limits())
            .await
            .unwrap();
        assert_eq!(io.writes, [b"show test\r".to_vec()]);
        assert!(!batch.reusable);
        if confirmed {
            assert_eq!(batch.results[0].execution, Some(Execution::CONFIRMED));
            assert_eq!(batch.results[1].execution, Some(Execution::NOT_SENT));
            assert_eq!(batch.results[1].error_code, Some("CLI_NOT_SENT"));
            assert_eq!(StepFailure::first(&batch.results).unwrap().step, 2);
        } else {
            assert_eq!(batch.results[0].execution, Some(Execution::UNKNOWN));
        }
        assert_eq!(batch.results[2].execution, Some(Execution::CANCELLED));
    }
}

#[tokio::test]
async fn only_verified_empty_debug_is_allowed_across_steps_and_notices() {
    for response in [
        "show debug\r\nlab#",
        "lab#\r\n%SYS-5-NOTICE: private\r\nlab#show debug\r\nlab#",
        "show debug\r\n%SYS-5-NOTICE: private\r\nlab#",
        "show debug\r\nlab#\r\n%SYS-5-NOTICE: private\r\n",
    ] {
        let mut io = Fixture::default();
        io.reply(&[response]);
        io.reply(&["show clock\r\n12:00\r\nlab#"]);
        io.reply(&[response]);
        let lines = ["show debug", "show clock", "show debug"].map(String::from);
        let batch = transact(&mut io, "lab#", Request::Many(&lines), limits())
            .await
            .unwrap();
        assert!(batch.reusable, "{:?}", batch.results);
        for i in [0, 2] {
            assert_eq!(batch.results[i].exit_code, Some(0));
            assert!(batch.results[i].stdout.is_empty());
        }
    }
    for (line, reply) in [
        ("show other", "show other\r\nlab#"),
        ("show debug", "%SYS-5-NOTICE: private\r\nlab#"),
        ("show debug", "show debug\r\nother#"),
        ("show debug", "show debug\r\nlab#\x1b["),
    ] {
        let mut io = Fixture::default();
        io.reply(&[reply]);
        assert!(
            transact(&mut io, "lab#", Request::Exec(line), limits())
                .await
                .is_err()
        );
        assert_eq!(io.writes.len(), 1);
    }
}

#[tokio::test]
async fn a_delayed_previous_prompt_must_not_finish_the_new_response() {
    struct Delayed(VecDeque<(&'static str, u64)>);
    impl Terminal for Delayed {
        async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
            if let Some(&(frame, ms)) = self.0.front() {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                self.0.pop_front();
                Ok(frame.as_bytes().to_vec())
            } else {
                std::future::pending().await
            }
        }
        async fn write(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure> {
            assert_eq!(bytes, b"show fixture\r");
            Ok(())
        }
        fn ending(&self) -> &'static str {
            "\r"
        }
    }
    let mut io = Delayed(VecDeque::from([
        ("lab#", 0),
        ("\r\nshow fixture\r\n", 230),
        ("row\r\nlab#", 1),
    ]));
    let batch = transact(&mut io, "lab#", Request::Exec("show fixture"), limits())
        .await
        .unwrap();
    assert_eq!(batch.results[0].stdout, "row");
}

#[tokio::test]
async fn third_query_reports_only_its_own_counts_without_replaying_or_leaking_data() {
    let mut io = Fixture::default();
    let query = Query::new("show fixture".into(), None).unwrap();
    for _ in 0..2 {
        io.reply(&["show fixture\r\nprevious result\r\nlab# "]);
        let done = transact(&mut io, "lab#", Request::Query(&query), limits())
            .await
            .unwrap();
        assert!(done.reusable);
    }
    let chunks = ["show fix", "ture\r\none\r\n", "private-line\r\nunfinished"];
    io.reply(&chunks);
    io.disconnect = Some((Some(ChannelMsg::Eof), true));
    let mut opts = limits();
    opts.output_bytes = Some(5);
    let failure = transact(&mut io, "lab#", Request::Query(&query), opts)
        .await
        .err()
        .unwrap();
    assert_eq!(failure.code, "CLI_INCOMPLETE");
    assert!(failure.message.starts_with(&
        format!(
            "Device response incomplete (SSH EOF, reused PTY, stage=reading_output, echo=true, received {} terminal bytes, 2 complete output lines, advanced 0 pages, clipped=true). Do not replay.",
            chunks.concat().len()
        )
    ));
    assert_eq!(io.writes, vec![b"show fixture\r".to_vec(); 3]);
}

#[tokio::test]
async fn early_exit_identifies_wait_stage_and_never_turns_a_tentative_prompt_into_success() {
    for (reply, event, reason, stage) in [
        (
            "",
            Some(ChannelMsg::Close),
            "SSH close",
            "before_first_byte",
        ),
        ("show fixture\r\n", None, "end of SSH channel", "after_echo"),
        (
            "show fixture\r\nrow\r\nlab# ",
            Some(ChannelMsg::ExitStatus { exit_status: 0 }),
            "SSH exit status 0",
            "prompt_settling",
        ),
        (
            "--More--",
            Some(ChannelMsg::Eof),
            "SSH EOF",
            "pager_pending",
        ),
        (
            "Confirm [y/n]",
            Some(ChannelMsg::ExitSignal {
                signal_name: russh::Sig::Custom("private".into()),
                core_dumped: false,
                error_message: "secret".into(),
                lang_tag: "private".into(),
            }),
            "SSH exit signal",
            "interaction_pending",
        ),
        (
            "other#",
            Some(ChannelMsg::XonXoff {
                client_can_do: false,
            }),
            "unexpected SSH channel event",
            "unexpected_prompt",
        ),
    ] {
        let mut io = Fixture::default();
        io.reply(&[reply]);
        io.disconnect = Some((event, false));
        let error = transact(&mut io, "lab#", Request::Exec("show fixture"), limits())
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "CLI_INCOMPLETE");
        assert!(
            error
                .message
                .contains(&format!("{reason}, fresh PTY, stage={stage},")),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains(&format!("received {} terminal bytes", reply.len()))
        );
        for text in [
            "lab#",
            "other#",
            "private",
            "secret",
            "show fixture",
            "Confirm",
        ] {
            assert!(!error.message.contains(text));
        }
        assert_eq!(io.writes, [b"show fixture\r".to_vec()]);
    }
}

#[tokio::test]
async fn interrupted_page_counts_only_sent_advances_and_cancels_later_commands() {
    let mut io = Fixture::default();
    io.reply(&["show fixture\r\none\r\n--Mo", "re--"]);
    io.reply(&["\r\x1b[2Ktwo\r\n--More--"]);
    io.reply(&[]);
    io.disconnect = Some((Some(ChannelMsg::ExitStatus { exit_status: 7 }), true));
    let commands = ["show fixture", "show later"].map(String::from);
    let batch = transact(&mut io, "lab#", Request::Many(&commands), limits())
        .await
        .unwrap();
    assert!(!batch.reusable);
    assert_eq!(batch.results[0].error_code, Some("CLI_INCOMPLETE"));
    let message = batch.results[0].error_message.as_deref().unwrap();
    assert!(message.contains("SSH exit status 7, reused PTY, stage=after_page_advance"));
    assert!(message.contains("2 complete output lines, advanced 2 pages"));
    assert!(batch.results[0].stdout.is_empty());
    assert_eq!(batch.results[1].status, "cancelled");
    assert_eq!(io.writes, [b"show fixture\r".to_vec(), vec![32], vec![32]]);
}

#[tokio::test]
async fn network_device_vendor_modes_require_explicit_returns() {
    for (login, script) in [
        (
            "<H3C>",
            vec![
                ("system-view", "[H3C]"),
                (
                    "interface GigabitEthernet 1/0/1",
                    "[H3C-GigabitEthernet1/0/1]",
                ),
                ("return", "<H3C>"),
            ],
        ),
        (
            "<HUAWEI>",
            vec![
                ("system-view", "[~HUAWEI]"),
                ("interface GE1/0/1", "[*HUAWEI-GE1/0/1]"),
                ("return", "<HUAWEI>"),
            ],
        ),
        (
            "HRP_M<FW>",
            vec![("system-view", "HRP_M[FW]"), ("return", "HRP_M<FW>")],
        ),
        (
            "Router>",
            vec![
                ("enable", "Router#"),
                ("configure terminal", "Router(config)#"),
                ("interface Gi0/1", "Router(config-if)#"),
                ("end", "Router#"),
                ("disable", "Router>"),
            ],
        ),
        (
            "Ruijie#",
            vec![
                ("configure terminal", "Ruijie(config)#"),
                ("interface vlan 1", "Ruijie(config-if-VLAN 1)#"),
                ("end", "Ruijie#"),
            ],
        ),
        (
            "admin@junos>",
            vec![
                ("configure", "admin@junos#"),
                ("set system host-name junos", "admin@junos#"),
                ("exit", "admin@junos>"),
            ],
        ),
        (
            "[admin@MikroTik] >",
            vec![
                ("/ip address", "[admin@MikroTik] /ip address>"),
                ("print", "[admin@MikroTik] /ip address>"),
                ("/", "[admin@MikroTik] >"),
            ],
        ),
    ] {
        let mut fixture = Fixture::default();
        let mut commands = Vec::new();
        for (line, next) in script {
            commands.push(line.to_owned());
            fixture.reply(&[line, "\r\n", next, " "]);
        }
        let batch = transact(&mut fixture, login, Request::Many(&commands), limits())
            .await
            .unwrap();
        assert!(batch.reusable, "{login}: {:?}", batch.results);
        assert_eq!(
            fixture.writes,
            commands
                .iter()
                .map(|s| format!("{s}\r").into_bytes())
                .collect::<Vec<_>>()
        );
    }

    // Standard Junos `configure` response emits `[edit]` before `admin@junos#`.
    let mut junos = Fixture::default();
    junos.reply(&["configure\r\nEntering configuration mode\r\n[edit]\r\nadmin@junos# "]);
    junos.reply(&["exit\r\nExiting configuration mode\r\nadmin@junos> "]);
    let cmds = ["configure", "exit"].map(String::from);
    let batch = transact(&mut junos, "admin@junos>", Request::Many(&cmds), limits())
        .await
        .unwrap();
    assert!(batch.reusable, "junos [edit] banner: {:?}", batch.results);
}

#[tokio::test]
async fn network_device_only_advances_active_pagers_and_keeps_draining_when_clipped() {
    let mut io = Fixture::default();
    io.reply(&[
        "show interfaces\r\n--More--",
        "\r\nfirst\r\n\x1b[7m--Mo",
        "re--\x1b[0m",
    ]);
    io.reply(&["\r\x1b[2Ksecond\r\n---- More ---- (67%)"]);
    io.reply(&["\r\x1b[2Klast\r\ned", "ge# "]);
    let mut opts = limits();
    opts.output_bytes = Some(11);
    let batch = transact(&mut io, "edge#", Request::Exec("show interfaces"), opts)
        .await
        .unwrap();
    assert!(batch.reusable);
    assert!(batch.results[0].output_truncated);
    assert_eq!(batch.results[0].stdout, "--More--\nfi");
    assert_eq!(
        io.writes,
        [b"show interfaces\r".to_vec(), vec![32], vec![32]]
    );
}

#[tokio::test]
async fn network_device_stops_without_answering_or_sending_later_lines() {
    for (command, reply, code) in [
        ("enable", "enable\r\nPassword: ", "CLI_INTERACTION_REQUIRED"),
        (
            "test",
            "test\r\nContinue? [Y/N]: ",
            "CLI_INTERACTION_REQUIRED",
        ),
        (
            "test",
            "test\r\nContinue? [Y/N]:\r\nedge#",
            "CLI_INTERACTION_REQUIRED",
        ),
        (
            "show logging",
            "show logging\r\nContinue? [Y/N]:\r\nedge# ",
            "CLI_INTERACTION_REQUIRED",
        ),
        ("test", "test\r\n[confirm]", "CLI_INTERACTION_REQUIRED"),
        ("test", "test\r\nwrong#", "CLI_PROMPT_MISMATCH"),
        ("test", "test\r\nwrong#\r\nedge# ", "CLI_PROMPT_MISMATCH"),
        (
            "test",
            "test\r\nedge(config)#\r\nedge#",
            "CLI_PROMPT_MISMATCH",
        ),
        (
            "configure terminal",
            "configure terminal\r\nedge#",
            "CLI_PROMPT_MISMATCH",
        ),
        ("configure terminal", "edge(config)#", "CLI_ECHO_MISSING"),
    ] {
        let mut io = Fixture::default();
        io.reply(&[reply]);
        let commands = [command, "show version"].map(String::from);
        let batch = transact(&mut io, "edge#", Request::Many(&commands), limits())
            .await
            .unwrap();
        assert!(!batch.reusable);
        assert_eq!(batch.results[0].error_code, Some(code), "{reply}");
        assert_eq!(batch.results[1].status, "cancelled");
        assert_eq!(io.writes.len(), 1);
    }
    let mut io = Fixture::default();
    io.reply(&["system-view\r\n[Core]"]);
    let error = transact(&mut io, "<Core>", Request::Exec("system-view"), limits())
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, "CLI_VIEW_NOT_RESTORED");
}

#[tokio::test]
async fn network_device_reports_vendor_errors_even_beyond_capture_limit() {
    for diagnostic in [
        "Error: Unrecognized command found at '^' position.",
        "Error:Incomplete command found at '^' position.",
        "% Wrong parameter found at '^' position.",
        "% Invalid input detected at '^' marker.",
        "% Command authorization failed.",
        "                      ^-----unrecognized keyword bad_cmd",
        "                     ^-----incomplete command",
        "                      ^-----ambiguous keyword c",
    ] {
        let mut io = Fixture::default();
        io.reply(&["display foo\r\n123456789\r\n", diagnostic, "\r\n<Lab>"]);
        let mut opts = limits();
        opts.output_bytes = Some(4);
        let commands = ["display foo", "display version"].map(String::from);
        let batch = transact(&mut io, "<Lab>", Request::Many(&commands), opts)
            .await
            .unwrap();
        assert_eq!(batch.results[0].status, "remote_error");
        assert_eq!(batch.results[0].execution, Some(Execution::REJECTED));
        assert_eq!(batch.results[1].status, "cancelled");
        assert!(!batch.reusable);
    }
}

#[test]
fn network_device_rejects_control_input_and_unexpected_login_modes() {
    for cmd in [
        "",
        "show clock\rend",
        "display\nversion",
        "enable?",
        " \u{1b}",
        "show\tclock",
    ] {
        assert!(validate(cmd, None).is_err());
    }
    assert!(validate("show version", Some("")).is_err());
    assert!(validate("display interface brief | include UP", None).is_ok());
    assert!(login_prompt(b"[~HUAWEI]").is_err());
    assert!(login_prompt(b"[edit protocols ospf]\r\nadmin@edge#").is_err());
    assert!(login_prompt(b"Switch(config-if)#").is_err());
    assert!(login_prompt(b"Continue? [Y/N]").is_err());
    assert_eq!(
        login_prompt(b"HRP_S<FW>").unwrap().as_deref(),
        Some("HRP_S<FW>")
    );
    assert!(same_device("HRP_M<FW>", b"HRP_S[FW]").is_none());
    assert_eq!(
        login_prompt(b"\x1b[32m<Core>\x1b[0m").unwrap().as_deref(),
        Some("<Core>")
    );
    // Bracketed or parenthesized login banner prose must not be misclassified as a config view.
    assert_eq!(
        login_prompt(b"[WARNING: Authorized Access Only]\r\n<Core>")
            .unwrap()
            .as_deref(),
        Some("<Core>")
    );
    assert_eq!(
        login_prompt(b"[NOTICE]\r\nRouter#").unwrap().as_deref(),
        Some("Router#")
    );
    assert!(login_prompt(b"[HUAWEI]").is_err());
    assert_eq!(
        login_prompt(b"# (Authorized Users Only) #\r\nRouter#")
            .unwrap()
            .as_deref(),
        Some("Router#")
    );
    assert_eq!(
        login_prompt(b"[admin@MikroTik] >").unwrap().as_deref(),
        Some("[admin@MikroTik] >")
    );
}

#[tokio::test]
async fn wrapped_command_echo_matches_across_lines_and_rejects_partial_prefixes() {
    let command =
        "display current-configuration interface GigabitEthernet0/0/1 | include description";
    let mut io = Fixture::default();
    // 80-column wrap preserving the trailing space on line 1, plus a second wrap.
    io.reply(&[
        "<Core-01>display current-configuration interface GigabitEthernet0/0/1 | include \r\n",
        "descrip\r\n",
        "tion\r\n",
        " description uplink\r\n<Core-01>",
    ]);
    let batch = transact(&mut io, "<Core-01>", Request::Exec(command), limits())
        .await
        .unwrap();
    assert_eq!(batch.results[0].status, "ok");
    assert_eq!(batch.results[0].stdout, " description uplink");
    assert!(batch.reusable);

    // Wrap where the terminal drops the space at the wrap boundary.
    let mut io = Fixture::default();
    io.reply(&[
        "Router# display current-configuration interface GigabitEthernet0/0/1 | include\r\n",
        "description\r\n",
        " description uplink\r\nRouter#",
    ]);
    let batch = transact(&mut io, "Router#", Request::Exec(command), limits())
        .await
        .unwrap();
    assert_eq!(batch.results[0].status, "ok");
    assert_eq!(batch.results[0].stdout, " description uplink");

    // A partial prefix followed by non-matching output or a prompt still fails closed.
    let mut io = Fixture::default();
    io.reply(&["display current-configuration\r\n% Unrecognized\r\n<Core-01>"]);
    let err = transact(&mut io, "<Core-01>", Request::Exec(command), limits())
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, "CLI_ECHO_MISSING");
}

#[tokio::test]
async fn wrapped_echo_preserves_utf8_bytes_and_accepts_only_boundary_spaces() {
    let command = "show  日志   traffic";
    let mut io = Fixture::default();
    io.responses.push_back(vec![
        b"lab# show\r\n\xe6\x97\r\n".to_vec(),
        b"\xa5\xe5\xbf".to_vec(),
        b"\x97\r\n traffic\r\nrow\r\nlab#".to_vec(),
    ]);
    let batch = transact(&mut io, "lab#", Request::Exec(command), limits())
        .await
        .unwrap();
    assert_eq!(batch.results[0].stdout, "row");
    assert_eq!(io.writes.len(), 1);
    for (command, first, second) in [
        ("show  logging", "show", "   logging"),
        ("show  logging", "sho", " w  logging"),
        ("show  logging", "show", "lab#"),
    ] {
        let mut matched = 0;
        assert!(advance_echo(
            first.as_bytes(),
            "lab#",
            command,
            false,
            &mut matched
        ));
        assert!(!advance_echo(
            second.as_bytes(),
            "lab#",
            command,
            false,
            &mut matched
        ));
    }
    let mut matched = 0;
    assert!(!advance_echo(
        b"show log",
        "lab#",
        "show log",
        true,
        &mut matched
    ));
}

#[tokio::test]
async fn pagers_outside_an_echoed_response_never_receive_a_space() {
    for reply in ["--More--", "show clock\r\nrow\r\nlab#\r\n--More--"] {
        let mut io = Fixture::default();
        io.reply(&[reply]);
        let error = transact(&mut io, "lab#", Request::Exec("show clock"), limits())
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, "CLI_PROMPT_MISMATCH");
        assert_eq!(io.writes, [b"show clock\r".to_vec()]);
    }
}

#[tokio::test]
async fn unsolicited_notices_do_not_rearm_a_stuck_pager() {
    let mut io = Fixture::default();
    io.reply(&["show clock\r\nrow\r\n--More--"]);
    io.reply(&["%LINK-3-UPDOWN: event\r\n--More--"]);
    let error = transact(&mut io, "lab#", Request::Exec("show clock"), limits())
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, "CLI_PAGER_STALLED");
    assert_eq!(io.writes, [b"show clock\r".to_vec(), b" ".to_vec()]);
}

#[tokio::test]
async fn piped_log_queries_preserve_matching_rows_and_runtime_failures_flag_uncertainty() {
    let row = "2026-12-28 12:00:00, Event INFO@TEST: entry";
    let mut io = Fixture::default();
    io.reply(&["show logging|include 2026-12-28\r\n", row, "\r\nlab#"]);
    let batch = transact(
        &mut io,
        "lab#",
        Request::Exec("show logging|include 2026-12-28"),
        limits(),
    )
    .await
    .unwrap();
    assert_eq!(batch.results[0].status, "ok");
    assert_eq!(batch.results[0].stdout, row);

    let mut io = Fixture::default();
    io.reply(&["resolve foo\r\nfailure: dns name does not exist\r\n[admin@MikroTik] >"]);
    let cmds = ["resolve foo", "print"].map(String::from);
    let batch = transact(
        &mut io,
        "[admin@MikroTik] >",
        Request::Many(&cmds),
        limits(),
    )
    .await
    .unwrap();
    assert!(!batch.reusable);
    assert_eq!(batch.results[0].status, "remote_error");
    assert_eq!(batch.results[0].error_code, Some("CLI_REJECTED"));
    let exec = batch.results[0].execution.unwrap();
    assert_eq!(exec.execution_state, "possibly_executed");
    assert!(exec.may_have_applied);
    assert_eq!(batch.results[1].status, "cancelled");

    // Completed newline-terminated interactive challenges must still fail closed.
    for chunks in [
        vec!["test\r\nContinue? [Y/N]:\r\nedge# "],
        vec!["test\r\nContinue?", " [Y/N]:\r\n", "edge# "],
    ] {
        let mut io = Fixture::default();
        io.reply(&chunks);
        let err = transact(&mut io, "edge#", Request::Exec("test"), limits())
            .await
            .err()
            .unwrap();
        assert_eq!(err.code, "CLI_INTERACTION_REQUIRED");
    }

    // Allowlisted pager ending in "press any key to continue" advances with Space rather than failing interaction.
    let mut io = Fixture::default();
    io.reply(&["show clock\r\nrow 1\r\n--More-- press any key to continue"]);
    io.reply(&["\r\x1b[2Krow 2\r\nlab# "]);
    let batch = transact(&mut io, "lab#", Request::Exec("show clock"), limits())
        .await
        .unwrap();
    assert_eq!(batch.results[0].status, "ok");
    assert_eq!(batch.results[0].stdout, "row 1\nrow 2");
    assert_eq!(io.writes, [b"show clock\r".to_vec(), b" ".to_vec()]);

    // Numeric CLI diagnostics such as `Command parse error: 1` are never discarded as counters.
    let mut io = Fixture::default();
    io.reply(&["test\r\nCommand parse error: 1\r\nedge# "]);
    let batch = transact(&mut io, "edge#", Request::Exec("test"), limits())
        .await
        .unwrap();
    assert_eq!(batch.results[0].status, "remote_error");
    assert_eq!(batch.results[0].error_code, Some("CLI_REJECTED"));
}

#[tokio::test]
async fn silent_pager_stall_fails_promptly_instead_of_waiting_for_command_timeout() {
    let mut io = Fixture::default();
    io.reply(&["display log\r\nline 1\r\n---- More ----"]);
    io.reply(&[]);
    let mut opts = limits();
    opts.command_timeout = Some(Duration::from_secs(10));
    let started = Instant::now();
    let err = transact(&mut io, "<Core-01>", Request::Exec("display log"), opts)
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, "CLI_PAGER_STALLED");
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(io.writes, [b"display log\r".to_vec(), b" ".to_vec()]);
}

#[tokio::test]
async fn round17_m12_exchange_enforces_absolute_missing_echo_and_space_redraw_deadlines() {
    // 1. Unsampled query receiving only `lab#\r\n` and silence fails promptly
    // with CLI_ECHO_MISSING instead of waiting for the 10-second command timeout.
    let mut io = Fixture::default();
    io.reply(&["lab#\r\n"]);
    let mut opts = limits();
    opts.command_timeout = Some(Duration::from_secs(10));
    let started = Instant::now();
    let err = transact(&mut io, "lab#", Request::Exec("show version"), opts)
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, "CLI_ECHO_MISSING");
    assert!(started.elapsed() < Duration::from_secs(5));

    // 2. Repeated space redraws after `Login` do not renew interaction
    // settlement indefinitely.
    struct SpaceRedrawTerminal {
        sent_initial: bool,
    }
    impl Terminal for SpaceRedrawTerminal {
        async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
            if !self.sent_initial {
                self.sent_initial = true;
                return Ok(b"lab#\r\nLogin".to_vec());
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
            Ok(b" ".to_vec())
        }
        async fn read_response(
            &mut self,
            _: &ReadProgress,
        ) -> Result<Option<Vec<u8>>, RemoteFailure> {
            self.read().await.map(Some)
        }
        async fn write(&mut self, _: &[u8]) -> Result<(), RemoteFailure> {
            Ok(())
        }
        fn ending(&self) -> &'static str {
            "\r"
        }
    }
    let mut redraw = SpaceRedrawTerminal {
        sent_initial: false,
    };
    let mut opts2 = limits();
    opts2.command_timeout = Some(Duration::from_secs(10));
    let started2 = Instant::now();
    let err2 = transact(&mut redraw, "lab#", Request::Exec("show version"), opts2)
        .await
        .err()
        .unwrap();
    assert_eq!(err2.code, "CLI_INTERACTION_REQUIRED");
    assert!(started2.elapsed() < Duration::from_secs(2));
}
