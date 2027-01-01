use super::*;

#[test]
fn credential_reprompts_and_bad_passwords_are_login_failures() {
    for response in [
        "% Bad passwords",
        "% Bad password",
        "Login failed!",
        "Authentication failure",
        "Error: Failed to pass the authentication.",
        "Error: Invalid username or password.",
        "Error: Password error.",
        "Password: ",
        "\r\nUsername:\r\n",
        "User: ",
        "login:",
    ] {
        assert_eq!(
            check_login_failure(response.as_bytes()).unwrap_err().code,
            "AUTH_FAILED",
            "{response}"
        );
    }
    assert!(check_login_failure(b"Last login: yesterday\r\nRouter#").is_ok());
    assert!(check_login_failure(b"Last authentication failure: yesterday\r\nRouter#").is_ok());
    assert!(check_login_failure(b"Warning: do not use a bad password.\r\nRouter#").is_ok());
    let mut custom = HostProfile::default();
    custom.advanced.telnet_prompts = Some(crate::model::TelnetPrompts {
        login: "Account:".into(),
        password: "Secret:".into(),
    });
    let prompts = login_prompts(&custom);
    assert_eq!(
        check_login_failure_with_prompts(b"Account: ", Some(&prompts))
            .unwrap_err()
            .code,
        "AUTH_FAILED"
    );
    assert_eq!(
        check_login_failure_with_prompts(b"Secret: ", Some(&prompts))
            .unwrap_err()
            .code,
        "AUTH_FAILED"
    );
}

#[tokio::test]
async fn banner_mentioning_password_never_discloses_password_as_username() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        write
            .write_all(b"Never share your password:")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        write
            .write_all(b"\r\nLast login: yesterday\r\nUsername: ")
            .await
            .unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "admin");
        write
            .write_all(b"Never share your password:")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        write.write_all(b"\r\nPassword: ").await.unwrap();
        assert_eq!(lines.next_line().await.unwrap().unwrap(), "vty-secret");
        write.write_all(b"\r\n<Switch>").await.unwrap();
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    let prompts = login_prompts(&HostProfile::default());
    authenticate(
        &mut client,
        "admin",
        "vty-secret",
        &prompts,
        TelnetParser::device(),
    )
    .await
    .unwrap();
    server.await.unwrap();

    // Custom prompts matching default text must apply the same banner-prose guard.
    assert!(!matches_prompt_line(
        "never share your password:",
        "password:"
    ));
    assert!(!matches_prompt_line("forgot password:", "password:"));
    assert!(matches_prompt_line("password:", "password:"));
    assert!(matches_prompt_line("enter password:", "password:"));
    assert!(matches_prompt_line("admin's password:", "password:"));
    assert!(matches_prompt_line("myhost login:", "login:"));
    assert!(matches_prompt_line(
        "enter your secret:",
        "enter your secret:"
    ));
}

#[test]
fn login_failure_is_only_recognised_before_the_request_echo() {
    let request = request_line("echo 'Access denied'", &Markers::new());
    let echoed = format!("$ {request}");
    let server_said =
        echoed
            .to_ascii_lowercase()
            .replacen(&request.trim_end().to_ascii_lowercase(), "", 1);
    assert!(check_login_failure(server_said.as_bytes()).is_ok());
    let late = format!("{request}\r\nLogin incorrect\r\nlogin: ");
    let server_said =
        late.to_ascii_lowercase()
            .replacen(&request.trim_end().to_ascii_lowercase(), "", 1);
    assert!(check_login_failure(server_said.as_bytes()).is_err());
    assert_eq!(
        check_login_failure(b"\r\nLogin incorrect\r\nlogin: ")
            .unwrap_err()
            .code,
        "AUTH_FAILED"
    );
}

#[test]
fn output_is_taken_between_the_printed_markers_even_when_input_is_echoed() {
    let markers = Markers::with_tag("t1");
    let Markers {
        begin,
        end,
        begin_source,
        end_source,
    } = &markers;
    let echoed = format!(
        "$ echo {begin_source}\r\nuname\r\necho {end_source}$?\r\n{begin}\r\nLinux\r\n{end}0\r\n$ "
    );
    assert_eq!(extract_output(&echoed, &markers), "Linux");
    assert!(!echoed.contains(&format!("echo {begin}")));
    let silent = format!("device> {begin}\r\nhi\r\n{end}0\r\ndevice> ");
    assert_eq!(extract_output(&silent, &markers), "hi");
    assert_eq!(
        request_line("uname -s  ", &markers),
        format!("echo {begin_source}; uname -s; echo {end_source}$?\r\n")
    );
    assert!(request_line("sleep 1 &", &markers).starts_with(&format!("echo {begin_source}\r\n")));
    assert!(request_line("ls;", &markers).contains("\r\nls;\r\n"));
    assert!(request_line("a\nb", &markers).contains("\r\na\nb\r\n"));
    assert!(request_line("uptime # note", &markers).contains("\r\nuptime # note\r\n"));
}

#[test]
fn markers_differ_per_call_so_output_cannot_end_the_capture() {
    let first = Markers::new();
    let second = Markers::new();
    assert_ne!(first.end, second.end);
    let transcript = format!(
        "{}\r\nold log: {}0\r\nmore\r\n{}0\r\n",
        first.begin, second.end, first.end
    );
    assert_eq!(
        extract_output(&transcript, &first),
        format!("old log: {}0\r\nmore", second.end)
    );
}

#[test]
fn exit_status_is_read_only_once_its_line_is_complete() {
    let markers = Markers::with_tag("t2");
    let at = |text: &str| find_bytes(text.as_bytes(), markers.end.as_bytes(), 0).unwrap();
    let partial = format!("x{}1", markers.end);
    assert_eq!(
        end_status(partial.as_bytes(), at(&partial), &markers, false),
        None
    );
    assert_eq!(
        end_status(partial.as_bytes(), at(&partial), &markers, true),
        Some(Some(1))
    );
    let complete = format!("x{}127\r\n$ ", markers.end);
    assert_eq!(
        end_status(complete.as_bytes(), at(&complete), &markers, false),
        Some(Some(127))
    );
    let no_status = format!("{}$?\r\n", markers.end);
    assert_eq!(
        end_status(no_status.as_bytes(), at(&no_status), &markers, false),
        Some(None)
    );
}

#[test]
fn end_marker_is_found_across_read_boundaries() {
    let marker = b"__END__";
    let first = b"output __EN";
    let mut transcript = first.to_vec();
    assert_eq!(find_bytes(&transcript, marker, 0), None);
    let resume = transcript.len().saturating_sub(marker.len() - 1);
    transcript.extend_from_slice(b"D__0\r\n");
    assert_eq!(find_bytes(&transcript, marker, resume), Some(7));
    assert_eq!(find_bytes(b"ab", marker, 5), None);
}

#[test]
fn profile_prompts_override_defaults_only_when_filled() {
    let mut profile = HostProfile::default();
    let defaults = login_prompts(&profile);
    assert_eq!(defaults.login, ["login:", "username:", "user:"]);
    assert_eq!(defaults.password, ["password:"]);
    profile.advanced.telnet_prompts = Some(crate::model::TelnetPrompts {
        login: " Username: ".into(),
        password: String::new(),
    });
    let custom = login_prompts(&profile);
    assert_eq!(custom.login, ["Username:"]);
    assert_eq!(custom.password, ["password:"]);
}

#[test]
fn strips_telnet_negotiation_and_refuses_options() {
    let mut parser = TelnetParser::default();
    let parsed = parser.consume(&[b'h', b'i', IAC, WILL, 1, b'!']);
    assert_eq!(parsed.data, b"hi!");
    assert_eq!(parsed.replies, [IAC, DONT, 1]);
}

#[test]
fn parser_preserves_state_between_network_reads() {
    let mut parser = TelnetParser::default();
    assert!(parser.consume(&[IAC, DO]).data.is_empty());
    assert_eq!(parser.consume(&[3]).replies, [IAC, WONT, 3]);
}

#[test]
fn telnet_negotiation_is_idempotent_across_packets_and_can_reenable_naws() {
    let mut parser = TelnetParser::device();
    let enable = parser.consume(&[IAC, DO, NAWS]).replies;
    assert!(!enable.is_empty());
    assert!(parser.consume(&[IAC, DO]).replies.is_empty());
    assert!(parser.consume(&[NAWS, IAC, WONT, 1]).replies.is_empty());
    assert_eq!(
        parser.consume(&[IAC, DONT, NAWS]).replies,
        [IAC, WONT, NAWS]
    );
    assert!(parser.consume(&[IAC, DONT, NAWS]).replies.is_empty());
    assert_eq!(parser.consume(&[IAC, DO, NAWS]).replies, enable);
    let mut plain = TelnetParser::default();
    assert_eq!(plain.consume(&[IAC, DO, NAWS]).replies, [IAC, WONT, NAWS]);
    assert!(
        plain
            .consume(&[IAC, DONT, NAWS, IAC, WONT, NAWS])
            .replies
            .is_empty()
    );
}

#[test]
fn device_telnet_parser_negotiates_wide_naws_and_refuses_other_options() {
    let mut parser = TelnetParser::device();
    let naws = parser.consume(&[IAC, DO, NAWS]);
    assert!(naws.data.is_empty());
    assert_eq!(
        naws.replies,
        [
            IAC, WILL, NAWS, IAC, SB, NAWS, 0x08, 0x00, 0x02, 0x00, IAC, SE
        ]
    );
    let other = parser.consume(&[IAC, DO, 3]);
    assert_eq!(other.replies, [IAC, WONT, 3]);
}

#[tokio::test]
async fn split_banner_password_fragment_never_triggers_premature_write() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Send "Password:" in read 1, then continue the banner sentence 250 ms later.
        sock.write_all(b"Password:").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        sock.write_all(b" expires in 7 days\r\nLogin Password: ")
            .await
            .unwrap();
        // Wait long enough for the client to settle and transmit.
        use tokio::io::AsyncBufReadExt;
        let mut reader = tokio::io::BufReader::new(sock);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        line
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut parser = TelnetParser::default();
    let mut transcript = Vec::new();
    read_until(&mut client, &mut parser, &mut transcript, &["password:"])
        .await
        .unwrap();
    // Client must only match AFTER the full split banner line finished and the real prompt settled.
    let seen = String::from_utf8_lossy(&transcript);
    assert!(seen.contains("expires in 7 days"));
    assert!(seen.ends_with("Login Password: "));
    client.write_all(b"secret\r\n").await.unwrap();
    assert_eq!(server.await.unwrap(), "secret\r\n");
}

#[tokio::test]
async fn post_login_split_user_banner_does_not_false_fail_auth() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"User:").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        sock.write_all(b" admin\r\nRouter# ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut parser = TelnetParser::default();
    let mut transcript = Vec::new();
    let prompts = login_prompts(&HostProfile::default());
    wait_for_shell(&mut client, &mut parser, &mut transcript, &prompts)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&transcript).contains("Router#"));
    server.await.unwrap();
}

#[tokio::test]
async fn read_until_output_tolerates_split_banner_and_rejects_settled_reprompt() {
    let markers = Markers::with_tag("r8m5");
    let prompts = login_prompts(&HostProfile::default());
    let request = request_line("echo ok", &markers);

    // Split banner `User:` + 50 ms + ` admin\r\n` before begin marker succeeds.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let begin = markers.begin.clone();
    let end = markers.end.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"User:").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        sock.write_all(format!(" admin\r\n{begin}\r\nhello\r\n{end}0\r\n").as_bytes())
            .await
            .unwrap();
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut parser = TelnetParser::default();
    let mut transcript = Vec::new();
    let status = read_until_output(
        &mut client,
        &mut parser,
        &mut transcript,
        request.trim_end(),
        &markers,
        &prompts,
    )
    .await
    .unwrap();
    assert_eq!(status, Some(0));
    assert_eq!(
        extract_output(&String::from_utf8_lossy(&transcript), &markers),
        "hello"
    );
    server.await.unwrap();

    // Settled re-prompt `login: ` without begin marker fails with AUTH_FAILED.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = tokio::spawn(async move {
        let (mut sock, _) = listener2.accept().await.unwrap();
        sock.write_all(b"login: ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
    });
    let mut client2 = TcpStream::connect(addr2).await.unwrap();
    let mut parser2 = TelnetParser::default();
    let mut transcript2 = Vec::new();
    let err = read_until_output(
        &mut client2,
        &mut parser2,
        &mut transcript2,
        request.trim_end(),
        &markers,
        &prompts,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "AUTH_FAILED");
    server2.await.unwrap();

    // Post-login plural/historical failure-count banners must not
    // false-trigger AUTH_FAILED, while genuine failure lines still reject.
    assert!(
        check_login_failure(b"Authentication failures since last login: 0\r\nRouter# ").is_ok()
    );
    assert!(check_login_failure(b"Authentication failures: 0\r\nRouter# ").is_ok());
    assert!(check_login_failure(b"Authentication failure\r\n").is_err());
    assert!(check_login_failure(b"Authentication failure.\r\n").is_err());
    assert!(check_login_failure(b"Authentication failed\r\n").is_err());

    // Split `Authentication failure` + 20 ms + `s since last login: 0\r\nRouter# `
    // must wait for PROMPT_SETTLE/completion and NOT false-trigger AUTH_FAILED.
    assert!(check_login_failure_completed(b"Authentication failure", Some(&prompts)).is_ok());
    let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let server3 = tokio::spawn(async move {
        let (mut sock, _) = listener3.accept().await.unwrap();
        sock.write_all(b"Authentication failure").await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        sock.write_all(b"s since last login: 0\r\nRouter# ")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
    });
    let mut client3 = TcpStream::connect(addr3).await.unwrap();
    let mut parser3 = TelnetParser::default();
    let mut transcript3 = Vec::new();
    wait_for_shell(&mut client3, &mut parser3, &mut transcript3, &prompts)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&transcript3).contains("Router#"));
    server3.await.unwrap();

    // ANSI-colored prompts and auth failures still match.
    assert!(active_line_matches(
        b"\x1b[32mUsername:\x1b[0m ",
        &["username:"]
    ));
    assert!(check_login_failure(b"\x1b[1;31mAuthentication failure\x1b[0m\r\n").is_err());

    // Incomplete auth failure followed by immediate EOF still
    // reports AUTH_FAILED instead of TELNET_CLOSED.
    let listener4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr4 = listener4.local_addr().unwrap();
    let server4 = tokio::spawn(async move {
        let (mut sock, _) = listener4.accept().await.unwrap();
        sock.write_all(b"Authentication failed").await.unwrap();
        drop(sock);
    });
    let mut client4 = TcpStream::connect(addr4).await.unwrap();
    let mut parser4 = TelnetParser::default();
    let mut transcript4 = Vec::new();
    let err4 = read_until_output(
        &mut client4,
        &mut parser4,
        &mut transcript4,
        request.trim_end(),
        &markers,
        &prompts,
    )
    .await
    .unwrap_err();
    assert_eq!(err4.code, "AUTH_FAILED");
    server4.await.unwrap();

    // Fragmented multiline command echo containing a login-failure
    // phrase (`Login failed!`) before the full echo finishes must NOT trigger AUTH_FAILED.
    let ml_markers = Markers::with_tag("r12m6");
    let ml_cmd = "cat <<'EOF'\nLogin failed!\nEOF";
    let ml_request = request_line(ml_cmd, &ml_markers);
    let ml_begin = ml_markers.begin.clone();
    let ml_end = ml_markers.end.clone();
    let ml_req_trimmed = ml_request.trim_end().to_owned();
    let after_login_failed = ml_req_trimmed.find("Login failed!").unwrap() + "Login failed!".len();
    let part1 = format!("{}\r\n", &ml_req_trimmed[..after_login_failed]);
    let rest = ml_req_trimmed[after_login_failed..].trim_start_matches(['\r', '\n']);
    let part2 = format!("{rest}\r\n{ml_begin}\r\nLogin failed!\r\n{ml_end}0\r\n");
    let listener5 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr5 = listener5.local_addr().unwrap();
    let server5 = tokio::spawn(async move {
        let (mut sock, _) = listener5.accept().await.unwrap();
        sock.write_all(part1.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        sock.write_all(part2.as_bytes()).await.unwrap();
    });
    let mut client5 = TcpStream::connect(addr5).await.unwrap();
    let mut parser5 = TelnetParser::default();
    let mut transcript5 = Vec::new();
    let ml_status = read_until_output(
        &mut client5,
        &mut parser5,
        &mut transcript5,
        &ml_req_trimmed,
        &ml_markers,
        &prompts,
    )
    .await
    .unwrap();
    assert_eq!(ml_status, Some(0));
    assert_eq!(
        extract_output(&String::from_utf8_lossy(&transcript5), &ml_markers),
        "Login failed!"
    );
    server5.await.unwrap();

    // Repeated IAC NOP control-only traffic must not postpone
    // authentication re-prompt settlement during command execution.
    let listener6 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr6 = listener6.local_addr().unwrap();
    let server6 = tokio::spawn(async move {
        let (mut sock, _) = listener6.accept().await.unwrap();
        sock.write_all(b"login: ").await.unwrap();
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if sock.write_all(&[255, 241]).await.is_err() {
                break;
            }
        }
    });
    let mut client6 = TcpStream::connect(addr6).await.unwrap();
    let mut parser6 = TelnetParser::default();
    let mut transcript6 = Vec::new();
    let err6 = tokio::time::timeout(
        Duration::from_secs(2),
        read_until_output(
            &mut client6,
            &mut parser6,
            &mut transcript6,
            request.trim_end(),
            &markers,
            &prompts,
        ),
    )
    .await
    .expect("IAC NOP must not postpone AUTH_FAILED settlement")
    .unwrap_err();
    assert_eq!(err6.code, "AUTH_FAILED");
    drop(client6);
    server6.await.unwrap();

    // Pre-begin login failure delivered in the same packet as
    // begin+end markers must still return AUTH_FAILED.
    let listener7 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr7 = listener7.local_addr().unwrap();
    let begin7 = markers.begin.clone();
    let end7 = markers.end.clone();
    let server7 = tokio::spawn(async move {
        let (mut sock, _) = listener7.accept().await.unwrap();
        let payload = format!("Login incorrect\r\n{begin7}\r\nhello\r\n{end7}0\r\n");
        sock.write_all(payload.as_bytes()).await.unwrap();
    });
    let mut client7 = TcpStream::connect(addr7).await.unwrap();
    let mut parser7 = TelnetParser::default();
    let mut transcript7 = Vec::new();
    let err7 = read_until_output(
        &mut client7,
        &mut parser7,
        &mut transcript7,
        request.trim_end(),
        &markers,
        &prompts,
    )
    .await
    .unwrap_err();
    assert_eq!(err7.code, "AUTH_FAILED");
    server7.await.unwrap();

    // Carriage-return + ANSI CSI erase-in-line redraws still
    // match login/password prompts.
    assert!(active_line_matches(
        b"Checking...\r\x1b[2KPassword: ",
        &["password:"]
    ));
    assert!(active_line_matches(
        b"Stale text\r\x1b[0Klogin: ",
        &["login:"]
    ));

    // Unterminated login failure immediately before the begin
    // marker must still return AUTH_FAILED.
    let listener8 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr8 = listener8.local_addr().unwrap();
    let begin8 = markers.begin.clone();
    let end8 = markers.end.clone();
    let server8 = tokio::spawn(async move {
        let (mut sock, _) = listener8.accept().await.unwrap();
        let payload = format!("Login incorrect{begin8}\r\nhello\r\n{end8}0\r\n");
        sock.write_all(payload.as_bytes()).await.unwrap();
    });
    let mut client8 = TcpStream::connect(addr8).await.unwrap();
    let mut parser8 = TelnetParser::default();
    let mut transcript8 = Vec::new();
    let err8 = read_until_output(
        &mut client8,
        &mut parser8,
        &mut transcript8,
        request.trim_end(),
        &markers,
        &prompts,
    )
    .await
    .unwrap_err();
    assert_eq!(err8.code, "AUTH_FAILED");
    server8.await.unwrap();

    // Post-password capture filling MAX_CAPTURE_BYTES returns
    // OUTPUT_LIMIT instead of silently discarding subsequent login failures.
    let listener9 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr9 = listener9.local_addr().unwrap();
    let server9 = tokio::spawn(async move {
        let (mut sock, _) = listener9.accept().await.unwrap();
        let chunk = vec![b'A'; 16 * 1024];
        let mut sent = 0usize;
        while sent < MAX_CAPTURE_BYTES + 1024 {
            if sock.write_all(&chunk).await.is_err() {
                break;
            }
            sent += chunk.len();
        }
        let _ = sock.write_all(b"\r\nLogin incorrect\r\nlogin: ").await;
    });
    let mut client9 = TcpStream::connect(addr9).await.unwrap();
    let mut parser9 = TelnetParser::default();
    let mut transcript9 = Vec::new();
    let err9 = wait_for_shell(&mut client9, &mut parser9, &mut transcript9, &prompts)
        .await
        .unwrap_err();
    assert_eq!(err9.code, "OUTPUT_LIMIT");
    drop(client9);
    server9.await.unwrap();

    // CSI 1K erases inclusively through the cursor position.
    assert!(active_line_matches(b"xlogin:\r\x1b[1K", &["login:"]));

    // Historical prompt-looking banner headings followed by a
    // shell prompt do not cause false AUTH_FAILED.
    let listener10 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr10 = listener10.local_addr().unwrap();
    let server10 = tokio::spawn(async move {
        let (mut sock, _) = listener10.accept().await.unwrap();
        sock.write_all(b"Welcome\r\nUser:\r\nadmin\r\nRouter# ")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
    });
    let mut client10 = TcpStream::connect(addr10).await.unwrap();
    let mut parser10 = TelnetParser::default();
    let mut transcript10 = Vec::new();
    wait_for_shell(&mut client10, &mut parser10, &mut transcript10, &prompts)
        .await
        .unwrap();
    drop(client10);
    server10.await.unwrap();

    // End-to-end redrawn password re-prompt
    // after sending password returns AUTH_FAILED and never writes the
    // command (using a buffered line reader so TCP read boundaries never flake).
    let listener11 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr11 = listener11.local_addr().unwrap();
    let (tx_received_after_pw, rx_received_after_pw) = tokio::sync::oneshot::channel();
    let server11 = tokio::spawn(async move {
        use tokio::io::AsyncBufReadExt;
        let (sock, _) = listener11.accept().await.unwrap();
        let (reader, mut writer) = sock.into_split();
        let mut reader = tokio::io::BufReader::new(reader);
        let mut line = String::new();
        writer.write_all(b"login: ").await.unwrap();
        let _ = reader.read_line(&mut line).await.unwrap();
        line.clear();
        writer.write_all(b"Password: ").await.unwrap();
        let _ = reader.read_line(&mut line).await.unwrap();
        writer
            .write_all(b"Checking...\r\x1b[2KPassword: ")
            .await
            .unwrap();
        let mut extra = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_millis(800), reader.read_to_end(&mut extra)).await;
        let _ = tx_received_after_pw.send(extra);
    });
    let mut client11 = TcpStream::connect(addr11).await.unwrap();
    let err11 = run_session(&mut client11, "ops", "badpw", "uname -a", &prompts)
        .await
        .unwrap_err();
    assert_eq!(err11.code, "AUTH_FAILED");
    drop(client11);
    let extra = rx_received_after_pw.await.unwrap();
    assert!(
        extra.is_empty(),
        "command must never be sent into a redrawn password prompt: {extra:?}"
    );
    server11.await.unwrap();

    // CSI 2K preserves cursor position so subsequent `\r\x1b[1K`
    // keeps indented `Password:` visible, and CR-NUL padding is consumed
    // across TCP reads without leaving a literal NUL before the prompt.
    assert!(active_line_matches(
        b"Checking...\x1b[2KPassword:\r\x1b[1K",
        &["password:"]
    ));
    assert!(
        check_login_failure_with_prompts(b"Checking...\x1b[2KPassword:\r\x1b[1K", Some(&prompts))
            .is_err()
    );
    let mut cr_nul_parser = TelnetParser::default();
    let p1 = cr_nul_parser.consume(b"Checking...\r");
    let p2 = cr_nul_parser.consume(b"\0Password: \x1b[K");
    let mut combined = p1.data;
    combined.extend_from_slice(&p2.data);
    assert!(!combined.contains(&0x00), "CR-NUL padding must be consumed");
    assert!(active_line_matches(&combined, &["password:"]));
    assert!(check_login_failure_with_prompts(&combined, Some(&prompts)).is_err());

    // Telnet device LoginWatcher defers completed credential
    // banner lines (`Username:`) so `Welcome\r\nUsername:\r\nadmin\r\nRouter# `
    // settles cleanly on `Router#`.
    let mut watcher = crate::ssh::device::LoginWatcher::for_telnet();
    assert!(
        watcher
            .push(b"Welcome\r\nUsername:\r\nadmin\r\nRouter# ")
            .unwrap()
    );
    assert_eq!(watcher.finish().unwrap(), "Router#");

    // Settled Telnet check catches generic credential
    // challenges such as `Passcode:` (both alone and after `Router#\r\n`)
    // while still allowing historical banner `Username:\r\nadmin\r\nRouter# `.
    assert!(check_login_failure_with_prompts(b"Passcode: ", Some(&prompts)).is_err());
    assert!(check_login_failure_with_prompts(b"Router#\r\nPasscode:\r\n", Some(&prompts)).is_err());
    assert!(
        check_login_failure_with_prompts(
            b"Welcome\r\nUsername:\r\nadmin\r\nRouter# ",
            Some(&prompts)
        )
        .is_ok()
    );

    // CSI cursor-left (`11D`) followed by `K` erases the
    // prefix and exposes the redrawn `Password: ` prompt.
    let csi_left = b"Checking...\x1b[11D\x1b[KPassword: ";
    assert_eq!(render_active_line(csi_left), "Password: ");
    assert!(check_login_failure_with_prompts(csi_left, Some(&prompts)).is_err());

    // A trailing unsolicited notification (`%LINK-3-UPDOWN`)
    // must not hide an outstanding `Passcode:` challenge behind it, while a
    // subsequent valid prompt resolves the challenge cleanly.
    assert!(
        check_login_failure_with_prompts(
            b"Router#\r\nPasscode:\r\n%LINK-3-UPDOWN: changed\r\n",
            Some(&prompts)
        )
        .is_err()
    );
    assert!(
        check_login_failure_with_prompts(
            b"Router#\r\nPasscode:\r\n%LINK-3-UPDOWN: changed\r\nRouter# ",
            Some(&prompts)
        )
        .is_ok()
    );

    // CRLF-terminated Username:/Password: prompts followed by
    // explicit `IAC GA` are recognized without regressing banner/prose guards.
    let mut ga_parser = TelnetParser::default();
    let chunk = ga_parser.consume(b"Username:\r\n\xff\xf9");
    assert!(chunk.saw_ga);
    assert!(crlf_ga_line_matches(&chunk.data, &["username:"]));
    assert!(!crlf_ga_line_matches(
        b"Never share your password:\r\n",
        &["password:"]
    ));
    assert!(!crlf_ga_line_matches(
        b"Last login: yesterday\r\nWelcome!\r\n",
        &["login:"]
    ));

    // Singular authentication/login failure count summary
    // banners must not reject successful logins, while genuine rejections
    // (including exceeded-count errors) still fail with AUTH_FAILED.
    for banner in [
        b"Authentication failure count: 0\r\nRouter# ".as_slice(),
        b"Authentication failure count: 2\r\nRouter# ",
        b"Authentication failure count = 0\r\nRouter# ",
        b"Authentication failure count (last 24h): 0\r\nRouter# ",
        b"Authentication failure count: 0 (since last login)\r\nRouter# ",
        b"Authentication failure count: 2 times (since last login)\r\nRouter# ",
        b"Authentication failure count: 0 since last login\r\nRouter# ",
        b"Authentication failure(s): 0 (since last login)\r\nRouter# ",
        b"RADIUS: Authentication failure count: 0 (since last login)\r\nRouter# ",
        b"Authentication failure count (since last login): 0\r\nRouter# ",
        b"Authentication failure count since last login: 2\r\nRouter# ",
        b"Authentication failure since last login: 0\r\nRouter# ",
        b"Authentication failure(s) since last login: 2\r\nRouter# ",
        b"Authentication failure(s): 0\r\nRouter# ",
        b"Authentication failure(s): 3\r\nRouter# ",
        b"Authentication failure(s): 0 times\r\nRouter# ",
        b"Authentication failure(s): 3 attempts\r\nRouter# ",
        b"Authentication failure: 0\r\nRouter# ",
        b"Authentication failure: 0 times\r\nRouter# ",
        b"Login failed count: 0\r\nRouter# ",
        b"Invalid login attempts: 0\r\nRouter# ",
        b"Authentication failure times: 0\r\nRouter# ",
    ] {
        assert!(
            check_login_failure(banner).is_ok(),
            "summary banner must be accepted: {:?}",
            String::from_utf8_lossy(banner)
        );
    }
    for rejection in [
        b"Authentication failure\r\n".as_slice(),
        b"Authentication failure: invalid password\r\n",
        b"Authentication failure count exceeded\r\n",
        b"Authentication failure count: exceeded\r\n",
        b"Authentication failure count: 3 (limit reached)\r\n",
        b"Authentication failure count: 3 (since last login) (limit reached)\r\n",
        b"Authentication failed count (limit reached): 3\r\n",
        b"Authentication failed count (since last login): 3 (limit reached)\r\n",
        b"Authentication failed: too many attempts since last login\r\n",
        b"Authentication failed count (exceeded): 3\r\n",
        b"Authentication failure(s): 3 (limit reached)\r\n",
        b"RADIUS: Access denied\r\n",
        b"TACACS+: Authentication failed\r\n",
        b"TACACS: Login incorrect\r\n",
        b"AAA: Authentication failure\r\n",
        b"% AAA: Error: Access denied\r\n",
        b"[RADIUS] Authentication failed\r\n",
        b"RADIUS: % Bad password\r\n",
        b"Invalid login attempts exceeded\r\n",
    ] {
        assert_eq!(
            check_login_failure(rejection).unwrap_err().code,
            "AUTH_FAILED",
            "genuine failure must still reject: {:?}",
            String::from_utf8_lossy(rejection)
        );
    }
    let listener_radius = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_radius = listener_radius.local_addr().unwrap();
    let server_radius = tokio::spawn(async move {
        let (mut sock, _) = listener_radius.accept().await.unwrap();
        sock.write_all(b"RADIUS: Access denied\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
    });
    let mut client_radius = TcpStream::connect(addr_radius).await.unwrap();
    let mut parser_radius = TelnetParser::default();
    let mut transcript_radius = Vec::new();
    let radius_err = wait_for_shell(
        &mut client_radius,
        &mut parser_radius,
        &mut transcript_radius,
        &prompts,
    )
    .await
    .unwrap_err();
    assert_eq!(radius_err.code, "AUTH_FAILED");
    drop(client_radius);
    server_radius.await.unwrap();
    let listener_cnt = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_cnt = listener_cnt.local_addr().unwrap();
    let server_cnt = tokio::spawn(async move {
        let (mut sock, _) = listener_cnt.accept().await.unwrap();
        sock.write_all(b"Authentication failure count: 0\r\nRouter# ")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
    });
    let mut client_cnt = TcpStream::connect(addr_cnt).await.unwrap();
    let mut parser_cnt = TelnetParser::default();
    let mut transcript_cnt = Vec::new();
    wait_for_shell(
        &mut client_cnt,
        &mut parser_cnt,
        &mut transcript_cnt,
        &prompts,
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&transcript_cnt).contains("Router#"));
    server_cnt.await.unwrap();
}
