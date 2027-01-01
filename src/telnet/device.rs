//! Telnet device mode uses the login dialogue and IAC parser, never the
//! POSIX echo markers. Only an idle, synchronized CLI may outlive a call.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use super::{
    Login, LoginPrompts, TelnetParser, authenticate, check_login_failure_completed,
    check_login_failure_with_prompts, connect, login_prompts, prepare,
};
use crate::model::{HostProfile, Retention};
use crate::ssh::{
    MAX_RETAINED_CONNECTIONS, OperationLimits, RemoteFailure,
    device::{Batch, LoginWatcher, Request, Terminal, bounded, idle, transact_with_first_timeout},
};

const STARTUP_QUIET: Duration = Duration::from_millis(250);
const STARTUP_SETTLE_CAP: Duration = Duration::from_millis(1500);

struct Console {
    stream: TcpStream,
    parser: TelnetParser,
}

impl Terminal for Console {
    async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
        let mut raw = [0; 8192];
        loop {
            let count = self
                .stream
                .read(&mut raw)
                .await
                .map_err(|error| RemoteFailure::new("TELNET_READ_FAILED", error.to_string()))?;
            if count == 0 {
                return Err(RemoteFailure::new(
                    "CLI_INCOMPLETE",
                    "Telnet closed before returning the CLI prompt.",
                ));
            }
            let parsed = self.parser.consume(&raw[..count]);
            if !parsed.replies.is_empty() {
                self.write(&parsed.replies).await?;
            }
            if !parsed.data.is_empty() {
                return Ok(parsed.data);
            }
        }
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|error| RemoteFailure::new("TELNET_WRITE_FAILED", error.to_string()))
    }

    fn ending(&self) -> &'static str {
        "\r\n"
    }
}

struct Saved {
    profile: HostProfile,
    admission: Option<crate::vault_hosts::Admission>,
    console: Console,
    prompt: String,
    last_used: Instant,
    retention: Option<Retention>,
}

impl Saved {
    fn expired(&self) -> bool {
        match self.retention {
            Some(Retention::Idle(limit)) => self.last_used.elapsed() >= limit,
            Some(Retention::Session) => false,
            None => true,
        }
    }

    fn matches(&self, login: &Login<'_>, retention: Option<Retention>) -> bool {
        !self.expired()
            && self.retention == retention
            && self.admission == login.admission
            && self.profile.connection_details_equal(&login.profile)
            && self.profile.advanced.telnet_prompts == login.profile.advanced.telnet_prompts
    }
}

#[derive(Default)]
struct TerminalSlot {
    entry: AsyncMutex<Option<Saved>>,
    // Disconnect cannot acquire the entry lock during a transaction.
    retained: AtomicBool,
}

impl TerminalSlot {
    fn has_retained_session(&self) -> bool {
        self.entry.try_lock().map_or_else(
            |_| self.retained.load(Ordering::Acquire),
            |entry| entry.is_some(),
        )
    }
}

type Slot = Arc<TerminalSlot>;
static POOL: OnceLock<Mutex<HashMap<Uuid, Slot>>> = OnceLock::new();

fn slot(id: Uuid) -> Result<Slot, RemoteFailure> {
    let pool = POOL.get_or_init(|| {
        crate::ssh::runtime().spawn(async {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if let Some(pool) = POOL.get() {
                    pool.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|_, slot| {
                            Arc::strong_count(slot) > 1
                                || slot
                                    .entry
                                    .try_lock()
                                    .is_ok_and(|entry| entry.as_ref().is_some_and(|s| !s.expired()))
                        });
                }
            }
        });
        Mutex::new(HashMap::new())
    });
    let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
    if !pool.contains_key(&id) && pool.len() >= MAX_RETAINED_CONNECTIONS {
        let oldest = pool
            .iter()
            .filter(|(_, slot)| Arc::strong_count(slot) == 1)
            .filter_map(|(id, slot)| {
                Some((
                    *id,
                    slot.entry.try_lock().ok()?.as_ref().map(|s| s.last_used),
                ))
            })
            .min_by_key(|(_, time)| *time)
            .map(|(id, _)| id)
            .ok_or_else(|| {
                RemoteFailure::new("TELNET_POOL_LIMIT", "All device terminals are in use.")
            })?;
        pool.remove(&oldest);
    }
    Ok(Arc::clone(pool.entry(id).or_default()))
}

pub(crate) fn disconnect(id: Option<Uuid>) -> usize {
    let Some(pool) = POOL.get() else { return 0 };
    let mut pool = pool.lock().unwrap_or_else(|e| e.into_inner());
    let mut count = 0;
    pool.retain(|key, slot| {
        if id.is_some_and(|id| *key != id) {
            return true;
        }
        // An in-flight operation finishes on its detached slot, so its
        // terminal cannot become visible to a later call.
        count += usize::from(slot.has_retained_session());
        false
    });
    count
}

async fn read_login_prompt(
    console: &mut impl Terminal,
    prompts: Option<&LoginPrompts>,
) -> Result<String, RemoteFailure> {
    let mut watcher = LoginWatcher::for_telnet();
    let mut banner = Vec::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let reprompt_pending = check_login_failure_with_prompts(&banner, prompts).is_err();
        let settle_wait = if reprompt_pending {
            super::PROMPT_SETTLE
        } else {
            STARTUP_QUIET
        };
        let chunk = if let Some(end) = deadline {
            let now = tokio::time::Instant::now();
            let quiet = now + settle_wait;
            match tokio::time::timeout_at(quiet.min(end), console.read()).await {
                _ if tokio::time::Instant::now() >= end && quiet > end => {
                    check_login_failure_with_prompts(&banner, prompts)?;
                    return Err(RemoteFailure::new(
                        "CLI_INCOMPLETE",
                        "The login terminal did not settle.",
                    ));
                }
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => {
                    check_login_failure_with_prompts(&banner, prompts)?;
                    return Err(error);
                }
                Err(_) => break,
            }
        } else if reprompt_pending {
            match tokio::time::timeout(settle_wait, console.read()).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => {
                    check_login_failure_with_prompts(&banner, prompts)?;
                    return Err(error);
                }
                Err(_) => break,
            }
        } else {
            match console.read().await {
                Ok(bytes) => bytes,
                Err(error) => {
                    check_login_failure_with_prompts(&banner, prompts)?;
                    return Err(error);
                }
            }
        };
        banner.extend_from_slice(&chunk);
        if banner.len() > 64 * 1024 {
            return Err(RemoteFailure::new(
                "OUTPUT_LIMIT",
                "Device login banner exceeded 64 KiB.",
            ));
        }
        check_login_failure_completed(&banner, prompts)?;
        if watcher.push(&chunk)? {
            deadline.get_or_insert_with(|| tokio::time::Instant::now() + STARTUP_SETTLE_CAP);
        }
    }
    check_login_failure_with_prompts(&banner, prompts)?;
    watcher.finish()
}

async fn open(
    login: Login<'_>,
    limits: OperationLimits,
    retention: Option<Retention>,
) -> Result<(Saved, Duration), RemoteFailure> {
    let profile = login.profile.into_owned();
    let mut stream = connect(&profile, limits).await?;
    let prompts = login_prompts(&profile);
    // Count only post-TCP login dialogue against command_timeout; TCP connect
    // already has its own connect_timeout budget.
    let login_started = Instant::now();
    bounded(limits, async {
        let parser = authenticate(
            &mut stream,
            &profile.username,
            &login.password,
            &prompts,
            TelnetParser::device(),
        )
        .await?;
        drop(login.password);
        let mut console = Console { stream, parser };
        let prompt = read_login_prompt(&mut console, Some(&prompts)).await?;
        Ok((
            Saved {
                profile,
                admission: login.admission,
                console,
                prompt,
                retention,
                last_used: Instant::now(),
            },
            login_started.elapsed(),
        ))
    })
    .await
}

pub(crate) async fn execute(
    host: &HostProfile,
    request: Request<'_>,
    limits: OperationLimits,
) -> Result<Batch, RemoteFailure> {
    let slot = slot(host.id)?;
    let mut entry = slot.entry.lock().await;
    struct SyncRetainedOnDrop<'a> {
        retained: &'a AtomicBool,
        value: bool,
    }
    impl Drop for SyncRetainedOnDrop<'_> {
        fn drop(&mut self) {
            self.retained.store(self.value, Ordering::Release);
        }
    }
    let mut guard = SyncRetainedOnDrop {
        retained: &slot.retained,
        value: entry.is_some(),
    };
    slot.retained.store(entry.is_some(), Ordering::Release);
    // Vault/local admission may fail or return updated persistence settings.
    // Keep any existing terminal intact until admission succeeds.
    let login = prepare(host, limits).await?;
    let retention = login
        .profile
        .effective_auth_persistence()
        .retention()
        .filter(|_| limits.retain_sessions);
    let previous = entry
        .take()
        .filter(|saved| saved.matches(&login, retention));
    let (mut session, first_step_timeout) = if let Some(mut saved) = previous
        && idle(&mut saved.console).await
    {
        drop(login);
        slot.retained.store(retention.is_some(), Ordering::Release);
        guard.value = false;
        (saved, limits.command_timeout)
    } else {
        // Any prior saved terminal was discarded; do not advertise a retained
        // session until `open()` has actually established a new terminal.
        slot.retained.store(false, Ordering::Release);
        guard.value = false;
        // Deduct login dialogue and prompt settling (excluding TCP connect)
        // from the first command's budget.
        let (opened, login_elapsed) = open(login, limits, retention).await?;
        let remaining = limits
            .command_timeout
            .map(|budget| budget.saturating_sub(login_elapsed));
        if remaining == Some(Duration::ZERO) {
            return Err(RemoteFailure::new(
                "COMMAND_TIMEOUT",
                "Device CLI timed out. The terminal was discarded. Verify state before retrying.",
            ));
        }
        slot.retained.store(retention.is_some(), Ordering::Release);
        (opened, remaining)
    };
    let batch = transact_with_first_timeout(
        &mut session.console,
        &session.prompt,
        request,
        limits,
        first_step_timeout,
    )
    .await?;
    if batch.reusable && retention.is_some() {
        session.last_used = Instant::now();
        *entry = Some(session);
        guard.value = true;
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct DelayedBanner {
        chunks: VecDeque<(Duration, Vec<u8>)>,
    }

    impl Terminal for DelayedBanner {
        async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
            let Some((delay, bytes)) = self.chunks.pop_front() else {
                std::future::pending::<()>().await;
                unreachable!()
            };
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(bytes)
        }

        async fn write(&mut self, _: &[u8]) -> Result<(), RemoteFailure> {
            Ok(())
        }

        fn ending(&self) -> &'static str {
            "\r\n"
        }
    }

    #[tokio::test]
    async fn telnet_login_waits_for_trailing_banner_bytes_before_settling() {
        let mut console = DelayedBanner {
            chunks: VecDeque::from([
                (Duration::ZERO, b"Welcome\r\nRouter>".to_vec()),
                (Duration::from_millis(30), b" \r\nRouter# ".to_vec()),
            ]),
        };
        let prompt = read_login_prompt(&mut console, None).await.unwrap();
        assert_eq!(prompt, "Router#");
        assert!(console.chunks.is_empty());
    }

    #[tokio::test]
    async fn a_banner_prefix_or_unfinished_trailing_line_cannot_authenticate_a_terminal() {
        for (first, tail) in [
            ("Router#", " is restarting"),
            ("Router#\r\n", "Please wait"),
        ] {
            let mut console = DelayedBanner {
                chunks: VecDeque::from([
                    (Duration::ZERO, first.as_bytes().to_vec()),
                    (Duration::from_millis(10), tail.as_bytes().to_vec()),
                ]),
            };
            assert_eq!(
                read_login_prompt(&mut console, None)
                    .await
                    .unwrap_err()
                    .code,
                "CLI_INCOMPLETE"
            );
        }
        let mut console = DelayedBanner {
            chunks: VecDeque::from([
                (Duration::ZERO, b"Login".to_vec()),
                (
                    Duration::from_millis(10),
                    b" successful\r\nRouter# ".to_vec(),
                ),
            ]),
        };
        assert_eq!(
            read_login_prompt(&mut console, None).await.unwrap(),
            "Router#"
        );
    }

    #[tokio::test]
    async fn unterminated_auth_failure_before_eof_returns_auth_failed() {
        struct AuthFailThenEof {
            sent: bool,
        }
        impl Terminal for AuthFailThenEof {
            async fn read(&mut self) -> Result<Vec<u8>, RemoteFailure> {
                if !self.sent {
                    self.sent = true;
                    Ok(b"Authentication failed".to_vec())
                } else {
                    Err(RemoteFailure::new("CLI_INCOMPLETE", "connection closed"))
                }
            }

            async fn write(&mut self, _: &[u8]) -> Result<(), RemoteFailure> {
                Ok(())
            }

            fn ending(&self) -> &'static str {
                "\r\n"
            }
        }
        let mut console = AuthFailThenEof { sent: false };
        let error = read_login_prompt(&mut console, None).await.unwrap_err();
        assert_eq!(error.code, "AUTH_FAILED");
    }

    #[tokio::test]
    async fn disconnect_only_counts_retained_in_flight_sessions() {
        for retained in [false, true] {
            let id = Uuid::new_v4();
            let slot = slot(id).unwrap();
            let _busy = slot.entry.lock().await;
            slot.retained.store(retained, Ordering::Release);
            assert_eq!(disconnect(Some(id)), usize::from(retained));
            assert_eq!(disconnect(Some(id)), 0);
        }
    }
}
