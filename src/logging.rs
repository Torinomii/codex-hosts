use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::activity::{LocalDateTime, format_full_timestamp, single_line};

const ACTIVE_FILE: &str = "codex-hosts.jsonl";
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_LOG_ARCHIVES: usize = 5;
const TAIL_BYTES: u64 = 128 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(1);
const QUEUE_SIZE: usize = 512;

static PROCESS: OnceLock<&'static str> = OnceLock::new();
static WRITER: OnceLock<SyncSender<Message>> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);
static FORCED: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("CODEX_HOSTS_LOG")
        .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
});
static CACHE: Mutex<Toggle> = Mutex::new(Toggle {
    enabled: false,
    last_hosts_stamp: None,
    last_check: None,
    generation: 0,
});

struct Toggle {
    enabled: bool,
    last_hosts_stamp: Option<(SystemTime, u64)>,
    last_check: Option<Instant>,
    generation: u64,
}

#[derive(Deserialize)]
struct LoggingFlag {
    #[serde(default)]
    logging_enabled: bool,
}

enum Message {
    Entry(Box<LogEntry>),
    Barrier(mpsc::Sender<()>),
    Shutdown(i32, mpsc::Sender<()>),
}

pub(crate) fn init(process: &'static str) {
    if PROCESS.set(process).is_err() {
        return;
    }
    let hosts_path = crate::storage::hosts_path().ok();
    // Prime ENABLED synchronously before returning so early MCP requests and
    // GUI frame 0 never miss the persisted logging preference.
    refresh(hosts_path.as_deref());
    let (send, receive) = mpsc::sync_channel(QUEUE_SIZE);
    if std::thread::Builder::new()
        .name("audit-log".into())
        .spawn(move || worker(hosts_path, receive))
        .is_ok()
    {
        let _ = WRITER.set(send);
    }
}

fn worker(hosts_path: Option<PathBuf>, receive: Receiver<Message>) {
    let dir = crate::storage::logs_dir().ok();
    if is_enabled() {
        write_entry(
            dir.as_deref(),
            &entry(
                "app",
                "startup",
                Fields::default().with_metrics(json!({
                    "version": env!("CARGO_PKG_VERSION")
                })),
            ),
        );
    }
    loop {
        let remaining = refresh(hosts_path.as_deref());
        match receive.recv_timeout(remaining) {
            Ok(Message::Entry(entry)) => write_entry(dir.as_deref(), &entry),
            Ok(Message::Barrier(done)) => {
                let _ = done.send(());
            }
            Ok(Message::Shutdown(exit_code, done)) => {
                if is_enabled() {
                    write_entry(
                        dir.as_deref(),
                        &entry(
                            "app",
                            "exit",
                            Fields::default().with_metrics(json!({ "exit_code": exit_code })),
                        ),
                    );
                }
                let _ = done.send(());
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

// Only the worker touches the filesystem. The generation check protects a GUI
// toggle from a refresh that started before that toggle was saved.
fn refresh(path: Option<&Path>) -> Duration {
    if forced() {
        return CHECK_INTERVAL;
    }
    let (previous, first_check, generation) = {
        let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(last) = cache.last_check {
            let remaining = CHECK_INTERVAL.saturating_sub(last.elapsed());
            if !remaining.is_zero() {
                return remaining;
            }
        }
        let first_check = cache.last_check.is_none();
        cache.last_check = Some(Instant::now());
        (cache.last_hosts_stamp, first_check, cache.generation)
    };
    let stamp = path.and_then(|path| {
        let meta = fs::metadata(path).ok()?;
        Some((meta.modified().ok()?, meta.len()))
    });
    if first_check || stamp != previous {
        let read = match (stamp, path) {
            (None, _) => Some(false),
            (Some(_), Some(path)) => File::open(path).ok().map(|file| {
                serde_json::from_reader::<_, LoggingFlag>(io::BufReader::new(file))
                    .ok()
                    .is_some_and(|flag| flag.logging_enabled)
            }),
            (Some(_), None) => None,
        };
        // On a transient File::open error (e.g., concurrent store write or AV
        // scan), keep the previous state and stamp so the next poll retries.
        // Corrupt JSON fails closed to disabled.
        if let Some(enabled) = read {
            let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
            if cache.generation == generation {
                cache.last_hosts_stamp = stamp;
                cache.enabled = enabled;
                ENABLED.store(cache.enabled, Ordering::Release);
            }
        }
    }
    CHECK_INTERVAL
}

pub(crate) fn forced() -> bool {
    *FORCED
}

pub(crate) fn is_enabled() -> bool {
    forced() || ENABLED.load(Ordering::Acquire)
}

pub(crate) fn set_enabled(enabled: bool) {
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    cache.generation = cache.generation.wrapping_add(1);
    cache.enabled = enabled;
    ENABLED.store(cache.enabled, Ordering::Release);
}

pub(crate) fn log_state_change(enabled: bool) {
    enqueue(entry(
        "app",
        if enabled {
            "logging_enabled"
        } else {
            "logging_disabled"
        },
        Fields::default(),
    ));
}

pub(crate) fn shutdown(exit_code: i32) {
    let Some(writer) = WRITER.get() else { return };
    let (done, wait) = mpsc::channel();
    if writer.try_send(Message::Shutdown(exit_code, done)).is_ok() {
        // Give the FIFO a bounded chance to drain after the application has exited.
        let _ = wait.recv_timeout(Duration::from_millis(100));
    }
}

// Called by the viewer worker before a refresh or clear so it can see queued toggles.
pub(crate) fn flush_pending() {
    let Some(writer) = WRITER.get() else { return };
    let (done, wait) = mpsc::channel();
    if writer.try_send(Message::Barrier(done)).is_ok() {
        let _ = wait.recv_timeout(Duration::from_millis(100));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LogEntry {
    pub(crate) ts: String,
    pub(crate) ts_unix_ms: u64,
    pub(crate) pid: u32,
    pub(crate) process: String,
    pub(crate) level: String,
    pub(crate) category: String,
    pub(crate) event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) metrics: Option<Map<String, Value>>,
}

#[derive(Default)]
pub(crate) struct Fields<'a> {
    pub(crate) call_id: Option<Uuid>,
    pub(crate) host: Option<&'a str>,
    pub(crate) hosts: Option<&'a [String]>,
    pub(crate) status: Option<&'a str>,
    pub(crate) error_code: Option<&'a str>,
    pub(crate) duration_ms: Option<u64>,
    pub(crate) metrics: Option<Map<String, Value>>,
}

impl Fields<'_> {
    pub(crate) fn with_metrics(mut self, metrics: Value) -> Self {
        if let Value::Object(map) = metrics {
            self.metrics = Some(map);
        }
        self
    }

    pub(crate) fn with_outcome<T>(mut self, result: &Result<T, crate::ssh::RemoteFailure>) -> Self {
        self.status = Some("completed");
        if let Err(error) = result {
            self.error_code = Some(error.code);
            self.status = Some(match error.code {
                "CANCELLED" | "APPROVAL_CANCELLED" => "cancelled",
                "APPROVAL_EXPIRED" => "expired",
                _ => "failed",
            });
        }
        self
    }
}

pub(crate) fn ms(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) struct Span<'a> {
    category: &'static str,
    event: &'static str,
    host: Option<&'a str>,
    started: Option<Instant>,
    finished: bool,
}

impl<'a> Span<'a> {
    pub(crate) fn new(category: &'static str, event: &'static str, host: Option<&'a str>) -> Self {
        Self {
            category,
            event,
            host,
            started: is_enabled().then(Instant::now),
            finished: false,
        }
    }

    pub(crate) fn finish<T>(
        mut self,
        outcome: &Result<T, crate::ssh::RemoteFailure>,
        metrics: impl FnOnce() -> Value,
    ) {
        self.finished = true;
        record(self.category, self.event, || {
            self.fields().with_outcome(outcome).with_metrics(metrics())
        });
    }

    fn fields(&self) -> Fields<'_> {
        Fields {
            host: self.host,
            duration_ms: self.started.map(|start| ms(start.elapsed())),
            ..Fields::default()
        }
    }
}

impl Drop for Span<'_> {
    fn drop(&mut self) {
        if !self.finished {
            record(self.category, self.event, || Fields {
                status: Some("cancelled"),
                error_code: Some("CANCELLED"),
                ..self.fields()
            });
        }
    }
}

// Only pass purpose-built fields. Never turn a command, tool result, or free-form
// error into a log record. The closure is skipped entirely while logging is off.
pub(crate) fn record<'a>(category: &'static str, event: &str, fields: impl FnOnce() -> Fields<'a>) {
    if is_enabled() && WRITER.get().is_some() {
        enqueue(entry(category, event, fields()));
    }
}

fn enqueue(entry: LogEntry) {
    if let Some(writer) = WRITER.get() {
        let _ = writer.try_send(Message::Entry(Box::new(entry)));
    }
}

fn entry(category: &str, event: &str, fields: Fields<'_>) -> LogEntry {
    let (ts, ts_unix_ms) = timestamp();
    LogEntry {
        ts,
        ts_unix_ms,
        pid: std::process::id(),
        process: PROCESS.get().copied().unwrap_or("gui").into(),
        level: match fields.status {
            Some("failed") => "error",
            Some("cancelled" | "expired" | "rejected" | "remote_error") => "warn",
            _ => "info",
        }
        .into(),
        category: single_line(category),
        event: single_line(event),
        call_id: fields.call_id.map(|id| id.to_string()),
        host: fields.host.map(single_line),
        hosts: fields.hosts.map(|hosts| {
            hosts
                .iter()
                .take(64)
                .map(|host| single_line(host))
                .collect()
        }),
        status: fields.status.map(single_line),
        error_code: fields
            .error_code
            .filter(|code| {
                !code.is_empty()
                    && code.len() <= 64
                    && code.bytes().all(|byte| {
                        byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            })
            .map(str::to_owned),
        duration_ms: fields.duration_ms,
        metrics: fields.metrics.map(|fields| {
            fields
                .into_iter()
                .map(|(key, value)| (single_line(&key), clean_metric(value)))
                .collect()
        }),
    }
}

fn clean_metric(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(single_line(&text)),
        Value::Array(values) => Value::Array(
            values
                .into_iter()
                .take(64)
                .filter_map(|item| match item {
                    Value::Array(_) | Value::Object(_) => None,
                    item => Some(clean_metric(item)),
                })
                .collect(),
        ),
        Value::Object(_) => Value::Null,
        value => value,
    }
}

fn timestamp() -> (String, u64) {
    let utc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    #[cfg(windows)]
    if let Some(local) = windows_timestamp() {
        return local;
    }
    let wall = LocalDateTime::from_unix_seconds(i64::try_from(utc.as_secs()).unwrap_or(i64::MAX));
    (
        format!(
            "{}.{:03}Z",
            format_full_timestamp(wall).replace(' ', "T"),
            utc.subsec_millis()
        ),
        ms(utc),
    )
}

#[cfg(windows)]
fn windows_timestamp() -> Option<(String, u64)> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;

    // The installed windows-sys features do not include Win32_System_Time.
    #[repr(C)]
    struct TimeZoneInformation {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SYSTEMTIME,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SYSTEMTIME,
        daylight_bias: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetTimeZoneInformation(info: *mut TimeZoneInformation) -> u32;
        fn SystemTimeToFileTime(time: *const SYSTEMTIME, file_time: *mut [u32; 2]) -> i32;
    }

    let mut local = SYSTEMTIME::default();
    let mut zone = std::mem::MaybeUninit::<TimeZoneInformation>::uninit();
    let mut file_time = [0_u32; 2];
    // Both APIs write to valid Windows structures, and the timezone result selects the current bias.
    unsafe { GetLocalTime(&mut local) };
    let state = unsafe { GetTimeZoneInformation(zone.as_mut_ptr()) };
    if state > 2 || unsafe { SystemTimeToFileTime(&local, &mut file_time) } == 0 {
        return None;
    }
    // A valid result initializes TIME_ZONE_INFORMATION.
    let zone = unsafe { zone.assume_init() };
    let offset = -(i64::from(zone.bias)
        + i64::from(match state {
            1 => zone.standard_bias,
            2 => zone.daylight_bias,
            _ => 0,
        }));
    let wall_ms = (((u64::from(file_time[1]) << 32) | u64::from(file_time[0])) / 10_000)
        .checked_sub(11_644_473_600_000)?;
    let unix_ms = wall_ms.checked_add_signed(-offset * 60_000)?;
    let sign = if offset < 0 { '-' } else { '+' };
    let offset = offset.abs();
    Some((
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{sign}{:02}:{:02}",
            local.wYear,
            local.wMonth,
            local.wDay,
            local.wHour,
            local.wMinute,
            local.wSecond,
            local.wMilliseconds,
            offset / 60,
            offset % 60,
        ),
        unix_ms,
    ))
}

fn archive(dir: &Path, index: usize) -> PathBuf {
    dir.join(format!("codex-hosts.{index}.jsonl"))
}

fn restricted(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn lock_file(dir: &Path, create: bool) -> io::Result<File> {
    restricted(&mut OpenOptions::new())
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .open(dir.join(".rotate.lock"))
}

fn write_entry(dir: Option<&Path>, entry: &LogEntry) {
    if let Some(dir) = dir {
        let _ = append(dir, entry);
    }
}

fn try_lock_exclusive(lock: &File, max_attempts: usize) -> io::Result<bool> {
    for attempt in 0..max_attempts {
        match lock.try_lock() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => {
                if attempt + 1 < max_attempts {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

fn try_lock_shared(lock: &File, max_attempts: usize) -> io::Result<bool> {
    for attempt in 0..max_attempts {
        match lock.try_lock_shared() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => {
                if attempt + 1 < max_attempts {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

fn append(dir: &Path, entry: &LogEntry) -> io::Result<()> {
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    fs::create_dir_all(dir)?;
    let lock = lock_file(dir, true)?;
    // Serialize appends with rotation and clearing across GUI + MCP processes.
    if try_lock_exclusive(&lock, 25)? {
        return append_locked(dir, &line);
    }
    Ok(())
}

fn append_locked(dir: &Path, line: &[u8]) -> io::Result<()> {
    let path = dir.join(ACTIVE_FILE);
    if file_size(&path)
        .is_some_and(|size| size > 0 && size.saturating_add(line.len() as u64) > MAX_LOG_BYTES)
    {
        // Best-effort rotation: if the active file is temporarily held open on
        // Windows without delete-sharing, keep existing archives intact and
        // continue appending rather than wiping history or dropping entries.
        let _ = rotate(dir, &path);
    }
    restricted(&mut OpenOptions::new())
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line)
}

fn remove_file(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn rotate(dir: &Path, active: &Path) -> io::Result<()> {
    // Move the active log to a staging name FIRST so a locked active file on
    // Windows never shifts or deletes existing historical archives.
    let staging = dir.join("codex-hosts.rotating.jsonl");
    if !staging.exists() {
        fs::rename(active, &staging)?;
    } else if active.exists() {
        let _ = remove_file(&staging);
        fs::rename(active, &staging)?;
    }
    remove_file(&archive(dir, MAX_LOG_ARCHIVES))?;
    for index in (1..MAX_LOG_ARCHIVES).rev() {
        match fs::rename(archive(dir, index), archive(dir, index + 1)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    fs::rename(&staging, archive(dir, 1))
}

pub(crate) struct LogStats {
    pub(crate) path: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) dir_exists: bool,
    pub(crate) active_bytes: u64,
    pub(crate) active_exists: bool,
    pub(crate) total_bytes: u64,
    pub(crate) archive_count: usize,
}

fn file_size(path: &Path) -> Option<u64> {
    let metadata = fs::metadata(path).ok()?;
    metadata.is_file().then_some(metadata.len())
}

pub(crate) fn stats() -> Option<LogStats> {
    let dir = crate::storage::logs_dir().ok()?;
    let path = dir.join(ACTIVE_FILE);
    let size = file_size(&path);
    let active_bytes = size.unwrap_or(0);
    let mut total_bytes = active_bytes;
    let mut archive_count = 0;
    for index in 1..=MAX_LOG_ARCHIVES {
        if let Some(bytes) = file_size(&archive(&dir, index)) {
            archive_count += 1;
            total_bytes = total_bytes.saturating_add(bytes);
        }
    }
    Some(LogStats {
        path,
        dir_exists: dir.is_dir(),
        dir,
        active_bytes,
        active_exists: size.is_some(),
        total_bytes,
        archive_count,
    })
}

pub(crate) fn read_recent(limit: usize) -> Vec<LogEntry> {
    crate::storage::logs_dir()
        .ok()
        .and_then(|dir| read_tail(&dir.join(ACTIVE_FILE), limit).ok())
        .unwrap_or_default()
}

fn read_tail(path: &Path, limit: usize) -> io::Result<Vec<LogEntry>> {
    // Take a brief shared lock when `.rotate.lock` exists so Windows `clear()`
    // never unlinks `codex-hosts.jsonl` while we hold it open (STATUS_DELETE_PENDING).
    let _shared = path
        .parent()
        .and_then(|dir| lock_file(dir, false).ok())
        .filter(|lock| try_lock_shared(lock, 25).unwrap_or(false));
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    let skip_first = if start > 0 {
        file.seek(SeekFrom::Start(start - 1))?;
        let mut previous = [0];
        file.read_exact(&mut previous)?;
        previous[0] != b'\n'
    } else {
        false
    };
    let mut data = Vec::new();
    file.take(len - start).read_to_end(&mut data)?;
    let data = if skip_first {
        data.iter()
            .position(|byte| *byte == b'\n')
            .map_or(&[][..], |end| &data[end + 1..])
    } else {
        &data
    };
    let Some(end) = data.iter().rposition(|byte| *byte == b'\n') else {
        return Ok(Vec::new());
    };
    Ok(data[..end]
        .rsplit(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice(line).ok())
        .take(limit)
        .collect())
}

pub(crate) fn clear() -> Result<usize, String> {
    let dir = crate::storage::logs_dir().map_err(|error| error.to_string())?;
    clear_dir(&dir).map_err(|error| error.to_string())
}

fn clear_dir(dir: &Path) -> io::Result<usize> {
    // The writer creates this sidecar before any log file. A directory with
    // no sidecar can still contain files copied in by the user.
    let _lock = match lock_file(dir, false) {
        Ok(lock) => {
            if !try_lock_exclusive(&lock, 100)? {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            Some(lock)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let mut deleted = usize::from(remove_file(&dir.join(ACTIVE_FILE))?);
    let _ = remove_file(&dir.join("codex-hosts.rotating.jsonl"));
    for index in 1..=MAX_LOG_ARCHIVES {
        deleted += usize::from(remove_file(&archive(dir, index))?);
    }
    Ok(deleted)
}

pub(crate) fn open_logs_dir() -> Result<(), String> {
    let dir = crate::storage::logs_dir().map_err(|error| error.to_string())?;
    if is_enabled() {
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    } else if !dir.is_dir() {
        return Err(io::Error::from(io::ErrorKind::NotFound).to_string());
    }
    let dir = std::path::absolute(&dir).map_err(|error| error.to_string())?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        // ShellExecuteW opens the directory directly via the Windows shell,
        // avoiding unqualified explorer.exe CWD search and comma/switch parsing.
        let status = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if status <= 32 {
            return Err(format!("ShellExecuteW failed with code {status}"));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("codex-hosts-logging-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    pub(crate) fn isolated(test: &str) -> bool {
        if std::env::var_os("CODEX_HOSTS_LOG_TEST").is_some() {
            return true;
        }
        let dir = TempDir::new();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads=1"])
            .env("CODEX_HOSTS_LOG_TEST", "1")
            .env("CODEX_HOSTS_DATA_DIR", &dir.0)
            .env_remove("CODEX_HOSTS_LOG")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    pub(crate) fn wait_for(predicate: impl Fn() -> bool) {
        let start = Instant::now();
        while !predicate() {
            assert!(
                start.elapsed() < Duration::from_secs(6),
                "logger did not become ready"
            );
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    #[test]
    fn off_by_default_never_calls_the_builder_or_creates_a_directory() {
        if !isolated(
            "logging::tests::off_by_default_never_calls_the_builder_or_creates_a_directory",
        ) {
            return;
        }
        init("gui");
        record("app", "unexpected", || {
            panic!("disabled logging must skip the builder")
        });
        shutdown(0);
        assert!(!crate::storage::logs_dir().unwrap().exists());
        assert!(!crate::storage::hosts_path().unwrap().exists());
        let default = serde_json::to_value(crate::storage::HostStore::default()).unwrap();
        assert!(default.get("logging_enabled").is_none());
        assert_eq!(default["version"], 2);
    }

    #[test]
    fn enabled_logger_writes_compact_timestamped_records_including_lifecycle() {
        if !isolated(
            "logging::tests::enabled_logger_writes_compact_timestamped_records_including_lifecycle",
        ) {
            return;
        }
        let mut store = crate::storage::HostStore::default();
        store.logging_enabled = true;
        store.save().unwrap();
        init("mcp");
        wait_for(|| {
            read_recent(1)
                .first()
                .is_some_and(|line| line.event == "startup")
        });
        let start_time = ms(SystemTime::now().duration_since(UNIX_EPOCH).unwrap());
        record("ssh", "open_chain", || {
            Fields {
                host: Some("demo"),
                duration_ms: Some(23),
                ..Fields::default()
            }
            .with_metrics(json!({"hops": 2, "pool_reused": true}))
        });
        shutdown(13);
        let records = read_recent(10);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].event, "exit");
        assert_eq!(records[0].metrics.as_ref().unwrap()["exit_code"], 13);
        let item = &records[1];
        let bytes = item.ts.as_bytes();
        assert_eq!(&bytes[4..5], b"-");
        assert_eq!(&bytes[10..11], b"T");
        assert_eq!(&bytes[19..20], b".");
        assert!(bytes[20..23].iter().all(u8::is_ascii_digit));
        let suffix = &item.ts[23..];
        assert!(
            suffix == "Z"
                || (suffix.len() == 6
                    && suffix.starts_with(['+', '-'])
                    && suffix.as_bytes()[3] == b':')
        );
        assert!(item.ts_unix_ms.abs_diff(start_time) <= 1000);
        assert_eq!(item.pid, std::process::id());
        assert_eq!(item.process, "mcp");
        assert_eq!(item.host.as_deref(), Some("demo"));
        assert_eq!(item.duration_ms, Some(23));
        assert_eq!(item.metrics.as_ref().unwrap()["hops"], 2);
        assert!(
            item.metrics.as_ref().unwrap()["pool_reused"]
                .as_bool()
                .unwrap()
        );
        let log = fs::read_to_string(stats().unwrap().path).unwrap();
        assert!(log.ends_with('\n'));
        assert_eq!(log.lines().count(), 3);
        for line in log.lines() {
            assert_eq!(
                serde_json::from_str::<Value>(line)
                    .unwrap()
                    .to_string()
                    .len(),
                line.len()
            );
        }
    }

    #[test]
    fn running_process_reloads_toggles_after_hosts_mtime_changes() {
        if !isolated("logging::tests::running_process_reloads_toggles_after_hosts_mtime_changes") {
            return;
        }
        let path = crate::storage::hosts_path().unwrap();
        fs::write(&path, r#"{"logging_enabled":false,"hosts":["ignored"]}"#).unwrap();
        init("editor");
        wait_for(|| CACHE.lock().unwrap().last_hosts_stamp.is_some());
        assert!(!is_enabled());
        // A separate writer changes the on-disk preference without calling set_enabled.
        let initial_mtime = path.metadata().unwrap().modified().unwrap();
        fs::write(
            &path,
            r#"{"logging_enabled":true,"hosts":{"not_deserialized":true}}"#,
        )
        .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(initial_mtime + Duration::from_secs(4))
            .unwrap();
        wait_for(is_enabled);
        fs::write(&path, "broken json").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(initial_mtime + Duration::from_secs(8))
            .unwrap();
        wait_for(|| !is_enabled());
        fs::write(&path, r#"{"logging_enabled":true}"#).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(initial_mtime + Duration::from_secs(12))
            .unwrap();
        wait_for(is_enabled);
        fs::remove_file(path).unwrap();
        wait_for(|| !is_enabled());
        shutdown(0);
        assert!(!crate::storage::logs_dir().unwrap().exists());
    }

    #[test]
    fn rotation_keeps_the_five_most_recent_archives_and_clear_preserves_other_files() {
        if !isolated(
            "logging::tests::rotation_keeps_the_five_most_recent_archives_and_clear_preserves_other_files",
        ) {
            return;
        }
        let dir = crate::storage::logs_dir().unwrap();
        fs::create_dir(&dir).unwrap();
        let path = dir.join(ACTIVE_FILE);
        fs::write(dir.join("keep.txt"), "fixture").unwrap();
        for generation in 0..7 {
            let active = File::create(&path).unwrap();
            (&active).write_all(&[generation]).unwrap();
            active.set_len(MAX_LOG_BYTES).unwrap();
            drop(active);
            let entry = entry("ssh", "open_chain", Fields::default());
            append(&dir, &entry).unwrap();
            assert_eq!(read_recent(1)[0].event, entry.event);
        }
        let state = stats().unwrap();
        assert_eq!(state.archive_count, 5);
        assert_eq!(state.total_bytes, 5 * MAX_LOG_BYTES + state.active_bytes);
        for index in 1..=MAX_LOG_ARCHIVES {
            let mut file = File::open(archive(&dir, index)).unwrap();
            let mut generation = [0];
            file.read_exact(&mut generation).unwrap();
            assert_eq!(usize::from(generation[0]), 7 - index);
        }
        assert!(!archive(&dir, 6).exists());
        assert_eq!(clear().unwrap(), 6);
        assert_eq!(clear().unwrap(), 0);
        assert!(dir.join("keep.txt").exists());
        assert_eq!(stats().unwrap().total_bytes, 0);
    }

    #[test]
    fn tail_skips_cut_malformed_and_unterminated_lines() {
        let dir = TempDir::new();
        let path = dir.0.join(ACTIVE_FILE);
        let mut file = File::create(&path).unwrap();
        file.write_all(&vec![b'x'; TAIL_BYTES as usize + 4])
            .unwrap();
        file.write_all(b"\n").unwrap();
        for event in ["first", "second", "trailing_partial"] {
            let line = serde_json::to_vec(&entry("app", event, Fields::default())).unwrap();
            file.write_all(&line).unwrap();
            if event != "trailing_partial" {
                file.write_all(b"\n{\n").unwrap();
            }
        }
        drop(file);
        let records = read_tail(&path, 10).unwrap();
        assert_eq!(
            records
                .iter()
                .map(|item| item.event.as_str())
                .collect::<Vec<_>>(),
            ["second", "first"]
        );
        assert_eq!(read_tail(&path, 1).unwrap().len(), 1);
        assert!(read_tail(&path, 0).unwrap().is_empty());
    }

    #[test]
    fn record_fields_strip_control_characters_and_limit_strings() {
        let hosts = vec!["lab\r\nother\u{202e}".into()];
        let item = entry(
            "mcp\n",
            "run\u{0007}",
            Fields {
                host: Some("gui\tname"),
                hosts: Some(&hosts),
                status: Some("done\r\n"),
                error_code: Some("not a stable error"),
                ..Fields::default()
            }
            .with_metrics(json!({"name\n": ["a\r\nb\u{0000}", "x".repeat(200)]})),
        );
        assert_eq!(item.category, "mcp");
        assert_eq!(item.event, "run");
        assert_eq!(item.host.as_deref(), Some("gui name"));
        assert_eq!(item.hosts.unwrap(), ["lab other"]);
        assert_eq!(item.status.as_deref(), Some("done"));
        assert_eq!(item.error_code, None);
        let metrics = item.metrics.unwrap();
        assert_eq!(metrics["name"][0], "a b");
        assert_eq!(metrics["name"][1].as_str().unwrap().len(), 128);
    }
}
