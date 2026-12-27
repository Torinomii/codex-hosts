use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::approval_ui::Tone;
use crate::i18n::Catalog;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalDate {
    pub(crate) year: u16,
    pub(crate) month: u8,
    pub(crate) day: u8,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LocalDateTime {
    pub(crate) year: u16,
    pub(crate) month: u8,
    pub(crate) day: u8,
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
}

impl LocalDateTime {
    pub(crate) fn date(self) -> LocalDate {
        LocalDate {
            year: self.year,
            month: self.month,
            day: self.day,
        }
    }

    #[cfg(windows)]
    pub(crate) fn now() -> Self {
        use windows_sys::Win32::Foundation::SYSTEMTIME;
        use windows_sys::Win32::System::SystemInformation::GetLocalTime;

        let mut time = SYSTEMTIME::default();
        // GetLocalTime writes a complete SYSTEMTIME to the supplied pointer.
        unsafe { GetLocalTime(&mut time) };
        Self {
            year: time.wYear,
            month: time.wMonth as u8,
            day: time.wDay as u8,
            hour: time.wHour as u8,
            minute: time.wMinute as u8,
            second: time.wSecond as u8,
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn now() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};

        let seconds = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(age) => i64::try_from(age.as_secs()).unwrap_or(i64::MAX),
            Err(age) => {
                let age = age.duration();
                -i64::try_from(age.as_secs()).unwrap_or(i64::MAX)
                    - i64::from(age.subsec_nanos() != 0)
            }
        };
        Self::from_unix_seconds(seconds)
    }

    pub(crate) fn from_unix_seconds(seconds: i64) -> Self {
        // Work in 400-year Gregorian cycles with March as the first month,
        // so leap days always fall at the end of a year.
        let days = seconds.div_euclid(86400) + 719468;
        let era = days.div_euclid(146097);
        let day_of_era = days.rem_euclid(146097);
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let march_month = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * march_month + 2) / 5 + 1;
        let month = if march_month < 10 {
            march_month + 3
        } else {
            march_month - 9
        };
        let year = era * 400 + year_of_era + i64::from(month <= 2);
        let day_seconds = seconds.rem_euclid(86400);
        Self {
            year: year.clamp(0, i64::from(u16::MAX)) as u16,
            month: month as u8,
            day: day as u8,
            hour: (day_seconds / 3600) as u8,
            minute: (day_seconds / 60 % 60) as u8,
            second: (day_seconds % 60) as u8,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct EventTime {
    pub(crate) instant: Instant,
    pub(crate) wall: LocalDateTime,
}

impl EventTime {
    pub(crate) fn now() -> Self {
        Self {
            instant: Instant::now(),
            wall: LocalDateTime::now(),
        }
    }
}

pub(crate) fn format_event_time(
    time: EventTime,
    now_instant: Instant,
    today: LocalDate,
    catalog: &Catalog,
) -> (String, Option<Duration>) {
    let elapsed = now_instant.saturating_duration_since(time.instant);
    if elapsed < Duration::from_secs(60) {
        let next = (1000 - u64::from(elapsed.subsec_millis())).max(50);
        return (
            catalog.format(
                "activity_seconds_ago",
                &[("seconds", &elapsed.as_secs().to_string())],
            ),
            Some(Duration::from_millis(next)),
        );
    }
    let wall = time.wall;
    let text = if wall.date() == today {
        format_clock(wall)
    } else if wall.year == today.year {
        format!("{:02}-{:02} {}", wall.month, wall.day, format_clock(wall))
    } else {
        format_full_timestamp(wall)
    };
    (text, None)
}

fn format_clock(wall: LocalDateTime) -> String {
    format!("{:02}:{:02}:{:02}", wall.hour, wall.minute, wall.second)
}

pub(crate) fn format_full_timestamp(wall: LocalDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {}",
        wall.year,
        wall.month,
        wall.day,
        format_clock(wall)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallCategory {
    Normal,
    TemporarySecret,
}

impl CallCategory {
    pub(crate) fn label_key(self) -> &'static str {
        match self {
            Self::Normal => "activity_host_badge",
            Self::TemporarySecret => "activity_secret_badge",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NormalCallEvent {
    pub(crate) id: Uuid,
    pub(crate) tool: String,
    pub(crate) hosts: Vec<String>,
    pub(crate) host_count: usize,
    pub(crate) summary: String,
    pub(crate) status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

const MAX_EVENT_HOSTS: usize = 8;

impl NormalCallEvent {
    pub(crate) fn new<'a>(
        id: Uuid,
        tool: &str,
        hosts: impl IntoIterator<Item = &'a str>,
        command: &str,
    ) -> Self {
        let mut host_count = 0;
        let mut aliases = Vec::new();
        for host in hosts {
            host_count += 1;
            if aliases.len() < MAX_EVENT_HOSTS {
                aliases.push(single_line(host));
            }
        }
        Self {
            id,
            tool: tool.into(),
            hosts: aliases,
            host_count,
            summary: command_preview(command),
            status: "pending".into(),
            exit_code: None,
            error_code: None,
            detail: None,
        }
    }

    pub(crate) fn sanitize(&mut self) {
        self.host_count = self.host_count.max(self.hosts.len());
        self.hosts.truncate(MAX_EVENT_HOSTS);
        self.hosts
            .iter_mut()
            .for_each(|host| *host = single_line(host));
        self.summary = command_preview(&self.summary);
        self.detail = self.detail.as_deref().map(single_line);
        self.error_code = self.error_code.take().filter(|code| {
            code.len() <= 64
                && code
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        });
        if !matches!(
            self.tool.as_str(),
            "probe"
                | "exec"
                | "exec_stdin"
                | "exec_cli_config"
                | "exec_cli_clear"
                | "ssh_cli_help"
                | "ssh_cli_trace_check"
                | "exec_many"
                | "exec_sudo"
                | "exec_su"
                | "batch_probe"
                | "batch_exec"
                | "upload_file"
                | "download_file"
                | "upload_dir"
                | "download_dir"
                | "sftp_stat"
                | "sftp_list"
                | "tunnel_start"
                | "tunnel_stop"
                | "ssh"
        ) {
            self.tool = "ssh".into();
        }
    }

    pub(crate) fn merge(&mut self, update: Self) {
        let enriches_review = self.tool == "ssh" && update.tool != "ssh";
        if enriches_review || self.tool.is_empty() {
            self.tool = update.tool.clone();
        }
        if update.hosts.len() > self.hosts.len()
            || (enriches_review && update.hosts.len() == self.hosts.len())
        {
            self.hosts = update.hosts;
        }
        self.host_count = self.host_count.max(update.host_count);
        let shorter_preview = !update.summary.is_empty()
            && (self.summary.starts_with(&update.summary)
                || self.summary.rsplit('/').next() == Some(update.summary.as_str()));
        if (enriches_review && !shorter_preview) || self.summary.is_empty() {
            self.summary = update.summary;
        }
        if self.detail.is_none()
            || update.detail.is_some() && stage(&update.status) >= stage(&self.status)
        {
            self.detail = update.detail.or(self.detail.take());
        }
        let previous_stage = stage(&self.status);
        let update_stage = stage(&update.status);
        // An MCP terminal result can refine an approval decision recorded by the GUI.
        let reported_result = update_stage == 3 && update.tool != "ssh";
        if update_stage > previous_stage
            || (reported_result
                && matches!(self.status.as_str(), "cancelled" | "expired")
                && self.error_code.is_none())
        {
            if self.status != update.status {
                self.exit_code = None;
                self.error_code = None;
            }
            self.status = update.status.clone();
        }
        if self.status == update.status {
            self.exit_code = update.exit_code.or(self.exit_code);
            self.error_code = update.error_code.or(self.error_code.take());
        }
    }
}

fn stage(status: &str) -> u8 {
    match status {
        "pending" => 1,
        "running" => 2,
        "completed" | "remote_error" | "failed" | "cancelled" | "expired" => 3,
        _ => 0,
    }
}

pub(crate) fn valid_call_status(status: &str) -> bool {
    stage(status) != 0
}

// Preview only a plain executable token. Arguments, shell expressions and
// assignments may contain credentials, script text or input data.
pub(crate) fn command_preview(command: &str) -> String {
    let Some(program) = command.split_whitespace().next() else {
        return String::new();
    };
    if program.len() > 128
        || !program
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/-+".contains(&c))
    {
        return String::new();
    }
    program.into()
}

pub(crate) fn single_line(value: &str) -> String {
    value
        .split_whitespace()
        .flat_map(|word| std::iter::once(' ').chain(word.chars()))
        .skip(1)
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(128)
        .collect()
}

pub(crate) fn is_active(status: &str) -> bool {
    matches!(status, "pending" | "queued" | "running")
}

pub(crate) fn status_tone(status: &str) -> Tone {
    match status {
        "completed" => Tone::Success,
        "pending" | "queued" | "running" => Tone::Info,
        "cancelled" | "expired" => Tone::Warning,
        _ => Tone::Error,
    }
}

pub(crate) fn status_label<'a>(status: &str, catalog: &'a Catalog) -> &'a str {
    if status == "remote_error" {
        catalog.text("activity_remote_error")
    } else {
        catalog.text(&format!("temp_op_{status}"))
    }
}

pub(crate) fn collect_repaint(next: &mut Option<Duration>, delay: Option<Duration>, active: bool) {
    if let Some(delay) = delay.or_else(|| active.then(|| Duration::from_secs(1))) {
        *next = Some(next.map_or(delay, |previous| previous.min(delay)));
    }
}

pub(crate) struct ActivityEntry {
    pub(crate) id: Uuid,
    pub(crate) at: EventTime,
    pub(crate) sequence: u64,
    pub(crate) category: CallCategory,
    pub(crate) tool: String,
    pub(crate) hosts: Vec<String>,
    pub(crate) host_count: usize,
    pub(crate) summary: String,
    pub(crate) status: String,
    pub(crate) exit_code: Option<i32>,
    pub(crate) error_code: Option<String>,
    pub(crate) detail: Option<String>,
}

impl ActivityEntry {
    pub(crate) fn host_label(&self, catalog: &Catalog) -> String {
        let hosts = self.hosts.join(", ");
        let more = self.host_count.saturating_sub(self.hosts.len());
        if more == 0 {
            hosts
        } else {
            catalog.format(
                "activity_more_hosts",
                &[("hosts", &hosts), ("count", &more.to_string())],
            )
        }
    }

    pub(crate) fn line(&self, catalog: &Catalog) -> String {
        let status = status_label(&self.status, catalog);
        let action = if self.summary.is_empty() {
            &self.tool
        } else {
            &self.summary
        };
        if self.category == CallCategory::TemporarySecret {
            return catalog.format("temp_result", &[("program", action), ("status", status)]);
        }
        let hosts = self.host_label(catalog);
        [hosts.as_str(), action, status]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_time_ticks_until_sixty_seconds_then_uses_calendar_precision() {
        let time = EventTime {
            instant: Instant::now(),
            wall: LocalDateTime {
                year: 2026,
                month: 12,
                day: 7,
                hour: 4,
                minute: 5,
                second: 9,
            },
        };
        let today = time.wall.date();
        for (locale, suffix) in [
            ("en", "s ago"),
            ("ja", "秒前"),
            ("zh-CN", " 秒前"),
            ("zh-TW", " 秒前"),
        ] {
            let catalog = Catalog::for_locale(Some(locale));
            for seconds in [0, 1, 59] {
                assert_eq!(
                    format_event_time(
                        time,
                        time.instant + Duration::from_secs(seconds),
                        today,
                        &catalog
                    ),
                    (format!("{seconds}{suffix}"), Some(Duration::from_secs(1)))
                );
            }
            assert_eq!(
                format_event_time(
                    time,
                    time.instant + Duration::from_millis(59999),
                    today,
                    &catalog
                ),
                (format!("59{suffix}"), Some(Duration::from_millis(50)))
            );
            for (date, expected) in [
                (today, "04:05:09"),
                (LocalDate { day: 8, ..today }, "12-07 04:05:09"),
                (
                    LocalDate {
                        year: 2027,
                        month: 1,
                        day: 1,
                    },
                    "2026-12-07 04:05:09",
                ),
            ] {
                assert_eq!(
                    format_event_time(time, time.instant + Duration::from_secs(60), date, &catalog),
                    (expected.into(), None)
                );
            }
        }
        assert_eq!(format_full_timestamp(time.wall), "2026-12-07 04:05:09");
    }

    #[test]
    fn utc_fallback_handles_epoch_boundaries_and_leap_days() {
        for (seconds, expected) in [
            (-1, "1969-12-31 23:59:59"),
            (0, "1970-01-01 00:00:00"),
            (951782400, "2000-02-29 00:00:00"),
            (4107542400, "2100-03-01 00:00:00"),
        ] {
            assert_eq!(
                format_full_timestamp(LocalDateTime::from_unix_seconds(seconds)),
                expected
            );
        }
    }

    #[test]
    fn stale_stages_keep_terminal_status_and_enrich_approval_metadata() {
        for terminal in [
            "completed",
            "failed",
            "cancelled",
            "remote_error",
            "expired",
        ] {
            let id = Uuid::new_v4();
            let mut record = NormalCallEvent::new(id, "ssh", ["a"], "hostname");
            let mut result = NormalCallEvent::new(id, "exec_su", ["a", "b"], "/bin/id");
            result.status = terminal.into();
            result.detail = Some("root".into());
            record.merge(result);
            for status in ["running", "pending"] {
                let mut stale = NormalCallEvent::new(id, "ssh", ["a"], "id");
                stale.status = status.into();
                record.merge(stale);
                assert_eq!(record.status, terminal);
                assert_eq!(record.tool, "exec_su");
                assert_eq!(record.hosts, ["a", "b"]);
                assert_eq!(record.summary, "/bin/id");
                assert_eq!(record.detail.as_deref(), Some("root"));
            }
        }
        let id = Uuid::new_v4();
        let mut review = NormalCallEvent::new(id, "ssh", ["a", "b"], "/usr/bin/id");
        let mut abbreviated = NormalCallEvent::new(id, "exec", ["a"], "id");
        abbreviated.status = "running".into();
        review.merge(abbreviated);
        assert_eq!(review.tool, "exec");
        assert_eq!(review.status, "running");
        assert_eq!(review.hosts, ["a", "b"]);
        assert_eq!(review.summary, "/usr/bin/id");
    }

    #[test]
    fn call_previews_and_wire_payloads_exclude_arguments_and_reject_extra_fields() {
        let event = NormalCallEvent::new(
            Uuid::new_v4(),
            "exec_stdin",
            [
                "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
            ],
            "python3 --password secret-sentinel\nstdin-sentinel",
        );
        assert_eq!(event.summary, "python3");
        assert_eq!(event.host_count, 9);
        assert_eq!(event.hosts.len(), 8);
        let mut wire = serde_json::to_value(event).unwrap();
        assert!(!wire.to_string().contains("sentinel"));
        assert!(wire.get("error_code").is_none());
        wire["stdin"] = serde_json::json!("stdin-sentinel");
        assert!(serde_json::from_value::<NormalCallEvent>(wire).is_err());
        for tool in [
            "upload_file",
            "download_file",
            "upload_dir",
            "download_dir",
            "sftp_stat",
            "sftp_list",
        ] {
            let mut sftp = NormalCallEvent::new(Uuid::new_v4(), tool, ["box"], "");
            sftp.sanitize();
            assert_eq!(sftp.tool, tool);
        }
        assert!(command_preview("TOKEN=secret-sentinel some-command").is_empty());
        assert!(command_preview("'secret-sentinel'").is_empty());
    }
}
