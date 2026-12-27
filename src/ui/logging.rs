use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};

use crate::i18n::Catalog;
use crate::logging::{self, LogEntry, LogStats};

use super::HostsApp;
use super::theme;

const REFRESH_INTERVAL: Duration = Duration::from_millis(1500);
const PREVIEW_LIMIT: usize = 100;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum LogFilter {
    #[default]
    All,
    Errors,
    Mcp,
    Ssh,
    Sftp,
    Tunnel,
}

impl LogFilter {
    const OPTIONS: [(Self, &str); 6] = [
        (Self::All, "logging_filter_all"),
        (Self::Errors, "logging_filter_errors"),
        (Self::Mcp, "logging_filter_mcp"),
        (Self::Ssh, "logging_filter_ssh"),
        (Self::Sftp, "logging_filter_sftp"),
        (Self::Tunnel, "logging_filter_tunnel"),
    ];

    fn matches(self, entry: &LogEntry) -> bool {
        match self {
            Self::All => true,
            Self::Errors => {
                matches!(entry.level.as_str(), "error" | "warn")
                    || entry.status.as_deref() == Some("error")
            }
            Self::Mcp => entry.category == "mcp",
            Self::Ssh => entry.category == "ssh",
            Self::Sftp => entry.category == "sftp",
            Self::Tunnel => entry.category == "tunnel",
        }
    }
}

#[derive(Default)]
pub(super) struct LoggingPanel {
    pub(super) open: bool,
    stats: Option<LogStats>,
    recent: Vec<LogEntry>,
    filter: LogFilter,
    task: Option<(Action, mpsc::Receiver<Snapshot>)>,
    last_refresh: Option<Instant>,
    refresh_requested: bool,
    failed: bool,
}

struct Snapshot {
    stats: Option<LogStats>,
    recent: Vec<LogEntry>,
    failed: bool,
}

#[derive(Clone, Copy)]
enum Action {
    Refresh,
    Open,
    Clear,
}

impl HostsApp {
    pub(super) fn toggle_logging(&mut self, enabled: bool) {
        let updated = self.mutate_store(|store| {
            let changed = store.logging_enabled != enabled;
            store.logging_enabled = enabled;
            Ok(changed)
        });
        match updated {
            Ok(changed) => {
                if changed && !enabled {
                    logging::log_state_change(false);
                }
                logging::set_enabled(enabled);
                if changed && enabled {
                    logging::log_state_change(true);
                }
                self.logging_panel.refresh_requested = true;
            }
            Err(error) => self.set_status_format("storage_error", &[("error", &error)]),
        }
    }
}

impl LoggingPanel {
    fn poll(&mut self, context: &egui::Context) {
        if let Some((_, task)) = &self.task {
            match task.try_recv() {
                Ok(snapshot) => {
                    self.stats = snapshot.stats;
                    self.recent = snapshot.recent;
                    self.failed = snapshot.failed;
                }
                Err(mpsc::TryRecvError::Disconnected) => self.failed = true,
                Err(mpsc::TryRecvError::Empty) => return,
            }
            self.task = None;
        }
        let remaining = self.last_refresh.map_or(Duration::ZERO, |last| {
            REFRESH_INTERVAL.saturating_sub(last.elapsed())
        });
        if self.refresh_requested || (logging::is_enabled() && remaining.is_zero()) {
            self.refresh_requested = false;
            self.start(context, Action::Refresh);
        } else if logging::is_enabled() {
            context.request_repaint_after(remaining);
        }
    }

    fn start(&mut self, context: &egui::Context, action: Action) {
        // Coalesce refreshes. An explicit open/clear may supersede an in-flight
        // read, whose old snapshot can no longer overwrite the action's result.
        if self.task.is_some() && matches!(action, Action::Refresh) {
            return;
        }
        let context = context.clone();
        let (send, receive) = mpsc::channel();
        let task = std::thread::Builder::new()
            .name("audit-log-viewer".into())
            .spawn(move || {
                logging::flush_pending();
                let failed = match action {
                    Action::Open => logging::open_logs_dir().is_err(),
                    Action::Clear => logging::clear().is_err(),
                    Action::Refresh => false,
                };
                let _ = send.send(Snapshot {
                    stats: logging::stats(),
                    recent: logging::read_recent(PREVIEW_LIMIT),
                    failed,
                });
                context.request_repaint();
            });
        self.last_refresh = Some(Instant::now());
        if task.is_ok() {
            self.task = Some((action, receive));
        } else {
            self.failed = true;
        }
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        catalog: &Catalog,
        batch_mode: bool,
    ) -> Option<bool> {
        let enabled = logging::is_enabled();
        let color = if enabled {
            super::theme::success_color(ui.visuals())
        } else {
            ui.visuals().weak_text_color()
        };
        let interactive = ui.memory(|memory| memory.allows_interaction(ui.layer_id()));
        let mark = if enabled { "●" } else { "○" };
        let arrow = if self.open { "▾" } else { "▴" };
        let button = ui
            .add_enabled(
                interactive,
                egui::Button::new(
                    RichText::new(format!(
                        "{mark}  {} {arrow}",
                        catalog.text("logging_button")
                    ))
                    .color(color),
                )
                .min_size(egui::vec2(0.0, ui.available_height()))
                .corner_radius(0)
                .frame_when_inactive(false),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        ui.painter().vline(
            button.rect.left(),
            button.rect.y_range(),
            ui.visuals().widgets.noninteractive.bg_stroke,
        );
        if !button.enabled() {
            self.open = false;
            return None;
        }
        let was_open = self.open;
        if button.clicked() {
            self.open = !self.open;
            if self.open {
                self.refresh_requested = true;
            }
        }
        if !self.open {
            button.on_hover_text(catalog.text("logging_title"));
            return None;
        }
        self.poll(ui.ctx());

        let frame = egui::Frame::popup(ui.style())
            .inner_margin(12)
            .corner_radius(8);
        let width = (ui.ctx().content_rect().width() - 56.0).clamp(100.0, 460.0);
        let mut open = self.open;
        let shown = egui::Popup::from_response(&button)
            .id(egui::Id::new("logging_popover"))
            .anchor(button.rect.shrink2(egui::vec2(10.0, 0.0)))
            .align(egui::RectAlign::TOP_END)
            .align_alternatives(&[])
            .gap(10.0)
            .width(width + frame.total_margin().sum().x)
            .frame(frame)
            .open_bool(&mut open)
            .close_behavior(if was_open {
                egui::PopupCloseBehavior::CloseOnClickOutside
            } else {
                egui::PopupCloseBehavior::IgnoreClicks
            })
            .show(|ui| {
                ui.set_width(width);
                let origin = ui.min_rect().min;
                (origin, self.contents(ui, catalog, enabled, batch_mode))
            });
        self.open &= open;
        let shown = shown?;
        let (origin, changed) = shown.inner;
        let panel = shown.response.rect;
        let margin = frame.total_margin();
        let painted_origin = origin - egui::vec2(margin.left, margin.top);
        if self.open && painted_origin.distance(panel.min) > 1.0 {
            ui.ctx()
                .request_discard("Align log popup with the status bar");
        }
        let x = button
            .rect
            .center()
            .x
            .clamp(panel.left() + 12.0, panel.right() - 12.0);
        let base = panel.bottom() - frame.stroke.width;
        let points = vec![
            egui::pos2(x - 8.0, base),
            egui::pos2(x, button.rect.top() - 1.0),
            egui::pos2(x + 8.0, base),
        ];
        let painter = ui.ctx().layer_painter(shown.response.layer_id);
        painter.add(egui::Shape::convex_polygon(
            points.clone(),
            frame.fill,
            egui::Stroke::NONE,
        ));
        painter.add(egui::Shape::line(points, frame.stroke));
        changed
    }

    fn contents(
        &mut self,
        ui: &mut egui::Ui,
        catalog: &Catalog,
        mut enabled: bool,
        batch_mode: bool,
    ) -> Option<bool> {
        ui.horizontal(|ui| {
            ui.strong(catalog.text("logging_title"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(catalog.text("close"))
                            .small()
                            .frame_when_inactive(false),
                    )
                    .clicked()
                {
                    self.open = false;
                }
            });
        });
        let toggle = ui.add_enabled(
            !logging::forced(),
            egui::Checkbox::new(&mut enabled, catalog.text("logging_enable")),
        );
        if logging::forced() {
            toggle
                .clone()
                .on_disabled_hover_text(catalog.text("logging_override"));
        }
        let mut action = None;
        let stats = self.stats.as_ref();
        let has_logs = stats.is_some_and(|stats| {
            stats.active_exists || stats.total_bytes > 0 || stats.archive_count > 0
        });
        ui.horizontal_wrapped(|ui| {
            let size = stats.filter(|stats| stats.active_exists).map_or_else(
                || catalog.text("logging_no_file").to_owned(),
                |stats| crate::sftp::format_bytes(stats.active_bytes as f64),
            );
            ui.weak(size);
            if let Some(stats) = stats.filter(|stats| stats.archive_count > 0) {
                ui.weak(catalog.format(
                    "logging_archives",
                    &[("count", &stats.archive_count.to_string())],
                ));
            }
        });
        if let Some(stats) = stats {
            let path = stats.path.to_string_lossy();
            ui.add(egui::Label::new(RichText::new(path.as_ref()).weak()).truncate())
                .on_hover_text(path.as_ref());
        }
        let busy = matches!(self.task, Some((Action::Open | Action::Clear, _)));
        ui.horizontal_wrapped(|ui| {
            for (key, available, request) in [
                (
                    "logging_open_dir",
                    enabled || stats.is_some_and(|stats| stats.dir_exists),
                    Action::Open,
                ),
                ("logging_refresh", true, Action::Refresh),
                ("logging_clear", has_logs, Action::Clear),
            ] {
                let button = ui.add_enabled(
                    available && !busy,
                    egui::Button::new(catalog.text(key)).small(),
                );
                if button.clicked() {
                    action = Some(request);
                }
                if matches!(request, Action::Open)
                    && let Some(stats) = stats
                {
                    button.on_hover_text(stats.dir.to_string_lossy());
                }
                if matches!(request, Action::Open) {
                    let path = stats.map(|stats| stats.path.to_string_lossy());
                    theme::copy_button(
                        ui,
                        catalog,
                        "logging_copy_path",
                        egui::Id::new("logging_copy_path"),
                        path.as_deref(),
                        true,
                    );
                }
            }
        });
        if let Some(action) = action {
            self.start(ui.ctx(), action);
        }
        if self.failed {
            ui.weak(catalog.text("logging_action_failed"));
        }
        for key in ["logging_retention", "logging_privacy"] {
            ui.add(egui::Label::new(RichText::new(catalog.text(key)).weak().small()).wrap());
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            // Reserve the same footprint for every state of each filter.
            // A selectable button's hover frame and changing digit counts
            // must not wrap the last filter and move this bottom-anchored popup.
            ui.spacing_mut().button_padding.x = 3.0;
            ui.spacing_mut().item_spacing.x = 3.0;
            let font = egui::TextStyle::Small.resolve(ui.style());
            for (filter, key) in LogFilter::OPTIONS {
                let count = self
                    .recent
                    .iter()
                    .filter(|entry| filter.matches(entry))
                    .count();
                let caption = catalog.text(key);
                let width = ui
                    .painter()
                    .layout_no_wrap(
                        format!("{caption} {PREVIEW_LIMIT}"),
                        font.clone(),
                        egui::Color32::PLACEHOLDER,
                    )
                    .size()
                    .x
                    .ceil()
                    + 10.0;
                let (_, slot) = ui.allocate_space(egui::vec2(width, ui.spacing().interact_size.y));
                let label = RichText::new(format!("{caption} {count}")).font(font.clone());
                if ui
                    .place(
                        slot,
                        egui::Button::selectable(self.filter == filter, label)
                            .small()
                            .truncate()
                            .corner_radius(12),
                    )
                    .clicked()
                {
                    self.filter = filter;
                }
            }
        });
        let height = preview_height(ui.ctx(), batch_mode);
        egui::ScrollArea::vertical()
            .id_salt("logging_entries")
            .min_scrolled_height(height)
            .max_height(height)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut entries = self
                    .recent
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| self.filter.matches(entry))
                    .peekable();
                if entries.peek().is_none() {
                    let key = if self.recent.is_empty() {
                        "logging_empty"
                    } else {
                        "logging_filter_empty"
                    };
                    ui.weak(catalog.text(key));
                }
                for (index, entry) in entries {
                    entry_row(ui, catalog, entry, self.recent.len() - index);
                }
            });
        toggle.changed().then_some(enabled)
    }
}

fn preview_height(ctx: &egui::Context, batch_mode: bool) -> f32 {
    let mut top_bottom = egui::containers::panel::PanelState::load(ctx, egui::Id::new("toolbar"))
        .map_or(ctx.content_rect().top(), |panel| panel.outer_rect.bottom());
    if batch_mode
        && let Some(selection_bar) =
            egui::containers::panel::PanelState::load(ctx, egui::Id::new("selection_bar"))
    {
        top_bottom = top_bottom.max(selection_bar.outer_rect.bottom());
    }
    let below_top = ctx.content_rect().bottom() - top_bottom;
    // Leave room for the popup controls, wrapped notes, and status bar.
    (below_top - 375.0).clamp(96.0, 280.0)
}

fn entry_row(ui: &mut egui::Ui, catalog: &Catalog, entry: &LogEntry, ordinal: usize) {
    let id = egui::Id::new((
        "log_entry",
        entry.ts_unix_ms,
        entry.pid,
        &entry.event,
        ordinal,
    ));
    let copied = theme::copy_is_recent(ui.ctx(), id);
    let highlight = ui.painter().add(egui::Shape::Noop);
    let row = ui.horizontal(|ui| {
        let color = match entry.level.as_str() {
            "error" => ui.visuals().error_fg_color,
            "warn" => ui.visuals().warn_fg_color,
            _ => super::theme::success_color(ui.visuals()),
        };
        ui.label(RichText::new("●").small().color(color));
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(6)
            .inner_margin(egui::Margin::symmetric(5, 1))
            .show(ui, |ui| {
                ui.label(RichText::new(format!("[{}]", entry.category)).small())
            });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if copied {
                ui.label(
                    RichText::new(catalog.text("copy_feedback"))
                        .small()
                        .color(theme::success_color(ui.visuals())),
                );
            }
            if let Some(clock) = entry.ts.get(11..23) {
                ui.label(RichText::new(clock).weak().monospace().small());
            }
            if let Some(ms) = entry.duration_ms {
                ui.label(RichText::new(format!("{ms} ms")).weak().small());
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let mut label = entry.event.clone();
                let host = entry
                    .host
                    .as_deref()
                    .or_else(|| entry.hosts.as_ref()?.first().map(String::as_str));
                for part in [host, entry.status.as_deref()].into_iter().flatten() {
                    label.push_str(" · ");
                    label.push_str(part);
                }
                ui.add(egui::Label::new(label).truncate());
            });
        });
    });
    let response = ui
        .interact(row.response.rect, id, egui::Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.hovered() {
        ui.painter().set(
            highlight,
            egui::Shape::rect_filled(response.rect, 4, ui.visuals().widgets.hovered.weak_bg_fill),
        );
    }
    let json = || serde_json::to_string_pretty(entry).or_else(|_| serde_json::to_string(entry));
    if response.clicked()
        && let Ok(json) = json()
    {
        theme::copy_with_feedback(ui.ctx(), id, json);
    }
    response.on_hover_ui(|ui| {
        if let Ok(json) = json() {
            ui.add(egui::Label::new(RichText::new(json).monospace()).wrap());
        }
        ui.weak(catalog.text("logging_copy_json_hint"));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::tests::{isolated, wait_for};
    use crate::model::HostProfile;
    use crate::storage::HostStore;
    use crate::ui::tests::{click_events, find_text_rect, metadata_test_app, painted_texts};

    fn entry(index: u64, category: &str, level: &str, status: Option<&str>) -> LogEntry {
        LogEntry {
            ts: "2026-12-09T12:00:00.000Z".into(),
            ts_unix_ms: index,
            pid: 1,
            process: "gui".into(),
            level: level.into(),
            category: category.into(),
            event: format!("event-{index}"),
            call_id: None,
            host: None,
            hosts: None,
            status: status.map(str::to_owned),
            error_code: None,
            duration_ms: None,
            metrics: None,
        }
    }

    fn sample_stats() -> LogStats {
        LogStats {
            path: "logs/audit.jsonl".into(),
            dir: "logs".into(),
            dir_exists: true,
            active_bytes: 1024,
            active_exists: true,
            total_bytes: 1024,
            archive_count: 1,
        }
    }

    fn frame(
        app: &mut HostsApp,
        context: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(820.0, 620.0),
                )),
                events,
                ..Default::default()
            },
            |ui| app.render(ui),
        )
    }

    fn text(output: &egui::FullOutput, label: &str) -> egui::Rect {
        find_text_rect(&output.shapes, label).unwrap_or_else(|| panic!("missing label {label}"))
    }

    #[test]
    fn log_popover_fits_the_minimum_window_in_all_locales() {
        if !isolated("ui::logging::tests::log_popover_fits_the_minimum_window_in_all_locales") {
            return;
        }
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let context = egui::Context::default();
            super::super::configure_fonts(&context, locale);
            super::super::apply_style(&context);
            let mut app = metadata_test_app(&context, locale, HostProfile::default());
            #[cfg(windows)]
            {
                app.temporary = Some(crate::temporary_secrets::isolated_test_app());
            }
            let catalog = app.catalog.clone();
            let button = format!("○  {} ▴", catalog.text("logging_button"));
            let version = concat!("v", env!("CARGO_PKG_VERSION"));
            let _ = frame(&mut app, &context, vec![]);
            let initial = frame(&mut app, &context, vec![]);
            let log_button = text(&initial, &button);
            let version_button = text(&initial, version);
            let panel = |id| {
                egui::containers::panel::PanelState::load(&context, egui::Id::new(id))
                    .unwrap()
                    .outer_rect
            };
            let footer = panel("status_bar");
            assert!(
                footer.contains_rect(log_button) && footer.contains_rect(version_button),
                "{locale}"
            );
            assert!(log_button.right() < version_button.left(), "{locale}");
            #[cfg(windows)]
            let history = {
                let history = text(
                    &initial,
                    &format!("●  {} ▴", catalog.text("activity_button")),
                );
                assert!(
                    log_button.right() < history.left() && history.right() < version_button.left(),
                    "{locale}"
                );
                history
            };
            let _ = frame(&mut app, &context, click_events(version_button.center()));
            assert!(app.version.open, "{locale}");
            let _ = frame(&mut app, &context, click_events(log_button.center()));
            app.logging_panel.task = None;
            app.logging_panel.stats = Some(sample_stats());
            let output = frame(&mut app, &context, vec![]);
            assert!(app.logging_panel.open && !app.version.open, "{locale}");
            let popover = context
                .memory(|memory| memory.area_rect(egui::Id::new("logging_popover")))
                .unwrap();
            assert!(
                popover.top() >= panel("toolbar").bottom(),
                "{locale}: {popover:?}"
            );
            assert!(
                popover.bottom() < footer.top()
                    && popover.left() >= 0.0
                    && popover.right() <= 820.0,
                "{locale}: {popover:?}"
            );
            for key in [
                "logging_title",
                "logging_enable",
                "logging_clear",
                "logging_refresh",
                "logging_empty",
            ] {
                assert!(
                    popover.contains_rect(text(&output, catalog.text(key))),
                    "{locale} {key}"
                );
            }
            let toggle = text(&output, catalog.text("logging_enable"));
            app.logging_panel.recent = (0..24)
                .map(|index| entry(index, "ssh", "info", None))
                .collect();
            let populated = frame(&mut app, &context, vec![]);
            let populated_panel = context
                .memory(|memory| memory.area_rect(egui::Id::new("logging_popover")))
                .unwrap();
            assert!(
                populated_panel.top() >= panel("toolbar").bottom(),
                "{locale}: {populated_panel:?}"
            );
            assert!(
                populated_panel.bottom() < footer.top(),
                "{locale}: {populated_panel:?}"
            );
            assert!(
                popover.min.distance(populated_panel.min) <= 1.0,
                "{locale}: {popover:?} vs {populated_panel:?}"
            );
            assert_eq!(
                text(&populated, catalog.text("logging_enable")),
                toggle,
                "{locale}"
            );
            let visible = |output: &egui::FullOutput| {
                painted_texts(&output.shapes)
                    .into_iter()
                    .filter(|(label, bounds, clip)| {
                        label.starts_with("event-") && clip.contains_rect(*bounds)
                    })
                    .collect::<Vec<_>>()
            };
            let entries = visible(&populated);
            assert!(
                entries.len() >= 6 && entries[0].2.height() >= 96.0,
                "{locale}: {entries:?}"
            );
            let larger = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1040.0, 760.0),
                    )),
                    ..Default::default()
                },
                |ui| app.render(ui),
            );
            assert!(visible(&larger).len() > entries.len(), "{locale}");
            app.logging_panel.recent.clear();
            let cleared = frame(&mut app, &context, vec![]);
            assert_eq!(
                text(&cleared, catalog.text("logging_enable")),
                toggle,
                "{locale}"
            );
            #[cfg(windows)]
            {
                let _ = frame(&mut app, &context, click_events(history.center()));
                assert!(app.activity.open && !app.logging_panel.open, "{locale}");
                let _ = frame(&mut app, &context, click_events(log_button.center()));
                assert!(app.logging_panel.open && !app.activity.open, "{locale}");
            }
            let _ = frame(&mut app, &context, click_events(version_button.center()));
            assert!(app.version.open && !app.logging_panel.open, "{locale}");
            app.launch.codex_edit = true;
            let editor = frame(&mut app, &context, vec![]);
            assert!(
                find_text_rect(&editor.shapes, &button).is_none(),
                "{locale}"
            );
        }
    }

    #[test]
    fn hovering_filters_and_polling_snapshots_keep_the_log_controls_stable() {
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let context = egui::Context::default();
            super::super::configure_fonts(&context, locale);
            super::super::apply_style(&context);
            let catalog = Catalog::for_locale(Some(locale));
            let mut panel = LoggingPanel {
                recent: (0..100)
                    .map(|i| {
                        entry(
                            i,
                            if i < 67 {
                                "ssh"
                            } else if i < 94 {
                                "mcp"
                            } else {
                                "app"
                            },
                            "info",
                            None,
                        )
                    })
                    .collect(),
                filter: LogFilter::Ssh,
                stats: Some(sample_stats()),
                ..Default::default()
            };
            let render = |panel: &mut LoggingPanel, events| {
                context.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(460.0, 720.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        panel.contents(ui, &catalog, true, false);
                    },
                )
            };
            let _ = render(&mut panel, vec![]);
            let initial = render(&mut panel, vec![]);
            let labels = std::array::from_fn::<_, 6, _>(|i| {
                format!(
                    "{} {}",
                    catalog.text(LogFilter::OPTIONS[i].1),
                    [100, 0, 27, 67, 0, 0][i]
                )
            });
            let rects = labels.each_ref().map(|label| text(&initial, label));
            assert!(
                (rects[0].center().y - rects[5].center().y).abs() < 1.0,
                "{locale}: {rects:?}"
            );
            let opacity = |output: &egui::FullOutput| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text)
                            if text.galley.job.text == catalog.text("logging_open_dir") =>
                        {
                            Some(text.opacity_factor)
                        }
                        _ => None,
                    })
                    .expect("the open-folder action should be visible")
            };
            let (_pending, receive) = mpsc::channel();
            panel.task = Some((Action::Refresh, receive));
            for (index, (filter, _)) in LogFilter::OPTIONS.iter().enumerate() {
                let pos = rects[index].center();
                for _ in 0..3 {
                    let output = render(&mut panel, vec![egui::Event::PointerMoved(pos)]);
                    assert_eq!(opacity(&output), opacity(&initial));
                    for (key, previous) in labels.iter().zip(rects) {
                        assert!(
                            text(&output, key).center().distance(previous.center()) <= 1.0,
                            "{key}"
                        );
                    }
                }
                let _ = render(&mut panel, click_events(pos));
                assert!(panel.filter == *filter, "{}", labels[index]);
            }
            panel.task = None;
            panel.recent.truncate(1);
            let output = render(&mut panel, vec![]);
            assert!(
                text(&output, &labels[5])
                    .center()
                    .distance(rects[5].center())
                    <= 1.0
            );
            assert_eq!(opacity(&output), opacity(&initial));
        }
    }

    #[test]
    fn filter_pills_and_copy_actions_use_the_displayed_log_snapshot() {
        let context = egui::Context::default();
        let catalog = Catalog::for_locale(Some("en"));
        let mut panel = LoggingPanel {
            recent: vec![
                entry(0, "mcp", "info", Some("error")),
                entry(1, "ssh", "warn", None),
                entry(2, "sftp", "error", None),
                entry(3, "tunnel", "info", None),
            ],
            stats: Some(sample_stats()),
            ..Default::default()
        };
        let mut render = |events| {
            context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(460.0, 620.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    panel.contents(ui, &catalog, false, false);
                },
            )
        };
        render(vec![]);
        let mut output = render(vec![]);
        for (pill, expected) in [
            ("MCP 1", vec![0]),
            ("SSH 1", vec![1]),
            ("SFTP 1", vec![2]),
            ("Tunnels 1", vec![3]),
            ("Errors 3", vec![0, 1, 2]),
            ("All 4", vec![0, 1, 2, 3]),
        ] {
            render(click_events(text(&output, pill).center()));
            output = render(vec![]);
            for index in 0..4 {
                let label = if index == 0 {
                    "event-0 · error".to_owned()
                } else {
                    format!("event-{index}")
                };
                assert_eq!(
                    find_text_rect(&output.shapes, &label).is_some(),
                    expected.contains(&index),
                    "{pill}: {label}"
                );
            }
        }
        let copied = render(click_events(text(&output, "event-0 · error").center()));
        let pretty = serde_json::to_string_pretty(&entry(0, "mcp", "info", Some("error"))).unwrap();
        assert!(
            copied
                .platform_output
                .commands
                .contains(&egui::OutputCommand::CopyText(pretty))
        );
        let output = render(vec![]);
        text(&output, catalog.text("copy_feedback"));
        let copied = render(click_events(
            text(&output, catalog.text("logging_copy_path")).center(),
        ));
        assert!(
            copied
                .platform_output
                .commands
                .contains(&egui::OutputCommand::CopyText("logs/audit.jsonl".into()))
        );
        let output = render(vec![]);
        text(&output, catalog.text("copy_feedback"));
        assert!(theme::copy_is_recent(
            &context,
            egui::Id::new("logging_copy_path")
        ));

        panel.recent.truncate(1);
        panel.filter = LogFilter::Tunnel;
        let output = context.run_ui(Default::default(), |ui| {
            panel.contents(ui, &catalog, false, false);
        });
        text(&output, catalog.text("logging_filter_empty"));
    }

    #[test]
    fn clicking_the_toggle_persists_the_preference_and_records_both_transitions() {
        if !isolated(
            "ui::logging::tests::clicking_the_toggle_persists_the_preference_and_records_both_transitions",
        ) {
            return;
        }
        logging::init("gui");
        let context = egui::Context::default();
        super::super::configure_fonts(&context, "en");
        super::super::apply_style(&context);
        let mut app = metadata_test_app(&context, "en", HostProfile::default());
        let _ = frame(&mut app, &context, vec![]);
        let output = frame(&mut app, &context, vec![]);
        let button = text(&output, "○  Logs ▴");
        let _ = frame(&mut app, &context, click_events(button.center()));
        let output = frame(&mut app, &context, vec![]);
        let toggle = text(&output, "Enable logging (off by default)");
        let _ = frame(&mut app, &context, click_events(toggle.center()));
        assert!(app.store.logging_enabled);
        assert!(HostStore::load().unwrap().logging_enabled);
        assert!(logging::is_enabled());
        wait_for(|| {
            logging::read_recent(10)
                .iter()
                .any(|entry| entry.event == "logging_enabled")
        });
        let output = frame(&mut app, &context, vec![]);
        let toggle = text(&output, "Enable logging (off by default)");
        let _ = frame(&mut app, &context, click_events(toggle.center()));
        assert!(!logging::is_enabled());
        assert!(!HostStore::load().unwrap().logging_enabled);
        let path = crate::storage::hosts_path().unwrap();
        let on_disk = std::fs::read_to_string(path).unwrap();
        assert!(!on_disk.contains("logging_enabled"));
        logging::shutdown(0);
        let entries = logging::read_recent(10);
        assert_eq!(entries[0].event, "logging_disabled");
        assert!(entries.iter().any(|entry| entry.event == "logging_enabled"));
    }
}
