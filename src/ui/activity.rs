use eframe::egui::{self, RichText};

use crate::activity::{
    ActivityEntry, CallCategory, EventTime, collect_repaint, format_event_time,
    format_full_timestamp, is_active, status_label, status_tone,
};
use crate::i18n::Catalog;
use crate::temporary_secrets::SecretsApp;

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Filter {
    #[default]
    All,
    Hosts,
    Secrets,
}

impl Filter {
    fn matches(self, entry: &ActivityEntry) -> bool {
        self == Self::All
            || matches!(
                (self, entry.category),
                (Self::Hosts, CallCategory::Normal)
                    | (Self::Secrets, CallCategory::TemporarySecret)
            )
    }
}

#[derive(Default)]
pub(super) struct ActivityPopover {
    pub(super) open: bool,
    filter: Filter,
}

impl ActivityPopover {
    pub(super) fn show(&mut self, ui: &mut egui::Ui, catalog: &Catalog, secrets: &mut SecretsApp) {
        let entries = secrets.activity_entries();
        let latest = entries
            .iter()
            .find(|entry| entry.status == "running")
            .or_else(|| entries.first());
        let color = latest.map_or_else(
            || ui.visuals().weak_text_color(),
            |entry| status_tone(&entry.status).color(ui.visuals()),
        );
        let label = if entries.is_empty() {
            catalog.text("activity_button").to_owned()
        } else {
            catalog.format(
                "activity_button_count",
                &[("count", &entries.len().to_string())],
            )
        };
        let chevron = if self.open { "▾" } else { "▴" };
        let mut text = egui::text::LayoutJob::default();
        let font_id = egui::TextStyle::Button.resolve(ui.style());
        text.append(
            "●",
            0.0,
            egui::TextFormat {
                font_id: font_id.clone(),
                color,
                ..Default::default()
            },
        );
        text.append(
            &format!("  {label} {chevron}"),
            0.0,
            egui::TextFormat {
                font_id,
                color: egui::Color32::PLACEHOLDER,
                ..Default::default()
            },
        );
        let interactive = ui.memory(|memory| memory.allows_interaction(ui.layer_id()));
        let button = ui
            .add_enabled(
                interactive,
                egui::Button::new(text)
                    .min_size(egui::vec2(80.0, ui.available_height()))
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
            return;
        }
        let was_open = self.open;
        if button.clicked() {
            self.open = !self.open;
        }
        if !self.open {
            return;
        }

        let frame = egui::Frame::popup(ui.style())
            .inner_margin(12)
            .corner_radius(8);
        let width = (ui.ctx().content_rect().width() - 56.0).clamp(100.0, 440.0);
        let mut open = self.open;
        let shown = egui::Popup::from_response(&button)
            .id(egui::Id::new("activity_popover"))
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
                self.contents(ui, catalog, secrets, &entries);
                origin
            });
        self.open &= open;
        if let Some(shown) = shown {
            let panel = shown.response.rect;
            let margin = frame.total_margin();
            let painted_origin = shown.inner - egui::vec2(margin.left, margin.top);
            if self.open && painted_origin.distance(panel.min) > 1.0 {
                // The top edge moves when the measured height changes below an upward anchor.
                ui.ctx()
                    .request_discard("Align history popup with the status bar");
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
        }
    }

    fn contents(
        &mut self,
        ui: &mut egui::Ui,
        catalog: &Catalog,
        secrets: &mut SecretsApp,
        entries: &[ActivityEntry],
    ) {
        let mut cleared = false;
        ui.horizontal(|ui| {
            ui.strong(catalog.text("activity_title"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(header_button(catalog.text("close"))).clicked() {
                    self.open = false;
                }
                if secrets.has_clearable_activity()
                    && ui
                        .add(header_button(catalog.text("activity_clear")))
                        .clicked()
                {
                    secrets.clear_completed_activity();
                    cleared = true;
                    ui.ctx().request_repaint();
                }
            });
        });
        let entries = entries
            .iter()
            .filter(|entry| !cleared || is_active(&entry.status));
        let total = entries.clone().count();
        let hosts = entries
            .clone()
            .filter(|entry| entry.category == CallCategory::Normal)
            .count();
        ui.horizontal_wrapped(|ui| {
            for (filter, key, count) in [
                (Filter::All, "activity_all", total),
                (Filter::Hosts, "activity_hosts", hosts),
                (Filter::Secrets, "activity_secrets", total - hosts),
            ] {
                let label = catalog.format(key, &[("count", &count.to_string())]);
                if ui
                    .add(egui::Button::selectable(self.filter == filter, label).corner_radius(12))
                    .clicked()
                {
                    self.filter = filter;
                    ui.ctx().request_repaint();
                }
            }
        });
        ui.separator();
        let mut shown = entries
            .filter(|entry| self.filter.matches(entry))
            .peekable();
        if shown.peek().is_none() {
            ui.weak(catalog.text("activity_empty"));
            return;
        }
        let now = EventTime::now();
        let mut next_repaint = None;
        let height = (ui.ctx().content_rect().height() - 110.0).clamp(0.0, 320.0);
        egui::ScrollArea::vertical()
            .id_salt(("activity_events", self.filter as u8))
            .min_scrolled_height(height)
            .max_height(height)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for entry in shown {
                    let (time, delay) =
                        format_event_time(entry.at, now.instant, now.wall.date(), catalog);
                    let row = ui.push_id(entry.id, |ui| {
                        activity_row(ui, catalog, secrets, entry, time)
                    });
                    if ui.is_rect_visible(row.inner) {
                        collect_repaint(&mut next_repaint, delay, is_active(&entry.status));
                    }
                }
            });
        if let Some(delay) = next_repaint {
            ui.ctx().request_repaint_after(delay);
        }
    }
}

fn header_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(label).small().frame_when_inactive(false)
}

fn activity_row(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    secrets: &mut SecretsApp,
    entry: &ActivityEntry,
    time: String,
) -> egui::Rect {
    ui.horizontal(|ui| {
        let color = status_tone(&entry.status).color(ui.visuals());
        ui.label(RichText::new("●").color(color).small());
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(4)
            .inner_margin(egui::Margin::symmetric(5, 2))
            .show(ui, |ui| {
                ui.label(RichText::new(catalog.text(entry.category.label_key())).small());
            });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(time).weak().monospace().small());
            if entry.category == CallCategory::TemporarySecret
                && entry.status == "running"
                && ui.small_button(catalog.text("temp_stop")).clicked()
            {
                secrets.stop_temporary_operation(entry.id);
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(entry.line(catalog)).truncate());
            });
        });
    })
    .response
    .on_hover_text(tooltip(entry, catalog))
    .rect
}

fn tooltip(entry: &ActivityEntry, catalog: &Catalog) -> String {
    let mut lines = vec![
        catalog.text(entry.category.label_key()).to_owned(),
        entry.tool.clone(),
    ];
    let hosts = entry.host_label(catalog);
    if !hosts.is_empty() {
        lines.push(hosts);
    }
    if !entry.summary.is_empty() {
        lines.push(entry.summary.clone());
    }
    if let Some(detail) = &entry.detail {
        lines.push(if matches!(entry.tool.as_str(), "exec_sudo" | "exec_su") {
            catalog.format("activity_run_as", &[("user", detail)])
        } else {
            detail.clone()
        });
    }
    lines.push(status_label(&entry.status, catalog).into());
    if let Some(code) = entry.exit_code {
        lines.push(catalog.format("temp_exit", &[("code", &code.to_string())]));
    }
    if let Some(code) = &entry.error_code {
        lines.push(catalog.format("activity_error_code", &[("code", code)]));
    }
    lines.push(format_full_timestamp(entry.at.wall));
    lines.join("\n")
}
