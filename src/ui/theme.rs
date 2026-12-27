use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily};

use crate::i18n::Catalog;
use crate::storage::ThemePreference;

pub(super) const PANE_HEADER_TOP: f32 = 10.0;
pub(super) const SECTION_TEXT_SIZE: f32 = 15.0;

pub(super) fn shortcut_hint(
    ctx: &egui::Context,
    catalog: &Catalog,
    key: &str,
    shortcut: egui::Key,
) -> String {
    let shortcut = ctx.format_shortcut(&egui::KeyboardShortcut::new(
        egui::Modifiers::COMMAND,
        shortcut,
    ));
    catalog.format(key, &[("shortcut", &shortcut)])
}

pub(super) fn has_unmodified_key(ctx: &egui::Context, key: egui::Key) -> bool {
    ctx.input(|input| {
        input.events.iter().any(|event| {
            matches!(
                event,
                egui::Event::Key {
                    key: pressed,
                    pressed: true,
                    modifiers,
                    ..
                } if *pressed == key && !modifiers.any()
            )
        })
    })
}

pub(super) fn consume_unmodified_key(ctx: &egui::Context, key: egui::Key) -> bool {
    ctx.input_mut(|input| {
        let mut matched = false;
        input.events.retain(|event| {
            if !matched
                && matches!(
                    event,
                    egui::Event::Key {
                        key: pressed,
                        pressed: true,
                        modifiers,
                        ..
                    } if *pressed == key && !modifiers.any()
                )
            {
                matched = true;
                false
            } else {
                true
            }
        });
        matched
    })
}

pub(super) fn consume_command_key(ctx: &egui::Context, key: egui::Key) -> bool {
    ctx.input_mut(|input| {
        let mut matched = false;
        input.events.retain(|event| {
            if !matched
                && matches!(
                    event,
                    egui::Event::Key {
                        key: pressed,
                        pressed: true,
                        modifiers,
                        ..
                    } if *pressed == key && modifiers.command_only()
                )
            {
                matched = true;
                false
            } else {
                true
            }
        });
        matched
    })
}

pub(super) fn submitted_with_enter(ui: &egui::Ui, field: &egui::Response) -> bool {
    field.enabled()
        && field.lost_focus()
        && ui.memory(|memory| memory.had_focus_last_frame(field.id))
        && !egui::Popup::is_any_open(ui.ctx())
        && consume_unmodified_key(ui.ctx(), egui::Key::Enter)
}

pub(super) fn apply_theme(context: &egui::Context, preference: ThemePreference) {
    context.set_theme(match preference {
        ThemePreference::System => egui::ThemePreference::System,
        ThemePreference::Light => egui::ThemePreference::Light,
        ThemePreference::Dark => egui::ThemePreference::Dark,
    });
    context.request_repaint();
}

pub(super) fn theme_button(
    ui: &mut egui::Ui,
    preference: ThemePreference,
    hint: &str,
) -> egui::Response {
    let side = control_height(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::hover());
    let response = ui
        .interact(
            rect,
            egui::Id::new("toolbar_theme_button"),
            egui::Sense::click(),
        )
        .on_hover_text(hint);
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), hint));
    let painter = ui.painter();
    let visuals = ui.style().interact(&response);
    painter.rect(
        rect,
        visuals.corner_radius,
        visuals.weak_bg_fill,
        visuals.bg_stroke,
        egui::StrokeKind::Inside,
    );
    let stroke = egui::Stroke::new(1.4, visuals.fg_stroke.color);
    let center = response.rect.center();
    let radius = side * 0.26;
    match preference {
        ThemePreference::Light => {
            painter.circle_stroke(center, radius * 0.53, stroke);
            for ray in 0..8 {
                let direction = egui::Vec2::angled(ray as f32 * std::f32::consts::FRAC_PI_4);
                painter.line_segment(
                    [
                        center + direction * radius * 0.80,
                        center + direction * radius * 1.17,
                    ],
                    stroke,
                );
            }
        }
        ThemePreference::Dark => {
            let outer = (0..=16).map(|step| {
                let angle = (60.0 + 240.0 * step as f32 / 16.0_f32).to_radians();
                center + radius * egui::Vec2::angled(angle)
            });
            let inner = (1..12).map(|step| {
                let angle = (232.0 - 104.0 * step as f32 / 12.0_f32).to_radians();
                center + radius * (egui::vec2(1.18, 0.0) + egui::Vec2::angled(angle) * 1.10)
            });
            painter.add(egui::Shape::closed_line(
                outer.chain(inner).collect(),
                stroke,
            ));
        }
        ThemePreference::System => {
            let half = (0..=16).map(|step| {
                let angle = std::f32::consts::FRAC_PI_2 + std::f32::consts::PI * step as f32 / 16.0;
                center + radius * egui::Vec2::angled(angle)
            });
            painter.add(egui::Shape::convex_polygon(
                half.collect(),
                stroke.color,
                egui::Stroke::NONE,
            ));
            painter.circle_stroke(center, radius, stroke);
        }
    }
    response
}

const COPY_FEEDBACK_DURATION: Duration = Duration::from_millis(1800);
const COPY_FEEDBACK: &str = "copy_feedback";

pub(super) fn copy_with_feedback(ctx: &egui::Context, id: egui::Id, value: String) {
    ctx.copy_text(value);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(COPY_FEEDBACK), (id, Instant::now())));
    ctx.request_repaint();
}

pub(super) fn copy_is_recent(ctx: &egui::Context, id: egui::Id) -> bool {
    let key = egui::Id::new(COPY_FEEDBACK);
    let copied = ctx.data(|data| data.get_temp::<(egui::Id, Instant)>(key));
    let Some((copied_id, since)) = copied else {
        return false;
    };
    let remaining = COPY_FEEDBACK_DURATION.saturating_sub(since.elapsed());
    if remaining.is_zero() {
        ctx.data_mut(|data| data.remove::<(egui::Id, Instant)>(key));
        return false;
    }
    if copied_id == id {
        ctx.request_repaint_after(remaining);
        return true;
    }
    false
}

pub(super) fn copy_button(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    key: &str,
    id: egui::Id,
    value: Option<&str>,
    small: bool,
) -> egui::Response {
    let label = if value.is_some() && copy_is_recent(ui.ctx(), id) {
        catalog.text("copy_feedback")
    } else {
        catalog.text(key)
    };
    let button = egui::Button::new(label);
    let button = if small { button.small() } else { button };
    let response = ui.add_enabled(value.is_some(), button);
    if response.clicked()
        && let Some(value) = value
    {
        copy_with_feedback(ui.ctx(), id, value.to_owned());
    }
    response
}

pub(super) fn host_pane_type(ui: &mut egui::Ui) {
    use egui::TextStyle::{Body, Button, Heading, Small};
    for (role, size) in [(Heading, 18.0), (Body, 14.0), (Button, 14.0), (Small, 12.0)] {
        if let Some(font) = ui.style_mut().text_styles.get_mut(&role) {
            font.size = size;
        }
    }
}

pub(super) fn apply_style(context: &egui::Context) {
    context.all_styles_mut(|style| {
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.text_edit_width = 280.0;
        for widget in [
            &mut style.visuals.widgets.noninteractive,
            &mut style.visuals.widgets.inactive,
            &mut style.visuals.widgets.hovered,
            &mut style.visuals.widgets.active,
            &mut style.visuals.widgets.open,
        ] {
            widget.corner_radius = 6.into();
        }
        // A hairline outlines every idle control so buttons and inputs read as
        // controls on any card, and disabled ones fade far enough to look idle.
        style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(
            1.0,
            if style.visuals.dark_mode {
                Color32::from_gray(78)
            } else {
                Color32::from_gray(205)
            },
        );
        style.visuals.disabled_alpha = 0.38;
    });
}

/// The accent behind a view's main action; white text stays readable on it in
/// both themes.
pub(crate) fn accent_fill(visuals: &egui::Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(38, 104, 186)
    } else {
        Color32::from_rgb(26, 96, 196)
    }
}

/// The one button a view leads with (save, next, unlock, confirm).
pub(crate) fn primary_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(text.to_owned())
            .strong()
            .color(Color32::WHITE),
    )
    .fill(accent_fill(ui.visuals()))
    .stroke(egui::Stroke::NONE)
}

/// A button that leads to a hard-to-undo action (log out, remove, delete):
/// an ordinary button with red text, so it is recognisable without
/// shouting. The action itself is confirmed with [`danger_confirm_button`].
pub(crate) fn danger_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(text.to_owned()).color(ui.visuals().error_fg_color))
}

/// The fill behind the button that carries out a hard-to-undo action;
/// white text stays readable on it in both themes.
pub(crate) fn danger_fill(visuals: &egui::Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(176, 46, 52)
    } else {
        Color32::from_rgb(190, 32, 40)
    }
}

/// The confirming button of a hard-to-undo action, styled like
/// [`primary_button`] in red.
pub(crate) fn danger_confirm_button(ui: &egui::Ui, text: &str) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(text.to_owned())
            .strong()
            .color(Color32::WHITE),
    )
    .fill(danger_fill(ui.visuals()))
    .stroke(egui::Stroke::NONE)
}

/// Drops the undo snapshots egui keeps for a password field. They hold the
/// unmasked text, are never zeroized, and undo is of no use on a masked
/// field. Call it right after adding the field, every frame.
pub(crate) fn forget_password_history(ui: &egui::Ui, response: &egui::Response) {
    if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), response.id) {
        state.clear_undoer();
        egui::TextEdit::store_state(ui.ctx(), response.id, state);
    }
}

/// Whether the password field that `key` names shows its text. A reveal
/// lasts only while the field stays on screen; when it comes back (a dialog
/// opened again, another host's form) it starts masked.
pub(crate) fn password_revealed(ui: &egui::Ui, key: egui::Id) -> bool {
    let now = ui.ctx().cumulative_frame_nr();
    ui.data(|data| data.get_temp::<(bool, u64)>(key.with("reveal")))
        .is_some_and(|(shown, seen)| shown && seen + 1 >= now)
}

/// The show/hide button placed right after a password field: one click
/// shows the text (typing goes on in plain text), the next masks it again.
/// The field reads [`password_revealed`] with the same `key`.
pub(crate) fn reveal_button(ui: &mut egui::Ui, catalog: &Catalog, key: egui::Id) -> egui::Response {
    let mut shown = password_revealed(ui, key);
    let hint = catalog.text(if shown {
        "password_hide"
    } else {
        "password_show"
    });
    let side = control_height(ui);
    let mut response = ui
        .add_sized([side, side], egui::Button::new("").selected(shown))
        .on_hover_text(hint);
    if response.clicked() {
        shown = !shown;
        response.mark_changed();
    }
    let enabled = ui.is_enabled();
    response
        .widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, enabled, shown, hint));
    let frame = ui.ctx().cumulative_frame_nr();
    ui.data_mut(|data| data.insert_temp(key.with("reveal"), (shown, frame)));
    // An eye; struck through while the text shows, since a click hides it.
    let color = ui
        .style()
        .interact_selectable(&response, shown)
        .fg_stroke
        .color;
    let center = response.rect.center();
    let stroke = egui::Stroke::new(1.4, color);
    let painter = ui.painter();
    painter.add(egui::Shape::ellipse_stroke(
        center,
        egui::vec2(side * 0.3, side * 0.18),
        stroke,
    ));
    painter.circle_filled(center, side * 0.09, color);
    if shown {
        let reach = egui::vec2(side * 0.28, side * 0.28);
        painter.line_segment([center - reach, center + reach], stroke);
    }
    response
}

/// Height of every single-line control (text inputs, combos, buttons), so a label centred
/// on this height lines up with whatever control sits beside it.
pub(super) fn control_height(ui: &egui::Ui) -> f32 {
    ui.spacing().interact_size.y
}

/// Text-input padding that makes a single-line box exactly `control_height` tall and puts
/// the first line of a multiline box on the same baseline. (`TextEdit::min_size` only
/// constrains width in egui 0.35, so the height has to come from the margin.)
pub(super) fn input_margin(ui: &egui::Ui) -> egui::Margin {
    let row = ui.text_style_height(&egui::TextStyle::Body);
    let pad = ((control_height(ui) - row) / 2.0).round().max(2.0) as i8;
    egui::Margin::symmetric(4, pad)
}

pub(crate) fn success_color(visuals: &egui::Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_rgb(96, 200, 132)
    } else {
        Color32::from_rgb(22, 128, 66)
    }
}

pub(crate) fn section_fill(visuals: &egui::Visuals) -> Color32 {
    if visuals.dark_mode {
        Color32::from_gray(36)
    } else {
        Color32::WHITE
    }
}

pub(crate) fn section_stroke(visuals: &egui::Visuals) -> egui::Stroke {
    visuals.widgets.noninteractive.bg_stroke
}

pub(super) fn accent_bar_fill(visuals: &egui::Visuals) -> Color32 {
    visuals
        .selection
        .bg_fill
        .linear_multiply(if visuals.dark_mode { 0.45 } else { 0.25 })
}

pub(super) fn font_candidates(locale: &str) -> Vec<(&'static str, &'static str)> {
    const SEGOE: (&str, &str) = ("segoe", r"C:\Windows\Fonts\segoeui.ttf");
    const YAHEI: (&str, &str) = ("yahei", r"C:\Windows\Fonts\msyh.ttc");
    const JHENGHEI: (&str, &str) = ("jhenghei", r"C:\Windows\Fonts\msjh.ttc");
    const MEIRYO: (&str, &str) = ("meiryo", r"C:\Windows\Fonts\meiryo.ttc");
    let regional = match locale {
        "zh-CN" => [YAHEI, JHENGHEI, MEIRYO],
        "zh-TW" => [JHENGHEI, YAHEI, MEIRYO],
        "ja" => [MEIRYO, YAHEI, JHENGHEI],
        _ => [YAHEI, JHENGHEI, MEIRYO],
    };
    std::iter::once(SEGOE).chain(regional).collect()
}

#[cfg(windows)]
fn map_readonly_font_static(path: &Path) -> Option<&'static [u8]> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, GetFileSizeEx,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY,
    };

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();
    // SAFETY: `wide` is null-terminated UTF-16 and all out-pointers are valid.
    // Omitting `FILE_SHARE_WRITE` and keeping `file` open for the process
    // lifetime prevents in-place modification or truncation while the returned
    // `&'static [u8]` view stays mapped, while `FILE_SHARE_DELETE` still lets
    // Windows Servicing rename/replace system fonts atomically.
    unsafe {
        let file = CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut size = 0i64;
        if GetFileSizeEx(file, &mut size) == 0 || size <= 0 {
            CloseHandle(file);
            return None;
        }
        let Ok(len) = usize::try_from(size) else {
            CloseHandle(file);
            return None;
        };
        let mapping = CreateFileMappingW(file, ptr::null(), PAGE_READONLY, 0, 0, ptr::null());
        if mapping.is_null() {
            CloseHandle(file);
            return None;
        }
        let view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        // The mapped view keeps its section reference alive; keep `file` open
        // to hold the `FILE_SHARE_READ` lock for the `'static` slice lifetime.
        CloseHandle(mapping);
        if view.Value.is_null() {
            CloseHandle(file);
            return None;
        }
        Some(std::slice::from_raw_parts(view.Value.cast::<u8>(), len))
    }
}

fn load_system_font(path: &str) -> Option<&'static [u8]> {
    #[cfg(windows)]
    if let Some(mapped) = map_readonly_font_static(Path::new(path)) {
        return Some(mapped);
    }
    let bytes = fs::read(Path::new(path)).ok()?;
    if bytes.is_empty() {
        return None;
    }
    Some(Box::leak(bytes.into_boxed_slice()))
}

fn cached_system_font(name: &str, path: &str) -> Option<&'static [u8]> {
    static SEGOE_BYTES: OnceLock<Option<&'static [u8]>> = OnceLock::new();
    static YAHEI_BYTES: OnceLock<Option<&'static [u8]>> = OnceLock::new();
    static JHENGHEI_BYTES: OnceLock<Option<&'static [u8]>> = OnceLock::new();
    static MEIRYO_BYTES: OnceLock<Option<&'static [u8]>> = OnceLock::new();

    let slot = match name {
        "segoe" => &SEGOE_BYTES,
        "yahei" => &YAHEI_BYTES,
        "jhenghei" => &JHENGHEI_BYTES,
        "meiryo" => &MEIRYO_BYTES,
        _ => return load_system_font(path),
    };
    *slot.get_or_init(|| load_system_font(path))
}

pub(crate) fn configure_fonts(context: &egui::Context, locale: &str) {
    let mut fonts = FontDefinitions::default();
    let mut installed = Vec::new();
    for (name, path) in font_candidates(locale) {
        if let Some(bytes) = cached_system_font(name, path) {
            fonts
                .font_data
                .insert(name.to_owned(), FontData::from_static(bytes).into());
            installed.push(name.to_owned());
        }
    }
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        if let Some(fonts_for_family) = fonts.families.get_mut(&family) {
            for name in installed.iter().rev() {
                fonts_for_family.insert(0, name.clone());
            }
        }
    }
    context.set_fonts(fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_copy_feedback_does_not_schedule_another_repaint() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("test_copy");
        for _ in 0..3 {
            let _ = ctx.run_ui(Default::default(), |_| {});
        }
        let key = egui::Id::new(COPY_FEEDBACK);
        ctx.data_mut(|data| data.insert_temp(key, (id, Instant::now() - COPY_FEEDBACK_DURATION)));
        let output = ctx.run_ui(Default::default(), |_| assert!(!copy_is_recent(&ctx, id)));
        assert_eq!(
            output.viewport_output[&egui::ViewportId::ROOT].repaint_delay,
            Duration::MAX
        );
        assert!(
            ctx.data(|data| data.get_temp::<(egui::Id, Instant)>(key))
                .is_none()
        );
    }

    #[test]
    fn font_loading_prioritizes_the_active_language_and_keeps_cjk_fallbacks() {
        assert_eq!(font_candidates("en").len(), 4);
        assert_eq!(font_candidates("zh-CN").len(), 4);
        assert_eq!(font_candidates("zh-CN")[1].0, "yahei");
        assert_eq!(font_candidates("zh-TW")[1].0, "jhenghei");
        assert_eq!(font_candidates("ja")[1].0, "meiryo");
        assert_eq!(font_candidates("unknown"), font_candidates("en"));
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        fn luminance(color: Color32) -> f32 {
            let channel = |value: u8| {
                let value = value as f32 / 255.0;
                if value <= 0.03928 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
        }
        let (a, b) = (luminance(a) + 0.05, luminance(b) + 0.05);
        a.max(b) / a.min(b)
    }

    #[test]
    fn password_fields_keep_no_undo_snapshots_of_what_was_typed() {
        for forget in [false, true] {
            let context = egui::Context::default();
            let id = egui::Id::new("password_under_test");
            let mut text = String::new();
            context.memory_mut(|memory| memory.request_focus(id));
            for (index, typed) in ["", "secret", "", ""].into_iter().enumerate() {
                let _ = context.run_ui(
                    egui::RawInput {
                        // Far enough apart for egui to take an undo point.
                        time: Some(index as f64 * 2.0),
                        events: if typed.is_empty() {
                            vec![]
                        } else {
                            vec![egui::Event::Text(typed.into())]
                        },
                        ..Default::default()
                    },
                    |ui| {
                        let response =
                            ui.add(egui::TextEdit::singleline(&mut text).password(true).id(id));
                        if forget {
                            forget_password_history(ui, &response);
                        }
                    },
                );
            }
            assert_eq!(text, "secret", "forget = {forget}");
            let probe = (egui::text::CCursorRange::default(), String::from("\0"));
            let kept = egui::TextEdit::load_state(&context, id)
                .unwrap()
                .undoer()
                .has_undo(&probe);
            assert_eq!(kept, !forget, "forget = {forget}");
        }
    }

    #[test]
    fn the_eye_button_shows_the_password_while_typing_until_the_field_leaves() {
        let context = egui::Context::default();
        configure_fonts(&context, "en");
        let catalog = Catalog::for_locale(Some("en"));
        let key = egui::Id::new("reveal_under_test");
        let mut text = String::from("sec");
        let button = std::cell::Cell::new(egui::Rect::NOTHING);
        let run = |text: &mut String, show: bool, events: Vec<egui::Event>| {
            let output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(600.0, 200.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    if show {
                        ui.horizontal(|ui| {
                            let revealed = password_revealed(ui, key);
                            ui.add(egui::TextEdit::singleline(text).id(key).password(!revealed));
                            button.set(reveal_button(ui, &catalog, key).rect);
                        });
                    }
                },
            );
            crate::ui::tests::painted_texts(&output.shapes)
                .into_iter()
                .map(|(text, _, _)| text)
                .collect::<Vec<_>>()
        };
        let painted = run(&mut text, true, vec![]);
        assert!(!painted.iter().any(|t| t.contains("sec")), "{painted:?}");
        let at = button.get().center();
        for pressed in [true, false] {
            run(
                &mut text,
                true,
                vec![
                    egui::Event::PointerMoved(at),
                    egui::Event::PointerButton {
                        pos: at,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        context.memory_mut(|memory| memory.request_focus(key));
        run(&mut text, true, vec![]);
        let painted = run(&mut text, true, vec![egui::Event::Text("ret".into())]);
        assert_eq!(text, "secret", "typing goes on while the text shows");
        let painted = [painted, run(&mut text, true, vec![])].concat();
        assert!(painted.iter().any(|t| t == "secret"), "{painted:?}");
        // A frame without the field (dialog closed) ends the reveal.
        run(&mut text, false, vec![]);
        let painted = run(&mut text, true, vec![]);
        assert!(!painted.iter().any(|t| t.contains("sec")), "{painted:?}");
    }

    #[test]
    fn semantic_colors_stay_readable_in_both_themes() {
        for visuals in [egui::Visuals::dark(), egui::Visuals::light()] {
            let background = visuals.panel_fill;
            assert!(contrast(success_color(&visuals), background) >= 3.0);
            assert!(
                contrast(accent_fill(&visuals), background) >= 1.8,
                "the accent stands out"
            );
            assert!(contrast(section_fill(&visuals), background) < 1.6);
            for fill in [accent_fill(&visuals), danger_fill(&visuals)] {
                assert!(
                    contrast(Color32::WHITE, fill) >= 4.5,
                    "white button text on {fill:?}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn system_fonts_are_cached_as_borrowed_static_slices() {
        let first = cached_system_font("segoe", r"C:\Windows\Fonts\segoeui.ttf")
            .expect("Windows system font segoeui.ttf is readable");
        let second = cached_system_font("segoe", r"C:\Windows\Fonts\segoeui.ttf")
            .expect("cached segoeui.ttf remains readable");
        assert!(std::ptr::eq(first.as_ptr(), second.as_ptr()));
        assert_eq!(first.len(), second.len());
        assert!(matches!(
            first.get(..4),
            Some(b"\x00\x01\x00\x00" | b"OTTO" | b"ttcf")
        ));
        assert!(matches!(
            FontData::from_static(first).font,
            std::borrow::Cow::Borrowed(_)
        ));
    }
}
