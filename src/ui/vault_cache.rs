//! Settings shared by both password-manager login caches.

use eframe::egui;

use super::HostsApp;
use crate::i18n::Catalog;
use crate::model::{MAX_LOGIN_CACHE_MINUTES, VaultProvider};
use crate::vault_hosts::cache;

#[derive(Default)]
pub(super) struct CacheEdits {
    pub(super) minutes: [Option<u32>; 2],
    pub(super) clear: [bool; 2],
}

pub(super) fn controls(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    configured: [bool; 2],
    saved: [u32; 2],
    draft: &mut [Option<u32>; 2],
) -> CacheEdits {
    let mut edits = CacheEdits::default();
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.strong(catalog.text("vault_cache_title"));
        ui.add(egui::Label::new(catalog.text("vault_cache_hint")).wrap());
        egui::Grid::new("vault_cache_settings").show(ui, |ui| {
            for (index, service) in ["Bitwarden", "1Password"].into_iter().enumerate() {
                if !configured[index] {
                    draft[index] = None;
                    continue;
                }
                ui.label(service);
                let mut minutes = draft[index].unwrap_or(saved[index]);
                let response = ui.add(
                    egui::DragValue::new(&mut minutes)
                        .range(0..=MAX_LOGIN_CACHE_MINUTES)
                        .speed(1),
                );
                ui.label(catalog.text("vault_cache_minutes"));
                let clear = ui.button(catalog.text("vault_cache_clear")).clicked();
                if response.changed() {
                    draft[index] = Some(minutes);
                }
                let enter =
                    response.has_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                if response.drag_stopped() || response.lost_focus() || enter || clear {
                    edits.minutes[index] = draft[index].take();
                }
                edits.clear[index] = clear;
                ui.end_row();
            }
        });
    });
    edits
}

impl HostsApp {
    pub(super) fn apply_vault_cache_settings(&mut self, edits: CacheEdits) {
        let mut changed = [false; 2];
        if edits.minutes.iter().any(Option::is_some) {
            let result = self.mutate_store_if_changed(|store| {
                let current = [
                    &mut store.bitwarden.login_cache_minutes,
                    &mut store.onepassword.login_cache_minutes,
                ];
                for (index, minutes) in current.into_iter().enumerate() {
                    if let Some(value) = edits.minutes[index] {
                        changed[index] = *minutes != value;
                        *minutes = value;
                    }
                }
                Ok(((), changed.iter().any(|changed| *changed)))
            });
            if let Err(error) = result {
                self.set_status_format("storage_error", &[("error", &error)]);
                return;
            }
        }
        let mut failed = None;
        for (index, provider) in [VaultProvider::Bitwarden, VaultProvider::OnePassword]
            .into_iter()
            .enumerate()
        {
            if (changed[index] || edits.clear[index])
                && let Err(error) = cache::reset(provider)
            {
                failed = Some(error);
            }
        }
        if let Some(error) = failed {
            self.set_status_format("storage_error", &[("error", &error)]);
        } else if edits.clear.iter().any(|clear| *clear) {
            self.set_status_key("vault_cache_cleared");
        } else if changed.iter().any(|changed| *changed) {
            self.set_status_key("vault_cache_saved");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BitwardenSettings, HostProfile, OnePasswordSettings};
    use crate::storage::HostStore;

    #[test]
    fn old_settings_default_to_sixty_minutes_and_disabled_values_round_trip() {
        let bw: BitwardenSettings = serde_json::from_str("{}").unwrap();
        let mut op: OnePasswordSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(bw.login_cache_minutes, 60);
        assert_eq!(op.login_cache_minutes, 60);
        assert!(
            serde_json::from_str::<OnePasswordSettings>("{\"login_cache_minutes\":1441}").is_err()
        );
        assert!(
            serde_json::from_str::<BitwardenSettings>("{\"login_cache_minutes\":1441}").is_err()
        );
        op.login_cache_minutes = 0;
        assert_eq!(
            serde_json::from_value::<OnePasswordSettings>(serde_json::to_value(op).unwrap())
                .unwrap()
                .login_cache_minutes,
            0
        );
    }

    #[test]
    fn cache_settings_are_saved_and_manual_clear_invalidates_other_instances() {
        if !super::super::tests::in_isolated_store(
            "ui::vault_cache::tests::cache_settings_are_saved_and_manual_clear_invalidates_other_instances",
        ) {
            return;
        }
        let context = egui::Context::default();
        let mut app = super::super::tests::metadata_test_app(
            &context,
            "en",
            HostProfile::new("local".into()),
        );
        app.apply_vault_cache_settings(CacheEdits {
            minutes: [Some(15), Some(0)],
            clear: [false, false],
        });
        let stored = HostStore::load().unwrap();
        assert_eq!(stored.bitwarden.login_cache_minutes, 15);
        assert_eq!(stored.onepassword.login_cache_minutes, 0);
        let bw = cache::Epoch::current(VaultProvider::Bitwarden).unwrap();
        let op = cache::Epoch::current(VaultProvider::OnePassword).unwrap();
        app.apply_vault_cache_settings(CacheEdits {
            minutes: [None, None],
            clear: [true, false],
        });
        assert!(!bw.is_current());
        assert!(
            op.is_current(),
            "clearing one service leaves the other cache alone"
        );
        assert_eq!(app.status.text, app.catalog.text("vault_cache_cleared"));
    }

    #[test]
    fn cache_drag_keeps_a_draft_until_the_pointer_is_released() {
        let context = egui::Context::default();
        let catalog = Catalog::for_locale(Some("en"));
        let mut draft = [None, None];
        let mut frame = |events| {
            let mut edits = CacheEdits::default();
            let output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(740.0, 220.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| edits = controls(ui, &catalog, [true, false], [60, 60], &mut draft),
            );
            (output, edits)
        };
        let (output, _) = frame(vec![]);
        let point = super::super::tests::find_text_rect(&output.shapes, "60")
            .unwrap()
            .center();
        let moved = point + egui::vec2(30.0, 0.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        assert_eq!(
            frame(vec![egui::Event::PointerMoved(point), button(point, true)])
                .1
                .minutes,
            [None, None]
        );
        assert_eq!(
            frame(vec![egui::Event::PointerMoved(moved)]).1.minutes,
            [None, None]
        );
        let stopped = frame(vec![button(moved, false)]).1;
        assert!(stopped.minutes[0].is_some_and(|minutes| minutes > 60));
        assert_eq!(frame(vec![]).1.minutes, [None, None]);
    }

    #[test]
    fn cache_controls_are_visible_in_all_four_locales() {
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let context = egui::Context::default();
            super::super::theme::configure_fonts(&context, locale);
            let catalog = Catalog::for_locale(Some(locale));
            let mut draft = [None, None];
            let output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(740.0, 220.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    controls(ui, &catalog, [true, true], [60, 60], &mut draft);
                },
            );
            let texts = super::super::tests::painted_texts(&output.shapes);
            assert!(
                texts
                    .iter()
                    .any(|(text, _, _)| text == catalog.text("vault_cache_title"))
            );
            assert_eq!(
                texts
                    .iter()
                    .filter(|(text, _, _)| text == catalog.text("vault_cache_clear"))
                    .count(),
                2
            );
            assert_eq!(draft, [None, None]);
        }
    }
}
