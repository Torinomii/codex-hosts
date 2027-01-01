use eframe::egui::{self, RichText};

use super::services::HostGroup;
use super::theme;
use super::{HostsApp, retain_visible_selection};
use crate::i18n::Catalog;
use crate::storage::ThemePreference;

const THEMES: [(ThemePreference, &str); 3] = [
    (ThemePreference::System, "theme_system"),
    (ThemePreference::Light, "theme_light"),
    (ThemePreference::Dark, "theme_dark"),
];

impl HostsApp {
    /// The window-wide bar: credential services, temporary secrets, the
    /// vault's state, and the language. Actions on the host list itself sit
    /// beside the list ([`HostsApp::host_actions_menu`]).
    pub(super) fn toolbar(&mut self, ui: &mut egui::Ui, context: &egui::Context) {
        let mut open_credentials = false;
        let mut open_service = None;
        let mut open_tunnels = false;
        let mut chips_below = false;
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            if !self.launch.codex_edit
                && ui
                    .add_enabled(
                        self.credential_services.is_none(),
                        egui::Button::new(self.catalog.text("credential_services")),
                    )
                    .on_hover_text(self.catalog.text("credential_services_hint"))
                    .clicked()
            {
                open_credentials = true;
            }
            if self.temporary.is_some()
                && ui.button(self.catalog.text("temp_title")).clicked()
                && let Some(temporary) = &mut self.temporary
            {
                temporary.visible = true;
            }
            if !self.launch.codex_edit && ui.button(self.tunnels_button_text()).clicked() {
                open_tunnels = true;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(8.0);
                self.language_selector(ui, context);
                ui.label(self.catalog.text("language"));
                self.theme_selector(ui);
                if !self.launch.codex_edit
                    && !self.tray_available
                    && ui.button(self.catalog.text("tray_exit")).clicked()
                {
                    self.exiting = true;
                    context.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if !self.launch.codex_edit {
                    chips_below = self.service_chips_width(ui) > ui.available_width();
                    if !chips_below {
                        open_service = self.service_chips(ui);
                    }
                }
            });
        });
        if chips_below {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(8.0);
                    open_service = self.service_chips(ui);
                });
            });
        }
        if open_tunnels {
            self.open_tunnels(self.saved_transfer_host().map(|host| host.id));
        } else if open_credentials {
            self.open_credential_services();
        } else if let Some(group) = open_service {
            self.open_service_page(group);
        }
    }

    fn service_chips_width(&self, ui: &egui::Ui) -> f32 {
        let font = egui::TextStyle::Button.resolve(ui.style());
        HostGroup::VAULTS
            .into_iter()
            .filter_map(|group| self.service_chip(group, ui.visuals()))
            .map(|(text, color)| {
                ui.painter()
                    .layout_no_wrap(format!("●  {text}"), font.clone(), color)
                    .size()
                    .x
                    + 2.0 * ui.spacing().button_padding.x
                    + ui.spacing().item_spacing.x
            })
            .sum()
    }

    fn theme_selector(&mut self, ui: &mut egui::Ui) {
        let current = self.store.theme;
        let key = match current {
            ThemePreference::System => "theme_system",
            ThemePreference::Light => "theme_light",
            ThemePreference::Dark => "theme_dark",
        };
        let hint = self
            .catalog
            .format("theme_hint", &[("theme", self.catalog.text(key))]);
        let button = theme::theme_button(ui, current, &hint);
        let mut chosen = current;
        let behavior = if button.clicked() {
            egui::PopupCloseBehavior::IgnoreClicks
        } else {
            egui::PopupCloseBehavior::CloseOnClickOutside
        };
        egui::Popup::menu(&button)
            .close_behavior(behavior)
            .show(|ui| {
                for (preference, key) in THEMES {
                    if ui
                        .selectable_label(current == preference, self.catalog.text(key))
                        .clicked()
                    {
                        chosen = preference;
                        ui.close();
                    }
                }
            });
        if chosen != current
            && let Err(error) = self.mutate_store(|store| {
                store.theme = chosen;
                Ok(())
            })
        {
            self.set_status_format("storage_error", &[("error", &error)]);
        }
    }

    /// "Bitwarden · unlocked", "1Password · connected", … for each password
    /// manager that is set up, left to right in the services' order; the one
    /// clicked is returned, to open its page.
    fn service_chips(&self, ui: &mut egui::Ui) -> Option<HostGroup> {
        let mut clicked = None;
        // Right to left: the last service is drawn first.
        for group in HostGroup::VAULTS.into_iter().rev() {
            let Some((text, color)) = self.service_chip(group, ui.visuals()) else {
                continue;
            };
            let hint = group.texts().map_or("", |texts| texts.chip_hint);
            if ui
                .add_enabled(
                    self.credential_services.is_none(),
                    egui::Button::new(RichText::new(format!("●  {text}")).color(color))
                        .frame(false),
                )
                .on_hover_text(self.catalog.text(hint))
                .clicked()
            {
                clicked = Some(group);
            }
        }
        clicked
    }

    /// The host list's own actions (import, test all, batch), in one menu
    /// beside the list title.
    pub(super) fn host_actions_menu(&mut self, ui: &mut egui::Ui) {
        if self.launch.codex_edit {
            return;
        }
        retain_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
        let mut open_import = false;
        let mut test_all = false;
        let mut begin_batch = false;
        let tests_idle = self.tests_idle();
        ui.add_enabled_ui(!self.batch_mode, |ui| {
            ui.menu_button("⋯", |ui| {
                if ui.button(self.catalog.text("import_hosts")).clicked() {
                    open_import = true;
                    ui.close();
                }
                if ui
                    .add_enabled(tests_idle, egui::Button::new(self.catalog.text("test_all")))
                    .clicked()
                {
                    test_all = true;
                    ui.close();
                }
                if ui.button(self.catalog.text("batch_manage")).clicked() {
                    begin_batch = true;
                    ui.close();
                }
            })
            .response
            .on_hover_text(self.catalog.text("host_actions_hint"));
        });
        if open_import {
            self.import_window_open = true;
        }
        if test_all {
            self.start_all_tests();
        }
        if begin_batch {
            self.begin_batch_mode();
        }
    }

    fn language_selector(&mut self, ui: &mut egui::Ui, context: &egui::Context) {
        let current = self.catalog.locale().to_owned();
        let selected_name = Catalog::available()
            .iter()
            .find(|language| language.locale == current)
            .map(|language| language.display_name)
            .unwrap_or(current.as_str());
        let mut chosen = None;
        egui::ComboBox::from_id_salt("language_selector")
            .selected_text(selected_name)
            .width(130.0)
            .show_ui(ui, |ui| {
                for language in Catalog::available() {
                    if ui
                        .selectable_label(language.locale == current, language.display_name)
                        .clicked()
                    {
                        chosen = Some(language.locale);
                    }
                }
            });
        if let Some(locale) = chosen {
            if let Err(error) = self.mutate_store(|store| {
                store.preferred_locale = Some(locale.to_owned());
                Ok(())
            }) {
                self.set_status_format("storage_error", &[("error", &error)]);
                return;
            }
            self.catalog = Catalog::for_locale(Some(locale));
            theme::configure_fonts(context, locale);
            if let Some(tray) = &self.tray {
                tray.set_catalog(&self.catalog);
            }
            context.send_viewport_cmd(egui::ViewportCommand::Title(
                self.catalog.text("app_title").to_owned(),
            ));
            self.set_status_key("status_ready");
        }
    }

    /// Contextual action bar shown under the toolbar while batch mode is active.
    pub(super) fn selection_bar(&mut self, ui: &mut egui::Ui) {
        retain_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
        let visible = self
            .store
            .served_hosts()
            .filter(|host| self.host_filter.matches(host))
            .count();
        let all_selected = visible > 0
            && self
                .store
                .served_hosts()
                .filter(|host| self.host_filter.matches(host))
                .all(|host| self.batch_selected.contains(&host.id));
        let count = self.batch_selected.len();
        let mut toggle_selection = false;
        let mut delete_batch = false;
        let mut export_batch = false;
        let mut transfer_batch = false;
        let can_transfer = !self.transfer_stores().is_empty();
        let previous_focus = ui
            .ctx()
            .data(|data| data.get_temp::<egui::Id>(egui::Id::new("hosts_previous_focus")));
        let input_released = previous_focus
            .is_some_and(|id| ui.ctx().memory(|memory| memory.had_focus_last_frame(id)));
        let mut cancel_batch = !self.shortcuts_blocked()
            && !self.logging_panel.open
            && !self.version.open
            && !self.activity.open
            && !egui::Popup::is_any_open(ui.ctx())
            && !ui.ctx().egui_wants_keyboard_input()
            && !input_released
            && theme::consume_unmodified_key(ui.ctx(), egui::Key::Escape);
        egui::Frame::new()
            .fill(theme::accent_bar_fill(ui.visuals()))
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(
                            self.catalog
                                .format("batch_selected_count", &[("count", &count.to_string())]),
                        )
                        .strong(),
                    );
                    ui.separator();
                    if ui
                        .add_enabled(
                            visible > 0,
                            egui::Button::new(self.catalog.text(if all_selected {
                                "deselect_all"
                            } else {
                                "select_all"
                            })),
                        )
                        .clicked()
                    {
                        toggle_selection = true;
                    }
                    if ui
                        .add_enabled(count > 0, egui::Button::new(self.catalog.text("export")))
                        .clicked()
                    {
                        export_batch = true;
                    }
                    if ui
                        .add_enabled(
                            count > 0 && can_transfer,
                            egui::Button::new(self.catalog.text("transfer_button")),
                        )
                        .on_disabled_hover_text(self.catalog.text(if can_transfer {
                            "batch_nothing_selected"
                        } else {
                            "transfer_no_target"
                        }))
                        .clicked()
                    {
                        transfer_batch = true;
                    }
                    if ui
                        .add_enabled(count > 0, egui::Button::new(self.catalog.text("delete")))
                        .clicked()
                    {
                        delete_batch = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(format!("{}  (Esc)", self.catalog.text("cancel")))
                            .clicked()
                        {
                            cancel_batch = true;
                        }
                    });
                });
            });
        if toggle_selection {
            self.toggle_batch_selection();
        }
        if export_batch {
            self.request_batch_export();
        }
        if transfer_batch {
            let ids = self.batch_selected.iter().copied().collect();
            self.open_transfer(ids, super::transfer::TransferMode::Copy, None);
        }
        if delete_batch {
            self.request_batch_delete();
        }
        if cancel_batch && !self.any_dialog_open() {
            self.cancel_batch_mode();
        }
    }
}
