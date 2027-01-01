//! Copy-to / Move-to modal dialog rendering and store eligibility.

use super::*;

impl HostsApp {
    /// The stores a host can go to now: the built-in one and every password
    /// manager that is set up and switched on.
    pub(in crate::ui) fn transfer_stores(&self) -> Vec<HostGroup> {
        HostGroup::ALL
            .into_iter()
            .filter(|group| self.service_ready(*group))
            .collect()
    }

    /// Opens the dialog for `ids`, on `target` when given, else on the first
    /// store that is not where all of them already are (or the only ready
    /// store when copying).
    pub(in crate::ui) fn open_transfer(
        &mut self,
        ids: Vec<Uuid>,
        mode: TransferMode,
        target: Option<HostGroup>,
    ) {
        let stores = self.transfer_stores();
        let groups: Vec<HostGroup> = self
            .store
            .served_hosts()
            .filter(|host| ids.contains(&host.id))
            .map(HostGroup::of)
            .collect();
        let target = target
            .filter(|group| stores.contains(group))
            .or_else(|| {
                stores
                    .iter()
                    .copied()
                    .find(|group| groups.iter().any(|source| source != group))
            })
            .or_else(|| {
                (mode == TransferMode::Copy)
                    .then(|| stores.first().copied())
                    .flatten()
            });
        match target {
            Some(target)
                if !groups.is_empty() && (mode == TransferMode::Copy || stores.len() > 1) =>
            {
                self.transfer_prompt = Some(TransferPrompt {
                    ids,
                    mode,
                    target,
                    on_conflict: OnConflict::Skip,
                });
            }
            _ => self.set_status(
                StatusKind::Warning,
                self.catalog.text("transfer_no_target").to_owned(),
            ),
        }
    }

    pub(in crate::ui) fn transfer_dialog(&mut self, context: &egui::Context) {
        let Some(mut prompt) = self.transfer_prompt.take() else {
            return;
        };
        let stores = self.transfer_stores();
        let catalog = self.catalog.clone();
        // Derive chosen hosts and preview from the same served inventory so a
        // disabled provider cannot desynchronize displayed counts.
        let served: Vec<HostProfile> = self.store.served_hosts().cloned().collect();
        let chosen: Vec<&HostProfile> = served
            .iter()
            .filter(|host| prompt.ids.contains(&host.id))
            .collect();
        let subject = match chosen.as_slice() {
            [host] => catalog.format("transfer_one", &[("alias", host.alias.as_str())]),
            hosts => catalog.format("transfer_count", &[("count", &hosts.len().to_string())]),
        };
        let choice = dialog_shell(
            context,
            "transfer_dialog",
            540.0,
            catalog.text("transfer_title"),
            |ui| {
                let target = catalog.text(prompt.target.label_key());
                ui.add(egui::Label::new(subject).wrap());
                ui.add_space(10.0);
                ui.label(RichText::new(catalog.text("transfer_target")).strong());
                ui.horizontal_wrapped(|ui| {
                    for group in &stores {
                        ui.radio_value(&mut prompt.target, *group, catalog.text(group.label_key()));
                    }
                });
                ui.add_space(8.0);
                ui.label(RichText::new(catalog.text("transfer_mode")).strong());
                ui.horizontal_wrapped(|ui| {
                    ui.radio_value(
                        &mut prompt.mode,
                        TransferMode::Copy,
                        catalog.text("transfer_copy"),
                    );
                    ui.add_enabled(
                        stores.len() > 1,
                        egui::RadioButton::new(
                            prompt.mode == TransferMode::Move,
                            catalog.text("transfer_move"),
                        ),
                    )
                    .on_disabled_hover_text(catalog.text("transfer_no_target"))
                    .clicked()
                    .then(|| prompt.mode = TransferMode::Move);
                });
                let mode_hint = match prompt.mode {
                    TransferMode::Copy => "transfer_copy_hint",
                    TransferMode::Move => "transfer_move_hint",
                };
                ui.add(egui::Label::new(RichText::new(catalog.text(mode_hint)).weak()).wrap());
                ui.add_space(8.0);
                ui.label(
                    RichText::new(catalog.format("transfer_conflict", &[("target", target)]))
                        .strong(),
                );
                ui.horizontal_wrapped(|ui| {
                    for (policy, key) in [
                        (OnConflict::Skip, "transfer_on_skip"),
                        (OnConflict::Overwrite, "transfer_on_overwrite"),
                        (OnConflict::KeepBoth, "transfer_on_keep"),
                    ] {
                        ui.radio_value(&mut prompt.on_conflict, policy, catalog.text(key));
                    }
                });
                let conflict_hint = match prompt.on_conflict {
                    OnConflict::Skip => "transfer_on_skip_hint",
                    OnConflict::Overwrite => "transfer_on_overwrite_hint",
                    OnConflict::KeepBoth => "transfer_on_keep_hint",
                };
                ui.add(
                    egui::Label::new(
                        RichText::new(catalog.format(conflict_hint, &[("target", target)])).weak(),
                    )
                    .wrap(),
                );
                let request = TransferRequest::new_with_store(
                    prompt.mode,
                    prompt.target,
                    prompt.on_conflict,
                    &prompt.ids,
                    &served,
                    &self.store.hosts,
                );
                let warn = ui.visuals().warn_fg_color;
                let clashes = request.known_clashes();
                if !clashes.is_empty() {
                    let names = clashes
                        .iter()
                        .map(|(alias, clash)| {
                            let why = catalog.text(match clash {
                                Clash::SameName => "transfer_clash_name",
                                Clash::SameHost => "transfer_clash_host",
                            });
                            format!("{alias} ({why})")
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical()
                        .id_salt("transfer_clashes_scroll")
                        .max_height(96.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(catalog.format(
                                        "transfer_clashes",
                                        &[("target", target), ("names", names.as_str())],
                                    ))
                                    .color(warn),
                                )
                                .wrap(),
                            );
                        });
                }
                let skipped = chosen.len().saturating_sub(request.sources.len());
                if skipped > 0 {
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(catalog.format(
                                "transfer_skipped",
                                &[("count", &skipped.to_string()), ("target", target)],
                            ))
                            .color(warn),
                        )
                        .wrap(),
                    );
                }
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(RichText::new(catalog.text("transfer_secrets_hint")).weak())
                        .wrap(),
                );
                let start = match prompt.mode {
                    TransferMode::Copy => "transfer_start_copy",
                    TransferMode::Move => "transfer_start_move",
                };
                dialog_button_row(
                    ui,
                    catalog.text(start),
                    prompt.mode == TransferMode::Move
                        || prompt.on_conflict == OnConflict::Overwrite,
                    catalog.text("cancel"),
                )
            },
        );
        match choice {
            Some(true) => self.start_transfer(prompt),
            Some(false) => {}
            None => self.transfer_prompt = Some(prompt),
        }
    }
}
