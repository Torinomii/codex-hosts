//! Bitwarden unlock, setup-done, Credential Services, and wizard UI dialogs.

use super::*;

impl HostsApp {
    /// Says a password manager's setup is finished and what the user can do.
    pub(super) fn setup_done_dialog(&mut self, context: &egui::Context) {
        let Some(done) = &self.setup_done else {
            return;
        };
        let Some(texts) = done.service.texts() else {
            self.setup_done = None;
            return;
        };
        let service = done.service;
        let catalog = &self.catalog;
        let choice = crate::ui::dialogs::dialog_shell(
            context,
            "setup_done",
            520.0,
            catalog.text(texts.done_title),
            |ui| {
                let place = if done.place.is_empty() {
                    catalog.text("none")
                } else {
                    done.place.as_str()
                };
                ui.add(
                    egui::Label::new(catalog.format(
                        texts.done_text,
                        &[("account", done.account.as_str()), ("place", place)],
                    ))
                    .wrap(),
                );
                ui.add_space(8.0);
                for key in texts.done_next {
                    ui.add(egui::Label::new(format!("•  {}", catalog.text(key))).wrap());
                }
                if let Some(error) = &done.store_error {
                    ui.add_space(8.0);
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        catalog.format("bw_done_store_error", &[("error", error.as_str())]),
                    );
                }
                crate::ui::dialogs::dialog_button_row(
                    ui,
                    catalog.text(texts.done_add_host),
                    false,
                    catalog.text("bw_done_close"),
                )
            },
        );
        match choice {
            Some(true) => {
                self.setup_done = None;
                self.switch_editor(EditorSwitch::New(service));
            }
            Some(false) => self.setup_done = None,
            None => {}
        }
    }

    /// Runs the unlock an SSH call approval was allowed with and reports the
    /// result back, so the calls go ahead without a second prompt.
    pub(super) fn approval_unlock(&mut self) {
        if let Some(ApprovalUnlock(job)) = &self.approval_unlock {
            let Some(result) = job.poll() else {
                return;
            };
            self.approval_unlock = None;
            let outcome = match result {
                Ok(Ok((profile_id, session))) => match crate::storage::HostStore::load() {
                    Ok(live_store)
                        if live_store.bitwarden.profile.as_ref().map(|p| p.id)
                            == Some(profile_id) =>
                    {
                        if let Some(key) = session {
                            self.vault_session = Some((profile_id, key));
                            self.vault_state = Some(VaultState::Unlocked);
                        }
                        let manager_session = self
                            .vault_session_for(Some(profile_id))
                            .map(|key| (profile_id, key));
                        if let Some(manager) = self.credential_services.as_mut() {
                            manager.session = manager_session;
                        }
                        Ok(())
                    }
                    Ok(_) => Err(self.catalog.text("transfer_target_changed").to_owned()),
                    Err(error) => Err(self
                        .catalog
                        .format("storage_error", &[("error", &error.to_string())])),
                },
                Ok(Err(error)) => Err(word(&self.catalog, &error)),
                Err(error) => Err(error),
            };
            let unlocked = outcome.is_ok();
            if let Some(temporary) = self.temporary.as_mut() {
                temporary.finish_approval_unlock(outcome);
            }
            if unlocked {
                self.refresh_vault_hosts_quietly();
            }
            return;
        }
        let Some(mut password) = self
            .temporary
            .as_mut()
            .and_then(|temporary| temporary.take_approval_unlock())
        else {
            return;
        };
        let password = MasterPassword::new(std::mem::take(&mut *password));
        let settings = self.store.bitwarden.clone();
        self.approval_unlock = Some(ApprovalUnlock(vault_job(
            &self.reporter(),
            settings,
            move |account| {
                let mut vault = unlock_and_store(&account, &password, None)?;
                Ok((account.id(), vault.take_session()))
            },
        )));
    }

    /// The master-password prompt: raised by a tool call through the window
    /// pipe (shown while the call waits, answered through `temporary`) or by
    /// a window task that runs once the vault is unlocked.
    pub(super) fn unlock_prompt_dialog(&mut self, context: &egui::Context) {
        let live_profile_id = self.store.bitwarden.profile.as_ref().map(|p| p.id);
        if let Some(temporary) = self.temporary.as_mut() {
            let stale_ids = temporary.drain_bitwarden_unlock_cleanups();
            for (origin_pid, stale_id) in stale_ids {
                if let Some(pid) = origin_pid {
                    session::forget_for_request(pid, stale_id);
                }
                if let Some(pid) = live_profile_id
                    && Some(pid) != origin_pid
                {
                    session::forget_for_request(pid, stale_id);
                }
            }
        }
        let mut pending = self
            .temporary
            .as_ref()
            .and_then(|temporary| temporary.bitwarden_unlock_pending());
        // Reject any pending pipe request whose originating profile no longer
        // matches the live configured profile so a profile switch cannot store
        // or strand an Every-call handoff key under the wrong profile UUID.
        if let Some((id, Some(req_pid))) = pending
            && Some(req_pid) != live_profile_id
        {
            if let Some(temporary) = self.temporary.as_mut() {
                let _ = temporary.finish_bitwarden_unlock(id, "cancelled");
            }
            session::forget_for_request(req_pid, id);
            if let Some(live_pid) = live_profile_id {
                session::forget_for_request(live_pid, id);
            }
            pending = None;
        }
        match (
            pending,
            self.unlock_prompt.as_ref().map(|prompt| prompt.request),
        ) {
            (Some((id, req_pid)), Some(Some(current)))
                if id == current
                    && self
                        .unlock_prompt
                        .as_ref()
                        .is_some_and(|p| p.request_profile_id == req_pid) => {}
            (Some((id, req_pid)), _) => self.open_unlock_prompt_for(Some(id), req_pid, None),
            (None, Some(Some(stale_req))) => {
                // The call stopped waiting; cancel any unlock job submitted
                // for that request, clean up any request-bound handoff key, and
                // keep the prompt only for a window task.
                let prompt_origin_pid = self
                    .unlock_prompt
                    .as_ref()
                    .and_then(|prompt| prompt.request_profile_id);
                if let Some(pid) = prompt_origin_pid {
                    session::forget_for_request(pid, stale_req);
                }
                if let Some(pid) = live_profile_id
                    && Some(pid) != prompt_origin_pid
                {
                    session::forget_for_request(pid, stale_req);
                }
                if let Some(prompt) = self.unlock_prompt.as_mut() {
                    if prompt
                        .job
                        .as_ref()
                        .is_some_and(|(submitted_req, _)| submitted_req.is_some())
                        && let Some((_, job)) = prompt.job.take()
                    {
                        job.cancel();
                    }
                    prompt.request = None;
                    prompt.request_profile_id = None;
                    prompt.error = None;
                    if prompt.then.is_none() {
                        self.unlock_prompt = None;
                    }
                }
            }
            (None, _) => {}
        }
        let catalog = self.catalog.clone();
        let settings = self.store.bitwarden.clone();
        let reporter = self.reporter();
        let mut finished: Option<UnlockFinished> = None;
        let mut unlock = false;
        {
            let Some(prompt) = self.unlock_prompt.as_mut() else {
                return;
            };
            if let Some((submitted_request, result)) = prompt
                .job
                .as_ref()
                .and_then(|(req, job)| job.poll().map(|res| (*req, res)))
            {
                prompt.job = None;
                if submitted_request == prompt.request {
                    match result {
                        Ok(Ok((profile_id, session))) => {
                            finished = Some(UnlockFinished {
                                request: submitted_request,
                                status: "unlocked",
                                profile_id: Some(profile_id),
                                session: session.map(|key| (profile_id, key)),
                            })
                        }
                        Ok(Err(error)) => prompt.error = Some(word(&catalog, &error)),
                        Err(error) => prompt.error = Some(error),
                    }
                } else if let Some(req_id) = submitted_request {
                    let stale_profile = match &result {
                        Ok(Ok((profile_id, _))) => Some(*profile_id),
                        _ => settings.profile.as_ref().map(|p| p.id),
                    };
                    if let Some(profile_id) = stale_profile {
                        session::forget_for_request(profile_id, req_id);
                    }
                }
            }
            if finished.is_none() {
                let busy = prompt.job.is_some();
                dialog_shell(
                    context,
                    "bitwarden_unlock_prompt",
                    460.0,
                    catalog.text("unlock_prompt_title"),
                    |ui| {
                        ui.add(
                            egui::Label::new(catalog.text(if prompt.request.is_some() {
                                "unlock_prompt_text"
                            } else {
                                "unlock_prompt_window_text"
                            }))
                            .wrap(),
                        );
                        ui.add_space(8.0);
                        if let Some(error) = &prompt.error {
                            ui.colored_label(ui.visuals().error_fg_color, error);
                        }
                        ui.horizontal(|ui| {
                            ui.label(catalog.text("master_password"));
                            let key = egui::Id::new("unlock_prompt_password");
                            let revealed = theme::password_revealed(ui, key);
                            let response = ui.add_enabled(
                                !busy,
                                egui::TextEdit::singleline(&mut *prompt.master_password)
                                    .password(!revealed)
                                    .desired_width(240.0),
                            );
                            theme::forget_password_history(ui, &response);
                            theme::reveal_button(ui, &catalog, key);
                            if response.lost_focus()
                                && ui.input(|input| input.key_pressed(egui::Key::Enter))
                                && !prompt.master_password.is_empty()
                            {
                                unlock = true;
                            }
                            if busy {
                                ui.spinner();
                            }
                        });
                        ui.add_space(12.0);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let ready = !busy && !prompt.master_password.is_empty();
                            if ui
                                .add_enabled(
                                    ready,
                                    theme::primary_button(ui, catalog.text("unlock")),
                                )
                                .clicked()
                            {
                                unlock = true;
                            }
                            if ui.button(catalog.text("cancel")).clicked() {
                                if let Some((_, job)) = &prompt.job {
                                    job.cancel();
                                }
                                finished = Some(UnlockFinished {
                                    request: prompt.request,
                                    status: "cancelled",
                                    profile_id: settings.profile.as_ref().map(|p| p.id),
                                    session: None,
                                });
                            }
                        });
                    },
                );
                if unlock && !busy {
                    let password =
                        MasterPassword::new(std::mem::take(&mut *prompt.master_password));
                    prompt.error = None;
                    let submitted_request = prompt.request;
                    prompt.job = Some((
                        submitted_request,
                        vault_job(&reporter, settings, move |account| {
                            let mut vault =
                                unlock_and_store(&account, &password, submitted_request)?;
                            Ok((account.id(), vault.take_session()))
                        }),
                    ));
                }
            }
        }
        if let Some(UnlockFinished {
            request,
            status,
            profile_id,
            session,
        }) = finished
        {
            let (then, expected_profile_id) = match self.unlock_prompt.take() {
                Some(prompt) => (prompt.then, prompt.request_profile_id),
                None => (None, None),
            };
            let verified_unlock: Result<Option<(Uuid, SessionKey)>, String> = if status
                == "unlocked"
            {
                if expected_profile_id.is_some() && expected_profile_id != profile_id {
                    Err(catalog.text("transfer_target_changed").to_owned())
                } else {
                    match crate::storage::HostStore::load() {
                        Ok(live_store)
                            if profile_id.is_some()
                                && live_store.bitwarden.profile.as_ref().map(|p| p.id)
                                    == profile_id =>
                        {
                            Ok(session)
                        }
                        Ok(_) => Err(catalog.text("transfer_target_changed").to_owned()),
                        Err(error) => {
                            Err(catalog.format("storage_error", &[("error", &error.to_string())]))
                        }
                    }
                }
            } else {
                Err(catalog.text("bw_err_locked").to_owned())
            };
            let forget_request = |req_id: Uuid| {
                for pid in [
                    profile_id,
                    expected_profile_id,
                    self.store.bitwarden.profile.as_ref().map(|p| p.id),
                ]
                .into_iter()
                .flatten()
                {
                    session::forget_for_request(pid, req_id);
                }
            };
            if verified_unlock.is_err()
                && let Some(req_id) = request
            {
                forget_request(req_id);
            }
            let effective_status = if verified_unlock.is_ok() {
                "unlocked"
            } else {
                "cancelled"
            };
            if let (Some(id), Some(temporary)) = (request, self.temporary.as_mut())
                && !temporary.finish_bitwarden_unlock(id, effective_status)
            {
                forget_request(id);
            }
            match verified_unlock {
                Ok(session) => {
                    if let Some((profile_id, key)) = session {
                        self.vault_session = Some((profile_id, key));
                        self.vault_state = Some(VaultState::Unlocked);
                        let manager_session = self
                            .vault_session_for(Some(profile_id))
                            .map(|key| (profile_id, key));
                        if let Some(manager) = self.credential_services.as_mut() {
                            manager.session = manager_session;
                        }
                    }
                    match then {
                        Some(task) => {
                            let _ = self.start_vault_task(task);
                        }
                        None => self.refresh_vault_hosts_quietly(),
                    }
                }
                Err(reason) => {
                    if let Some(VaultTask::Save(..)) = then {
                        self.editor_save_failed(reason);
                    } else if let Some(VaultTask::FinishMoveRemovals(summary)) = then {
                        let failed = summary
                            .sources
                            .iter()
                            .map(|host| (host.alias.clone(), reason.clone()))
                            .collect();
                        self.finish_move_removals(
                            transfer::RemovalReport {
                                removed: Vec::new(),
                                adopted: Vec::new(),
                                failed,
                            },
                            summary,
                        );
                    } else if let Some(VaultTask::RollbackCreated(_, commit_error)) = then {
                        let message = catalog.format(
                            "transfer_err_rollback_stopped",
                            &[("base", &commit_error), ("error", reason.as_str())],
                        );
                        self.set_status_format("storage_error", &[("error", &message)]);
                    } else if let Some(VaultTask::DeleteMany(mut plan)) = then {
                        if !plan.pending_mirror_cleanups.is_empty() {
                            match self.remove_vault_mirrors(&plan.pending_mirror_cleanups) {
                                crate::ui::MirrorCleanup::Ok {
                                    retained,
                                    cred_failed,
                                } => {
                                    plan.pending_mirror_cleanups.clear();
                                    plan.prior_retained.extend(retained);
                                    plan.prior_cleanup_failed.extend(cred_failed);
                                }
                                crate::ui::MirrorCleanup::StorageFailed => {
                                    self.retain_pending_mirror_cleanups(
                                        &plan.pending_mirror_cleanups,
                                    );
                                }
                            }
                        }
                        let message = self.append_batch_delete_cleanup_notices(reason, &plan);
                        self.set_status(crate::ui::status::StatusKind::Error, message);
                    } else if then.is_some() || status == "unlocked" {
                        self.set_status(crate::ui::status::StatusKind::Error, reason);
                    }
                }
            }
        }
    }

    pub(super) fn credential_services_dialog(&mut self, context: &egui::Context) {
        let Some(manager) = self.credential_services.as_mut() else {
            return;
        };
        let catalog = self.catalog.clone();
        let settings = self.store.bitwarden.clone();
        let hosts = self.store.hosts.clone();
        let mut enabled = settings.enabled;
        let cache_minutes = [
            settings.login_cache_minutes,
            self.store.onepassword.login_cache_minutes,
        ];
        let mut cache_edits = crate::ui::vault_cache::CacheEdits::default();
        let configured = [
            settings.profile.is_some(),
            self.store.onepassword.account.is_some(),
        ];
        let mut action = None;
        let mut onepassword_action = None;
        let onepassword_open = self.onepassword.showing();
        // Each page names itself; a service page leads with the way back.
        let title = if manager.wizard.is_some() {
            catalog.text("bw_setup_title")
        } else if onepassword_open {
            self.onepassword.title(&catalog)
        } else if manager.view == ManagerView::Bitwarden {
            "Bitwarden"
        } else {
            catalog.text("credential_services")
        };
        let show_cache = configured.iter().any(|value| *value)
            && manager.wizard.is_none()
            && !self.onepassword.setting_up();
        if !show_cache {
            self.vault_cache_draft = [None; 2];
        }
        dialog_shell(context, "credential_services", 760.0, title, |ui| {
            if show_cache {
                cache_edits = crate::ui::vault_cache::controls(
                    ui,
                    &catalog,
                    configured,
                    cache_minutes,
                    &mut self.vault_cache_draft,
                );
            }
            if let Some(job) = &manager.job {
                job.job.show(ui, &catalog, "Bitwarden");
            }
            self.onepassword.show_progress(ui, &catalog);
            if let Some(running) = &self.vault_job {
                let service = running.kind.provider_label(running.provider, &catalog);
                running.job.show_with_cancel(
                    ui,
                    &catalog,
                    &service,
                    !matches!(running.kind, VaultTaskKind::RecoverTransferWrites(..)),
                );
            }
            if let Some(wizard) = manager.wizard.as_mut() {
                action = wizard_body(ui, &catalog, wizard);
                return;
            }
            if onepassword_open {
                onepassword_action =
                    crate::ui::onepassword::page(ui, &catalog, &self.store, &mut self.onepassword);
                return;
            }
            if manager.view == ManagerView::Bitwarden {
                if back_link(ui, &catalog) {
                    action = Some(ManagerAction::BackToServices);
                }
                ui.add_space(4.0);
            }
            if manager.view == ManagerView::Services {
                services_overview(
                    ui,
                    &catalog,
                    &settings,
                    &hosts,
                    &mut enabled,
                    manager,
                    &mut action,
                );
                ui.add_space(6.0);
                onepassword_action =
                    crate::ui::onepassword::card(ui, &catalog, &self.store, &mut self.onepassword);
            } else {
                bitwarden_page(ui, &catalog, &settings, &hosts, manager, &mut action);
            }
            if close_row(ui, &catalog) {
                action = Some(ManagerAction::Close);
            }
        });
        self.apply_vault_cache_settings(cache_edits);
        if enabled != settings.enabled {
            self.save_bitwarden_settings(|store| {
                store.bitwarden.enabled = enabled;
                Ok(())
            });
        }
        if let Some(act) = onepassword_action {
            self.onepassword_act(act);
        }
        if let Some(action) = action {
            self.manager_act(action);
        }
    }

    /// Closes the credential-services dialog, whichever page it shows.
    pub(in crate::ui) fn close_credential_services(&mut self) {
        self.onepassword.close();
        self.manager_act(ManagerAction::Close);
    }
}

/// "‹ Back to credential services" at the top of a service page.
pub(in crate::ui) fn back_link(ui: &mut egui::Ui, catalog: &Catalog) -> bool {
    let back = format!("‹  {}", catalog.text("back_to_services"));
    ui.add(egui::Button::new(back).frame(false))
        .on_hover_text(catalog.text("back_to_services_hint"))
        .clicked()
}

/// The dialog's closing row.
pub(in crate::ui) fn close_row(ui: &mut egui::Ui, catalog: &Catalog) -> bool {
    ui.add_space(12.0);
    ui.separator();
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.button(catalog.text("close")).clicked()
    })
    .inner
}
/// The first page: every credential service codex-hosts knows, what it
/// holds, whether it is on, and the way into its own management page.
pub(super) fn services_overview(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    settings: &BitwardenSettings,
    hosts: &[crate::model::HostProfile],
    enabled: &mut bool,
    manager: &mut CredentialServices,
    action: &mut Option<ManagerAction>,
) {
    ui.set_max_width(SETTINGS_WIDTH);
    ui.add(egui::Label::new(catalog.text("services_intro")).wrap());
    ui.add_space(8.0);
    let local_hosts = hosts.iter().filter(|host| !host.is_vault_host()).count();
    let vault_hosts = hosts.iter().filter(|host| host.is_bitwarden_host()).count();
    let busy = manager.job.is_some();

    // Windows Credential Manager: built in, always on.
    crate::ui::services::service_card(
        ui,
        catalog,
        crate::ui::services::ServiceCard {
            name: catalog.text("service_local_name"),
            text: catalog.text("service_local_text"),
            hosts: local_hosts,
            enabled: None,
            status: catalog.text("service_local_status").to_owned(),
            busy: false,
            button: None,
        },
    );
    ui.add_space(6.0);

    // Bitwarden: switchable once set up, with its own page.
    let configured = settings.profile.is_some() && settings.cli_path.is_some();
    let status = match settings.profile.as_ref().filter(|_| configured) {
        None => catalog.text("bw_not_configured").to_owned(),
        Some(profile) => {
            let state = if !*enabled {
                catalog.text("service_status_disabled")
            } else {
                match &manager.status {
                    None => catalog.text("bw_status_unknown"),
                    Some(status) => match status.report.as_ref().map(|report| report.status) {
                        Some(VaultStatus::Unauthenticated) => catalog.text("bw_status_signed_out"),
                        Some(_) if status.unlocked => catalog.text("bw_status_unlocked"),
                        Some(_) => catalog.text("bw_status_locked"),
                        None => catalog.text("bw_status_unknown"),
                    },
                }
            };
            format!(
                "{state}  ·  {}  ·  {}",
                profile.email,
                if profile.folder_name.is_empty() {
                    catalog.text("none")
                } else {
                    &profile.folder_name
                }
            )
        }
    };
    let clicked = crate::ui::services::service_card(
        ui,
        catalog,
        crate::ui::services::ServiceCard {
            name: "Bitwarden",
            text: catalog.text("service_bitwarden_text"),
            hosts: vault_hosts,
            enabled: configured.then_some(enabled),
            status,
            busy,
            button: Some(catalog.text(if configured {
                "service_manage"
            } else {
                "bw_start_setup"
            })),
        },
    );
    if clicked {
        *action = Some(if configured {
            ManagerAction::OpenBitwarden
        } else {
            ManagerAction::StartWizard
        });
    }
    if let Some((is_error, text)) = &manager.message {
        ui.add_space(6.0);
        let color = if *is_error {
            ui.visuals().error_fg_color
        } else {
            ui.visuals().strong_text_color()
        };
        ui.colored_label(color, text);
    }
}

/// The Bitwarden service page: account, folder items, settings.
pub(super) fn bitwarden_page(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    settings: &BitwardenSettings,
    hosts: &[crate::model::HostProfile],
    manager: &mut CredentialServices,
    action: &mut Option<ManagerAction>,
) {
    ui.horizontal(|ui| {
        for (tab, key) in [
            (ManagerTab::Account, "bw_tab_account"),
            (ManagerTab::Items, "bw_tab_items"),
            (ManagerTab::Settings, "bw_tab_settings"),
        ] {
            if ui
                .selectable_label(manager.tab == tab, catalog.text(key))
                .clicked()
                && manager.tab != tab
            {
                manager.tab = tab;
                // A message belongs to the tab that produced it.
                manager.message = None;
                if tab == ManagerTab::Items && settings.available() {
                    if manager.job.is_some() {
                        manager.pending_load_items = true;
                    } else {
                        *action = Some(ManagerAction::LoadItems);
                    }
                } else {
                    manager.pending_load_items = false;
                }
            }
        }
        if manager.job.is_some() {
            ui.spinner();
        }
    });
    ui.add_space(8.0);
    if let Some((is_error, text)) = &manager.message {
        let color = if *is_error {
            ui.visuals().error_fg_color
        } else {
            ui.visuals().strong_text_color()
        };
        ui.colored_label(color, text);
    }
    match manager.tab {
        ManagerTab::Account => account_tab(ui, catalog, settings, manager, action),
        ManagerTab::Items => items_tab(ui, catalog, settings, hosts, manager, action),
        ManagerTab::Settings => settings_tab(ui, catalog, settings, manager, action),
    }
}

pub(super) fn account_tab(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    settings: &BitwardenSettings,
    manager: &mut CredentialServices,
    action: &mut Option<ManagerAction>,
) {
    let Some(profile) = settings
        .profile
        .as_ref()
        .filter(|_| settings.cli_path.is_some())
    else {
        ui.add(egui::Label::new(catalog.text("bw_intro")).wrap());
        ui.add_space(8.0);
        if ui
            .add(theme::primary_button(ui, catalog.text("bw_start_setup")))
            .clicked()
        {
            *action = Some(ManagerAction::StartWizard);
        }
        return;
    };
    let busy = manager.job.is_some();
    egui::Grid::new("bw_account")
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            ui.label(catalog.text("bw_account"));
            ui.label(&profile.email);
            ui.end_row();
            ui.label(catalog.text("bw_server"));
            ui.label(profile.server_url.as_deref().unwrap_or(US_SERVER));
            ui.end_row();
            ui.label(catalog.text("bw_folder"));
            ui.label(if profile.folder_name.is_empty() {
                catalog.text("none")
            } else {
                &profile.folder_name
            });
            ui.end_row();
            ui.label(catalog.text("bw_status"));
            ui.label(match &manager.status {
                None => catalog.text("bw_status_unknown").to_owned(),
                Some(status) => {
                    let mut text = match status.report.as_ref().map(|report| report.status) {
                        Some(VaultStatus::Unauthenticated) => catalog.text("bw_status_signed_out"),
                        Some(_) if status.unlocked => catalog.text("bw_status_unlocked"),
                        Some(_) => catalog.text("bw_status_locked"),
                        None => catalog.text("bw_status_unknown"),
                    }
                    .to_owned();
                    if let Some((version, support)) = &status.version {
                        text.push_str(&format!(
                            "  ·  bw {version} ({})",
                            catalog.text(match support {
                                VersionSupport::Verified => "verified",
                                VersionSupport::Unverified => "unverified",
                            })
                        ));
                    }
                    text.push_str("  ·  ");
                    // With "before every use" the copy is never kept fresh
                    // on purpose, so "stale" would only alarm.
                    if settings.sync_max_age_seconds == 0 {
                        text.push_str(&catalog.format(
                            "bw_sync_label",
                            &[("window", catalog.text("bw_sync_each_use"))],
                        ));
                    } else {
                        text.push_str(catalog.text(
                            if session::sync_is_fresh(profile.id, settings.sync_max_age_seconds) {
                                "bw_sync_fresh"
                            } else {
                                "bw_sync_stale"
                            },
                        ));
                    }
                    text
                }
            });
            ui.end_row();
        });
    ui.add_space(8.0);
    let unlocked = manager
        .status
        .as_ref()
        .is_some_and(|status| status.unlocked);
    let signed_out = manager.status.as_ref().is_some_and(|status| {
        status
            .report
            .as_ref()
            .is_some_and(|report| report.status == VaultStatus::Unauthenticated)
    });
    if signed_out {
        // A signed-out account needs a full login; the wizard runs it with
        // its code prompts, and the terminal is only the last resort.
        ui.add(egui::Label::new(catalog.text("bw_signed_out_hint")).wrap());
        ui.add_space(6.0);
        if ui
            .add_enabled(!busy, theme::primary_button(ui, catalog.text("bw_relogin")))
            .clicked()
        {
            *action = Some(ManagerAction::StartWizard);
        }
        ui.add_space(6.0);
        egui::CollapsingHeader::new(catalog.text("terminal_login_title"))
            .id_salt("bw_terminal_login")
            .show(ui, |ui| {
                ui.add(egui::Label::new(catalog.text("terminal_login_text")).wrap());
                let commands = terminal_login_commands(settings, profile);
                let mut shown = commands.as_str();
                ui.add(
                    egui::TextEdit::multiline(&mut shown)
                        .code_editor()
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
                theme::copy_button(
                    ui,
                    catalog,
                    "copy_commands",
                    ui.make_persistent_id("copy_commands"),
                    Some(&commands),
                    false,
                );
            });
    } else {
        ui.label(
            RichText::new(catalog.text("bw_vault_actions"))
                .weak()
                .small(),
        );
        ui.horizontal(|ui| {
            if !unlocked {
                ui.label(catalog.text("master_password"));
                let key = egui::Id::new("manager_unlock_password");
                let revealed = theme::password_revealed(ui, key);
                let response = ui.add(
                    egui::TextEdit::singleline(&mut *manager.master_password)
                        .password(!revealed)
                        .desired_width(220.0),
                );
                theme::forget_password_history(ui, &response);
                theme::reveal_button(ui, catalog, key);
                let submit =
                    response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                let ready = !busy && !manager.master_password.is_empty();
                if ui
                    .add_enabled(ready, theme::primary_button(ui, catalog.text("unlock")))
                    .clicked()
                    || (submit && ready)
                {
                    *action = Some(ManagerAction::Unlock);
                }
            } else if ui
                .add_enabled(!busy, egui::Button::new(catalog.text("lock")))
                .clicked()
            {
                *action = Some(ManagerAction::Lock);
            }
            if ui
                .add_enabled(!busy && unlocked, egui::Button::new(catalog.text("sync")))
                .on_disabled_hover_text(catalog.text("bw_needs_unlock"))
                .clicked()
            {
                *action = Some(ManagerAction::Sync);
            }
            if ui
                .add_enabled(!busy, egui::Button::new(catalog.text("bw_refresh_status")))
                .clicked()
            {
                *action = Some(ManagerAction::RefreshStatus);
            }
        });
    }
    ui.add_space(12.0);
    ui.label(
        RichText::new(catalog.text("bw_account_actions"))
            .weak()
            .small(),
    );
    match manager.confirm {
        None => {
            ui.horizontal(|ui| {
                // Signed out, "Log in again" above already opens the wizard.
                if !signed_out
                    && ui
                        .add_enabled(!busy, egui::Button::new(catalog.text("bw_reconfigure")))
                        .clicked()
                {
                    *action = Some(ManagerAction::StartWizard);
                }
                if !signed_out
                    && ui
                        .add_enabled(!busy, theme::danger_button(ui, catalog.text("logout")))
                        .clicked()
                {
                    manager.confirm = Some(AccountConfirm::Logout(profile.id));
                }
                if ui
                    .add_enabled(
                        !busy,
                        theme::danger_button(ui, catalog.text("bw_remove_setup")),
                    )
                    .clicked()
                {
                    manager.confirm =
                        Some(AccountConfirm::RemoveSetup(profile.id, profile.folder_id));
                }
            });
        }
        // Both are hard to undo, so each asks once, in place.
        Some(confirm) => {
            let (message, label, confirmed) = match confirm {
                AccountConfirm::Logout(id) => {
                    ("bw_confirm_logout", "logout", ManagerAction::Logout(id))
                }
                AccountConfirm::RemoveSetup(id, folder) => (
                    "bw_confirm_remove",
                    "bw_remove_setup",
                    ManagerAction::RemoveSetup(id, folder),
                ),
            };
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(egui::Label::new(catalog.text(message)).wrap());
                ui.horizontal(|ui| {
                    if ui
                        .add(theme::danger_confirm_button(ui, catalog.text(label)))
                        .clicked()
                    {
                        manager.confirm = None;
                        *action = Some(confirmed);
                    }
                    if ui.button(catalog.text("cancel")).clicked() {
                        manager.confirm = None;
                    }
                });
            });
        }
    }
}

/// PowerShell lines that log the account in from the user's own terminal,
/// where `bw` can prompt for a new-device or two-step code.
pub(super) fn terminal_login_commands(
    settings: &BitwardenSettings,
    profile: &BitwardenProfile,
) -> String {
    let bw = settings
        .cli_path
        .as_ref()
        .map_or_else(|| "bw.exe".to_owned(), |path| path.display().to_string());
    let data_dir = session::data_dir(profile.id)
        .map(|dir| dir.display().to_string())
        .unwrap_or_default();
    ps_login_commands(
        &bw,
        &data_dir,
        profile.server_url.as_deref(),
        &profile.email,
    )
}

pub(super) fn ps_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// The PowerShell lines that log an account in from the user's own terminal,
/// where `bw` can prompt for a new-device or two-step code.
pub(super) fn ps_login_commands(
    bw: &str,
    data_dir: &str,
    server: Option<&str>,
    email: &str,
) -> String {
    let mut lines = vec![format!(
        "$env:BITWARDENCLI_APPDATA_DIR = {}",
        ps_single_quote(data_dir)
    )];
    if let Some(server) = server.filter(|url| !url.is_empty()) {
        lines.push(format!(
            "& {} config server {}",
            ps_single_quote(bw),
            ps_single_quote(server)
        ));
    }
    lines.push(format!(
        "& {} login {}",
        ps_single_quote(bw),
        ps_single_quote(email)
    ));
    lines.join("\n")
}

pub(super) fn policy_selector(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    id: &str,
    policy: &mut ReauthPolicy,
    idle_minutes: &mut u32,
) {
    let label = |policy: ReauthPolicy| -> &str {
        match policy {
            ReauthPolicy::PerCall => catalog.text("policy_per_call"),
            ReauthPolicy::Idle { .. } => catalog.text("policy_idle"),
            ReauthPolicy::UntilExit => catalog.text("policy_until_exit"),
            ReauthPolicy::Permanent => catalog.text("policy_permanent"),
        }
    };
    let mut choice = *policy;
    egui::ComboBox::from_id_salt(id)
        .selected_text(label(choice))
        .show_ui(ui, |ui| {
            for candidate in [
                ReauthPolicy::PerCall,
                ReauthPolicy::Idle {
                    minutes: *idle_minutes,
                },
                ReauthPolicy::UntilExit,
                ReauthPolicy::Permanent,
            ] {
                let selected =
                    std::mem::discriminant(&candidate) == std::mem::discriminant(&choice);
                if ui.selectable_label(selected, label(candidate)).clicked() {
                    choice = candidate;
                }
            }
        });
    if let ReauthPolicy::Idle { minutes } = &mut choice {
        ui.add(
            egui::DragValue::new(idle_minutes)
                .range(1..=MAX_REAUTH_IDLE_MINUTES)
                .suffix(format!(" {}", catalog.text("policy_idle_minutes"))),
        );
        *minutes = *idle_minutes;
    }
    *policy = choice;
}

pub(super) fn sync_window_label(catalog: &Catalog, seconds: u64) -> String {
    match seconds {
        0 => catalog.text("bw_sync_each_use").to_owned(),
        60 => catalog.text("bw_sync_every_minute").to_owned(),
        other if other % 60 == 0 => catalog.format(
            "bw_sync_every_minutes",
            &[("minutes", &(other / 60).to_string())],
        ),
        other => catalog.format("bw_sync_every_seconds", &[("seconds", &other.to_string())]),
    }
}

pub(super) fn settings_tab(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    settings: &BitwardenSettings,
    manager: &mut CredentialServices,
    action: &mut Option<ManagerAction>,
) {
    // Long hints wrap inside the dialog instead of widening it.
    ui.set_max_width(SETTINGS_WIDTH);
    let hint = |ui: &mut egui::Ui, key: &str| {
        ui.add(egui::Label::new(RichText::new(catalog.text(key)).weak().small()).wrap());
    };
    let Some(profile) = settings
        .profile
        .as_ref()
        .filter(|_| settings.cli_path.is_some())
    else {
        ui.add_space(8.0);
        ui.label(catalog.text("bw_not_configured"));
        return;
    };
    ui.horizontal(|ui| {
        ui.label(catalog.text("bw_policy"));
        let mut policy = profile.policy;
        policy_selector(
            ui,
            catalog,
            "bw_policy_select",
            &mut policy,
            &mut manager.idle_minutes,
        );
        if policy != profile.policy {
            *action = Some(ManagerAction::SetPolicy(policy));
        }
    });
    hint(ui, "bw_policy_hint");
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(catalog.text("bw_sync_window"));
        let mut choice = manager.sync_max_age;
        egui::ComboBox::from_id_salt("bw_sync_window")
            .selected_text(sync_window_label(catalog, choice))
            .show_ui(ui, |ui| {
                for candidate in SYNC_MAX_AGE_CHOICES {
                    if ui
                        .selectable_label(
                            candidate == choice,
                            sync_window_label(catalog, candidate),
                        )
                        .clicked()
                    {
                        choice = candidate;
                    }
                }
            });
        if choice != manager.sync_max_age {
            manager.sync_max_age = choice;
            *action = Some(ManagerAction::SaveSettings);
        }
    });
    hint(ui, "bw_sync_window_hint");
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(catalog.text("bw_cli_path"));
        ui.label(
            RichText::new(
                settings
                    .cli_path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
            )
            .weak(),
        );
    });
    ui.separator();
    ui.add(egui::Label::new(catalog.text("vault_host_fields_hint")).wrap());
}

pub(super) fn items_tab(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    settings: &BitwardenSettings,
    hosts: &[crate::model::HostProfile],
    manager: &mut CredentialServices,
    action: &mut Option<ManagerAction>,
) {
    if !settings.available() {
        ui.label(catalog.text("bw_not_configured"));
        return;
    }
    let busy = manager.job.is_some();
    if let Some(form) = manager.fix_form.as_mut() {
        ui.label(RichText::new(catalog.text("vault_fix_title")).strong());
        ui.add(egui::Label::new(catalog.text("vault_fix_text")).wrap());
        egui::Grid::new("bw_fix_form")
            .num_columns(2)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                ui.label(catalog.text("item_name"));
                ui.text_edit_singleline(&mut form.name);
                ui.end_row();
                ui.label(catalog.text("vault_host_uri"));
                ui.add(
                    egui::TextEdit::singleline(&mut form.uri)
                        .hint_text("ssh://user@host:22")
                        .desired_width(320.0),
                );
                ui.end_row();
                ui.label(catalog.text("username"));
                ui.text_edit_singleline(&mut form.username);
                ui.end_row();
            });
        let mut cancel = false;
        ui.horizontal(|ui| {
            let ready = codex_hosts_bw::parse_host_uri(&form.uri).is_some();
            if ui
                .add_enabled(ready && !busy, egui::Button::new(catalog.text("save")))
                .clicked()
            {
                *action = Some(ManagerAction::FixItem);
            }
            if ui.button(catalog.text("cancel")).clicked() {
                cancel = true;
            }
        });
        if cancel {
            manager.fix_form = None;
        }
        return;
    }
    ui.add(egui::Label::new(catalog.text("vault_items_text")).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(catalog.text("bw_search"));
        ui.text_edit_singleline(&mut manager.item_filter);
        if ui
            .add_enabled(!busy, egui::Button::new(catalog.text("bw_new_host")))
            .clicked()
        {
            *action = Some(ManagerAction::NewHost);
        }
        if ui
            .add_enabled(!busy, egui::Button::new(catalog.text("bw_refresh_status")))
            .clicked()
        {
            *action = Some(ManagerAction::LoadItems);
        }
    });
    let filter = manager.item_filter.trim().to_lowercase();
    let mut fix = None;
    egui::ScrollArea::vertical()
        .max_height(320.0)
        .show(ui, |ui| {
            let mut shown = 0;
            for item in &manager.items {
                if !filter.is_empty()
                    && !item.name.to_lowercase().contains(&filter)
                    && !item
                        .username
                        .as_deref()
                        .is_some_and(|user| user.to_lowercase().contains(&filter))
                {
                    continue;
                }
                shown += 1;
                let trashed = item.deleted_date.is_some();
                let served = hosts.iter().any(|host| host.id == item.id);
                let problem = manager
                    .problems
                    .iter()
                    .find(|(name, _)| *name == item.name)
                    .map(|(_, problem)| problem.clone());
                ui.horizontal(|ui| {
                    let mut text = RichText::new(&item.name);
                    if trashed {
                        text = text.weak().strikethrough();
                    }
                    ui.label(text);
                    ui.label(RichText::new(item.username.as_deref().unwrap_or("")).weak());
                    if trashed {
                        ui.label(RichText::new(catalog.text("bw_in_trash")).weak().small());
                    } else if served {
                        ui.label(
                            RichText::new(catalog.text("vault_item_is_host"))
                                .weak()
                                .small(),
                        );
                    } else if let Some(problem) = &problem {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            RichText::new(catalog.text(problem_key(problem))).small(),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if trashed {
                            if ui
                                .add_enabled(!busy, egui::Button::new(catalog.text("bw_restore")))
                                .clicked()
                            {
                                *action = Some(ManagerAction::TrashItem {
                                    id: item.id,
                                    restore: true,
                                    expected_revision: item.revision_date.clone(),
                                    expected_folder: item.folder_id,
                                });
                            }
                        } else {
                            if ui
                                .add_enabled(!busy, egui::Button::new(catalog.text("bw_trash")))
                                .clicked()
                            {
                                *action = Some(ManagerAction::TrashItem {
                                    id: item.id,
                                    restore: false,
                                    expected_revision: item.revision_date.clone(),
                                    expected_folder: item.folder_id,
                                });
                            }
                            if matches!(
                                problem,
                                Some(ItemProblem::NoHostUri | ItemProblem::NoUsername)
                            ) && ui
                                .add_enabled(!busy, egui::Button::new(catalog.text("vault_fix")))
                                .clicked()
                            {
                                fix = Some(FixForm {
                                    id: item.id,
                                    name: item.name.clone(),
                                    uri: item
                                        .host_uri()
                                        .map(|uri| uri.to_string())
                                        .unwrap_or_default(),
                                    username: item.username.clone().unwrap_or_default(),
                                    expected_revision: item.revision_date.clone(),
                                    expected_folder: item.folder_id,
                                });
                            }
                        }
                    });
                });
            }
            if shown == 0 {
                ui.label(RichText::new(catalog.text("bw_items_empty")).weak());
            }
        });
    if fix.is_some() {
        manager.fix_form = fix;
    }
}

/// The fall-back when the window cannot finish a login: the same data
/// directory logged in from the user's own terminal, then unlocked here.
pub(super) fn terminal_handoff(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    wizard: &Wizard,
    busy: bool,
) -> Option<ManagerAction> {
    let mut action = None;
    egui::CollapsingHeader::new(catalog.text("wizard_terminal_title"))
        .id_salt("wizard_terminal_login")
        .open(wizard.offer_terminal.then_some(true))
        .show(ui, |ui| {
            ui.add(egui::Label::new(catalog.text("wizard_terminal_text")).wrap());
            let bw = if wizard.cli_path.trim().is_empty() {
                "bw.exe".to_owned()
            } else {
                wizard.cli_path.trim().to_owned()
            };
            let data_dir = session::data_dir(wizard.effective_profile_id())
                .map(|dir| dir.display().to_string())
                .unwrap_or_default();
            let commands = ps_login_commands(
                &bw,
                &data_dir,
                Some(wizard.server_url().as_str()),
                wizard.email.trim(),
            );
            let mut shown = commands.as_str();
            ui.add(
                egui::TextEdit::multiline(&mut shown)
                    .code_editor()
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                theme::copy_button(
                    ui,
                    catalog,
                    "copy_commands",
                    ui.make_persistent_id("copy_commands"),
                    Some(&commands),
                    false,
                );
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(catalog.text("wizard_terminal_done")),
                    )
                    .clicked()
                {
                    action = Some(ManagerAction::WizardTerminalLogin);
                }
            });
        });
    action
}

pub(super) fn wizard_body(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    wizard: &mut Wizard,
) -> Option<ManagerAction> {
    let mut action = None;
    let steps = [
        WizardStep::Cli,
        WizardStep::Login,
        WizardStep::Code,
        WizardStep::Folder,
        WizardStep::Policy,
    ];
    crate::ui::dialogs::wizard_header(
        ui,
        catalog,
        &[
            "wizard_step_cli",
            "wizard_step_login",
            "wizard_step_code",
            "wizard_step_folder",
            "wizard_step_policy",
        ],
        steps
            .iter()
            .position(|step| *step == wizard.step)
            .unwrap_or_default(),
        wizard.error.as_deref(),
        wizard.busy.then(|| catalog.text("busy")),
    );
    let busy = wizard.busy;
    match wizard.step {
        WizardStep::Cli => {
            ui.add(egui::Label::new(catalog.text("wizard_cli_hint")).wrap());
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut wizard.cli_path).desired_width(420.0));
                if ui
                    .add_enabled(!busy, egui::Button::new(catalog.text("wizard_browse_cli")))
                    .clicked()
                {
                    action = Some(ManagerAction::BrowseCli);
                }
            });
            let ready = std::path::Path::new(wizard.cli_path.trim()).is_file();
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(ready, egui::Button::new(catalog.text("wizard_next")))
                    .clicked()
                {
                    wizard.step = WizardStep::Login;
                }
                if ui.button(catalog.text("cancel")).clicked() {
                    action = Some(ManagerAction::WizardCancel);
                }
            });
        }
        WizardStep::Login => {
            ui.add(egui::Label::new(catalog.text("wizard_login_text")).wrap());
            ui.add_space(4.0);
            ui.add_enabled_ui(!busy, |ui| {
                egui::Grid::new("wizard_login")
                    .num_columns(2)
                    .spacing([16.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(catalog.text("email"));
                        ui.add(egui::TextEdit::singleline(&mut wizard.email).desired_width(320.0));
                        ui.end_row();
                        ui.label(catalog.text("bw_server"));
                        ui.vertical(|ui| {
                            ui.radio_value(
                                &mut wizard.server,
                                ServerChoice::Us,
                                catalog.text("wizard_server_us"),
                            );
                            ui.radio_value(
                                &mut wizard.server,
                                ServerChoice::Eu,
                                catalog.text("wizard_server_eu"),
                            );
                            ui.radio_value(
                                &mut wizard.server,
                                ServerChoice::Custom,
                                catalog.text("wizard_server_custom"),
                            );
                            if wizard.server == ServerChoice::Custom {
                                ui.add(
                                    egui::TextEdit::singleline(&mut wizard.custom_url)
                                        .hint_text("https://vault.example.com")
                                        .desired_width(320.0),
                                );
                            }
                        });
                        ui.end_row();
                        ui.label(catalog.text("master_password"));
                        ui.horizontal(|ui| {
                            let key = egui::Id::new("wizard_master_password");
                            let revealed = theme::password_revealed(ui, key);
                            let response = ui.add(
                                egui::TextEdit::singleline(&mut *wizard.master_password)
                                    .password(!revealed)
                                    .desired_width(320.0 - theme::control_height(ui) - 8.0),
                            );
                            theme::forget_password_history(ui, &response);
                            theme::reveal_button(ui, catalog, key);
                        });
                        ui.end_row();
                    });
            });
            ui.label(
                RichText::new(catalog.text("wizard_login_hint"))
                    .weak()
                    .small(),
            );
            // If the user changed account email or server on the Login step
            // after an earlier failed attempt, invalidate the old attempt and
            // allocate a fresh profile UUID BEFORE generating terminal handoff
            // instructions so both instructions and completion use one directory.
            if !busy
                && wizard.locked_attempt.as_ref().is_some_and(|prev| {
                    !prev.email.eq_ignore_ascii_case(wizard.email.trim())
                        || normalize_server(&prev.server) != normalize_server(&wizard.server_url())
                })
            {
                wizard.locked_attempt = None;
                wizard.session = None;
                wizard.fresh_profile_id = Uuid::new_v4();
            }
            if wizard.offer_terminal
                && !busy
                && let Some(chosen) = terminal_handoff(ui, catalog, wizard, busy)
            {
                action = Some(chosen);
            }
            let ready = !busy
                && wizard.email.contains('@')
                && !wizard.master_password.is_empty()
                && (wizard.server != ServerChoice::Custom
                    || wizard.custom_url.trim().starts_with("https://"));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        ready,
                        theme::primary_button(ui, catalog.text("wizard_login")),
                    )
                    .clicked()
                {
                    wizard.use_method = false;
                    action = Some(ManagerAction::WizardLogin);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new(catalog.text("wizard_back")))
                    .clicked()
                {
                    wizard.step = WizardStep::Cli;
                }
                if ui.button(catalog.text("cancel")).clicked() {
                    action = Some(ManagerAction::WizardCancel);
                }
            });
        }
        WizardStep::Code => {
            let waiting = wizard.login.as_ref().map(|link| link.waiting);
            match waiting {
                // bw waits at a prompt: one field for the code it asked for.
                Some(Some(prompt)) => {
                    let text = match prompt {
                        CodePrompt::NewDevice => catalog
                            .format("wizard_new_device_text", &[("email", wizard.email.trim())]),
                        CodePrompt::TwoStep => catalog.text("wizard_two_step_text").to_owned(),
                    };
                    ui.add(egui::Label::new(text).wrap());
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(catalog.text("wizard_code"));
                        let response = ui
                            .add(egui::TextEdit::singleline(&mut wizard.code).desired_width(160.0));
                        if !response.has_focus() && wizard.code.is_empty() {
                            response.request_focus();
                        }
                        let submit = response.lost_focus()
                            && ui.input(|input| input.key_pressed(egui::Key::Enter));
                        let ready = !wizard.code.trim().is_empty();
                        if ui
                            .add_enabled(
                                ready,
                                theme::primary_button(ui, catalog.text("wizard_verify")),
                            )
                            .clicked()
                            || (submit && ready)
                        {
                            action = Some(ManagerAction::WizardSubmitCode);
                        }
                    });
                }
                // bw is checking the code or talking to the server.
                Some(None) => {}
                // No login runs: a method to pick, or a failed attempt.
                None if wizard.choose_method => {
                    ui.add(egui::Label::new(catalog.text("wizard_method_text")).wrap());
                    ui.horizontal(|ui| {
                        for (method, key) in [
                            (TwoFactorMethod::Authenticator, "method_authenticator"),
                            (TwoFactorMethod::Email, "method_email"),
                            (TwoFactorMethod::YubiKey, "method_yubikey"),
                        ] {
                            ui.radio_value(&mut wizard.method, method, catalog.text(key));
                        }
                    });
                }
                None => {
                    ui.add(
                        egui::Label::new(RichText::new(catalog.text("wizard_retry_hint")).weak())
                            .wrap(),
                    );
                }
            }
            if waiting.is_none() {
                ui.add_space(6.0);
                if let Some(chosen) = terminal_handoff(ui, catalog, wizard, busy) {
                    action = Some(chosen);
                }
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| match waiting {
                Some(_) => {
                    if ui.button(catalog.text("wizard_stop_login")).clicked() {
                        action = Some(ManagerAction::WizardStopLogin);
                    }
                }
                None => {
                    let label = if wizard.choose_method {
                        "wizard_next"
                    } else {
                        "wizard_retry_login"
                    };
                    if ui
                        .add_enabled(!busy, theme::primary_button(ui, catalog.text(label)))
                        .clicked()
                    {
                        wizard.use_method |= wizard.choose_method;
                        action = Some(ManagerAction::WizardRetryLogin);
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new(catalog.text("wizard_back")))
                        .clicked()
                    {
                        wizard.step = WizardStep::Login;
                        wizard.locked_attempt = None;
                        wizard.session = None;
                        wizard.fresh_profile_id = Uuid::new_v4();
                        wizard.code.clear();
                        wizard.choose_method = false;
                        wizard.use_method = false;
                        wizard.offer_terminal = false;
                        wizard.error = None;
                    }
                    if ui.button(catalog.text("cancel")).clicked() {
                        action = Some(ManagerAction::WizardCancel);
                    }
                }
            });
        }
        WizardStep::Folder => {
            ui.add(egui::Label::new(catalog.text("wizard_folder_text")).wrap());
            ui.add_space(6.0);
            let mut choice = wizard.folder;
            if wizard.folders.is_empty() {
                ui.label(RichText::new(catalog.text("wizard_folder_none")).weak());
            } else {
                ui.label(RichText::new(catalog.text("wizard_folder_existing")).strong());
                egui::ScrollArea::vertical()
                    .max_height(200.0)
                    .show(ui, |ui| {
                        for folder in &wizard.folders {
                            let count = wizard.folder_counts.get(&folder.id).copied().unwrap_or(0);
                            let label = format!(
                                "{}  ·  {}",
                                folder.name,
                                catalog.format(
                                    "wizard_folder_items",
                                    &[("count", &count.to_string())]
                                )
                            );
                            ui.radio_value(&mut choice, FolderChoice::Existing(folder.id), label);
                        }
                    });
                ui.add_space(6.0);
            }
            ui.horizontal(|ui| {
                ui.radio_value(
                    &mut choice,
                    FolderChoice::Create,
                    catalog.text("wizard_folder_create"),
                );
                ui.add_enabled(
                    choice == FolderChoice::Create,
                    egui::TextEdit::singleline(&mut wizard.new_folder).desired_width(220.0),
                );
            });
            ui.label(
                RichText::new(catalog.text("wizard_folder_hint"))
                    .weak()
                    .small(),
            );
            wizard.folder = choice;
            let ready = !busy
                && match wizard.folder {
                    FolderChoice::Existing(_) => true,
                    FolderChoice::Create => !wizard.new_folder.trim().is_empty(),
                };
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        ready,
                        theme::primary_button(ui, catalog.text("wizard_next")),
                    )
                    .clicked()
                {
                    action = Some(ManagerAction::WizardFolderNext);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new(catalog.text("bw_refresh_status")))
                    .clicked()
                {
                    action = Some(ManagerAction::WizardFolders);
                }
                if ui.button(catalog.text("cancel")).clicked() {
                    action = Some(ManagerAction::WizardCancel);
                }
            });
        }
        WizardStep::Policy => {
            ui.add(egui::Label::new(catalog.text("wizard_policy_text")).wrap());
            ui.horizontal(|ui| {
                policy_selector(
                    ui,
                    catalog,
                    "wizard_policy",
                    &mut wizard.policy,
                    &mut wizard.idle_minutes,
                );
            });
            ui.label(RichText::new(catalog.text("bw_policy_hint")).weak().small());
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !busy,
                        theme::primary_button(ui, catalog.text("wizard_finish")),
                    )
                    .clicked()
                {
                    action = Some(ManagerAction::WizardFinish);
                }
                if ui.button(catalog.text("cancel")).clicked() {
                    action = Some(ManagerAction::WizardCancel);
                }
            });
        }
    }
    action
}
