//! Credential Services manager actions, Bitwarden settings persistence,
//! trash-reconciliation drains, and background service polling.

use super::*;

impl HostsApp {
    pub(super) fn save_bitwarden_settings(
        &mut self,
        update: impl FnOnce(&mut crate::storage::HostStore) -> Result<(), String>,
    ) -> bool {
        if let Err(error) = self.mutate_store(update) {
            self.set_status_format("storage_error", &[("error", &error)]);
            return false;
        }
        if let Err(error) = vault_hosts::cache::reset(VaultProvider::Bitwarden) {
            self.set_status_format("storage_error", &[("error", &error)]);
        }
        true
    }

    /// Saves Bitwarden settings and runs `after_save` inside the same
    /// `write_lock -> credentials.lock` section as `unlock_and_store`, so
    /// profile removal, replacement, and policy updates are mutually exclusive
    /// with concurrent unlock session persistence across processes.
    pub(super) fn save_bitwarden_settings_with_session<T>(
        &mut self,
        update: impl FnOnce(&mut crate::storage::HostStore) -> Result<(), String>,
        after_save: impl FnOnce(&crate::storage::HostStore) -> T,
    ) -> Option<T> {
        let outcome = self.mutate_store_with_credential_lock_and_after_save(update, after_save);
        match outcome {
            Ok(value) => {
                if let Err(error) = vault_hosts::cache::reset(VaultProvider::Bitwarden) {
                    self.set_status_format("storage_error", &[("error", &error)]);
                }
                Some(value)
            }
            Err(error) => {
                self.set_status_format("storage_error", &[("error", &error)]);
                None
            }
        }
    }

    fn manager_set_policy(&mut self, settings: &BitwardenSettings, policy: ReauthPolicy) {
        let policy = match policy {
            ReauthPolicy::Idle { minutes } => ReauthPolicy::Idle {
                minutes: minutes.clamp(1, MAX_REAUTH_IDLE_MINUTES),
            },
            other => other,
        };
        let Some(id) = settings.profile.as_ref().map(|profile| profile.id) else {
            return;
        };
        let conflict = self.catalog.text("host_changed").to_owned();
        let Some(Some(applied)) = self.save_bitwarden_settings_with_session(
            |store| {
                let profile = store
                    .bitwarden
                    .profile
                    .as_mut()
                    .filter(|profile| profile.id == id)
                    .ok_or(conflict)?;
                profile.policy = policy;
                Ok(())
            },
            |store| store.bitwarden.profile.as_ref().map(session::apply_policy),
        ) else {
            return;
        };
        let lock_and_refresh = |app: &mut Self, key: Option<SessionKey>, show_notice: bool| {
            if let Some(key) = key {
                lock_in_background(&app.store.bitwarden, key);
            }
            app.clear_gui_bitwarden_session(id, VaultState::Locked);
            if show_notice && let Some(manager) = app.credential_services.as_mut() {
                manager.message =
                    Some((false, app.catalog.text("bw_policy_locked_now").to_owned()));
            }
            if app
                .credential_services
                .as_ref()
                .is_some_and(|manager| manager.job.is_none() && manager.wizard.is_none())
            {
                app.manager_act(ManagerAction::RefreshStatus);
            }
        };
        match applied {
            Ok(Some(key)) => lock_and_refresh(self, Some(key), true),
            Ok(None) if policy == ReauthPolicy::PerCall => {
                let had_gui_session = self.vault_session_for(Some(id)).or_else(|| {
                    self.credential_services
                        .as_ref()
                        .and_then(|manager| manager.session.as_ref())
                        .filter(|(sid, _)| *sid == id)
                        .map(|(_, key)| copy_key(key))
                });
                let had_unlocked_indicator = self
                    .credential_services
                    .as_ref()
                    .and_then(|manager| manager.status.as_ref())
                    .is_some_and(|status| status.profile_id == id && status.unlocked);
                if let Some(key) = had_gui_session {
                    lock_and_refresh(self, Some(key), true);
                } else if had_unlocked_indicator {
                    lock_and_refresh(self, None, false);
                }
            }
            Ok(None) => {}
            Err(error) => {
                if let Some(manager) = self.credential_services.as_mut() {
                    manager.message = Some((true, error));
                }
            }
        }
    }

    fn manager_remove_setup(&mut self, expected_id: Uuid, expected_folder: Option<Uuid>) {
        let expected_place = Some((expected_id, expected_folder));
        let conflict = self.catalog.text("host_changed").to_owned();
        if self
            .save_bitwarden_settings_with_session(
                |store| {
                    let current_place = store
                        .bitwarden
                        .profile
                        .as_ref()
                        .map(|profile| (profile.id, profile.folder_id));
                    if current_place != expected_place {
                        return Err(conflict);
                    }
                    store.bitwarden.profile = None;
                    crate::vault_hosts::clear_provider_mirrors(store, VaultProvider::Bitwarden);
                    Ok(())
                },
                |_| {
                    session::remove_account(expected_id);
                },
            )
            .is_none()
        {
            return;
        }
        if self
            .pending_local_commit
            .as_ref()
            .is_some_and(|plan| plan.profile.vault_provider() == Some(VaultProvider::Bitwarden))
        {
            self.pending_local_commit = None;
        }
        if self.editor.as_ref().is_some_and(|editor| {
            !editor.draft && editor.profile.vault_provider() == Some(VaultProvider::Bitwarden)
        }) {
            self.editor = None;
            crate::ui::reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
        }
        self.vault_session = None;
        self.vault_state = None;
        self.vault_note = None;
        self.vault_problems.clear();
        self.vault_problems_dest = None;
        if let Some(manager) = self.credential_services.as_mut() {
            manager.status = None;
            manager.session = None;
            manager.items.clear();
            manager.items_destination = None;
            manager.fix_form = None;
            manager.pending_load_items = false;
            manager.problems.clear();
        }
    }

    fn manager_fix_item(&mut self, reporter: &Reporter, settings: BitwardenSettings) {
        let Some(manager) = self.credential_services.as_mut() else {
            return;
        };
        let Some(form) = manager.fix_form.take() else {
            return;
        };
        let listed_dest = manager.items_destination.clone();
        let target_id = settings.profile.as_ref().map(|p| p.id);
        let memory = manager
            .session
            .as_ref()
            .filter(|(id, _)| Some(*id) == target_id)
            .map(|(_, key)| copy_key(key));
        manager.job = Some(ManagerJob {
            profile_id: target_id,
            job: vault_job(reporter, settings, move |account| {
                let mut vault = unlocked(&account, memory)?;
                block_on(async {
                    let _gate = lock_bw_cli_gate().await?;
                    let expected_dest = crate::storage::VaultDestination::Bitwarden {
                        profile_id: account.id(),
                        folder_id: account.profile.folder_id,
                    };
                    if listed_dest.as_ref() != Some(&expected_dest) {
                        return Err(JobError::Preflight(
                            vault_hosts::VaultPreflightError::TargetChanged,
                        ));
                    }
                    let expected_rev = form
                        .expected_revision
                        .as_deref()
                        .filter(|rev| !rev.is_empty())
                        .ok_or(JobError::Conflict)?;
                    vault.sync().await?;
                    let item = vault.get_item(form.id).await?;
                    if item.is_deleted()
                        || item.summary().folder_id != form.expected_folder
                        || item.summary().folder_id != account.profile.folder_id
                    {
                        return Err(JobError::Conflict);
                    }
                    crate::vault_hosts::check_revision(
                        expected_rev,
                        item.summary().revision_date.as_deref(),
                    )?;
                    let username = form.username.trim().to_owned();
                    let name = form.name.trim().to_owned();
                    let patch = LoginPatch {
                        name: (!name.is_empty() && name != item.summary().name).then_some(name),
                        username: if username.is_empty() {
                            FieldEdit::Keep
                        } else {
                            FieldEdit::Set(username)
                        },
                        host_uri: Some(form.uri.trim().to_owned()).filter(|uri| !uri.is_empty()),
                        ..LoginPatch::default()
                    };
                    let json = item.apply_login_patch(&patch)?;
                    vault.require_verified_for_write().await?;
                    crate::vault_hosts::verify_vault_write_target(
                        &crate::vault_hosts::TransferTargetPin {
                            provider: VaultProvider::Bitwarden,
                            pinned_bw: Some((account.id(), account.profile.folder_id)),
                            pinned_op: None,
                        },
                    )?;
                    vault.edit_item(form.id, json).await?;
                    Ok::<(), JobError>(())
                })??;
                Ok(ManagerEvent::Saved(account.id(), vault.take_session()))
            }),
        });
    }

    fn manager_trash_item(
        &mut self,
        reporter: &Reporter,
        settings: BitwardenSettings,
        id: Uuid,
        restore: bool,
        expected_revision: Option<String>,
        expected_folder: Option<Uuid>,
    ) {
        enum TrashSnapshot {
            Mirrored(
                Box<transfer::ConfirmedLocalDelete>,
                std::sync::Arc<std::sync::Mutex<Option<transfer::DeletedVaultItem>>>,
            ),
            Unmirrored,
        }
        let trash_snapshot = if restore {
            TrashSnapshot::Unmirrored
        } else if let Some(host) = self
            .store
            .hosts
            .iter()
            .find(|host| host.id == id && host.vault_provider() == Some(VaultProvider::Bitwarden))
            .cloned()
        {
            if crate::ui::batch_has_external_dependents(&self.store.hosts, &HashSet::from([id])) {
                if let Some(manager) = self.credential_services.as_mut() {
                    manager.message = Some((true, self.catalog.text("chain_in_use").to_owned()));
                }
                return;
            }
            let secret_hash = match transfer::snapshot_local_secret_digest(&host) {
                Ok(digest) => digest,
                Err(error) => {
                    if let Some(manager) = self.credential_services.as_mut() {
                        manager.message = Some((
                            true,
                            self.catalog
                                .format("credential_error", &[("error", &error)]),
                        ));
                    }
                    return;
                }
            };
            let receipt = std::sync::Arc::new(std::sync::Mutex::new(None));
            self.pending_trashed_hosts
                .push(std::sync::Arc::clone(&receipt));
            TrashSnapshot::Mirrored(
                Box::new(transfer::ConfirmedLocalDelete { host, secret_hash }),
                receipt,
            )
        } else {
            TrashSnapshot::Unmirrored
        };
        let Some(manager) = self.credential_services.as_mut() else {
            return;
        };
        let listed_dest = manager.items_destination.clone();
        let target_id = settings.profile.as_ref().map(|p| p.id);
        let memory = manager
            .session
            .as_ref()
            .filter(|(id, _)| Some(*id) == target_id)
            .map(|(_, key)| copy_key(key));
        manager.job = Some(ManagerJob {
            profile_id: target_id,
            job: vault_job(reporter, settings, move |account| {
                let mut vault = unlocked(&account, memory)?;
                let trashed_host = block_on(async {
                    let _gate = lock_bw_cli_gate().await?;
                    let expected_dest = crate::storage::VaultDestination::Bitwarden {
                        profile_id: account.id(),
                        folder_id: account.profile.folder_id,
                    };
                    if listed_dest.as_ref() != Some(&expected_dest) {
                        return Err(JobError::Preflight(
                            vault_hosts::VaultPreflightError::TargetChanged,
                        ));
                    }
                    let expected_rev = expected_revision
                        .as_deref()
                        .filter(|rev| !rev.is_empty())
                        .ok_or(JobError::Conflict)?;
                    vault.sync().await?;
                    let current = vault.get_item(id).await?;
                    if current.is_deleted() != restore
                        || current.summary().folder_id != expected_folder
                        || current.summary().folder_id != account.profile.folder_id
                    {
                        return Err(JobError::Conflict);
                    }
                    crate::vault_hosts::check_revision(
                        expected_rev,
                        current.summary().revision_date.as_deref(),
                    )?;
                    vault.require_verified_for_write().await?;
                    let target_pin = crate::vault_hosts::TransferTargetPin {
                        provider: VaultProvider::Bitwarden,
                        pinned_bw: Some((account.id(), account.profile.folder_id)),
                        pinned_op: None,
                    };
                    if restore {
                        crate::vault_hosts::verify_vault_write_target(&target_pin)?;
                        vault.restore_item(id).await?;
                        Ok::<Option<transfer::DeletedVaultItem>, JobError>(None)
                    } else {
                        match trash_snapshot {
                            TrashSnapshot::Mirrored(confirmed, receipt) => {
                                let guard = crate::vault_hosts::DeleteLocalGuard {
                                    require_unadopted: false,
                                    check_dependents: true,
                                    confirmed_profile: Some(confirmed.host.clone()),
                                    confirmed_secret_digest: Some(confirmed.secret_hash),
                                };
                                let _hold = crate::vault_hosts::acquire_delete_local_guards(
                                    &target_pin,
                                    id,
                                    &guard,
                                )
                                .await?;
                                vault.delete_item(id).await?;
                                let deleted = transfer::DeletedVaultItem {
                                    host: confirmed.host,
                                    secret_hash: Some(confirmed.secret_hash),
                                };
                                *receipt
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                    Some(deleted.clone());
                                Ok(Some(deleted))
                            }
                            TrashSnapshot::Unmirrored => {
                                let guard = crate::vault_hosts::DeleteLocalGuard {
                                    require_unadopted: true,
                                    check_dependents: true,
                                    confirmed_profile: None,
                                    confirmed_secret_digest: None,
                                };
                                let hold = crate::vault_hosts::acquire_delete_local_guards(
                                    &target_pin,
                                    id,
                                    &guard,
                                )
                                .await?;
                                if matches!(hold, crate::vault_hosts::DeleteGuardHold::Adopted) {
                                    return Err(JobError::Preflight(
                                        vault_hosts::VaultPreflightError::HostChanged,
                                    ));
                                }
                                vault.delete_item(id).await?;
                                Ok(None)
                            }
                        }
                    }
                })??;
                let _ = trashed_host;
                Ok(ManagerEvent::Saved(account.id(), vault.take_session()))
            }),
        });
    }

    fn manager_wizard_finish(&mut self, settings: &BitwardenSettings) {
        let Some(mut wizard) = self
            .credential_services
            .as_mut()
            .and_then(|manager| manager.wizard.take())
        else {
            return;
        };
        if wizard.locked_attempt.is_none() || wizard.session.is_none() {
            wizard.error = Some(self.catalog.text("transfer_target_changed").to_owned());
            if let Some(manager) = self.credential_services.as_mut() {
                manager.wizard = Some(wizard);
            }
            return;
        }
        let mut settings = wizard.draft_settings(settings);
        let folder = match wizard.folder {
            FolderChoice::Existing(id) => wizard
                .folders
                .iter()
                .find(|folder| folder.id == id)
                .cloned(),
            FolderChoice::Create => None,
        };
        if let Some(profile) = settings.profile.as_mut() {
            profile.folder_id = folder.as_ref().map(|folder| folder.id);
            profile.folder_name = folder.map(|folder| folder.name).unwrap_or_default();
            profile.policy = wizard.chosen_policy();
        }
        let previous_place = wizard.initial_place;
        let next_place = settings
            .profile
            .as_ref()
            .map(|profile| (profile.id, profile.folder_id));
        let previous = previous_place.map(|(id, _)| id);
        let next_profile_id = wizard.effective_profile_id();
        let changed_account = previous.filter(|id| *id != next_profile_id);
        let changed_place = previous_place.is_some() && previous_place != next_place;
        let conflict = self.catalog.text("host_changed").to_owned();
        let wizard_session = wizard.session.as_ref().map(copy_key);
        let Some(store_error) = self.save_bitwarden_settings_with_session(
            |store| {
                let current_place = store
                    .bitwarden
                    .profile
                    .as_ref()
                    .map(|profile| (profile.id, profile.folder_id));
                if current_place != previous_place {
                    return Err(conflict);
                }
                store.bitwarden.enabled = settings.enabled;
                store.bitwarden.cli_path = settings.cli_path;
                store.bitwarden.profile = settings.profile;
                if changed_place {
                    crate::vault_hosts::clear_provider_mirrors(store, VaultProvider::Bitwarden);
                }
                Ok(())
            },
            |store| {
                if let Some(id) = changed_account {
                    session::remove_account(id);
                }
                store
                    .bitwarden
                    .profile
                    .as_ref()
                    .zip(wizard_session.as_ref())
                    .and_then(|(profile, key)| session::store(profile, key).err())
            },
        ) else {
            if let Some(manager) = self.credential_services.as_mut() {
                manager.wizard = Some(wizard);
            }
            return;
        };
        let done = self
            .store
            .bitwarden
            .profile
            .as_ref()
            .map(|profile| SetupDone {
                service: HostGroup::Bitwarden,
                account: profile.email.clone(),
                place: profile.folder_name.clone(),
                store_error,
            });
        self.vault_session = self.store.bitwarden.profile.as_ref().and_then(|profile| {
            wizard
                .session
                .as_ref()
                .map(|key| (profile.id, copy_key(key)))
        });
        self.vault_state = Some(if self.vault_session.is_some() {
            VaultState::Unlocked
        } else {
            VaultState::Locked
        });
        self.set_status_key("bw_setup_done");
        self.credential_services = None;
        self.setup_done = done;
        self.refresh_vault_hosts();
    }

    fn manager_act_wizard(
        &mut self,
        reporter: &Reporter,
        settings: &BitwardenSettings,
        action: ManagerAction,
    ) {
        if matches!(action, ManagerAction::WizardFinish) {
            self.manager_wizard_finish(settings);
            return;
        }
        let Some(manager) = self.credential_services.as_mut() else {
            return;
        };
        match action {
            ManagerAction::WizardCancel => {
                if let Some(job) = &manager.job {
                    job.job.cancel();
                }
                manager.wizard = None;
            }
            ManagerAction::WizardLogin | ManagerAction::WizardRetryLogin => {
                let Some(wizard) = manager.wizard.as_mut() else {
                    return;
                };
                let prepare = matches!(action, ManagerAction::WizardLogin);
                let attempt = wizard.begin_login_attempt(!prepare);
                wizard.busy = true;
                wizard.error = None;
                wizard.offer_terminal = false;
                wizard.choose_method = false;
                wizard.code.clear();
                let method = wizard.use_method.then_some(wizard.method);
                let (answer_sender, mut answers) = tokio::sync::mpsc::unbounded_channel();
                let (prompt_sender, prompts) = mpsc::channel();
                wizard.login = Some(LoginLink {
                    prompts,
                    answers: answer_sender,
                    waiting: None,
                });
                let draft = wizard.draft_settings(settings);
                let draft_profile_id = draft.profile.as_ref().map(|p| p.id);
                let email = attempt.email.clone();
                let password = MasterPassword::new(wizard.master_password.to_string());
                let server = attempt.server.clone();
                let repaint = reporter.repaint.clone();
                manager.job = Some(ManagerJob {
                    profile_id: draft_profile_id,
                    job: vault_job(reporter, draft, move |account| {
                        let mut vault = account.vault(None);
                        block_on(async {
                            let _gate = lock_bw_cli_gate().await?;
                            if prepare {
                                let status = vault.status().await?;
                                if status.status != VaultStatus::Unauthenticated {
                                    if same_account(&status, &email, &server) {
                                        vault.unlock(&password).await?;
                                        return Ok::<_, JobError>(ManagerEvent::Wizard(
                                            WizardEvent::LoggedIn(
                                                attempt,
                                                vault.take_session().ok_or(VaultError::Locked)?,
                                            ),
                                        ));
                                    }
                                    vault.logout().await?;
                                }
                                vault.config_server(&server).await?;
                            }
                            let on_prompt = |prompt| {
                                if prompt_sender.send(prompt).is_ok() {
                                    repaint.request_repaint();
                                }
                            };
                            let step = vault
                                .login(&email, &password, method, on_prompt, &mut answers)
                                .await?;
                            Ok(ManagerEvent::Wizard(match step {
                                LoginStep::LoggedIn => WizardEvent::LoggedIn(
                                    attempt,
                                    vault.take_session().ok_or(VaultError::Locked)?,
                                ),
                                other => WizardEvent::LoginStopped(other),
                            }))
                        })?
                    }),
                });
            }
            ManagerAction::WizardSubmitCode => {
                let Some(wizard) = manager.wizard.as_mut() else {
                    return;
                };
                let code = Zeroizing::new(wizard.code.trim().to_owned());
                wizard.code.clear();
                if let Some(link) = wizard.login.as_mut()
                    && link.waiting.is_some()
                    && !code.is_empty()
                    && link.answers.send(code).is_ok()
                {
                    link.waiting = None;
                    wizard.busy = true;
                    wizard.error = None;
                }
            }
            ManagerAction::WizardStopLogin => {
                if let Some(wizard) = manager.wizard.as_mut() {
                    wizard.login = None;
                    wizard.busy = true;
                }
            }
            ManagerAction::WizardFolders => {
                let Some(wizard) = manager.wizard.as_mut() else {
                    return;
                };
                let (Some(attempt), Some(session)) = (
                    wizard.locked_attempt.clone(),
                    wizard.session.as_ref().map(copy_key),
                ) else {
                    return;
                };
                wizard.busy = true;
                wizard.error = None;
                let draft = wizard.draft_settings(settings);
                let draft_profile_id = draft.profile.as_ref().map(|p| p.id);
                manager.job = Some(ManagerJob {
                    profile_id: draft_profile_id,
                    job: vault_job(reporter, draft, move |account| {
                        let mut vault = account.vault(Some(session));
                        let (folders, items) = block_on(async {
                            let _gate = lock_bw_cli_gate().await?;
                            vault.sync().await?;
                            session::mark_synced(account.id()).map_err(JobError::Other)?;
                            let folders = vault.list_folders().await?;
                            let items = vault.list_items(None).await?;
                            Ok::<_, JobError>((folders, items))
                        })??;
                        let mut counts: BTreeMap<Uuid, usize> = BTreeMap::new();
                        for item in items.iter().filter(|item| {
                            item.kind == ItemKind::Login && item.deleted_date.is_none()
                        }) {
                            if let Some(folder) = item.folder_id {
                                *counts.entry(folder).or_default() += 1;
                            }
                        }
                        Ok(ManagerEvent::Wizard(WizardEvent::Folders(
                            attempt, folders, counts,
                        )))
                    }),
                });
            }
            ManagerAction::WizardTerminalLogin => {
                let Some(wizard) = manager.wizard.as_mut() else {
                    return;
                };
                let attempt = wizard.begin_login_attempt(wizard.step != WizardStep::Login);
                wizard.busy = true;
                wizard.error = None;
                let draft = wizard.draft_settings(settings);
                let draft_profile_id = draft.profile.as_ref().map(|p| p.id);
                let password = MasterPassword::new(wizard.master_password.to_string());
                manager.job = Some(ManagerJob {
                    profile_id: draft_profile_id,
                    job: vault_job(reporter, draft, move |account| {
                        let mut vault = account.vault(None);
                        let status = block_on(async {
                            let _gate = lock_bw_cli_gate().await?;
                            let status = vault.status().await?;
                            if status.status == VaultStatus::Unauthenticated {
                                return Ok::<Option<SessionKey>, JobError>(None);
                            }
                            if !same_account(&status, &attempt.email, &attempt.server) {
                                return Err(JobError::Preflight(
                                    vault_hosts::VaultPreflightError::TargetChanged,
                                ));
                            }
                            vault.unlock(&password).await?;
                            Ok(Some(vault.take_session().ok_or(VaultError::Locked)?))
                        })??;
                        match status {
                            None => Ok(ManagerEvent::Wizard(WizardEvent::StillSignedOut)),
                            Some(session) => Ok(ManagerEvent::Wizard(WizardEvent::LoggedIn(
                                attempt, session,
                            ))),
                        }
                    }),
                });
            }
            ManagerAction::WizardFolderNext => {
                let Some(wizard) = manager.wizard.as_mut() else {
                    return;
                };
                let (Some(attempt), Some(session)) = (
                    wizard.locked_attempt.clone(),
                    wizard.session.as_ref().map(copy_key),
                ) else {
                    return;
                };
                wizard.busy = true;
                wizard.error = None;
                let draft = wizard.draft_settings(settings);
                let draft_profile_id = draft.profile.as_ref().map(|p| p.id);
                let choice = wizard.folder;
                let name = wizard.new_folder.trim().to_owned();
                let existing = match choice {
                    FolderChoice::Existing(id) => wizard
                        .folders
                        .iter()
                        .find(|folder| folder.id == id)
                        .cloned(),
                    FolderChoice::Create => None,
                };
                manager.job = Some(ManagerJob {
                    profile_id: draft_profile_id,
                    job: vault_job(reporter, draft, move |account| {
                        let mut vault = account.vault(Some(session));
                        let folder = match existing {
                            Some(folder) => folder,
                            None => block_on(async {
                                let _gate = lock_bw_cli_gate().await?;
                                vault.create_folder(&name).await.map_err(JobError::from)
                            })??,
                        };
                        let session = vault.take_session().ok_or(VaultError::Locked)?;
                        Ok(ManagerEvent::Wizard(WizardEvent::FolderReady(
                            attempt, folder, session,
                        )))
                    }),
                });
            }
            _ => {}
        }
    }

    pub(super) fn manager_act(&mut self, action: ManagerAction) {
        let settings = self.store.bitwarden.clone();
        let reporter = self.reporter();
        let max_age = settings.sync_max_age_seconds;
        let Some(manager) = self.credential_services.as_mut() else {
            return;
        };
        match action {
            ManagerAction::Close => {
                self.vault_cache_draft = [None; 2];
                self.credential_services = None;
                self.onepassword.close();
            }
            ManagerAction::OpenBitwarden => {
                manager.view = ManagerView::Bitwarden;
                manager.tab = ManagerTab::Account;
                manager.pending_load_items = false;
                manager.message = None;
            }
            ManagerAction::BackToServices => {
                manager.view = ManagerView::Services;
                manager.pending_load_items = false;
                manager.message = None;
            }
            ManagerAction::NewHost => {
                self.vault_cache_draft = [None; 2];
                self.credential_services = None;
                self.switch_editor(EditorSwitch::New(HostGroup::Bitwarden));
            }
            ManagerAction::SaveSettings => {
                let max_age = manager.sync_max_age;
                self.save_bitwarden_settings(|store| {
                    store.bitwarden.sync_max_age_seconds = max_age;
                    Ok(())
                });
            }
            ManagerAction::SetPolicy(policy) => self.manager_set_policy(&settings, policy),
            ManagerAction::RefreshStatus => {
                let target_id = settings.profile.as_ref().map(|p| p.id);
                let memory = manager
                    .session
                    .as_ref()
                    .filter(|(id, _)| Some(*id) == target_id)
                    .map(|(_, key)| copy_key(key));
                manager.job = Some(ManagerJob {
                    profile_id: target_id,
                    job: vault_job(&reporter, settings, move |account| {
                        let unlocked = memory.is_some() || session::peek(&account.profile)?;
                        let mut vault = account.vault(memory);
                        let (version, report) = block_on(async {
                            let _gate = lock_bw_cli_gate().await?;
                            let version = vault.version().await.ok();
                            let report = vault.status().await.ok();
                            Ok::<_, JobError>((version, report))
                        })??;
                        let profile_id = account.id();
                        Ok(ManagerEvent::Status(
                            profile_id,
                            ManagerStatus {
                                profile_id,
                                report,
                                unlocked,
                                version,
                            },
                        ))
                    }),
                });
            }
            ManagerAction::Unlock => {
                let target_id = settings.profile.as_ref().map(|p| p.id);
                let password = MasterPassword::new(std::mem::take(&mut *manager.master_password));
                manager.job = Some(ManagerJob {
                    profile_id: target_id,
                    job: vault_job(&reporter, settings, move |account| {
                        let mut vault = unlock_and_store(&account, &password, None)?;
                        Ok(ManagerEvent::Saved(account.id(), vault.take_session()))
                    }),
                });
            }
            ManagerAction::Lock => {
                let target_id = settings.profile.as_ref().map(|p| p.id);
                let memory = manager
                    .session
                    .take()
                    .filter(|(id, _)| Some(*id) == target_id)
                    .map(|(_, key)| key);
                manager.pending_load_items = false;
                if let Some(status) = manager
                    .status
                    .as_mut()
                    .filter(|status| Some(status.profile_id) == target_id)
                {
                    status.unlocked = false;
                }
                self.vault_session = None;
                self.vault_state = Some(VaultState::Locked);
                manager.job = Some(ManagerJob {
                    profile_id: target_id,
                    job: vault_job(&reporter, settings, move |account| {
                        if let Ok(mut vault) = unlocked(&account, memory) {
                            block_on(async {
                                let _gate = lock_bw_cli_gate().await?;
                                vault.lock().await;
                                Ok::<(), JobError>(())
                            })??;
                        }
                        session::forget(account.id())?;
                        Ok(ManagerEvent::Locked(account.id()))
                    }),
                });
            }
            ManagerAction::Sync => {
                let target_id = settings.profile.as_ref().map(|p| p.id);
                let memory = manager
                    .session
                    .as_ref()
                    .filter(|(id, _)| Some(*id) == target_id)
                    .map(|(_, key)| copy_key(key));
                manager.job = Some(ManagerJob {
                    profile_id: target_id,
                    job: vault_job(&reporter, settings, move |account| {
                        let mut vault = unlocked(&account, memory)?;
                        block_on(async {
                            let _gate = lock_bw_cli_gate().await?;
                            vault.sync().await.map_err(JobError::from)
                        })??;
                        session::mark_synced(account.id())?;
                        Ok(ManagerEvent::Saved(account.id(), vault.take_session()))
                    }),
                });
            }
            ManagerAction::Logout(expected_id) => {
                if settings.profile.as_ref().map(|p| p.id) != Some(expected_id) {
                    manager.message = Some((true, self.catalog.text("host_changed").to_owned()));
                    return;
                }
                let memory = manager
                    .session
                    .take()
                    .filter(|(id, _)| *id == expected_id)
                    .map(|(_, key)| key);
                manager.items.clear();
                manager.items_destination = None;
                manager.fix_form = None;
                manager.pending_load_items = false;
                if let Some(status) = manager
                    .status
                    .as_mut()
                    .filter(|status| status.profile_id == expected_id)
                {
                    status.unlocked = false;
                }
                self.vault_session = None;
                self.vault_state = Some(VaultState::Locked);
                manager.job = Some(ManagerJob {
                    profile_id: Some(expected_id),
                    job: vault_job(&reporter, settings, move |account| {
                        if account.id() != expected_id {
                            return Err(JobError::Preflight(
                                vault_hosts::VaultPreflightError::HostChanged,
                            ));
                        }
                        let load_result = session::load(&account.profile);
                        let stored = load_result
                            .as_ref()
                            .ok()
                            .and_then(|key| key.as_ref().map(copy_key));
                        let mut vault = account.vault(memory.or(stored));
                        let logout_result = block_on(async {
                            let _gate = lock_bw_cli_gate().await?;
                            vault.logout().await.map_err(JobError::from)
                        })?;
                        let forget_result = session::forget(account.id());
                        crate::bitwarden::clear_cached_session_for(account.id());
                        logout_result?;
                        forget_result?;
                        load_result?;
                        Ok(ManagerEvent::LoggedOut(account.id()))
                    }),
                });
            }
            ManagerAction::RemoveSetup(expected_id, expected_folder) => {
                self.manager_remove_setup(expected_id, expected_folder);
            }
            ManagerAction::BrowseCli => {
                if let Some(id) = manager.wizard.as_ref().map(|wizard| wizard.id) {
                    self.start_file_picker(
                        || {
                            rfd::FileDialog::new()
                                .add_filter("bw", &["exe"])
                                .pick_file()
                        },
                        move |app, path| {
                            if let Some(wizard) = app
                                .credential_services
                                .as_mut()
                                .and_then(|manager| manager.wizard.as_mut())
                                .filter(|wizard| wizard.id == id && wizard.step == WizardStep::Cli)
                            {
                                wizard.cli_path = path.display().to_string();
                            }
                        },
                    );
                }
            }
            ManagerAction::StartWizard => {
                manager.wizard = Some(Wizard::new(&settings));
            }
            ManagerAction::LoadItems => {
                if manager.job.is_some() {
                    manager.pending_load_items = true;
                    return;
                }
                manager.pending_load_items = false;
                let target_id = settings.profile.as_ref().map(|p| p.id);
                let memory = manager
                    .session
                    .as_ref()
                    .filter(|(id, _)| Some(*id) == target_id)
                    .map(|(_, key)| copy_key(key));
                manager.job = Some(ManagerJob {
                    profile_id: target_id,
                    job: vault_job(&reporter, settings, move |account| {
                        let mut vault = unlocked(&account, memory)?;
                        let (reconciled, items) = block_on(crate::bitwarden::refresh_store(
                            &account, &mut vault, max_age,
                        ))??;
                        let dest = crate::storage::VaultDestination::Bitwarden {
                            profile_id: account.id(),
                            folder_id: account.profile.folder_id,
                        };
                        Ok(ManagerEvent::Items(
                            vault.take_session(),
                            items,
                            reconciled,
                            dest,
                        ))
                    }),
                });
            }
            ManagerAction::FixItem => self.manager_fix_item(&reporter, settings),
            ManagerAction::TrashItem {
                id,
                restore,
                expected_revision,
                expected_folder,
            } => self.manager_trash_item(
                &reporter,
                settings,
                id,
                restore,
                expected_revision,
                expected_folder,
            ),
            wizard_action => self.manager_act_wizard(&reporter, &settings, wizard_action),
        }
    }

    pub(super) fn drain_pending_trashed_hosts(&mut self) {
        let mut completed = Vec::new();
        self.pending_trashed_hosts.retain(|slot| {
            let mut guard = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(deleted) = guard.take() {
                completed.push(deleted);
                false
            } else {
                std::sync::Arc::strong_count(slot) > 1
            }
        });
        for deleted in completed {
            self.finish_vault_delete(deleted, VaultProvider::Bitwarden);
        }
    }

    pub(super) fn poll_credential_services(&mut self) {
        self.drain_pending_trashed_hosts();
        let catalog = self.catalog.clone();
        let polled = {
            let Some(manager) = self.credential_services.as_mut() else {
                return;
            };
            if let Some(wizard) = manager.wizard.as_mut()
                && let Some(link) = wizard.login.as_mut()
                && let Ok(prompt) = link.prompts.try_recv()
            {
                // bw waits at a code prompt; the code step takes the input.
                link.waiting = Some(prompt);
                wizard.step = WizardStep::Code;
                wizard.busy = false;
                wizard.error = None;
                wizard.code.clear();
            }
            let Some(result) = manager.job.as_ref().and_then(|running| running.job.poll()) else {
                return;
            };
            let job_profile_id = manager.job.take().and_then(|running| running.profile_id);
            let deferred_load_items = std::mem::take(&mut manager.pending_load_items);
            if let Some(wizard) = manager.wizard.as_mut() {
                wizard.busy = false;
                wizard.login = None;
            }
            (job_profile_id, deferred_load_items, result)
        };
        let (job_profile_id, deferred_load_items, result) = polled;
        // Drain again in case the TrashItem worker published its receipt right
        // before sending the Saved completion on the channel.
        self.drain_pending_trashed_hosts();
        let allow_deferred_load = matches!(
            &result,
            Ok(Ok(ManagerEvent::Status(..) | ManagerEvent::Saved(..)))
        );
        let live_store = match crate::storage::HostStore::load() {
            Ok(store) => store,
            Err(error) => {
                if !matches!(result, Ok(Ok(ManagerEvent::Wizard(_)))) {
                    if let Some(manager) = self.credential_services.as_mut() {
                        manager.message = Some((
                            true,
                            catalog.format("storage_error", &[("error", &error.to_string())]),
                        ));
                    }
                    return;
                }
                self.store.clone()
            }
        };
        let live_dest =
            crate::storage::VaultDestination::current_for(&live_store, VaultProvider::Bitwarden);
        let live_profile_id = live_store.bitwarden.profile.as_ref().map(|p| p.id);
        let mut follow_up = None;
        let mut hosts_changed = false;
        let mut session_copy: Option<(Uuid, SessionKey)> = None;
        let mut synced_problems_dest: Option<crate::storage::VaultDestination> = None;
        let Some(manager) = self.credential_services.as_mut() else {
            return;
        };
        match result {
            Ok(Ok(ManagerEvent::Status(profile_id, status))) => {
                if live_profile_id == Some(profile_id) {
                    if let Some(report) = &status.report {
                        self.vault_state = Some(if report.status == VaultStatus::Unauthenticated {
                            VaultState::SignedOut
                        } else if status.unlocked {
                            VaultState::Unlocked
                        } else {
                            VaultState::Locked
                        });
                    }
                    manager.status = Some(status);
                } else {
                    hosts_changed = true;
                }
            }
            Ok(Ok(ManagerEvent::Items(session, items, reconciled, destination))) => {
                let dest_profile_id = match &destination {
                    crate::storage::VaultDestination::Bitwarden { profile_id, .. } => {
                        Some(*profile_id)
                    }
                    crate::storage::VaultDestination::OnePassword { .. } => None,
                };
                if live_dest.as_ref() == Some(&destination)
                    && let Some(profile_id) = dest_profile_id
                {
                    if let Some(key) = session {
                        session_copy = Some((profile_id, copy_key(&key)));
                        manager.session = Some((profile_id, key));
                    }
                    if let Some(status) = manager
                        .status
                        .as_mut()
                        .filter(|status| status.profile_id == profile_id)
                    {
                        status.unlocked = true;
                    }
                    manager.items = items;
                    manager.items_destination = Some(destination.clone());
                    manager.problems = reconciled.problems.clone();
                    synced_problems_dest = Some(destination);
                } else {
                    manager.items.clear();
                    manager.items_destination = None;
                    manager.fix_form = None;
                    manager.problems.clear();
                    if live_profile_id != dest_profile_id {
                        manager.session = None;
                        manager.status = None;
                        self.vault_session = None;
                        self.vault_state = None;
                        self.vault_note = None;
                        self.vault_problems.clear();
                        self.vault_problems_dest = None;
                    }
                }
                hosts_changed = true;
            }
            Ok(Ok(ManagerEvent::Saved(profile_id, session))) => {
                if live_profile_id == Some(profile_id) {
                    if let Some(key) = session {
                        session_copy = Some((profile_id, copy_key(&key)));
                        manager.session = Some((profile_id, key));
                        if let Some(status) = manager
                            .status
                            .as_mut()
                            .filter(|status| status.profile_id == profile_id)
                        {
                            status.unlocked = true;
                        }
                    }
                    manager.message = Some((false, catalog.text("bw_done").to_owned()));
                    follow_up = Some(if manager.tab == ManagerTab::Items {
                        ManagerAction::LoadItems
                    } else {
                        ManagerAction::RefreshStatus
                    });
                } else {
                    manager.session = None;
                    manager.status = None;
                    hosts_changed = true;
                }
            }
            Ok(Ok(ManagerEvent::Locked(profile_id))) => {
                if live_profile_id == Some(profile_id) {
                    manager.session = None;
                    if let Some(status) = manager
                        .status
                        .as_mut()
                        .filter(|status| status.profile_id == profile_id)
                    {
                        status.unlocked = false;
                    }
                    manager.message = Some((false, catalog.text("bw_status_locked").to_owned()));
                    follow_up = Some(ManagerAction::RefreshStatus);
                } else {
                    hosts_changed = true;
                }
            }
            Ok(Ok(ManagerEvent::LoggedOut(profile_id))) => {
                if live_profile_id == Some(profile_id) {
                    manager.session = None;
                    if let Some(status) = manager
                        .status
                        .as_mut()
                        .filter(|status| status.profile_id == profile_id)
                    {
                        status.unlocked = false;
                        if let Some(report) = status.report.as_mut() {
                            report.status = VaultStatus::Unauthenticated;
                        }
                    }
                    self.vault_state = Some(VaultState::SignedOut);
                    manager.message =
                        Some((false, catalog.text("bw_status_signed_out").to_owned()));
                    follow_up = Some(ManagerAction::RefreshStatus);
                } else {
                    hosts_changed = true;
                }
            }
            Ok(Ok(ManagerEvent::Wizard(event))) => {
                if let Some(wizard) = manager.wizard.as_mut() {
                    match event {
                        WizardEvent::LoggedIn(attempt, session) => {
                            if wizard.matches_form_identity(&attempt) {
                                wizard.session = Some(session);
                                wizard.step = WizardStep::Folder;
                                follow_up = Some(ManagerAction::WizardFolders);
                            } else {
                                wizard.session = None;
                                wizard.error =
                                    Some(catalog.text("transfer_target_changed").to_owned());
                            }
                        }
                        WizardEvent::LoginStopped(LoginStep::MethodRequired) => {
                            wizard.step = WizardStep::Code;
                            wizard.choose_method = true;
                        }
                        WizardEvent::LoginStopped(LoginStep::UnexpectedPrompt) => {
                            wizard.step = WizardStep::Code;
                            wizard.offer_terminal = true;
                            wizard.error =
                                Some(catalog.text("wizard_unexpected_prompt").to_owned());
                        }
                        WizardEvent::LoginStopped(_) => wizard.step = WizardStep::Login,
                        WizardEvent::StillSignedOut => {
                            wizard.error = Some(catalog.text("wizard_still_signed_out").to_owned())
                        }
                        WizardEvent::Folders(attempt, folders, counts) => {
                            if wizard
                                .locked_attempt
                                .as_ref()
                                .is_some_and(|locked| locked.same_identity(&attempt))
                            {
                                let existing = folders
                                    .iter()
                                    .find(|folder| folder.name == wizard.new_folder.trim())
                                    .map(|folder| folder.id);
                                wizard.folder =
                                    existing.map_or(FolderChoice::Create, FolderChoice::Existing);
                                wizard.folders = folders;
                                wizard.folder_counts = counts;
                            } else {
                                wizard.session = None;
                                wizard.error =
                                    Some(catalog.text("transfer_target_changed").to_owned());
                            }
                        }
                        WizardEvent::FolderReady(attempt, folder, session) => {
                            if wizard
                                .locked_attempt
                                .as_ref()
                                .is_some_and(|locked| locked.same_identity(&attempt))
                            {
                                wizard.folders.retain(|known| known.id != folder.id);
                                wizard.folders.push(folder.clone());
                                wizard.folder = FolderChoice::Existing(folder.id);
                                wizard.session = Some(session);
                                wizard.step = WizardStep::Policy;
                            } else {
                                wizard.session = None;
                                wizard.error =
                                    Some(catalog.text("transfer_target_changed").to_owned());
                            }
                        }
                    }
                }
            }
            Ok(Err(error)) => {
                let text = word(&catalog, &error);
                if let Some(wizard) = manager.wizard.as_mut() {
                    // Failures the window can neither explain nor retry
                    // usefully leave the terminal hand-off as the way on.
                    wizard.offer_terminal = matches!(
                        error,
                        JobError::Vault(
                            VaultError::VerificationRequired
                                | VaultError::Cli { .. }
                                | VaultError::Run(_)
                                | VaultError::Output(_)
                        )
                    );
                    wizard.error = Some(text);
                } else if let Some(next_state) = error.bitwarden_auth_state() {
                    if job_profile_id.is_some() && job_profile_id == live_profile_id {
                        if let Some(profile_id) = live_profile_id {
                            let _ = session::forget(profile_id);
                            crate::bitwarden::clear_cached_session_for(profile_id);
                            if manager
                                .session
                                .as_ref()
                                .is_some_and(|(id, _)| *id == profile_id)
                            {
                                manager.session = None;
                            }
                            if let Some(status) = manager
                                .status
                                .as_mut()
                                .filter(|status| status.profile_id == profile_id)
                            {
                                status.unlocked = false;
                                if next_state == VaultState::SignedOut
                                    && let Some(report) = status.report.as_mut()
                                {
                                    report.status = VaultStatus::Unauthenticated;
                                }
                            }
                            if self
                                .vault_session
                                .as_ref()
                                .is_some_and(|(id, _)| *id == profile_id)
                            {
                                self.vault_session = None;
                            }
                        }
                        self.vault_state = Some(next_state);
                        if next_state == VaultState::Locked {
                            self.vault_note = Some(catalog.text("vault_section_locked").to_owned());
                        } else if next_state == VaultState::SignedOut {
                            self.vault_note = None;
                        }
                        follow_up = Some(ManagerAction::RefreshStatus);
                        manager.message = Some((true, text));
                    } else {
                        // Stale auth failure from a replaced or removed profile:
                        // never retire the replacement account's session or status.
                        hosts_changed = true;
                    }
                } else {
                    manager.message = Some((true, text));
                }
            }
            Err(error) => {
                if let Some(wizard) = manager.wizard.as_mut() {
                    wizard.error = Some(error);
                } else {
                    manager.message = Some((true, error));
                }
            }
        }
        if follow_up.is_none()
            && deferred_load_items
            && allow_deferred_load
            && manager.tab == ManagerTab::Items
            && manager.wizard.is_none()
            && live_store.bitwarden.available()
        {
            follow_up = Some(ManagerAction::LoadItems);
        }
        if let Some((profile_id, key)) = session_copy {
            self.vault_session = Some((profile_id, key));
            self.vault_state = Some(VaultState::Unlocked);
            if !hosts_changed && !matches!(follow_up, Some(ManagerAction::LoadItems)) {
                self.refresh_vault_hosts_quietly();
            }
        }
        if hosts_changed {
            if let Err(error) = self.refresh_hosts() {
                self.set_status_format("storage_error", &[("error", &error)]);
            }
            if let Some(dest) = synced_problems_dest
                && crate::storage::VaultDestination::current_for(
                    &self.store,
                    VaultProvider::Bitwarden,
                )
                .as_ref()
                    == Some(&dest)
                && let Some(manager) = self.credential_services.as_ref()
            {
                self.vault_problems = manager.problems.clone();
                self.vault_problems_dest = Some(dest);
            }
        }
        if let Some(action) = follow_up {
            self.manager_act(action);
        }
    }
}
