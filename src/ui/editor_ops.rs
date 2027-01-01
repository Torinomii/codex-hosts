//! Host editor save planning, local/vault commit orchestration, tag saves,
//! and persistence-confirmation flows.

use super::*;

impl HostsApp {
    /// Validates the form and works out what a save writes, without writing.
    pub(super) fn plan_editor_save(&mut self) -> Result<SavePlan, String> {
        let requested = self
            .editor
            .as_ref()
            .map(|editor| (editor.profile.id, editor.draft));
        let captured_destination = self.editor.as_ref().and_then(|editor| {
            editor.vault_destination.clone().or_else(|| {
                editor.profile.vault_provider().and_then(|provider| {
                    crate::storage::VaultDestination::current_for(&self.store, provider)
                })
            })
        });
        // Preserve the open editor across reload so a concurrently deleted host
        // aborts with `host_changed` and retains the user's draft instead of
        // silently switching Save to another host.
        self.refresh_hosts_preserving_editor()?;
        let Some((requested_id, is_draft)) = requested else {
            return Err("NO_EDITOR".to_owned());
        };
        if self.editor.as_ref().map(|editor| editor.profile.id) != Some(requested_id) {
            return Err(self.catalog.text("host_changed").to_owned());
        }
        if let Some(dest) = captured_destination.as_ref() {
            if !self.store.provider_enabled(dest.provider()) {
                let key = match dest.provider() {
                    VaultProvider::Bitwarden => "bw_err_disabled",
                    VaultProvider::OnePassword => "op_err_disabled",
                };
                return Err(self.catalog.text(key).to_owned());
            }
            if !dest.matches_location(&self.store) {
                return Err(self.catalog.text("transfer_target_changed").to_owned());
            }
        }
        if !is_draft
            && (!self
                .store
                .served_hosts()
                .any(|host| host.id == requested_id)
                || self
                    .editor
                    .as_ref()
                    .is_some_and(|editor| !editor.matches_stored_original(&self.store)))
        {
            self.reload_clean_stale_editor(requested_id, false);
            return Err(self.catalog.text("host_changed").to_owned());
        }
        let saving = Self::vault_key(self.editor_group(), |texts| texts.saving);
        let editor = self.editor.as_mut().ok_or_else(|| "NO_EDITOR".to_owned())?;
        if editor.saving {
            return Err(self.catalog.text(saving).to_owned());
        }
        let missing = editor.missing_required_fields();
        if !missing.is_empty() {
            editor.show_required = true;
            editor.focus_first_missing = true;
            return Err(self.catalog.format(
                "validation_required_count",
                &[("count", &missing.len().to_string())],
            ));
        }
        editor.show_required = false;
        let editor = self.editor.as_ref().ok_or_else(|| "NO_EDITOR".to_owned())?;
        if let Some(issue) = editor.profile.validation_issue() {
            return Err(self.catalog.text(issue.translation_key()).to_owned());
        }
        if self.store.hosts.iter().any(|host| {
            host.id != editor.profile.id
                && host.alias.eq_ignore_ascii_case(editor.profile.alias.trim())
        }) {
            return Err(self.catalog.text("validation_alias").to_owned());
        }

        if editor.password_value_missing() {
            if let Some(error) = editor.password_read_error.as_deref() {
                return Err(self.catalog.format("credential_error", &[("error", error)]));
            }
            return Err(self.catalog.text("password_required").to_owned());
        }

        let invalidate_test_state = editor.test_result_is_stale();
        let store_password = editor.should_store_password();
        let store_key_passphrase = editor.should_store_key_passphrase();
        let clear_login_password = editor.should_clear_login_password();
        let mut profile = editor.profile.clone();
        let old_password_kind = credentials::login_password_kind(&editor.original);
        // Never reuse a host-wide slot for a new login identity, even when
        // switching to key/Agent auth without saving a password yet.
        if !editor.is_vault_host()
            && (editor.login_user_changed()
                || (store_password && profile.login_password_id.is_none()))
        {
            profile.login_password_id = Some(Uuid::new_v4());
        }
        let password_kind = credentials::login_password_kind(&profile);
        let credential_update = if store_password {
            Some((
                password_kind,
                match editor.password_mode {
                    PasswordMode::Password => editor.password.clone(),
                    PasswordMode::NoPassword => Zeroizing::new(String::new()),
                },
            ))
        } else if store_key_passphrase {
            Some((CredentialKind::KeyPassphrase, editor.key_passphrase.clone()))
        } else {
            None
        };
        let (sudo_settings, mut sudo_updates) = editor
            .sudo_changes()
            .map_err(|key| self.catalog.text(key).to_owned())?;
        if clear_login_password || (!editor.is_vault_host() && password_kind != old_password_kind) {
            sudo_updates.push((old_password_kind, None));
        }
        profile.advanced.sudo = sudo_settings;
        profile.tags = normalize_tags(
            profile
                .tags
                .iter()
                .chain(std::iter::once(&editor.tag_input)),
        );
        profile.alias = profile.alias.trim().to_owned();
        profile.address = profile.address.trim().to_owned();
        profile.username = profile.username.trim().to_owned();
        profile.private_key_path = profile.private_key_path.trim().to_owned();
        profile.agent_key_fingerprint = profile.agent_key_fingerprint.trim().to_owned();
        if let Some(sudo) = &mut profile.advanced.sudo {
            for credential in &mut sudo.credentials {
                credential.username = credential.username.trim().to_owned();
            }
            if profile.protocol == Protocol::Telnet {
                sudo.enabled = false;
            }
            if *sudo == crate::model::SudoSettings::default() {
                profile.advanced.sudo = None;
            }
        }
        if let Some(su) = &mut profile.advanced.su {
            if profile.protocol == Protocol::Telnet {
                su.enabled = false;
            }
            if *su == crate::model::SuSettings::default() {
                profile.advanced.su = None;
            }
        }
        let endpoint_changed = profile.address.trim() != editor.original.address.trim()
            || profile.port != editor.original.port
            || profile.protocol != editor.original.protocol;
        if invalidate_test_state {
            profile.verified = false;
        }
        if endpoint_changed && profile.host_fingerprint == editor.original.host_fingerprint {
            profile.host_fingerprint = None;
            profile.host_key_algorithm = None;
            profile.host_key_first_seen_unix = None;
            profile.host_key_last_verified_unix = None;
        }
        if profile.protocol == Protocol::Telnet {
            profile.auth_persistence = profile.effective_auth_persistence();
            profile.jump_host = None;
            profile.host_fingerprint = None;
            profile.host_key_algorithm = None;
            profile.host_key_first_seen_unix = None;
            profile.host_key_last_verified_unix = None;
        }
        profile.advanced.allow_empty_vault_password = editor.is_vault_host()
            && editor.needs_password()
            && editor.password_mode == PasswordMode::NoPassword;
        // Validate that saving this host (e.g. switching an SSH jump host to
        // Telnet or extending an upstream chain) never breaks dependent chains.
        let mut proposed_hosts = self.store.hosts.clone();
        if let Some(existing) = proposed_hosts.iter_mut().find(|host| host.id == profile.id) {
            existing.clone_from(&profile);
        } else {
            proposed_hosts.push(profile.clone());
        }
        if let Err(key) = transfer::validate_affected_ssh_chains(&proposed_hosts, profile.id) {
            return Err(self.catalog.text(key).to_owned());
        }
        let original_secret_digest = if !editor.draft && editor.is_vault_host() {
            Some(
                transfer::snapshot_local_secret_digest(&editor.original).map_err(|error| {
                    self.catalog
                        .format("credential_error", &[("error", &error)])
                })?,
            )
        } else {
            None
        };
        Ok(SavePlan {
            original: editor.original.clone(),
            id: editor.profile.id,
            profile,
            credential_update,
            sudo_updates,
            store_password,
            store_key_passphrase,
            clear_login_password,
            invalidate_test_state,
            is_new: editor.draft,
            applied_pre_write_floor: crate::storage::VaultSecurityFloor::default(),
            pending_floor_token: None,
            vault_destination: captured_destination,
            original_secret_digest,
            editor_snapshot: None,
            then_test: false,
            then_test_all: false,
        })
    }

    /// Saves the form. A vault-backed host is written to its Bitwarden item
    /// first, on a worker; `Ok(false)` means that write is still running and
    /// the store is updated when it finishes.
    pub(super) fn persist_editor(&mut self) -> Result<bool, String> {
        if let Some(pending) = self.pending_local_commit.take() {
            let matches_editor = self.editor.as_ref().is_some_and(|editor| {
                editor.profile.id == pending.id || editor.profile.id == pending.profile.id
            });
            if matches_editor {
                let subsequent_snapshot = self
                    .editor
                    .as_ref()
                    .and_then(|editor| {
                        pending
                            .editor_snapshot
                            .as_ref()
                            .filter(|snap| **snap != PendingEditorSnapshot::capture(editor))
                    })
                    .cloned();
                let group = services::HostGroup::of_provider(pending.profile.vault_provider());
                let saved_alias = pending.profile.alias.clone();
                match self.commit_editor_save_inner(&pending, subsequent_snapshot.as_ref()) {
                    Ok(()) => {
                        if subsequent_snapshot.is_none() {
                            self.set_vault_status(group, |texts| texts.saved);
                            if self.launch.codex_edit {
                                match self.write_callback("saved", Some(&saved_alias)) {
                                    Ok(()) => self
                                        .repaint_context
                                        .send_viewport_cmd(egui::ViewportCommand::Close),
                                    Err(error) => self
                                        .set_status_format("callback_error", &[("error", &error)]),
                                }
                            }
                            return Ok(true);
                        }
                        // Subsequent edits were preserved and rebased onto the
                        // committed host; continue straight into planning and
                        // saving those newer edits instead of silently dropping them.
                    }
                    Err(error) => {
                        self.pending_local_commit = Some(pending);
                        return Err(self
                            .catalog
                            .format("status_vault_saved_local_failed", &[("error", &error)]));
                    }
                }
            }
        }
        let plan = self.plan_editor_save()?;
        let vault_host = self.editor.as_ref().is_some_and(HostEditor::is_vault_host);
        if vault_host {
            if self.vault_job_running() {
                return Err(self.catalog.text("busy").to_owned());
            }
            let editor = self.editor.as_mut().ok_or_else(|| "NO_EDITOR".to_owned())?;
            editor.saving = true;
            let write = editor.vault_write();
            let destination = plan.vault_destination.clone();
            self.pending_vault_save = Some(plan);
            if !self.start_vault_task(VaultTask::Save(write, destination)) {
                return Err(self.status.text.clone());
            }
            return Ok(false);
        }
        self.commit_editor_save(&plan)?;
        Ok(true)
    }

    /// Writes the planned save into the store and Credential Manager. Borrows
    /// `plan` so completed remote vault writes can retain it and retry local
    /// commit on failure without duplicating the remote item.
    pub(super) fn commit_editor_save(&mut self, plan: &SavePlan) -> Result<(), String> {
        self.commit_editor_save_inner(plan, None)
    }

    fn apply_plan_to_store(
        &self,
        plan: &SavePlan,
        updated_store: &mut HostStore,
        profile: &mut HostProfile,
    ) -> Result<(), String> {
        let vault_save = plan.profile.is_vault_host();
        let old_rev = (!plan.is_new)
            .then(|| {
                plan.original
                    .vault()
                    .map(|vault| vault.revision_date.clone())
            })
            .flatten();
        if plan.is_new {
            if let Some(existing) = updated_store
                .hosts
                .iter_mut()
                .find(|host| host.id == profile.id)
            {
                if vault_save
                    && vault_ref_matches_returned(existing.vault.as_ref(), profile.vault.as_ref())
                    && existing_matches_created_mirror(existing, profile)
                {
                    let mut empty_vault = HostProfile::new(existing.alias.clone());
                    empty_vault.vault = existing.vault.clone();
                    empty_vault.login_password_id = None;
                    match (
                        credentials::host_secret_digest(&empty_vault),
                        credentials::host_secret_digest(existing),
                    ) {
                        (Ok(expected), Ok(actual)) if actual == expected => {}
                        (Ok(_), Ok(_)) => {
                            return Err(self.catalog.text("host_changed").to_owned());
                        }
                        (Err(error), _) | (_, Err(error)) => {
                            return Err(self
                                .catalog
                                .format("credential_error", &[("error", &error.to_string())]));
                        }
                    }
                    // A concurrent refresh already mirrored the created item:
                    // merge the user's local settings while respecting any
                    // stricter persisted floor.
                    profile.advanced.port_forwards = existing.advanced.port_forwards.clone();
                    profile.advanced.codex_hidden |= existing.advanced.codex_hidden;
                    profile.advanced.require_call_approval |=
                        existing.advanced.require_call_approval;
                    if !plan.invalidate_test_state {
                        profile.sync_all_verification(existing);
                    }
                    existing.clone_from(profile);
                } else {
                    return Err(self.catalog.text("host_changed").to_owned());
                }
            } else {
                updated_store.hosts.push(profile.clone());
            }
        } else {
            let stored = updated_store
                .hosts
                .iter_mut()
                .find(|host| host.id == plan.id)
                .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?;
            // Port-forward presets are edited from the Port forwarding window,
            // not the Host Editor, so keep whatever presets are currently saved.
            profile.advanced.port_forwards = stored.advanced.port_forwards.clone();
            if vault_save {
                let matches_original = {
                    let mut latest_original = plan.original.clone();
                    latest_original.advanced.port_forwards = stored.advanced.port_forwards.clone();
                    latest_original.advanced.codex_hidden |=
                        plan.applied_pre_write_floor.codex_hidden;
                    latest_original.advanced.require_call_approval |=
                        plan.applied_pre_write_floor.require_call_approval;
                    latest_original.matches_substantive(stored)
                };
                let endpoint_changed = plan.original.address.trim() != profile.address
                    || plan.original.port != profile.port
                    || plan.original.protocol != profile.protocol;
                let matches_mirrored_edit = !matches_original
                    && stored_matches_mirrored_edit(
                        stored,
                        &plan.original,
                        profile,
                        plan.applied_pre_write_floor,
                        endpoint_changed,
                    );
                if !matches_original && !matches_mirrored_edit {
                    return Err(self.catalog.text("host_changed").to_owned());
                }
                if let Some(expected_digest) = plan.original_secret_digest {
                    let live_digest = credentials::host_secret_digest(stored).map_err(|error| {
                        self.catalog
                            .format("credential_error", &[("error", &error.to_string())])
                    })?;
                    if live_digest != expected_digest {
                        return Err(self.catalog.text("host_changed").to_owned());
                    }
                }
                if endpoint_changed && profile.host_fingerprint == plan.original.host_fingerprint {
                    profile.host_fingerprint = None;
                    profile.host_key_algorithm = None;
                    profile.host_key_first_seen_unix = None;
                    profile.host_key_last_verified_unix = None;
                }
                if !(plan.invalidate_test_state || matches_mirrored_edit && endpoint_changed) {
                    profile.sync_all_verification(stored);
                }
            }
            stored.clone_from(profile);
        }
        if let Err(key) = transfer::validate_affected_ssh_chains(&updated_store.hosts, profile.id) {
            return Err(self.catalog.text(key).to_owned());
        }
        if vault_save {
            let new_rev = profile.vault().map(|vault| vault.revision_date.as_str());
            crate::vault_hosts::commit_vault_security_floors(
                updated_store,
                profile.id,
                plan.pending_floor_token,
                old_rev.as_deref(),
                new_rev,
                !plan.is_new,
            )
            .map_err(|_| self.catalog.text("host_changed").to_owned())?;
        } else {
            updated_store.vault_security_floors.remove(&profile.id);
        }
        // Retire pending credential cleanup entries for slots written or
        // adopted by this editor save so future retries never touch them.
        if let Some((kind, _)) = &plan.credential_update {
            credentials::retire_pending_cleanup_slot(
                &mut updated_store.pending_credential_cleanups,
                profile.id,
                *kind,
            );
        }
        for (kind, secret) in &plan.sudo_updates {
            if secret.is_some() {
                credentials::retire_pending_cleanup_slot(
                    &mut updated_store.pending_credential_cleanups,
                    profile.id,
                    *kind,
                );
            }
        }
        if plan.is_new && vault_save {
            credentials::retire_pending_cleanup_slot(
                &mut updated_store.pending_credential_cleanups,
                profile.id,
                CredentialKind::Password,
            );
            credentials::retire_pending_cleanup_slot(
                &mut updated_store.pending_credential_cleanups,
                profile.id,
                CredentialKind::KeyPassphrase,
            );
        }
        Ok(())
    }

    fn persist_store_and_credentials(
        &self,
        plan: &SavePlan,
        baseline: &HostStore,
        updated_store: &mut HostStore,
        id: Uuid,
    ) -> Result<(), String> {
        if !plan.sudo_updates.is_empty() {
            let mut combined_updates: Vec<credentials::CredentialUpdate> = plan
                .sudo_updates
                .iter()
                .map(|(kind, secret)| (*kind, secret.clone()))
                .collect();
            if let Some((kind, secret)) = &plan.credential_update {
                combined_updates.push((*kind, Some(secret.clone())));
            }
            credentials::save_transaction(id, &combined_updates, || {
                updated_store.save().map_err(|error| error.to_string())
            })
            .map_err(|error| {
                self.catalog
                    .format("credential_error", &[("error", &error)])
            })
        } else if let Some((kind, secret)) = plan.credential_update.as_ref() {
            match credentials::snapshot_kind(id, *kind) {
                Ok(snapshot) => {
                    if let Err(error) = credentials::store(id, *kind, secret.as_str()) {
                        return Err(self
                            .catalog
                            .format("credential_error", &[("error", &error.to_string())]));
                    }
                    if let Err(error) = updated_store.save() {
                        let rollback = credentials::restore_kind(id, *kind, snapshot.as_ref())
                            .err()
                            .map(|error| error.to_string());
                        let primary = self
                            .catalog
                            .format("storage_error", &[("error", &error.to_string())]);
                        return Err(with_rollback_error(&self.catalog, primary, rollback));
                    }
                    Ok(())
                }
                Err(_) => {
                    if let Err(error) = updated_store.save() {
                        return Err(self
                            .catalog
                            .format("storage_error", &[("error", &error.to_string())]));
                    }
                    if let Err(error) = credentials::store(id, *kind, secret.as_str()) {
                        let rollback = baseline
                            .save_recovery_baseline_after(updated_store)
                            .err()
                            .map(|error| format!("host metadata: {error}"));
                        let primary = self
                            .catalog
                            .format("credential_error", &[("error", &error.to_string())]);
                        return Err(with_rollback_error(&self.catalog, primary, rollback));
                    }
                    Ok(())
                }
            }
        } else {
            updated_store.save().map_err(|error| {
                self.catalog
                    .format("storage_error", &[("error", &error.to_string())])
            })
        }
    }

    fn rebase_editor_after_save(
        editor: &mut HostEditor,
        store: &HostStore,
        committed: &HostProfile,
        plan: &SavePlan,
        snap: &PendingEditorSnapshot,
    ) {
        let current_snap = PendingEditorSnapshot::capture(editor);
        editor.original = committed.clone();
        editor.profile.id = committed.id;
        editor.profile.vault = committed.vault.clone();
        editor.profile.login_password_id = committed.login_password_id;
        editor.profile.sync_all_verification(committed);
        editor.profile.advanced.port_forwards = committed.advanced.port_forwards.clone();
        editor.first_save = false;
        editor.network_device_forced_session = false;
        editor.confirmed_persistence = None;
        editor.draft = false;
        editor.saving = false;
        editor.tags_saving = false;
        editor.tags_saving_requested = None;
        editor.tags_saving_delta = None;
        editor.vault_destination = committed
            .vault_provider()
            .and_then(|provider| crate::storage::VaultDestination::current_for(store, provider));
        if editor.profile.description == snap.profile.description {
            editor.profile.description = committed.description.clone();
        }
        if current_snap.tag_input == snap.tag_input {
            if editor.profile.tags == snap.profile.tags {
                editor.profile.tags = committed.tags.clone();
            }
            editor.tag_input.clear();
        }
        if plan.store_password || editor.is_vault_host() {
            editor.saved_password_mode = Some(snap.password_mode);
            editor.password_read_error = None;
            if current_snap.password_digest == snap.password_digest {
                editor.password.clear();
            }
        }
        if plan.clear_login_password {
            editor.saved_password_mode = None;
            editor.password_read_error = None;
            if current_snap.password_digest == snap.password_digest {
                editor.password.clear();
            }
        }
        if plan.store_key_passphrase {
            editor.has_key_passphrase = true;
            editor.key_passphrase_read_error = None;
            if current_snap.key_passphrase_digest == snap.key_passphrase_digest {
                editor.key_passphrase.clear();
            }
        }
        // Rebase unchanged sudo rows onto their committed rotated IDs so a
        // follow-up save never treats a renamed account's committed ID as deleted.
        let mut rotated_sudo_ids: HashMap<Uuid, Uuid> = HashMap::new();
        if let (Some(snap_sudo), Some(committed_sudo)) =
            (&snap.profile.advanced.sudo, &committed.advanced.sudo)
        {
            for (snap_cred, committed_cred) in snap_sudo
                .credentials
                .iter()
                .zip(committed_sudo.credentials.iter())
            {
                if snap_cred.id != committed_cred.id
                    && snap_cred.username.trim() == committed_cred.username.trim()
                {
                    rotated_sudo_ids.insert(snap_cred.id, committed_cred.id);
                }
            }
        }
        if !rotated_sudo_ids.is_empty() {
            if let Some(editor_sudo) = editor.profile.advanced.sudo.as_mut() {
                for cred in &mut editor_sudo.credentials {
                    if let Some(&new_id) = rotated_sudo_ids.get(&cred.id) {
                        cred.id = new_id;
                    }
                }
            }
            let prev_passwords = std::mem::take(&mut editor.sudo.passwords);
            for (old_id, pw) in prev_passwords {
                let committed_same = snap.sudo_passwords.iter().any(|(sid, digest)| {
                    *sid == old_id && *digest == PendingEditorSnapshot::hash(pw.as_str())
                });
                if !pw.is_empty() && !committed_same {
                    let target_id = rotated_sudo_ids.get(&old_id).copied().unwrap_or(old_id);
                    editor.sudo.passwords.insert(target_id, pw);
                }
            }
            let prev_cleared = std::mem::take(&mut editor.sudo.cleared);
            for old_id in prev_cleared {
                if !snap.sudo_cleared.contains(&old_id) {
                    let target_id = rotated_sudo_ids.get(&old_id).copied().unwrap_or(old_id);
                    editor.sudo.cleared.insert(target_id);
                }
            }
        } else {
            editor.sudo.passwords.retain(|cred_id, pw| {
                !pw.is_empty()
                    && !snap.sudo_passwords.iter().any(|(sid, digest)| {
                        sid == cred_id && *digest == PendingEditorSnapshot::hash(pw.as_str())
                    })
            });
            editor
                .sudo
                .cleared
                .retain(|cred_id| !snap.sudo_cleared.contains(cred_id));
        }
        editor.sudo.stored = SudoDraft::load(committed).stored;
    }

    fn reset_editor_after_save(
        editor: &mut HostEditor,
        store: &HostStore,
        committed: HostProfile,
        plan: &SavePlan,
    ) {
        editor.profile = committed.clone();
        editor.original = committed;
        editor.sudo = SudoDraft::load(&editor.profile);
        editor.first_save = false;
        editor.network_device_forced_session = false;
        editor.confirmed_persistence = None;
        editor.tag_input.clear();
        editor.draft = false;
        editor.saving = false;
        editor.tags_saving = false;
        editor.tags_saving_requested = None;
        editor.tags_saving_delta = None;
        editor.vault_destination = editor
            .profile
            .vault_provider()
            .and_then(|provider| crate::storage::VaultDestination::current_for(store, provider));
        if plan.store_password {
            editor.saved_password_mode = Some(editor.password_mode);
            editor.password_read_error = None;
            editor.password.clear();
        }
        if plan.clear_login_password {
            editor.saved_password_mode = None;
            editor.password_read_error = None;
            editor.password.clear();
        }
        if editor.is_vault_host() {
            editor.saved_password_mode = Some(editor.password_mode);
            editor.password.clear();
        }
        if plan.store_key_passphrase {
            editor.has_key_passphrase = true;
            editor.key_passphrase_read_error = None;
            editor.key_passphrase.clear();
        }
    }

    pub(super) fn commit_editor_save_inner(
        &mut self,
        plan: &SavePlan,
        rebase_subsequent_edits: Option<&PendingEditorSnapshot>,
    ) -> Result<(), String> {
        let vault_save = plan.profile.is_vault_host();
        let _locks = crate::storage::acquire_write_and_credential_lock(Some(GUI_CRED_LOCK_TIMEOUT))
            .map_err(|error| self.catalog.format("storage_error", &[("error", &error)]))?;
        let baseline = if vault_save {
            HostStore::load().map_err(|error| error.to_string())?
        } else {
            self.store.clone()
        };
        if vault_save {
            let provider = plan.profile.vault_provider().unwrap_or_default();
            if !baseline.provider_enabled(provider) {
                let key = match provider {
                    VaultProvider::Bitwarden => "bw_err_disabled",
                    VaultProvider::OnePassword => "op_err_disabled",
                };
                return Err(self.catalog.text(key).to_owned());
            }
            if let Some(dest) = plan.vault_destination.as_ref()
                && !dest.matches_location(&baseline)
            {
                return Err(self.catalog.text("transfer_target_changed").to_owned());
            }
        }
        let mut updated_store = baseline.clone();
        if vault_save
            && updated_store.hosts.iter().any(|host| {
                host.id != plan.id
                    && host.id != plan.profile.id
                    && host.alias.eq_ignore_ascii_case(&plan.profile.alias)
            })
        {
            return Err(self.catalog.text("validation_alias").to_owned());
        }
        let mut profile = plan.profile.clone();
        self.apply_plan_to_store(plan, &mut updated_store, &mut profile)?;
        let draft_id = plan.id;
        let id = profile.id;
        self.persist_store_and_credentials(plan, &baseline, &mut updated_store, id)?;

        self.store = updated_store;
        self.clear_stale_credential_items();
        self.stop_deleted_tunnels();
        if plan.invalidate_test_state {
            self.invalidate_dependent_tests(&HashSet::from([id]));
            crate::ssh::invalidate_profile(id);
        }
        let committed = self
            .store
            .hosts
            .iter()
            .find(|host| host.id == id)
            .cloned()
            .unwrap_or(profile);
        if let Some(editor) = self
            .editor
            .as_mut()
            .filter(|editor| editor.profile.id == draft_id || editor.profile.id == id)
        {
            if let Some(snap) = rebase_subsequent_edits {
                Self::rebase_editor_after_save(editor, &self.store, &committed, plan, snap);
            } else {
                Self::reset_editor_after_save(editor, &self.store, committed, plan);
            }
            if plan.is_new {
                self.selected = Some(id);
                self.scroll_to_selected = true;
            }
        }
        Ok(())
    }

    fn finish_vault_tags_save(
        &mut self,
        key: &crate::vault_hosts::ItemKey,
        facts: &crate::vault_hosts::HostFacts,
        expected_revision: &str,
        destination: Option<crate::storage::VaultDestination>,
    ) {
        let item_id = key.id;
        let expected = expected_revision.to_owned();
        let conflict = self.catalog.text("host_changed").to_owned();
        let target_changed = self.catalog.text("transfer_target_changed").to_owned();
        let disabled = self
            .catalog
            .text(match key.provider {
                VaultProvider::Bitwarden => "bw_err_disabled",
                VaultProvider::OnePassword => "op_err_disabled",
            })
            .to_owned();
        let result = self.mutate_store_if_changed(|store| {
            if !store.provider_enabled(key.provider) {
                return Err(disabled);
            }
            if let Some(dest) = destination.as_ref()
                && !dest.matches_location(store)
            {
                return Err(target_changed);
            }
            let position = store
                .hosts
                .iter()
                .position(|host| crate::vault_hosts::ItemKey::of(host).as_ref() == Some(key))
                .ok_or_else(|| conflict.clone())?;
            let current = store.hosts[position]
                .vault()
                .ok_or_else(|| conflict.clone())?;
            if !current.revision_date.is_empty()
                && (facts.revision.is_empty()
                    || crate::vault_hosts::revision_is_strictly_older(
                        &facts.revision,
                        &current.revision_date,
                    ))
            {
                return Err(conflict);
            }
            let matches_expected = !expected.is_empty()
                && crate::vault_hosts::same_revision(&current.revision_date, &expected);
            let matches_returned = !facts.revision.is_empty()
                && crate::vault_hosts::same_revision(&current.revision_date, &facts.revision);
            if !matches_expected && !matches_returned {
                return Err(conflict);
            }
            let changed = crate::vault_hosts::refresh_mirror(&mut store.hosts, key, facts);
            Ok((store.hosts[position].clone(), changed))
        });
        match result {
            Ok(stored) => {
                let mut report_saved = true;
                let mut tag_mismatch = false;
                if let Some(editor) = self
                    .editor
                    .as_mut()
                    .filter(|editor| editor.profile.id == item_id)
                {
                    editor.tags_saving = false;
                    let requested = editor.tags_saving_requested.take();
                    let delta = editor.tags_saving_delta.take();
                    let current_tags = normalize_tags(&editor.profile.tags);
                    let unchanged_since_dispatch =
                        requested.as_ref().is_none_or(|req| *req == current_tags);
                    let delta_survived = delta.as_ref().is_none_or(|(added, removed)| {
                        added.iter().all(|tag| {
                            stored
                                .tags
                                .iter()
                                .any(|persisted| crate::model::same_tag(persisted, tag))
                        }) && removed.iter().all(|tag| {
                            !stored
                                .tags
                                .iter()
                                .any(|persisted| crate::model::same_tag(persisted, tag))
                        })
                    });
                    let old_original_description = editor.original.description.clone();
                    editor.original.tags.clone_from(&stored.tags);
                    editor.original.description.clone_from(&stored.description);
                    if editor.profile.description == old_original_description {
                        editor.profile.description.clone_from(&stored.description);
                    }
                    if !delta_survived {
                        if let Some((added, removed)) = delta.as_ref() {
                            let mut merged: Vec<String> = stored
                                .tags
                                .iter()
                                .filter(|tag| {
                                    !removed.iter().any(|drop| crate::model::same_tag(drop, tag))
                                })
                                .cloned()
                                .collect();
                            merged.extend(added.iter().cloned());
                            if let Some(req) = requested.as_ref()
                                && !unchanged_since_dispatch
                            {
                                let (extra_add, extra_rem) = compute_tag_delta(req, &current_tags);
                                merged.retain(|tag| {
                                    !extra_rem
                                        .iter()
                                        .any(|drop| crate::model::same_tag(drop, tag))
                                });
                                merged.extend(extra_add);
                            }
                            editor.profile.tags = normalize_tags(merged);
                        }
                        report_saved = false;
                        tag_mismatch = true;
                    } else if unchanged_since_dispatch {
                        editor.profile.tags.clone_from(&stored.tags);
                    } else {
                        if let Some(req) = requested.as_ref() {
                            let (extra_add, extra_rem) = compute_tag_delta(req, &current_tags);
                            let mut merged: Vec<String> = stored
                                .tags
                                .iter()
                                .filter(|tag| {
                                    !extra_rem
                                        .iter()
                                        .any(|drop| crate::model::same_tag(drop, tag))
                                })
                                .cloned()
                                .collect();
                            merged.extend(extra_add);
                            editor.profile.tags = normalize_tags(merged);
                        }
                        report_saved = normalize_tags(&editor.profile.tags) == stored.tags;
                    }
                    editor.original.vault.clone_from(&stored.vault);
                    editor.profile.vault = stored.vault;
                }
                if tag_mismatch {
                    self.set_status(
                        StatusKind::Error,
                        self.catalog.text("status_tags_mismatch").to_owned(),
                    );
                } else if report_saved {
                    self.set_status_key("status_tags_saved");
                } else {
                    self.set_status_key("status_ready");
                }
            }
            Err(error) => {
                if let Some(editor) = self
                    .editor
                    .as_mut()
                    .filter(|editor| editor.profile.id == item_id)
                {
                    editor.tags_saving = false;
                    editor.tags_saving_requested = None;
                    editor.tags_saving_delta = None;
                }
                self.set_status_format("storage_error", &[("error", &error)]);
            }
        }
    }

    /// The item write finished: the store takes the host as the item now
    /// describes it, plus the local settings from the form.
    pub(super) fn finish_vault_save(
        &mut self,
        key: &crate::vault_hosts::ItemKey,
        facts: &crate::vault_hosts::HostFacts,
        expected_revision: &str,
        pre_write_floor: crate::storage::VaultSecurityFloor,
        pending_token: Option<Uuid>,
        destination: Option<crate::storage::VaultDestination>,
    ) {
        let item_id = key.id;
        let Some(mut plan) = self.pending_vault_save.take() else {
            self.finish_vault_tags_save(key, facts, expected_revision, destination);
            return;
        };
        if plan.is_new {
            plan.profile.id = item_id;
            plan.profile.login_password_id = None;
        }
        plan.applied_pre_write_floor = pre_write_floor;
        plan.pending_floor_token = pending_token;
        if plan.vault_destination.is_none() {
            plan.vault_destination = destination;
        }
        let post_write_floor = crate::storage::VaultSecurityFloor {
            codex_hidden: plan.profile.advanced.codex_hidden,
            require_call_approval: plan.profile.advanced.require_call_approval,
        };
        crate::vault_hosts::apply(facts, key, &mut plan.profile);
        let saved_alias = plan.profile.alias.clone();
        let then_test = plan.then_test;
        let then_test_all = plan.then_test_all;
        let group = services::HostGroup::of_provider(Some(key.provider));
        match self.commit_editor_save(&plan) {
            Ok(()) if then_test_all => self.run_all_tests(),
            Ok(()) if then_test => {
                self.start_test_host(item_id);
                self.set_status_key("testing");
            }
            Ok(()) => {
                self.set_vault_status(group, |texts| texts.saved);
                if self.launch.codex_edit {
                    match self.write_callback("saved", Some(&saved_alias)) {
                        Ok(()) => self
                            .repaint_context
                            .send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(error) => {
                            self.set_status_format("callback_error", &[("error", &error)])
                        }
                    }
                }
            }
            Err(error) => {
                crate::vault_hosts::ensure_security_floor_nonblocking(item_id, post_write_floor);
                plan.editor_snapshot = self
                    .editor
                    .as_ref()
                    .filter(|editor| {
                        editor.profile.id == plan.id || editor.profile.id == plan.profile.id
                    })
                    .map(PendingEditorSnapshot::capture);
                self.pending_local_commit = Some(plan);
                let message = self
                    .catalog
                    .format("status_vault_saved_local_failed", &[("error", &error)]);
                self.editor_save_failed(message);
            }
        }
    }

    /// A vault save did not happen; the form stays a draft.
    pub(super) fn editor_save_failed(&mut self, error: String) {
        self.pending_vault_save = None;
        if let Some(editor) = self.editor.as_mut() {
            editor.saving = false;
            editor.tags_saving = false;
            editor.tags_saving_requested = None;
            editor.tags_saving_delta = None;
        }
        self.set_status(StatusKind::Error, error);
    }

    /// Writes only the tag list; every other field in the form stays a draft until Save.
    pub(super) fn persist_tags(&mut self) -> Result<(), String> {
        let requested_id = self.editor.as_ref().map(|editor| editor.profile.id);
        self.refresh_hosts_preserving_editor()?;
        let Some(id) = requested_id else {
            return Err("NO_EDITOR".to_owned());
        };
        let editor = self.editor.as_ref().ok_or_else(|| "NO_EDITOR".to_owned())?;
        if editor.profile.id != id
            || !self.store.served_hosts().any(|host| host.id == id)
            || !editor.matches_stored_original(&self.store)
        {
            self.reload_clean_stale_editor(id, true);
            return Err(self.catalog.text("host_changed").to_owned());
        }
        let tags = editor.profile.tags.clone();
        let mut updated_store = self.store.clone();
        updated_store
            .hosts
            .iter_mut()
            .find(|host| host.id == id)
            .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?
            .tags
            .clone_from(&tags);
        updated_store.save().map_err(|error| {
            self.catalog
                .format("storage_error", &[("error", &error.to_string())])
        })?;
        self.store = updated_store;
        if let Some(editor) = &mut self.editor {
            editor.original.tags = tags;
        }
        Ok(())
    }

    pub(super) fn save_tags(&mut self) {
        // A Codex draft and a new host are written only by their Save, so
        // Cancel or discarding leaves the store untouched.
        if self.launch.codex_edit || self.editor.as_ref().is_some_and(|editor| editor.draft) {
            return;
        }

        // Tags of a vault host live in its item: the write goes there first
        // and the store follows when it lands.
        let Some((host_id, is_vault)) = self
            .editor
            .as_ref()
            .map(|editor| (editor.profile.id, editor.is_vault_host()))
        else {
            return;
        };
        if !self.check_host_action(HostAction::SaveTags { host_id, is_vault }) {
            return;
        }
        if is_vault {
            if let Err(error) = self.refresh_hosts_preserving_editor() {
                self.set_status_format("storage_error", &[("error", &error)]);
                return;
            }
            let Some((write, destination, requested_tags, delta)) =
                self.editor.as_ref().and_then(|editor| {
                    let stored = self
                        .store
                        .served_hosts()
                        .find(|host| host.id == editor.profile.id)?;
                    // Refuse to dispatch a tag write if the stored host changed
                    // substantively (including item identity, revision, tags,
                    // or pinned SSH fingerprint) since the editor loaded it.
                    if !editor.matches_stored_original(&self.store) {
                        return None;
                    }
                    let destination = editor.vault_destination.clone().or_else(|| {
                        stored.vault_provider().and_then(|provider| {
                            crate::storage::VaultDestination::current_for(&self.store, provider)
                        })
                    });
                    let requested = normalize_tags(&editor.profile.tags);
                    let delta = compute_tag_delta(&editor.original.tags, &requested);
                    Some((
                        tags_write(&editor.original, stored, &requested),
                        destination,
                        requested,
                        delta,
                    ))
                })
            else {
                if let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id) {
                    self.reload_clean_stale_editor(id, true);
                }
                self.set_status_key("host_changed");
                return;
            };
            if self.start_vault_task(VaultTask::Save(write, destination)) {
                if let Some(editor) = self.editor.as_mut() {
                    editor.tags_saving = true;
                    editor.tags_saving_requested = Some(requested_tags);
                    editor.tags_saving_delta = Some(delta);
                }
                self.set_vault_status(self.editor_group(), |texts| texts.saving);
            }
            return;
        }
        match self.persist_tags() {
            Ok(()) => self.set_status_key("status_tags_saved"),
            Err(error) => self.set_status(StatusKind::Error, error),
        }
    }

    /// Opens the confirmation for a changed persistence value and remembers
    /// what to run once the user has answered; false means nothing to confirm.
    pub(super) fn ask_persistence_confirmation(&mut self, then: PendingAction) -> bool {
        let Some(editor) = self.editor.as_ref() else {
            return false;
        };
        let Some((from, to)) = editor.persistence_change() else {
            return false;
        };
        self.persistence_prompt = Some(PersistencePrompt {
            alias: editor.profile.alias.trim().to_owned(),
            from,
            to,
            then,
        });
        true
    }

    pub(super) fn apply_persistence_choice(&mut self, confirm: bool, context: &egui::Context) {
        let Some(prompt) = self.persistence_prompt.take() else {
            return;
        };
        let Some(editor) = self.editor.as_mut() else {
            return;
        };
        if !confirm {
            // A change is undone; a first save keeps what the user picked.
            if prompt.from.is_some() {
                editor.profile.auth_persistence = editor.original.auth_persistence;
            }
            self.set_status_key("status_cancelled");
            return;
        }
        editor.confirmed_persistence = Some(prompt.to);
        match prompt.then {
            PendingAction::Save => self.save(context),
            PendingAction::Test => self.start_test(),
            PendingAction::TestAll => self.start_all_tests(),
        }
    }

    pub(super) fn save(&mut self, context: &egui::Context) {
        if let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id)
            && !self.check_host_action(HostAction::Save(id))
        {
            return;
        }
        if self.ask_persistence_confirmation(PendingAction::Save) {
            return;
        }
        match self.persist_editor() {
            Ok(false) => self.set_vault_status(self.editor_group(), |texts| texts.saving),
            Ok(true) => {
                self.set_status_key("status_saved");
                if self.launch.codex_edit {
                    let alias = self
                        .editor
                        .as_ref()
                        .map(|editor| editor.profile.alias.clone())
                        .unwrap_or_default();
                    match self.write_callback("saved", Some(&alias)) {
                        Ok(()) => context.send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(error) => {
                            self.set_status_format("callback_error", &[("error", &error)])
                        }
                    }
                }
            }
            Err(error) => self.set_status(StatusKind::Error, error),
        }
    }
}

pub(super) fn vault_ref_matches_returned(
    stored: Option<&crate::model::VaultHostRef>,
    returned: Option<&crate::model::VaultHostRef>,
) -> bool {
    let (Some(stored), Some(returned)) = (stored, returned) else {
        return false;
    };
    !returned.revision_date.is_empty()
        && stored.provider == returned.provider
        && stored.item_id == returned.item_id
        && stored.external_id == returned.external_id
        && stored.item_name == returned.item_name
        && crate::vault_hosts::same_revision(&stored.revision_date, &returned.revision_date)
}

pub(super) fn existing_matches_created_mirror(
    existing: &HostProfile,
    profile: &HostProfile,
) -> bool {
    let metadata_incomplete = existing
        .vault
        .as_ref()
        .is_some_and(crate::model::VaultHostRef::metadata_is_incomplete);
    let mut expected = HostProfile::new(profile.alias.clone());
    expected.id = profile.id;
    expected.description = if metadata_incomplete && existing.description.is_empty() {
        String::new()
    } else {
        profile.description.clone()
    };
    expected.tags = if metadata_incomplete && existing.tags.is_empty() {
        Vec::new()
    } else {
        profile.tags.clone()
    };
    expected.address = profile.address.clone();
    expected.port = profile.port;
    expected.protocol = profile.protocol;
    expected.username = profile.username.clone();
    expected.login_password_id = None;
    expected.vault = existing.vault.clone();
    expected.sync_all_verification(existing);
    expected.advanced.port_forwards = existing.advanced.port_forwards.clone();
    expected.advanced.codex_hidden = existing.advanced.codex_hidden;
    expected.advanced.require_call_approval = existing.advanced.require_call_approval;
    expected.matches_ignoring_metadata_completeness(existing)
}

pub(super) fn stored_matches_mirrored_edit(
    stored: &HostProfile,
    original: &HostProfile,
    profile: &HostProfile,
    applied_pre_write_floor: crate::storage::VaultSecurityFloor,
    endpoint_changed: bool,
) -> bool {
    if !vault_ref_matches_returned(stored.vault.as_ref(), profile.vault.as_ref()) {
        return false;
    }
    if !endpoint_changed && original.host_fingerprint != stored.host_fingerprint {
        return false;
    }
    let metadata_incomplete = stored
        .vault
        .as_ref()
        .is_some_and(crate::model::VaultHostRef::metadata_is_incomplete);
    let mut expected = original.clone();
    expected.alias = profile.alias.clone();
    expected.description = if metadata_incomplete
        && (stored.description.is_empty() || stored.description == original.description)
    {
        stored.description.clone()
    } else {
        profile.description.clone()
    };
    expected.tags = if metadata_incomplete && stored.tags == original.tags {
        original.tags.clone()
    } else {
        profile.tags.clone()
    };
    expected.address = profile.address.clone();
    expected.port = profile.port;
    expected.protocol = profile.protocol;
    expected.username = profile.username.clone();
    expected.login_password_id = None;
    expected.vault = stored.vault.clone();
    if endpoint_changed {
        expected.host_fingerprint = None;
        expected.host_key_algorithm = None;
        expected.host_key_first_seen_unix = None;
        expected.host_key_last_verified_unix = None;
        expected.verified = false;
    } else {
        expected.sync_background_verification(stored);
    }
    expected.advanced.port_forwards = stored.advanced.port_forwards.clone();
    if expected.advanced.allow_empty_vault_password
        && !profile.advanced.allow_empty_vault_password
        && !stored.advanced.allow_empty_vault_password
    {
        expected.advanced.allow_empty_vault_password = false;
    }
    let allowed_hidden = original.advanced.codex_hidden
        || applied_pre_write_floor.codex_hidden
        || profile.advanced.codex_hidden;
    let allowed_approval = original.advanced.require_call_approval
        || applied_pre_write_floor.require_call_approval
        || profile.advanced.require_call_approval;
    if stored.advanced.codex_hidden && allowed_hidden {
        expected.advanced.codex_hidden = true;
    }
    if stored.advanced.require_call_approval && allowed_approval {
        expected.advanced.require_call_approval = true;
    }
    expected.matches_ignoring_metadata_completeness(stored)
}
