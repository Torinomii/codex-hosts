//! Transfer dispatch, crash/abort recovery, local store commit, and
//! post-move vault source removal orchestration.

use crate::storage::HostStore;

use super::*;

impl HostsApp {
    pub(super) fn start_transfer(&mut self, prompt: TransferPrompt) {
        let stores = self.transfer_stores();
        if !stores.contains(&prompt.target) {
            self.set_status(
                StatusKind::Warning,
                self.catalog.text("transfer_no_target").to_owned(),
            );
            return;
        }
        let target = self.catalog.text(prompt.target.label_key()).to_owned();
        // A move takes the open host away, and an overwrite may write over it.
        if self.editor.as_ref().is_some_and(|editor| {
            editor.has_unsaved_changes()
                && ((prompt.mode == TransferMode::Move && prompt.ids.contains(&editor.profile.id))
                    || prompt.on_conflict == OnConflict::Overwrite)
        }) {
            self.set_status(
                StatusKind::Warning,
                self.catalog.text("transfer_unsaved").to_owned(),
            );
            return;
        }
        if !self.check_host_action(crate::ui::action_gate::HostAction::Transfer) {
            return;
        }
        let served: Vec<HostProfile> = self.store.served_hosts().cloned().collect();
        let ids: Vec<_> = served
            .iter()
            .filter(|host| prompt.ids.contains(&host.id))
            .map(|host| host.id)
            .collect();
        let mut request = TransferRequest::new_with_store(
            prompt.mode,
            prompt.target,
            prompt.on_conflict,
            &ids,
            &served,
            &self.store.hosts,
        );
        // Defer ALL vault source removals (Vault -> Local and Vault -> Vault)
        // until after `hosts.json` is durably saved.
        request.defer_source_removal = prompt.mode == TransferMode::Move;
        request.persist_security_floors = true;
        request.pinned_op_target = (prompt.target == HostGroup::OnePassword)
            .then(|| {
                self.store
                    .onepassword
                    .account
                    .as_ref()
                    .map(|account| (account.account_id.clone(), account.vault_id.clone()))
            })
            .flatten();
        request.pinned_bw_target = (prompt.target == HostGroup::Bitwarden)
            .then(|| {
                self.store
                    .bitwarden
                    .profile
                    .as_ref()
                    .map(|profile| (profile.id, profile.folder_id))
            })
            .flatten();
        if request.sources.is_empty() {
            self.set_status(
                StatusKind::Warning,
                self.catalog
                    .format("transfer_nothing", &[("target", target.as_str())]),
            );
            return;
        }
        {
            let _cred_lock =
                match crate::storage::try_credential_lock_bounded(crate::ui::GUI_CRED_LOCK_TIMEOUT)
                {
                    Ok(lock) => lock,
                    Err(error) => {
                        self.set_status_format("storage_error", &[("error", &error)]);
                        return;
                    }
                };
            // Capture secret digests ONLY for selected sources and (when
            // overwriting) eligible confirmed overwrite targets so unrelated
            // destination hosts under Keep Both / Skip never block startup.
            let mut digest_targets: Vec<&HostProfile> = request.sources.iter().collect();
            let mut seen_ids: HashSet<Uuid> = request.sources.iter().map(|h| h.id).collect();
            if request.on_conflict == OnConflict::Overwrite {
                let existing: Vec<Existing> =
                    request.target_hosts.iter().map(Existing::local).collect();
                let protected: HashSet<Uuid> = if request.mode == TransferMode::Copy {
                    request.sources.iter().map(|source| source.id).collect()
                } else {
                    HashSet::new()
                };
                for source in &request.sources {
                    if let Some((_, found)) =
                        find_clash(&base_alias(request.mode, source), source, &existing)
                        && !protected.contains(&found.id)
                        && seen_ids.insert(found.id)
                        && let Some(profile) =
                            request.target_hosts.iter().find(|host| host.id == found.id)
                    {
                        digest_targets.push(profile);
                    }
                }
            }
            for host in digest_targets {
                match local_secret_digest(host) {
                    Ok(digest) => {
                        request.confirmed_secret_digests.insert(host.id, digest);
                    }
                    Err(error) => {
                        self.set_status_format(
                            "credential_error",
                            &[("error", &error.to_string())],
                        );
                        return;
                    }
                }
            }
        }
        let count = request.sources.len().to_string();
        if self.start_vault_task(VaultTask::Transfer(request)) {
            self.set_status(
                StatusKind::Info,
                self.catalog.format(
                    "transfer_running",
                    &[("count", count.as_str()), ("target", target.as_str())],
                ),
            );
        }
    }

    /// Persists security floors/tightening and schedules orphan rollback under
    /// a fresh uncancelled `Control` when a Transfer worker is cancelled, times
    /// out, or fails mid-batch after writing vault items.
    pub(in crate::ui) fn recover_aborted_transfer_vault_writes(
        &mut self,
        writes: &[TrackedVaultWrite],
        error: String,
    ) {
        if writes.is_empty() {
            self.set_status(StatusKind::Error, error);
            return;
        }
        let mut combined = error;
        if let Some(overwrites) = format_remote_overwrites_notice(&self.catalog, writes) {
            combined = format!("{combined} {overwrites}");
        }
        match persist_security_protection_once(&self.catalog, writes) {
            RecoveryAttempt::Done { store, orphans } => {
                self.install_store_snapshot(store);
                if !orphans.is_empty() {
                    self.start_vault_task(VaultTask::RollbackCreated(orphans, combined));
                } else {
                    self.set_status(StatusKind::Error, combined);
                }
            }
            RecoveryAttempt::Contended => {
                self.start_vault_task(VaultTask::RecoverTransferWrites(
                    writes.to_vec(),
                    combined,
                    false,
                ));
            }
            RecoveryAttempt::Failed {
                store,
                orphans,
                warning,
            } => {
                if let Some(store) = store {
                    self.install_store_snapshot(store);
                }
                combined = format!("{combined} {warning}");
                match orphans {
                    RecoveryOrphans::Verified(orphans) if !orphans.is_empty() => {
                        self.start_vault_task(VaultTask::RollbackCreated(orphans, combined));
                    }
                    RecoveryOrphans::Unverified(candidates) if !candidates.is_empty() => {
                        combined =
                            format_unverified_orphans_notice(&self.catalog, &combined, &candidates);
                        self.set_status(StatusKind::Error, combined);
                    }
                    _ => self.set_status(StatusKind::Error, combined),
                }
            }
        }
    }

    pub(in crate::ui) fn finish_recovered_transfer_writes(
        &mut self,
        orphans: RecoveryOrphans,
        warning: Option<String>,
        mut combined: String,
        as_storage_error: bool,
    ) {
        let loaded_fresh = crate::storage::HostStore::load().ok();
        let resolved_orphans = match (orphans, loaded_fresh) {
            (RecoveryOrphans::Verified(orphans), fresh) => {
                if let Some(fresh) = fresh {
                    self.install_store_snapshot(fresh);
                }
                RecoveryOrphans::Verified(orphans)
            }
            (RecoveryOrphans::Unverified(candidates), Some(fresh)) => {
                let verified: Vec<HostProfile> = candidates
                    .into_iter()
                    .filter(|host| !fresh.hosts.iter().any(|existing| existing.id == host.id))
                    .collect();
                self.install_store_snapshot(fresh);
                RecoveryOrphans::Verified(verified)
            }
            (RecoveryOrphans::Unverified(candidates), None) => {
                RecoveryOrphans::Unverified(candidates)
            }
        };
        if let Some(note) = warning {
            combined = format!("{combined} {note}");
        }
        match resolved_orphans {
            RecoveryOrphans::Verified(orphans) if !orphans.is_empty() => {
                self.start_vault_task(VaultTask::RollbackCreated(orphans, combined));
            }
            RecoveryOrphans::Unverified(candidates) if !candidates.is_empty() => {
                combined = format_unverified_orphans_notice(&self.catalog, &combined, &candidates);
                if as_storage_error {
                    self.set_status_format("storage_error", &[("error", &combined)]);
                } else {
                    self.set_status(StatusKind::Error, combined);
                }
            }
            _ if as_storage_error => {
                self.set_status_format("storage_error", &[("error", &combined)]);
            }
            _ => self.set_status(StatusKind::Error, combined),
        }
    }

    /// The job finished: the store takes the new hosts and, for a move,
    /// loses the originals and their local secrets.
    fn verify_transfer_commit_targets(&self, report: &TransferReport) -> Result<(), String> {
        if report.target == HostGroup::OnePassword && !self.store.onepassword.enabled {
            return Err(self.catalog.text("op_err_disabled").to_owned());
        }
        if report.target == HostGroup::Bitwarden && !self.store.bitwarden.enabled {
            return Err(self.catalog.text("bw_err_disabled").to_owned());
        }
        if let Some((expected_account, expected_vault)) = &report.pinned_op_target {
            let current = self
                .store
                .onepassword
                .account
                .as_ref()
                .map(|a| (a.account_id.as_str(), a.vault_id.as_str()));
            if current != Some((expected_account.as_str(), expected_vault.as_str())) {
                return Err(self.catalog.text("transfer_target_changed").to_owned());
            }
        }
        if let Some((expected_profile, expected_folder)) = report.pinned_bw_target {
            let current = self
                .store
                .bitwarden
                .profile
                .as_ref()
                .map(|p| (p.id, p.folder_id));
            if current != Some((expected_profile, expected_folder)) {
                return Err(self.catalog.text("transfer_target_changed").to_owned());
            }
        }
        for done in &report.done {
            if !self.store.serves(&done.source) {
                let key = match done.source.vault_provider() {
                    Some(VaultProvider::OnePassword) => "op_err_disabled",
                    _ => "bw_err_disabled",
                };
                return Err(self.catalog.text(key).to_owned());
            }
        }
        Ok(())
    }

    fn queue_transfer_credential_cleanups(
        &self,
        store: &mut HostStore,
        report: &TransferReport,
        removed: &[HostProfile],
        had_mirrors: &HashSet<Uuid>,
    ) -> Result<Vec<(Uuid, String)>, String> {
        for done in &report.done {
            for (kind, _, _) in &done.written {
                credentials::retire_pending_cleanup_slot(
                    &mut store.pending_credential_cleanups,
                    done.profile.id,
                    *kind,
                );
            }
            if done.pending_key_passphrase.is_some() {
                credentials::retire_pending_cleanup_slot(
                    &mut store.pending_credential_cleanups,
                    done.profile.id,
                    CredentialKind::KeyPassphrase,
                );
            }
            if done.profile.is_vault_host() && !had_mirrors.contains(&done.profile.id) {
                credentials::retire_pending_cleanup_slot(
                    &mut store.pending_credential_cleanups,
                    done.profile.id,
                    CredentialKind::Password,
                );
                credentials::retire_pending_cleanup_slot(
                    &mut store.pending_credential_cleanups,
                    done.profile.id,
                    CredentialKind::KeyPassphrase,
                );
            }
        }
        let mut written_slots: HashSet<(Uuid, crate::storage::PendingCredentialSlotKind)> =
            HashSet::new();
        for done in &report.done {
            for (kind, _, _) in &done.written {
                if let Some(slot_kind) = credentials::kind_to_slot(*kind) {
                    written_slots.insert((done.profile.id, slot_kind));
                }
            }
            if done.pending_key_passphrase.is_some() {
                written_slots.insert((
                    done.profile.id,
                    crate::storage::PendingCredentialSlotKind::KeyPassphrase,
                ));
            }
        }
        let mut cleanup_targets = Vec::new();
        for done in &report.done {
            let slots = credentials::snapshot_kinds_cleanup_slots(done.profile.id, &done.stale)
                .map_err(|error| {
                    self.catalog
                        .format("credential_error", &[("error", &error.to_string())])
                })?;
            if !slots.is_empty() {
                credentials::merge_pending_cleanup(
                    &mut store.pending_credential_cleanups,
                    done.profile.id,
                    done.profile.alias.clone(),
                    slots,
                );
                cleanup_targets.push((done.profile.id, done.profile.alias.clone()));
            }
        }
        for host in removed {
            let mut slots = credentials::snapshot_host_cleanup_slots(host).map_err(|error| {
                self.catalog
                    .format("credential_error", &[("error", &error.to_string())])
            })?;
            slots.retain(|slot| !written_slots.contains(&(host.id, slot.kind)));
            if !slots.is_empty() {
                credentials::merge_pending_cleanup(
                    &mut store.pending_credential_cleanups,
                    host.id,
                    host.alias.clone(),
                    slots,
                );
                cleanup_targets.push((host.id, host.alias.clone()));
            }
        }
        Ok(cleanup_targets)
    }

    fn commit_transfer_store_locked(
        &mut self,
        report: &TransferReport,
        failed_writes: &[TrackedVaultWrite],
    ) -> Result<(HostStore, Vec<HostProfile>, Vec<String>), String> {
        let _locks = crate::storage::acquire_write_and_credential_lock(Some(
            crate::ui::GUI_CRED_LOCK_TIMEOUT,
        ))?;
        self.refresh_hosts()?;
        self.verify_transfer_commit_targets(report)?;
        validate_transfer_commit(&self.store.hosts, report)
            .map_err(|err| err.format(&self.catalog))?;
        let had_mirrors: HashSet<Uuid> = self.store.hosts.iter().map(|host| host.id).collect();
        let mut store = self.store.clone();
        if report.mode == TransferMode::Move {
            for done in &report.done {
                if done.source.is_vault_host() {
                    crate::vault_hosts::preserve_durable_floor_on_removal(
                        &mut store,
                        done.source.id,
                    );
                }
            }
        }
        let removed = merge(&mut store.hosts, report);
        let touched: HashSet<Uuid> = report.done.iter().map(|done| done.profile.id).collect();
        let mut affected = touched.clone();
        for host in &removed {
            affected.insert(host.id);
        }
        validate_unique_aliases(&store.hosts, &touched)
            .and_then(|()| validate_ssh_graph(&store.hosts, &affected))
            .map_err(|err| err.format(&self.catalog))?;
        for done in &report.done {
            let new_rev = done.profile.vault().map(|v| v.revision_date.as_str());
            crate::vault_hosts::commit_vault_security_floors(
                &mut store,
                done.profile.id,
                done.pending_floor_token,
                done.overwritten_base_revision.as_deref(),
                new_rev,
                had_mirrors.contains(&done.profile.id),
            )
            .map_err(|_| TransferValidationError::DestinationSynced.format(&self.catalog))?;
        }
        apply_vault_security_protection(&mut store, failed_writes);
        let cleanup_targets =
            self.queue_transfer_credential_cleanups(&mut store, report, &removed, &had_mirrors)?;
        let commit_key_passphrases = write_pending_key_passphrases(&self.catalog, &report.done)?;
        if let Err(error) = store.save().map_err(|error| error.to_string()) {
            let rb = rollback_key_passphrases(commit_key_passphrases);
            return Err(format_passphrase_rollback_error(&self.catalog, error, rb));
        }
        let mut resolved = Vec::new();
        let mut cred_cleanup_failed = Vec::new();
        for (target_id, alias) in &cleanup_targets {
            if let Some(entry) = store
                .pending_credential_cleanups
                .iter_mut()
                .find(|entry| entry.host_id == *target_id)
            {
                for slot in credentials::run_pending_slot_cleanup(entry) {
                    resolved.push((*target_id, slot));
                }
                if !entry.slots.is_empty() && !cred_cleanup_failed.contains(alias) {
                    cred_cleanup_failed.push(alias.clone());
                }
            }
        }
        store
            .pending_credential_cleanups
            .retain(|entry| !entry.slots.is_empty());
        if let Some(pruned) = credentials::prune_resolved_credential_cleanups(&resolved) {
            store = pruned;
        }
        Ok((store, removed, cred_cleanup_failed))
    }

    fn recover_failed_transfer_commit(
        &mut self,
        report: &mut TransferReport,
        mut all_writes: Vec<TrackedVaultWrite>,
        error: String,
    ) {
        for done in &report.done {
            if done.profile.is_vault_host()
                && !all_writes.iter().any(|w| w.profile.id == done.profile.id)
            {
                all_writes.push(TrackedVaultWrite {
                    source_id: done.source.id,
                    profile: done.profile.clone(),
                    overwrote: done.overwrote,
                    deleted: false,
                    pending_token: done.pending_floor_token,
                });
            }
        }
        let mut combined = error;
        if let Some(overwrites) = format_remote_overwrites_notice(&self.catalog, &all_writes) {
            combined = format!("{combined} {overwrites}");
        }
        let rollback_entries: Vec<(Uuid, Vec<WrittenSecret>)> = report
            .done
            .iter_mut()
            .filter(|done| !done.written.is_empty())
            .map(|done| (done.profile.id, std::mem::take(&mut done.written)))
            .collect();
        report.mark_committed();
        if !rollback_entries.is_empty() {
            std::thread::spawn(move || {
                for (id, written) in rollback_entries.into_iter().rev() {
                    let _ = restore(id, &written);
                }
            });
        }
        match persist_security_protection_once(&self.catalog, &all_writes) {
            RecoveryAttempt::Done { store, orphans } => {
                self.install_store_snapshot(store);
                if !orphans.is_empty() {
                    self.start_vault_task(VaultTask::RollbackCreated(orphans, combined));
                } else {
                    self.set_status_format("storage_error", &[("error", &combined)]);
                }
            }
            RecoveryAttempt::Contended => {
                self.start_vault_task(VaultTask::RecoverTransferWrites(all_writes, combined, true));
            }
            RecoveryAttempt::Failed {
                store,
                orphans,
                warning,
            } => {
                if let Some(store) = store {
                    self.install_store_snapshot(store);
                }
                combined = format!("{combined} {warning}");
                match orphans {
                    RecoveryOrphans::Verified(orphans) if !orphans.is_empty() => {
                        self.start_vault_task(VaultTask::RollbackCreated(orphans, combined));
                    }
                    RecoveryOrphans::Unverified(candidates) if !candidates.is_empty() => {
                        combined =
                            format_unverified_orphans_notice(&self.catalog, &combined, &candidates);
                        self.set_status_format("storage_error", &[("error", &combined)]);
                    }
                    _ => {
                        self.set_status_format("storage_error", &[("error", &combined)]);
                    }
                }
            }
        }
    }

    fn apply_committed_transfer_to_ui(
        &mut self,
        store: HostStore,
        report: &TransferReport,
        removed: &[HostProfile],
    ) {
        if self.store.theme != store.theme {
            crate::ui::theme::apply_theme(&self.repaint_context, store.theme);
        }
        self.store = store;
        self.clear_stale_credential_items();
        if report.mode == TransferMode::Move {
            let moved_ids: HashMap<Uuid, Uuid> = report
                .done
                .iter()
                .filter(|done| done.source.id != done.profile.id)
                .map(|done| (done.source.id, done.profile.id))
                .collect();
            if !moved_ids.is_empty()
                && let Some(editor) = self.editor.as_mut()
            {
                if let Some(old_jump) = editor.original.jump_host
                    && let Some(&new_jump) = moved_ids.get(&old_jump)
                {
                    editor.original.jump_host = Some(new_jump);
                }
                if let Some(old_jump) = editor.profile.jump_host
                    && let Some(&new_jump) = moved_ids.get(&old_jump)
                {
                    editor.profile.jump_host = Some(new_jump);
                }
            }
        }
        let mut changed_test_ids = HashSet::new();
        for done in &report.done {
            if done.overwrote {
                crate::ssh::invalidate_profile(done.profile.id);
                self.stop_host_tunnels(done.profile.id);
                changed_test_ids.insert(done.profile.id);
            }
            if done.source.id != done.profile.id && report.mode == TransferMode::Move {
                changed_test_ids.insert(done.source.id);
                changed_test_ids.insert(done.profile.id);
            }
        }
        for host in removed {
            crate::ssh::invalidate_profile(host.id);
            self.stop_host_tunnels(host.id);
            changed_test_ids.insert(host.id);
        }
        self.invalidate_dependent_tests(&changed_test_ids);
        self.stop_deleted_tunnels();
        let open = self.selected;
        let moved_to = open.and_then(|selected| {
            removed
                .iter()
                .any(|host| host.id == selected)
                .then(|| {
                    report
                        .done
                        .iter()
                        .find(|done| done.source.id == selected)
                        .map(|done| done.profile.id)
                })
                .flatten()
        });
        let overwritten_open = open.is_some_and(|selected| {
            report
                .done
                .iter()
                .any(|done| done.overwrote && done.profile.id == selected)
        });
        if let Some(next) = moved_to.or(open.filter(|_| overwritten_open))
            && !self
                .editor
                .as_ref()
                .is_some_and(crate::ui::HostEditor::has_unsaved_changes)
        {
            self.select(next);
            self.scroll_to_selected = true;
        } else {
            crate::ui::reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
        }
        self.collapsed_groups.unfold(report.target);
        if self.batch_mode {
            self.batch_mode = false;
            self.batch_selected.clear();
        }
    }

    fn report_transfer_status(
        &mut self,
        report: &TransferReport,
        target: &str,
        failed_writes: Vec<TrackedVaultWrite>,
        failed_orphans: Vec<HostProfile>,
        recovery_warning: Option<String>,
        recovery_contended: bool,
    ) {
        let count = report.done.len().to_string();
        let overwritten = report.done.iter().filter(|done| done.overwrote).count();
        let details = if overwritten + report.skipped.len() > 0 {
            format!(
                " {}",
                self.catalog.format(
                    "transfer_details",
                    &[
                        ("overwritten", &overwritten.to_string()),
                        ("skipped", &report.skipped.len().to_string()),
                    ],
                )
            )
        } else {
            String::new()
        };
        let warning_suffix = recovery_warning
            .as_deref()
            .map_or_else(String::new, |note| format!(" {note}"));
        if recovery_contended || !failed_orphans.is_empty() {
            let status_text = if let Some((alias, error)) = report.failed.first() {
                let total =
                    (report.done.len() + report.skipped.len() + report.failed.len()).to_string();
                let text = self.catalog.format(
                    "transfer_failed_some",
                    &[
                        ("done", count.as_str()),
                        ("total", total.as_str()),
                        ("target", target),
                        ("alias", alias.as_str()),
                        ("error", error.as_str()),
                    ],
                );
                format!("{text}{details}{warning_suffix}")
            } else {
                recovery_warning.unwrap_or_else(|| {
                    self.catalog
                        .text("transfer_err_orphan_rollback_scheduled")
                        .to_owned()
                })
            };
            if recovery_contended {
                self.start_vault_task(VaultTask::RecoverTransferWrites(
                    failed_writes,
                    status_text,
                    false,
                ));
            } else {
                self.start_vault_task(VaultTask::RollbackCreated(failed_orphans, status_text));
            }
            return;
        }
        if let Some((alias, error)) = report.failed.first() {
            let total =
                (report.done.len() + report.skipped.len() + report.failed.len()).to_string();
            let text = self.catalog.format(
                "transfer_failed_some",
                &[
                    ("done", count.as_str()),
                    ("total", total.as_str()),
                    ("target", target),
                    ("alias", alias.as_str()),
                    ("error", error.as_str()),
                ],
            );
            self.set_status(
                StatusKind::Error,
                format!("{text}{details}{warning_suffix}"),
            );
        } else if let Some(note) = recovery_warning {
            if !failed_writes.is_empty() {
                self.set_status(StatusKind::Error, note);
            } else if let Some(done) = report.done.iter().find(|done| done.source_left.is_some()) {
                let error = done.source_left.as_deref().unwrap_or_default();
                let source = self
                    .catalog
                    .text(HostGroup::of(&done.source).label_key())
                    .to_owned();
                let left = self.catalog.format(
                    "transfer_source_left",
                    &[
                        ("alias", done.source.alias.as_str()),
                        ("target", target),
                        ("source", source.as_str()),
                        ("error", error),
                    ],
                );
                self.set_status(StatusKind::Warning, format!("{left} {note}"));
            } else {
                let key = match report.mode {
                    TransferMode::Copy => "transfer_copied",
                    TransferMode::Move => "transfer_moved",
                };
                let text = self
                    .catalog
                    .format(key, &[("count", count.as_str()), ("target", target)]);
                self.set_status(StatusKind::Warning, format!("{text}{details} {note}"));
            }
        } else if let Some(done) = report.done.iter().find(|done| done.source_left.is_some()) {
            let error = done.source_left.as_deref().unwrap_or_default();
            let source = self
                .catalog
                .text(HostGroup::of(&done.source).label_key())
                .to_owned();
            self.set_status(
                StatusKind::Warning,
                self.catalog.format(
                    "transfer_source_left",
                    &[
                        ("alias", done.source.alias.as_str()),
                        ("target", target),
                        ("source", source.as_str()),
                        ("error", error),
                    ],
                ),
            );
        } else if report.done.is_empty() {
            self.set_status(
                StatusKind::Warning,
                self.catalog
                    .format("transfer_all_skipped", &[("target", target)]),
            );
        } else {
            let key = match report.mode {
                TransferMode::Copy => "transfer_copied",
                TransferMode::Move => "transfer_moved",
            };
            let text = self
                .catalog
                .format(key, &[("count", count.as_str()), ("target", target)]);
            self.set_status(StatusKind::Success, format!("{text}{details}"));
        }
    }

    pub(in crate::ui) fn finish_transfer(
        &mut self,
        mut report: TransferReport,
        tracked_writes: Vec<TrackedVaultWrite>,
    ) {
        let target = self.catalog.text(report.target.label_key()).to_owned();
        let mut recovery_warning: Option<String> = None;
        let mut failed_orphans: Vec<HostProfile> = Vec::new();
        let mut recovery_contended = false;
        let failed_writes: Vec<TrackedVaultWrite> = tracked_writes
            .iter()
            .filter(|write| {
                !report
                    .done
                    .iter()
                    .any(|done| done.profile.id == write.profile.id)
            })
            .cloned()
            .collect();
        if !report.done.is_empty() {
            let (store, removed, cred_cleanup_failed) =
                match self.commit_transfer_store_locked(&report, &failed_writes) {
                    Ok(saved) => saved,
                    Err(error) => {
                        self.recover_failed_transfer_commit(&mut report, tracked_writes, error);
                        return;
                    }
                };
            report.mark_committed();
            self.apply_committed_transfer_to_ui(store, &report, &removed);
            if !report.deferred_removals.is_empty() {
                let partial_orphans: Vec<HostProfile> = failed_writes
                    .iter()
                    .filter(|write| {
                        !write.overwrote
                            && !write.deleted
                            && write.profile.is_vault_host()
                            && !self.store.hosts.iter().any(|h| h.id == write.profile.id)
                    })
                    .map(|write| write.profile.clone())
                    .collect();
                let overwrite_notice =
                    format_remote_overwrites_notice(&self.catalog, &failed_writes);
                let sources = std::mem::take(&mut report.deferred_removals);
                let source_groups: HashMap<String, HostGroup> = sources
                    .iter()
                    .map(|host| (host.alias.clone(), HostGroup::of(host)))
                    .collect();
                let summary = MoveCleanupSummary {
                    target: report.target,
                    done_count: report.done.len(),
                    overwritten: report.done.iter().filter(|done| done.overwrote).count(),
                    skipped: report.skipped.len(),
                    failed: report.failed.clone(),
                    sources,
                    source_groups,
                    adopted: Vec::new(),
                    orphans: partial_orphans,
                    overwrite_notice,
                    cred_cleanup_failed,
                };
                self.start_vault_task(VaultTask::FinishMoveRemovals(summary));
                return;
            }
            if !cred_cleanup_failed.is_empty() {
                let aliases = cred_cleanup_failed.join(", ");
                let note = self
                    .catalog
                    .format("credentials_cleanup_retained", &[("aliases", &aliases)]);
                recovery_warning = Some(match recovery_warning {
                    Some(existing) => format!("{existing} {note}"),
                    None => note,
                });
            }
            failed_orphans = failed_writes
                .iter()
                .filter(|write| {
                    !write.overwrote
                        && !write.deleted
                        && write.profile.is_vault_host()
                        && !self.store.hosts.iter().any(|h| h.id == write.profile.id)
                })
                .map(|write| write.profile.clone())
                .collect();
        } else if !failed_writes.is_empty() {
            match persist_security_protection_once(&self.catalog, &failed_writes) {
                RecoveryAttempt::Done { store, orphans } => {
                    self.install_store_snapshot(store);
                    failed_orphans = orphans;
                }
                RecoveryAttempt::Contended => {
                    recovery_contended = true;
                }
                RecoveryAttempt::Failed {
                    store,
                    orphans,
                    warning,
                } => {
                    if let Some(store) = store {
                        self.install_store_snapshot(store);
                    }
                    let extra = match orphans {
                        RecoveryOrphans::Verified(orphans) => {
                            failed_orphans = orphans;
                            warning
                        }
                        RecoveryOrphans::Unverified(candidates) if !candidates.is_empty() => {
                            format_unverified_orphans_notice(&self.catalog, &warning, &candidates)
                        }
                        RecoveryOrphans::Unverified(_) => warning,
                    };
                    recovery_warning = Some(extra);
                }
            }
        }
        if let Some(overwrites) = format_remote_overwrites_notice(&self.catalog, &failed_writes) {
            recovery_warning = Some(match recovery_warning {
                Some(note) => format!("{overwrites} {note}"),
                None => overwrites,
            });
        }
        report.mark_committed();
        self.report_transfer_status(
            &report,
            &target,
            failed_writes,
            failed_orphans,
            recovery_warning,
            recovery_contended,
        );
    }

    pub(in crate::ui) fn finish_move_removals(
        &mut self,
        removal: RemovalReport,
        summary: MoveCleanupSummary,
    ) {
        let target = self.catalog.text(summary.target.label_key()).to_owned();
        let count = summary.done_count.to_string();
        let details = if summary.overwritten + summary.skipped > 0 {
            format!(
                " {}",
                self.catalog.format(
                    "transfer_details",
                    &[
                        ("overwritten", &summary.overwritten.to_string()),
                        ("skipped", &summary.skipped.to_string()),
                    ],
                )
            )
        } else {
            String::new()
        };
        let mut retained_sources: Vec<(String, String)> = removal.failed;
        let host_changed = self.catalog.text("host_changed").to_owned();
        for alias in summary.adopted.into_iter().chain(removal.adopted) {
            if !retained_sources.iter().any(|(name, _)| name == &alias) {
                retained_sources.push((alias, host_changed.clone()));
            }
        }
        let source_left_notice = (!retained_sources.is_empty()).then(|| {
            retained_sources
                .iter()
                .map(|(alias, error)| {
                    let source_group = summary
                        .source_groups
                        .get(alias)
                        .copied()
                        .or_else(|| {
                            summary
                                .sources
                                .iter()
                                .find(|host| host.alias == *alias)
                                .map(HostGroup::of)
                        })
                        .unwrap_or(HostGroup::Bitwarden);
                    let source = self.catalog.text(source_group.label_key()).to_owned();
                    self.catalog.format(
                        "transfer_source_left",
                        &[
                            ("alias", alias.as_str()),
                            ("target", target.as_str()),
                            ("source", source.as_str()),
                            ("error", error.as_str()),
                        ],
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
        });
        let cred_cleanup_notice = (!summary.cred_cleanup_failed.is_empty()).then(|| {
            let aliases = summary.cred_cleanup_failed.join(", ");
            self.catalog
                .format("credentials_cleanup_retained", &[("aliases", &aliases)])
        });
        let join_notices = |parts: &[Option<&str>]| -> String {
            parts
                .iter()
                .filter_map(|part| *part)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let combined_extra = join_notices(&[
            source_left_notice.as_deref(),
            summary.overwrite_notice.as_deref(),
            cred_cleanup_notice.as_deref(),
        ]);
        let extra_suffix = if combined_extra.is_empty() {
            String::new()
        } else {
            format!(" {combined_extra}")
        };
        if let Some((alias, error)) = summary.failed.first() {
            let total = (summary.done_count + summary.skipped + summary.failed.len()).to_string();
            let text = self.catalog.format(
                "transfer_failed_some",
                &[
                    ("done", count.as_str()),
                    ("total", total.as_str()),
                    ("target", target.as_str()),
                    ("alias", alias.as_str()),
                    ("error", error.as_str()),
                ],
            );
            let message = format!("{text}{details}{extra_suffix}");
            if !summary.orphans.is_empty() {
                self.start_vault_task(VaultTask::RollbackCreated(summary.orphans, message));
            } else {
                self.set_status(StatusKind::Error, message);
            }
        } else if !summary.orphans.is_empty() {
            let base = if combined_extra.is_empty() {
                self.catalog
                    .text("transfer_err_orphan_rollback_scheduled")
                    .to_owned()
            } else {
                combined_extra
            };
            self.start_vault_task(VaultTask::RollbackCreated(summary.orphans, base));
        } else if summary.overwrite_notice.is_some() {
            self.set_status(StatusKind::Error, combined_extra);
        } else if source_left_notice.is_some() {
            self.set_status(StatusKind::Warning, combined_extra);
        } else if let Some(cred_note) = cred_cleanup_notice {
            let text = self.catalog.format(
                "transfer_moved",
                &[("count", count.as_str()), ("target", target.as_str())],
            );
            self.set_status(StatusKind::Warning, format!("{text}{details} {cred_note}"));
        } else {
            let text = self.catalog.format(
                "transfer_moved",
                &[("count", count.as_str()), ("target", target.as_str())],
            );
            self.set_status(StatusKind::Success, format!("{text}{details}"));
        }
    }
}
