//! Single-host and batch deletion, mirror cleanup, and deferred local
//! credential cleanup retries.

use super::*;

struct MirrorCleanupTargets {
    candidates: Vec<(usize, bool)>,
    absent_secret_cleanups: Vec<(Uuid, String, Vec<crate::storage::PendingCredentialSlot>)>,
    retained: Vec<String>,
}

struct MirrorCleanupApplied {
    latest: HostStore,
    removed_ids: Vec<Uuid>,
    retained: Vec<String>,
    cred_failed: Vec<String>,
    refreshed: bool,
}

impl HostsApp {
    /// Retries persisting any unsaved rollback cleanup intents (under
    /// `write_lock()` alone) and executing queued local Credential Manager slot
    /// deletions (under `write_lock()` + `credentials.lock`).
    pub(super) fn retry_pending_credential_cleanups(&mut self) {
        if credentials::has_unsaved_cleanup_intents()
            && let Ok(Some(updated)) = credentials::flush_unsaved_cleanup_intents()
        {
            self.install_store_snapshot(updated);
        }
        let needs_store_drain = !self.store.pending_credential_cleanups.is_empty()
            || credentials::has_persisted_cleanup_pending();
        if needs_store_drain
            && let Ok(_locks) =
                crate::storage::acquire_write_and_credential_lock(Some(GUI_CRED_LOCK_TIMEOUT))
            && let Ok(mut latest) = HostStore::load()
        {
            if latest.pending_credential_cleanups.is_empty() {
                credentials::clear_persisted_cleanup_pending();
                if !self.store.pending_credential_cleanups.is_empty() {
                    self.install_store_snapshot(latest);
                }
            } else {
                let mut resolved = Vec::new();
                for entry in &mut latest.pending_credential_cleanups {
                    for slot in credentials::run_pending_slot_cleanup(entry) {
                        resolved.push((entry.host_id, slot));
                    }
                }
                if let Some(pruned) = credentials::prune_resolved_credential_cleanups(&resolved) {
                    if pruned.pending_credential_cleanups.is_empty() {
                        credentials::clear_persisted_cleanup_pending();
                    }
                    self.install_store_snapshot(pruned);
                }
            }
        }
        if credentials::has_unsaved_cleanup_intents()
            || credentials::has_persisted_cleanup_pending()
            || !self.store.pending_credential_cleanups.is_empty()
        {
            self.credential_cleanup_retry_at =
                Some(Instant::now() + std::time::Duration::from_secs(5));
            self.repaint_context
                .request_repaint_after(std::time::Duration::from_secs(5));
        } else {
            self.credential_cleanup_retry_at = None;
        }
    }

    pub(super) fn retry_pending_credential_cleanups_throttled(&mut self) {
        if !credentials::has_unsaved_cleanup_intents()
            && !credentials::has_persisted_cleanup_pending()
            && self.store.pending_credential_cleanups.is_empty()
        {
            self.credential_cleanup_retry_at = None;
            return;
        }
        if self
            .credential_cleanup_retry_at
            .is_some_and(|at| Instant::now() < at)
        {
            return;
        }
        self.retry_pending_credential_cleanups();
    }

    /// Retains completed remote vault deletions whose local mirror cleanup
    /// failed against `hosts.json` so they are retried locally without ever
    /// repeating the remote deletion.
    pub(super) fn retain_pending_mirror_cleanups(&mut self, items: &[transfer::DeletedVaultItem]) {
        for item in items {
            if !self
                .pending_mirror_cleanups
                .iter()
                .any(|existing| existing.host.id == item.host.id)
            {
                self.pending_mirror_cleanups.push(item.clone());
            }
        }
        if !self.pending_mirror_cleanups.is_empty() {
            self.mirror_cleanup_retry_at = Some(Instant::now() + std::time::Duration::from_secs(5));
            self.repaint_context
                .request_repaint_after(std::time::Duration::from_secs(5));
        }
    }

    /// Throttled local-only retry for completed remote vault deletions whose
    /// mirror or credential cleanup previously hit a storage error.
    pub(super) fn retry_pending_mirror_cleanups(&mut self) {
        if self.pending_mirror_cleanups.is_empty() || self.vault_job.is_some() {
            return;
        }
        if self
            .mirror_cleanup_retry_at
            .is_some_and(|at| Instant::now() < at)
        {
            return;
        }
        let items = self.pending_mirror_cleanups.clone();
        match self.remove_vault_mirrors_inner(&items, false) {
            MirrorCleanup::Ok {
                retained,
                cred_failed,
            } => {
                self.pending_mirror_cleanups.clear();
                self.mirror_cleanup_retry_at = None;
                if !retained.is_empty() || !cred_failed.is_empty() {
                    let mut parts = Vec::new();
                    if !retained.is_empty() {
                        let aliases = retained.join(", ");
                        parts.push(
                            self.catalog
                                .format("vault_delete_mirror_retained", &[("aliases", &aliases)]),
                        );
                    }
                    if !cred_failed.is_empty() {
                        let aliases = cred_failed.join(", ");
                        parts.push(self.catalog.format(
                            "vault_delete_credentials_retained",
                            &[("aliases", &aliases)],
                        ));
                    }
                    self.set_status(StatusKind::Warning, parts.join(" "));
                }
            }
            MirrorCleanup::StorageFailed => {
                self.mirror_cleanup_retry_at =
                    Some(Instant::now() + std::time::Duration::from_secs(5));
                self.repaint_context
                    .request_repaint_after(std::time::Duration::from_secs(5));
            }
        }
    }

    /// Formats any retained-mirror, deferred-storage-cleanup, or
    /// failed-credential-cleanup warnings to append to an error or warning message.
    pub(super) fn append_batch_delete_cleanup_notices(
        &self,
        mut base: String,
        plan: &transfer::BatchDeletePlan,
    ) -> String {
        if !plan.prior_retained.is_empty() {
            let aliases = plan.prior_retained.join(", ");
            let note = self
                .catalog
                .format("vault_delete_mirror_retained", &[("aliases", &aliases)]);
            base = format!("{base} {note}");
        }
        if !plan.pending_mirror_cleanups.is_empty() {
            let mut deferred = Vec::new();
            for item in &plan.pending_mirror_cleanups {
                if !deferred.contains(&item.host.alias) {
                    deferred.push(item.host.alias.clone());
                }
            }
            let aliases = deferred.join(", ");
            let note = self.catalog.format(
                "vault_delete_mirror_cleanup_deferred",
                &[("aliases", &aliases)],
            );
            base = format!("{base} {note}");
        }
        if !plan.prior_cleanup_failed.is_empty() {
            let aliases = plan.prior_cleanup_failed.join(", ");
            let note = self.catalog.format(
                "vault_delete_credentials_retained",
                &[("aliases", &aliases)],
            );
            base = format!("{base} {note}");
        }
        base
    }

    /// The host's item is in the provider's trash or archive: its mirror and
    /// local secrets go too (only if the mirror was not concurrently restored
    /// or modified since deletion started).
    pub(super) fn finish_vault_delete(
        &mut self,
        deleted: transfer::DeletedVaultItem,
        provider: VaultProvider,
    ) {
        match self.remove_vault_mirrors(std::slice::from_ref(&deleted)) {
            MirrorCleanup::StorageFailed => {
                self.retain_pending_mirror_cleanups(std::slice::from_ref(&deleted));
                let note = self.catalog.format(
                    "vault_delete_mirror_cleanup_deferred",
                    &[("aliases", deleted.host.alias.as_str())],
                );
                let combined = format!("{} {note}", self.status.text);
                self.set_status(StatusKind::Error, combined);
            }
            MirrorCleanup::Ok {
                retained,
                cred_failed,
            } if !retained.is_empty() || !cred_failed.is_empty() => {
                let mut parts = Vec::new();
                if !retained.is_empty() {
                    let aliases = retained.join(", ");
                    parts.push(
                        self.catalog
                            .format("vault_delete_mirror_retained", &[("aliases", &aliases)]),
                    );
                }
                if !cred_failed.is_empty() {
                    let aliases = cred_failed.join(", ");
                    parts.push(self.catalog.format(
                        "vault_delete_credentials_retained",
                        &[("aliases", &aliases)],
                    ));
                }
                self.set_status(StatusKind::Warning, parts.join(" "));
            }
            MirrorCleanup::Ok { .. } => {
                self.set_vault_status(services::HostGroup::of_provider(Some(provider)), |texts| {
                    texts.deleted
                });
            }
        }
    }

    /// Reconcile completed remote deletions and remove local secrets under a
    /// single `write_lock -> credential_lock` section, verifying revision,
    /// mirror state, jump dependents, and local secret digest before deleting
    /// so a concurrently restored, depended-on, or edited mirror and its new
    /// credentials are never destroyed. Exact ownership-verified credential
    /// cleanup slots are persisted atomically WITH mirror removal (and also
    /// processed when a concurrent refresh already removed the mirror) before
    /// deleting secrets, so storage conflicts can never drop retry records.
    pub(super) fn remove_vault_mirrors(
        &mut self,
        deleted: &[transfer::DeletedVaultItem],
    ) -> MirrorCleanup {
        self.remove_vault_mirrors_inner(deleted, true)
    }

    fn classify_mirror_cleanup_targets(
        latest: &HostStore,
        deleted: &[transfer::DeletedVaultItem],
    ) -> Result<MirrorCleanupTargets, String> {
        let mut candidates = Vec::new();
        let mut absent_secret_cleanups = Vec::new();
        let mut retained = Vec::new();
        for item in deleted {
            let Some(pos) = latest
                .hosts
                .iter()
                .position(|host| host.id == item.host.id && host.is_vault_host())
            else {
                // Concurrent refresh may have already removed the mirror without
                // deleting its local Credential Manager slots. Verify ownership
                // via the captured secret digest under the credential lock first.
                if !latest.hosts.iter().any(|host| host.id == item.host.id)
                    && let Some(expected_hash) = item.secret_hash
                {
                    let live_digest = transfer::local_secret_digest(&item.host)
                        .map_err(|error| error.to_string())?;
                    if live_digest == expected_hash {
                        let slots = credentials::snapshot_host_cleanup_slots(&item.host)
                            .map_err(|error| error.to_string())?;
                        if !slots.is_empty() {
                            absent_secret_cleanups.push((
                                item.host.id,
                                item.host.alias.clone(),
                                slots,
                            ));
                        }
                    }
                }
                continue;
            };
            let current = &latest.hosts[pos];
            let rev_matches = match (current.vault(), item.host.vault()) {
                (Some(curr_v), Some(old_v)) => {
                    crate::vault_hosts::same_revision(&curr_v.revision_date, &old_v.revision_date)
                }
                _ => false,
            };
            if !rev_matches || !item.host.matches_substantive(current) {
                retained.push(current.alias.clone());
                continue;
            }
            let delete_credentials = match item.secret_hash {
                Some(expected_hash) => {
                    let live_digest = transfer::local_secret_digest(current)
                        .map_err(|error| error.to_string())?;
                    if live_digest != expected_hash {
                        retained.push(current.alias.clone());
                        continue;
                    }
                    true
                }
                None => false,
            };
            candidates.push((pos, delete_credentials));
        }
        Ok(MirrorCleanupTargets {
            candidates,
            absent_secret_cleanups,
            retained,
        })
    }

    fn apply_mirror_removals_locked(
        &self,
        deleted: &[transfer::DeletedVaultItem],
    ) -> Result<MirrorCleanupApplied, String> {
        let _locks =
            crate::storage::acquire_write_and_credential_lock(Some(GUI_CRED_LOCK_TIMEOUT))?;
        let mut latest = HostStore::load().map_err(|error| error.to_string())?;
        let mut changed = false;
        for entry in &mut latest.pending_credential_cleanups {
            if !credentials::run_pending_slot_cleanup(entry).is_empty() {
                changed = true;
            }
        }
        let before_cleanups = latest.pending_credential_cleanups.len();
        latest
            .pending_credential_cleanups
            .retain(|entry| !entry.slots.is_empty());
        changed |= latest.pending_credential_cleanups.len() != before_cleanups;

        let MirrorCleanupTargets {
            candidates,
            absent_secret_cleanups,
            mut retained,
        } = Self::classify_mirror_cleanup_targets(&latest, deleted)?;
        let mut removable: HashSet<Uuid> = candidates
            .iter()
            .map(|&(pos, _)| latest.hosts[pos].id)
            .collect();
        loop {
            let previous = removable.len();
            let required: Vec<Uuid> = latest
                .hosts
                .iter()
                .filter(|host| !removable.contains(&host.id))
                .filter_map(|host| host.jump_host)
                .collect();
            removable.retain(|id| !required.contains(id));
            if removable.len() == previous {
                break;
            }
        }
        let mut delete_creds_map: HashMap<Uuid, bool> = HashMap::new();
        let mut present_secret_cleanups = Vec::new();
        for (pos, delete_creds) in candidates {
            let host = &latest.hosts[pos];
            if removable.contains(&host.id) {
                if delete_creds {
                    let slots = credentials::snapshot_host_cleanup_slots(host)
                        .map_err(|error| error.to_string())?;
                    if !slots.is_empty() {
                        present_secret_cleanups.push((host.id, host.alias.clone(), slots));
                    }
                }
                delete_creds_map.insert(host.id, delete_creds);
            } else {
                retained.push(host.alias.clone());
            }
        }
        let mut new_cleanup_targets: Vec<(Uuid, String)> = Vec::new();
        for (host_id, alias, slots) in present_secret_cleanups
            .into_iter()
            .chain(absent_secret_cleanups)
        {
            changed |= credentials::merge_pending_cleanup(
                &mut latest.pending_credential_cleanups,
                host_id,
                alias.clone(),
                slots,
            );
            if !new_cleanup_targets.iter().any(|(id, _)| *id == host_id) {
                new_cleanup_targets.push((host_id, alias));
            }
        }
        let mut removed_ids = Vec::new();
        if !removable.is_empty() {
            for &id in &removable {
                crate::vault_hosts::preserve_durable_floor_on_removal(&mut latest, id);
            }
            let mut remaining = Vec::with_capacity(latest.hosts.len());
            for host in latest.hosts.drain(..) {
                if delete_creds_map.remove(&host.id).is_some() {
                    removed_ids.push(host.id);
                } else {
                    remaining.push(host);
                }
            }
            latest.hosts = remaining;
            changed = true;
        }
        if changed {
            latest.save().map_err(|error| error.to_string())?;
        }
        let mut resolved = Vec::new();
        let mut cred_failed = Vec::new();
        for (target_id, alias) in &new_cleanup_targets {
            if let Some(entry) = latest
                .pending_credential_cleanups
                .iter_mut()
                .find(|entry| entry.host_id == *target_id)
            {
                for slot in credentials::run_pending_slot_cleanup(entry) {
                    resolved.push((*target_id, slot));
                }
                if !entry.slots.is_empty() && !cred_failed.contains(alias) {
                    cred_failed.push(alias.clone());
                }
            }
        }
        latest
            .pending_credential_cleanups
            .retain(|entry| !entry.slots.is_empty());
        if let Some(pruned) = credentials::prune_resolved_credential_cleanups(&resolved) {
            latest = pruned;
        }
        let refreshed = !self.store.same_revision(&latest);
        Ok(MirrorCleanupApplied {
            latest,
            removed_ids,
            retained,
            cred_failed,
            refreshed,
        })
    }

    pub(super) fn remove_vault_mirrors_inner(
        &mut self,
        deleted: &[transfer::DeletedVaultItem],
        report_storage_error: bool,
    ) -> MirrorCleanup {
        if deleted.is_empty() {
            return MirrorCleanup::Ok {
                retained: Vec::new(),
                cred_failed: Vec::new(),
            };
        }
        match self.apply_mirror_removals_locked(deleted) {
            Ok(MirrorCleanupApplied {
                latest,
                removed_ids,
                retained,
                cred_failed,
                refreshed,
            }) => {
                if self.store.theme != latest.theme {
                    theme::apply_theme(&self.repaint_context, latest.theme);
                }
                self.store = latest;
                self.clear_stale_credential_items();
                if !removed_ids.is_empty()
                    && self
                        .editor
                        .as_ref()
                        .is_some_and(|editor| removed_ids.contains(&editor.profile.id))
                {
                    self.pending_local_commit = None;
                    self.editor = None;
                }
                if refreshed {
                    reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
                    self.stop_deleted_tunnels();
                }
                if !removed_ids.is_empty() {
                    self.forget_removed_hosts(&removed_ids);
                }
                MirrorCleanup::Ok {
                    retained,
                    cred_failed,
                }
            }
            Err(error) => {
                if report_storage_error {
                    self.set_status_format("storage_error", &[("error", &error)]);
                }
                MirrorCleanup::StorageFailed
            }
        }
    }

    /// Captures the profile and local Credential Manager digest BEFORE opening
    /// the delete confirmation dialog so concurrent modifications while the
    /// dialog is open are rejected instead of silently adopted.
    pub(super) fn open_delete_prompt(&mut self) {
        let Some(id) = self.selected else {
            return;
        };
        if !self.check_host_action(HostAction::Delete(&[id])) {
            return;
        }
        let Some(profile) = self
            .store
            .served_hosts()
            .find(|host| host.id == id)
            .cloned()
        else {
            return;
        };
        if batch_has_external_dependents(&self.store.hosts, &HashSet::from([id])) {
            self.set_status_key("chain_in_use");
            return;
        }
        match transfer::snapshot_confirmed_local_deletes(&[profile]) {
            Ok(mut confirmed) if !confirmed.is_empty() => {
                self.delete_confirm_snapshot = Some(confirmed.swap_remove(0));
                self.delete_prompt = true;
            }
            Ok(_) => {}
            Err(error) => {
                self.set_status_format("credential_error", &[("error", &error)]);
            }
        }
    }

    pub(super) fn remove_selected(&mut self) {
        let Some(confirmed) = self.delete_confirm_snapshot.take() else {
            return;
        };
        if !self.check_host_action(HostAction::Delete(&[confirmed.host.id])) {
            return;
        }
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        if batch_has_external_dependents(&self.store.hosts, &HashSet::from([confirmed.host.id])) {
            self.set_status_key("chain_in_use");
            return;
        }
        let is_vault = confirmed.host.is_vault_host();
        let Some(current) = self.verify_confirmed_delete_snapshot(&confirmed, None, is_vault)
        else {
            return;
        };
        if current.is_vault_host() {
            self.start_vault_task(VaultTask::Delete(Box::new(
                transfer::ConfirmedLocalDelete {
                    host: current,
                    secret_hash: confirmed.secret_hash,
                },
            )));
        } else {
            let _ = self.remove_confirmed_local_hosts(&[confirmed]);
        }
    }

    pub(super) fn forget_removed_hosts(&mut self, ids: &[Uuid]) {
        let removed_set: HashSet<Uuid> = ids.iter().copied().collect();
        for id in ids {
            self.stop_host_tunnels(*id);
            crate::ssh::invalidate_profile(*id);
            self.batch_selected.remove(id);
        }
        self.invalidate_dependent_tests(&removed_set);
        if self.selected.is_some_and(|id| ids.contains(&id)) {
            self.selected = None;
            self.editor = None;
            reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
        }
    }

    /// Removes every confirmed local host whose jump dependents are gone AND
    /// whose persisted profile and Credential Manager digest still match the
    /// confirmed snapshot under `write_lock -> try_credential_lock`.
    pub(super) fn remove_confirmed_local_hosts(
        &mut self,
        confirmed: &[transfer::ConfirmedLocalDelete],
    ) -> bool {
        if confirmed.is_empty() {
            return true;
        }
        let _locks =
            match crate::storage::acquire_write_and_credential_lock(Some(GUI_CRED_LOCK_TIMEOUT)) {
                Ok(locks) => locks,
                Err(error) => {
                    self.set_status_format("storage_error", &[("error", &error)]);
                    return false;
                }
            };
        let latest = match HostStore::load() {
            Ok(store) => store,
            Err(error) => {
                self.set_status_format("storage_error", &[("error", &error.to_string())]);
                return false;
            }
        };
        let mut changed_detected = false;
        let mut eligible: Vec<HostProfile> = Vec::new();
        for item in confirmed {
            let Some(current) = latest
                .hosts
                .iter()
                .find(|host| host.id == item.host.id && !host.is_vault_host())
            else {
                continue;
            };
            if !item
                .host
                .matches_ignoring_verification_and_metadata(current)
                || transfer::local_secret_digest(current).ok() != Some(item.secret_hash)
            {
                changed_detected = true;
                continue;
            }
            eligible.push(current.clone());
        }
        let mut removable: HashSet<_> = eligible.iter().map(|host| host.id).collect();
        loop {
            let previous = removable.len();
            let required: Vec<_> = latest
                .hosts
                .iter()
                .filter(|host| !removable.contains(&host.id))
                .filter_map(|host| host.jump_host)
                .collect();
            removable.retain(|id| !required.contains(id));
            if removable.len() == previous {
                break;
            }
        }
        let profiles: Vec<_> = eligible
            .into_iter()
            .filter(|host| removable.contains(&host.id))
            .collect();
        if !profiles.is_empty() {
            let snapshots = match profiles
                .iter()
                .map(|host| credentials::snapshot_host(host).map(|snapshot| (host.id, snapshot)))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(snapshots) => snapshots,
                Err(error) => {
                    self.set_status_format("credential_error", &[("error", &error.to_string())]);
                    return false;
                }
            };
            for profile in &profiles {
                if let Err(error) = credentials::delete_host(profile) {
                    let error = with_rollback_error(
                        &self.catalog,
                        error.to_string(),
                        restore_credential_snapshots(&snapshots).err(),
                    );
                    self.set_status_format("credential_error", &[("error", &error)]);
                    return false;
                }
            }
            let removed: Vec<_> = profiles.iter().map(|host| host.id).collect();
            let mut updated = latest;
            updated.hosts.retain(|host| !removed.contains(&host.id));
            if let Err(error) = updated.save() {
                let error = with_rollback_error(
                    &self.catalog,
                    error.to_string(),
                    restore_credential_snapshots(&snapshots).err(),
                );
                self.set_status_format("storage_error", &[("error", &error)]);
                return false;
            }
            drop(_locks);
            self.install_store_snapshot(updated);
            self.forget_removed_hosts(&removed);
        } else {
            drop(_locks);
            self.install_store_snapshot(latest);
        }
        if changed_detected {
            self.set_status_key("host_changed");
            return false;
        }
        if removable.len() != confirmed.len() {
            self.set_status_key("chain_in_use");
            return false;
        }
        true
    }

    /// Removes any confirmed local host whose dependents are now gone (used on
    /// partial/interrupted/locked mixed batch deletion so removing a vault
    /// ancestor never leaves a confirmed local dependent dangling).
    pub(super) fn remove_unblocked_confirmed_locals(
        &mut self,
        locals: &mut Vec<transfer::ConfirmedLocalDelete>,
    ) {
        if locals.is_empty() {
            return;
        }
        let _ = self.remove_confirmed_local_hosts(locals);
        let remaining: HashSet<Uuid> = self.store.hosts.iter().map(|host| host.id).collect();
        locals.retain(|item| remaining.contains(&item.host.id));
    }

    pub(super) fn begin_batch_mode(&mut self) {
        self.batch_mode = true;
        self.batch_selected.clear();
        self.set_status_key("batch_select_hint");
    }

    pub(super) fn toggle_batch_selection(&mut self) {
        toggle_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
    }

    pub(super) fn cancel_batch_mode(&mut self) {
        self.batch_mode = false;
        self.batch_selected.clear();
        self.batch_delete_prompt = false;
        self.batch_delete_snapshot = None;
        self.batch_export_window_open = false;
        self.set_status_key("status_ready");
    }

    pub(super) fn request_batch_delete(&mut self) {
        retain_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
        if self.batch_selected.is_empty() {
            self.set_status_key("batch_nothing_selected");
            return;
        }
        let batch_ids: Vec<Uuid> = self.batch_selected.iter().copied().collect();
        if !self.check_host_action(HostAction::Delete(&batch_ids)) {
            return;
        }
        if batch_has_external_dependents(&self.store.hosts, &self.batch_selected) {
            self.set_status_key("chain_in_use");
            return;
        }
        let (vault_hosts, local_hosts): (Vec<_>, Vec<_>) = self
            .store
            .served_hosts()
            .filter(|host| self.batch_selected.contains(&host.id))
            .cloned()
            .partition(HostProfile::is_vault_host);
        let confirmed_vaults = match transfer::snapshot_confirmed_local_deletes(&vault_hosts) {
            Ok(confirmed) => confirmed,
            Err(error) => {
                self.set_status_format("credential_error", &[("error", &error)]);
                return;
            }
        };
        let confirmed_locals = match transfer::snapshot_confirmed_local_deletes(&local_hosts) {
            Ok(confirmed) => confirmed,
            Err(error) => {
                self.set_status_format("credential_error", &[("error", &error)]);
                return;
            }
        };
        self.batch_delete_snapshot = Some((confirmed_vaults, confirmed_locals));
        self.batch_delete_prompt = true;
    }

    /// Executes a confirmed batch deletion in dependency-ordered waves so
    /// every local intermediate is durably deleted before its vault jump
    /// ancestor is dispatched to the remote vault.
    pub(super) fn remove_batch(&mut self) {
        let Some((confirmed_vaults, confirmed_locals)) = self.batch_delete_snapshot.take() else {
            return;
        };
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        if confirmed_vaults.is_empty() && confirmed_locals.is_empty() {
            self.set_status_key("batch_nothing_selected");
            return;
        }
        let selected_ids: HashSet<Uuid> = confirmed_vaults
            .iter()
            .chain(confirmed_locals.iter())
            .map(|item| item.host.id)
            .collect();
        let selected_vec: Vec<Uuid> = selected_ids.iter().copied().collect();
        if !self.check_host_action(HostAction::Delete(&selected_vec)) {
            return;
        }
        if batch_has_external_dependents(&self.store.hosts, &selected_ids) {
            self.set_status_key("chain_in_use");
            return;
        }
        // Validate every confirmed vault and local snapshot against the
        // refreshed store + Credential Manager before mutating anything.
        let mut vault_hosts = Vec::with_capacity(confirmed_vaults.len());
        let mut confirmed_vault_secrets = HashMap::with_capacity(confirmed_vaults.len());
        for item in &confirmed_vaults {
            let Some(current) = self.verify_confirmed_delete_snapshot(item, Some(true), true)
            else {
                return;
            };
            confirmed_vault_secrets.insert(current.id, item.secret_hash);
            vault_hosts.push(current);
        }
        for item in &confirmed_locals {
            if self
                .verify_confirmed_delete_snapshot(item, Some(false), true)
                .is_none()
            {
                return;
            }
        }
        if vault_hosts.is_empty() {
            if !self.remove_confirmed_local_hosts(&confirmed_locals) {
                return;
            }
            self.set_status_key("batch_deleted");
            self.batch_mode = false;
            self.batch_selected.clear();
            return;
        }
        if self.vault_job_running() {
            self.set_status_key("busy");
            return;
        }
        let jump_map: HashMap<Uuid, Uuid> = vault_hosts
            .iter()
            .chain(confirmed_locals.iter().map(|item| &item.host))
            .filter_map(|host| host.jump_host.map(|jump| (host.id, jump)))
            .collect();
        self.batch_mode = false;
        self.batch_selected.clear();
        let plan = transfer::BatchDeletePlan {
            wave_vaults: Vec::new(),
            pending_vaults: vault_hosts,
            pending_locals: confirmed_locals,
            confirmed_vault_secrets,
            jump_map,
            pending_mirror_cleanups: Vec::new(),
            prior_failed: Vec::new(),
            prior_retained: Vec::new(),
            prior_cleanup_failed: Vec::new(),
        };
        self.advance_batch_delete(plan);
    }

    /// Runs the next wave of a staged mixed batch deletion:
    /// 1. Commits deletion of every confirmed local host that no remaining
    ///    pending vault host depends on.
    /// 2. If any local host survives (e.g. Credential Manager failure or
    ///    concurrent edit), prunes every pending vault ancestor it depends on
    ///    so no vault jump host is deleted while a local dependent remains.
    /// 3. Launches the next wave of leaf pending vault hosts (no pending local
    ///    OR other pending vault host depends on them), so every vault child's
    ///    mirror cleanup commits BEFORE its vault jump ancestor is dispatched.
    pub(super) fn advance_batch_delete(&mut self, mut plan: transfer::BatchDeletePlan) {
        let chain_in_use = self.catalog.text("chain_in_use").to_owned();
        loop {
            let (waiting_locals, ready_locals): (Vec<_>, Vec<_>) =
                std::mem::take(&mut plan.pending_locals)
                    .into_iter()
                    .partition(|local| {
                        plan.pending_vaults
                            .iter()
                            .any(|vault| depends_on(vault.id, local.host.id, &plan.jump_map))
                    });
            plan.pending_locals = waiting_locals;
            if !ready_locals.is_empty() {
                let ok = self.remove_confirmed_local_hosts(&ready_locals);
                let live_ids: HashSet<Uuid> = self.store.hosts.iter().map(|host| host.id).collect();
                let surviving: Vec<_> = ready_locals
                    .into_iter()
                    .filter(|item| live_ids.contains(&item.host.id))
                    .collect();
                if !surviving.is_empty() {
                    let local_reason = if !ok && !self.status.text.is_empty() {
                        self.status.text.clone()
                    } else {
                        chain_in_use.clone()
                    };
                    for item in &surviving {
                        push_batch_failure(
                            &mut plan.prior_failed,
                            item.host.id,
                            item.host.alias.clone(),
                            local_reason.clone(),
                        );
                    }
                    let mut pruned = Vec::new();
                    plan.pending_vaults.retain(|vault| {
                        let blocked = surviving
                            .iter()
                            .any(|local| depends_on(local.host.id, vault.id, &plan.jump_map));
                        if blocked {
                            pruned.push((vault.id, vault.alias.clone()));
                            false
                        } else {
                            true
                        }
                    });
                    for (id, alias) in pruned {
                        push_batch_failure(&mut plan.prior_failed, id, alias, chain_in_use.clone());
                    }
                }
            }
            if plan.pending_vaults.is_empty() {
                if !plan.pending_locals.is_empty() {
                    continue;
                }
                break;
            }
            let all_pending = std::mem::take(&mut plan.pending_vaults);
            let (waiting_vaults, ready_vaults): (Vec<_>, Vec<_>) =
                all_pending.iter().cloned().partition(|vault| {
                    plan.pending_locals
                        .iter()
                        .any(|local| depends_on(local.host.id, vault.id, &plan.jump_map))
                        || all_pending.iter().any(|other| {
                            other.id != vault.id && depends_on(other.id, vault.id, &plan.jump_map)
                        })
                });
            if ready_vaults.is_empty() {
                for vault in waiting_vaults {
                    push_batch_failure(
                        &mut plan.prior_failed,
                        vault.id,
                        vault.alias,
                        chain_in_use.clone(),
                    );
                }
                for local in std::mem::take(&mut plan.pending_locals) {
                    push_batch_failure(
                        &mut plan.prior_failed,
                        local.host.id,
                        local.host.alias,
                        chain_in_use.clone(),
                    );
                }
                break;
            }
            plan.pending_vaults = waiting_vaults;
            plan.wave_vaults = topological_delete_order(ready_vaults, &plan.jump_map);
            let remaining = (plan.wave_vaults.len() + plan.pending_vaults.len()).to_string();
            if self.start_vault_task(VaultTask::DeleteMany(plan)) {
                self.set_status_format("batch_deleting_items", &[("count", &remaining)]);
            }
            return;
        }
        self.finish_batch_delete_summary(&plan);
    }

    pub(super) fn format_batch_delete_storage_error(
        &self,
        storage_error: String,
        plan: &transfer::BatchDeletePlan,
    ) -> String {
        let base = if let Some((_, alias, error)) = plan.prior_failed.first() {
            let failed_summary = self.catalog.format(
                "batch_delete_item_failed",
                &[
                    ("count", &plan.prior_failed.len().to_string()),
                    ("alias", alias.as_str()),
                    ("error", error.as_str()),
                ],
            );
            format!("{failed_summary} {storage_error}")
        } else {
            storage_error
        };
        self.append_batch_delete_cleanup_notices(base, plan)
    }

    pub(super) fn finish_batch_vault_delete(
        &mut self,
        report: transfer::RemovalReport,
        mut plan: transfer::BatchDeletePlan,
    ) {
        for (alias, error) in report.failed {
            let id = plan
                .wave_vaults
                .iter()
                .find(|host| host.alias == alias)
                .map(|host| host.id)
                .unwrap_or_else(Uuid::new_v4);
            push_batch_failure(&mut plan.prior_failed, id, alias, error);
        }
        plan.pending_mirror_cleanups.extend(report.removed);
        match self.remove_vault_mirrors(&plan.pending_mirror_cleanups) {
            MirrorCleanup::StorageFailed => {
                self.retain_pending_mirror_cleanups(&plan.pending_mirror_cleanups);
                let message =
                    self.format_batch_delete_storage_error(self.status.text.clone(), &plan);
                self.set_status(StatusKind::Error, message);
                return;
            }
            MirrorCleanup::Ok {
                retained,
                cred_failed,
            } => {
                plan.pending_mirror_cleanups.clear();
                plan.prior_retained.extend(retained);
                plan.prior_cleanup_failed.extend(cred_failed);
            }
        }
        plan.wave_vaults.clear();
        if let Err(error) = self.refresh_hosts() {
            let storage_error = self.catalog.format("storage_error", &[("error", &error)]);
            let message = self.format_batch_delete_storage_error(storage_error, &plan);
            self.set_status(StatusKind::Error, message);
            return;
        }
        // Any host still in `self.store.hosts` after the wave (failed remotely
        // OR retained due to concurrent edit) blocks its pending vault ancestors.
        let chain_in_use = self.catalog.text("chain_in_use").to_owned();
        let live_ids: HashSet<Uuid> = self.store.hosts.iter().map(|host| host.id).collect();
        let pending_vault_ids: HashSet<Uuid> =
            plan.pending_vaults.iter().map(|vault| vault.id).collect();
        let mut blocked_vaults = Vec::new();
        plan.pending_vaults.retain(|vault| {
            let blocked = live_ids.iter().any(|&live_id| {
                live_id != vault.id
                    && !pending_vault_ids.contains(&live_id)
                    && !plan
                        .pending_locals
                        .iter()
                        .any(|local| local.host.id == live_id)
                    && depends_on(live_id, vault.id, &plan.jump_map)
            });
            if blocked {
                blocked_vaults.push((vault.id, vault.alias.clone()));
                false
            } else {
                true
            }
        });
        for (id, alias) in blocked_vaults {
            push_batch_failure(&mut plan.prior_failed, id, alias, chain_in_use.clone());
        }
        self.advance_batch_delete(plan);
    }

    pub(super) fn finish_batch_delete_summary(&mut self, plan: &transfer::BatchDeletePlan) {
        if let Some((_, alias, error)) = plan.prior_failed.first() {
            let base = self.catalog.format(
                "batch_delete_item_failed",
                &[
                    ("count", &plan.prior_failed.len().to_string()),
                    ("alias", alias.as_str()),
                    ("error", error.as_str()),
                ],
            );
            let message = self.append_batch_delete_cleanup_notices(base, plan);
            self.set_status(StatusKind::Error, message);
        } else if !plan.prior_retained.is_empty()
            || !plan.prior_cleanup_failed.is_empty()
            || !plan.pending_mirror_cleanups.is_empty()
        {
            let message = self
                .append_batch_delete_cleanup_notices(String::new(), plan)
                .trim_start()
                .to_owned();
            self.set_status(StatusKind::Warning, message);
        } else {
            self.set_status_key("batch_deleted");
        }
    }
}
