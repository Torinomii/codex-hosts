//! Background vault job spawning, outcome polling, and unlock-prompt handoff.

use crate::storage::HostStore;

use super::*;

impl HostsApp {
    fn refresh_vault_access_from_store(&self, access: &mut VaultAccess, fresh: HostStore) {
        access.memory =
            self.vault_session_for(fresh.bitwarden.profile.as_ref().map(|profile| profile.id));
        access.max_age = fresh.bitwarden.sync_max_age_seconds;
        access.folder = fresh
            .bitwarden
            .profile
            .as_ref()
            .and_then(|profile| profile.folder_id);
        access.onepassword = Some(fresh.onepassword);
        access.settings = fresh.bitwarden;
    }

    fn flush_batch_delete_progress(
        &mut self,
        plan: &mut transfer::BatchDeletePlan,
        progress: &std::sync::Arc<std::sync::Mutex<transfer::RemovalProgress>>,
    ) -> bool {
        let already_removed = progress
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .removed
            .clone();
        plan.pending_mirror_cleanups.extend(already_removed);
        let mut storage_failed = false;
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
                    self.retain_pending_mirror_cleanups(&plan.pending_mirror_cleanups);
                    storage_failed = true;
                }
            }
        }
        self.remove_unblocked_confirmed_locals(&mut plan.pending_locals);
        storage_failed
    }

    fn spawn_vault_refresh(
        &self,
        reporter: &Reporter,
        access: VaultAccess,
        quiet: bool,
    ) -> VaultJob {
        let VaultAccess {
            settings,
            memory,
            max_age,
            ..
        } = access;
        let bitwarden_profile_id = settings.profile.as_ref().map(|p| p.id);
        let job = vault_job(reporter, settings, move |account| {
            let mut vault = if quiet {
                let key = match memory {
                    Some(key) => Some(key),
                    None => session::load_non_consuming(&account.profile)?,
                };
                account.vault(Some(key.ok_or(VaultError::Locked)?))
            } else {
                unlocked(&account, memory)?
            };
            let (result, _) = block_on(crate::bitwarden::refresh_store(
                &account, &mut vault, max_age,
            ))??;
            let dest = crate::storage::VaultDestination::Bitwarden {
                profile_id: account.id(),
                folder_id: account.profile.folder_id,
            };
            Ok(VaultOutcome::Refreshed(result, dest))
        });
        VaultJob {
            kind: VaultTaskKind::Refresh { quiet },
            provider: Some(VaultProvider::Bitwarden),
            bitwarden_profile_id,
            job,
        }
    }

    fn spawn_vault_save(
        &mut self,
        reporter: &Reporter,
        mut access: VaultAccess,
        write: HostWrite,
        destination: Option<crate::storage::VaultDestination>,
    ) -> Option<VaultJob> {
        let provider = write.provider;
        let effective_dest = destination
            .or_else(|| crate::storage::VaultDestination::current_for(&self.store, provider));
        let pinned_bw = match &effective_dest {
            Some(crate::storage::VaultDestination::Bitwarden {
                profile_id,
                folder_id,
            }) => Some((*profile_id, *folder_id)),
            _ => None,
        };
        let pinned_op = match &effective_dest {
            Some(crate::storage::VaultDestination::OnePassword {
                account_id,
                vault_id,
            }) => Some((account_id.clone(), vault_id.clone())),
            _ => None,
        };
        match crate::storage::HostStore::load() {
            Ok(fresh) => {
                if !fresh.provider_enabled(provider) {
                    let key = match provider {
                        VaultProvider::Bitwarden => "bw_err_disabled",
                        VaultProvider::OnePassword => "op_err_disabled",
                    };
                    self.editor_save_failed(self.catalog.text(key).to_owned());
                    return None;
                }
                if let Some(dest) = effective_dest.as_ref()
                    && !dest.matches_location(&fresh)
                {
                    self.editor_save_failed(
                        self.catalog.text("transfer_target_changed").to_owned(),
                    );
                    return None;
                }
                self.refresh_vault_access_from_store(&mut access, fresh);
            }
            Err(error) => {
                self.editor_save_failed(
                    self.catalog
                        .format("storage_error", &[("error", &error.to_string())]),
                );
                return None;
            }
        }
        let pending_floor = self.pending_vault_save.as_ref().and_then(|plan| {
            let floor = crate::storage::VaultSecurityFloor {
                codex_hidden: plan.profile.advanced.codex_hidden,
                require_call_approval: plan.profile.advanced.require_call_approval,
            };
            (!floor.is_empty()).then(|| crate::storage::PendingVaultSecurityFloor {
                token: Uuid::new_v4(),
                item_id: write.item_id,
                base_revision: (!write.expected_revision.is_empty())
                    .then(|| write.expected_revision.clone()),
                written_revision: None,
                destination: effective_dest.clone(),
                provider,
                alias: plan.profile.alias.clone(),
                protocol: plan.profile.protocol,
                address: plan.profile.address.trim().to_owned(),
                port: plan.profile.port,
                username: plan.profile.username.trim().to_owned(),
                floor,
            })
        });
        let pending_token = pending_floor.as_ref().map(|entry| entry.token);
        let tighten_existing = write
            .item_id
            .and_then(|id| self.pending_vault_save.as_ref().map(|plan| (id, plan)))
            .and_then(|(id, plan)| {
                let delta = crate::storage::VaultSecurityFloor {
                    codex_hidden: plan.profile.advanced.codex_hidden
                        && !plan.original.advanced.codex_hidden,
                    require_call_approval: plan.profile.advanced.require_call_approval
                        && !plan.original.advanced.require_call_approval,
                };
                (!delta.is_empty() || pending_floor.is_some())
                    .then(|| (id, plan.original.clone(), delta))
            });
        let outcome_dest = effective_dest.clone();
        let expected_revision = write.expected_revision.clone();
        let kind_write = write.clone_without_password();
        let bitwarden_profile_id = access.settings.profile.as_ref().map(|p| p.id);
        let completed_save = std::sync::Arc::new(std::sync::Mutex::new(None));
        let record_saved = std::sync::Arc::clone(&completed_save);
        let job = vaults_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            access,
            vec![provider],
            move |vaults, _| {
                let target_pin = crate::vault_hosts::TransferTargetPin {
                    provider,
                    pinned_bw,
                    pinned_op: pinned_op.as_ref(),
                };
                let pre_write_undo = if let Some((id, original, delta)) = tighten_existing.as_ref()
                {
                    crate::vault_hosts::tighten_editor_mirror(
                        &target_pin,
                        *id,
                        original,
                        *delta,
                        pending_floor.as_ref(),
                    )?
                } else if let Some(pending) = pending_floor.as_ref() {
                    crate::vault_hosts::record_pending_security_floor(&target_pin, pending)?;
                    crate::vault_hosts::PreWriteUndo::default()
                } else {
                    crate::vault_hosts::verify_vault_write_target(&target_pin)?;
                    crate::vault_hosts::PreWriteUndo::default()
                };
                let (key, facts) = match vaults.save(write) {
                    Ok(saved) => saved,
                    Err(error) => {
                        if error.no_remote_write_attempted() {
                            crate::vault_hosts::revert_pre_write_undo(
                                pending_token,
                                &pre_write_undo,
                            );
                        }
                        return Err(error);
                    }
                };
                let pre_write_floor = pre_write_undo.applied_mirror_floor();
                *record_saved
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(CompletedVaultSave {
                    key: key.clone(),
                    facts: facts.clone(),
                    expected_revision: expected_revision.clone(),
                    pre_write_floor,
                    pending_token,
                    destination: outcome_dest.clone(),
                });
                if let Some(pending) = pending_floor.as_ref() {
                    crate::vault_hosts::promote_pending_security_floor(
                        pending.token,
                        key.id,
                        Some(&facts.revision),
                        pending.floor,
                    )
                    .map_err(JobError::Other)?;
                }
                Ok(VaultOutcome::Saved {
                    key,
                    facts,
                    expected_revision,
                    pre_write_floor,
                    pending_token,
                    destination: outcome_dest,
                })
            },
        );
        Some(VaultJob {
            kind: VaultTaskKind::Save(
                kind_write,
                self.pending_vault_save.as_ref().map(|plan| plan.id),
                effective_dest,
                completed_save,
            ),
            provider: Some(provider),
            bitwarden_profile_id,
            job,
        })
    }

    fn spawn_vault_delete(
        &mut self,
        reporter: &Reporter,
        mut access: VaultAccess,
        confirmed: transfer::ConfirmedLocalDelete,
    ) -> Option<VaultJob> {
        let provider = confirmed.host.vault_provider().unwrap_or_default();
        match crate::storage::HostStore::load() {
            Ok(fresh) => {
                if !fresh.serves(&confirmed.host) {
                    let key = match provider {
                        VaultProvider::Bitwarden => "bw_err_disabled",
                        VaultProvider::OnePassword => "op_err_disabled",
                    };
                    self.set_status_key(key);
                    return None;
                }
                if crate::ui::batch_has_external_dependents(
                    &fresh.hosts,
                    &HashSet::from([confirmed.host.id]),
                ) {
                    self.set_status_key("chain_in_use");
                    return None;
                }
                let Some(current) = fresh.hosts.iter().find(|h| h.id == confirmed.host.id) else {
                    self.set_status_key("host_changed");
                    return None;
                };
                if !confirmed.host.matches_substantive(current) {
                    self.set_status_key("host_changed");
                    return None;
                }
                match transfer::snapshot_local_secret_digest(current) {
                    Ok(digest) if digest == confirmed.secret_hash => {}
                    Ok(_) => {
                        self.set_status_key("host_changed");
                        return None;
                    }
                    Err(error) => {
                        self.set_status_format("credential_error", &[("error", &error)]);
                        return None;
                    }
                }
                self.refresh_vault_access_from_store(&mut access, fresh);
            }
            Err(error) => {
                self.set_status_format("storage_error", &[("error", &error.to_string())]);
                return None;
            }
        }
        let delete_confirmed = confirmed.clone();
        let bitwarden_profile_id = access.settings.profile.as_ref().map(|p| p.id);
        let completed = std::sync::Arc::new(std::sync::Mutex::new(None));
        let record_completed = std::sync::Arc::clone(&completed);
        let job = vaults_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            access,
            vec![provider],
            move |vaults, catalog| {
                let fresh = crate::storage::HostStore::load().map_err(|error| {
                    JobError::Other(
                        catalog.format("storage_error", &[("error", &error.to_string())]),
                    )
                })?;
                let Some(current) = fresh
                    .hosts
                    .iter()
                    .find(|h| h.id == delete_confirmed.host.id)
                else {
                    return Err(JobError::Other(catalog.text("host_changed").to_owned()));
                };
                if !delete_confirmed.host.matches_substantive(current) {
                    return Err(JobError::Other(catalog.text("host_changed").to_owned()));
                }
                if crate::ui::batch_has_external_dependents(
                    &fresh.hosts,
                    &HashSet::from([delete_confirmed.host.id]),
                ) {
                    return Err(JobError::Other(catalog.text("chain_in_use").to_owned()));
                }
                let guard = crate::vault_hosts::DeleteLocalGuard {
                    require_unadopted: false,
                    check_dependents: true,
                    confirmed_profile: Some(delete_confirmed.host.clone()),
                    confirmed_secret_digest: Some(delete_confirmed.secret_hash),
                };
                vaults.remove_guarded(&delete_confirmed.host, &guard)?;
                let deleted = transfer::DeletedVaultItem {
                    host: delete_confirmed.host,
                    secret_hash: Some(delete_confirmed.secret_hash),
                };
                *record_completed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(deleted.clone());
                Ok(VaultOutcome::Deleted(Box::new(deleted)))
            },
        );
        Some(VaultJob {
            kind: VaultTaskKind::Delete(Box::new(confirmed), completed),
            provider: Some(provider),
            bitwarden_profile_id,
            job,
        })
    }

    fn spawn_vault_transfer(
        &mut self,
        reporter: &Reporter,
        mut access: VaultAccess,
        request: transfer::TransferRequest,
    ) -> Option<VaultJob> {
        if let Err(err) = request.verify_pinned_targets(&self.store) {
            self.set_status_key(err.message_key());
            return None;
        }
        match crate::storage::HostStore::load() {
            Ok(fresh) => {
                if let Err(err) = request.verify_fresh_before_start(&fresh) {
                    self.set_status_key(err.message_key());
                    return None;
                }
                self.refresh_vault_access_from_store(&mut access, fresh);
            }
            Err(error) => {
                self.set_status_format("storage_error", &[("error", &error.to_string())]);
                return None;
            }
        }
        let providers = [VaultProvider::Bitwarden, VaultProvider::OnePassword]
            .into_iter()
            .filter(|provider| request.involves(*provider))
            .collect::<Vec<_>>();
        let provider = providers.first().copied();
        let bitwarden_profile_id = access.settings.profile.as_ref().map(|p| p.id);
        let tracked_writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let tracked = std::sync::Arc::clone(&tracked_writes);
        let kind_req = request.clone();
        let job = vaults_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            access,
            providers,
            move |vaults, catalog| {
                let report = transfer::run_tracked(
                    &request,
                    vaults,
                    Some(&tracked),
                    catalog,
                    |error, err_provider| word_for(catalog, error, err_provider),
                )?;
                Ok(VaultOutcome::Transferred(
                    report,
                    vaults.onepassword_result(),
                ))
            },
        );
        Some(VaultJob {
            kind: VaultTaskKind::Transfer(kind_req, tracked_writes),
            provider,
            bitwarden_profile_id,
            job,
        })
    }

    fn spawn_vault_delete_many(
        &mut self,
        reporter: &Reporter,
        mut access: VaultAccess,
        plan: transfer::BatchDeletePlan,
    ) -> Option<VaultJob> {
        match crate::storage::HostStore::load() {
            Ok(fresh) => self.refresh_vault_access_from_store(&mut access, fresh),
            Err(error) => {
                self.set_status_format("storage_error", &[("error", &error.to_string())]);
                return None;
            }
        }
        let mut providers = plan
            .wave_vaults
            .iter()
            .filter_map(HostProfile::vault_provider)
            .collect::<Vec<_>>();
        providers.sort_by_key(|provider| *provider != VaultProvider::Bitwarden);
        providers.dedup();
        let provider = providers.first().copied();
        let bitwarden_profile_id = access.settings.profile.as_ref().map(|p| p.id);
        let progress =
            std::sync::Arc::new(std::sync::Mutex::new(transfer::RemovalProgress::default()));
        let tracked = std::sync::Arc::clone(&progress);
        let delete_hosts = plan.wave_vaults.clone();
        let guard_jumps = plan.jump_map.clone();
        let guard_secrets = plan.confirmed_vault_secrets.clone();
        let kind_plan = plan.clone();
        let job = vaults_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            access,
            providers,
            move |vaults, catalog| {
                let chain_in_use = catalog.text("chain_in_use").to_owned();
                let guard = transfer::ChainGuard {
                    reason: &chain_in_use,
                    jump_map: &guard_jumps,
                    check_live_store: true,
                    confirmed_secret_digests: Some(&guard_secrets),
                };
                let report = transfer::remove_items_with_chain_guard(
                    &delete_hosts,
                    vaults,
                    Some(&tracked),
                    catalog,
                    guard,
                    |error, err_provider| word_for(catalog, error, err_provider),
                )?;
                Ok(VaultOutcome::DeletedMany(
                    report,
                    plan,
                    vaults.onepassword_result(),
                ))
            },
        );
        Some(VaultJob {
            kind: VaultTaskKind::DeleteMany(kind_plan, progress),
            provider,
            bitwarden_profile_id,
            job,
        })
    }

    fn spawn_finish_move_removals(
        &self,
        reporter: &Reporter,
        mut access: VaultAccess,
        summary: transfer::MoveCleanupSummary,
    ) -> VaultJob {
        if let Ok(fresh) = crate::storage::HostStore::load() {
            self.refresh_vault_access_from_store(&mut access, fresh);
        }
        let hosts = summary.sources.clone();
        let mut providers = hosts
            .iter()
            .filter_map(HostProfile::vault_provider)
            .collect::<Vec<_>>();
        providers.sort_by_key(|provider| *provider != VaultProvider::Bitwarden);
        providers.dedup();
        let provider = providers.first().copied();
        let bitwarden_profile_id = access.settings.profile.as_ref().map(|p| p.id);
        let progress =
            std::sync::Arc::new(std::sync::Mutex::new(transfer::RemovalProgress::default()));
        let tracked = std::sync::Arc::clone(&progress);
        let kind_summary = summary.clone();
        let job = vaults_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            access,
            providers,
            move |vaults, catalog| {
                let report = transfer::remove_moved_sources(
                    &hosts,
                    vaults,
                    Some(&tracked),
                    catalog,
                    |error, err_provider| word_for(catalog, error, err_provider),
                )?;
                Ok(VaultOutcome::FinishedMoveRemovals(
                    report,
                    summary,
                    vaults.onepassword_result(),
                ))
            },
        );
        VaultJob {
            kind: VaultTaskKind::FinishMoveRemovals(kind_summary, progress),
            provider,
            bitwarden_profile_id,
            job,
        }
    }

    fn spawn_rollback_created(
        &mut self,
        reporter: &Reporter,
        mut access: VaultAccess,
        mut hosts: Vec<HostProfile>,
        commit_error: String,
    ) -> Option<VaultJob> {
        let mut adopted_before_start = Vec::new();
        match crate::storage::HostStore::load() {
            Ok(fresh) => {
                hosts.retain(|host| {
                    if fresh.hosts.iter().any(|h| h.id == host.id) {
                        adopted_before_start.push(host.alias.clone());
                        false
                    } else {
                        true
                    }
                });
                self.refresh_vault_access_from_store(&mut access, fresh);
            }
            Err(error) => {
                let error_text = error.to_string();
                let message = self.catalog.format(
                    "transfer_err_rollback_verify",
                    &[("base", &commit_error), ("error", &error_text)],
                );
                self.set_status_format("storage_error", &[("error", &message)]);
                return None;
            }
        }
        let commit_error = transfer::append_adopted_rollback_notice(
            &self.catalog,
            &commit_error,
            &adopted_before_start,
        );
        if hosts.is_empty() {
            self.set_status_format("storage_error", &[("error", &commit_error)]);
            return None;
        }
        let mut providers = hosts
            .iter()
            .filter_map(HostProfile::vault_provider)
            .collect::<Vec<_>>();
        providers.sort_by_key(|provider| *provider != VaultProvider::Bitwarden);
        providers.dedup();
        let provider = providers.first().copied();
        let bitwarden_profile_id = access.settings.profile.as_ref().map(|p| p.id);
        let progress =
            std::sync::Arc::new(std::sync::Mutex::new(transfer::RemovalProgress::default()));
        let tracked = std::sync::Arc::clone(&progress);
        let rollback_hosts = hosts.clone();
        let kind_error = commit_error.clone();
        let job = vaults_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            access,
            providers,
            move |vaults, catalog| {
                let report = transfer::remove_unadopted_items(
                    &rollback_hosts,
                    vaults,
                    Some(&tracked),
                    catalog,
                    |error, err_provider| word_for(catalog, error, err_provider),
                )?;
                Ok(VaultOutcome::RolledBackCreated(
                    report,
                    commit_error,
                    vaults.onepassword_result(),
                ))
            },
        );
        Some(VaultJob {
            kind: VaultTaskKind::RollbackCreated(hosts, kind_error, progress),
            provider,
            bitwarden_profile_id,
            job,
        })
    }

    fn spawn_recover_transfer_writes(
        reporter: &Reporter,
        writes: Vec<transfer::TrackedVaultWrite>,
        error: String,
        as_storage_error: bool,
    ) -> VaultJob {
        let job_catalog = reporter.catalog.clone();
        let recovered = std::sync::Arc::new(std::sync::Mutex::new(None));
        let record_recovered = std::sync::Arc::clone(&recovered);
        let kind = VaultTaskKind::RecoverTransferWrites(
            writes.clone(),
            error.clone(),
            as_storage_error,
            recovered,
        );
        let job = spawn_job(
            reporter.repaint.clone(),
            reporter.catalog.clone(),
            move || {
                let (orphans, warning) =
                    transfer::persist_security_protection_worker(&job_catalog, &writes);
                *record_recovered
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some((orphans.clone(), warning.clone()));
                Ok(Ok(VaultOutcome::RecoveredTransferWrites {
                    orphans,
                    warning,
                    error,
                    as_storage_error,
                }))
            },
        );
        VaultJob {
            kind,
            provider: None,
            bitwarden_profile_id: None,
            job,
        }
    }

    pub(in crate::ui) fn start_vault_task(&mut self, task: VaultTask) -> bool {
        if self.vault_job.is_some() {
            self.set_status_key("busy");
            return false;
        }
        let settings = self.store.bitwarden.clone();
        let reporter = self.reporter();
        let access = VaultAccess {
            memory: self.vault_session_for(settings.profile.as_ref().map(|profile| profile.id)),
            max_age: settings.sync_max_age_seconds,
            folder: settings
                .profile
                .as_ref()
                .and_then(|profile| profile.folder_id),
            onepassword: Some(self.store.onepassword.clone()),
            settings,
        };
        let spawned = match task {
            VaultTask::Refresh { quiet } => {
                Some(self.spawn_vault_refresh(&reporter, access, quiet))
            }
            VaultTask::Save(write, destination) => {
                self.spawn_vault_save(&reporter, access, write, destination)
            }
            VaultTask::Delete(confirmed) => self.spawn_vault_delete(&reporter, access, *confirmed),
            VaultTask::Transfer(request) => self.spawn_vault_transfer(&reporter, access, request),
            VaultTask::DeleteMany(plan) => self.spawn_vault_delete_many(&reporter, access, plan),
            VaultTask::FinishMoveRemovals(summary) => {
                Some(self.spawn_finish_move_removals(&reporter, access, summary))
            }
            VaultTask::RollbackCreated(hosts, commit_error) => {
                self.spawn_rollback_created(&reporter, access, hosts, commit_error)
            }
            VaultTask::RecoverTransferWrites(writes, error, as_storage_error) => Some(
                Self::spawn_recover_transfer_writes(&reporter, writes, error, as_storage_error),
            ),
        };
        let Some(job) = spawned else {
            return false;
        };
        self.vault_job = Some(job);
        true
    }

    fn handle_vault_outcome(
        &mut self,
        kind: VaultTaskKind,
        provider: Option<VaultProvider>,
        outcome: VaultOutcome,
    ) {
        match outcome {
            VaultOutcome::Refreshed(reconciled, destination) => {
                if let Err(error) = self.refresh_hosts() {
                    self.set_status_format("storage_error", &[("error", &error)]);
                    return;
                }
                let live_dest = crate::storage::VaultDestination::current_for(
                    &self.store,
                    VaultProvider::Bitwarden,
                );
                if live_dest.as_ref() != Some(&destination) {
                    return;
                }
                self.vault_state = Some(VaultState::Unlocked);
                self.vault_note = Some(if reconciled.hosts == 0 {
                    self.catalog.text("vault_section_empty").to_owned()
                } else {
                    String::new()
                });
                self.vault_problems = reconciled.problems.clone();
                self.vault_problems_dest = Some(destination);
                let count = reconciled.hosts.to_string();
                let problems = reconciled.problems.len().to_string();
                let quiet = matches!(kind, VaultTaskKind::Refresh { quiet: true });
                if !quiet || !reconciled.problems.is_empty() {
                    self.set_status_format(
                        if reconciled.problems.is_empty() {
                            "vault_refreshed"
                        } else {
                            "vault_refreshed_with_problems"
                        },
                        &[("count", &count), ("problems", &problems)],
                    );
                }
            }
            VaultOutcome::Saved {
                key,
                facts,
                expected_revision,
                pre_write_floor,
                pending_token,
                destination,
            } => {
                self.finish_vault_save(
                    &key,
                    &facts,
                    &expected_revision,
                    pre_write_floor,
                    pending_token,
                    destination,
                );
            }
            VaultOutcome::Deleted(deleted) => {
                self.finish_vault_delete(*deleted, provider.unwrap_or_default());
            }
            VaultOutcome::Transferred(report, op_result) => {
                if let Some(result) = op_result {
                    self.onepassword.note_result(result.err());
                }
                let tracked_writes = match kind {
                    VaultTaskKind::Transfer(_, tracked) => tracked
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clone(),
                    _ => Vec::new(),
                };
                self.finish_transfer(report, tracked_writes);
            }
            VaultOutcome::DeletedMany(report, plan, op_result) => {
                if let Some(result) = op_result {
                    self.onepassword.note_result(result.err());
                }
                self.finish_batch_vault_delete(report, plan);
            }
            VaultOutcome::FinishedMoveRemovals(report, summary, op_result) => {
                if let Some(result) = op_result {
                    self.onepassword.note_result(result.err());
                }
                self.finish_move_removals(report, summary);
            }
            VaultOutcome::RolledBackCreated(report, commit_error, op_result) => {
                if let Some(result) = op_result {
                    self.onepassword.note_result(result.err());
                }
                let base = transfer::append_adopted_rollback_notice(
                    &self.catalog,
                    &commit_error,
                    &report.adopted,
                );
                if let Some((alias, reason)) = report.failed.first() {
                    let message = self.catalog.format(
                        "transfer_err_rollback_item_failed",
                        &[
                            ("base", &base),
                            ("alias", alias.as_str()),
                            ("error", reason.as_str()),
                        ],
                    );
                    self.set_status_format("storage_error", &[("error", &message)]);
                } else {
                    self.set_status_format("storage_error", &[("error", &base)]);
                }
            }
            VaultOutcome::RecoveredTransferWrites {
                orphans,
                warning,
                error,
                as_storage_error,
            } => {
                self.finish_recovered_transfer_writes(orphans, warning, error, as_storage_error);
            }
        }
    }

    fn handle_vault_failure(
        &mut self,
        kind: VaultTaskKind,
        provider: Option<VaultProvider>,
        text: String,
        rollback_error_key: &'static str,
    ) {
        match kind {
            VaultTaskKind::Save(_, _, _, completed_save) => {
                if let Some(saved) = completed_save
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    self.finish_vault_save(
                        &saved.key,
                        &saved.facts,
                        &saved.expected_revision,
                        saved.pre_write_floor,
                        saved.pending_token,
                        saved.destination,
                    );
                } else {
                    self.editor_save_failed(text);
                }
            }
            VaultTaskKind::Delete(_, completed) => {
                if let Some(deleted) = completed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    self.finish_vault_delete(deleted, provider.unwrap_or_default());
                } else {
                    self.set_status(crate::ui::status::StatusKind::Error, text);
                }
            }
            VaultTaskKind::Transfer(_, tracked_writes) => {
                let writes = tracked_writes
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                self.recover_aborted_transfer_vault_writes(&writes, text);
            }
            VaultTaskKind::DeleteMany(mut plan, progress) => {
                let _ = self.flush_batch_delete_progress(&mut plan, &progress);
                let message = self.append_batch_delete_cleanup_notices(text, &plan);
                self.set_status(crate::ui::status::StatusKind::Error, message);
            }
            VaultTaskKind::FinishMoveRemovals(summary, progress) => {
                let snapshot = progress
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let handled_ids: HashSet<Uuid> = snapshot
                    .removed
                    .iter()
                    .map(|item| item.host.id)
                    .chain(snapshot.adopted_ids.iter().copied())
                    .collect();
                let failed = summary
                    .sources
                    .iter()
                    .filter(|host| !handled_ids.contains(&host.id))
                    .map(|host| (host.alias.clone(), text.clone()))
                    .collect();
                self.finish_move_removals(
                    transfer::RemovalReport {
                        removed: snapshot.removed,
                        adopted: snapshot.adopted,
                        failed,
                    },
                    summary,
                );
            }
            VaultTaskKind::RollbackCreated(_, commit_error, progress) => {
                let adopted = progress
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .adopted
                    .clone();
                let base = transfer::append_adopted_rollback_notice(
                    &self.catalog,
                    &commit_error,
                    &adopted,
                );
                let message = self
                    .catalog
                    .format(rollback_error_key, &[("base", &base), ("error", &text)]);
                self.set_status_format("storage_error", &[("error", &message)]);
            }
            VaultTaskKind::RecoverTransferWrites(
                writes,
                base_error,
                as_storage_error,
                recovered,
            ) => {
                if let Some((orphans, warning)) = recovered
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                {
                    self.finish_recovered_transfer_writes(
                        orphans,
                        warning,
                        base_error,
                        as_storage_error,
                    );
                } else {
                    self.report_unverified_transfer_recovery(
                        &writes,
                        base_error,
                        text,
                        as_storage_error,
                    );
                }
            }
            _ => self.set_status(crate::ui::status::StatusKind::Error, text),
        }
    }

    /// Picks up a finished vault job: updates the host list or the editor,
    /// or raises the master-password prompt and keeps the task for after it.
    pub(in crate::ui) fn poll_vault_job(&mut self) {
        let Some(result) = self
            .vault_job
            .as_ref()
            .and_then(|running| running.job.poll())
        else {
            return;
        };
        let Some(VaultJob {
            mut kind,
            provider,
            bitwarden_profile_id,
            ..
        }) = self.vault_job.take()
        else {
            return;
        };
        if provider == Some(VaultProvider::OnePassword)
            && !matches!(
                kind,
                VaultTaskKind::Transfer(..)
                    | VaultTaskKind::DeleteMany(..)
                    | VaultTaskKind::FinishMoveRemovals(..)
                    | VaultTaskKind::RollbackCreated(..)
            )
        {
            self.onepassword.note_result(match &result {
                Ok(Err(error)) => match error.inner() {
                    JobError::Remote(error) => Some(error.code),
                    _ => None,
                },
                Ok(_) => None,
                Err(_) => Some(""),
            });
        }
        match result {
            Ok(Ok(outcome)) => self.handle_vault_outcome(kind, provider, outcome),
            Ok(Err(error)) => {
                if let VaultTaskKind::Save(_, _, _, completed_save) = &kind
                    && let Some(saved) = completed_save
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take()
                {
                    self.finish_vault_save(
                        &saved.key,
                        &saved.facts,
                        &saved.expected_revision,
                        saved.pre_write_floor,
                        saved.pending_token,
                        saved.destination,
                    );
                    return;
                }
                if let Some(next_state) = error.bitwarden_auth_state() {
                    let live_profile_id = crate::storage::HostStore::load()
                        .ok()
                        .map(|store| store.bitwarden.profile.map(|p| p.id))
                        .unwrap_or_else(|| self.store.bitwarden.profile.as_ref().map(|p| p.id));
                    let is_live_profile = self.handle_bitwarden_auth_failure(
                        bitwarden_profile_id,
                        live_profile_id,
                        next_state,
                    );
                    if is_live_profile
                        && self.credential_services.as_ref().is_some_and(|manager| {
                            manager.job.is_none() && manager.wizard.is_none()
                        })
                    {
                        self.manager_act(ManagerAction::RefreshStatus);
                    }
                    if next_state == VaultState::Locked && is_live_profile {
                        if let VaultTaskKind::Delete(_, completed) = &kind
                            && let Some(deleted) = completed
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .take()
                        {
                            self.finish_vault_delete(deleted, provider.unwrap_or_default());
                            return;
                        }
                        if let VaultTaskKind::DeleteMany(plan, progress) = &mut kind
                            && self.flush_batch_delete_progress(plan, progress)
                        {
                            let base = self.status.text.clone();
                            let message = self.append_batch_delete_cleanup_notices(base, plan);
                            self.set_status(crate::ui::status::StatusKind::Error, message);
                            return;
                        }
                        if !matches!(kind, VaultTaskKind::Refresh { quiet: true }) {
                            if let Some(task) = kind.into_task(&self.catalog, self.editor.as_ref())
                            {
                                self.open_unlock_prompt(None, Some(task));
                            } else {
                                self.editor_save_failed(
                                    self.catalog.text("host_changed").to_owned(),
                                );
                            }
                        }
                        return;
                    }
                }
                let involves_onepassword = match &kind {
                    VaultTaskKind::Transfer(request, _) => {
                        request.involves(VaultProvider::OnePassword)
                    }
                    VaultTaskKind::DeleteMany(plan, _) => plan
                        .wave_vaults
                        .iter()
                        .any(|host| host.vault_provider() == Some(VaultProvider::OnePassword)),
                    VaultTaskKind::RollbackCreated(hosts, _, _) => hosts
                        .iter()
                        .any(|host| host.vault_provider() == Some(VaultProvider::OnePassword)),
                    VaultTaskKind::FinishMoveRemovals(summary, _) => summary
                        .sources
                        .iter()
                        .any(|host| host.vault_provider() == Some(VaultProvider::OnePassword)),
                    _ => false,
                };
                if involves_onepassword && let JobError::Remote(error) = error.inner() {
                    self.onepassword.note_result(Some(error.code));
                }
                let text = match error.inner() {
                    JobError::Conflict => {
                        let group = HostGroup::of_provider(provider);
                        self.catalog
                            .text(Self::vault_key(group, |texts| texts.conflict))
                            .to_owned()
                    }
                    _ => word(&self.catalog, &error),
                };
                self.handle_vault_failure(kind, provider, text, "transfer_err_rollback_failed");
            }
            Err(error) => {
                self.handle_vault_failure(
                    kind,
                    provider,
                    error,
                    "transfer_err_rollback_incomplete",
                );
            }
        }
    }

    pub(super) fn report_unverified_transfer_recovery(
        &mut self,
        writes: &[transfer::TrackedVaultWrite],
        base_error: String,
        recovery_error: String,
        as_storage_error: bool,
    ) {
        let mut unverified_aliases = Vec::new();
        for write in writes {
            if !write.overwrote
                && !write.deleted
                && write.profile.is_vault_host()
                && !unverified_aliases.contains(&write.profile.alias)
            {
                unverified_aliases.push(write.profile.alias.clone());
            }
        }
        let detail = if unverified_aliases.is_empty() {
            recovery_error
        } else {
            format!("{recovery_error} [{}]", unverified_aliases.join(", "))
        };
        let message = self.catalog.format(
            "transfer_err_rollback_incomplete",
            &[("base", &base_error), ("error", &detail)],
        );
        if as_storage_error {
            self.set_status_format("storage_error", &[("error", &message)]);
        } else {
            self.set_status(crate::ui::status::StatusKind::Error, message);
        }
    }

    /// Opens the master-password prompt: for a tool call waiting on the
    /// window pipe (`request`), or for a window task to run afterwards.
    pub(super) fn open_unlock_prompt(&mut self, request: Option<Uuid>, then: Option<VaultTask>) {
        self.open_unlock_prompt_for(request, None, then);
    }

    pub(super) fn open_unlock_prompt_for(
        &mut self,
        request: Option<Uuid>,
        request_profile_id: Option<Uuid>,
        then: Option<VaultTask>,
    ) {
        match self.unlock_prompt.as_mut() {
            Some(prompt) => {
                if request.is_some()
                    && (prompt.request != request
                        || prompt.request_profile_id != request_profile_id)
                {
                    // Ownership moved to a different queued pipe request: cancel
                    // any in-flight unlock submitted for the previous request
                    // and reset the form so the old job cannot answer the new one.
                    if let Some((_, job)) = prompt.job.take() {
                        job.cancel();
                    }
                    prompt.master_password.clear();
                    prompt.error = None;
                    prompt.request = request;
                    prompt.request_profile_id = request_profile_id;
                }
                if then.is_some() {
                    prompt.then = then;
                }
            }
            None => {
                self.unlock_prompt = Some(UnlockPrompt {
                    request,
                    request_profile_id,
                    then,
                    master_password: Zeroizing::new(String::new()),
                    job: None,
                    error: None,
                });
            }
        }
    }
}
