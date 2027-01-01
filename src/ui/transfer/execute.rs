//! Host transfer execution worker: per-host copy/move, local & vault secret
//! migration, merge, rollback, and dependency-safe batch item removal.

use super::*;

/// What a step of the job does with one host.
enum Plan {
    Create {
        alias: String,
    },
    Overwrite {
        alias: String,
        existing: Box<Existing>,
    },
}

/// Transfers the hosts one by one; a failure stops only its own host. A
/// locked Bitwarden vault before anything was written fails the whole job,
/// so the window can ask for the master password and run it again.
#[cfg(test)]
pub(in crate::ui) fn run(
    request: &TransferRequest,
    vaults: &mut impl Vaults,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<TransferReport> {
    let catalog = Catalog::for_locale(Some("en"));
    run_tracked(request, vaults, None, &catalog, word)
}

pub(in crate::ui) fn run_tracked(
    request: &TransferRequest,
    vaults: &mut impl Vaults,
    tracked_writes: Option<&std::sync::Arc<std::sync::Mutex<Vec<TrackedVaultWrite>>>>,
    catalog: &Catalog,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<TransferReport> {
    let mut existing: Vec<Existing> = match request.target.provider() {
        None => request.target_hosts.iter().map(Existing::local).collect(),
        Some(provider) => vaults
            .list(provider)?
            .into_iter()
            .map(|(key, facts)| Existing {
                id: key.id,
                profile: request
                    .target_hosts
                    .iter()
                    .find(|host| host.id == key.id)
                    .cloned(),
                key: Some(key),
                facts,
            })
            .collect(),
    };
    // An item the store does not serve (its name is used elsewhere) still
    // holds that name in the target.
    let mut taken = request.taken.clone();
    taken.extend(
        existing
            .iter()
            .map(|host| host.facts.alias.to_ascii_lowercase()),
    );
    let mut report = TransferReport {
        mode: request.mode,
        target: request.target,
        done: Vec::new(),
        skipped: Vec::new(),
        failed: Vec::new(),
        deferred_removals: Vec::new(),
        snapshots: request.snapshots.clone(),
        confirmed_secret_digests: request.confirmed_secret_digests.clone(),
        pinned_op_target: request.pinned_op_target.clone(),
        pinned_bw_target: request.pinned_bw_target,
        committed: false,
    };
    // Copies must never overwrite any selected original in the same batch.
    let protected: HashSet<Uuid> = if request.mode == TransferMode::Copy {
        request.sources.iter().map(|source| source.id).collect()
    } else {
        HashSet::new()
    };
    // Destinations created or overwritten earlier in this batch cannot be
    // overwritten again by a later host in the same batch.
    let mut claimed: HashSet<Uuid> = HashSet::new();
    let mut moved_ids: HashMap<Uuid, Uuid> = HashMap::new();
    let mut proposed_graph = request.all_hosts.clone();
    let mut pending = request.sources.clone();
    'passes: loop {
        if pending.is_empty() {
            break;
        }
        let mut deferred: Vec<(HostProfile, String)> = Vec::new();
        let mut progressed = false;
        let mut iter = pending.into_iter();
        while let Some(source) = iter.next() {
            if codex_hosts_bw::operation::Control::current().is_some_and(|control| {
                control.check_timeout();
                control.snapshot().stopped.is_some()
            }) {
                // Orphan cleanup and security-floor persistence run in the UI
                // under a fresh, uncancelled Control via `tracked_writes`.
                return Err(JobError::Other(
                    catalog.text("transfer_err_cancelled").to_owned(),
                ));
            }
            let base = base_alias(request.mode, &source);
            let own = source.alias.trim().to_ascii_lowercase();
            let target_names: HashSet<String> = existing
                .iter()
                .map(|host| host.facts.alias.to_ascii_lowercase())
                .collect();
            // A moving host may keep its own name unless the target holds it.
            let is_taken = |name: &str| {
                taken.contains(name)
                    && (request.mode == TransferMode::Copy
                        || name != own
                        || target_names.contains(name))
            };
            let plan = match (find_clash(&base, &source, &existing), request.on_conflict) {
                (Some((clash, _)), OnConflict::Skip) => {
                    report.skipped.push((source.alias.clone(), clash));
                    progressed = true;
                    continue;
                }
                (Some((_, found)), OnConflict::Overwrite) if protected.contains(&found.id) => {
                    Plan::Create {
                        alias: free_alias(&base, is_taken),
                    }
                }
                (Some((clash, found)), OnConflict::Overwrite) if claimed.contains(&found.id) => {
                    report.skipped.push((source.alias.clone(), clash));
                    progressed = true;
                    continue;
                }
                (Some((_, found)), OnConflict::Overwrite) => {
                    let alias = match request.mode {
                        TransferMode::Move => base,
                        TransferMode::Copy => found.facts.alias.clone(),
                    };
                    match verify_confirmed_overwrite(request, &alias, &source, found) {
                        Ok(pinned_revision) => {
                            let mut pinned = found.clone();
                            pinned.facts.revision = pinned_revision;
                            Plan::Overwrite {
                                alias,
                                existing: Box::new(pinned),
                            }
                        }
                        Err(error) => {
                            report.failed.push((
                                source.alias.clone(),
                                word(&error, request.target.provider()),
                            ));
                            progressed = true;
                            continue;
                        }
                    }
                }
                _ => Plan::Create {
                    alias: free_alias(&base, is_taken),
                },
            };
            let (planned_id, planned_alias) = match &plan {
                Plan::Create { alias } => (Uuid::new_v4(), alias.as_str()),
                Plan::Overwrite { alias, existing } => (existing.id, alias.as_str()),
            };
            let candidate_graph = simulate_step(
                &proposed_graph,
                request.mode,
                &source,
                planned_id,
                planned_alias,
                &moved_ids,
            );
            let touched = HashSet::from([planned_id]);
            let mut affected = touched.clone();
            if request.mode == TransferMode::Move {
                affected.insert(source.id);
            }
            if let Err(reason) = validate_unique_aliases(&candidate_graph, &touched)
                .and_then(|()| validate_ssh_graph(&candidate_graph, &affected))
            {
                // Defer graph/alias conflicts until later items in this batch
                // have run, so valid multi-host moves do not depend on input order.
                deferred.push((source, reason.format(catalog)));
                continue;
            }
            let replaced = match &plan {
                Plan::Overwrite { existing, .. } => Some(existing.id),
                Plan::Create { .. } => None,
            };
            match transfer_one(
                request,
                &source,
                plan,
                vaults,
                tracked_writes,
                catalog,
                &word,
            ) {
                Ok(done) => {
                    proposed_graph = simulate_step(
                        &proposed_graph,
                        request.mode,
                        &source,
                        done.profile.id,
                        &done.profile.alias,
                        &moved_ids,
                    );
                    if request.mode == TransferMode::Move {
                        moved_ids.insert(done.source.id, done.profile.id);
                    }
                    claimed.insert(done.profile.id);
                    taken.insert(done.profile.alias.to_ascii_lowercase());
                    let entry = Existing::local(&done.profile);
                    match replaced.and_then(|id| existing.iter_mut().find(|host| host.id == id)) {
                        Some(slot) => *slot = entry,
                        None => existing.push(entry),
                    }
                    if request.defer_source_removal
                        && request.mode == TransferMode::Move
                        && done.source.is_vault_host()
                    {
                        report.deferred_removals.push(done.source.clone());
                    }
                    report.done.push(done);
                    progressed = true;
                }
                Err(failure) if failure.error.is_locked() => {
                    if report.done.is_empty() && report.failed.is_empty() {
                        return Err(failure.error);
                    }
                    let reason = word(&failure.error, failure.provider);
                    report.failed.push((source.alias.clone(), reason.clone()));
                    report.failed.extend(
                        iter.map(|host| (host.alias, reason.clone())).chain(
                            deferred
                                .into_iter()
                                .map(|(host, _)| (host.alias, reason.clone())),
                        ),
                    );
                    break 'passes;
                }
                Err(failure) => {
                    report
                        .failed
                        .push((source.alias.clone(), word(&failure.error, failure.provider)));
                    progressed = true;
                }
            }
        }
        if !progressed {
            report.failed.extend(
                deferred
                    .into_iter()
                    .map(|(host, reason)| (host.alias, reason)),
            );
            break;
        }
        pending = deferred.into_iter().map(|(host, _)| host).collect();
    }
    Ok(report)
}

pub(super) fn credential_failure(error: credentials::CredentialError) -> JobError {
    JobError::Other(error.to_string())
}

/// The Credential Manager records kept for `host` besides its login
/// password.
fn local_kinds(host: &HostProfile) -> Vec<CredentialKind> {
    std::iter::once(CredentialKind::KeyPassphrase)
        .chain(
            host.advanced
                .sudo
                .iter()
                .flat_map(|sudo| &sudo.credentials)
                .map(|credential| CredentialKind::SudoPassword(credential.id)),
        )
        .collect()
}

/// The item a host becomes in a password manager; over `existing` when
/// given. An absent credential keeps the item password only when overwriting
/// the same endpoint and login identity; an identity change or an explicit
/// local no-password credential clears it on overwrite.
pub(super) fn item_write(
    provider: VaultProvider,
    profile: &HostProfile,
    password: Option<&Zeroizing<String>>,
    explicit_empty_password: bool,
    existing: Option<&Existing>,
) -> HostWrite {
    let key = existing.and_then(|existing| existing.key.as_ref());
    let same_identity = existing.is_some_and(|existing| same_host(&existing.facts, profile));
    HostWrite {
        provider,
        item_id: key.map(|key| key.id),
        external_id: key.and_then(|key| key.external_id.clone()),
        name: profile.alias.clone(),
        host_uri: crate::ui::item_uri(profile),
        username: profile.username.trim().to_owned(),
        password: match password {
            Some(password) if !password.is_empty() => FieldEdit::Set(password.clone()),
            _ if explicit_empty_password => FieldEdit::Clear,
            _ if existing.is_some() && !same_identity => FieldEdit::Clear,
            _ => FieldEdit::Keep,
        },
        description: profile.description.trim().to_owned(),
        tags: normalize_tags(&profile.tags),
        preserve_existing_description: false,
        tag_delta: None,
        tags_only: false,
        expected_revision: existing
            .map(|existing| existing.facts.revision.clone())
            .unwrap_or_default(),
    }
}

/// Puts each record back as it was before the job wrote it (in reverse order),
/// skipping any slot that another editor has concurrently replaced since we wrote it.
/// Serialized with `try_credential_lock()` so the CAS check and restore are atomic
/// with respect to concurrent editor saves and commits; queues any newly-staged
/// deletions that fail to read/delete/lock into `HostStore::pending_credential_cleanups`
/// (independent of `credentials.lock`) and retains them in memory on enqueue failure.
pub(super) fn restore(id: Uuid, written: &[WrittenSecret]) -> Result<(), String> {
    if written.is_empty() {
        return Ok(());
    }
    let mut deferred_deletes: Vec<crate::storage::PendingCredentialSlot> = Vec::new();
    match crate::storage::try_credential_lock() {
        Ok(_cred_lock) => {
            for (kind, before, written_verifier) in written.iter().rev() {
                let state = match credentials::load(id, *kind) {
                    Ok(Some(current)) => {
                        match credentials::cleanup_slot_verifier(id, *kind, current.as_str()) {
                            Ok(Some(live_verifier)) => live_verifier == *written_verifier,
                            Ok(None) => false,
                            Err(_) => {
                                if before.is_none()
                                    && let Some(slot_kind) = credentials::kind_to_slot(*kind)
                                {
                                    deferred_deletes.push(crate::storage::PendingCredentialSlot {
                                        kind: slot_kind,
                                        secret_hash: *written_verifier,
                                    });
                                }
                                continue;
                            }
                        }
                    }
                    Ok(None) => false,
                    Err(_) => {
                        if before.is_none()
                            && let Some(slot_kind) = credentials::kind_to_slot(*kind)
                        {
                            deferred_deletes.push(crate::storage::PendingCredentialSlot {
                                kind: slot_kind,
                                secret_hash: *written_verifier,
                            });
                        }
                        continue;
                    }
                };
                if !state {
                    continue;
                }
                let result = match before {
                    Some(secret) => credentials::store(id, *kind, secret),
                    None => credentials::delete(id, *kind),
                };
                if result.is_err()
                    && before.is_none()
                    && let Some(slot_kind) = credentials::kind_to_slot(*kind)
                {
                    deferred_deletes.push(crate::storage::PendingCredentialSlot {
                        kind: slot_kind,
                        secret_hash: *written_verifier,
                    });
                }
            }
        }
        Err(_) => {
            for (kind, before, written_verifier) in written {
                if before.is_none()
                    && let Some(slot_kind) = credentials::kind_to_slot(*kind)
                {
                    deferred_deletes.push(crate::storage::PendingCredentialSlot {
                        kind: slot_kind,
                        secret_hash: *written_verifier,
                    });
                }
            }
        }
    }
    if !deferred_deletes.is_empty() {
        queue_deferred_rollback_cleanups(id, "", deferred_deletes)?;
    }
    Ok(())
}

/// Persists deferred credential cleanup slots into `hosts.json` under
/// `write_lock()` alone (independent of `credentials.lock`, which may be
/// unavailable during rollback). On failure, retains the unresolved entries in
/// memory for automatic retry and returns `Err`.
pub(in crate::ui) fn queue_deferred_rollback_cleanups(
    host_id: Uuid,
    alias: &str,
    slots: Vec<crate::storage::PendingCredentialSlot>,
) -> Result<(), String> {
    if slots.is_empty() {
        return Ok(());
    }
    let mut last_error = String::new();
    for attempt in 0..10 {
        let saved = (|| {
            let _write = crate::storage::write_lock();
            let mut store =
                crate::storage::HostStore::load().map_err(|error| (true, error.to_string()))?;
            credentials::merge_pending_cleanup_slots(
                &mut store.pending_credential_cleanups,
                host_id,
                alias,
                slots.clone(),
            );
            match store.save() {
                Ok(()) => Ok(()),
                Err(
                    error @ (crate::storage::StorageError::WriteBlocked(_)
                    | crate::storage::StorageError::Changed),
                ) => Err((true, error.to_string())),
                Err(error) => Err((false, error.to_string())),
            }
        })();
        match saved {
            Ok(()) => {
                credentials::mark_persisted_cleanup_pending();
                return Ok(());
            }
            Err((true, error)) if attempt < 9 => {
                last_error = error;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err((_, error)) => {
                last_error = error;
                break;
            }
        }
    }
    credentials::record_unsaved_cleanup_intent(host_id, alias, slots);
    Err(last_error)
}

struct TransferError {
    error: JobError,
    provider: Option<VaultProvider>,
}

fn transfer_err(error: JobError, provider: Option<VaultProvider>) -> Box<TransferError> {
    Box::new(TransferError { error, provider })
}

struct TargetSecretSnapshot {
    target_stale_hashes: Vec<(CredentialKind, Option<[u8; 32]>)>,
    preserved_target_login: Option<(CredentialKind, Option<[u8; 32]>)>,
    preserved_target_password: Option<Zeroizing<String>>,
}

struct TargetSnapshotArgs<'a> {
    request: &'a TransferRequest,
    source: &'a HostProfile,
    existing_target: &'a Existing,
    stale: &'a [CredentialKind],
    has_pending_key_passphrase: bool,
    target_is_local: bool,
    has_source_password: bool,
    catalog: &'a Catalog,
}

fn snapshot_existing_target_secrets(
    args: TargetSnapshotArgs<'_>,
) -> Result<TargetSecretSnapshot, Box<TransferError>> {
    let TargetSnapshotArgs {
        request,
        source,
        existing_target,
        stale,
        has_pending_key_passphrase,
        target_is_local,
        has_source_password,
        catalog,
    } = args;
    let _cred_lock = crate::storage::try_credential_lock()
        .map_err(|error| transfer_err(JobError::Other(error), None))?;
    if let Some(old) = existing_target.profile.as_ref()
        && let Some(&confirmed_target_digest) = request.confirmed_secret_digests.get(&old.id)
    {
        let live_digest = local_secret_digest(old)
            .map_err(|error| transfer_err(credential_failure(error), None))?;
        if live_digest != confirmed_target_digest {
            return Err(transfer_err(
                JobError::Other(catalog.text("transfer_err_credential_changed").to_owned()),
                None,
            ));
        }
    }
    let mut checked_kinds = stale.to_vec();
    if has_pending_key_passphrase && !checked_kinds.contains(&CredentialKind::KeyPassphrase) {
        checked_kinds.push(CredentialKind::KeyPassphrase);
    }
    let mut target_stale_hashes = Vec::with_capacity(checked_kinds.len());
    for kind in checked_kinds {
        let current = credentials::load(existing_target.id, kind)
            .map_err(|error| transfer_err(credential_failure(error), None))?
            .map(|secret| hash_secret(secret.as_str()));
        target_stale_hashes.push((kind, current));
    }
    let mut preserved_target_login = None;
    let mut preserved_target_password = None;
    if let Some(old) = existing_target.profile.as_ref()
        && target_is_local
        && !has_source_password
        && same_host(&existing_target.facts, source)
    {
        let old_kind = credentials::login_password_kind(old);
        let loaded = credentials::load(old.id, old_kind)
            .map_err(|error| transfer_err(credential_failure(error), None))?;
        preserved_target_login = Some((
            old_kind,
            loaded.as_ref().map(|secret| hash_secret(secret.as_str())),
        ));
        preserved_target_password = loaded;
    }
    Ok(TargetSecretSnapshot {
        target_stale_hashes,
        preserved_target_login,
        preserved_target_password,
    })
}

struct VaultWriteCtx<'a> {
    request: &'a TransferRequest,
    source: &'a HostProfile,
    provider: VaultProvider,
    password: Option<&'a Zeroizing<String>>,
    explicit_empty_password: bool,
    existing: Option<&'a Existing>,
    tracked_writes: Option<&'a std::sync::Arc<std::sync::Mutex<Vec<TrackedVaultWrite>>>>,
}

fn write_transfer_vault_item(
    ctx: VaultWriteCtx<'_>,
    profile: &mut HostProfile,
    vaults: &mut impl Vaults,
) -> Result<(crate::storage::VaultSecurityFloor, Option<Uuid>), Box<TransferError>> {
    let VaultWriteCtx {
        request,
        source,
        provider,
        password,
        explicit_empty_password,
        existing,
        tracked_writes,
    } = ctx;
    let target_needs_password = profile.protocol == crate::model::Protocol::Telnet
        || profile.ssh_auth == crate::model::SshAuth::Password;
    let same_identity_keep_existing = existing.is_some_and(|ex| {
        same_host(&ex.facts, profile) && password.is_none() && !explicit_empty_password
    });
    profile.advanced.allow_empty_vault_password = if !target_needs_password {
        false
    } else if explicit_empty_password {
        true
    } else if same_identity_keep_existing {
        existing
            .and_then(|ex| ex.profile.as_ref())
            .is_some_and(|old| old.advanced.allow_empty_vault_password)
    } else {
        false
    };
    let floor = crate::storage::VaultSecurityFloor {
        codex_hidden: profile.advanced.codex_hidden,
        require_call_approval: profile.advanced.require_call_approval,
    };
    let destination = match provider {
        VaultProvider::Bitwarden => request.pinned_bw_target.map(|(profile_id, folder_id)| {
            crate::storage::VaultDestination::Bitwarden {
                profile_id,
                folder_id,
            }
        }),
        VaultProvider::OnePassword => {
            request
                .pinned_op_target
                .as_ref()
                .map(
                    |(account_id, vault_id)| crate::storage::VaultDestination::OnePassword {
                        account_id: account_id.clone(),
                        vault_id: vault_id.clone(),
                    },
                )
        }
    };
    let pending = (!floor.is_empty()).then(|| crate::storage::PendingVaultSecurityFloor {
        token: Uuid::new_v4(),
        item_id: existing.map(|item| item.id),
        base_revision: existing
            .map(|item| item.facts.revision.clone())
            .filter(|rev| !rev.is_empty()),
        written_revision: None,
        destination,
        provider,
        alias: profile.alias.clone(),
        protocol: profile.protocol,
        address: profile.address.trim().to_owned(),
        port: profile.port,
        username: profile.username.trim().to_owned(),
        floor,
    });
    let pending_floor_token = pending.as_ref().map(|entry| entry.token);
    let mut applied_pre_write_floor = crate::storage::VaultSecurityFloor::default();
    let pre_write_undo = if request.persist_security_floors {
        let undo = vault_hosts::prepare_vault_transfer_write(
            vault_hosts::TransferTargetPin {
                provider,
                pinned_bw: request.pinned_bw_target,
                pinned_op: request.pinned_op_target.as_ref(),
            },
            source,
            existing.and_then(|item| item.profile.as_ref()),
            pending.as_ref(),
            existing.map(|item| item.id),
            floor,
        )
        .map_err(|error| transfer_err(JobError::Preflight(error), None))?;
        if existing.is_some() {
            applied_pre_write_floor = undo.applied_mirror_floor();
        }
        undo
    } else {
        vault_hosts::PreWriteUndo::default()
    };
    let write = item_write(
        provider,
        profile,
        password,
        explicit_empty_password,
        existing,
    );
    let (key, facts) = match vaults.save(write) {
        Ok(saved) => saved,
        Err(error) => {
            if request.persist_security_floors && error.no_remote_write_attempted() {
                vault_hosts::revert_pre_write_undo(pending_floor_token, &pre_write_undo);
            }
            return Err(transfer_err(error, Some(provider)));
        }
    };
    profile.id = key.id;
    vault_hosts::apply(&facts, &key, profile);
    if let Some(tracked) = tracked_writes {
        tracked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(TrackedVaultWrite {
                source_id: source.id,
                profile: profile.clone(),
                overwrote: existing.is_some(),
                deleted: false,
                pending_token: pending_floor_token,
            });
    }
    if request.persist_security_floors
        && let Some(pending) = pending.as_ref()
    {
        vault_hosts::promote_pending_security_floor(
            pending.token,
            profile.id,
            Some(&facts.revision),
            floor,
        )
        .map_err(|error| transfer_err(JobError::Other(error), None))?;
    }
    Ok((applied_pre_write_floor, pending_floor_token))
}

struct LocalSecretStageCtx<'a> {
    request: &'a TransferRequest,
    profile: &'a HostProfile,
    secrets: &'a [(CredentialKind, Zeroizing<String>)],
    overwrote: bool,
    target_provider: Option<VaultProvider>,
    tracked_writes: Option<&'a std::sync::Arc<std::sync::Mutex<Vec<TrackedVaultWrite>>>>,
    catalog: &'a Catalog,
}

fn stage_transfer_local_secrets(
    ctx: LocalSecretStageCtx<'_>,
    vaults: &mut impl Vaults,
    word: &impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> Result<Vec<WrittenSecret>, Box<TransferError>> {
    let LocalSecretStageCtx {
        request,
        profile,
        secrets,
        overwrote,
        target_provider,
        tracked_writes,
        catalog,
    } = ctx;
    let mut written = Vec::new();
    for (kind, secret) in secrets {
        let stored = (|| -> Result<(Option<Zeroizing<String>>, [u8; 32]), JobError> {
            let _cred_lock = crate::storage::try_credential_lock().map_err(JobError::Other)?;
            let before = credentials::load(profile.id, *kind).map_err(credential_failure)?;
            if *kind == CredentialKind::KeyPassphrase && !overwrote && before.is_some() {
                return Err(JobError::Conflict);
            }
            let verifier = credentials::cleanup_slot_verifier(profile.id, *kind, secret.as_str())
                .map_err(credential_failure)?
                .unwrap_or([0u8; 32]);
            credentials::store(profile.id, *kind, secret).map_err(credential_failure)?;
            Ok((before, verifier))
        })();
        match stored {
            Ok((before, verifier)) => written.push((*kind, before, verifier)),
            Err(error) => {
                let _ = restore(profile.id, &written);
                if profile.is_vault_host() {
                    if !overwrote && !matches!(error, JobError::Conflict) {
                        let detail = word(&error, target_provider);
                        let rollback = if request.persist_security_floors {
                            vaults.remove_if_unadopted(profile)
                        } else {
                            vaults.remove(profile).map(|()| true)
                        };
                        match rollback {
                            Ok(true) => {
                                if let Some(tracked) = tracked_writes {
                                    for entry in tracked
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                                        .iter_mut()
                                        .filter(|entry| entry.profile.id == profile.id)
                                    {
                                        entry.deleted = true;
                                    }
                                }
                            }
                            Ok(false) => {
                                return Err(transfer_err(
                                    JobError::Other(catalog.format(
                                        "transfer_err_adopted_after_secret_fail",
                                        &[("error", &detail)],
                                    )),
                                    target_provider,
                                ));
                            }
                            Err(_) => {
                                let note = catalog.text("transfer_err_immediate_rollback_failed");
                                return Err(transfer_err(
                                    JobError::Other(format!("{detail}{note}")),
                                    target_provider,
                                ));
                            }
                        }
                    } else if overwrote {
                        let detail = word(&error, target_provider);
                        return Err(transfer_err(
                            JobError::Other(catalog.format(
                                "transfer_err_overwritten_before_secret_fail",
                                &[("error", &detail)],
                            )),
                            target_provider,
                        ));
                    }
                }
                return Err(transfer_err(error, target_provider));
            }
        }
    }
    Ok(written)
}

fn transfer_one(
    request: &TransferRequest,
    source: &HostProfile,
    plan: Plan,
    vaults: &mut impl Vaults,
    tracked_writes: Option<&std::sync::Arc<std::sync::Mutex<Vec<TrackedVaultWrite>>>>,
    catalog: &Catalog,
    word: &impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> Result<Transferred, Box<TransferError>> {
    let source_provider = source.vault_provider();
    let target_provider = request.target.provider();
    if request.persist_security_floors {
        vault_hosts::verify_source_unchanged(source)
            .map_err(|error| transfer_err(JobError::Preflight(error), None))?;
    }
    let loaded_local =
        read_source_local_secrets(source).map_err(|error| transfer_err(error, None))?;
    if let Some(&confirmed_digest) = request.confirmed_secret_digests.get(&source.id)
        && loaded_local.digest != confirmed_digest
    {
        return Err(transfer_err(
            JobError::Other(catalog.text("transfer_err_credential_changed").to_owned()),
            None,
        ));
    }
    let source_secret_hash = Some(loaded_local.digest);
    let source_needs_password = source.protocol == crate::model::Protocol::Telnet
        || source.ssh_auth == crate::model::SshAuth::Password;
    let (password, explicit_empty_password, observed_revision, read_metadata) =
        match source_provider {
            None => match loaded_local.login_password {
                Some(secret) if secret.is_empty() => (Some(secret), true, None, None),
                other => (other, false, None, None),
            },
            Some(_) => {
                let read = vaults
                    .read_password(source)
                    .map_err(|error| transfer_err(error, source_provider))?;
                let has_explicit_empty_value = read
                    .password
                    .as_ref()
                    .is_some_and(|password| password.is_empty());
                let non_empty = read.password.filter(|password| !password.is_empty());
                let explicit_empty = non_empty.is_none()
                    && (has_explicit_empty_value
                        || (source_needs_password && source.advanced.allow_empty_vault_password));
                let password = if explicit_empty {
                    Some(Zeroizing::new(String::new()))
                } else {
                    non_empty
                };
                (password, explicit_empty, read.revision, read.metadata)
            }
        };
    let mut pinned_source = source.clone();
    if let (Some(vault), Some(revision)) = (
        pinned_source.vault.as_mut(),
        observed_revision.filter(|rev| !rev.is_empty()),
    ) && vault.revision_date.is_empty()
    {
        vault.revision_date = revision;
    }
    let (alias, existing) = match plan {
        Plan::Create { alias } => (alias, None),
        Plan::Overwrite { alias, existing } => (alias, Some(*existing)),
    };
    let mut profile = source.clone();
    profile.alias = alias;
    if let Some((description, tags)) = read_metadata {
        profile.description = description;
        profile.tags = tags;
    }
    let mut secrets = Vec::new();
    if let Some(sudo) = profile.advanced.sudo.as_mut() {
        for (credential, secret) in sudo.credentials.iter_mut().zip(loaded_local.sudo_passwords) {
            let next = Uuid::new_v4();
            if let Some(secret) = secret {
                secrets.push((CredentialKind::SudoPassword(next), secret));
            }
            credential.id = next;
        }
    }
    let mut pending_key_passphrase = None;
    if let Some(secret) = loaded_local.key_passphrase {
        if existing.is_some() || target_provider.is_some() {
            pending_key_passphrase = Some(secret);
        } else {
            secrets.push((CredentialKind::KeyPassphrase, secret));
        }
    }
    let writes_key_passphrase = pending_key_passphrase.is_some()
        || secrets
            .iter()
            .any(|(kind, _)| *kind == CredentialKind::KeyPassphrase);
    let stale = existing
        .as_ref()
        .map(|existing| {
            let mut kinds = match existing.profile.as_ref() {
                Some(old) => {
                    let mut kinds = local_kinds(old);
                    if !old.is_vault_host() {
                        kinds.push(credentials::login_password_kind(old));
                    }
                    kinds
                }
                None => vec![CredentialKind::KeyPassphrase, CredentialKind::Password],
            };
            if writes_key_passphrase {
                kinds.retain(|kind| *kind != CredentialKind::KeyPassphrase);
            }
            kinds
        })
        .unwrap_or_default();
    let TargetSecretSnapshot {
        target_stale_hashes,
        preserved_target_login,
        preserved_target_password,
    } = match existing.as_ref() {
        Some(existing_target) => snapshot_existing_target_secrets(TargetSnapshotArgs {
            request,
            source,
            existing_target,
            stale: &stale,
            has_pending_key_passphrase: pending_key_passphrase.is_some(),
            target_is_local: target_provider.is_none(),
            has_source_password: password.is_some(),
            catalog,
        })?,
        None => TargetSecretSnapshot {
            target_stale_hashes: Vec::new(),
            preserved_target_login: None,
            preserved_target_password: None,
        },
    };
    let (applied_pre_write_floor, pending_floor_token) = match target_provider {
        None => {
            profile.id = existing
                .as_ref()
                .map_or_else(Uuid::new_v4, |existing| existing.id);
            profile.vault = None;
            profile.advanced.allow_empty_vault_password = false;
            let login = Uuid::new_v4();
            profile.login_password_id = Some(login);
            if let Some(password) = password.or(preserved_target_password) {
                secrets.push((CredentialKind::LoginPassword(login), password));
            }
            (crate::storage::VaultSecurityFloor::default(), None)
        }
        Some(provider) => write_transfer_vault_item(
            VaultWriteCtx {
                request,
                source,
                provider,
                password: password.as_ref(),
                explicit_empty_password,
                existing: existing.as_ref(),
                tracked_writes,
            },
            &mut profile,
            vaults,
        )?,
    };
    let written = stage_transfer_local_secrets(
        LocalSecretStageCtx {
            request,
            profile: &profile,
            secrets: &secrets,
            overwrote: existing.is_some(),
            target_provider,
            tracked_writes,
            catalog,
        },
        vaults,
        word,
    )?;
    let source_left = (!request.defer_source_removal
        && request.mode == TransferMode::Move
        && pinned_source.is_vault_host())
    .then(|| {
        vaults
            .remove(&pinned_source)
            .err()
            .map(|error| word(&error, pinned_source.vault_provider()))
    })
    .flatten();
    Ok(Transferred {
        source: pinned_source,
        profile,
        overwrote: existing.is_some(),
        written,
        source_secret_hash,
        preserved_target_login,
        target_stale_hashes,
        pending_key_passphrase,
        stale,
        applied_pre_write_floor,
        pending_floor_token,
        overwritten_base_revision: existing
            .as_ref()
            .map(|item| item.facts.revision.clone())
            .filter(|rev| !rev.is_empty()),
        source_left,
    })
}

/// Puts the transferred hosts into `hosts`. A move drops each original and
/// points every jump-host reference at its replacement. A host with the new
/// profile's id (an overwritten host, or a mirror a refresh already made of
/// a new item) is replaced. Returns the originals that were removed.
pub(in crate::ui) fn merge(
    hosts: &mut Vec<HostProfile>,
    report: &TransferReport,
) -> Vec<HostProfile> {
    let replaced: HashMap<Uuid, Uuid> = match report.mode {
        TransferMode::Copy => HashMap::new(),
        TransferMode::Move => report
            .done
            .iter()
            .map(|done| (done.source.id, done.profile.id))
            .collect(),
    };
    let pre_merge_hosts = hosts.clone();
    let mut removed = Vec::new();
    hosts.retain(|host| {
        let keep = !replaced.contains_key(&host.id);
        if !keep {
            removed.push(host.clone());
        }
        keep
    });
    for done in &report.done {
        let mut merged = done.profile.clone();
        // Carry forward newer verification metadata ONLY from the unchanged
        // source host (never from an overwritten destination whose credentials
        // may belong to a different user) when endpoint and pinned fingerprint
        // remain identical.
        if merged.host_fingerprint.is_some()
            && let Some(live) = pre_merge_hosts.iter().find(|h| h.id == done.source.id)
            && live.protocol == merged.protocol
            && live.address.trim() == merged.address.trim()
            && live.port == merged.port
            && live.host_fingerprint == merged.host_fingerprint
        {
            let live_newer = live.host_key_last_verified_unix > merged.host_key_last_verified_unix
                || (live.verified && !merged.verified);
            if live_newer {
                merged.sync_background_verification(live);
            }
        }
        match hosts.iter_mut().find(|host| host.id == merged.id) {
            Some(stored) => stored.clone_from(&merged),
            None => hosts.push(merged),
        }
    }
    if !replaced.is_empty() {
        for host in hosts.iter_mut() {
            if let Some(next) = host.jump_host.and_then(|jump| replaced.get(&jump)) {
                host.jump_host = Some(*next);
            }
        }
    }
    removed
}

/// Progress recorded incrementally by a batch-removal worker so a mid-batch
/// lock, error, or cancellation preserves already-removed mirrors and adopted
/// items across retries.
#[derive(Default, Clone)]
pub(in crate::ui) struct RemovalProgress {
    pub(in crate::ui) removed: Vec<DeletedVaultItem>,
    pub(in crate::ui) adopted: Vec<String>,
    pub(in crate::ui) adopted_ids: Vec<Uuid>,
}

/// Replaces any superseded immediate-rollback warning and appends a localized
/// notice when deferred orphan rollback skipped items already adopted locally.
pub(in crate::ui) fn append_adopted_rollback_notice(
    catalog: &Catalog,
    commit_error: &str,
    adopted: &[String],
) -> String {
    let note = catalog.text("transfer_err_immediate_rollback_failed");
    let cleaned = commit_error.replace(note, "");
    if adopted.is_empty() {
        return cleaned;
    }
    let names = adopted.join(", ");
    let suffix = catalog.format("transfer_err_rollback_adopted", &[("aliases", &names)]);
    format!("{cleaned}{suffix}")
}

/// Dependency context for guarded batch vault deletion.
pub(in crate::ui) struct ChainGuard<'a> {
    pub(in crate::ui) reason: &'a str,
    pub(in crate::ui) jump_map: &'a HashMap<Uuid, Uuid>,
    /// When true (live GUI jobs), re-checks fresh `hosts.json` right before
    /// every remote delete to catch jump dependents added while unlocking or
    /// concurrent edits to the mirror profile.
    pub(in crate::ui) check_live_store: bool,
    /// Optional pre-confirmation local secret digests for vault hosts in the
    /// batch so concurrent sudo/passphrase changes during unlock abort delete.
    pub(in crate::ui) confirmed_secret_digests: Option<&'a HashMap<Uuid, [u8; 32]>>,
}

/// What the batch delete's password-manager part did.
pub(in crate::ui) struct RemovalReport {
    /// The hosts whose items went to the trash or archive, with their
    /// pre-deletion profile and local secret digest snapshots.
    pub(in crate::ui) removed: Vec<DeletedVaultItem>,
    /// Aliases of newly created items skipped during deferred rollback because
    /// another process had already synchronized them into `hosts.json`.
    pub(in crate::ui) adopted: Vec<String>,
    /// Alias and reason of each host whose item stayed.
    pub(in crate::ui) failed: Vec<(String, String)>,
}

/// Moves the items of `hosts` to their trash or archive, one by one; a lock
/// fails the job so remaining items can run again after the unlock.
#[cfg(test)]
pub(in crate::ui) fn remove_items(
    hosts: &[HostProfile],
    vaults: &mut impl Vaults,
    progress: Option<&std::sync::Arc<std::sync::Mutex<RemovalProgress>>>,
    catalog: &Catalog,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<RemovalReport> {
    remove_items_inner(hosts, vaults, progress, catalog, false, None, word)
}

/// Moves batch-deleted vault items in leaves-first order, refusing to delete
/// any jump host whose selected dependent failed to delete or which gained a
/// new dependent in fresh `hosts.json` so partial batch failures or unlock
/// races never leave dangling SSH jump references.
pub(in crate::ui) fn remove_items_with_chain_guard(
    hosts: &[HostProfile],
    vaults: &mut impl Vaults,
    progress: Option<&std::sync::Arc<std::sync::Mutex<RemovalProgress>>>,
    catalog: &Catalog,
    guard: ChainGuard<'_>,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<RemovalReport> {
    remove_items_inner(hosts, vaults, progress, catalog, false, Some(guard), word)
}

/// Moves vault Move sources to trash or archive after local commit, requiring
/// each source to remain unadopted and free of jump dependents under
/// `hosts.lock` right before remote deletion.
pub(in crate::ui) fn remove_moved_sources(
    hosts: &[HostProfile],
    vaults: &mut impl Vaults,
    progress: Option<&std::sync::Arc<std::sync::Mutex<RemovalProgress>>>,
    catalog: &Catalog,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<RemovalReport> {
    remove_items_inner(hosts, vaults, progress, catalog, true, None, word)
}

/// Moves unadopted orphan items to trash/archive, verifying right before each
/// item under `hosts.lock` that no other window concurrently adopted it.
pub(in crate::ui) fn remove_unadopted_items(
    hosts: &[HostProfile],
    vaults: &mut impl Vaults,
    progress: Option<&std::sync::Arc<std::sync::Mutex<RemovalProgress>>>,
    catalog: &Catalog,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<RemovalReport> {
    remove_items_inner(hosts, vaults, progress, catalog, true, None, word)
}

enum LiveDeleteCheck {
    Ok,
    Dependent,
    Changed,
}

fn live_store_delete_check(
    target: &HostProfile,
    removed_ids: &HashSet<Uuid>,
) -> Result<LiveDeleteCheck, String> {
    let store = crate::storage::HostStore::load().map_err(|error| error.to_string())?;
    let Some(current) = store.hosts.iter().find(|other| other.id == target.id) else {
        return Ok(LiveDeleteCheck::Changed);
    };
    if !target.matches_ignoring_verification_and_metadata(current) {
        return Ok(LiveDeleteCheck::Changed);
    }
    if store.hosts.iter().any(|other| {
        other.id != target.id
            && !removed_ids.contains(&other.id)
            && other.jump_host == Some(target.id)
    }) {
        return Ok(LiveDeleteCheck::Dependent);
    }
    Ok(LiveDeleteCheck::Ok)
}

fn remove_items_inner(
    hosts: &[HostProfile],
    vaults: &mut impl Vaults,
    progress: Option<&std::sync::Arc<std::sync::Mutex<RemovalProgress>>>,
    catalog: &Catalog,
    skip_if_mirrored: bool,
    chain_guard: Option<ChainGuard<'_>>,
    word: impl Fn(&JobError, Option<VaultProvider>) -> String,
) -> JobResult<RemovalReport> {
    let mut report = RemovalReport {
        removed: Vec::new(),
        adopted: Vec::new(),
        failed: Vec::new(),
    };
    let mut failed_ids: HashSet<Uuid> = HashSet::new();
    let mut removed_ids: HashSet<Uuid> = HashSet::new();
    for host in hosts {
        if codex_hosts_bw::operation::Control::current().is_some_and(|control| {
            control.check_timeout();
            control.snapshot().stopped.is_some()
        }) {
            return Err(JobError::Other(
                catalog.text("transfer_err_cancelled").to_owned(),
            ));
        }
        if let Some(guard) = &chain_guard {
            if failed_ids
                .iter()
                .any(|&failed_id| crate::ui::depends_on(failed_id, host.id, guard.jump_map))
            {
                failed_ids.insert(host.id);
                report
                    .failed
                    .push((host.alias.clone(), guard.reason.to_owned()));
                continue;
            }
            if guard.check_live_store {
                match live_store_delete_check(host, &removed_ids) {
                    Ok(LiveDeleteCheck::Ok) => {}
                    Ok(LiveDeleteCheck::Dependent) => {
                        failed_ids.insert(host.id);
                        report
                            .failed
                            .push((host.alias.clone(), guard.reason.to_owned()));
                        continue;
                    }
                    Ok(LiveDeleteCheck::Changed) => {
                        failed_ids.insert(host.id);
                        report
                            .failed
                            .push((host.alias.clone(), catalog.text("host_changed").to_owned()));
                        continue;
                    }
                    Err(error) => {
                        failed_ids.insert(host.id);
                        report.failed.push((
                            host.alias.clone(),
                            catalog.format("storage_error", &[("error", &error)]),
                        ));
                        continue;
                    }
                }
            }
        }
        let secret_hash = if skip_if_mirrored {
            None
        } else {
            match snapshot_local_secret_digest_blocking(host) {
                Ok(digest) => {
                    if let Some(expected) = chain_guard
                        .as_ref()
                        .and_then(|guard| guard.confirmed_secret_digests)
                        .and_then(|digests| digests.get(&host.id))
                        && digest != *expected
                    {
                        failed_ids.insert(host.id);
                        report
                            .failed
                            .push((host.alias.clone(), catalog.text("host_changed").to_owned()));
                        continue;
                    }
                    Some(digest)
                }
                Err(error) => {
                    failed_ids.insert(host.id);
                    report.failed.push((host.alias.clone(), error));
                    continue;
                }
            }
        };
        let outcome = if skip_if_mirrored {
            let delete_guard = vault_hosts::DeleteLocalGuard {
                require_unadopted: true,
                check_dependents: true,
                confirmed_profile: None,
                confirmed_secret_digest: None,
            };
            vaults.remove_guarded(host, &delete_guard)
        } else if chain_guard
            .as_ref()
            .is_some_and(|guard| guard.check_live_store)
        {
            let delete_guard = vault_hosts::DeleteLocalGuard {
                require_unadopted: false,
                check_dependents: true,
                confirmed_profile: Some(host.clone()),
                confirmed_secret_digest: secret_hash,
            };
            vaults.remove_guarded(host, &delete_guard)
        } else {
            // Deferred Move cleanup (or unit test without live store): enforce
            // dependency check on real backends while remaining compatible with
            // test fakes.
            let delete_guard = vault_hosts::DeleteLocalGuard {
                require_unadopted: false,
                check_dependents: true,
                confirmed_profile: None,
                confirmed_secret_digest: None,
            };
            vaults.remove_guarded(host, &delete_guard)
        };
        match outcome {
            Ok(true) => {
                removed_ids.insert(host.id);
                let deleted = DeletedVaultItem {
                    host: host.clone(),
                    secret_hash,
                };
                report.removed.push(deleted.clone());
                if let Some(tracked) = progress {
                    tracked
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .removed
                        .push(deleted);
                }
            }
            Ok(false) => {
                // Another process adopted this item into `hosts.json`; keep it.
                report.adopted.push(host.alias.clone());
                if let Some(tracked) = progress {
                    let mut guard = tracked
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.adopted.push(host.alias.clone());
                    guard.adopted_ids.push(host.id);
                }
            }
            Err(error) => {
                if error.is_locked()
                    && report.failed.is_empty()
                    && (report.removed.is_empty() || progress.is_some())
                {
                    return Err(error);
                }
                failed_ids.insert(host.id);
                report
                    .failed
                    .push((host.alias.clone(), word(&error, host.vault_provider())));
            }
        }
    }
    Ok(report)
}
