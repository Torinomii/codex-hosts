//! Pre-flight guards, lock-ordered delete checks, and security-floor
//! bookkeeping around remote Bitwarden and 1Password CLI mutations.

use uuid::Uuid;

use crate::model::{HostProfile, VaultProvider};
use crate::ssh::RemoteFailure;
use crate::storage::HostStore;

use super::{revision_is_strictly_older, same_revision};

/// Typed pre-flight errors returned before a remote vault write so the UI can
/// localize them and recognize them as definitively pre-write failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VaultPreflightError {
    BitwardenDisabled,
    OnePasswordDisabled,
    TargetChanged,
    HostChanged,
    ChainInUse,
    Storage(String),
}

/// Failure returned by a guarded 1Password archive so local preflight failures
/// (e.g. `ChainInUse`, `HostChanged`, `TargetChanged`) localize cleanly.
pub(crate) enum ArchiveError {
    Preflight(VaultPreflightError),
    Remote(RemoteFailure),
}

impl From<VaultPreflightError> for ArchiveError {
    fn from(error: VaultPreflightError) -> Self {
        Self::Preflight(error)
    }
}

impl From<RemoteFailure> for ArchiveError {
    fn from(error: RemoteFailure) -> Self {
        Self::Remote(error)
    }
}

impl VaultPreflightError {
    fn provider_disabled(provider: VaultProvider) -> Self {
        match provider {
            VaultProvider::Bitwarden => Self::BitwardenDisabled,
            VaultProvider::OnePassword => Self::OnePasswordDisabled,
        }
    }
}

/// Compare-and-swap undo record for pre-write restriction changes applied to
/// an existing mirror in `hosts.json` before invoking a remote vault write CLI.
/// Reverted ONLY when no remote write was attempted AND `hosts.json` still
/// matches our exact post-tighten state, so another process's committed
/// restrictions are never erased. Unmirrored creates and overwrites instead
/// use token-owned `PendingVaultSecurityFloor` entries.
#[derive(Debug, Clone, Default)]
pub(crate) struct PreWriteUndo {
    /// Exact mirror snapshot after tightening + exact bits newly flipped.
    pub(crate) mirror: Option<(HostProfile, crate::storage::VaultSecurityFloor)>,
}

impl PreWriteUndo {
    pub(crate) fn applied_mirror_floor(&self) -> crate::storage::VaultSecurityFloor {
        self.mirror
            .as_ref()
            .map(|(_, delta)| *delta)
            .unwrap_or_default()
    }
}

/// Pinned destination provider and account/folder/vault identity verified
/// against fresh `hosts.json` right before writing to a remote vault.
pub(crate) struct TransferTargetPin<'a> {
    pub(crate) provider: VaultProvider,
    pub(crate) pinned_bw: Option<(Uuid, Option<Uuid>)>,
    pub(crate) pinned_op: Option<&'a (String, String)>,
}

fn check_write_target(
    store: &HostStore,
    target: &TransferTargetPin<'_>,
) -> Result<(), VaultPreflightError> {
    if !store.provider_enabled(target.provider) {
        return Err(VaultPreflightError::provider_disabled(target.provider));
    }
    if let Some((expected_profile, expected_folder)) = target.pinned_bw {
        let current = store
            .bitwarden
            .profile
            .as_ref()
            .map(|p| (p.id, p.folder_id));
        if current != Some((expected_profile, expected_folder)) {
            return Err(VaultPreflightError::TargetChanged);
        }
    }
    if let Some((expected_account, expected_vault)) = target.pinned_op {
        let current = store
            .onepassword
            .account
            .as_ref()
            .map(|a| (a.account_id.as_str(), a.vault_id.as_str()));
        if current != Some((expected_account.as_str(), expected_vault.as_str())) {
            return Err(VaultPreflightError::TargetChanged);
        }
    }
    Ok(())
}

/// Verifies destination provider enablement and pinned account/folder/vault
/// identity against fresh `hosts.json` right before an unrestricted vault write.
pub(crate) fn verify_vault_write_target(
    target: &TransferTargetPin<'_>,
) -> Result<(), VaultPreflightError> {
    let _write = crate::storage::write_lock();
    let store =
        HostStore::load().map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
    check_write_target(&store, target)
}

/// Verifies provider enablement, pinned destination targets, and source/target
/// freshness in `hosts.json` (including verifying an unmirrored overwrite
/// target has NOT concurrently appeared as a mirror) and records pre-write
/// protection atomically BEFORE mutating the remote vault.
pub(crate) fn prepare_vault_transfer_write(
    target: TransferTargetPin<'_>,
    expected_source: &HostProfile,
    expected_target: Option<&HostProfile>,
    pending: Option<&crate::storage::PendingVaultSecurityFloor>,
    overwrite_id: Option<Uuid>,
    floor: crate::storage::VaultSecurityFloor,
) -> Result<PreWriteUndo, VaultPreflightError> {
    let _write = crate::storage::write_lock();
    let mut last_error = String::new();
    for attempt in 0..10 {
        let mut store =
            HostStore::load().map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
        check_write_target(&store, &target)?;
        if !store.serves(expected_source) {
            return Err(VaultPreflightError::provider_disabled(
                expected_source.vault_provider().unwrap_or(target.provider),
            ));
        }
        if !store
            .hosts
            .iter()
            .find(|host| host.id == expected_source.id)
            .is_some_and(|host| host.matches_ignoring_verification_and_metadata(expected_source))
        {
            return Err(VaultPreflightError::HostChanged);
        }
        let mut changed = false;
        let mut undo = PreWriteUndo::default();
        if let Some(target_id) = overwrite_id {
            let live_target = store.hosts.iter().find(|host| host.id == target_id);
            let target_matches = match (live_target, expected_target) {
                (Some(live), Some(expected)) => {
                    live.matches_ignoring_verification_and_metadata(expected)
                }
                (None, None) => true,
                _ => false,
            };
            if !target_matches {
                return Err(VaultPreflightError::HostChanged);
            }
            if !floor.is_empty() {
                if let Some(mirror) = store.hosts.iter_mut().find(|host| host.id == target_id) {
                    let mut newly_tightened = crate::storage::VaultSecurityFloor::default();
                    if floor.codex_hidden && !mirror.advanced.codex_hidden {
                        mirror.advanced.codex_hidden = true;
                        newly_tightened.codex_hidden = true;
                        changed = true;
                    }
                    if floor.require_call_approval && !mirror.advanced.require_call_approval {
                        mirror.advanced.require_call_approval = true;
                        newly_tightened.require_call_approval = true;
                        changed = true;
                    }
                    if !newly_tightened.is_empty() {
                        store
                            .temporary_mirror_tightenings
                            .entry(target_id)
                            .or_default()
                            .merge(newly_tightened);
                        undo.mirror = Some((mirror.clone(), newly_tightened));
                    }
                }
                if let Some(pending) = pending {
                    // Always record a distinct token-owned pending entry bound
                    // to `target_id` (for BOTH mirrored and unmirrored overwrites,
                    // even when the mirror already has the flags set) so another
                    // writer's pre-write rollback can never erase our protection.
                    store.pending_vault_security_floors.push(pending.clone());
                    changed = true;
                }
            }
        } else if !floor.is_empty()
            && let Some(pending) = pending
        {
            // Always record a distinct token-owned entry so a retried or
            // concurrent create never shares ownership with an earlier attempt.
            store.pending_vault_security_floors.push(pending.clone());
            changed = true;
        }
        if !changed {
            return Ok(undo);
        }
        match store.save() {
            Ok(()) => return Ok(undo),
            Err(
                error @ (crate::storage::StorageError::WriteBlocked(_)
                | crate::storage::StorageError::Changed),
            ) if attempt < 9 => {
                last_error = error.to_string();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => return Err(VaultPreflightError::Storage(error.to_string())),
        }
    }
    Err(VaultPreflightError::Storage(last_error))
}

/// Tightens an existing vault mirror's access restrictions in `hosts.json`
/// BEFORE a Host Editor remote save writes a new password or settings, and
/// records a distinct token-owned pending entry whenever the saved profile
/// carries restrictions so another writer's rollback cannot clear them.
pub(crate) fn tighten_editor_mirror(
    target: &TransferTargetPin<'_>,
    id: Uuid,
    original: &HostProfile,
    delta: crate::storage::VaultSecurityFloor,
    pending: Option<&crate::storage::PendingVaultSecurityFloor>,
) -> Result<PreWriteUndo, VaultPreflightError> {
    if delta.is_empty() && pending.is_none() {
        verify_vault_write_target(target)?;
        return Ok(PreWriteUndo::default());
    }
    let _write = crate::storage::write_lock();
    let mut last_error = String::new();
    for attempt in 0..10 {
        let mut store =
            HostStore::load().map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
        check_write_target(&store, target)?;
        let Some(stored) = store.hosts.iter_mut().find(|host| host.id == id) else {
            return Err(VaultPreflightError::HostChanged);
        };
        let mut latest_original = original.clone();
        latest_original.advanced.port_forwards = stored.advanced.port_forwards.clone();
        if !latest_original.matches_substantive(stored) {
            return Err(VaultPreflightError::HostChanged);
        }
        let mut newly_tightened = crate::storage::VaultSecurityFloor::default();
        if delta.codex_hidden && !stored.advanced.codex_hidden {
            stored.advanced.codex_hidden = true;
            newly_tightened.codex_hidden = true;
        }
        if delta.require_call_approval && !stored.advanced.require_call_approval {
            stored.advanced.require_call_approval = true;
            newly_tightened.require_call_approval = true;
        }
        let undo = PreWriteUndo {
            mirror: (!newly_tightened.is_empty()).then(|| (stored.clone(), newly_tightened)),
        };
        let mut changed = !newly_tightened.is_empty();
        if !newly_tightened.is_empty() {
            store
                .temporary_mirror_tightenings
                .entry(id)
                .or_default()
                .merge(newly_tightened);
        }
        if let Some(pending) = pending {
            store.pending_vault_security_floors.push(pending.clone());
            changed = true;
        }
        if !changed {
            return Ok(undo);
        }
        match store.save() {
            Ok(()) => return Ok(undo),
            Err(
                error @ (crate::storage::StorageError::WriteBlocked(_)
                | crate::storage::StorageError::Changed),
            ) if attempt < 9 => {
                last_error = error.to_string();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => return Err(VaultPreflightError::Storage(error.to_string())),
        }
    }
    Err(VaultPreflightError::Storage(last_error))
}

/// Removes this writer's own `own_token`, retires promoted pending floors
/// (`written_revision: Some(wrev)`) superseded by a verified save from
/// `old_revision` to `new_revision`, and prunes unpromoted pending floors
/// (`written_revision: None`) ONLY when their `base_revision` is strictly
/// older than `old_revision` (preserving active concurrent writers starting
/// from `old_revision`, newer revisions, or unparseable revisions).
pub(crate) fn prune_superseded_pending_floors(
    store: &mut HostStore,
    item_id: Uuid,
    own_token: Option<Uuid>,
    old_revision: Option<&str>,
    new_revision: Option<&str>,
) {
    let old_rev = old_revision.filter(|rev| !rev.is_empty());
    let new_rev = new_revision.filter(|rev| !rev.is_empty());
    store.pending_vault_security_floors.retain(|entry| {
        if own_token.is_some_and(|token| entry.token == token) {
            return false;
        }
        if entry.item_id != Some(item_id) {
            return true;
        }
        if let Some(wrev) = entry
            .written_revision
            .as_deref()
            .filter(|rev| !rev.is_empty())
        {
            if old_rev.is_some_and(|old| revision_is_strictly_older(wrev, old)) {
                return false;
            }
            if old_rev.is_some_and(|old| same_revision(wrev, old))
                && new_rev.is_some_and(|new| !same_revision(wrev, new))
            {
                return false;
            }
            if new_rev.is_some_and(|new| revision_is_strictly_older(wrev, new)) {
                return false;
            }
            return true;
        }
        let Some(old_rev) = old_rev else {
            return true;
        };
        let Some(base_rev) = entry.base_revision.as_deref().filter(|rev| !rev.is_empty()) else {
            return true;
        };
        !revision_is_strictly_older(base_rev, old_rev)
    });
}

/// Validates and reconciles pending and promoted security floors when a
/// verified vault save or transfer commits `item_id` (`old_revision` ->
/// `new_revision`). Rejects stale commits when another writer has already
/// recorded a newer `written_revision`, removes only this writer's own token
/// and demonstrably older tokens, and merges any remaining active protections
/// into the committed mirror.
pub(crate) fn commit_vault_security_floors(
    store: &mut HostStore,
    item_id: Uuid,
    own_token: Option<Uuid>,
    old_revision: Option<&str>,
    new_revision: Option<&str>,
    was_mirrored: bool,
) -> Result<(), VaultPreflightError> {
    let old_rev = old_revision.filter(|rev| !rev.is_empty());
    let new_rev = new_revision.filter(|rev| !rev.is_empty());
    for entry in &store.pending_vault_security_floors {
        if own_token.is_some_and(|token| entry.token == token) || entry.item_id != Some(item_id) {
            continue;
        }
        if let Some(wrev) = entry
            .written_revision
            .as_deref()
            .filter(|rev| !rev.is_empty())
        {
            let superseded_by_old = old_rev.is_some_and(|old| {
                same_revision(wrev, old) || revision_is_strictly_older(wrev, old)
            });
            let older_than_new = new_rev.is_some_and(|new| revision_is_strictly_older(wrev, new));
            if !superseded_by_old && !older_than_new {
                return Err(VaultPreflightError::HostChanged);
            }
        }
    }
    prune_superseded_pending_floors(store, item_id, own_token, old_rev, new_rev);
    if let Some(token) = own_token
        && let Some(claimed) = store.temporary_create_claims.remove(&token)
    {
        for other_id in claimed {
            if other_id != item_id {
                recompute_temporary_mirror_bits(store, other_id, None);
            }
        }
    }
    let live_tokens: std::collections::HashSet<Uuid> = store
        .pending_vault_security_floors
        .iter()
        .map(|entry| entry.token)
        .collect();
    store
        .temporary_create_claims
        .retain(|tok, _| live_tokens.contains(tok));
    let mut durable_carry = crate::storage::VaultSecurityFloor::default();
    let mut unpromoted_carry = crate::storage::VaultSecurityFloor::default();
    let mut has_other_written = false;
    for entry in &store.pending_vault_security_floors {
        let applies_to_item = entry.item_id == Some(item_id)
            || store
                .temporary_create_claims
                .get(&entry.token)
                .is_some_and(|ids| ids.contains(&item_id));
        if applies_to_item {
            if entry.written_revision.is_some() {
                durable_carry.merge(entry.floor);
                has_other_written = true;
            } else {
                unpromoted_carry.merge(entry.floor);
            }
        }
    }
    if !was_mirrored
        && let Some(existing_floor) = store.vault_security_floors.get(&item_id).copied()
    {
        durable_carry.merge(existing_floor);
    }
    if let Some(mirror) = store.hosts.iter_mut().find(|host| host.id == item_id) {
        mirror.advanced.codex_hidden |= durable_carry.codex_hidden;
        mirror.advanced.require_call_approval |= durable_carry.require_call_approval;
        let durable_hidden = mirror.advanced.codex_hidden;
        let durable_approval = mirror.advanced.require_call_approval;
        let mut next_temp = crate::storage::VaultSecurityFloor::default();
        if unpromoted_carry.codex_hidden && !durable_hidden {
            mirror.advanced.codex_hidden = true;
            next_temp.codex_hidden = true;
        }
        if unpromoted_carry.require_call_approval && !durable_approval {
            mirror.advanced.require_call_approval = true;
            next_temp.require_call_approval = true;
        }
        if next_temp.is_empty() {
            store.temporary_mirror_tightenings.remove(&item_id);
        } else {
            store
                .temporary_mirror_tightenings
                .insert(item_id, next_temp);
        }
    } else {
        store.temporary_mirror_tightenings.remove(&item_id);
    }
    if !has_other_written {
        store.vault_security_floors.remove(&item_id);
    }
    Ok(())
}

/// Recomputes temporary pre-write tightening bits for `item_id` independently
/// per bit, clearing any temporary bit no longer required by any remaining
/// durable floor, item-bound pending writer, or unbound pre-create claim.
pub(super) fn recompute_temporary_mirror_bits(
    store: &mut HostStore,
    item_id: Uuid,
    fallback_own: Option<(&HostProfile, crate::storage::VaultSecurityFloor)>,
) -> bool {
    let mut changed = false;
    let mut still_protected = store
        .vault_security_floors
        .get(&item_id)
        .copied()
        .unwrap_or_default();
    for entry in &store.pending_vault_security_floors {
        let applies = entry.item_id == Some(item_id)
            || store
                .temporary_create_claims
                .get(&entry.token)
                .is_some_and(|ids| ids.contains(&item_id));
        if applies {
            still_protected.merge(entry.floor);
        }
    }
    let temp_bits = store
        .temporary_mirror_tightenings
        .get(&item_id)
        .copied()
        .unwrap_or_default();
    let own_bits = fallback_own.map(|(_, delta)| delta).unwrap_or_default();
    if temp_bits.is_empty() && own_bits.is_empty() {
        return false;
    }
    if let Some(mirror) = store.hosts.iter_mut().find(|host| host.id == item_id) {
        let snapshot_matches = fallback_own.is_some_and(|(expected, _)| *mirror == *expected);
        // Evaluate rollback eligibility independently per bit: a shared
        // temporary marker authorizes ONLY its own bit, while a historical
        // `own_bits` entry without a live temporary marker requires the exact
        // original snapshot to match.
        let can_revert_hidden =
            temp_bits.codex_hidden || (own_bits.codex_hidden && snapshot_matches);
        let can_revert_approval =
            temp_bits.require_call_approval || (own_bits.require_call_approval && snapshot_matches);
        if can_revert_hidden && !still_protected.codex_hidden && mirror.advanced.codex_hidden {
            mirror.advanced.codex_hidden = false;
            changed = true;
        }
        if can_revert_approval
            && !still_protected.require_call_approval
            && mirror.advanced.require_call_approval
        {
            mirror.advanced.require_call_approval = false;
            changed = true;
        }
        if let Some(entry) = store.temporary_mirror_tightenings.get_mut(&item_id) {
            if !still_protected.codex_hidden && entry.codex_hidden {
                entry.codex_hidden = false;
                changed = true;
            }
            if !still_protected.require_call_approval && entry.require_call_approval {
                entry.require_call_approval = false;
                changed = true;
            }
            if entry.is_empty() {
                store.temporary_mirror_tightenings.remove(&item_id);
                changed = true;
            }
        }
    } else if store
        .temporary_mirror_tightenings
        .remove(&item_id)
        .is_some()
    {
        changed = true;
    }
    changed
}

/// Atomically removes this writer's token-owned pending floor and reverts any
/// temporarily tightened mirror bits once NO remaining writer (`pending` or
/// promoted `vault_security_floors`) still requires them. Evaluates rollback
/// eligibility independently per bit and across any candidate mirrors claimed
/// by an unbound pre-create token.
pub(crate) fn revert_pre_write_undo(token: Option<Uuid>, undo: &PreWriteUndo) {
    if token.is_none() && undo.mirror.is_none() {
        return;
    }
    let _write = crate::storage::write_lock();
    for attempt in 0..10 {
        let Ok(mut store) = HostStore::load() else {
            return;
        };
        let mut changed = false;
        let mut affected_ids: Vec<Uuid> = Vec::new();
        if let Some((mirror, _)) = &undo.mirror {
            affected_ids.push(mirror.id);
        }
        if let Some(token) = token {
            let before = store.pending_vault_security_floors.len();
            for entry in &store.pending_vault_security_floors {
                if entry.token == token
                    && let Some(item_id) = entry.item_id
                    && !affected_ids.contains(&item_id)
                {
                    affected_ids.push(item_id);
                }
            }
            store
                .pending_vault_security_floors
                .retain(|entry| entry.token != token);
            changed |= store.pending_vault_security_floors.len() != before;
            if let Some(claimed) = store.temporary_create_claims.remove(&token) {
                changed = true;
                for host_id in claimed {
                    if !affected_ids.contains(&host_id) {
                        affected_ids.push(host_id);
                    }
                }
            }
        }
        for item_id in affected_ids {
            let fallback_own = undo
                .mirror
                .as_ref()
                .filter(|(mirror, _)| mirror.id == item_id)
                .map(|(mirror, delta)| (mirror, *delta));
            changed |= recompute_temporary_mirror_bits(&mut store, item_id, fallback_own);
        }
        if !changed {
            return;
        }
        match store.save() {
            Ok(()) => return,
            Err(
                crate::storage::StorageError::WriteBlocked(_)
                | crate::storage::StorageError::Changed,
            ) if attempt < 9 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => return,
        }
    }
}

/// Non-blocking GUI entry point for [`ensure_security_floor`]: attempts one
/// bounded store update without blocking UI rendering, offloading retries to a
/// background thread if `WRITERS` or `hosts.lock` is contended.
pub(crate) fn ensure_security_floor_nonblocking(
    id: Uuid,
    floor: crate::storage::VaultSecurityFloor,
) {
    if floor.is_empty() {
        return;
    }
    let Ok(_write) = crate::storage::try_write_lock_bounded(std::time::Duration::from_millis(20))
    else {
        std::thread::spawn(move || ensure_security_floor(id, floor));
        return;
    };
    let Ok(mut store) = HostStore::load() else {
        std::thread::spawn(move || ensure_security_floor(id, floor));
        return;
    };
    if !apply_ensure_security_floor(&mut store, id, floor) {
        return;
    }
    if matches!(
        store.save(),
        Err(crate::storage::StorageError::WriteBlocked(_) | crate::storage::StorageError::Changed)
    ) {
        drop(_write);
        std::thread::spawn(move || ensure_security_floor(id, floor));
    }
}

pub(super) fn apply_ensure_security_floor(
    store: &mut HostStore,
    id: Uuid,
    floor: crate::storage::VaultSecurityFloor,
) -> bool {
    let mut changed = false;
    if let Some(temp) = store.temporary_mirror_tightenings.get_mut(&id) {
        if floor.codex_hidden && temp.codex_hidden {
            temp.codex_hidden = false;
            changed = true;
        }
        if floor.require_call_approval && temp.require_call_approval {
            temp.require_call_approval = false;
            changed = true;
        }
        if temp.is_empty() {
            store.temporary_mirror_tightenings.remove(&id);
            changed = true;
        }
    }
    if let Some(mirror) = store.hosts.iter_mut().find(|host| host.id == id) {
        if floor.codex_hidden && !mirror.advanced.codex_hidden {
            mirror.advanced.codex_hidden = true;
            changed = true;
        }
        if floor.require_call_approval && !mirror.advanced.require_call_approval {
            mirror.advanced.require_call_approval = true;
            changed = true;
        }
    }
    let entry = store.vault_security_floors.entry(id).or_default();
    let before = *entry;
    entry.merge(floor);
    changed |= *entry != before;
    changed
}

/// Best-effort reinforcement of a mirror/floor in `hosts.json` if a post-write
/// editor commit fails after the remote vault already accepted restricted data.
pub(crate) fn ensure_security_floor(id: Uuid, floor: crate::storage::VaultSecurityFloor) {
    if floor.is_empty() {
        return;
    }
    let _write = crate::storage::write_lock();
    for attempt in 0..10 {
        let Ok(mut store) = HostStore::load() else {
            return;
        };
        if !apply_ensure_security_floor(&mut store, id, floor) {
            return;
        }
        match store.save() {
            Ok(()) => return,
            Err(
                crate::storage::StorageError::WriteBlocked(_)
                | crate::storage::StorageError::Changed,
            ) if attempt < 9 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => return,
        }
    }
}

/// Local store + credential invariants verified under
/// `credentials.lock -> hosts.lock` immediately before dispatching a
/// destructive vault CLI command (`bw delete item` / `op item delete --archive`)
/// after all blocking provider preflights have completed, and repeated on every
/// retry.
#[derive(Clone, Default)]
pub(crate) struct DeleteLocalGuard {
    pub(crate) require_unadopted: bool,
    pub(crate) check_dependents: bool,
    pub(crate) confirmed_profile: Option<HostProfile>,
    pub(crate) confirmed_secret_digest: Option<[u8; 32]>,
}

pub(crate) enum DeleteGuardHold {
    Adopted,
    Ready {
        _cred_lock: Option<std::fs::File>,
        _hosts_lock: std::fs::File,
    },
}

/// Acquires the cross-process `credentials.lock` sidecar asynchronously with
/// short retries. Always acquire BEFORE `acquire_hosts_lock()`.
pub(crate) async fn acquire_credential_lock() -> Result<std::fs::File, String> {
    let mut last_error = String::new();
    for attempt in 0..10 {
        match crate::storage::try_credential_lock_once() {
            Ok(lock) => return Ok(lock),
            Err(error) if attempt < 9 => {
                last_error = error;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

/// Acquires the cross-process `hosts.lock` sidecar asynchronously with short
/// retries so guarded deletions cannot race with cooperating local writers
/// saving a dependent host, editing credentials, or adopting an orphan mirror.
pub(crate) async fn acquire_hosts_lock() -> Result<std::fs::File, String> {
    let mut last_error = String::new();
    for attempt in 0..10 {
        match crate::storage::try_hosts_lock_once() {
            Ok(lock) => return Ok(lock),
            Err(error) if attempt < 9 => {
                last_error = error;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

/// Acquires `credentials.lock` (when checking local secrets) followed by
/// `hosts.lock`, loads `hosts.json` strictly, validates the live vault
/// destination, and checks all requested local delete invariants. The returned
/// lock handles must be held across the single remote delete CLI invocation
/// and dropped before any retry sleep.
pub(crate) async fn acquire_delete_local_guards(
    target: &TransferTargetPin<'_>,
    host_id: Uuid,
    guard: &DeleteLocalGuard,
) -> Result<DeleteGuardHold, VaultPreflightError> {
    let cred_lock = if guard.confirmed_secret_digest.is_some() {
        Some(
            acquire_credential_lock()
                .await
                .map_err(VaultPreflightError::Storage)?,
        )
    } else {
        None
    };
    let hosts_lock = acquire_hosts_lock()
        .await
        .map_err(VaultPreflightError::Storage)?;
    let store =
        HostStore::load().map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
    check_write_target(&store, target)?;
    if guard.require_unadopted {
        if store.hosts.iter().any(|h| h.id == host_id) {
            return Ok(DeleteGuardHold::Adopted);
        }
        if guard.check_dependents
            && store
                .hosts
                .iter()
                .any(|other| other.id != host_id && other.jump_host == Some(host_id))
        {
            return Err(VaultPreflightError::ChainInUse);
        }
        return Ok(DeleteGuardHold::Ready {
            _cred_lock: cred_lock,
            _hosts_lock: hosts_lock,
        });
    }
    if let Some(expected_profile) = &guard.confirmed_profile {
        let Some(current) = store.hosts.iter().find(|h| h.id == host_id) else {
            return Err(VaultPreflightError::HostChanged);
        };
        if !expected_profile.matches_ignoring_verification_and_metadata(current) {
            return Err(VaultPreflightError::HostChanged);
        }
        if let Some(expected_digest) = guard.confirmed_secret_digest {
            let live_digest = crate::credentials::host_secret_digest(current)
                .map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
            if live_digest != expected_digest {
                return Err(VaultPreflightError::HostChanged);
            }
        }
    }
    if guard.check_dependents
        && store
            .hosts
            .iter()
            .any(|other| other.id != host_id && other.jump_host == Some(host_id))
    {
        return Err(VaultPreflightError::ChainInUse);
    }
    Ok(DeleteGuardHold::Ready {
        _cred_lock: cred_lock,
        _hosts_lock: hosts_lock,
    })
}

/// Promotes a token-owned pre-create/pre-overwrite `PendingVaultSecurityFloor`
/// right after the remote vault write returns its UUID and new revision.
/// Retains the writer's token and `written_revision` in
/// `pending_vault_security_floors` until final local commit so an earlier
/// stale commit cannot erase a newer writer's protection.
pub(crate) fn promote_pending_security_floor(
    token: Uuid,
    id: Uuid,
    written_revision: Option<&str>,
    floor: crate::storage::VaultSecurityFloor,
) -> Result<(), String> {
    if floor.is_empty() {
        return Ok(());
    }
    let written_rev = written_revision
        .filter(|rev| !rev.is_empty())
        .map(str::to_owned);
    let _write = crate::storage::write_lock();
    let mut last_error = String::new();
    for attempt in 0..10 {
        let mut store = HostStore::load().map_err(|error| error.to_string())?;
        let mut changed = false;
        let mut updated_token = false;
        for entry in &mut store.pending_vault_security_floors {
            if entry.token == token {
                if entry.item_id != Some(id) {
                    entry.item_id = Some(id);
                    changed = true;
                }
                if written_rev.is_some() && entry.written_revision != written_rev {
                    entry.written_revision.clone_from(&written_rev);
                    changed = true;
                }
                let before = entry.floor;
                entry.floor.merge(floor);
                changed |= entry.floor != before;
                updated_token = true;
                break;
            }
        }
        if !updated_token {
            // Re-insert an item-bound token entry if it was absent so H5
            // revision tracking still protects this remote write.
            let mirror_ref = store.hosts.iter().find(|host| host.id == id);
            let provider = mirror_ref
                .and_then(HostProfile::vault_provider)
                .unwrap_or(VaultProvider::Bitwarden);
            store
                .pending_vault_security_floors
                .push(crate::storage::PendingVaultSecurityFloor {
                    token,
                    item_id: Some(id),
                    base_revision: None,
                    written_revision: written_rev.clone(),
                    destination: crate::storage::VaultDestination::current_for(&store, provider),
                    provider,
                    alias: mirror_ref.map(|h| h.alias.clone()).unwrap_or_default(),
                    protocol: mirror_ref
                        .map(|h| h.protocol)
                        .unwrap_or(crate::model::Protocol::Ssh),
                    address: mirror_ref.map(|h| h.address.clone()).unwrap_or_default(),
                    port: mirror_ref.map(|h| h.port).unwrap_or(22),
                    username: mirror_ref.map(|h| h.username.clone()).unwrap_or_default(),
                    floor,
                });
            changed = true;
        }
        if let Some(claimed) = store.temporary_create_claims.remove(&token) {
            changed = true;
            for other_id in claimed {
                if other_id != id {
                    changed |= recompute_temporary_mirror_bits(&mut store, other_id, None);
                }
            }
        }
        if let Some(temp) = store.temporary_mirror_tightenings.get_mut(&id) {
            if floor.codex_hidden && temp.codex_hidden {
                temp.codex_hidden = false;
                changed = true;
            }
            if floor.require_call_approval && temp.require_call_approval {
                temp.require_call_approval = false;
                changed = true;
            }
            if temp.is_empty() {
                store.temporary_mirror_tightenings.remove(&id);
                changed = true;
            }
        }
        if let Some(mirror) = store.hosts.iter_mut().find(|host| host.id == id) {
            if floor.codex_hidden && !mirror.advanced.codex_hidden {
                mirror.advanced.codex_hidden = true;
                changed = true;
            }
            if floor.require_call_approval && !mirror.advanced.require_call_approval {
                mirror.advanced.require_call_approval = true;
                changed = true;
            }
        }
        let entry = store.vault_security_floors.entry(id).or_default();
        let before = *entry;
        entry.merge(floor);
        changed |= *entry != before;
        if !changed {
            return Ok(());
        }
        match store.save() {
            Ok(()) => return Ok(()),
            Err(
                error @ (crate::storage::StorageError::WriteBlocked(_)
                | crate::storage::StorageError::Changed),
            ) if attempt < 9 => {
                last_error = error.to_string();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Err(last_error)
}

/// Records a token-owned pre-create `PendingVaultSecurityFloor` in `hosts.json`
/// after verifying destination provider enablement and pinned account/folder/vault.
pub(crate) fn record_pending_security_floor(
    target: &TransferTargetPin<'_>,
    pending: &crate::storage::PendingVaultSecurityFloor,
) -> Result<(), VaultPreflightError> {
    if pending.floor.is_empty() {
        return verify_vault_write_target(target);
    }
    let _write = crate::storage::write_lock();
    let mut last_error = String::new();
    for attempt in 0..10 {
        let mut store =
            HostStore::load().map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
        check_write_target(&store, target)?;
        store.pending_vault_security_floors.push(pending.clone());
        match store.save() {
            Ok(()) => return Ok(()),
            Err(
                error @ (crate::storage::StorageError::WriteBlocked(_)
                | crate::storage::StorageError::Changed),
            ) if attempt < 9 => {
                last_error = error.to_string();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => return Err(VaultPreflightError::Storage(error.to_string())),
        }
    }
    Err(VaultPreflightError::Storage(last_error))
}

/// Verifies that `expected_source` still matches its persisted record in
/// `hosts.json` before reading its secrets.
pub(crate) fn verify_source_unchanged(
    expected_source: &HostProfile,
) -> Result<(), VaultPreflightError> {
    let _write = crate::storage::write_lock();
    let store =
        HostStore::load().map_err(|error| VaultPreflightError::Storage(error.to_string()))?;
    if !store.serves(expected_source) {
        return Err(VaultPreflightError::provider_disabled(
            expected_source
                .vault_provider()
                .unwrap_or(VaultProvider::Bitwarden),
        ));
    }
    if !store
        .hosts
        .iter()
        .find(|host| host.id == expected_source.id)
        .is_some_and(|current| current.matches_ignoring_verification_and_metadata(expected_source))
    {
        return Err(VaultPreflightError::HostChanged);
    }
    Ok(())
}
