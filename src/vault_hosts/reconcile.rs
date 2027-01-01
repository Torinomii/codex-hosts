//! Reconciling a provider listing against the local mirror store while
//! preserving local-only state, revision monotonicity, and security floors.

use uuid::Uuid;

use crate::model::{HostProfile, VaultProvider};
use crate::storage::HostStore;

use super::guards::recompute_temporary_mirror_bits;
use super::{
    HostFacts, ItemKey, ItemProblem, apply_with_completeness, mirror_with_completeness,
    revision_is_strictly_older, same_revision,
};

/// One item of a listing, read by its provider.
#[derive(Clone, Debug)]
pub(crate) struct Listed {
    pub(crate) key: ItemKey,
    /// The item name as the provider shows it, for problem reports.
    pub(crate) name: String,
    /// The provider's item revision, kept independent of whether `facts`
    /// parsed as a valid host so stale invalid summaries never evict newer
    /// valid mirrors.
    pub(crate) revision: String,
    pub(crate) facts: Result<HostFacts, ItemProblem>,
}

impl Listed {
    fn effective_revision(&self) -> &str {
        if !self.revision.is_empty() {
            &self.revision
        } else if let Ok(facts) = &self.facts {
            &facts.revision
        } else {
            ""
        }
    }
}

/// Result of bringing the store's mirrors in line with a listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reconciled {
    /// Whether the store needs saving.
    pub(crate) changed: bool,
    /// Number of the provider's hosts after the pass.
    pub(crate) hosts: usize,
    /// Items that are not served, by name.
    pub(crate) problems: Vec<(String, ItemProblem)>,
}

/// Captures `(host_id -> revision_date)` for all existing mirrors of
/// `provider` before an external full-vault listing starts so reconciling a
/// stale listing cannot remove newly committed mirrors or downgrade newer
/// revisions.
pub(crate) fn provider_mirror_baseline(
    store: &HostStore,
    provider: VaultProvider,
) -> std::collections::HashMap<Uuid, String> {
    store
        .hosts
        .iter()
        .filter(|host| host.vault_provider() == Some(provider))
        .map(|host| {
            let rev = host
                .vault()
                .map(|vault| vault.revision_date.clone())
                .unwrap_or_default();
            (host.id, rev)
        })
        .collect()
}

/// Mirrors `listed` (every item of `provider`'s folder or vault) into
/// `store.hosts`: updates or creates one profile per usable Login item,
/// drops that provider's mirrors whose item is gone, and leaves local hosts
/// and other providers' hosts alone. Names are compared like aliases
/// (trimmed, ASCII case-insensitive); a clash with any other host or an
/// already-served item is reported, not resolved.
#[cfg(test)]
pub(crate) fn reconcile(
    store: &mut HostStore,
    provider: VaultProvider,
    listed: Vec<Listed>,
) -> Reconciled {
    reconcile_with_baseline(store, provider, listed, None)
}

/// Same as [`reconcile`], additionally guarding against stale listings when
/// `baseline` was captured before listing from the provider: mirrors created
/// or updated since `baseline` are never removed by an older listing, and
/// existing mirrors are never downgraded to an older or divergent revision.
#[cfg(test)]
pub(crate) fn reconcile_with_baseline(
    store: &mut HostStore,
    provider: VaultProvider,
    listed: Vec<Listed>,
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
) -> Reconciled {
    reconcile_with_options(store, provider, listed, baseline, None)
}

/// Like [`reconcile_with_baseline`], optionally overriding per-item
/// `metadata_complete` (used by 1Password summary listings so identical
/// summary refreshes never report spurious changes).
pub(crate) fn reconcile_with_options(
    store: &mut HostStore,
    provider: VaultProvider,
    listed: Vec<Listed>,
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
    complete_ids: Option<&std::collections::HashSet<Uuid>>,
) -> Reconciled {
    reconcile_with_password_presence(store, provider, listed, baseline, complete_ids, None)
}

fn is_changed_since_baseline(
    host: &HostProfile,
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
) -> bool {
    let Some(base) = baseline else {
        return false;
    };
    let stored_rev = host
        .vault()
        .map(|vault| vault.revision_date.as_str())
        .unwrap_or_default();
    match base.get(&host.id) {
        None => true,
        Some(base_rev) => match (base_rev.is_empty(), stored_rev.is_empty()) {
            (true, true) => false,
            (true, false) | (false, true) => true,
            (false, false) => !same_revision(base_rev, stored_rev),
        },
    }
}

fn is_listing_stale(
    host: &HostProfile,
    listed_rev: &str,
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
) -> bool {
    let stored_rev = host
        .vault()
        .map(|vault| vault.revision_date.as_str())
        .unwrap_or_default();
    // Never erase a populated stored revision with an incomplete listing
    // that lacks a revision timestamp.
    if !stored_rev.is_empty() && listed_rev.is_empty() {
        return true;
    }
    if !stored_rev.is_empty()
        && !listed_rev.is_empty()
        && revision_is_strictly_older(listed_rev, stored_rev)
    {
        return true;
    }
    is_changed_since_baseline(host, baseline)
        && (stored_rev.is_empty()
            || listed_rev.is_empty()
            || (!same_revision(stored_rev, listed_rev)
                && !revision_is_strictly_older(stored_rev, listed_rev)))
}

fn pending_matches_destination(
    entry: &crate::storage::PendingVaultSecurityFloor,
    provider: VaultProvider,
    current_dest: Option<&crate::storage::VaultDestination>,
) -> bool {
    entry.provider == provider
        && match (&entry.destination, current_dest) {
            (Some(expected), Some(current)) => expected == current,
            (Some(_), None) => false,
            (None, _) => true,
        }
}

fn apply_unpromoted_temporary_floor(
    store: &mut HostStore,
    host: &mut HostProfile,
    unpromoted: crate::storage::VaultSecurityFloor,
) -> bool {
    let mut newly_temp = crate::storage::VaultSecurityFloor::default();
    if unpromoted.codex_hidden && !host.advanced.codex_hidden {
        host.advanced.codex_hidden = true;
        newly_temp.codex_hidden = true;
    }
    if unpromoted.require_call_approval && !host.advanced.require_call_approval {
        host.advanced.require_call_approval = true;
        newly_temp.require_call_approval = true;
    }
    if newly_temp.is_empty() {
        return false;
    }
    store
        .temporary_mirror_tightenings
        .entry(host.id)
        .or_default()
        .merge(newly_temp);
    true
}

/// Filters incoming provider items against existing mirrors, alias collisions,
/// and stale baseline revisions.
fn collect_accepted_listings(
    store: &HostStore,
    provider: VaultProvider,
    listed: Vec<Listed>,
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
    problems: &mut Vec<(String, ItemProblem)>,
) -> (Vec<(ItemKey, HostFacts)>, std::collections::HashSet<Uuid>) {
    let mut taken: Vec<String> = store
        .hosts
        .iter()
        .filter(|host| {
            if host.vault_provider() != Some(provider) {
                return true;
            }
            match listed.iter().find(|item| item.key.id == host.id) {
                None => is_changed_since_baseline(host, baseline),
                Some(item) => is_listing_stale(host, item.effective_revision(), baseline),
            }
        })
        .map(|host| host.alias.trim().to_ascii_lowercase())
        .collect();
    // Existing mirrors that changed since `baseline` survive in `store.hosts`
    // even if their incoming update fails `NameTaken` or returns a problem.
    // Reserve their current aliases against OTHER mirrors until a rename
    // succeeds so no two surviving hosts can ever share an alias.
    let mut reserved_fallbacks: std::collections::HashMap<Uuid, String> = store
        .hosts
        .iter()
        .filter(|host| {
            host.vault_provider() == Some(provider)
                && is_changed_since_baseline(host, baseline)
                && listed.iter().any(|item| item.key.id == host.id)
        })
        .map(|host| (host.id, host.alias.trim().to_ascii_lowercase()))
        .collect();
    // Items already mirrored keep their name against newcomers.
    let (existing_items, newcomer_items): (Vec<Listed>, Vec<Listed>) = listed
        .into_iter()
        .partition(|item| store.hosts.iter().any(|host| host.id == item.key.id));
    let mut accepted: Vec<(ItemKey, HostFacts)> = Vec::new();
    let mut preserved_stale_ids = std::collections::HashSet::new();
    for item in existing_items {
        let Some(existing) = store.hosts.iter().find(|host| host.id == item.key.id) else {
            continue;
        };
        if is_listing_stale(existing, item.effective_revision(), baseline) {
            let keep_alias = existing.alias.trim().to_ascii_lowercase();
            reserved_fallbacks.remove(&existing.id);
            if !taken.contains(&keep_alias) {
                taken.push(keep_alias);
            }
            preserved_stale_ids.insert(existing.id);
            continue;
        }
        match item.facts {
            Ok(facts) => {
                let key = facts.alias.to_ascii_lowercase();
                let blocked_by_other_fallback = reserved_fallbacks
                    .iter()
                    .any(|(other_id, alias)| *other_id != existing.id && *alias == key);
                if taken.contains(&key) || blocked_by_other_fallback {
                    problems.push((item.name, ItemProblem::NameTaken));
                } else {
                    reserved_fallbacks.remove(&existing.id);
                    taken.push(key);
                    accepted.push((item.key, facts));
                }
            }
            Err(problem) => problems.push((item.name, problem)),
        }
    }
    for alias in reserved_fallbacks.into_values() {
        if !taken.contains(&alias) {
            taken.push(alias);
        }
    }
    for item in newcomer_items {
        // An item that existed in `baseline` and has since disappeared from
        // `store.hosts` was removed after this listing started; do not let a
        // stale listing resurrect it unless it carries a strictly newer revision.
        if let Some(base_rev) = baseline.and_then(|base| base.get(&item.key.id)) {
            let listed_rev = item.effective_revision();
            let strictly_newer = !base_rev.is_empty()
                && !listed_rev.is_empty()
                && revision_is_strictly_older(base_rev, listed_rev);
            if !strictly_newer {
                continue;
            }
        }
        match item.facts {
            Ok(facts) => {
                let key = facts.alias.to_ascii_lowercase();
                if taken.contains(&key) {
                    problems.push((item.name, ItemProblem::NameTaken));
                } else {
                    taken.push(key);
                    accepted.push((item.key, facts));
                }
            }
            Err(problem) => problems.push((item.name, problem)),
        }
    }
    (accepted, preserved_stale_ids)
}

struct ReconcileCtx<'a> {
    provider: VaultProvider,
    baseline: Option<&'a std::collections::HashMap<Uuid, String>>,
    complete_ids: Option<&'a std::collections::HashSet<Uuid>>,
    populated_password_ids: Option<&'a std::collections::HashSet<Uuid>>,
    current_dest: Option<crate::storage::VaultDestination>,
}

/// Applies accepted items to existing mirrors or inserts newly discovered
/// mirrors, inheriting item-bound security floors and retiring stale cleanups.
fn apply_accepted_mirrors(
    store: &mut HostStore,
    ctx: &ReconcileCtx<'_>,
    accepted: &[(ItemKey, HostFacts)],
    changed: &mut bool,
) -> Vec<usize> {
    let mut created_indices = Vec::new();
    for (item, facts) in accepted {
        let id_matching: Vec<usize> = store
            .pending_vault_security_floors
            .iter()
            .enumerate()
            .filter_map(|(pos, entry)| {
                (entry.item_id == Some(item.id)
                    && pending_matches_destination(entry, ctx.provider, ctx.current_dest.as_ref()))
                .then_some(pos)
            })
            .collect();
        let mut promoted_floor = crate::storage::VaultSecurityFloor::default();
        let mut unpromoted_floor = crate::storage::VaultSecurityFloor::default();
        for &pos in &id_matching {
            let entry = &store.pending_vault_security_floors[pos];
            if entry.written_revision.is_some() {
                promoted_floor.merge(entry.floor);
            } else {
                unpromoted_floor.merge(entry.floor);
            }
        }
        let metadata_complete = match ctx.complete_ids {
            Some(ids) => ids.contains(&item.id),
            None => item.provider == VaultProvider::OnePassword,
        };
        if let Some(pos) = store.hosts.iter().position(|host| host.id == item.id) {
            let mut host = store.hosts[pos].clone();
            if !is_listing_stale(&host, &facts.revision, ctx.baseline) {
                *changed |= apply_with_completeness(facts, item, &mut host, metadata_complete);
                if ctx
                    .populated_password_ids
                    .is_some_and(|ids| ids.contains(&item.id))
                    && host.advanced.allow_empty_vault_password
                {
                    host.advanced.allow_empty_vault_password = false;
                    *changed = true;
                }
            }
            if let Some(floor) = store.vault_security_floors.remove(&item.id) {
                host.advanced.codex_hidden |= floor.codex_hidden;
                host.advanced.require_call_approval |= floor.require_call_approval;
                *changed = true;
            }
            if !promoted_floor.is_empty() {
                let before_hidden = host.advanced.codex_hidden;
                let before_approval = host.advanced.require_call_approval;
                host.advanced.codex_hidden |= promoted_floor.codex_hidden;
                host.advanced.require_call_approval |= promoted_floor.require_call_approval;
                *changed |= host.advanced.codex_hidden != before_hidden
                    || host.advanced.require_call_approval != before_approval;
            }
            if !unpromoted_floor.is_empty() {
                *changed |= apply_unpromoted_temporary_floor(store, &mut host, unpromoted_floor);
            }
            store.hosts[pos] = host;
        } else {
            let mut created = mirror_with_completeness(facts, item, metadata_complete);
            if let Some(floor) = store.vault_security_floors.remove(&item.id) {
                created.advanced.codex_hidden |= floor.codex_hidden;
                created.advanced.require_call_approval |= floor.require_call_approval;
            }
            if !promoted_floor.is_empty() {
                created.advanced.codex_hidden |= promoted_floor.codex_hidden;
                created.advanced.require_call_approval |= promoted_floor.require_call_approval;
            }
            if !unpromoted_floor.is_empty() {
                apply_unpromoted_temporary_floor(store, &mut created, unpromoted_floor);
            }
            if id_matching.len() == 1 {
                let only = &store.pending_vault_security_floors[id_matching[0]];
                let covers_written = only.written_revision.as_deref().is_some_and(|wrev| {
                    same_revision(wrev, &facts.revision)
                        || revision_is_strictly_older(wrev, &facts.revision)
                });
                if covers_written {
                    store.pending_vault_security_floors.remove(id_matching[0]);
                }
            }
            crate::credentials::retire_pending_cleanup_slot(
                &mut store.pending_credential_cleanups,
                item.id,
                crate::credentials::CredentialKind::Password,
            );
            crate::credentials::retire_pending_cleanup_slot(
                &mut store.pending_credential_cleanups,
                item.id,
                crate::credentials::CredentialKind::KeyPassphrase,
            );
            created_indices.push(store.hosts.len());
            store.hosts.push(created);
            *changed = true;
        }
    }
    created_indices
}

/// Resolves unbound pre-create security floors (`item_id == None`) across newly
/// discovered mirrors in the current destination while tracking temporary token
/// ownership for safe rollback on definite pre-write failures.
fn resolve_unbound_pending_creates(
    store: &mut HostStore,
    provider: VaultProvider,
    current_dest: Option<&crate::storage::VaultDestination>,
    created_indices: &[usize],
) {
    if created_indices.is_empty() || store.pending_vault_security_floors.is_empty() {
        return;
    }
    let mut pending_match_counts: Vec<usize> = vec![0; store.pending_vault_security_floors.len()];
    let mut mirror_matches: Vec<(usize, Vec<usize>)> = Vec::with_capacity(created_indices.len());
    for &index in created_indices {
        let alias = store.hosts[index].alias.trim().to_owned();
        let matching: Vec<usize> = store
            .pending_vault_security_floors
            .iter()
            .enumerate()
            .filter_map(|(pos, entry)| {
                if entry.item_id.is_some()
                    || !pending_matches_destination(entry, provider, current_dest)
                {
                    return None;
                }
                let alias_eq = entry.alias.trim().eq_ignore_ascii_case(&alias);
                let endpoint_eq = entry.matches_endpoint(&store.hosts[index]);
                (alias_eq || endpoint_eq).then_some(pos)
            })
            .collect();
        for &pos in &matching {
            pending_match_counts[pos] += 1;
        }
        mirror_matches.push((index, matching));
    }
    let mut to_consume: Vec<(usize, Uuid)> = Vec::new();
    for (index, matching) in &mirror_matches {
        if matching.len() == 1 {
            let pos = matching[0];
            let entry = &store.pending_vault_security_floors[pos];
            let alias_eq = entry
                .alias
                .trim()
                .eq_ignore_ascii_case(store.hosts[*index].alias.trim());
            let endpoint_eq = entry.matches_endpoint(&store.hosts[*index]);
            if pending_match_counts[pos] == 1 && alias_eq && endpoint_eq {
                to_consume.push((pos, store.hosts[*index].id));
            }
        }
    }
    to_consume.sort_unstable_by_key(|(pos, _)| *pos);
    to_consume.dedup_by_key(|(pos, _)| *pos);
    for (index, matching) in &mirror_matches {
        if matching.is_empty() {
            continue;
        }
        let host_id = store.hosts[*index].id;
        let mut durable_floor = crate::storage::VaultSecurityFloor::default();
        let mut temp_floor = crate::storage::VaultSecurityFloor::default();
        let mut claimed_tokens = Vec::new();
        for &pos in matching {
            let entry = &store.pending_vault_security_floors[pos];
            if to_consume.iter().any(|(cpos, _)| *cpos == pos) || entry.written_revision.is_some() {
                durable_floor.merge(entry.floor);
            } else {
                temp_floor.merge(entry.floor);
                claimed_tokens.push(entry.token);
            }
        }
        if !durable_floor.is_empty() {
            store.hosts[*index].advanced.codex_hidden |= durable_floor.codex_hidden;
            store.hosts[*index].advanced.require_call_approval |=
                durable_floor.require_call_approval;
        }
        if !temp_floor.is_empty() {
            let mut host = store.hosts[*index].clone();
            apply_unpromoted_temporary_floor(store, &mut host, temp_floor);
            store.hosts[*index] = host;
            for tok in claimed_tokens {
                let hosts = store.temporary_create_claims.entry(tok).or_default();
                if !hosts.contains(&host_id) {
                    hosts.push(host_id);
                }
            }
        }
    }
    let mut stale_claimed_mirrors: Vec<Uuid> = Vec::new();
    for (pos, winner_id) in to_consume.into_iter().rev() {
        let removed = store.pending_vault_security_floors.remove(pos);
        if let Some(claimed) = store.temporary_create_claims.remove(&removed.token) {
            for other_id in claimed {
                if other_id != winner_id && !stale_claimed_mirrors.contains(&other_id) {
                    stale_claimed_mirrors.push(other_id);
                }
            }
        }
    }
    for other_id in stale_claimed_mirrors {
        recompute_temporary_mirror_bits(store, other_id, None);
    }
}

pub(crate) fn reconcile_with_password_presence(
    store: &mut HostStore,
    provider: VaultProvider,
    listed: Vec<Listed>,
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
    complete_ids: Option<&std::collections::HashSet<Uuid>>,
    populated_password_ids: Option<&std::collections::HashSet<Uuid>>,
) -> Reconciled {
    let mut result = Reconciled::default();
    let (accepted, preserved_stale_ids) =
        collect_accepted_listings(store, provider, listed, baseline, &mut result.problems);
    let before = store.hosts.len();
    let disappearing_ids: Vec<Uuid> = store
        .hosts
        .iter()
        .filter(|host| {
            host.vault_provider() == Some(provider)
                && !accepted.iter().any(|(item, _)| item.id == host.id)
                && !preserved_stale_ids.contains(&host.id)
                && !is_changed_since_baseline(host, baseline)
        })
        .map(|host| host.id)
        .collect();
    for &id in &disappearing_ids {
        result.changed |= preserve_durable_floor_on_removal(store, id);
    }
    store
        .hosts
        .retain(|host| !disappearing_ids.contains(&host.id));
    result.changed |= store.hosts.len() != before;

    let ctx = ReconcileCtx {
        provider,
        baseline,
        complete_ids,
        populated_password_ids,
        current_dest: crate::storage::VaultDestination::current_for(store, provider),
    };
    let created_indices = apply_accepted_mirrors(store, &ctx, &accepted, &mut result.changed);
    resolve_unbound_pending_creates(store, provider, ctx.current_dest.as_ref(), &created_indices);
    result.hosts = store
        .hosts
        .iter()
        .filter(|host| host.vault_provider() == Some(provider))
        .count();
    result
}

/// Preserves durable mirror access restrictions in `vault_security_floors`
/// while excluding any temporary pre-write tightenings and clearing temporary
/// bookkeeping for `host_id` when its mirror is removed.
pub(crate) fn preserve_durable_floor_on_removal(store: &mut HostStore, host_id: Uuid) -> bool {
    let mut changed = false;
    let temp = store
        .temporary_mirror_tightenings
        .remove(&host_id)
        .unwrap_or_default();
    if !temp.is_empty() {
        changed = true;
    }
    let before_claims = store.temporary_create_claims.len();
    for hosts in store.temporary_create_claims.values_mut() {
        let before = hosts.len();
        hosts.retain(|id| *id != host_id);
        changed |= hosts.len() != before;
    }
    store
        .temporary_create_claims
        .retain(|_, hosts| !hosts.is_empty());
    changed |= store.temporary_create_claims.len() != before_claims;
    if let Some(host) = store.hosts.iter().find(|host| host.id == host_id) {
        let floor = crate::storage::VaultSecurityFloor {
            codex_hidden: host.advanced.codex_hidden && !temp.codex_hidden,
            require_call_approval: host.advanced.require_call_approval
                && !temp.require_call_approval,
        };
        if !floor.is_empty() {
            let entry = store.vault_security_floors.entry(host_id).or_default();
            let before = *entry;
            entry.merge(floor);
            changed |= *entry != before;
        }
    }
    changed
}

/// Removes all mirrors of `provider` from `store` while atomically preserving
/// their durable `VaultSecurityFloor` entries (excluding temporary pre-write
/// tightenings) so reconfiguring back never drops committed restrictions or
/// persists aborted pre-write restrictions.
pub(crate) fn clear_provider_mirrors(store: &mut HostStore, provider: VaultProvider) {
    let ids: Vec<Uuid> = store
        .hosts
        .iter()
        .filter(|host| host.vault_provider() == Some(provider))
        .map(|host| host.id)
        .collect();
    for id in ids {
        preserve_durable_floor_on_removal(store, id);
    }
    store
        .hosts
        .retain(|host| host.vault_provider() != Some(provider));
}
