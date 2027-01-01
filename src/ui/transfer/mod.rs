//! Copying or moving hosts from one store to another: the built-in store,
//! Bitwarden and 1Password. The login password goes from the source to the
//! target without passing through the form, the local secrets kept in
//! Credential Manager (key passphrase, sudo and su passwords) are copied to
//! the new profile, and the local settings travel with the host. A move
//! removes an original only once its copy is saved. When the target already
//! has the host (same server and user) or its name, the chosen policy skips
//! it, overwrites the existing host, or keeps both under a free name.
//!
//! The batch delete's password-manager part runs through the same access.

mod commit;
mod dialog;
mod execute;
#[cfg(test)]
mod tests;

#[cfg(test)]
use execute::item_write;
pub(super) use execute::{
    ChainGuard, RemovalProgress, RemovalReport, append_adopted_rollback_notice, merge,
    queue_deferred_rollback_cleanups, remove_items_with_chain_guard, remove_moved_sources,
    remove_unadopted_items, run_tracked,
};
use execute::{credential_failure, restore};
#[cfg(test)]
pub(super) use execute::{remove_items, run};

use std::collections::{HashMap, HashSet};

use codex_hosts_bw::FieldEdit;
use eframe::egui::{self, RichText};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::HostsApp;
use super::bitwarden::{JobError, JobResult, VaultTask};
use super::dialogs::{dialog_button_row, dialog_shell};
use super::services::HostGroup;
use super::status::StatusKind;
use super::vaults::Vaults;
use crate::credentials::{self, CredentialKind};
use crate::i18n::Catalog;
use crate::model::{HostProfile, VaultProvider, normalize_tags};
use crate::vault_hosts::{self, HostFacts, HostWrite, ItemKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransferMode {
    /// The original stays; the copy is named `<alias>-copy`.
    Copy,
    /// The original is removed once the copy is saved; the name stays.
    Move,
}

/// What happens when the target already has the host or its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnConflict {
    /// Leave the host where it is and the target as it is.
    Skip,
    /// Write the host over the existing one, which keeps its id.
    Overwrite,
    /// Add the host under a free name next to the existing one.
    KeepBoth,
}

/// Why a host in the target counts as the one being transferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Clash {
    /// It has the name the transferred host would take.
    SameName,
    /// It reaches the same server as the same user.
    SameHost,
}

/// Summary carried across deferred vault source removal after a Move commits
/// durably to `hosts.json`, so the final UI status reflects the transfer outcome
/// instead of a generic batch-delete message.
#[derive(Debug, Clone)]
pub(super) struct MoveCleanupSummary {
    pub(super) target: HostGroup,
    pub(super) done_count: usize,
    pub(super) overwritten: usize,
    pub(super) skipped: usize,
    pub(super) failed: Vec<(String, String)>,
    pub(super) sources: Vec<HostProfile>,
    /// Original source provider per alias, preserved across unlock retries
    /// even after items leave `sources`.
    pub(super) source_groups: HashMap<String, HostGroup>,
    pub(super) adopted: Vec<String>,
    pub(super) orphans: Vec<HostProfile>,
    pub(super) overwrite_notice: Option<String>,
    pub(super) cred_cleanup_failed: Vec<String>,
}

/// Staged batch-deletion plan carried across waves so every local intermediate
/// in a mixed SSH chain (`vault child -> local -> vault jump`) is durably
/// removed from `hosts.json` + Credential Manager BEFORE its vault jump
/// ancestor is sent to the remote vault for deletion.
#[derive(Clone)]
pub(super) struct BatchDeletePlan {
    pub(super) wave_vaults: Vec<HostProfile>,
    pub(super) pending_vaults: Vec<HostProfile>,
    pub(super) pending_locals: Vec<ConfirmedLocalDelete>,
    pub(super) confirmed_vault_secrets: HashMap<Uuid, [u8; 32]>,
    pub(super) jump_map: HashMap<Uuid, Uuid>,
    /// Remote deletions whose local mirror cleanup previously hit storage
    /// errors (e.g. before a lock prompt), retried independently without
    /// repeating the remote deletion.
    pub(super) pending_mirror_cleanups: Vec<DeletedVaultItem>,
    /// Distinct failed or dependency-blocked selected hosts: `(id, alias, reason)`.
    pub(super) prior_failed: Vec<(Uuid, String, String)>,
    pub(super) prior_retained: Vec<String>,
    pub(super) prior_cleanup_failed: Vec<String>,
}

/// Confirmed local host snapshot (profile + pre-confirmation credential digest)
/// validated under `write_lock` + `try_credential_lock` right before deletion so
/// concurrent edits in another window are never erased.
#[derive(Clone)]
pub(super) struct ConfirmedLocalDelete {
    pub(super) host: HostProfile,
    pub(super) secret_hash: [u8; 32],
}

pub(super) fn snapshot_confirmed_local_deletes(
    hosts: &[HostProfile],
) -> Result<Vec<ConfirmedLocalDelete>, String> {
    let _cred_lock = crate::storage::try_credential_lock_bounded(super::GUI_CRED_LOCK_TIMEOUT)?;
    hosts
        .iter()
        .map(|host| {
            let secret_hash = local_secret_digest(host).map_err(|error| error.to_string())?;
            Ok(ConfirmedLocalDelete {
                host: host.clone(),
                secret_hash,
            })
        })
        .collect()
}

/// Typed transfer graph, alias, and commit validation failures translated
/// through `Catalog` so non-English locales never show English fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransferValidationError {
    TelnetJump,
    SshChain,
    InvalidAlias(String),
    DuplicateAlias(String),
    HostChanged,
    CredentialChanged,
    DestinationSynced,
    Storage(String),
}

impl TransferValidationError {
    fn format(&self, catalog: &Catalog) -> String {
        match self {
            Self::TelnetJump => catalog.text("transfer_err_telnet_jump").to_owned(),
            Self::SshChain => catalog.text("transfer_err_ssh_chain").to_owned(),
            Self::InvalidAlias(alias) => {
                catalog.format("transfer_err_invalid_alias", &[("alias", alias)])
            }
            Self::DuplicateAlias(alias) => {
                catalog.format("transfer_err_duplicate_alias", &[("alias", alias)])
            }
            Self::HostChanged => catalog.text("host_changed").to_owned(),
            Self::CredentialChanged => catalog.text("transfer_err_credential_changed").to_owned(),
            Self::DestinationSynced => catalog.text("transfer_err_destination_synced").to_owned(),
            Self::Storage(error) => catalog.format("storage_error", &[("error", error)]),
        }
    }
}

/// Localized pre-flight failure reasons checked before launching or committing
/// a transfer (including unlock retries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TransferPreflightError {
    BitwardenDisabled,
    OnePasswordDisabled,
    TargetChanged,
    HostChanged,
    CredentialChanged,
    Busy,
}

impl TransferPreflightError {
    pub(super) fn message_key(self) -> &'static str {
        match self {
            Self::BitwardenDisabled => "bw_err_disabled",
            Self::OnePasswordDisabled => "op_err_disabled",
            Self::TargetChanged => "transfer_target_changed",
            Self::HostChanged => "host_changed",
            Self::CredentialChanged => "transfer_err_credential_changed",
            Self::Busy => "busy",
        }
    }
}

/// Snapshot of a vault mirror and its pre-deletion local secret digest, used
/// when reconciling completed remote deletions so a concurrently restored or
/// edited mirror and its new local credentials are never destroyed.
#[derive(Clone)]
pub(super) struct DeletedVaultItem {
    pub(super) host: HostProfile,
    pub(super) secret_hash: Option<[u8; 32]>,
}

/// A vault item written by a transfer worker, tracked in shared state so
/// mid-batch cancellation or timeout can still run orphan cleanup and persist
/// security floors under a fresh, uncancelled `Control`.
#[derive(Clone)]
pub(super) struct TrackedVaultWrite {
    pub(super) source_id: Uuid,
    pub(super) profile: HostProfile,
    pub(super) overwrote: bool,
    pub(super) deleted: bool,
    pub(super) pending_token: Option<Uuid>,
}

/// What a transfer job does; it holds no secret, so it can wait for an
/// unlock and run again.
#[derive(Debug, Clone)]
pub(super) struct TransferRequest {
    pub(super) mode: TransferMode,
    pub(super) target: HostGroup,
    pub(super) on_conflict: OnConflict,
    /// The hosts to transfer, in list order; moves exclude hosts already in `target`.
    pub(super) sources: Vec<HostProfile>,
    /// Every alias in the full persisted store (including unserved providers), lower case.
    taken: HashSet<String>,
    /// The target's hosts as the store holds them: the candidates of a
    /// local target, and the local secrets/confirmed revisions of overwritten vault hosts.
    target_hosts: Vec<HostProfile>,
    /// Full persisted store snapshot used for pre-write SSH jump-chain validation.
    all_hosts: Vec<HostProfile>,
    /// Defer vault source removal until after `hosts.json` is durably saved.
    defer_source_removal: bool,
    /// Persist `VaultSecurityFloor` entries into `hosts.json` immediately on
    /// hidden/approval-required vault writes so other processes cannot discover
    /// them unrestricted before batch commit (enabled by GUI `start_transfer`).
    persist_security_floors: bool,
    /// Full profile snapshots of source and target hosts at plan time, checked before commit.
    snapshots: Vec<HostProfile>,
    /// Pre-confirmation Credential Manager digests of snapshotted sources and
    /// known overwrite targets, validated across unlock retries and before commit.
    confirmed_secret_digests: HashMap<Uuid, [u8; 32]>,
    /// Pinned destination 1Password `(account_id, vault_id)` at start time.
    pinned_op_target: Option<(String, String)>,
    /// Pinned destination Bitwarden `(profile_id, folder_id)` at start time.
    pinned_bw_target: Option<(Uuid, Option<Uuid>)>,
}

impl TransferRequest {
    /// The hosts of `ids` eligible for `mode` into `target`. Moves skip hosts
    /// already in `target`; copies can also duplicate within the same store.
    #[cfg(test)]
    pub(super) fn new(
        mode: TransferMode,
        target: HostGroup,
        on_conflict: OnConflict,
        ids: &[Uuid],
        hosts: &[HostProfile],
    ) -> Self {
        Self::new_with_store(mode, target, on_conflict, ids, hosts, hosts)
    }

    /// Builds a transfer request using `served` for eligible sources/targets
    /// while reserving aliases and validating SSH graphs against `all_hosts`.
    pub(super) fn new_with_store(
        mode: TransferMode,
        target: HostGroup,
        on_conflict: OnConflict,
        ids: &[Uuid],
        served: &[HostProfile],
        all_hosts: &[HostProfile],
    ) -> Self {
        let sources: Vec<HostProfile> = served
            .iter()
            .filter(|host| {
                ids.contains(&host.id)
                    && (mode == TransferMode::Copy || HostGroup::of(host) != target)
            })
            .cloned()
            .collect();
        let target_hosts: Vec<HostProfile> = served
            .iter()
            .filter(|host| HostGroup::of(host) == target)
            .cloned()
            .collect();
        let mut seen = HashSet::new();
        let snapshots = sources
            .iter()
            .chain(target_hosts.iter())
            .filter(|host| seen.insert(host.id))
            .cloned()
            .collect();
        Self {
            mode,
            target,
            on_conflict,
            sources,
            taken: all_hosts
                .iter()
                .map(|host| host.alias.trim().to_ascii_lowercase())
                .collect(),
            target_hosts,
            all_hosts: all_hosts.to_vec(),
            defer_source_removal: false,
            persist_security_floors: false,
            snapshots,
            confirmed_secret_digests: HashMap::new(),
            pinned_op_target: None,
            pinned_bw_target: None,
        }
    }

    /// Verifies that the configured Bitwarden/1Password destination account,
    /// vault, folder, and provider enabled state in `store` still match what
    /// was confirmed when this transfer started (preventing unlock-retry
    /// redirection or writes into disabled providers).
    pub(super) fn verify_pinned_targets(
        &self,
        store: &crate::storage::HostStore,
    ) -> Result<(), TransferPreflightError> {
        if self.target == HostGroup::OnePassword && !store.onepassword.enabled {
            return Err(TransferPreflightError::OnePasswordDisabled);
        }
        if self.target == HostGroup::Bitwarden && !store.bitwarden.enabled {
            return Err(TransferPreflightError::BitwardenDisabled);
        }
        if let Some((expected_account, expected_vault)) = &self.pinned_op_target {
            let current = store
                .onepassword
                .account
                .as_ref()
                .map(|a| (a.account_id.as_str(), a.vault_id.as_str()));
            if current != Some((expected_account.as_str(), expected_vault.as_str())) {
                return Err(TransferPreflightError::TargetChanged);
            }
        }
        if let Some((expected_profile, expected_folder)) = self.pinned_bw_target {
            let current = store
                .bitwarden
                .profile
                .as_ref()
                .map(|p| (p.id, p.folder_id));
            if current != Some((expected_profile, expected_folder)) {
                return Err(TransferPreflightError::TargetChanged);
            }
        }
        for source in &self.sources {
            if !store.serves(source) {
                return Err(match source.vault_provider() {
                    Some(VaultProvider::OnePassword) => TransferPreflightError::OnePasswordDisabled,
                    _ => TransferPreflightError::BitwardenDisabled,
                });
            }
        }
        Ok(())
    }

    /// Verifies pinned destination targets AND confirms every snapshotted
    /// source/target profile still matches `store.hosts` before launching (or
    /// retrying after an unlock prompt), preventing stale restrictions or
    /// settings from exporting credentials.
    pub(super) fn verify_fresh_before_start(
        &self,
        store: &crate::storage::HostStore,
    ) -> Result<(), TransferPreflightError> {
        self.verify_pinned_targets(store)?;
        for expected in &self.snapshots {
            match store.hosts.iter().find(|host| host.id == expected.id) {
                Some(current) if current.matches_ignoring_verification_and_metadata(expected) => {}
                _ => {
                    return Err(TransferPreflightError::HostChanged);
                }
            }
        }
        if !self.confirmed_secret_digests.is_empty() {
            let _cred_lock =
                crate::storage::try_credential_lock_bounded(super::GUI_CRED_LOCK_TIMEOUT)
                    .map_err(|_| TransferPreflightError::Busy)?;
            for expected in &self.snapshots {
                if let Some(&expected_digest) = self.confirmed_secret_digests.get(&expected.id) {
                    match local_secret_digest(expected) {
                        Ok(current_digest) if current_digest == expected_digest => {}
                        _ => return Err(TransferPreflightError::CredentialChanged),
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether the transfer involves `id` as a source or potential overwrite target.
    pub(super) fn involves_host(&self, id: Uuid) -> bool {
        self.sources.iter().any(|host| host.id == id)
            || (self.on_conflict == OnConflict::Overwrite
                && self.target_hosts.iter().any(|host| host.id == id))
    }

    /// Whether the job reads from or writes to `provider`.
    pub(super) fn involves(&self, provider: VaultProvider) -> bool {
        self.target.provider() == Some(provider)
            || self
                .sources
                .iter()
                .any(|host| host.vault_provider() == Some(provider))
    }

    /// The clashes the store already shows, before the job lists the
    /// target itself: alias and kind, per source.
    pub(super) fn known_clashes(&self) -> Vec<(String, Clash)> {
        let existing: Vec<Existing> = self.target_hosts.iter().map(Existing::local).collect();
        let protected: HashSet<Uuid> = if self.mode == TransferMode::Copy {
            self.sources.iter().map(|source| source.id).collect()
        } else {
            HashSet::new()
        };
        self.sources
            .iter()
            .filter_map(|source| {
                find_clash(&base_alias(self.mode, source), source, &existing)
                    .filter(|(_, found)| {
                        self.on_conflict != OnConflict::Overwrite || !protected.contains(&found.id)
                    })
                    .map(|(clash, _)| (source.alias.clone(), clash))
            })
            .collect()
    }
}

/// Truncates `text` at a UTF-8 character boundary so `result.len() + suffix.len() <= MAX_ALIAS_BYTES`.
fn with_bounded_suffix(base: &str, suffix: &str) -> String {
    let max_base = crate::tool::MAX_ALIAS_BYTES.saturating_sub(suffix.len());
    let mut end = base.len().min(max_base);
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &base[..end])
}

/// The name a transferred host asks for: its own for a move,
/// `<alias>-copy` for a copy, bounded to `MAX_ALIAS_BYTES`.
fn base_alias(mode: TransferMode, source: &HostProfile) -> String {
    match mode {
        TransferMode::Move => with_bounded_suffix(source.alias.trim(), ""),
        TransferMode::Copy => with_bounded_suffix(source.alias.trim(), "-copy"),
    }
}

/// `base`, else `base-2`, `base-3`, … whichever `taken` does not hold
/// (compared in lower case), bounded to `MAX_ALIAS_BYTES`.
pub(super) fn free_alias(base: &str, taken: impl Fn(&str) -> bool) -> String {
    (1u32..)
        .map(|number| match number {
            1 => with_bounded_suffix(base, ""),
            _ => with_bounded_suffix(base, &format!("-{number}")),
        })
        .find(|candidate| !taken(&candidate.to_ascii_lowercase()))
        .expect("an unbounded counter always finds a free alias")
}

/// A host the target already has.
#[derive(Debug, Clone)]
struct Existing {
    /// Its profile id (the item key's id for a vault host).
    id: Uuid,
    /// The item, for a vault host.
    key: Option<ItemKey>,
    /// Name, endpoint and login; the revision guards an overwrite.
    facts: HostFacts,
    /// The store's profile of it, when there is one.
    profile: Option<HostProfile>,
}

impl Existing {
    fn local(host: &HostProfile) -> Self {
        Self {
            id: host.id,
            key: vault_hosts::ItemKey::of(host),
            facts: HostFacts {
                alias: host.alias.trim().to_owned(),
                protocol: host.protocol,
                address: host.address.trim().to_owned(),
                port: host.port,
                username: host.username.trim().to_owned(),
                description: host.description.clone(),
                tags: host.tags.clone(),
                revision: host
                    .vault()
                    .map(|vault| vault.revision_date.clone())
                    .unwrap_or_default(),
            },
            profile: Some(host.clone()),
        }
    }
}

fn same_host(facts: &HostFacts, host: &HostProfile) -> bool {
    facts.protocol == host.protocol
        && facts.address.eq_ignore_ascii_case(host.address.trim())
        && facts.port == host.port
        && facts.username == host.username.trim()
}

/// The other target host `alias` or `source` clashes with: one with that name
/// first, else one reaching the same server as the same user. Copying into the
/// source's own store ignores `source` itself so duplicating never self-clashes
/// or overwrites the original.
fn find_clash<'a>(
    alias: &str,
    source: &HostProfile,
    existing: &'a [Existing],
) -> Option<(Clash, &'a Existing)> {
    existing
        .iter()
        .filter(|host| host.id != source.id)
        .find(|host| host.facts.alias.eq_ignore_ascii_case(alias))
        .map(|host| (Clash::SameName, host))
        .or_else(|| {
            existing
                .iter()
                .filter(|host| host.id != source.id)
                .find(|host| same_host(&host.facts, source))
                .map(|host| (Clash::SameHost, host))
        })
}

pub(super) type WrittenSecret = (CredentialKind, Option<Zeroizing<String>>, [u8; 32]);

/// One host that is now in the target store. No `Debug`: it carries the
/// secrets to restore if the store cannot be saved.
pub(super) struct Transferred {
    /// The host as the request read it.
    pub(super) source: HostProfile,
    /// The new profile, not saved in the store yet.
    pub(super) profile: HostProfile,
    /// Whether `profile` overwrote a host the target had.
    pub(super) overwrote: bool,
    /// Credential Manager records written for `profile`, with what they held
    /// before and a SHA-256 hash of what we wrote (for CAS rollback so a
    /// concurrently committed editor write is never clobbered).
    pub(super) written: Vec<WrittenSecret>,
    /// SHA-256 digest of the source host's local Credential Manager secrets at
    /// transfer time, rechecked right before commit so concurrent password edits
    /// are never lost.
    source_secret_hash: Option<[u8; 32]>,
    /// When overwriting a local host and preserving its login password, the
    /// slot and SHA-256 digest observed when staging it, rechecked under
    /// `credential_lock()` before commit so concurrent destination edits are never lost.
    preserved_target_login: Option<(CredentialKind, Option<[u8; 32]>)>,
    /// Pre-transfer digests of an overwritten host's untouched Credential Manager
    /// slots (`stale`, plus `KeyPassphrase` which is deferred until commit),
    /// rechecked under `try_credential_lock()` before mutating or deleting them.
    target_stale_hashes: Vec<(CredentialKind, Option<[u8; 32]>)>,
    /// Key passphrase staged for an overwritten host; written atomically inside
    /// `finish_transfer` under `try_credential_lock()` alongside `hosts.json`
    /// so rollback can never clobber a concurrent editor save of the fixed slot.
    pending_key_passphrase: Option<Zeroizing<String>>,
    /// Records of an overwritten host that the new settings no longer use,
    /// removed once the store is saved.
    pub(super) stale: Vec<CredentialKind>,
    /// Pre-write security floor this worker intentionally applied to the
    /// overwritten mirror in `hosts.json` before calling `vaults.save`.
    applied_pre_write_floor: crate::storage::VaultSecurityFloor,
    /// Unique ownership token of the pre-create pending floor registered for
    /// this item, cleared by token on commit without affecting other attempts.
    pending_floor_token: Option<Uuid>,
    /// Pre-overwrite remote revision observed when planning an overwrite, used
    /// on commit to prune strictly older abandoned item-bound pending tokens.
    overwritten_base_revision: Option<String>,
    /// Why a moved host's original item is still in its password manager.
    pub(super) source_left: Option<String>,
}

/// What a transfer job did, host by host.
pub(super) struct TransferReport {
    pub(super) mode: TransferMode,
    pub(super) target: HostGroup,
    pub(super) done: Vec<Transferred>,
    /// Hosts left alone because the target already had them.
    pub(super) skipped: Vec<(String, Clash)>,
    /// Alias and reason of each host that was not transferred.
    pub(super) failed: Vec<(String, String)>,
    /// Vault originals to trash/archive only after the local store is durably saved.
    deferred_removals: Vec<HostProfile>,
    /// Full store profile snapshots captured when the transfer started, for conflict checking before commit.
    snapshots: Vec<HostProfile>,
    /// Pre-confirmation Credential Manager digests for sources and known overwrite targets.
    confirmed_secret_digests: HashMap<Uuid, [u8; 32]>,
    /// Pinned destination 1Password `(account_id, vault_id)` verified before commit.
    pinned_op_target: Option<(String, String)>,
    /// Pinned destination Bitwarden `(profile_id, folder_id)` verified before commit.
    pinned_bw_target: Option<(Uuid, Option<Uuid>)>,
    /// Set once `hosts.json` durably commits this report; dropping an uncommitted
    /// report (e.g. on cancellation, timeout, or commit failure) automatically
    /// rolls back every written Credential Manager preimage in reverse order.
    committed: bool,
}

impl TransferReport {
    pub(super) fn mark_committed(&mut self) {
        self.committed = true;
    }
}

impl Drop for TransferReport {
    fn drop(&mut self) {
        if !self.committed {
            for done in self.done.iter().rev() {
                let _ = restore(done.profile.id, &done.written);
            }
        }
    }
}

fn chain_touches_affected(
    host: &HostProfile,
    hosts: &[HostProfile],
    affected: &HashSet<Uuid>,
) -> bool {
    if affected.contains(&host.id) {
        return true;
    }
    let mut current = host.jump_host;
    for _ in 0..=hosts.len() {
        let Some(jump_id) = current else {
            return false;
        };
        if affected.contains(&jump_id) {
            return true;
        }
        current = hosts
            .iter()
            .find(|candidate| candidate.id == jump_id)
            .and_then(|candidate| candidate.jump_host);
    }
    false
}

fn validate_ssh_graph(
    hosts: &[HostProfile],
    affected: &HashSet<Uuid>,
) -> Result<(), TransferValidationError> {
    for host in hosts {
        if !chain_touches_affected(host, hosts, affected) {
            continue;
        }
        if host.protocol == crate::model::Protocol::Telnet && host.jump_host.is_some() {
            return Err(TransferValidationError::TelnetJump);
        }
        if host.protocol == crate::model::Protocol::Ssh
            && crate::model::resolve_ssh_chain(host, hosts).is_err()
        {
            return Err(TransferValidationError::SshChain);
        }
    }
    Ok(())
}

pub(super) fn validate_affected_ssh_chains(
    hosts: &[HostProfile],
    edited_id: Uuid,
) -> Result<(), &'static str> {
    let affected = HashSet::from([edited_id]);
    validate_ssh_graph(hosts, &affected).map_err(|error| match error {
        TransferValidationError::TelnetJump => "validation_telnet_chain",
        _ => "validation_chain",
    })
}

fn validate_unique_aliases(
    hosts: &[HostProfile],
    touched: &HashSet<Uuid>,
) -> Result<(), TransferValidationError> {
    for host in hosts {
        if !touched.contains(&host.id) {
            continue;
        }
        if !crate::model::valid_alias(&host.alias) {
            return Err(TransferValidationError::InvalidAlias(host.alias.clone()));
        }
        let key = host.alias.trim().to_ascii_lowercase();
        if hosts
            .iter()
            .any(|other| other.id != host.id && other.alias.trim().to_ascii_lowercase() == key)
        {
            return Err(TransferValidationError::DuplicateAlias(host.alias.clone()));
        }
    }
    Ok(())
}

/// Verifies under `credential_lock()` that no source, overwritten target,
/// newly synchronized mirror, or staged Credential Manager slot changed
/// concurrently before committing `report` into `hosts.json`.
fn validate_transfer_commit(
    current_hosts: &[HostProfile],
    report: &TransferReport,
) -> Result<(), TransferValidationError> {
    for done in &report.done {
        let check = |id: Uuid| {
            let Some(expected) = report.snapshots.iter().find(|s| s.id == id) else {
                return Ok(());
            };
            match current_hosts.iter().find(|host| host.id == id) {
                Some(current) if current.matches_ignoring_verification_and_metadata(expected) => {
                    Ok(())
                }
                _ => Err(TransferValidationError::HostChanged),
            }
        };
        check(done.source.id)?;
        if let Some(expected_hash) = done.source_secret_hash {
            let current_hash = local_secret_digest(&done.source)
                .map_err(|error| TransferValidationError::Storage(error.to_string()))?;
            if current_hash != expected_hash {
                return Err(TransferValidationError::CredentialChanged);
            }
        }
        if let Some(expected) = report.snapshots.iter().find(|s| s.id == done.profile.id) {
            let mut expected_current = expected.clone();
            expected_current.advanced.codex_hidden |= done.applied_pre_write_floor.codex_hidden;
            expected_current.advanced.require_call_approval |=
                done.applied_pre_write_floor.require_call_approval;
            match current_hosts.iter().find(|host| host.id == done.profile.id) {
                Some(current)
                    if current.matches_ignoring_verification_and_metadata(&expected_current) => {}
                _ => {
                    return Err(TransferValidationError::HostChanged);
                }
            }
            if let Some(&confirmed_target_digest) =
                report.confirmed_secret_digests.get(&expected.id)
            {
                let current_target_digest = local_secret_digest(expected)
                    .map_err(|error| TransferValidationError::Storage(error.to_string()))?;
                if current_target_digest != confirmed_target_digest {
                    return Err(TransferValidationError::CredentialChanged);
                }
            }
        } else if current_hosts.iter().any(|host| host.id == done.profile.id) {
            return Err(TransferValidationError::DestinationSynced);
        }
        if let Some((kind, expected_hash)) = done.preserved_target_login {
            let current_hash = credentials::load(done.profile.id, kind)
                .map_err(|error| TransferValidationError::Storage(error.to_string()))?
                .map(|secret| hash_secret(secret.as_str()));
            if current_hash != expected_hash {
                return Err(TransferValidationError::CredentialChanged);
            }
        }
        for &(kind, expected_hash) in &done.target_stale_hashes {
            let current_hash = credentials::load(done.profile.id, kind)
                .map_err(|error| TransferValidationError::Storage(error.to_string()))?
                .map(|secret| hash_secret(secret.as_str()));
            if current_hash != expected_hash {
                return Err(TransferValidationError::CredentialChanged);
            }
        }
        for (kind, _, written_verifier) in &done.written {
            let current_verifier = match credentials::load(done.profile.id, *kind)
                .map_err(|error| TransferValidationError::Storage(error.to_string()))?
            {
                Some(secret) => {
                    credentials::cleanup_slot_verifier(done.profile.id, *kind, secret.as_str())
                        .map_err(|error| TransferValidationError::Storage(error.to_string()))?
                }
                None => None,
            };
            if current_verifier != Some(*written_verifier) {
                return Err(TransferValidationError::CredentialChanged);
            }
        }
    }
    Ok(())
}

/// Tightens any concurrently synchronized vault mirror in `store` and persists
/// `VaultSecurityFloor` entries for unmirrored hidden/approval-required items
/// so neither aborted overwrites nor later refreshes can expose them to Codex.
fn apply_vault_security_protection(
    store: &mut crate::storage::HostStore,
    writes: &[TrackedVaultWrite],
) -> bool {
    let mut changed = false;
    for write in writes {
        if !write.profile.is_vault_host() {
            continue;
        }
        let mut floor = crate::storage::VaultSecurityFloor {
            codex_hidden: write.profile.advanced.codex_hidden,
            require_call_approval: write.profile.advanced.require_call_approval,
        };
        // Also merge any restrictions placed on the source host concurrently
        // while the remote vault write was in flight.
        if let Some(live_source) = store.hosts.iter().find(|host| host.id == write.source_id) {
            floor.codex_hidden |= live_source.advanced.codex_hidden;
            floor.require_call_approval |= live_source.advanced.require_call_approval;
        }
        if let Some(source_floor) = store.vault_security_floors.get(&write.source_id).copied() {
            floor.merge(source_floor);
        }
        if floor.is_empty() {
            continue;
        }
        if let Some(current) = store
            .hosts
            .iter_mut()
            .find(|host| host.id == write.profile.id)
        {
            if floor.codex_hidden && !current.advanced.codex_hidden {
                current.advanced.codex_hidden = true;
                changed = true;
            }
            if floor.require_call_approval && !current.advanced.require_call_approval {
                current.advanced.require_call_approval = true;
                changed = true;
            }
        }
        // Always retain the floor in `vault_security_floors` AND keep an
        // item-bound `PendingVaultSecurityFloor` with `written_revision` so
        // an earlier stale transfer commit cannot erase this protection.
        // Clear only the temporary restriction bits reinforced by `floor` so
        // another concurrent writer's distinct temporary bit survives.
        if let Some(temp) = store
            .temporary_mirror_tightenings
            .get_mut(&write.profile.id)
        {
            let before_temp = *temp;
            if floor.codex_hidden {
                temp.codex_hidden = false;
            }
            if floor.require_call_approval {
                temp.require_call_approval = false;
            }
            if *temp != before_temp {
                changed = true;
            }
            if temp.is_empty() {
                store.temporary_mirror_tightenings.remove(&write.profile.id);
            }
        }
        let entry = store
            .vault_security_floors
            .entry(write.profile.id)
            .or_default();
        let before = *entry;
        entry.merge(floor);
        if *entry != before {
            changed = true;
        }
        let written_rev = write
            .profile
            .vault()
            .map(|v| v.revision_date.clone())
            .filter(|rev| !rev.is_empty());
        let mut updated_pending = false;
        if let Some(token) = write.pending_token {
            for pending in &mut store.pending_vault_security_floors {
                if pending.token == token {
                    if pending.item_id != Some(write.profile.id) {
                        pending.item_id = Some(write.profile.id);
                        changed = true;
                    }
                    if written_rev.is_some() && pending.written_revision != written_rev {
                        pending.written_revision.clone_from(&written_rev);
                        changed = true;
                    }
                    let before_floor = pending.floor;
                    pending.floor.merge(floor);
                    changed |= pending.floor != before_floor;
                    updated_pending = true;
                    break;
                }
            }
        }
        if !updated_pending && written_rev.is_some() {
            let provider = write
                .profile
                .vault_provider()
                .unwrap_or(VaultProvider::Bitwarden);
            store
                .pending_vault_security_floors
                .push(crate::storage::PendingVaultSecurityFloor {
                    token: write.pending_token.unwrap_or_else(Uuid::new_v4),
                    item_id: Some(write.profile.id),
                    base_revision: None,
                    written_revision: written_rev,
                    destination: crate::storage::VaultDestination::current_for(store, provider),
                    provider,
                    alias: write.profile.alias.clone(),
                    protocol: write.profile.protocol,
                    address: write.profile.address.trim().to_owned(),
                    port: write.profile.port,
                    username: write.profile.username.trim().to_owned(),
                    floor,
                });
            changed = true;
        }
    }
    changed
}

type KeyPassphrasePreimage = (Uuid, String, Option<Zeroizing<String>>);

fn rollback_key_passphrases(written: Vec<KeyPassphrasePreimage>) -> Vec<String> {
    let mut failures = Vec::new();
    for (id, alias, prev) in written.into_iter().rev() {
        let result = match prev {
            Some(s) => credentials::store(id, CredentialKind::KeyPassphrase, s.as_str()),
            None => credentials::delete(id, CredentialKind::KeyPassphrase),
        };
        if let Err(error) = result {
            failures.push(format!("{alias}: {error}"));
        }
    }
    failures
}

/// Writes deferred `KeyPassphrase` slots atomically under an already-held
/// `try_credential_lock()`, rolling back all prior writes on ANY load or store
/// error and reporting any rollback failures explicitly.
fn write_pending_key_passphrases(
    catalog: &Catalog,
    done_list: &[Transferred],
) -> Result<Vec<KeyPassphrasePreimage>, String> {
    let mut written: Vec<KeyPassphrasePreimage> = Vec::new();
    for done in done_list {
        if let Some(secret) = &done.pending_key_passphrase {
            let before = match credentials::load(done.profile.id, CredentialKind::KeyPassphrase) {
                Ok(before) => before,
                Err(error) => {
                    let rb = rollback_key_passphrases(written);
                    return Err(format_passphrase_rollback_error(
                        catalog,
                        error.to_string(),
                        rb,
                    ));
                }
            };
            if let Err(error) =
                credentials::store(done.profile.id, CredentialKind::KeyPassphrase, secret)
            {
                let rb = rollback_key_passphrases(written);
                return Err(format_passphrase_rollback_error(
                    catalog,
                    error.to_string(),
                    rb,
                ));
            }
            written.push((done.profile.id, done.profile.alias.clone(), before));
        }
    }
    Ok(written)
}

fn format_passphrase_rollback_error(
    catalog: &Catalog,
    error: String,
    rollback_failures: Vec<String>,
) -> String {
    if rollback_failures.is_empty() {
        error
    } else {
        let aliases = rollback_failures.join(", ");
        catalog.format(
            "transfer_err_passphrase_restore",
            &[("error", &error), ("aliases", &aliases)],
        )
    }
}

#[derive(Clone)]
pub(super) enum RecoveryOrphans {
    /// Store was readable: `0` contains confirmed unadopted creations ready for
    /// remote rollback.
    Verified(Vec<HostProfile>),
    /// Store could not be loaded to verify adoption: `0` lists candidate
    /// creations that could not be verified and must be surfaced explicitly.
    Unverified(Vec<HostProfile>),
}

enum RecoveryAttempt {
    Done {
        store: crate::storage::HostStore,
        orphans: Vec<HostProfile>,
    },
    Contended,
    Failed {
        store: Option<crate::storage::HostStore>,
        orphans: RecoveryOrphans,
        warning: String,
    },
}

fn candidate_created_vault_writes(writes: &[TrackedVaultWrite]) -> Vec<HostProfile> {
    writes
        .iter()
        .filter(|write| !write.overwrote && !write.deleted && write.profile.is_vault_host())
        .map(|write| write.profile.clone())
        .collect()
}

fn format_unverified_orphans_notice(
    catalog: &Catalog,
    base: &str,
    candidates: &[HostProfile],
) -> String {
    let mut aliases = Vec::new();
    for host in candidates {
        if !aliases.contains(&host.alias) {
            aliases.push(host.alias.clone());
        }
    }
    if aliases.is_empty() {
        return base.to_owned();
    }
    let detail = format!("[{}]", aliases.join(", "));
    catalog.format(
        "transfer_err_rollback_verify",
        &[("base", base), ("error", detail.as_str())],
    )
}

fn find_orphaned_vault_writes(
    store: &crate::storage::HostStore,
    writes: &[TrackedVaultWrite],
) -> Vec<HostProfile> {
    writes
        .iter()
        .filter(|write| {
            !write.overwrote
                && !write.deleted
                && write.profile.is_vault_host()
                && !store.hosts.iter().any(|h| h.id == write.profile.id)
        })
        .map(|write| write.profile.clone())
        .collect()
}

/// Performs ONE non-sleeping bounded attempt on the GUI thread to persist
/// security-floor/mirror protection and identify verified orphans. Returns
/// [`RecoveryAttempt::Contended`] on transient lock/save contention so the
/// caller can offload retries to a worker without stalling UI rendering.
fn persist_security_protection_once(
    catalog: &Catalog,
    writes: &[TrackedVaultWrite],
) -> RecoveryAttempt {
    let Ok(_locks) =
        crate::storage::acquire_write_and_credential_lock(Some(super::GUI_CRED_LOCK_TIMEOUT))
    else {
        return RecoveryAttempt::Contended;
    };
    let mut latest = match crate::storage::HostStore::load() {
        Ok(store) => store,
        Err(error) => {
            return RecoveryAttempt::Failed {
                store: None,
                orphans: RecoveryOrphans::Unverified(candidate_created_vault_writes(writes)),
                warning: catalog.format(
                    "transfer_err_security_floor_save",
                    &[("error", &error.to_string())],
                ),
            };
        }
    };
    if !apply_vault_security_protection(&mut latest, writes) {
        let orphans = find_orphaned_vault_writes(&latest, writes);
        return RecoveryAttempt::Done {
            store: latest,
            orphans,
        };
    }
    match latest.save() {
        Ok(()) => {
            let orphans = find_orphaned_vault_writes(&latest, writes);
            RecoveryAttempt::Done {
                store: latest,
                orphans,
            }
        }
        Err(
            crate::storage::StorageError::WriteBlocked(_) | crate::storage::StorageError::Changed,
        ) => RecoveryAttempt::Contended,
        Err(error) => {
            let reloaded = crate::storage::HostStore::load().ok();
            let orphans = match reloaded.as_ref() {
                Some(store) => RecoveryOrphans::Verified(find_orphaned_vault_writes(store, writes)),
                None => RecoveryOrphans::Unverified(candidate_created_vault_writes(writes)),
            };
            RecoveryAttempt::Failed {
                store: reloaded,
                orphans,
                warning: catalog.format(
                    "transfer_err_security_floor_save",
                    &[("error", &error.to_string())],
                ),
            }
        }
    }
}

/// Worker-side retry loop for persisting security-floor/mirror protection and
/// computing verified orphans off the GUI thread, releasing write/credential
/// locks BEFORE every retry sleep so cooperating local writers are never stalled.
pub(super) fn persist_security_protection_worker(
    catalog: &Catalog,
    writes: &[TrackedVaultWrite],
) -> (RecoveryOrphans, Option<String>) {
    let mut last_save_error = None;
    let mut final_store = None;
    for attempt in 0..10 {
        let step = (|| {
            let _locks = match crate::storage::acquire_write_and_credential_lock(Some(
                std::time::Duration::from_millis(200),
            )) {
                Ok(locks) => locks,
                Err(error) => return Err((true, error)),
            };
            let mut latest =
                crate::storage::HostStore::load().map_err(|error| (false, error.to_string()))?;
            if !apply_vault_security_protection(&mut latest, writes) {
                return Ok(latest);
            }
            match latest.save() {
                Ok(()) => Ok(latest),
                Err(
                    error @ (crate::storage::StorageError::WriteBlocked(_)
                    | crate::storage::StorageError::Changed),
                ) => Err((true, error.to_string())),
                Err(error) => Err((false, error.to_string())),
            }
        })();
        match step {
            Ok(store) => {
                final_store = Some(store);
                last_save_error = None;
                break;
            }
            Err((true, error)) if attempt < 9 => {
                last_save_error = Some(error);
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err((_, error)) => {
                last_save_error = Some(error);
                final_store = crate::storage::HostStore::load().ok();
                break;
            }
        }
    }
    let orphans = match final_store.as_ref() {
        Some(latest) => RecoveryOrphans::Verified(find_orphaned_vault_writes(latest, writes)),
        None => RecoveryOrphans::Unverified(candidate_created_vault_writes(writes)),
    };
    let warning = last_save_error
        .map(|err| catalog.format("transfer_err_security_floor_save", &[("error", &err)]));
    (orphans, warning)
}

fn format_remote_overwrites_notice(
    catalog: &Catalog,
    writes: &[TrackedVaultWrite],
) -> Option<String> {
    let mut aliases = Vec::new();
    for write in writes {
        if write.overwrote
            && write.profile.is_vault_host()
            && !aliases.contains(&write.profile.alias)
        {
            aliases.push(write.profile.alias.clone());
        }
    }
    if aliases.is_empty() {
        return None;
    }
    let joined = aliases.join(", ");
    Some(catalog.format("transfer_remote_overwrites_kept", &[("aliases", &joined)]))
}

fn hash_secret(secret: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

struct SourceLocalSecrets {
    login_password: Option<Zeroizing<String>>,
    key_passphrase: Option<Zeroizing<String>>,
    sudo_passwords: Vec<Option<Zeroizing<String>>>,
    digest: [u8; 32],
}

/// Reads ALL local Credential Manager records for `source` ONCE under
/// `try_credential_lock()` and computes the exact SHA-256 digest of those
/// in-memory values, preventing any TOCTOU mismatch with a concurrent editor
/// save that later rolls back.
fn read_source_local_secrets(source: &HostProfile) -> Result<SourceLocalSecrets, JobError> {
    use sha2::{Digest, Sha256};
    let _cred_lock = crate::storage::try_credential_lock().map_err(JobError::Other)?;
    let mut hasher = Sha256::new();
    let mut feed = |value: &Option<Zeroizing<String>>| match value {
        Some(secret) => {
            hasher.update([1u8]);
            hasher.update((secret.len() as u64).to_le_bytes());
            hasher.update(secret.as_bytes());
        }
        None => hasher.update([0u8]),
    };
    let login_password = if !source.is_vault_host() {
        let secret = credentials::load(source.id, credentials::login_password_kind(source))
            .map_err(credential_failure)?;
        feed(&secret);
        secret
    } else {
        None
    };
    let key_passphrase =
        credentials::load(source.id, CredentialKind::KeyPassphrase).map_err(credential_failure)?;
    feed(&key_passphrase);
    let mut sudo_passwords = Vec::new();
    if let Some(sudo) = &source.advanced.sudo {
        for cred in &sudo.credentials {
            let secret = credentials::load(source.id, CredentialKind::SudoPassword(cred.id))
                .map_err(credential_failure)?;
            feed(&secret);
            sudo_passwords.push(secret);
        }
    }
    Ok(SourceLocalSecrets {
        login_password,
        key_passphrase,
        sudo_passwords,
        digest: hasher.finalize().into(),
    })
}

pub(super) fn snapshot_local_secret_digest(host: &HostProfile) -> Result<[u8; 32], String> {
    let _cred_lock = crate::storage::try_credential_lock_bounded(super::GUI_CRED_LOCK_TIMEOUT)?;
    local_secret_digest(host).map_err(|error| error.to_string())
}

fn snapshot_local_secret_digest_blocking(host: &HostProfile) -> Result<[u8; 32], String> {
    let _cred_lock = crate::storage::try_credential_lock()?;
    local_secret_digest(host).map_err(|error| error.to_string())
}

pub(super) fn local_secret_digest(
    host: &HostProfile,
) -> Result<[u8; 32], credentials::CredentialError> {
    credentials::host_secret_digest(host)
}

fn simulate_step(
    graph: &[HostProfile],
    mode: TransferMode,
    source: &HostProfile,
    planned_id: Uuid,
    planned_alias: &str,
    moved_ids: &HashMap<Uuid, Uuid>,
) -> Vec<HostProfile> {
    let mut next = graph.to_vec();
    if mode == TransferMode::Move {
        next.retain(|host| host.id != source.id);
    }
    let mut proposed = source.clone();
    proposed.id = planned_id;
    proposed.alias = planned_alias.to_owned();
    // Apply any jump-host remapping from earlier moves in this same batch so
    // moving [jump, target] and [target, jump] validate identically.
    if let Some(remapped) = proposed.jump_host.and_then(|jump| moved_ids.get(&jump)) {
        proposed.jump_host = Some(*remapped);
    }
    match next.iter_mut().find(|host| host.id == planned_id) {
        Some(slot) => *slot = proposed,
        None => next.push(proposed),
    }
    if mode == TransferMode::Move {
        for host in &mut next {
            if host.jump_host == Some(source.id) {
                host.jump_host = Some(planned_id);
            }
        }
    }
    next
}

fn verify_confirmed_overwrite(
    request: &TransferRequest,
    alias: &str,
    source: &HostProfile,
    existing: &Existing,
) -> Result<String, JobError> {
    let confirmed_existing: Vec<Existing> =
        request.target_hosts.iter().map(Existing::local).collect();
    let confirmed_clash = find_clash(
        &base_alias(request.mode, source),
        source,
        &confirmed_existing,
    );
    if let Some((_, confirmed_target)) = confirmed_clash {
        // Pin strictly to the exact item ID shown at confirmation time so deleting
        // a name-clashing item never silently redirects overwrite onto another item.
        if existing.id != confirmed_target.id {
            return Err(JobError::Conflict);
        }
        let mut expected_revision = existing.facts.revision.clone();
        if !confirmed_target.facts.revision.is_empty() {
            if !vault_hosts::same_revision(
                &confirmed_target.facts.revision,
                &existing.facts.revision,
            ) {
                return Err(JobError::Conflict);
            }
            expected_revision = confirmed_target.facts.revision.clone();
        }
        return Ok(expected_revision);
    }
    // Confirmation showed no clash in `target_hosts`; reject if `existing`
    // matches an existing confirmed mirror (which must have drifted) or replaces one.
    let drifted_or_replaced = request.target_hosts.iter().any(|confirmed| {
        confirmed.id != source.id
            && (confirmed.id == existing.id
                || confirmed.alias.trim().eq_ignore_ascii_case(alias)
                || (confirmed.protocol == source.protocol
                    && confirmed
                        .address
                        .eq_ignore_ascii_case(source.address.trim())
                    && confirmed.port == source.port
                    && confirmed.username.trim() == source.username.trim()))
    });
    if drifted_or_replaced {
        return Err(JobError::Conflict);
    }
    Ok(existing.facts.revision.clone())
}

/// The copy-or-move dialog, while open.
pub(super) struct TransferPrompt {
    pub(super) ids: Vec<Uuid>,
    pub(super) mode: TransferMode,
    pub(super) target: HostGroup,
    pub(super) on_conflict: OnConflict,
}
