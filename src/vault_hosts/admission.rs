//! Runtime admission, mirror refresh, target revalidation, and login
//! password resolution for vault-backed SSH and Telnet operations.

use std::future::Future;

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{HostProfile, Protocol, VaultProvider};
use crate::ssh::RemoteFailure;
use crate::storage::HostStore;
use crate::{bitwarden, onepassword};

use super::reconcile::preserve_durable_floor_on_removal;
use super::{HostFacts, ItemKey, probe, refresh_mirror, revision_is_strictly_older, same_revision};

/// Refreshes and persists the mirror behind a vault host under one atomic
/// `write_lock()` loop, retrying on `StorageError::Changed` / `WriteBlocked`
/// and repeating presence and `store.serves(&refreshed)` checks against the
/// fresh store so stale visibility, approval, or provider-enabled state is
/// never returned when a concurrent edit lands.
#[cfg(test)]
pub(crate) fn reload_admitted_host(
    host: &HostProfile,
    item: &ItemKey,
    facts: &HostFacts,
) -> Result<HostProfile, RemoteFailure> {
    reload_admitted_host_with_password(host, item, facts, false)
}

pub(crate) fn reload_admitted_host_with_password(
    host: &HostProfile,
    item: &ItemKey,
    facts: &HostFacts,
    has_populated_password: bool,
) -> Result<HostProfile, RemoteFailure> {
    let orig_rev = host
        .vault()
        .map(|vault| vault.revision_date.as_str())
        .unwrap_or_default();
    let _write = crate::storage::write_lock();
    let mut last_error = String::new();
    for attempt in 0..10 {
        let mut store = HostStore::load()
            .map_err(|error| RemoteFailure::new("STORE_READ_FAILED", error.to_string()))?;
        let Some(existing) = store.hosts.iter().find(|candidate| candidate.id == item.id) else {
            return Err(RemoteFailure::new(
                "ALIAS_NOT_FOUND",
                format!(
                    "The host {} was removed from the store before vault admission completed.",
                    host.alias
                ),
            ));
        };
        if ItemKey::of(existing).as_ref() != Some(item) {
            return Err(RemoteFailure::new(
                "APPROVAL_TARGET_CHANGED",
                format!(
                    "The host {} changed vault item identity before admission completed; retry the call.",
                    host.alias
                ),
            ));
        }
        // Reject empty/whitespace incoming revisions unconditionally (even when
        // the stored mirror revision is empty), reject strictly older incoming
        // facts, and reject incomparable concurrent revision changes.
        if facts.revision.trim().is_empty() {
            return Err(RemoteFailure::new(
                "STORE_WRITE_FAILED",
                format!(
                    "The provider returned {} without a revision; retry the call.",
                    host.alias
                ),
            ));
        }
        let stored_rev = existing
            .vault()
            .map(|vault| vault.revision_date.as_str())
            .unwrap_or_default();
        if !stored_rev.is_empty()
            && (facts.revision.is_empty()
                || revision_is_strictly_older(&facts.revision, stored_rev))
        {
            return Err(RemoteFailure::new(
                "STORE_WRITE_FAILED",
                format!(
                    "The mirror for {} is already at a newer revision than the read item; retry the call.",
                    host.alias
                ),
            ));
        }
        if !stored_rev.is_empty()
            && !same_revision(stored_rev, &facts.revision)
            && !revision_is_strictly_older(stored_rev, &facts.revision)
            && (orig_rev.is_empty() || !same_revision(stored_rev, orig_rev))
        {
            return Err(RemoteFailure::new(
                "STORE_WRITE_FAILED",
                format!(
                    "The mirror for {} advanced to a newer revision before admission completed; retry the call.",
                    host.alias
                ),
            ));
        }
        let mut changed = refresh_mirror(&mut store.hosts, item, facts);
        if has_populated_password
            && let Some(candidate) = store
                .hosts
                .iter_mut()
                .find(|candidate| candidate.id == item.id)
            && candidate.advanced.allow_empty_vault_password
        {
            candidate.advanced.allow_empty_vault_password = false;
            changed = true;
        }
        let refreshed = store
            .hosts
            .iter()
            .find(|candidate| candidate.id == item.id)
            .cloned()
            .ok_or_else(|| {
                RemoteFailure::new(
                    "ALIAS_NOT_FOUND",
                    format!(
                        "The host {} was removed from the store before vault admission completed.",
                        host.alias
                    ),
                )
            })?;
        if !store.serves(&refreshed) {
            let (code, name) = match refreshed.vault_provider() {
                Some(VaultProvider::OnePassword) => ("ONEPASSWORD_DISABLED", "1Password"),
                _ => ("BITWARDEN_DISABLED", "Bitwarden"),
            };
            return Err(RemoteFailure::new(
                code,
                format!("{name} was disabled in host settings before admission completed."),
            ));
        }
        if !changed {
            return Ok(refreshed);
        }
        match store.save() {
            Ok(()) => return Ok(refreshed),
            Err(
                error @ (crate::storage::StorageError::Changed
                | crate::storage::StorageError::WriteBlocked(_)),
            ) if attempt < 9 => {
                last_error = error.to_string();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(error) => {
                return Err(RemoteFailure::new(
                    "STORE_WRITE_FAILED",
                    format!(
                        "Could not persist the refreshed mirror for {} ({error}); retry the call.",
                        host.alias
                    ),
                ));
            }
        }
    }
    Err(RemoteFailure::new(
        "STORE_WRITE_FAILED",
        format!(
            "Could not persist the refreshed mirror for {} ({last_error}); retry the call.",
            host.alias
        ),
    ))
}

/// Removes the mirror of an item that no longer exists ONLY if the configured
/// provider destination and stored mirror identity/revision still match the
/// operation that observed the missing or moved item, while atomically
/// preserving its `VaultSecurityFloor`.
pub(crate) fn drop_mirror(
    expected_dest: &crate::storage::VaultDestination,
    expected_host: &HostProfile,
) {
    let _write = crate::storage::write_lock();
    if let Ok(mut store) = HostStore::load() {
        if !expected_dest.matches_location(&store) {
            return;
        }
        let Some(pos) = store
            .hosts
            .iter()
            .position(|host| host.id == expected_host.id)
        else {
            return;
        };
        let current = &store.hosts[pos];
        if ItemKey::of(current) != ItemKey::of(expected_host) {
            return;
        }
        let curr_rev = current
            .vault()
            .map(|v| v.revision_date.as_str())
            .unwrap_or_default();
        let exp_rev = expected_host
            .vault()
            .map(|v| v.revision_date.as_str())
            .unwrap_or_default();
        match (curr_rev.is_empty(), exp_rev.is_empty()) {
            (false, false) => {
                if !same_revision(curr_rev, exp_rev) {
                    return;
                }
            }
            (false, true) | (true, false) => return,
            (true, true) => {
                if !expected_host.matches_ignoring_verification_and_metadata(current) {
                    return;
                }
            }
        }
        preserve_durable_floor_on_removal(&mut store, expected_host.id);
        store.hosts.remove(pos);
        let _ = store.save();
    }
}

/// Admission for one host operation. It changes whenever the item does (and,
/// for Bitwarden, whenever the session key does), so a retained SSH session
/// is not reused after the item changed elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Admission {
    Bitwarden(bitwarden::Admission),
    OnePassword { item_id: Uuid, revision: String },
}

/// What the connection authenticates with, read by the admission so the
/// connection does not start the CLI again. No `Debug`.
pub(crate) enum VaultLogin {
    Bitwarden(bitwarden::VaultLogin),
    OnePassword(Option<Zeroizing<String>>),
}

impl VaultLogin {
    /// The password the admission read, if the item has one.
    pub(crate) fn password(&self) -> Option<&Zeroizing<String>> {
        match self {
            Self::Bitwarden(login) => login.password.as_ref(),
            Self::OnePassword(password) => password.as_ref(),
        }
    }

    pub(crate) fn take_password(&mut self) -> Option<Zeroizing<String>> {
        match self {
            Self::Bitwarden(login) => login.password.take(),
            Self::OnePassword(password) => password.take(),
        }
    }
}

/// An admitted login: the host as the item describes it right now, the
/// pool key material, and what the connection authenticates with.
pub(crate) struct AdmittedLogin {
    pub(crate) host: HostProfile,
    pub(crate) admission: Admission,
    pub(crate) login: VaultLogin,
}

fn not_a_vault_host() -> RemoteFailure {
    RemoteFailure::new(
        "PROFILE_INVALID",
        "The host is not defined in a password manager.",
    )
}

pub(crate) fn audit_metrics(provider: VaultProvider, cache_hit: bool) -> serde_json::Value {
    serde_json::json!({"provider": provider, "cache_hit": cache_hit})
}

/// Admits a login operation for a vault-backed host through its password
/// manager. Every call goes through here, including one that reuses a
/// retained session.
pub(crate) async fn admit(host: &HostProfile) -> Result<AdmittedLogin, RemoteFailure> {
    if let Some(provider) = host.vault_provider()
        && let Some(prepared) = probe::admitted(host)
    {
        crate::logging::Span::new("vault", "vault_read", Some(&host.alias))
            .finish(&prepared, || audit_metrics(provider, true));
        return prepared;
    }
    match host.vault_provider() {
        Some(VaultProvider::Bitwarden) => {
            let admitted = bitwarden::admit(host).await?;
            let host = admitted.host.clone();
            let admission = Admission::Bitwarden(admitted.admission.clone());
            Ok(AdmittedLogin {
                host,
                admission,
                login: VaultLogin::Bitwarden(admitted.into_login()),
            })
        }
        Some(VaultProvider::OnePassword) => onepassword::admit(host).await,
        None => Err(not_a_vault_host()),
    }
}

/// An approved call connects only to the endpoint and login the approval
/// showed. When admission finds that the item moved meanwhile, the refreshed
/// mirror is already saved, so the next call's approval shows the new target.
pub(crate) fn keep_approved_target(
    shown: &HostProfile,
    admitted: &HostProfile,
    approved: bool,
) -> Result<(), RemoteFailure> {
    let same = shown.protocol == admitted.protocol
        && shown.address == admitted.address
        && shown.port == admitted.port
        && shown.username == admitted.username;
    if !approved || same {
        return Ok(());
    }
    Err(RemoteFailure::new(
        "APPROVAL_TARGET_CHANGED",
        format!(
            "The password manager item for {} changed its endpoint or login after approval. Execution stopped for this target. Review the updated destination and any per-host batch results before retrying affected work.",
            shown.alias
        ),
    ))
}

/// Revalidates MCP visibility and approval requirements on an admitted vault
/// mirror right before connecting or reusing a pooled session, preventing
/// profiles hidden or tightened during vault unlock from executing.
pub(crate) fn check_admitted_access(
    shown: &HostProfile,
    admitted: &HostProfile,
    enforce_mcp_policy: bool,
    approved: bool,
) -> Result<(), RemoteFailure> {
    if enforce_mcp_policy {
        if admitted.advanced.codex_hidden {
            return Err(RemoteFailure::new(
                "HOST_HIDDEN",
                "A host in this connection is hidden from Codex in its profile.",
            ));
        }
        if admitted.protocol != shown.protocol {
            return Err(RemoteFailure::new(
                "PROFILE_INVALID",
                format!(
                    "The protocol for {} changed during admission. Retry so the call uses the updated protocol.",
                    shown.alias
                ),
            ));
        }
        // For local hosts, editing alias, endpoint, or login between alias
        // resolution and execution (e.g. while queued in `batch_exec`) must
        // never silently redirect a queued command to a different machine,
        // regardless of whether call approval was enabled.
        if !admitted.is_vault_host() {
            let same_local = shown
                .alias
                .trim()
                .eq_ignore_ascii_case(admitted.alias.trim())
                && shown
                    .address
                    .trim()
                    .eq_ignore_ascii_case(admitted.address.trim())
                && shown.port == admitted.port
                && shown.username.trim() == admitted.username.trim();
            if !same_local {
                return Err(RemoteFailure::new(
                    "APPROVAL_TARGET_CHANGED",
                    format!(
                        "The local host {} changed its alias, endpoint, or login during admission. Retry the call so it resolves the updated target.",
                        shown.alias
                    ),
                ));
            }
        }
        if admitted.jump_host != shown.jump_host {
            return Err(RemoteFailure::new(
                "APPROVAL_TARGET_CHANGED",
                format!(
                    "The jump-host chain for {} changed during admission. Retry so the updated chain can be validated.",
                    shown.alias
                ),
            ));
        }
        if admitted.advanced.network_device != shown.advanced.network_device {
            return Err(RemoteFailure::new(
                "PROFILE_INVALID",
                format!(
                    "Network device mode changed for {} during admission. Retry so the call uses the updated mode.",
                    shown.alias
                ),
            ));
        }
        // Call approval applies only to SSH profiles (Telnet excludes call approval).
        if admitted.protocol == Protocol::Ssh
            && admitted.advanced.require_call_approval
            && !approved
        {
            return Err(RemoteFailure::new(
                "APPROVAL_TARGET_CHANGED",
                "Approval requirements changed for a host in this connection during admission. Retry so the call can be reviewed.",
            ));
        }
    }
    keep_approved_target(shown, admitted, approved)
}

/// Reads the login password of a vault-backed host, reusing what an
/// admission handed over when it can.
pub(crate) async fn resolve_login_password(
    host: &HostProfile,
    login: Option<VaultLogin>,
) -> Result<Zeroizing<String>, RemoteFailure> {
    if let Some(provider) = host.vault_provider()
        && let Some(prepared) = probe::password(host)
    {
        crate::logging::Span::new("vault", "vault_read", Some(&host.alias))
            .finish(&prepared, || audit_metrics(provider, true));
        return prepared;
    }
    match host.vault_provider() {
        Some(VaultProvider::Bitwarden) => {
            let session = login.and_then(|login| match login {
                VaultLogin::Bitwarden(login) => Some(login.session),
                VaultLogin::OnePassword(_) => None,
            });
            bitwarden::resolve_login_password(host, session).await
        }
        Some(VaultProvider::OnePassword) => onepassword::resolve_login_password(host).await,
        None => Err(not_a_vault_host()),
    }
}

/// Mirrors every password manager that is set up before an alias lookup
/// fails, so a host created there moments ago is found. `Ok(false)` when
/// none ran.
pub(crate) fn discover(
    store: &HostStore,
) -> impl Future<Output = Result<bool, RemoteFailure>> + Send + use<> {
    // Only the flags cross the await: the store is not `Sync`.
    let (with_bitwarden, with_onepassword) =
        (store.bitwarden.available(), store.onepassword.available());
    async move {
        let mut ran = false;
        if with_bitwarden {
            ran |= bitwarden::discover().await?;
        }
        if with_onepassword {
            ran |= onepassword::discover().await?;
        }
        Ok(ran)
    }
}

/// Mirrors for a listing where that costs the user nothing: Bitwarden with
/// a stored key. 1Password is not listed here, because an unauthorized
/// process would make the app ask. `true` when the store changed.
pub(crate) fn refresh_quietly(store: &HostStore) -> impl Future<Output = bool> + Send + use<> {
    let with_bitwarden = store.bitwarden.available();
    async move { with_bitwarden && matches!(bitwarden::refresh_quietly().await, Ok(Some(_))) }
}
