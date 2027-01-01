use keyring::{Entry, Error as KeyringError};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

const SERVICE: &str = "Codex Hosts";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    Password,
    LoginPassword(Uuid),
    KeyPassphrase,
    SudoPassword(Uuid),
    /// The unlocked Bitwarden session key of one account profile, kept
    /// between calls for as long as the re-authentication policy allows.
    BitwardenSession(Uuid),
    /// A single-use Bitwarden unlock handoff key bound to one specific pipe
    /// request UUID under the Every-call policy, preventing concurrent calls on
    /// the same profile from stealing each other's unlock.
    BitwardenUnlockRequest(Uuid),
    /// Per-user HMAC key kept exclusively in Credential Manager to authenticate
    /// persisted pending-cleanup ownership verifiers in `hosts.json`.
    CleanupVerifierKey,
}

pub struct CredentialSnapshot {
    password_kind: CredentialKind,
    password: Option<Zeroizing<String>>,
    key_passphrase: Option<Zeroizing<String>>,
    sudo: Vec<(Uuid, Option<Zeroizing<String>>)>,
}

impl CredentialKind {
    fn account_suffix(self) -> String {
        match self {
            Self::Password => "password".into(),
            Self::LoginPassword(id) => format!("login-password:{id}"),
            Self::KeyPassphrase => "key-passphrase".into(),
            Self::SudoPassword(id) => format!("sudo-password:{id}"),
            Self::BitwardenSession(id) => format!("bitwarden-session:{id}"),
            Self::BitwardenUnlockRequest(id) => format!("bitwarden-unlock:{id}"),
            Self::CleanupVerifierKey => "cleanup-verifier-key".into(),
        }
    }
}

pub fn login_password_kind(host: &crate::model::HostProfile) -> CredentialKind {
    host.login_password_id
        .map(CredentialKind::LoginPassword)
        .unwrap_or(CredentialKind::Password)
}

pub fn store(id: Uuid, kind: CredentialKind, secret: &str) -> Result<(), CredentialError> {
    #[cfg(test)]
    {
        test_keyring::store(id, kind, secret)
    }
    #[cfg(not(test))]
    {
        entry(id, kind)?.set_password(secret)?;
        Ok(())
    }
}

pub fn load(id: Uuid, kind: CredentialKind) -> Result<Option<Zeroizing<String>>, CredentialError> {
    #[cfg(test)]
    {
        test_keyring::load(id, kind)
    }
    #[cfg(not(test))]
    {
        match entry(id, kind)?.get_password() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

pub fn has(id: Uuid, kind: CredentialKind) -> Result<bool, CredentialError> {
    Ok(load(id, kind)?.is_some())
}

pub fn snapshot_host(
    host: &crate::model::HostProfile,
) -> Result<CredentialSnapshot, CredentialError> {
    let password_kind = login_password_kind(host);
    let mut snapshot = CredentialSnapshot {
        password_kind,
        password: load(host.id, password_kind)?,
        key_passphrase: load(host.id, CredentialKind::KeyPassphrase)?,
        sudo: Vec::new(),
    };
    if let Some(sudo) = &host.advanced.sudo {
        for credential in &sudo.credentials {
            snapshot.sudo.push((
                credential.id,
                load(host.id, CredentialKind::SudoPassword(credential.id))?,
            ));
        }
    }
    Ok(snapshot)
}

pub fn snapshot_kind(
    id: Uuid,
    kind: CredentialKind,
) -> Result<Option<Zeroizing<String>>, CredentialError> {
    load(id, kind)
}

pub fn restore_kind(
    id: Uuid,
    kind: CredentialKind,
    secret: Option<&Zeroizing<String>>,
) -> Result<(), CredentialError> {
    match secret {
        Some(secret) => store(id, kind, secret.as_str()),
        None => delete(id, kind),
    }
}

pub fn restore(id: Uuid, snapshot: &CredentialSnapshot) -> Result<(), CredentialError> {
    let mut first_error = None;
    for (kind, secret) in [
        (snapshot.password_kind, snapshot.password.as_ref()),
        (
            CredentialKind::KeyPassphrase,
            snapshot.key_passphrase.as_ref(),
        ),
    ]
    .into_iter()
    .chain(
        snapshot
            .sudo
            .iter()
            .map(|(id, secret)| (CredentialKind::SudoPassword(*id), secret.as_ref())),
    ) {
        let result = match secret {
            Some(secret) => store(id, kind, secret.as_str()),
            None => delete(id, kind),
        };
        if first_error.is_none()
            && let Err(error) = result
        {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

pub fn delete_all(id: Uuid) -> Result<(), CredentialError> {
    let mut first_error = None;
    for kind in [CredentialKind::Password, CredentialKind::KeyPassphrase] {
        if let Err(error) = delete(id, kind)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

pub fn delete_host(host: &crate::model::HostProfile) -> Result<(), CredentialError> {
    let mut first_error = delete_all(host.id).err();
    if host.login_password_id.is_some()
        && let Err(error) = delete(host.id, login_password_kind(host))
        && first_error.is_none()
    {
        first_error = Some(error);
    }
    if let Some(sudo) = &host.advanced.sudo {
        for credential in &sudo.credentials {
            if let Err(error) = delete(host.id, CredentialKind::SudoPassword(credential.id))
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn slot_to_kind(kind: crate::storage::PendingCredentialSlotKind) -> CredentialKind {
    match kind {
        crate::storage::PendingCredentialSlotKind::Password => CredentialKind::Password,
        crate::storage::PendingCredentialSlotKind::KeyPassphrase => CredentialKind::KeyPassphrase,
        crate::storage::PendingCredentialSlotKind::LoginPassword { id } => {
            CredentialKind::LoginPassword(id)
        }
        crate::storage::PendingCredentialSlotKind::SudoPassword { id } => {
            CredentialKind::SudoPassword(id)
        }
    }
}

pub(crate) fn kind_to_slot(
    kind: CredentialKind,
) -> Option<crate::storage::PendingCredentialSlotKind> {
    match kind {
        CredentialKind::Password => Some(crate::storage::PendingCredentialSlotKind::Password),
        CredentialKind::KeyPassphrase => {
            Some(crate::storage::PendingCredentialSlotKind::KeyPassphrase)
        }
        CredentialKind::LoginPassword(id) => {
            Some(crate::storage::PendingCredentialSlotKind::LoginPassword { id })
        }
        CredentialKind::SudoPassword(id) => {
            Some(crate::storage::PendingCredentialSlotKind::SudoPassword { id })
        }
        CredentialKind::BitwardenSession(_)
        | CredentialKind::BitwardenUnlockRequest(_)
        | CredentialKind::CleanupVerifierKey => None,
    }
}

/// Fixed namespace UUID under which the per-user cleanup HMAC key lives in
/// Credential Manager. Never collides with random v4 host UUIDs.
const CLEANUP_VERIFIER_KEY_ID: Uuid = Uuid::from_u128(0x636f_6465_785f_686f_7374_735f_6b65_7931);

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &byte) in key.iter().enumerate() {
        ipad[i] ^= byte;
        opad[i] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn encode_hex_key(bytes: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Zeroizing::new(out)
}

fn decode_hex_key(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = text.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Some(out)
}

fn generate_verifier_key() -> Zeroizing<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    Zeroizing::new(hasher.finalize().into())
}

fn load_cleanup_verifier_key() -> Result<Option<Zeroizing<[u8; 32]>>, CredentialError> {
    match load(CLEANUP_VERIFIER_KEY_ID, CredentialKind::CleanupVerifierKey)? {
        Some(hex) => Ok(decode_hex_key(hex.as_str())),
        None => Ok(None),
    }
}

fn ensure_cleanup_verifier_key() -> Result<Zeroizing<[u8; 32]>, CredentialError> {
    if let Some(key) = load_cleanup_verifier_key()? {
        return Ok(key);
    }
    let key = generate_verifier_key();
    let encoded = encode_hex_key(&key);
    store(
        CLEANUP_VERIFIER_KEY_ID,
        CredentialKind::CleanupVerifierKey,
        encoded.as_str(),
    )?;
    // Re-read in case another process created the key concurrently outside `credentials.lock`.
    Ok(load_cleanup_verifier_key()?.unwrap_or(key))
}

fn compute_cleanup_mac(
    key: &[u8; 32],
    host_id: Uuid,
    slot_kind: crate::storage::PendingCredentialSlotKind,
    secret: &str,
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(64 + secret.len());
    msg.extend_from_slice(b"codex-hosts-cleanup-v1:");
    msg.extend_from_slice(host_id.as_bytes());
    match slot_kind {
        crate::storage::PendingCredentialSlotKind::Password => msg.push(1),
        crate::storage::PendingCredentialSlotKind::KeyPassphrase => msg.push(2),
        crate::storage::PendingCredentialSlotKind::LoginPassword { id } => {
            msg.push(3);
            msg.extend_from_slice(id.as_bytes());
        }
        crate::storage::PendingCredentialSlotKind::SudoPassword { id } => {
            msg.push(4);
            msg.extend_from_slice(id.as_bytes());
        }
    }
    msg.extend_from_slice(&(secret.len() as u64).to_le_bytes());
    msg.extend_from_slice(secret.as_bytes());
    let mac = hmac_sha256(key, &msg);
    use zeroize::Zeroize;
    msg.zeroize();
    mac
}

/// Computes a keyed HMAC-SHA256 ownership verifier for `(host_id, kind, secret)`
/// using the key stored exclusively in Credential Manager so persisted cleanup
/// records in `hosts.json` / `hosts.json.bak` never leak unsalted password hashes.
pub(crate) fn cleanup_slot_verifier(
    host_id: Uuid,
    kind: CredentialKind,
    secret: &str,
) -> Result<Option<[u8; 32]>, CredentialError> {
    let Some(slot_kind) = kind_to_slot(kind) else {
        return Ok(None);
    };
    let key = ensure_cleanup_verifier_key()?;
    Ok(Some(compute_cleanup_mac(&key, host_id, slot_kind, secret)))
}

static UNSAVED_CLEANUP_INTENTS: std::sync::Mutex<Vec<crate::storage::PendingCredentialCleanup>> =
    std::sync::Mutex::new(Vec::new());
static PERSISTED_CLEANUP_PENDING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn mark_persisted_cleanup_pending() {
    PERSISTED_CLEANUP_PENDING.store(true, std::sync::atomic::Ordering::Release);
}

pub(crate) fn has_persisted_cleanup_pending() -> bool {
    PERSISTED_CLEANUP_PENDING.load(std::sync::atomic::Ordering::Acquire)
}

pub(crate) fn clear_persisted_cleanup_pending() {
    PERSISTED_CLEANUP_PENDING.store(false, std::sync::atomic::Ordering::Release);
}

/// Retains deferred credential cleanup slots in process memory whenever
/// persisting them to `hosts.json` failed so the GUI retry loop persists and
/// drains them once storage becomes writable again.
pub(crate) fn record_unsaved_cleanup_intent(
    host_id: Uuid,
    alias: &str,
    slots: Vec<crate::storage::PendingCredentialSlot>,
) {
    if slots.is_empty() {
        return;
    }
    let mut guard = UNSAVED_CLEANUP_INTENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    merge_pending_cleanup_slots(&mut guard, host_id, alias, slots);
}

pub(crate) fn has_unsaved_cleanup_intents() -> bool {
    !UNSAVED_CLEANUP_INTENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty()
}

/// Persists any retained in-memory rollback cleanup intents into `hosts.json`
/// under `write_lock()` alone (without requiring `credentials.lock`). Retains
/// the entries on failure so a subsequent retry can succeed.
pub(crate) fn flush_unsaved_cleanup_intents() -> Result<Option<crate::storage::HostStore>, String> {
    let snapshot = {
        let guard = UNSAVED_CLEANUP_INTENTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_empty() {
            return Ok(None);
        }
        guard.clone()
    };
    let _write = crate::storage::write_lock();
    let mut store = crate::storage::HostStore::load().map_err(|error| error.to_string())?;
    for entry in &snapshot {
        merge_pending_cleanup_slots(
            &mut store.pending_credential_cleanups,
            entry.host_id,
            &entry.alias,
            entry.slots.clone(),
        );
    }
    store.save().map_err(|error| error.to_string())?;
    let mut guard = UNSAVED_CLEANUP_INTENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for flushed in &snapshot {
        if let Some(existing) = guard
            .iter_mut()
            .find(|entry| entry.host_id == flushed.host_id)
        {
            existing.slots.retain(|slot| !flushed.slots.contains(slot));
        }
    }
    guard.retain(|entry| !entry.slots.is_empty());
    Ok(Some(store))
}

/// Captures keyed HMAC-SHA256 verifiers of all existing local Credential Manager
/// slots belonging to `host` so cleanup intent can be persisted atomically BEFORE
/// deletion and retried safely without exposing raw password hashes in `hosts.json`.
/// Callers must hold `try_credential_lock()`.
pub(crate) fn snapshot_host_cleanup_slots(
    host: &crate::model::HostProfile,
) -> Result<Vec<crate::storage::PendingCredentialSlot>, CredentialError> {
    let mut kinds = vec![CredentialKind::Password, CredentialKind::KeyPassphrase];
    if host.login_password_id.is_some() {
        let login = login_password_kind(host);
        if !kinds.contains(&login) {
            kinds.push(login);
        }
    }
    if let Some(sudo) = &host.advanced.sudo {
        for credential in &sudo.credentials {
            let sudo_kind = CredentialKind::SudoPassword(credential.id);
            if !kinds.contains(&sudo_kind) {
                kinds.push(sudo_kind);
            }
        }
    }
    snapshot_kinds_cleanup_slots(host.id, &kinds)
}

/// Captures keyed HMAC-SHA256 verifiers of the requested existing Credential
/// Manager slots for `host_id`. Callers must hold `try_credential_lock()`.
pub(crate) fn snapshot_kinds_cleanup_slots(
    host_id: Uuid,
    kinds: &[CredentialKind],
) -> Result<Vec<crate::storage::PendingCredentialSlot>, CredentialError> {
    let mut slots = Vec::new();
    let mut verifier_key: Option<Zeroizing<[u8; 32]>> = None;
    for &kind in kinds {
        let Some(slot_kind) = kind_to_slot(kind) else {
            continue;
        };
        if let Some(secret) = load(host_id, kind)? {
            let key = match &verifier_key {
                Some(key) => key,
                None => verifier_key.insert(ensure_cleanup_verifier_key()?),
            };
            slots.push(crate::storage::PendingCredentialSlot {
                kind: slot_kind,
                secret_hash: compute_cleanup_mac(key, host_id, slot_kind, secret.as_str()),
            });
        }
    }
    Ok(slots)
}

/// Merges ownership-verified cleanup slots for `host_id` into `queue` so they
/// can be persisted atomically alongside the metadata mutation.
pub(crate) fn merge_pending_cleanup(
    queue: &mut Vec<crate::storage::PendingCredentialCleanup>,
    host_id: Uuid,
    alias: String,
    slots: Vec<crate::storage::PendingCredentialSlot>,
) -> bool {
    if slots.is_empty() {
        return false;
    }
    let entry = match queue.iter_mut().find(|entry| entry.host_id == host_id) {
        Some(existing) => {
            existing.alias = alias;
            existing
        }
        None => {
            queue.push(crate::storage::PendingCredentialCleanup {
                host_id,
                alias,
                slots,
            });
            return true;
        }
    };
    let mut changed = false;
    for slot in slots {
        if let Some(existing) = entry.slots.iter_mut().find(|item| item.kind == slot.kind) {
            if existing.secret_hash != slot.secret_hash {
                existing.secret_hash = slot.secret_hash;
                changed = true;
            }
        } else {
            entry.slots.push(slot);
            changed = true;
        }
    }
    changed
}

/// Executes ownership-verified deletion for every slot in `cleanup.slots`,
/// keeping ONLY slots whose live deletion or read failed while returning all
/// resolved slots (deleted, already absent, or live hash no longer matching so
/// newly saved secrets are never erased).
/// Callers must hold `try_credential_lock()`.
pub(crate) fn run_pending_slot_cleanup(
    cleanup: &mut crate::storage::PendingCredentialCleanup,
) -> Vec<crate::storage::PendingCredentialSlot> {
    let mut remaining = Vec::new();
    let mut resolved = Vec::new();
    let verifier_key = load_cleanup_verifier_key();
    for slot in std::mem::take(&mut cleanup.slots) {
        let kind = slot_to_kind(slot.kind);
        match load(cleanup.host_id, kind) {
            Ok(None) => resolved.push(slot),
            Ok(Some(live)) => match &verifier_key {
                Ok(Some(key)) => {
                    if compute_cleanup_mac(key, cleanup.host_id, slot.kind, live.as_str())
                        == slot.secret_hash
                    {
                        if delete(cleanup.host_id, kind).is_err() {
                            remaining.push(slot);
                        } else {
                            resolved.push(slot);
                        }
                    } else {
                        resolved.push(slot);
                    }
                }
                Ok(None) => {
                    // Without the verifier key we cannot prove ownership;
                    // never delete the live secret and retire the orphan slot.
                    resolved.push(slot);
                }
                Err(_) => remaining.push(slot),
            },
            Err(_) => remaining.push(slot),
        }
    }
    cleanup.slots = remaining;
    resolved
}

fn apply_resolved_credential_cleanups(
    store: &mut crate::storage::HostStore,
    resolved: &[(Uuid, crate::storage::PendingCredentialSlot)],
) -> bool {
    let mut changed = false;
    for entry in &mut store.pending_credential_cleanups {
        let before = entry.slots.len();
        entry.slots.retain(|slot| {
            !resolved
                .iter()
                .any(|(id, done)| *id == entry.host_id && done == slot)
        });
        changed |= entry.slots.len() != before;
    }
    let before_entries = store.pending_credential_cleanups.len();
    store
        .pending_credential_cleanups
        .retain(|entry| !entry.slots.is_empty());
    changed | (store.pending_credential_cleanups.len() != before_entries)
}

/// Prunes resolved `(host_id, slot)` cleanup entries from `hosts.json` with a
/// single non-sleeping attempt on the caller's thread (callers must already
/// hold `write_lock()` and `try_credential_lock()`). If `hosts.lock` is
/// contended, retries are offloaded onto a background thread that releases
/// locks before every sleep so GUI rendering is never stalled.
pub(crate) fn prune_resolved_credential_cleanups(
    resolved: &[(Uuid, crate::storage::PendingCredentialSlot)],
) -> Option<crate::storage::HostStore> {
    if resolved.is_empty() {
        return None;
    }
    let Ok(mut store) = crate::storage::HostStore::load() else {
        return None;
    };
    if !apply_resolved_credential_cleanups(&mut store, resolved) {
        return Some(store);
    }
    match store.save() {
        Ok(()) => Some(store),
        Err(
            crate::storage::StorageError::Changed | crate::storage::StorageError::WriteBlocked(_),
        ) => {
            let pending = resolved.to_vec();
            std::thread::spawn(move || {
                for attempt in 0..10 {
                    let outcome = (|| {
                        let _locks = crate::storage::acquire_write_and_credential_lock(Some(
                            std::time::Duration::from_millis(200),
                        ))
                        .ok()?;
                        let mut latest = crate::storage::HostStore::load().ok()?;
                        if !apply_resolved_credential_cleanups(&mut latest, &pending) {
                            return Some(Ok(()));
                        }
                        Some(latest.save())
                    })();
                    match outcome {
                        Some(Ok(())) => break,
                        Some(Err(
                            crate::storage::StorageError::Changed
                            | crate::storage::StorageError::WriteBlocked(_),
                        ))
                        | None
                            if attempt < 9 =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                        _ => break,
                    }
                }
            });
            None
        }
        Err(_) => None,
    }
}

/// Merges pending cleanup slots for `host_id` into `cleanups`, avoiding
/// duplicate `(kind, secret_hash)` entries.
pub(crate) fn merge_pending_cleanup_slots(
    cleanups: &mut Vec<crate::storage::PendingCredentialCleanup>,
    host_id: Uuid,
    alias: &str,
    slots: Vec<crate::storage::PendingCredentialSlot>,
) {
    if slots.is_empty() {
        return;
    }
    if let Some(entry) = cleanups.iter_mut().find(|entry| entry.host_id == host_id) {
        for slot in slots {
            if !entry.slots.contains(&slot) {
                entry.slots.push(slot);
            }
        }
    } else {
        cleanups.push(crate::storage::PendingCredentialCleanup {
            host_id,
            alias: alias.to_owned(),
            slots,
        });
    }
}

/// Retires pending cleanup slots for `(host_id, kind)` when a host saves or
/// re-adopts that credential slot, preventing future retries from touching it.
pub(crate) fn retire_pending_cleanup_slot(
    cleanups: &mut Vec<crate::storage::PendingCredentialCleanup>,
    host_id: Uuid,
    kind: CredentialKind,
) {
    let Some(target) = kind_to_slot(kind) else {
        return;
    };
    for entry in cleanups.iter_mut() {
        if entry.host_id == host_id {
            entry.slots.retain(|slot| slot.kind != target);
        }
    }
    cleanups.retain(|entry| !entry.slots.is_empty());
}

/// Computes a deterministic SHA-256 digest of all local Credential Manager
/// slots associated with `host`. Callers must hold `try_credential_lock()`.
pub(crate) fn host_secret_digest(
    host: &crate::model::HostProfile,
) -> Result<[u8; 32], CredentialError> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut feed = |kind: CredentialKind| -> Result<(), CredentialError> {
        match load(host.id, kind)? {
            Some(secret) => {
                hasher.update([1u8]);
                hasher.update((secret.len() as u64).to_le_bytes());
                hasher.update(secret.as_bytes());
            }
            None => hasher.update([0u8]),
        }
        Ok(())
    };
    if !host.is_vault_host() {
        feed(login_password_kind(host))?;
    }
    feed(CredentialKind::KeyPassphrase)?;
    if let Some(sudo) = &host.advanced.sudo {
        for cred in &sudo.credentials {
            feed(CredentialKind::SudoPassword(cred.id))?;
        }
    }
    Ok(hasher.finalize().into())
}

pub type CredentialUpdate = (CredentialKind, Option<Zeroizing<String>>);

/// Snapshot every modified slot first. Metadata is committed only after all
/// writes succeed; even a failed write is included in the rollback attempt.
pub fn save_transaction(
    id: Uuid,
    updates: &[CredentialUpdate],
    save_metadata: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    transact(
        updates,
        |kind| load(id, kind).map_err(|error| error.to_string()),
        |kind, secret| {
            match secret {
                Some(secret) => store(id, kind, secret),
                None => delete(id, kind),
            }
            .map_err(|error| error.to_string())
        },
        save_metadata,
    )
}

fn transact(
    updates: &[CredentialUpdate],
    mut read: impl FnMut(CredentialKind) -> Result<Option<Zeroizing<String>>, String>,
    mut write: impl FnMut(CredentialKind, Option<&str>) -> Result<(), String>,
    save_metadata: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let snapshots = updates
        .iter()
        .map(|(kind, _)| read(*kind))
        .collect::<Result<Vec<_>, _>>()?;
    let mut changed = 0;
    let mut error = None;
    for (kind, secret) in updates {
        changed += 1;
        if let Err(failure) = write(*kind, secret.as_ref().map(|secret| secret.as_str())) {
            error = Some(failure);
            break;
        }
    }
    if error.is_none() {
        error = save_metadata().err();
    }
    if let Some(mut error) = error {
        let mut rollback = Vec::new();
        for ((kind, _), secret) in updates[..changed].iter().zip(&snapshots) {
            if let Err(failure) = write(*kind, secret.as_ref().map(|secret| secret.as_str())) {
                rollback.push(failure);
            }
        }
        if !rollback.is_empty() {
            error.push_str(&format!(
                "; credential rollback failed: {}",
                rollback.join("; ")
            ));
        }
        return Err(error);
    }
    Ok(())
}

pub fn delete(id: Uuid, kind: CredentialKind) -> Result<(), CredentialError> {
    #[cfg(test)]
    {
        test_keyring::delete(id, kind)
    }
    #[cfg(not(test))]
    {
        delete_entry(entry(id, kind)?)
    }
}

fn delete_entry(entry: Entry) -> Result<(), CredentialError> {
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn entry(id: Uuid, kind: CredentialKind) -> Result<Entry, CredentialError> {
    Ok(Entry::new(
        SERVICE,
        &format!("{}:{}", id, kind.account_suffix()),
    )?)
}

/// File-backed per-sandbox keyring used exclusively under `#[cfg(test)]`.
///
/// Stores entries inside `<data_directory()>/test-keyring.json` under an OS
/// sidecar lock so both multi-threaded tests and isolated child test processes
/// share consistent credential state without ever touching the host user's
/// live Windows Credential Manager.
#[cfg(test)]
mod test_keyring {
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::path::PathBuf;
    use std::sync::Mutex;

    use keyring::Error as KeyringError;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{CredentialError, CredentialKind};

    static MEM_LOCK: Mutex<()> = Mutex::new(());

    fn store_path() -> Result<PathBuf, CredentialError> {
        let dir = crate::storage::data_directory().map_err(|error| {
            CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
        })?;
        fs::create_dir_all(&dir).map_err(|error| {
            CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
        })?;
        Ok(dir.join("test-keyring.json"))
    }

    fn with_locked_map<T>(
        f: impl FnOnce(&mut BTreeMap<String, String>) -> Result<(T, bool), CredentialError>,
    ) -> Result<T, CredentialError> {
        let _mem = MEM_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let path = store_path()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))
            .map_err(|error| {
                CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
            })?;
        lock.lock().map_err(|error| {
            CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
        })?;
        let mut map: BTreeMap<String, String> = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                return Err(CredentialError::Keyring(KeyringError::PlatformFailure(
                    Box::new(error),
                )));
            }
        };
        let (value, dirty) = f(&mut map)?;
        if dirty {
            let bytes = serde_json::to_vec(&map).map_err(|error| {
                CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
            })?;
            let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
            fs::write(&tmp, &bytes).map_err(|error| {
                CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
            })?;
            fs::rename(&tmp, &path).map_err(|error| {
                let _ = fs::remove_file(&tmp);
                CredentialError::Keyring(KeyringError::PlatformFailure(Box::new(error)))
            })?;
        }
        Ok(value)
    }

    fn slot_key(id: Uuid, kind: CredentialKind) -> String {
        format!("{}:{}", id, kind.account_suffix())
    }

    pub(super) fn store(
        id: Uuid,
        kind: CredentialKind,
        secret: &str,
    ) -> Result<(), CredentialError> {
        with_locked_map(|map| {
            map.insert(slot_key(id, kind), secret.to_owned());
            Ok(((), true))
        })
    }

    pub(super) fn load(
        id: Uuid,
        kind: CredentialKind,
    ) -> Result<Option<Zeroizing<String>>, CredentialError> {
        with_locked_map(|map| {
            Ok((
                map.get(&slot_key(id, kind)).cloned().map(Zeroizing::new),
                false,
            ))
        })
    }

    pub(super) fn delete(id: Uuid, kind: CredentialKind) -> Result<(), CredentialError> {
        with_locked_map(|map| {
            let removed = map.remove(&slot_key(id, kind)).is_some();
            Ok(((), removed))
        })
    }
}

#[derive(Debug, Error)]
pub enum CredentialError {
    #[error("credential store operation failed: {0}")]
    Keyring(#[from] KeyringError),
}

/// Serializes in-process tests that share the default fallback test keyring.
/// Isolated child-process tests each have their own sandboxed keyring file and
/// never contend with the user's real Windows Credential Manager.
#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    #[ignore = "touches the real Windows Credential Manager; run explicitly with --ignored"]
    fn live_windows_credential_manager_round_trip() {
        let id = Uuid::new_v4();
        let slot = entry(id, CredentialKind::Password).unwrap();
        slot.set_password("codex-hosts-live-smoke").unwrap();
        let loaded = slot.get_password().unwrap();
        delete_entry(slot).unwrap();
        assert_eq!(loaded, "codex-hosts-live-smoke");
    }

    #[test]
    fn empty_password_round_trips_as_a_saved_credential() {
        let _guard = crate::credentials::test_lock();
        let id = Uuid::new_v4();
        let result = store(id, CredentialKind::Password, "")
            .and_then(|()| load(id, CredentialKind::Password));
        let cleanup = delete(id, CredentialKind::Password);

        cleanup.expect("temporary empty-password credential should be removed");
        let password = result
            .expect("empty password should be stored")
            .expect("empty password should remain a present credential");
        assert!(password.is_empty());
    }

    #[test]
    fn sudo_password_keys_are_isolated_from_login_other_users_and_hosts() {
        let _guard = crate::credentials::test_lock();
        let host = Uuid::new_v4();
        let other_host = Uuid::new_v4();
        let first = CredentialKind::SudoPassword(Uuid::new_v4());
        let second = CredentialKind::SudoPassword(Uuid::new_v4());
        store(host, first, "  ").unwrap();
        let result = load(host, first).unwrap().unwrap();
        let isolated = [
            load(host, second).unwrap(),
            load(other_host, first).unwrap(),
            load(host, CredentialKind::Password).unwrap(),
        ];
        delete(host, first).unwrap();
        assert_eq!(result.as_str(), "  ");
        assert!(isolated.iter().all(Option::is_none));
    }

    #[test]
    fn multi_credential_failures_restore_all_modified_slots_and_report_rollback_failure() {
        let _guard = crate::credentials::test_lock();
        let a = CredentialKind::SudoPassword(Uuid::new_v4());
        let b = CredentialKind::SudoPassword(Uuid::new_v4());
        for fail_write in [true, false] {
            let slots = RefCell::new(vec![(a, Some("old-a".to_owned())), (b, None)]);
            let updates = [
                (a, Some(Zeroizing::new("new-a".into()))),
                (b, Some(Zeroizing::new("new-b".into()))),
            ];
            let result = transact(
                &updates,
                |kind| {
                    Ok(slots
                        .borrow()
                        .iter()
                        .find(|(key, _)| *key == kind)
                        .unwrap()
                        .1
                        .clone()
                        .map(Zeroizing::new))
                },
                |kind, secret| {
                    slots
                        .borrow_mut()
                        .iter_mut()
                        .find(|(key, _)| *key == kind)
                        .unwrap()
                        .1 = secret.map(str::to_owned);
                    if fail_write && kind == b && secret == Some("new-b") {
                        Err("partial credential write".into())
                    } else {
                        Ok(())
                    }
                },
                || {
                    if fail_write {
                        panic!("metadata must not be written after a failed credential write")
                    } else {
                        Err("metadata conflict".into())
                    }
                },
            );
            assert!(result.is_err());
            assert_eq!(
                *slots.borrow(),
                vec![(a, Some("old-a".to_owned())), (b, None)]
            );
        }
        let error = transact(
            &[(a, Some(Zeroizing::new("new".into())))],
            |_| Ok(None),
            |_, secret| {
                if secret.is_none() {
                    Err("rollback unavailable".into())
                } else {
                    Ok(())
                }
            },
            || Err("metadata conflict".into()),
        )
        .unwrap_err();
        assert!(error.contains("metadata conflict") && error.contains("rollback unavailable"));
    }

    #[test]
    fn deleting_a_host_cleans_sudo_slots_and_snapshot_restores_them() {
        let _guard = crate::credentials::test_lock();
        let mut host = crate::model::HostProfile::default();
        let record = Uuid::new_v4();
        host.advanced.sudo = Some(crate::model::SudoSettings {
            credentials: vec![crate::model::SudoCredential {
                id: record,
                username: "alice".into(),
            }],
            ..Default::default()
        });
        let sudo = CredentialKind::SudoPassword(record);
        store(host.id, CredentialKind::Password, "login-fixture").unwrap();
        store(host.id, sudo, "sudo-fixture").unwrap();
        let snapshot = snapshot_host(&host).unwrap();
        delete_host(&host).unwrap();
        let missing = load(host.id, sudo).unwrap().is_none()
            && load(host.id, CredentialKind::Password).unwrap().is_none();
        restore(host.id, &snapshot).unwrap();
        let restored = load(host.id, sudo).unwrap().unwrap();
        delete_host(&host).unwrap();
        assert!(missing);
        assert_eq!(restored.as_str(), "sudo-fixture");
    }

    #[test]
    fn slot_level_pending_cleanup_preserves_newly_saved_passphrase_on_restored_host() {
        let _guard = crate::credentials::test_lock();
        let mut host = crate::model::HostProfile::default();
        let sudo_id = Uuid::new_v4();
        host.advanced.sudo = Some(crate::model::SudoSettings {
            credentials: vec![crate::model::SudoCredential {
                id: sudo_id,
                username: "admin".into(),
            }],
            ..Default::default()
        });
        let sudo_kind = CredentialKind::SudoPassword(sudo_id);
        store(host.id, CredentialKind::KeyPassphrase, "old-passphrase").unwrap();
        store(host.id, sudo_kind, "old-sudo").unwrap();

        let slots = snapshot_host_cleanup_slots(&host).unwrap();
        assert_eq!(slots.len(), 2);

        // Simulate host restoration and saving a new key passphrase before retry.
        store(host.id, CredentialKind::KeyPassphrase, "new-passphrase").unwrap();

        let mut cleanup = crate::storage::PendingCredentialCleanup {
            host_id: host.id,
            alias: "restored".into(),
            slots: slots.clone(),
        };
        let resolved = run_pending_slot_cleanup(&mut cleanup);
        assert_eq!(resolved.len(), 2);
        assert!(cleanup.slots.is_empty());

        // Matching old sudo slot was deleted; newly saved key passphrase survived!
        assert!(load(host.id, sudo_kind).unwrap().is_none());
        assert_eq!(
            load(host.id, CredentialKind::KeyPassphrase)
                .unwrap()
                .unwrap()
                .as_str(),
            "new-passphrase"
        );

        // Retiring KeyPassphrase removes only that slot from a pending queue.
        let mut queue = vec![crate::storage::PendingCredentialCleanup {
            host_id: host.id,
            alias: "restored".into(),
            slots,
        }];
        retire_pending_cleanup_slot(&mut queue, host.id, CredentialKind::KeyPassphrase);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].slots.len(), 1);
        assert_eq!(
            queue[0].slots[0].kind,
            crate::storage::PendingCredentialSlotKind::SudoPassword { id: sudo_id }
        );

        delete_host(&host).unwrap();
    }
}

#[cfg(test)]
mod regression_tests;
