use std::cell::RefCell;
use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::model::{BitwardenSettings, HostProfile, OnePasswordSettings, VaultProvider};

const STORE_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemePreference {
    pub fn is_system(&self) -> bool {
        matches!(self, Self::System)
    }
}

/// Preserves local-only access restrictions (`codex_hidden`,
/// `require_call_approval`) for a vault item UUID whose mirror is temporarily
/// absent (e.g. after an aborted copy/overwrite or a Move whose deferred source
/// removal fails), so the next vault refresh never resurrects it as visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultSecurityFloor {
    #[serde(default, skip_serializing_if = "is_false")]
    pub codex_hidden: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_call_approval: bool,
}

impl VaultSecurityFloor {
    pub fn is_empty(self) -> bool {
        !self.codex_hidden && !self.require_call_approval
    }

    pub fn merge(&mut self, other: Self) {
        self.codex_hidden |= other.codex_hidden;
        self.require_call_approval |= other.require_call_approval;
    }
}

/// Identifies the exact configured vault destination (Bitwarden account
/// profile + folder, or 1Password account + vault) that a draft, write, or
/// pending security floor belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum VaultDestination {
    Bitwarden {
        profile_id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder_id: Option<Uuid>,
    },
    OnePassword {
        account_id: String,
        vault_id: String,
    },
}

impl VaultDestination {
    pub fn provider(&self) -> VaultProvider {
        match self {
            Self::Bitwarden { .. } => VaultProvider::Bitwarden,
            Self::OnePassword { .. } => VaultProvider::OnePassword,
        }
    }

    pub fn current_for(store: &HostStore, provider: VaultProvider) -> Option<Self> {
        match provider {
            VaultProvider::Bitwarden => {
                store
                    .bitwarden
                    .profile
                    .as_ref()
                    .map(|profile| Self::Bitwarden {
                        profile_id: profile.id,
                        folder_id: profile.folder_id,
                    })
            }
            VaultProvider::OnePassword => {
                store
                    .onepassword
                    .account
                    .as_ref()
                    .map(|account| Self::OnePassword {
                        account_id: account.account_id.clone(),
                        vault_id: account.vault_id.clone(),
                    })
            }
        }
    }

    pub fn matches_location(&self, store: &HostStore) -> bool {
        Self::current_for(store, self.provider()).as_ref() == Some(self)
    }
}

/// Pre-create or pre-overwrite security floor recorded in `hosts.json` before
/// invoking a remote vault write CLI (`bw create`/`edit` or `op item create`/
/// `edit`), so a concurrent folder or vault refresh, unparsed create response,
/// or another writer's pre-write rollback can never expose the item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingVaultSecurityFloor {
    #[serde(default = "Uuid::new_v4")]
    pub token: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<VaultDestination>,
    pub provider: VaultProvider,
    pub alias: String,
    pub protocol: crate::model::Protocol,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub floor: VaultSecurityFloor,
}

/// Identifies one local Credential Manager slot tracked for retryable cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingCredentialSlotKind {
    Password,
    KeyPassphrase,
    LoginPassword { id: Uuid },
    SudoPassword { id: Uuid },
}

/// One local Credential Manager slot queued for ownership-verified deletion.
/// Retries delete the slot ONLY if its live value under `credentials.lock`
/// still matches `secret_hash`, so a restored or newly saved secret is never
/// deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCredentialSlot {
    pub kind: PendingCredentialSlotKind,
    pub secret_hash: [u8; 32],
}

/// Local Credential Manager slots persisted atomically alongside mirror
/// removal or transfer overwrite/move commits and retired once verified gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCredentialCleanup {
    pub host_id: Uuid,
    pub alias: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<PendingCredentialSlot>,
}

impl PendingVaultSecurityFloor {
    pub fn matches_endpoint(&self, host: &HostProfile) -> bool {
        self.protocol == host.protocol
            && self
                .address
                .trim()
                .eq_ignore_ascii_case(host.address.trim())
            && self.port == host.port
            && self.username.trim() == host.username.trim()
    }
}

/// Ephemeral recovery and vault-write coordination state persisted in the
/// sidecar `hosts.journal.json` (never serialized into `hosts.json` or its
/// backup). Removed automatically when empty so idle stores stay clean.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct StoreJournal {
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    vault_security_floors: HashMap<Uuid, VaultSecurityFloor>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_vault_security_floors: Vec<PendingVaultSecurityFloor>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    temporary_mirror_tightenings: HashMap<Uuid, VaultSecurityFloor>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    temporary_create_claims: HashMap<Uuid, Vec<Uuid>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_credential_cleanups: Vec<PendingCredentialCleanup>,
}

impl StoreJournal {
    fn from_store(store: &HostStore) -> Self {
        Self {
            vault_security_floors: store.vault_security_floors.clone(),
            pending_vault_security_floors: store.pending_vault_security_floors.clone(),
            temporary_mirror_tightenings: store.temporary_mirror_tightenings.clone(),
            temporary_create_claims: store.temporary_create_claims.clone(),
            pending_credential_cleanups: store.pending_credential_cleanups.clone(),
        }
    }

    fn apply_to(self, store: &mut HostStore) {
        store.vault_security_floors = self.vault_security_floors;
        store.pending_vault_security_floors = self.pending_vault_security_floors;
        store.temporary_mirror_tightenings = self.temporary_mirror_tightenings;
        store.temporary_create_claims = self.temporary_create_claims;
        store.pending_credential_cleanups = self.pending_credential_cleanups;
    }

    fn is_empty(&self) -> bool {
        self.vault_security_floors.is_empty()
            && self.pending_vault_security_floors.is_empty()
            && self.temporary_mirror_tightenings.is_empty()
            && self.temporary_create_claims.is_empty()
            && self.pending_credential_cleanups.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HostStore {
    pub version: u32,
    pub preferred_locale: Option<String>,
    #[serde(default, skip_serializing_if = "ThemePreference::is_system")]
    pub theme: ThemePreference,
    pub hosts: Vec<HostProfile>,
    /// The Bitwarden account and folder; non-secret.
    pub bitwarden: BitwardenSettings,
    /// The 1Password account and vault; non-secret.
    pub onepassword: OnePasswordSettings,
    /// Minimum local access restrictions remembered for vault item UUIDs whose
    /// mirrors are currently absent, persisted in `hosts.journal.json`.
    #[serde(default, skip_serializing)]
    pub vault_security_floors: HashMap<Uuid, VaultSecurityFloor>,
    /// Security restrictions recorded before remote vault item creation,
    /// persisted in `hosts.journal.json`.
    #[serde(default, skip_serializing)]
    pub pending_vault_security_floors: Vec<PendingVaultSecurityFloor>,
    /// Mirror restriction bits temporarily flipped before remote vault writes,
    /// persisted in `hosts.journal.json`.
    #[serde(default, skip_serializing)]
    pub temporary_mirror_tightenings: HashMap<Uuid, VaultSecurityFloor>,
    /// Candidate mirrors temporarily tightened by an unbound pre-create
    /// pending token (`token -> host_ids`), persisted in `hosts.journal.json`.
    #[serde(default, skip_serializing)]
    pub temporary_create_claims: HashMap<Uuid, Vec<Uuid>>,
    /// Local credential slots whose vault mirrors were already removed when
    /// Credential Manager deletion failed, persisted in `hosts.journal.json`.
    #[serde(default, skip_serializing)]
    pub pending_credential_cleanups: Vec<PendingCredentialCleanup>,
    /// The temporary secrets window's Call approval switch for all fields,
    /// which new fields start with. Written only when switched off.
    #[serde(skip_serializing_if = "is_true")]
    pub temporary_call_approval: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub logging_enabled: bool,
    #[serde(skip)]
    write_blocked: Option<String>,
    // Exact loaded bytes (None means no primary). Never written into hosts.json.
    #[serde(skip)]
    revision: RefCell<Option<Vec<u8>>>,
}

fn load_primary_strict(path: &Path) -> Result<Option<HostStore>, StorageError> {
    match read_store(path) {
        Ok(store) => Ok(Some(store)),
        Err(StorageError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            let backup = path.with_extension("json.bak");
            if backup.try_exists()? {
                return Err(StorageError::BackupRecoveryRequired(backup));
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl Default for HostStore {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            preferred_locale: None,
            theme: ThemePreference::System,
            hosts: Vec::new(),
            bitwarden: BitwardenSettings::default(),
            onepassword: OnePasswordSettings::default(),
            vault_security_floors: HashMap::new(),
            pending_vault_security_floors: Vec::new(),
            temporary_mirror_tightenings: HashMap::new(),
            temporary_create_claims: HashMap::new(),
            pending_credential_cleanups: Vec::new(),
            temporary_call_approval: true,
            logging_enabled: false,
            write_blocked: None,
            revision: RefCell::new(None),
        }
    }
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl HostStore {
    /// Whether hosts of `provider` are shown and served (it is switched on).
    pub fn provider_enabled(&self, provider: VaultProvider) -> bool {
        match provider {
            VaultProvider::Bitwarden => self.bitwarden.enabled,
            VaultProvider::OnePassword => self.onepassword.enabled,
        }
    }

    /// Whether `host` is shown and served: a local host, or one from a
    /// password manager that is switched on.
    pub fn serves(&self, host: &HostProfile) -> bool {
        host.vault_provider()
            .is_none_or(|provider| self.provider_enabled(provider))
    }

    pub(crate) fn served_hosts(&self) -> impl Iterator<Item = &HostProfile> {
        self.hosts.iter().filter(|host| self.serves(host))
    }

    pub fn load() -> Result<Self, StorageError> {
        let primary = hosts_path()?;
        if let Some(store) = load_primary_strict(&primary)? {
            return Ok(store);
        }
        Ok(Self::default())
    }

    pub fn load_recovering() -> Result<Self, StorageError> {
        let primary = hosts_path()?;
        if let Some(store) = load_primary_or_backup(&primary)? {
            return Ok(store);
        }

        Ok(Self::default())
    }

    pub fn blocked(reason: impl Into<String>) -> Self {
        Self {
            write_blocked: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn save(&self) -> Result<(), StorageError> {
        if let Some(reason) = &self.write_blocked {
            return Err(StorageError::WriteBlocked(reason.clone()));
        }
        let path = hosts_path()?;
        self.save_to_path(&path)
    }

    fn save_to_path(&self, path: &Path) -> Result<(), StorageError> {
        save_checked_store_to_path(self, path, self, false)
    }

    pub fn save_recovery_baseline_after(&self, committed: &Self) -> Result<(), StorageError> {
        let path = hosts_path()?;
        save_checked_store_to_path(self, &path, committed, true)
    }

    pub fn same_revision(&self, other: &Self) -> bool {
        *self.revision.borrow() == *other.revision.borrow()
    }

    pub fn find_alias(&self, alias: &str) -> Option<&HostProfile> {
        crate::model::find_alias(&self.hosts, alias)
    }

    pub fn next_neutral_alias(&self) -> String {
        let mut number = 1_u32;
        loop {
            let alias = format!("host-{number}");
            if self.find_alias(&alias).is_none() {
                return alias;
            }
            number += 1;
        }
    }
}

static WRITERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serialises the load-modify-save sequences of one process (host-key trust
/// after a call, vault-host mirrors after a refresh): without it two
/// concurrent tool calls would each load, change and save the store and the
/// revision check would fail one of them after its remote work succeeded.
/// Other processes are kept out by the revision check itself.
pub fn write_lock() -> std::sync::MutexGuard<'static, ()> {
    WRITERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Bounded non-blocking acquisition of the in-process `WRITERS` lock for
/// GUI-thread operations so another thread's store work never freezes UI rendering.
pub(crate) fn try_write_lock_bounded(
    timeout: std::time::Duration,
) -> Result<std::sync::MutexGuard<'static, ()>, String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match WRITERS.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err("store write lock is busy; retry shortly".to_owned());
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
}

/// Holds both `write_lock` (`WRITERS`) and cross-process `credentials.lock`
/// acquired in the strict global lock order (`WRITERS -> CRED_LOCK ->
/// credentials.lock`) and released in exact LIFO order (`_cred` then `_write`).
pub(crate) struct WriteAndCredentialLock {
    _cred: CredentialLock,
    _write: std::sync::MutexGuard<'static, ()>,
}

/// Acquires `WRITERS` followed by `credentials.lock` in strict lock order
/// while releasing `WRITERS` between non-blocking retries whenever
/// `credentials.lock` is busy, so a background worker waiting on another
/// process's slow credential lock never stalls GUI `write_lock` operations.
pub(crate) fn acquire_write_and_credential_lock(
    timeout: Option<std::time::Duration>,
) -> Result<WriteAndCredentialLock, String> {
    acquire_write_and_credential_lock_cancellable(timeout, || false)?
        .ok_or_else(|| "credential lock acquisition was cancelled".to_owned())
}

/// Like [`acquire_write_and_credential_lock`], returning `Ok(None)` promptly
/// if `is_cancelled` becomes true while waiting on lock contention.
pub(crate) fn acquire_write_and_credential_lock_cancellable(
    timeout: Option<std::time::Duration>,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Option<WriteAndCredentialLock>, String> {
    let deadline = timeout.map(|limit| std::time::Instant::now() + limit);
    loop {
        if is_cancelled() {
            return Ok(None);
        }
        let write_guard = match WRITERS.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if deadline.is_some_and(|at| std::time::Instant::now() >= at) {
                    return Err("store write lock is busy; retry shortly".to_owned());
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
        };
        match try_credential_lock_now()? {
            Some(cred) => {
                return Ok(Some(WriteAndCredentialLock {
                    _cred: cred,
                    _write: write_guard,
                }));
            }
            None => {
                drop(write_guard);
                if deadline.is_some_and(|at| std::time::Instant::now() >= at) {
                    return Err("credential lock is busy; retry shortly".to_owned());
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// Cross-process and intra-process lock serializing local Credential Manager
/// updates with `hosts.json` commits and CAS rollbacks. Always acquired after
/// `write_lock()` and before `hosts.lock` (inside `HostStore::save`) to
/// guarantee a strict global lock order. Fails closed if the lock file cannot
/// be opened or locked.
pub(crate) struct CredentialLock {
    _file: fs::File,
    _guard: std::sync::MutexGuard<'static, ()>,
}

static CRED_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn try_credential_lock() -> Result<CredentialLock, String> {
    let guard = CRED_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = data_directory().map_err(|error| error.to_string())?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))
        .map_err(|error| format!("credential lock open failed: {error}"))?;
    file.lock()
        .map_err(|error| format!("credential lock failed: {error}"))?;
    Ok(CredentialLock {
        _file: file,
        _guard: guard,
    })
}

/// Single non-blocking attempt to acquire `CRED_LOCK` and `credentials.lock`.
/// Returns `Ok(None)` on contention and `Err(...)` on real I/O failures.
fn try_credential_lock_now() -> Result<Option<CredentialLock>, String> {
    let guard = match CRED_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
    };
    let dir = data_directory().map_err(|error| error.to_string())?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))
        .map_err(|error| format!("credential lock open failed: {error}"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(CredentialLock {
            _file: file,
            _guard: guard,
        })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(format!("credential lock failed: {error}")),
    }
}

/// Bounded non-blocking acquisition of the credential lock for GUI-thread
/// operations so a slow remote delete holding `credentials.lock` in another
/// window or worker never freezes UI rendering.
pub(crate) fn try_credential_lock_bounded(
    timeout: std::time::Duration,
) -> Result<CredentialLock, String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(lock) = try_credential_lock_now()? {
            return Ok(lock);
        }
        if std::time::Instant::now() >= deadline {
            return Err("credential lock is busy; retry shortly".to_owned());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Non-blocking cross-process acquisition of the `credentials.lock` sidecar.
/// Used with async backoff BEFORE `hosts.lock` around guarded vault deletions
/// so local credential mutations cannot race with remote deletion while keeping
/// the strict global lock order (`credentials.lock` -> `hosts.lock`).
pub(crate) fn try_credential_lock_once() -> Result<fs::File, String> {
    let dir = data_directory().map_err(|error| error.to_string())?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))
        .map_err(|error| format!("credential lock open failed: {error}"))?;
    lock.try_lock()
        .map_err(|error| format!("credential storage is busy: {error}"))?;
    Ok(lock)
}

/// Non-blocking cross-process acquisition of the `hosts.lock` sidecar.
/// Used with async backoff around orphan-rollback adoption checks so another
/// process cannot save a newly adopted mirror while remote deletion runs.
pub(crate) fn try_hosts_lock_once() -> Result<fs::File, String> {
    let path = hosts_path().map_err(|error| error.to_string())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))
        .map_err(|error| format!("host storage lock open failed: {error}"))?;
    lock.try_lock()
        .map_err(|error| format!("host storage is busy: {error}"))?;
    Ok(lock)
}

fn journal_path_for(primary: &Path) -> PathBuf {
    primary.with_extension("journal.json")
}

fn backup_journal_path_for(primary: &Path) -> PathBuf {
    primary.with_extension("journal.json.bak")
}

fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>, StorageError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn combined_revision(primary: Option<&[u8]>, journal: Option<&[u8]>) -> Option<Vec<u8>> {
    if primary.is_none() && journal.is_none() {
        return None;
    }
    let primary = primary.unwrap_or_default();
    let journal = journal.unwrap_or_default();
    let mut rev = Vec::with_capacity(8 + primary.len() + journal.len());
    rev.extend_from_slice(&(primary.len() as u64).to_le_bytes());
    rev.extend_from_slice(primary);
    rev.extend_from_slice(journal);
    Some(rev)
}

fn disk_revision(path: &Path) -> Result<Option<Vec<u8>>, StorageError> {
    let primary = read_optional_bytes(path)?;
    let journal = read_optional_bytes(&journal_path_for(path))?;
    Ok(combined_revision(primary.as_deref(), journal.as_deref()))
}

fn save_checked_store_to_path(
    store: &HostStore,
    path: &Path,
    expected: &HostStore,
    recovery: bool,
) -> Result<(), StorageError> {
    if let Some(reason) = &store.write_blocked {
        return Err(StorageError::WriteBlocked(reason.clone()));
    }
    fs::create_dir_all(path.parent().ok_or(StorageError::NoDataDirectory)?)?;
    // A stable sidecar, not the replaceable primary, serializes cooperating writers. Closing the
    // handle releases the lock even after a crash; never unlink it while another process can open it.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    lock.try_lock()
        .map_err(|error| StorageError::WriteBlocked(format!("host storage is busy: {error}")))?;
    if disk_revision(path)? != *expected.revision.borrow() {
        return Err(StorageError::Changed);
    }
    let (primary_bytes, journal_bytes) = save_store_to_path(store, path)?;
    // Update the in-memory revision directly from the exact serialized bytes
    // just published via atomic rename, avoiding any fallible post-commit read
    // that could make callers roll back already-committed credentials.
    *store.revision.borrow_mut() =
        combined_revision(Some(&primary_bytes), journal_bytes.as_deref());
    if recovery {
        let backup = path.with_extension("json.bak");
        let backup_journal = backup_journal_path_for(path);
        refresh_backup_pair(
            path,
            &backup,
            &backup_journal,
            &primary_bytes,
            journal_bytes.as_deref(),
        )?;
    }
    Ok(())
}

fn write_atomic_file(
    directory: &Path,
    target: &Path,
    stem: &str,
    bytes: &[u8],
) -> Result<(), StorageError> {
    let temporary = unique_temporary_path(directory, stem);
    let result = (|| {
        write_synced_file(&temporary, bytes)?;
        fs::rename(&temporary, target)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn sync_optional_file(
    directory: &Path,
    target: &Path,
    stem: &str,
    bytes: Option<&[u8]>,
) -> Result<(), StorageError> {
    match bytes {
        Some(data) => write_atomic_file(directory, target, stem, data),
        None => match fs::remove_file(target) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        },
    }
}

/// Clears an obsolete journal file AFTER `hosts.json` has already committed.
/// Retries brief Windows sharing locks and falls back to an in-place `{}`
/// overwrite when another process holds the file without delete sharing, so
/// post-commit housekeeping never returns an error that would cause callers
/// to roll back credentials against already-committed host metadata.
fn clear_journal_after_commit(journal_path: &Path) -> Option<Vec<u8>> {
    for attempt in 0..5 {
        match fs::remove_file(journal_path) {
            Ok(()) => return None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) if attempt + 1 < 5 => {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }
    let empty = b"{}";
    if let Ok(mut file) = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(journal_path)
        && file.write_all(empty).is_ok()
        && file.flush().is_ok()
        && file.sync_all().is_ok()
    {
        return Some(empty.to_vec());
    }
    read_optional_bytes(journal_path).ok().flatten()
}

fn save_store_to_path(
    store: &HostStore,
    path: &Path,
) -> Result<(Vec<u8>, Option<Vec<u8>>), StorageError> {
    let directory = path.parent().ok_or(StorageError::NoDataDirectory)?;
    fs::create_dir_all(directory)?;
    let temporary = unique_temporary_path(directory, "hosts");
    let backup = path.with_extension("json.bak");
    let backup_journal = backup_journal_path_for(path);
    let journal_path = journal_path_for(path);
    let journal = StoreJournal::from_store(store);
    let journal_bytes = if journal.is_empty() {
        None
    } else {
        Some(serde_json::to_vec_pretty(&journal)?)
    };
    let mut normalized = store.clone();
    normalized.version = STORE_VERSION;
    normalized.write_blocked = None;
    let bytes = serde_json::to_vec_pretty(&normalized)?;
    let result = (|| {
        // Stage and fsync the new primary temp file BEFORE touching backups or
        // the live journal so serialization or disk-space errors leave disk untouched.
        write_synced_file(&temporary, &bytes)?;
        let previous_journal = read_optional_bytes(&journal_path)?;
        if read_store_pair(path, &journal_path).is_ok() {
            let previous_primary = fs::read(path)?;
            refresh_backup_pair(
                path,
                &backup,
                &backup_journal,
                &previous_primary,
                previous_journal.as_deref(),
            )?;
        }
        // Persist any non-empty recovery journal BEFORE replacing `hosts.json`
        // so security floors and cleanup intents are durable before mirrors
        // appear or vanish on disk. Roll back the journal if primary rename fails.
        if let Some(jbytes) = &journal_bytes {
            write_atomic_file(directory, &journal_path, "hosts-journal", jbytes)?;
        }
        // Rename replaces the primary in one step, so a concurrent reader never
        // finds it missing and mistakes the moment for a backup recovery.
        if let Err(error) = fs::rename(&temporary, path) {
            let mut rollback_errors = Vec::new();
            if journal_bytes.is_some()
                && let Err(journal_rb) = sync_optional_file(
                    directory,
                    &journal_path,
                    "hosts-journal-rb",
                    previous_journal.as_deref(),
                )
            {
                rollback_errors.push(format!("journal rollback: {journal_rb}"));
            }
            if matches!(path.try_exists(), Ok(false))
                && matches!(backup.try_exists(), Ok(true))
                && let Err(recovery) = restore_backup(path, &backup)
            {
                rollback_errors.push(recovery.to_string());
            }
            if !rollback_errors.is_empty() {
                return Err(StorageError::RecoveryFailed {
                    write: error.to_string(),
                    recovery: rollback_errors.join("; "),
                });
            }
            return Err(StorageError::Io(error));
        }
        // Primary commit succeeded. Remove or clear any emptied journal as
        // best-effort post-commit housekeeping so callers never roll back
        // credentials against already-committed host metadata.
        let final_journal = if journal_bytes.is_some() {
            journal_bytes
        } else {
            clear_journal_after_commit(&journal_path)
        };
        Ok((bytes, final_journal))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn refresh_backup_pair(
    primary: &Path,
    backup: &Path,
    backup_journal: &Path,
    primary_bytes: &[u8],
    journal_bytes: Option<&[u8]>,
) -> Result<(), StorageError> {
    let directory = primary.parent().ok_or(StorageError::NoDataDirectory)?;
    sync_optional_file(
        directory,
        backup_journal,
        "hosts-journal-backup",
        journal_bytes,
    )?;
    write_atomic_file(directory, backup, "hosts-backup", primary_bytes)
}

#[cfg(test)]
fn save_recovery_baseline_to_path(store: &HostStore, path: &Path) -> Result<(), StorageError> {
    if let Some(reason) = &store.write_blocked {
        return Err(StorageError::WriteBlocked(reason.clone()));
    }
    let (bytes, journal_bytes) = save_store_to_path(store, path)?;
    let backup = path.with_extension("json.bak");
    let backup_journal = backup_journal_path_for(path);
    refresh_backup_pair(
        path,
        &backup,
        &backup_journal,
        &bytes,
        journal_bytes.as_deref(),
    )
}

fn lock_hosts_sidecar_for_recovery(path: &Path) -> Result<fs::File, StorageError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_extension("lock"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => {
                return Err(StorageError::WriteBlocked(format!(
                    "host storage is busy during recovery: {error}"
                )));
            }
        }
    }
}

fn is_recoverable_primary_error(error: &StorageError) -> bool {
    match error {
        StorageError::Json(_) => true,
        StorageError::Io(io) => io.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}

fn load_primary_or_backup(path: &Path) -> Result<Option<HostStore>, StorageError> {
    let backup = path.with_extension("json.bak");
    let backup_journal = backup_journal_path_for(path);
    match read_store(path) {
        Ok(store) => return Ok(Some(store)),
        // Only recover from backup on confirmed absence or invalid primary
        // JSON; propagate JournalCorrupt, transient I/O errors (such as
        // Windows sharing violations), and NewerVersion without touching a
        // valid primary.
        Err(primary_error) if !is_recoverable_primary_error(&primary_error) => {
            return Err(primary_error);
        }
        Err(StorageError::Io(_)) => {
            if !backup.try_exists()? {
                return Ok(None);
            }
        }
        Err(primary_error) => {
            if !backup.try_exists()? {
                return Err(primary_error);
            }
        }
    }
    // Acquire the same `hosts.lock` sidecar used by ordinary writers and
    // re-validate both primary and paired backup under that lock so concurrent
    // recovery cannot overwrite a newer successful commit.
    let _lock = lock_hosts_sidecar_for_recovery(path)?;
    match read_store(path) {
        Ok(store) => Ok(Some(store)),
        Err(primary_error) if !is_recoverable_primary_error(&primary_error) => Err(primary_error),
        Err(StorageError::Io(_)) => {
            if !backup.try_exists()? {
                return Ok(None);
            }
            let _ = read_store_pair(&backup, &backup_journal)?;
            restore_backup(path, &backup)?;
            Ok(Some(read_store(path)?))
        }
        Err(primary_error) => {
            if !backup.try_exists()? || read_store_pair(&backup, &backup_journal).is_err() {
                return Err(primary_error);
            }
            restore_backup(path, &backup)?;
            Ok(Some(read_store(path)?))
        }
    }
}

fn restore_backup(primary: &Path, backup: &Path) -> Result<(), StorageError> {
    let directory = primary.parent().ok_or(StorageError::NoDataDirectory)?;
    let temporary = unique_temporary_path(directory, "hosts-recovery");
    let journal_path = journal_path_for(primary);
    let backup_journal = backup_journal_path_for(primary);
    let bytes = fs::read(backup)?;
    let backup_journal_bytes = read_optional_bytes(&backup_journal)?;
    let previous_journal = read_optional_bytes(&journal_path)?;
    let preserved_primary = primary
        .try_exists()?
        .then(|| directory.join(format!("hosts.json.corrupt.{}.bak", Uuid::new_v4())));
    let result = (|| {
        write_synced_file(&temporary, &bytes)?;
        if let Some(jbytes) = &backup_journal_bytes {
            write_atomic_file(directory, &journal_path, "hosts-journal-recovery", jbytes)?;
        }
        if let Some(preserved) = &preserved_primary {
            fs::rename(primary, preserved)?;
        }
        if let Err(error) = fs::rename(&temporary, primary) {
            let mut rollback_errors = Vec::new();
            if backup_journal_bytes.is_some()
                && let Err(journal_rb) = sync_optional_file(
                    directory,
                    &journal_path,
                    "hosts-journal-rb",
                    previous_journal.as_deref(),
                )
            {
                rollback_errors.push(format!("journal rollback: {journal_rb}"));
            }
            if let Some(preserved) = &preserved_primary
                && matches!(preserved.try_exists(), Ok(true))
                && matches!(primary.try_exists(), Ok(false))
                && let Err(recovery) = fs::rename(preserved, primary)
            {
                rollback_errors.push(recovery.to_string());
            }
            if !rollback_errors.is_empty() {
                return Err(StorageError::RecoveryFailed {
                    write: error.to_string(),
                    recovery: rollback_errors.join("; "),
                });
            }
            return Err(StorageError::Io(error));
        }
        if backup_journal_bytes.is_none() {
            let _ = clear_journal_after_commit(&journal_path);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_synced_file(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn unique_temporary_path(directory: &Path, stem: &str) -> PathBuf {
    directory.join(format!("{stem}.{}.tmp", Uuid::new_v4()))
}

fn read_store(path: &Path) -> Result<HostStore, StorageError> {
    read_store_pair(path, &journal_path_for(path))
}

fn read_store_pair(primary: &Path, journal_path: &Path) -> Result<HostStore, StorageError> {
    let bytes = fs::read(primary)?;
    // Checked before the full parse: a newer layout may not parse at all, and
    // one that does would lose its unknown fields on the next save.
    #[derive(Deserialize)]
    struct StoreVersion {
        #[serde(default)]
        version: u32,
    }
    let StoreVersion { version } = serde_json::from_slice(&bytes)?;
    if version > STORE_VERSION {
        return Err(StorageError::NewerVersion(version));
    }
    let mut store: HostStore = serde_json::from_slice(&bytes)?;
    store.version = STORE_VERSION;
    let journal_bytes = read_optional_bytes(journal_path)?;
    if let Some(jbytes) = &journal_bytes {
        let journal: StoreJournal = serde_json::from_slice(jbytes)
            .map_err(|error| StorageError::JournalCorrupt(error.to_string()))?;
        journal.apply_to(&mut store);
    }
    *store.revision.get_mut() = combined_revision(Some(&bytes), journal_bytes.as_deref());
    Ok(store)
}

/// Returns true when running inside the unit-test binary or an explicitly
/// sandboxed test process (`CODEX_HOSTS_TEST_SANDBOX` / `CODEX_HOSTS_ISOLATED_TEST`).
pub(crate) fn test_sandbox_active() -> bool {
    cfg!(test)
        || env::var_os("CODEX_HOSTS_TEST_SANDBOX").is_some()
        || env::var_os("CODEX_HOSTS_ISOLATED_TEST").is_some()
}

/// Returns a Windows named-mutex identifier that stays isolated per test
/// sandbox so automated tests never contend with a live GUI or MCP process.
#[cfg(windows)]
pub(crate) fn sandbox_mutex_name(base: &str) -> String {
    if !test_sandbox_active() {
        return format!("Local\\{base}");
    }
    let seed = data_directory()
        .ok()
        .and_then(|dir| std::path::absolute(&dir).ok())
        .map(|dir| dir.to_string_lossy().replace('/', "\\").to_lowercase())
        .unwrap_or_else(|| format!("pid-{}", std::process::id()));
    let hash = seed.bytes().fold(0xcbf29ce484222325u64, |acc, byte| {
        (acc ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    });
    format!("Local\\{base}-sandbox-{hash:016x}")
}

#[cfg(test)]
fn test_fallback_data_dir() -> PathBuf {
    use std::sync::OnceLock;

    static FALLBACK_DIR: OnceLock<PathBuf> = OnceLock::new();
    FALLBACK_DIR
        .get_or_init(|| {
            let dir = std::env::temp_dir().join(format!(
                "codex-hosts-test-fallback-{}-{}",
                std::process::id(),
                Uuid::new_v4()
            ));
            let _ = fs::create_dir_all(&dir);
            dir
        })
        .clone()
}

pub fn data_directory() -> Result<PathBuf, StorageError> {
    if let Some(path) = env::var_os("CODEX_HOSTS_DATA_DIR") {
        return Ok(PathBuf::from(path));
    }
    #[cfg(test)]
    {
        Ok(test_fallback_data_dir())
    }
    #[cfg(not(test))]
    {
        if env::var_os("CODEX_HOSTS_TEST_SANDBOX").is_some()
            || env::var_os("CODEX_HOSTS_ISOLATED_TEST").is_some()
        {
            return Err(StorageError::NoDataDirectory);
        }
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            return Ok(PathBuf::from(local).join("CodexHosts"));
        }
        Err(StorageError::NoDataDirectory)
    }
}

pub(crate) fn hosts_path() -> Result<PathBuf, StorageError> {
    Ok(data_directory()?.join("hosts.json"))
}

pub(crate) fn logs_dir() -> Result<PathBuf, StorageError> {
    Ok(data_directory()?.join("logs"))
}

/// Result of comparing the host store's owner with the current user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerCheck {
    /// Owned by the current user, by the Administrators group, or not present yet.
    Ok,
    /// Another account owns the file that decides which hosts Codex can reach.
    Mismatch { owner: String, current: String },
    /// Security information could not be read (non-NTFS volume, network share).
    Unavailable(String),
}

/// A file created while elevated is owned by BUILTIN\Administrators rather than
/// the user; no unprivileged account can produce that owner, so it is accepted.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Only the owner is compared: a full DACL evaluation is hundreds of lines and
/// misfires on exFAT and network volumes, while a foreign owner catches the case
/// of a file created or taken over by another account.
pub fn owner_check() -> OwnerCheck {
    let path = match hosts_path() {
        Ok(path) => path,
        Err(error) => return OwnerCheck::Unavailable(error.to_string()),
    };
    if !path.is_file() {
        return OwnerCheck::Ok;
    }
    match (
        file_owner_sid(&path),
        crate::temporary_secrets::current_user_sid(),
    ) {
        (Ok(owner), Ok(current)) => judge_owner(owner, current),
        (Err(error), _) | (_, Err(error)) => OwnerCheck::Unavailable(error.to_string()),
    }
}

fn judge_owner(owner: String, current: String) -> OwnerCheck {
    if owner == current || owner == ADMINISTRATORS_SID {
        OwnerCheck::Ok
    } else {
        OwnerCheck::Mismatch { owner, current }
    }
}

/// The command that hands the file back to the current user.
pub fn owner_repair_hint() -> String {
    let path = hosts_path()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "%LOCALAPPDATA%\\CodexHosts\\hosts.json".to_owned());
    format!("icacls \"{path}\" /setowner \"%USERNAME%\"")
}

#[cfg(windows)]
fn file_owner_sid(path: &Path) -> std::io::Result<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();
    // SAFETY: out-pointers are valid for the call; the descriptor and SID string
    // are LocalAlloc'd by Windows and freed below.
    unsafe {
        let mut owner = std::ptr::null_mut();
        let mut descriptor = std::ptr::null_mut();
        let status = GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
        let mut sid_text = std::ptr::null_mut();
        let converted = ConvertSidToStringSidW(owner, &mut sid_text);
        let result = if converted == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            let mut len = 0;
            while *sid_text.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, len));
            LocalFree(sid_text.cast());
            Ok(sid)
        };
        LocalFree(descriptor);
        result
    }
}

#[cfg(not(windows))]
fn file_owner_sid(_path: &Path) -> std::io::Result<String> {
    Err(std::io::Error::other("owner check is Windows-only"))
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error(
        "host data changed in another window; reopen the main window and review the latest hosts before saving"
    )]
    Changed,
    #[error("no application data directory is available")]
    NoDataDirectory,
    #[error("file operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored host data is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("stored host recovery journal is invalid: {0}")]
    JournalCorrupt(String),
    #[error(
        "host data was saved by a newer codex-hosts (store version {0}); update codex-hosts to use it"
    )]
    NewerVersion(u32),
    #[error("host storage primary is missing; recovery is available from {0}")]
    BackupRecoveryRequired(PathBuf),
    #[error("host storage writes are blocked because loading failed: {0}")]
    WriteBlocked(String),
    #[error("host storage update failed: {write}; backup recovery also failed: {recovery}")]
    RecoveryFailed { write: String, recovery: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_preferences_round_trip_and_system_uses_the_implicit_default() {
        assert_eq!(
            serde_json::from_str::<HostStore>("{}").unwrap().theme,
            ThemePreference::System
        );
        for (theme, expected) in [
            (ThemePreference::System, None),
            (ThemePreference::Light, Some("light")),
            (ThemePreference::Dark, Some("dark")),
        ] {
            let store = HostStore {
                theme,
                ..HostStore::default()
            };
            let json = serde_json::to_value(store).unwrap();
            assert_eq!(
                json.get("theme").and_then(serde_json::Value::as_str),
                expected
            );
            assert_eq!(
                serde_json::from_value::<HostStore>(json).unwrap().theme,
                theme
            );
        }
    }

    #[test]
    fn owner_judgement_accepts_self_and_administrators_only() {
        let me = "S-1-5-21-1-2-3-1001".to_owned();
        assert_eq!(judge_owner(me.clone(), me.clone()), OwnerCheck::Ok);
        assert_eq!(
            judge_owner(ADMINISTRATORS_SID.to_owned(), me.clone()),
            OwnerCheck::Ok
        );
        assert_eq!(
            judge_owner("S-1-5-21-1-2-3-1002".to_owned(), me.clone()),
            OwnerCheck::Mismatch {
                owner: "S-1-5-21-1-2-3-1002".to_owned(),
                current: me,
            }
        );
        assert!(owner_repair_hint().contains("/setowner"));
    }

    #[test]
    fn metadata_survives_store_save_and_reload() {
        let directory =
            std::env::temp_dir().join(format!("codex-hosts-metadata-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("hosts.json");
        let mut store = HostStore::default();
        store.hosts.push(HostProfile {
            description: "  notes\n中文\n".into(),
            tags: vec!["prod".into()],
            verified: true,
            ..Default::default()
        });
        store.save_to_path(&path).unwrap();
        let restored = read_store(&path).unwrap();
        assert_eq!(restored.hosts, store.hosts);
        fs::remove_file(&path).unwrap();
        fs::remove_file(path.with_extension("lock")).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn stale_window_cannot_overwrite_callback_edits_or_locale() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-review-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts.json");
        let mut original = HostStore::default();
        original.hosts.push(HostProfile::new("original".into()));
        original.save_to_path(&path).unwrap();
        let mut hidden = read_store(&path).unwrap();
        let mut callback = read_store(&path).unwrap();
        callback.hosts[0].address = "changed.example".into();
        callback.hosts.push(HostProfile::new("added".into()));
        callback.save_to_path(&path).unwrap();
        hidden.preferred_locale = Some("ja".into());
        assert!(matches!(
            hidden.save_to_path(&path),
            Err(StorageError::Changed)
        ));
        let mut restored = read_store(&path).unwrap();
        assert_eq!(restored.hosts.len(), 2);
        assert_eq!(restored.hosts[0].address, "changed.example");
        restored.preferred_locale = Some("ja".into());
        restored.save_to_path(&path).unwrap();
        restored.preferred_locale = Some("en".into());
        restored.save_to_path(&path).unwrap();
        assert_eq!(read_store(&path).unwrap().hosts.len(), 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn guarded_rollback_never_overwrites_a_later_writer() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-review-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts.json");
        let original = HostStore::default();
        original.save_to_path(&path).unwrap();
        let mut candidate = original.clone();
        candidate.hosts.push(HostProfile::new("candidate".into()));
        candidate.save_to_path(&path).unwrap();
        save_checked_store_to_path(&original, &path, &candidate, true).unwrap();
        assert!(read_store(&path).unwrap().hosts.is_empty());
        assert!(
            read_store(&path.with_extension("json.bak"))
                .unwrap()
                .hosts
                .is_empty()
        );
        let mut later = read_store(&path).unwrap();
        later.hosts.push(HostProfile::new("later".into()));
        later.save_to_path(&path).unwrap();
        assert!(matches!(
            save_checked_store_to_path(&original, &path, &candidate, true),
            Err(StorageError::Changed)
        ));
        assert_eq!(read_store(&path).unwrap().hosts[0].alias, "later");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn checked_save_fails_promptly_while_another_writer_holds_the_lock() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-review-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("hosts.json");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))
            .unwrap();
        lock.try_lock().unwrap();
        assert!(HostStore::default().save_to_path(&path).is_err());
        assert!(!path.exists());
        drop(lock);
        HostStore::default().save_to_path(&path).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn neutral_alias_does_not_mix_interface_languages() {
        let mut store = HostStore::default();
        assert_eq!(store.next_neutral_alias(), "host-1");
        store.hosts.push(HostProfile::new("host-1".to_owned()));
        assert_eq!(store.next_neutral_alias(), "host-2");
    }

    #[test]
    fn corrupt_primary_recovers_from_valid_backup() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");
        fs::write(&primary, b"not json").unwrap();
        let mut expected = HostStore::default();
        expected
            .hosts
            .push(HostProfile::new("recovered".to_owned()));
        fs::write(&backup, serde_json::to_vec_pretty(&expected).unwrap()).unwrap();

        let recovered = load_primary_or_backup(&primary).unwrap().unwrap();
        assert_eq!(recovered.hosts[0].alias, "recovered");
        assert_eq!(read_store(&primary).unwrap().hosts[0].alias, "recovered");
        let corrupt_copies = fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("hosts.json.corrupt.")
            })
            .collect::<Vec<_>>();
        assert_eq!(corrupt_copies.len(), 1);
        assert_eq!(fs::read(corrupt_copies[0].path()).unwrap(), b"not json");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovery_baseline_replaces_a_rolled_back_candidate_in_backup() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");

        let mut original = HostStore::default();
        original.hosts.push(HostProfile::new("original".to_owned()));
        let mut candidate = HostStore::default();
        candidate
            .hosts
            .push(HostProfile::new("candidate".to_owned()));

        save_store_to_path(&original, &primary).unwrap();
        save_store_to_path(&candidate, &primary).unwrap();
        save_recovery_baseline_to_path(&original, &primary).unwrap();

        assert_eq!(read_store(&primary).unwrap().hosts[0].alias, "original");
        assert_eq!(read_store(&backup).unwrap().hosts[0].alias, "original");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_store_from_a_newer_version_is_refused_and_left_untouched() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");
        // A future layout that this version could not even parse.
        let newer = format!(
            r#"{{"version":{},"hosts":{{"by_id":{{}}}},"future":true}}"#,
            STORE_VERSION + 1
        );
        fs::write(&primary, &newer).unwrap();
        fs::write(
            &backup,
            serde_json::to_vec_pretty(&HostStore::default()).unwrap(),
        )
        .unwrap();

        let strict = load_primary_strict(&primary).unwrap_err();
        assert!(matches!(strict, StorageError::NewerVersion(v) if v == STORE_VERSION + 1));
        let recovering = load_primary_or_backup(&primary).unwrap_err();
        assert!(matches!(recovering, StorageError::NewerVersion(_)));
        assert_eq!(fs::read_to_string(&primary).unwrap(), newer);
        assert_eq!(
            fs::read_dir(&directory).unwrap().count(),
            2,
            "no corrupt copy"
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn strict_load_rejects_corrupt_primary_even_with_valid_backup() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");
        fs::write(&primary, b"not json").unwrap();
        fs::write(
            &backup,
            serde_json::to_vec_pretty(&HostStore::default()).unwrap(),
        )
        .unwrap();

        let error = load_primary_strict(&primary).unwrap_err();
        assert!(matches!(error, StorageError::Json(_)));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn strict_load_requires_recovery_when_only_backup_exists() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");
        fs::write(
            &backup,
            serde_json::to_vec_pretty(&HostStore::default()).unwrap(),
        )
        .unwrap();

        let error = load_primary_strict(&primary).unwrap_err();
        assert!(matches!(error, StorageError::BackupRecoveryRequired(_)));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_primary_recovers_from_valid_backup() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");
        let mut expected = HostStore::default();
        expected
            .hosts
            .push(HostProfile::new("recovered".to_owned()));
        fs::write(&backup, serde_json::to_vec_pretty(&expected).unwrap()).unwrap();

        let recovered = load_primary_or_backup(&primary).unwrap().unwrap();
        assert_eq!(recovered.hosts[0].alias, "recovered");
        assert!(primary.exists());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn temporary_call_approval_defaults_on_and_is_written_only_when_off() {
        let old: HostStore = serde_json::from_str(r#"{"version":2,"hosts":[]}"#).unwrap();
        assert!(old.temporary_call_approval);
        assert!(
            !serde_json::to_string(&HostStore::default())
                .unwrap()
                .contains("temporary_call_approval")
        );
        let off = HostStore {
            temporary_call_approval: false,
            ..HostStore::default()
        };
        let text = serde_json::to_string(&off).unwrap();
        assert!(text.contains(r#""temporary_call_approval":false"#));
        assert!(
            !serde_json::from_str::<HostStore>(&text)
                .unwrap()
                .temporary_call_approval
        );
    }

    #[test]
    fn save_keeps_the_previous_valid_store_as_backup() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");

        let mut first = HostStore::default();
        first.hosts.push(HostProfile::new("first".to_owned()));
        save_store_to_path(&first, &primary).unwrap();

        let mut second = HostStore::default();
        second.hosts.push(HostProfile::new("second".to_owned()));
        save_store_to_path(&second, &primary).unwrap();

        assert_eq!(read_store(&primary).unwrap().hosts[0].alias, "second");
        assert_eq!(read_store(&backup).unwrap().hosts[0].alias, "first");

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn blocked_store_refuses_writes() {
        let error = HostStore::blocked("load failed").save().unwrap_err();
        assert!(matches!(error, StorageError::WriteBlocked(_)));
    }

    #[test]
    fn concurrent_backup_recovery_waits_for_hosts_lock_and_preserves_newer_commit() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");
        fs::write(&primary, b"{corrupt").unwrap();
        let mut old_store = HostStore::default();
        old_store.hosts.push(HostProfile::new("older".to_owned()));
        fs::write(&backup, serde_json::to_vec_pretty(&old_store).unwrap()).unwrap();

        // Hold `hosts.lock` while simulating another process completing recovery
        // and committing a newer primary store before releasing the lock.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(primary.with_extension("lock"))
            .unwrap();
        lock.try_lock().unwrap();
        let primary_clone = primary.clone();
        let handle = std::thread::spawn(move || load_primary_or_backup(&primary_clone));
        std::thread::sleep(std::time::Duration::from_millis(60));
        let mut newer = HostStore::default();
        newer.hosts.push(HostProfile::new("newer".to_owned()));
        save_store_to_path(&newer, &primary).unwrap();
        drop(lock);

        let loaded = handle.join().unwrap().unwrap().unwrap();
        assert_eq!(loaded.hosts[0].alias, "newer");
        assert_eq!(read_store(&primary).unwrap().hosts[0].alias, "newer");

        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn transient_primary_read_error_never_activates_older_backup() {
        use std::os::windows::fs::OpenOptionsExt;

        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let backup = directory.join("hosts.json.bak");

        let mut old_store = HostStore::default();
        old_store.hosts.push(HostProfile::new("older".to_owned()));
        fs::write(&backup, serde_json::to_vec_pretty(&old_store).unwrap()).unwrap();

        let mut newer = HostStore::default();
        newer.hosts.push(HostProfile::new("newer".to_owned()));
        fs::write(&primary, serde_json::to_vec_pretty(&newer).unwrap()).unwrap();

        // Deny read sharing while allowing delete/rename (FILE_SHARE_DELETE = 4).
        let exclusive_read = OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0004)
            .open(&primary)
            .unwrap();
        let err = load_primary_or_backup(&primary).unwrap_err();
        assert!(matches!(err, StorageError::Io(_)));
        drop(exclusive_read);

        assert_eq!(read_store(&primary).unwrap().hosts[0].alias, "newer");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn transient_journal_lives_in_sidecar_and_never_pollutes_hosts_json() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-jrn-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let journal = journal_path_for(&primary);

        let id = Uuid::new_v4();
        let mut store = HostStore::default();
        store.hosts.push(HostProfile::new("clean-host".into()));
        store.vault_security_floors.insert(
            id,
            VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        );
        save_checked_store_to_path(&store, &primary, &store, false).unwrap();

        let raw_hosts = fs::read_to_string(&primary).unwrap();
        assert!(!raw_hosts.contains("vault_security_floors"));
        assert!(!raw_hosts.contains("pending_vault_security_floors"));
        assert!(!raw_hosts.contains("temporary_mirror_tightenings"));
        assert!(!raw_hosts.contains("temporary_create_claims"));
        assert!(!raw_hosts.contains("pending_credential_cleanups"));
        assert!(journal.is_file());

        // Reload sees the journal state seamlessly and tracks journal changes in revision.
        let mut loaded = read_store(&primary).unwrap();
        assert!(loaded.vault_security_floors.get(&id).unwrap().codex_hidden);
        let stale = loaded.clone();

        loaded.vault_security_floors.clear();
        save_checked_store_to_path(&loaded, &primary, &loaded, false).unwrap();
        assert!(!journal.exists(), "empty journal sidecar must be removed");
        assert!(matches!(
            save_checked_store_to_path(&stale, &primary, &stale, false),
            Err(StorageError::Changed)
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn backup_recovery_preserves_paired_journal_security_floors() {
        let directory =
            std::env::temp_dir().join(format!("codex-hosts-jrn-bak-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let id = Uuid::new_v4();

        // Revision 1: mirror absent, restriction floor stored in journal.
        let mut v1 = HostStore::default();
        v1.vault_security_floors.insert(
            id,
            VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: true,
            },
        );
        save_checked_store_to_path(&v1, &primary, &v1, false).unwrap();

        // Revision 2: mirror returns, floor consumed into primary, journal emptied.
        let mut v2 = read_store(&primary).unwrap();
        let mut host = HostProfile::new("restored".into());
        host.id = id;
        host.advanced.codex_hidden = true;
        host.advanced.require_call_approval = true;
        v2.hosts.push(host);
        v2.vault_security_floors.clear();
        save_checked_store_to_path(&v2, &primary, &v2, false).unwrap();
        assert!(!journal_path_for(&primary).exists());
        assert!(backup_journal_path_for(&primary).is_file());

        // Corrupt primary: recovery must restore both the older backup primary
        // AND its paired journal carrying the security floor.
        fs::write(&primary, b"{corrupt").unwrap();
        let recovered = load_primary_or_backup(&primary).unwrap().unwrap();
        assert!(recovered.hosts.is_empty());
        let floor = recovered.vault_security_floors.get(&id).unwrap();
        assert!(floor.codex_hidden && floor.require_call_approval);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn malformed_journal_never_destroys_valid_primary_during_recovery() {
        let directory =
            std::env::temp_dir().join(format!("codex-hosts-jrn-corrupt-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");

        let mut old = HostStore::default();
        old.hosts.push(HostProfile::new("older".into()));
        save_checked_store_to_path(&old, &primary, &old, false).unwrap();

        let mut newer = read_store(&primary).unwrap();
        newer.hosts[0].alias = "newer".into();
        save_checked_store_to_path(&newer, &primary, &newer, false).unwrap();

        fs::write(journal_path_for(&primary), b"{bad-journal").unwrap();
        let err = load_primary_or_backup(&primary).unwrap_err();
        assert!(matches!(err, StorageError::JournalCorrupt(_)));

        // Valid primary must stay untouched (no .corrupt.*.bak and no rollback to "older").
        let corrupt_files: Vec<_> = fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt."))
            .collect();
        assert!(corrupt_files.is_empty());
        fs::remove_file(journal_path_for(&primary)).unwrap();
        assert_eq!(read_store(&primary).unwrap().hosts[0].alias, "newer");

        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn failed_primary_rename_rolls_back_journal_and_locked_empty_journal_still_commits() {
        use std::os::windows::fs::OpenOptionsExt;

        let directory =
            std::env::temp_dir().join(format!("codex-hosts-jrn-win-{}", Uuid::new_v4()));
        fs::create_dir_all(&directory).unwrap();
        let primary = directory.join("hosts.json");
        let journal = journal_path_for(&primary);

        let mut base = HostStore::default();
        base.hosts.push(HostProfile::new("active".into()));
        save_checked_store_to_path(&base, &primary, &base, false).unwrap();

        // 1. Hold primary open without FILE_SHARE_DELETE (share_mode = READ|WRITE = 3)
        //    so fs::rename onto primary fails; newly written journal must roll back.
        let mut failing = read_store(&primary).unwrap();
        failing
            .pending_credential_cleanups
            .push(PendingCredentialCleanup {
                host_id: failing.hosts[0].id,
                alias: "active".into(),
                slots: vec![PendingCredentialSlot {
                    kind: PendingCredentialSlotKind::Password,
                    secret_hash: [7u8; 32],
                }],
            });
        let block_rename = OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&primary)
            .unwrap();
        assert!(save_checked_store_to_path(&failing, &primary, &failing, false).is_err());
        drop(block_rename);
        assert!(
            !journal.exists(),
            "failed primary rename must roll back newly written journal"
        );
        assert!(
            read_store(&primary)
                .unwrap()
                .pending_credential_cleanups
                .is_empty()
        );

        // 2. Commit a non-empty journal, then hold journal open without FILE_SHARE_DELETE
        //    while clearing it: save must succeed, overwrite journal in-place with `{}`,
        //    and keep in-memory revision synchronized with disk.
        let floor_id = Uuid::new_v4();
        let mut with_floor = read_store(&primary).unwrap();
        with_floor.vault_security_floors.insert(
            floor_id,
            VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        );
        save_checked_store_to_path(&with_floor, &primary, &with_floor, false).unwrap();
        assert!(journal.is_file());

        let mut cleared = read_store(&primary).unwrap();
        cleared.hosts[0].alias = "updated".into();
        cleared.vault_security_floors.clear();
        let block_journal_delete = OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&journal)
            .unwrap();
        save_checked_store_to_path(&cleared, &primary, &cleared, false).unwrap();
        drop(block_journal_delete);

        let reloaded = read_store(&primary).unwrap();
        assert_eq!(reloaded.hosts[0].alias, "updated");
        assert!(reloaded.vault_security_floors.is_empty());
        assert_eq!(disk_revision(&primary).unwrap(), *cleared.revision.borrow());

        fs::remove_dir_all(directory).unwrap();
    }
}
