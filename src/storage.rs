use std::cell::RefCell;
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
    if path.exists() {
        return read_store(path).map(Some);
    }
    let backup = path.with_extension("json.bak");
    if backup.exists() {
        return Err(StorageError::BackupRecoveryRequired(backup));
    }
    Ok(None)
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

/// Serialises the load-modify-save sequences of one process (host-key trust
/// after a call, vault-host mirrors after a refresh): without it two
/// concurrent tool calls would each load, change and save the store and the
/// revision check would fail one of them after its remote work succeeded.
/// Other processes are kept out by the revision check itself.
pub fn write_lock() -> std::sync::MutexGuard<'static, ()> {
    static WRITERS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    WRITERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn disk_revision(path: &Path) -> Result<Option<Vec<u8>>, StorageError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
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
    if recovery {
        save_recovery_baseline_to_path(store, path)?;
    } else {
        save_store_to_path(store, path)?;
    }
    *store.revision.borrow_mut() = disk_revision(path)?;
    Ok(())
}

fn save_store_to_path(store: &HostStore, path: &Path) -> Result<(), StorageError> {
    let directory = path.parent().ok_or(StorageError::NoDataDirectory)?;
    fs::create_dir_all(directory)?;
    let temporary = unique_temporary_path(directory, "hosts");
    let backup = path.with_extension("json.bak");
    let result = (|| {
        let mut normalized = store.clone();
        normalized.version = STORE_VERSION;
        normalized.write_blocked = None;
        let bytes = serde_json::to_vec_pretty(&normalized)?;
        write_synced_file(&temporary, &bytes)?;
        if path.exists() && read_store(path).is_ok() {
            refresh_backup(path, &backup)?;
        }
        // Rename replaces the primary in one step, so a concurrent reader never
        // finds it missing and mistakes the moment for a backup recovery.
        if let Err(error) = fs::rename(&temporary, path) {
            if !path.exists()
                && backup.exists()
                && let Err(recovery) = restore_backup(path, &backup)
            {
                return Err(StorageError::RecoveryFailed {
                    write: error.to_string(),
                    recovery: recovery.to_string(),
                });
            }
            return Err(StorageError::Io(error));
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn save_recovery_baseline_to_path(store: &HostStore, path: &Path) -> Result<(), StorageError> {
    if let Some(reason) = &store.write_blocked {
        return Err(StorageError::WriteBlocked(reason.clone()));
    }
    save_store_to_path(store, path)?;
    let backup = path.with_extension("json.bak");
    refresh_backup(path, &backup)
}

fn load_primary_or_backup(path: &Path) -> Result<Option<HostStore>, StorageError> {
    let backup = path.with_extension("json.bak");
    if path.exists() {
        match read_store(path) {
            Ok(store) => return Ok(Some(store)),
            // Never replace a newer store with the backup.
            Err(primary_error @ StorageError::NewerVersion(_)) => return Err(primary_error),
            Err(primary_error) => {
                if !backup.exists() {
                    return Err(primary_error);
                }
                let store = match read_store(&backup) {
                    Ok(store) => store,
                    Err(_) => return Err(primary_error),
                };
                restore_backup(path, &backup)?;
                return Ok(Some(store));
            }
        }
    }
    if backup.exists() {
        let store = read_store(&backup)?;
        restore_backup(path, &backup)?;
        return Ok(Some(store));
    }
    Ok(None)
}

fn refresh_backup(primary: &Path, backup: &Path) -> Result<(), StorageError> {
    let directory = primary.parent().ok_or(StorageError::NoDataDirectory)?;
    let temporary = unique_temporary_path(directory, "hosts-backup");
    let bytes = fs::read(primary)?;
    let result = (|| {
        write_synced_file(&temporary, &bytes)?;
        fs::rename(&temporary, backup)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn restore_backup(primary: &Path, backup: &Path) -> Result<(), StorageError> {
    let directory = primary.parent().ok_or(StorageError::NoDataDirectory)?;
    let temporary = unique_temporary_path(directory, "hosts-recovery");
    let bytes = fs::read(backup)?;
    let preserved_primary = primary
        .exists()
        .then(|| directory.join(format!("hosts.json.corrupt.{}.bak", Uuid::new_v4())));
    let result = (|| {
        write_synced_file(&temporary, &bytes)?;
        if let Some(preserved) = &preserved_primary {
            fs::rename(primary, preserved)?;
        }
        if let Err(error) = fs::rename(&temporary, primary) {
            if let Some(preserved) = &preserved_primary
                && preserved.exists()
                && !primary.exists()
                && let Err(recovery) = fs::rename(preserved, primary)
            {
                return Err(StorageError::RecoveryFailed {
                    write: error.to_string(),
                    recovery: recovery.to_string(),
                });
            }
            return Err(StorageError::Io(error));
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
    let bytes = fs::read(path)?;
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
    *store.revision.get_mut() = Some(bytes);
    Ok(store)
}

pub fn data_directory() -> Result<PathBuf, StorageError> {
    if let Some(path) = env::var_os("CODEX_HOSTS_DATA_DIR") {
        return Ok(PathBuf::from(path));
    }
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        return Ok(PathBuf::from(local).join("CodexHosts"));
    }
    Err(StorageError::NoDataDirectory)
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
}
