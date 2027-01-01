use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    mpsc::{self, Receiver},
};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroizing;

mod action_gate;
mod activity;
mod bitwarden;
mod delete_ops;
mod dialogs;
mod editor_ops;
mod file_transfer;
mod host_form;
mod host_list;
mod jobs;
mod logging;
mod onepassword;
#[cfg(test)]
mod persistence_confirmation_tests;
mod probe_ops;
#[cfg(test)]
mod probe_tests;
mod services;
mod status;
#[cfg(test)]
mod tests;
pub(crate) mod theme;
mod toolbar;
mod transfer;
mod tunnels;
mod vault_cache;
mod vaults;
mod version;

#[cfg(test)]
use editor_ops::stored_matches_mirrored_edit;
use probe_ops::chain_matches_snapshot;
#[cfg(test)]
use probe_ops::{apply_verified_host_key, merge_probe_batch, merge_probe_updates};

pub(crate) use theme::{configure_fonts, forget_password_history};

use crate::vault_hosts::HostWrite;
use bitwarden::VaultTask;
use codex_hosts_bw::FieldEdit;
use status::{StatusKind, StatusMessage};
use theme::apply_style;

use crate::connection;
use crate::credentials::{self, CredentialKind};
use crate::editor_contract::{EditorCallback, resolve_codex_jump_prefill};
use crate::fido::{self, FidoKeyInfo};
use crate::i18n::Catalog;
use crate::import;
use crate::model::{
    AuthPersistence, HostFilter, HostProfile, Prefill, Protocol, SshAuth, VaultHostRef,
    VaultProvider, normalize_tags,
};
use crate::ssh::{RemoteFailure, TOTAL_TIMEOUT_CODE, VerifiedHostKey};
use crate::storage::HostStore;
use action_gate::HostAction;

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub codex_edit: bool,
    pub show_temporary: bool,
    pub prefill: Prefill,
    pub result_path: Option<PathBuf>,
    pub observed_fingerprint: Option<String>,
    pub observed_algorithm: Option<String>,
}

struct HostEditor {
    network_device_forced_session: bool,
    sudo: SudoDraft,
    tag_input: String,
    profile: HostProfile,
    original: HostProfile,
    password: Zeroizing<String>,
    key_passphrase: Zeroizing<String>,
    password_mode: PasswordMode,
    saved_password_mode: Option<PasswordMode>,
    password_read_error: Option<String>,
    has_key_passphrase: bool,
    key_passphrase_read_error: Option<String>,
    /// Set by a failed save so empty required fields are highlighted.
    show_required: bool,
    /// Set by a failed save; the next frame moves focus to the first empty required field.
    focus_first_missing: bool,
    /// True until a host created in this session is saved once; the first save
    /// confirms the persistence choice whatever it is.
    first_save: bool,
    /// The persistence value the user confirmed in the change dialog; a
    /// different value in the form asks again.
    confirmed_persistence: Option<AuthPersistence>,
    /// A host that is not in the store yet: the first save adds it (and,
    /// for a vault host, creates the item, whose id the profile then takes).
    draft: bool,
    /// A vault save is running; the form waits for the item write.
    saving: bool,
    /// A vault tag autosave is running; tag controls wait until it finishes.
    tags_saving: bool,
    /// Normalized tag list dispatched by the in-flight vault tag autosave,
    /// verified before showing a "Tags saved" confirmation.
    tags_saving_requested: Option<Vec<String>>,
    /// `(added, removed)` tag delta dispatched by the in-flight vault tag
    /// autosave, verified against the persisted item before claiming success.
    tags_saving_delta: Option<(Vec<String>, Vec<String>)>,
    /// Exact originating vault destination captured when the draft or vault
    /// host was opened, so switching accounts/folders/vaults in another window
    /// never redirects a save.
    vault_destination: Option<crate::storage::VaultDestination>,
}

/// Bounded credential-lock wait on the GUI thread so a slow remote vault
/// delete holding `credentials.lock` in another process never freezes UI rendering.
pub(super) const GUI_CRED_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

/// The action that was waiting on the persistence-change confirmation.
#[derive(Clone, PartialEq, Eq, Debug)]
enum PendingAction {
    Save,
    Test,
    TestAll,
}

/// The `ssh://` or `telnet://` URL a vault item holds for `profile`; the
/// username stays in the item's own field.
fn item_uri(profile: &HostProfile) -> String {
    let scheme = match profile.protocol {
        Protocol::Ssh => codex_hosts_bw::UriScheme::Ssh,
        Protocol::Telnet => codex_hosts_bw::UriScheme::Telnet,
    };
    codex_hosts_bw::HostUri {
        scheme,
        username: None,
        host: profile.address.trim().to_owned(),
        port: Some(profile.port),
    }
    .to_string()
}

fn compute_tag_delta(before: &[String], after: &[String]) -> (Vec<String>, Vec<String>) {
    let before = normalize_tags(before);
    let after = normalize_tags(after);
    let added = after
        .iter()
        .filter(|tag| !before.iter().any(|old| crate::model::same_tag(old, tag)))
        .cloned()
        .collect();
    let removed = before
        .iter()
        .filter(|tag| !after.iter().any(|new| crate::model::same_tag(new, tag)))
        .cloned()
        .collect();
    (added, removed)
}

/// The item write that changes only the tags of a vault host, built from
/// the stored mirror so nothing else in the form leaks into it. Preserves
/// the verified remote item's description and applies a tag delta so
/// summary-only 1Password mirrors never wipe existing metadata.
fn tags_write(original: &HostProfile, stored: &HostProfile, tags: &[String]) -> HostWrite {
    let normalized = normalize_tags(tags);
    HostWrite {
        provider: stored.vault_provider().unwrap_or_default(),
        item_id: Some(stored.id),
        external_id: stored.vault().and_then(|vault| vault.external_id.clone()),
        name: stored.alias.clone(),
        host_uri: item_uri(stored),
        username: stored.username.clone(),
        password: FieldEdit::Keep,
        description: stored.description.clone(),
        tags: normalized.clone(),
        preserve_existing_description: true,
        tag_delta: Some(compute_tag_delta(&original.tags, &normalized)),
        tags_only: true,
        expected_revision: stored
            .vault
            .as_ref()
            .map(|vault| vault.revision_date.clone())
            .unwrap_or_default(),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct PendingEditorSnapshot {
    profile: HostProfile,
    tag_input: String,
    password_mode: PasswordMode,
    password_digest: [u8; 32],
    key_passphrase_digest: [u8; 32],
    sudo_passwords: Vec<(Uuid, [u8; 32])>,
    sudo_cleared: HashSet<Uuid>,
}

impl PendingEditorSnapshot {
    fn hash(value: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(value.as_bytes());
        hasher.finalize().into()
    }

    fn capture(editor: &HostEditor) -> Self {
        let mut sudo_passwords: Vec<(Uuid, [u8; 32])> = editor
            .sudo
            .passwords
            .iter()
            .filter(|(_, pw)| !pw.is_empty())
            .map(|(id, pw)| (*id, Self::hash(pw.as_str())))
            .collect();
        sudo_passwords.sort_by_key(|(id, _)| *id);
        // Exclude background verification metadata and port-forwarding presets
        // (edited in the Port forwarding window, not the Host Editor) so
        // refreshing them does not trigger a spurious subsequent-edit rebase.
        let mut profile = editor.profile.clone();
        profile.verified = false;
        profile.host_key_algorithm = None;
        profile.host_key_first_seen_unix = None;
        profile.host_key_last_verified_unix = None;
        profile.advanced.port_forwards.clear();
        Self {
            profile,
            tag_input: editor.tag_input.clone(),
            password_mode: editor.password_mode,
            password_digest: Self::hash(editor.password.as_str()),
            key_passphrase_digest: Self::hash(editor.key_passphrase.as_str()),
            sudo_passwords,
            sudo_cleared: editor.sudo.cleared.clone(),
        }
    }
}

/// Everything a validated save writes, computed before anything is written
/// so a vault-backed host can write its item first and the store after.
struct SavePlan {
    id: Uuid,
    original: HostProfile,
    profile: HostProfile,
    credential_update: Option<(CredentialKind, Zeroizing<String>)>,
    sudo_updates: Vec<credentials::CredentialUpdate>,
    store_password: bool,
    store_key_passphrase: bool,
    clear_login_password: bool,
    invalidate_test_state: bool,
    /// A vault draft: the profile is added to the store instead of replaced.
    is_new: bool,
    /// Pre-write restriction flags applied to an existing mirror before the
    /// remote vault write so concurrent refreshes cannot expose new credentials.
    applied_pre_write_floor: crate::storage::VaultSecurityFloor,
    /// Ownership token of any pre-create or pre-overwrite pending floor.
    pending_floor_token: Option<Uuid>,
    /// Exact originating vault destination validated at plan, write, and commit.
    vault_destination: Option<crate::storage::VaultDestination>,
    /// Local credential digest of `original` captured when planning an edit of
    /// an existing vault host so mirror-idempotency retries detect concurrent
    /// local secret modifications.
    original_secret_digest: Option<[u8; 32]>,
    /// Editor form state at the moment a remote write fell back to
    /// `pending_local_commit`, so retrying Save never silently discards
    /// subsequent edits made to the editor.
    editor_snapshot: Option<PendingEditorSnapshot>,
    /// "Test connection" asked for the save: the test runs once the item
    /// write lands.
    then_test: bool,
    then_test_all: bool,
}

#[derive(Default)]
struct SudoDraft {
    /// UI-only binding for the fixed current-login identity, never an execution target.
    current_user: Option<(String, Uuid)>,
    passwords: HashMap<Uuid, Zeroizing<String>>,
    stored: HashMap<Uuid, Result<bool, String>>,
    cleared: HashSet<Uuid>,
}

impl SudoDraft {
    fn load(profile: &HostProfile) -> Self {
        let mut draft = Self::default();
        if let Some(sudo) = &profile.advanced.sudo {
            for credential in &sudo.credentials {
                draft.stored.insert(
                    credential.id,
                    credentials::has(profile.id, CredentialKind::SudoPassword(credential.id))
                        .map_err(|error| error.to_string()),
                );
            }
        }
        draft
    }
}

struct PersistencePrompt {
    alias: String,
    /// `None` for a host's first save, which has no stored value to change from.
    from: Option<AuthPersistence>,
    to: AuthPersistence,
    then: PendingAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasswordMode {
    Password,
    NoPassword,
}

impl HostEditor {
    fn load(profile: HostProfile) -> Self {
        let (saved_password_mode, password_read_error) = if profile.is_vault_host() {
            // The item holds the password unless the user explicitly chose No password.
            (
                Some(if profile.advanced.allow_empty_vault_password {
                    PasswordMode::NoPassword
                } else {
                    PasswordMode::Password
                }),
                None,
            )
        } else {
            match credentials::load(profile.id, credentials::login_password_kind(&profile)) {
                Ok(Some(password)) => (
                    Some(if password.is_empty() {
                        PasswordMode::NoPassword
                    } else {
                        PasswordMode::Password
                    }),
                    None,
                ),
                Ok(None) => (None, None),
                Err(error) => (None, Some(error.to_string())),
            }
        };
        let (has_key_passphrase, key_passphrase_read_error) =
            match credentials::has(profile.id, CredentialKind::KeyPassphrase) {
                Ok(has_key_passphrase) => (has_key_passphrase, None),
                Err(error) => (false, Some(error.to_string())),
            };
        Self {
            sudo: SudoDraft::load(&profile),
            original: profile.clone(),
            tag_input: String::new(),
            profile,
            password: Zeroizing::new(String::new()),
            key_passphrase: Zeroizing::new(String::new()),
            password_mode: saved_password_mode.unwrap_or(PasswordMode::Password),
            saved_password_mode,
            password_read_error,
            has_key_passphrase,
            key_passphrase_read_error,
            show_required: false,
            focus_first_missing: false,
            network_device_forced_session: false,
            first_save: false,
            confirmed_persistence: None,
            draft: false,
            saving: false,
            tags_saving: false,
            tags_saving_requested: None,
            tags_saving_delta: None,
            vault_destination: None,
        }
    }

    fn with_vault_destination(mut self, store: &HostStore) -> Self {
        self.vault_destination = self
            .profile
            .vault_provider()
            .and_then(|provider| crate::storage::VaultDestination::current_for(store, provider));
        self
    }

    /// A host created in this session. The form proposes keeping the session
    /// for SSH hosts; the stored draft (and every profile the store loads or
    /// imports) stays per-call until the user confirms the choice on save.
    fn fresh(profile: HostProfile) -> Self {
        let mut editor = Self::load(profile);
        editor.first_save = true;
        if editor.profile.protocol == Protocol::Ssh {
            editor.profile.auth_persistence = AuthPersistence::Session;
        }
        editor
    }

    fn set_network_device(&mut self, enabled: bool) {
        if self.profile.advanced.network_device == enabled {
            return;
        }
        self.profile.advanced.network_device = enabled;
        if enabled {
            self.network_device_forced_session =
                self.profile.auth_persistence == AuthPersistence::PerCall;
            if self.network_device_forced_session {
                self.profile.auth_persistence = AuthPersistence::Session;
            }
        } else if std::mem::take(&mut self.network_device_forced_session)
            && self.profile.auth_persistence == AuthPersistence::Session
        {
            self.profile.auth_persistence = AuthPersistence::PerCall;
        }
        self.confirmed_persistence = None;
    }

    /// Authentication persistence is the one relaxation of the per-call
    /// guarantee, so it is confirmed before anything is written: once on a
    /// host's first save, and again whenever a saved host's value changes, in
    /// either direction. Returns the stored value (none on a first save) and
    /// the value to confirm.
    fn persistence_change(&self) -> Option<(Option<AuthPersistence>, AuthPersistence)> {
        if !self.profile.supports_retention() {
            return None;
        }
        let to = self.profile.auth_persistence;
        if self.confirmed_persistence == Some(to) {
            return None;
        }
        if self.first_save {
            return Some((None, to));
        }
        let from = self.original.effective_auth_persistence();
        (from != to).then_some((Some(from), to))
    }

    /// Required fields that are still empty, as form label keys in form order.
    fn missing_required_fields(&self) -> Vec<&'static str> {
        let profile = &self.profile;
        let mut missing = Vec::new();
        if profile.alias.trim().is_empty() {
            missing.push("alias");
        }
        if profile.address.trim().is_empty() || profile.port == 0 {
            missing.push("address");
        }
        if profile.username.trim().is_empty() {
            missing.push("username");
        }
        if profile.protocol == Protocol::Ssh
            && profile.ssh_auth == SshAuth::PrivateKey
            && profile.private_key_path.trim().is_empty()
        {
            missing.push("private_key");
        }
        missing
    }

    fn first_missing_field(&self) -> Option<&'static str> {
        self.missing_required_fields().into_iter().next()
    }

    fn connection_changed(&self) -> bool {
        !self.profile.connection_details_equal(&self.original)
    }

    fn has_unsaved_changes(&self) -> bool {
        self.profile != self.original
            || !self.tag_input.trim().is_empty()
            || !self.password.is_empty()
            || !self.key_passphrase.is_empty()
            || self
                .sudo
                .passwords
                .values()
                .any(|password| !password.is_empty())
            || !self.sudo.cleared.is_empty()
            || self.password_mode != self.saved_password_mode.unwrap_or(PasswordMode::Password)
            || self.draft
    }

    /// Whether the editor holds any unsaved draft change outside `profile.tags`.
    fn has_non_tag_unsaved_changes(&self) -> bool {
        let mut without_tag_edit = self.profile.clone();
        without_tag_edit.tags.clone_from(&self.original.tags);
        without_tag_edit != self.original
            || !self.tag_input.trim().is_empty()
            || !self.password.is_empty()
            || !self.key_passphrase.is_empty()
            || self
                .sudo
                .passwords
                .values()
                .any(|password| !password.is_empty())
            || !self.sudo.cleared.is_empty()
            || self.password_mode != self.saved_password_mode.unwrap_or(PasswordMode::Password)
            || self.draft
    }

    fn matches_stored_original(&self, store: &HostStore) -> bool {
        store
            .hosts
            .iter()
            .any(|host| host.matches_ignoring_metadata_completeness(&self.original))
    }

    fn needs_password(&self) -> bool {
        self.profile.protocol == Protocol::Telnet || self.profile.ssh_auth == SshAuth::Password
    }

    /// The host is defined by a password-manager item: the password and
    /// the connection facts go to the item, never to Credential Manager.
    fn is_vault_host(&self) -> bool {
        self.profile.is_vault_host()
    }

    /// What the form says about the password manager behind the host.
    fn vault_texts(&self) -> Option<&'static services::VaultTexts> {
        services::HostGroup::of(&self.profile).texts()
    }

    /// What the vault item should hold after this save.
    fn vault_write(&self) -> HostWrite {
        let profile = &self.profile;
        let original_needs_password = self.original.protocol == Protocol::Telnet
            || self.original.ssh_auth == SshAuth::Password;
        // Key and Agent logins leave the item password alone. Only emit Clear
        // when the user is actively selecting No password (new draft, auth mode
        // switched into password auth, or switching from Password to NoPassword)
        // so editing unrelated metadata never erases a password added in the vault.
        let password = if !self.needs_password() {
            FieldEdit::Keep
        } else {
            match self.password_mode {
                PasswordMode::Password if !self.password.is_empty() => {
                    FieldEdit::Set(self.password.clone())
                }
                PasswordMode::Password => FieldEdit::Keep,
                PasswordMode::NoPassword
                    if self.draft
                        || !original_needs_password
                        || self.saved_password_mode != Some(PasswordMode::NoPassword) =>
                {
                    FieldEdit::Clear
                }
                PasswordMode::NoPassword => FieldEdit::Keep,
            }
        };
        let metadata_incomplete = !self.draft
            && self
                .original
                .vault()
                .is_some_and(crate::model::VaultHostRef::metadata_is_incomplete);
        let new_tags = normalize_tags(profile.tags.iter().chain(std::iter::once(&self.tag_input)));
        // Preserve the remote raw description whenever the user did not edit
        // the description field (for both summary-only and complete mirrors).
        let preserve_existing_description =
            !self.draft && profile.description.trim() == self.original.description.trim();
        let tag_delta =
            metadata_incomplete.then(|| compute_tag_delta(&self.original.tags, &new_tags));
        HostWrite {
            provider: profile.vault_provider().unwrap_or_default(),
            item_id: (!self.draft).then_some(profile.id),
            external_id: (!self.draft)
                .then(|| profile.vault().and_then(|vault| vault.external_id.clone()))
                .flatten(),
            name: profile.alias.trim().to_owned(),
            host_uri: item_uri(profile),
            username: profile.username.trim().to_owned(),
            password,
            description: profile.description.trim().to_owned(),
            tags: new_tags,
            preserve_existing_description,
            tag_delta,
            tags_only: false,
            expected_revision: (!self.draft)
                .then(|| {
                    profile
                        .vault
                        .as_ref()
                        .map(|vault| vault.revision_date.clone())
                })
                .flatten()
                .unwrap_or_default(),
        }
    }

    fn login_user_changed(&self) -> bool {
        self.profile.username.trim() != self.original.username.trim()
    }

    /// True while leaving the password field empty keeps a password already saved for this login.
    fn login_password_saved(&self) -> bool {
        self.password_mode == PasswordMode::Password
            && self.saved_password_mode == Some(PasswordMode::Password)
            && !self.login_user_changed()
    }

    fn should_clear_login_password(&self) -> bool {
        // A key/Agent login must not retain the previous account's password
        // for a later password login or sudo fallback under the new username.
        !self.is_vault_host() && self.login_user_changed() && !self.needs_password()
    }

    fn should_store_password(&self) -> bool {
        if !self.needs_password() || self.is_vault_host() {
            return false;
        }
        match self.password_mode {
            PasswordMode::Password => !self.password.is_empty(),
            PasswordMode::NoPassword => {
                self.saved_password_mode != Some(PasswordMode::NoPassword)
                    || self.login_user_changed()
            }
        }
    }

    fn should_store_key_passphrase(&self) -> bool {
        self.profile.protocol == Protocol::Ssh
            && self.profile.ssh_auth == SshAuth::PrivateKey
            && !self.key_passphrase.is_empty()
    }

    fn password_value_missing(&self) -> bool {
        if self.is_vault_host() {
            // An existing item keeps its password; a new password-authenticated
            // one needs a password (SSH Agent and Private Key do not).
            return self.needs_password()
                && self.draft
                && self.password_mode == PasswordMode::Password
                && self.password.is_empty();
        }
        self.needs_password()
            && self.password_mode == PasswordMode::Password
            && self.password.is_empty()
            && (self.saved_password_mode != Some(PasswordMode::Password)
                || self.login_user_changed())
    }

    fn test_result_is_stale(&self) -> bool {
        self.connection_changed()
            || self.should_store_password()
            || self.should_store_key_passphrase()
            || !crate::model::same_vault_ref(
                self.profile.vault.as_ref(),
                self.original.vault.as_ref(),
            )
            || (self.is_vault_host()
                && self.needs_password()
                && (!self.password.is_empty()
                    || (self.password_mode == PasswordMode::NoPassword)
                        != self.original.advanced.allow_empty_vault_password))
    }

    fn sudo_updates(&self) -> Result<Vec<credentials::CredentialUpdate>, &'static str> {
        let mut updates = Vec::new();
        let current = self
            .profile
            .advanced
            .sudo
            .as_ref()
            .map(|sudo| sudo.credentials.as_slice())
            .unwrap_or(&[]);
        let original = self
            .original
            .advanced
            .sudo
            .as_ref()
            .map(|sudo| sudo.credentials.as_slice())
            .unwrap_or(&[]);
        for credential in current {
            let password = self
                .sudo
                .passwords
                .get(&credential.id)
                .filter(|password| !password.is_empty());
            if let Some(password) = password {
                if crate::sudo::validate_password(password).is_err() {
                    return Err("sudo_invalid_password");
                }
                updates.push((
                    CredentialKind::SudoPassword(credential.id),
                    Some(password.clone()),
                ));
            } else if self.sudo.cleared.contains(&credential.id) {
                updates.push((CredentialKind::SudoPassword(credential.id), None));
            }
        }
        for credential in original {
            if !current.iter().any(|new| new.id == credential.id) {
                updates.push((CredentialKind::SudoPassword(credential.id), None));
            }
        }
        Ok(updates)
    }

    fn sudo_changes(
        &self,
    ) -> Result<
        (
            Option<crate::model::SudoSettings>,
            Vec<credentials::CredentialUpdate>,
        ),
        &'static str,
    > {
        let mut updates = self.sudo_updates()?;
        let mut settings = self.profile.advanced.sudo.clone();
        if let Some(settings) = &mut settings {
            for credential in &mut settings.credentials {
                if self.original.advanced.sudo.as_ref().is_some_and(|old| {
                    old.credentials.iter().any(|old| {
                        old.id == credential.id && old.username.trim() != credential.username.trim()
                    })
                }) {
                    // A call using an older profile snapshot must never read a
                    // newly renamed user's password from the previous account's slot.
                    let old = CredentialKind::SudoPassword(credential.id);
                    credential.id = Uuid::new_v4();
                    if let Some((kind, _)) = updates.iter_mut().find(|(kind, _)| *kind == old) {
                        *kind = CredentialKind::SudoPassword(credential.id);
                    }
                    updates.push((old, None));
                }
            }
        }
        Ok((settings, updates))
    }
}

struct TestOperation {
    receiver: Receiver<connection::probes::Outcome>,
    _worker: Arc<connection::probes::Worker>,
    snapshot: Arc<Vec<HostProfile>>,
}

struct ProbeUpdate {
    target_id: Option<Uuid>,
    snapshot: Arc<Vec<HostProfile>>,
    refreshed: Vec<(
        crate::vault_hosts::ItemKey,
        crate::vault_hosts::HostFacts,
        bool,
    )>,
    verified: Vec<VerifiedHostKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostTestState {
    Testing,
    Succeeded,
    Failed,
}

#[derive(Clone)]
struct FingerprintPrompt {
    host_id: Uuid,
    alias: String,
    expected: Option<String>,
    observed: String,
    expected_algorithm: Option<String>,
    observed_algorithm: Option<String>,
    observed_endpoint: Option<(String, u16)>,
    retry_test: Option<Uuid>,
    retry_not_before: Option<Instant>,
    close_after_choice: bool,
}

struct LegacySshPrompt {
    details: Box<crate::ssh::LegacySshNeeded>,
    retry_test: Uuid,
}

struct ImportCleanupPrompt {
    path: PathBuf,
    imported_count: usize,
}

enum EditorAction {
    Save,
    SaveTags,
    Test,
    CancelCodex,
    BrowsePrivateKey,
    FileTransfer,
    PortForwarding,
    DiscoverFido,
    OpenFidoSetup,
    /// Closes a new host that was never saved.
    DiscardDraft,
    /// Asks to delete the open host.
    Delete,
    /// Drops the unsaved changes to a saved host.
    Revert,
}

/// Where the user asked the form to go next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorSwitch {
    Select(Uuid),
    /// Select the host, then ask to delete it.
    Delete(Uuid),
    /// Select the host, then test it.
    Test(Uuid),
    New(host_list::HostGroup),
}

struct FidoSetupPrompt {
    pin: Zeroizing<String>,
    operation: Option<Receiver<Result<Vec<FidoKeyInfo>, String>>>,
    status: Option<String>,
    identity: Option<FidoKeyInfo>,
}

#[derive(Clone, Copy)]
enum FidoSetupAction {
    CreateRecommended,
    CreateCompatible,
    RecoverResident,
}

type PickerCallback = Box<dyn FnOnce(&mut HostsApp, PathBuf)>;

struct FilePicker {
    result: Receiver<Option<PathBuf>>,
    apply: PickerCallback,
}

/// Result of reconciling completed remote vault deletions into `hosts.json`.
pub(super) enum MirrorCleanup {
    /// Local store updated cleanly (or mirrors were already absent); `retained`
    /// lists aliases skipped because the mirror changed concurrently or gained
    /// a dependent; `cred_failed` lists removed mirrors whose local Credential
    /// Manager deletion failed (persisted for automatic local-only retry).
    Ok {
        retained: Vec<String>,
        cred_failed: Vec<String>,
    },
    /// Loading or saving `hosts.json` failed (error status already shown).
    StorageFailed,
}

pub struct HostsApp {
    temporary: Option<crate::temporary_secrets::SecretsApp>,
    tray: Option<crate::tray::Tray>,
    exiting: bool,
    hidden: bool,
    tray_available: bool,
    host_refresh_pending: bool,
    store: HostStore,
    catalog: Catalog,
    selected: Option<Uuid>,
    editor: Option<HostEditor>,
    status: StatusMessage,
    version: version::VersionPopover,
    activity: activity::ActivityPopover,
    logging_panel: logging::LoggingPanel,
    test_operations: HashMap<Uuid, TestOperation>,
    probe_updates: Vec<ProbeUpdate>,
    probe_save_retries: u32,
    probe_retry_at: Option<Instant>,
    test_states: HashMap<Uuid, HostTestState>,
    testing_all: bool,
    repaint_context: egui::Context,
    fingerprint_prompt: Option<FingerprintPrompt>,
    legacy_ssh_prompt: Option<LegacySshPrompt>,
    delete_prompt: bool,
    /// Pre-confirmation profile + local-secret snapshot for single deletion.
    delete_confirm_snapshot: Option<transfer::ConfirmedLocalDelete>,
    persistence_prompt: Option<PersistencePrompt>,
    import_window_open: bool,
    file_picker: Option<FilePicker>,
    file_transfer: Option<file_transfer::TransferWindow>,
    tunnels: Arc<crate::tunnel::TunnelManager>,
    tunnels_window: tunnels::TunnelsWindow,
    vault_cache_draft: [Option<u32>; 2],
    import_cleanup_prompt: Option<ImportCleanupPrompt>,
    fido_setup_prompt: Option<FidoSetupPrompt>,
    batch_mode: bool,
    batch_selected: HashSet<Uuid>,
    host_filter: HostFilter,
    batch_delete_prompt: bool,
    /// Pre-confirmation vault + local snapshots for batch deletion.
    batch_delete_snapshot: Option<(
        Vec<transfer::ConfirmedLocalDelete>,
        Vec<transfer::ConfirmedLocalDelete>,
    )>,
    batch_export_window_open: bool,
    /// The copy-or-move dialog, while open.
    transfer_prompt: Option<transfer::TransferPrompt>,
    sidebar_width: Option<f32>,
    /// Scroll the host list so the selected row is visible on the next frame.
    scroll_to_selected: bool,
    launch: LaunchOptions,
    callback_written: bool,
    pending_callback: Option<EditorCallback>,
    close_after_startup_error: bool,
    /// The credential-services dialog, while open.
    credential_services: Option<bitwarden::CredentialServices>,
    /// The master-password prompt a tool call or a window task is waiting on.
    unlock_prompt: Option<bitwarden::UnlockPrompt>,
    /// The unlock an SSH call approval asked for along with the call.
    approval_unlock: Option<bitwarden::ApprovalUnlock>,
    /// The vault job the window runs for its hosts (refresh, save, delete).
    vault_job: Option<bitwarden::VaultJob>,
    /// The 1Password card and its refresh job.
    onepassword: onepassword::OnePasswordUi,
    /// The store side of a vault save, written once the item write lands.
    pending_vault_save: Option<SavePlan>,
    /// A completed remote vault save whose local `hosts.json` / Credential
    /// Manager commit failed transiently; retried locally on Save without
    /// issuing a duplicate remote create or edit.
    pending_local_commit: Option<SavePlan>,
    /// The session the window unlocked, paired with its owning Bitwarden profile ID.
    vault_session: Option<(Uuid, codex_hosts_bw::SessionKey)>,
    /// How the vault was last seen (`None` until known), for the toolbar's
    /// status.
    vault_state: Option<bitwarden::VaultState>,
    /// The confirmation shown once the Bitwarden setup finished.
    setup_done: Option<bitwarden::SetupDone>,
    /// Where the form was asked to go while it held unsaved changes; the
    /// unsaved-changes dialog asks before it goes.
    pending_switch: Option<EditorSwitch>,
    /// When the window last checked the idle policy.
    vault_policy_checked: Option<Instant>,
    /// Why the Bitwarden section is empty, once known.
    vault_note: Option<String>,
    /// Folder items that are not served as hosts, from the last refresh.
    vault_problems: Vec<(String, crate::vault_hosts::ItemProblem)>,
    /// Exact Bitwarden destination that produced `vault_problems`.
    vault_problems_dest: Option<crate::storage::VaultDestination>,
    /// Completed remote vault deletions whose local mirror cleanup failed
    /// against `hosts.json`, retried locally without repeating remote deletes.
    pending_mirror_cleanups: Vec<transfer::DeletedVaultItem>,
    /// Live completion slots for Bitwarden Items-tab mirrored host deletions,
    /// owned by `HostsApp` so receipts survive dialog closure, job cancellation,
    /// and `HostStore::load()` failures during manager status refreshes.
    pending_trashed_hosts: Vec<Arc<std::sync::Mutex<Option<transfer::DeletedVaultItem>>>>,
    /// Earliest instant for the next throttled local mirror cleanup retry.
    mirror_cleanup_retry_at: Option<Instant>,
    /// Earliest instant for the next throttled deferred credential cleanup retry.
    credential_cleanup_retry_at: Option<Instant>,
    /// Host-list groups the user folded away.
    collapsed_groups: host_list::GroupFolds,
}

impl HostsApp {
    pub fn new(
        context: &eframe::CreationContext<'_>,
        launch: LaunchOptions,
    ) -> std::io::Result<Self> {
        context.egui_ctx.set_zoom_factor(1.06);
        apply_style(&context.egui_ctx);

        let (mut store, mut startup_error) = match HostStore::load_recovering() {
            Ok(store) => (store, None),
            Err(error) => {
                let error = error.to_string();
                (HostStore::blocked(error.clone()), Some(error))
            }
        };
        theme::apply_theme(&context.egui_ctx, store.theme);
        let catalog = Catalog::for_locale(store.preferred_locale.as_deref());
        configure_fonts(&context.egui_ctx, catalog.locale());
        let mut selected = store.served_hosts().next().map(|host| host.id);
        let mut created_now = None;

        let mut resolved_jump_host: Option<Option<Uuid>> = None;
        let mut startup_callback_error: Option<(&'static str, String)> = None;
        if launch.codex_edit && startup_error.is_none() {
            let alias = launch
                .prefill
                .alias
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| store.next_neutral_alias());
            if let Some(existing) = store.find_alias(&alias) {
                if existing.advanced.codex_hidden {
                    selected = None;
                    let message = format!("The host {alias} is hidden from Codex in its profile.");
                    startup_error = Some(format!("HOST_HIDDEN: {alias}"));
                    startup_callback_error = Some(("HOST_HIDDEN", message));
                } else if launch.observed_fingerprint.is_none() {
                    match resolve_codex_jump_prefill(&store, launch.prefill.jump_alias.as_deref()) {
                        Ok(jump_host) => {
                            resolved_jump_host = jump_host;
                            selected = Some(existing.id);
                        }
                        Err((code, message)) => {
                            selected = None;
                            startup_error = Some(format!("{code}: {message}"));
                            startup_callback_error = Some((code, message));
                        }
                    }
                } else {
                    selected = Some(existing.id);
                }
            } else if launch.observed_fingerprint.is_some() {
                selected = None;
                startup_error = Some(format!("HOST_NOT_FOUND: {alias}"));
            } else {
                match resolve_codex_jump_prefill(&store, launch.prefill.jump_alias.as_deref()) {
                    Ok(jump_host) => {
                        resolved_jump_host = jump_host;
                        let mut draft = HostProfile::new(alias);
                        draft.apply_prefill(&launch.prefill);
                        if let Some(jump_host) = jump_host {
                            draft.jump_host = jump_host;
                        }
                        let id = draft.id;
                        store.hosts.push(draft);
                        match store.save() {
                            Ok(()) => {
                                selected = Some(id);
                                created_now = Some(id);
                            }
                            Err(error) => {
                                store.hosts.retain(|host| host.id != id);
                                selected = None;
                                startup_error = Some(error.to_string());
                            }
                        }
                    }
                    Err((code, message)) => {
                        selected = None;
                        startup_error = Some(format!("{code}: {message}"));
                        startup_callback_error = Some((code, message));
                    }
                }
            }
        }

        let mut editor = selected
            .and_then(|id| store.hosts.iter().find(|host| host.id == id))
            .cloned()
            .map(|profile| {
                let editor = if created_now == Some(profile.id) {
                    HostEditor::fresh(profile)
                } else {
                    HostEditor::load(profile)
                };
                editor.with_vault_destination(&store)
            });
        if launch.codex_edit
            && launch.observed_fingerprint.is_none()
            && let Some(editor) = &mut editor
        {
            editor.profile.apply_prefill(&launch.prefill);
            if let Some(jump_host) = resolved_jump_host {
                editor.profile.jump_host = jump_host;
            }
        }

        let fingerprint_prompt = launch.observed_fingerprint.as_ref().and_then(|observed| {
            editor.as_ref().map(|editor| FingerprintPrompt {
                host_id: editor.profile.id,
                alias: editor.profile.alias.clone(),
                expected: editor.profile.host_fingerprint.clone(),
                observed: observed.clone(),
                expected_algorithm: editor.profile.host_key_algorithm.clone(),
                observed_algorithm: launch.observed_algorithm.clone(),
                observed_endpoint: Some((editor.profile.address.clone(), editor.profile.port)),
                retry_test: None,
                retry_not_before: None,
                close_after_choice: true,
            })
        });
        let status = if let Some(error) = startup_error {
            StatusMessage::new(
                StatusKind::Error,
                catalog.format("storage_error", &[("error", &error)]),
            )
        } else {
            match crate::storage::owner_check() {
                crate::storage::OwnerCheck::Mismatch { owner, .. } => StatusMessage::new(
                    StatusKind::Warning,
                    catalog.format(
                        "store_owner_warning",
                        &[
                            ("owner", &owner),
                            ("command", &crate::storage::owner_repair_hint()),
                        ],
                    ),
                ),
                crate::storage::OwnerCheck::Unavailable(error) => StatusMessage::new(
                    StatusKind::Warning,
                    catalog.format("store_owner_unavailable", &[("error", &error)]),
                ),
                _ if launch.codex_edit => StatusMessage::info(catalog.text("draft_waiting")),
                _ => StatusMessage::info(catalog.text("status_ready")),
            }
        };
        let mut temporary = if launch.codex_edit {
            None
        } else {
            Some(crate::temporary_secrets::SecretsApp::new(
                context.egui_ctx.clone(),
            )?)
        };
        if let Some(temporary) = &mut temporary {
            temporary.visible = launch.show_temporary;
            temporary.set_approval_default(store.temporary_call_approval);
        }
        let tray = if launch.codex_edit {
            None
        } else {
            crate::tray::Tray::new(context.egui_ctx.clone(), catalog.clone()).ok()
        };
        let tray_available = tray.is_some();
        let mut app = Self {
            temporary,
            tray,
            exiting: false,
            hidden: false,
            tray_available,
            host_refresh_pending: false,
            store,
            catalog,
            selected,
            editor,
            status,
            version: if launch.codex_edit {
                version::VersionPopover::default()
            } else {
                version::VersionPopover::watch_executable(&context.egui_ctx)
            },
            activity: activity::ActivityPopover::default(),
            logging_panel: logging::LoggingPanel::default(),
            test_operations: HashMap::new(),
            probe_updates: Vec::new(),
            probe_save_retries: 0,
            probe_retry_at: None,
            test_states: HashMap::new(),
            testing_all: false,
            repaint_context: context.egui_ctx.clone(),
            fingerprint_prompt,
            legacy_ssh_prompt: None,
            delete_prompt: false,
            delete_confirm_snapshot: None,
            persistence_prompt: None,
            import_window_open: false,
            file_picker: None,
            file_transfer: None,
            tunnels: {
                let repaint = context.egui_ctx.clone();
                Arc::new(crate::tunnel::TunnelManager::with_notifier(Arc::new(
                    move || repaint.request_repaint(),
                )))
            },
            tunnels_window: tunnels::TunnelsWindow::default(),
            vault_cache_draft: [None; 2],
            import_cleanup_prompt: None,
            fido_setup_prompt: None,
            batch_mode: false,
            batch_selected: HashSet::new(),
            host_filter: HostFilter::default(),
            batch_delete_prompt: false,
            batch_delete_snapshot: None,
            batch_export_window_open: false,
            transfer_prompt: None,
            sidebar_width: None,
            scroll_to_selected: true,
            launch,
            callback_written: false,
            pending_callback: None,
            close_after_startup_error: false,
            credential_services: None,
            unlock_prompt: None,
            approval_unlock: None,
            vault_job: None,
            onepassword: onepassword::OnePasswordUi::default(),
            pending_vault_save: None,
            pending_local_commit: None,
            vault_session: None,
            vault_state: None,
            setup_done: None,
            pending_switch: None,
            vault_policy_checked: None,
            vault_note: None,
            vault_problems: Vec::new(),
            vault_problems_dest: None,
            pending_mirror_cleanups: Vec::new(),
            pending_trashed_hosts: Vec::new(),
            mirror_cleanup_retry_at: None,
            credential_cleanup_retry_at: None,
            collapsed_groups: host_list::GroupFolds::default(),
        };
        if let Some((code, message)) = startup_callback_error {
            let _ = app.write_error_callback(code, &message);
            app.close_after_startup_error = true;
            app.repaint_context
                .send_viewport_cmd(egui::ViewportCommand::Close);
            return Ok(app);
        }
        app.clear_stale_window_sessions();
        app.retry_pending_credential_cleanups();
        app.refresh_vault_hosts_quietly();
        Ok(app)
    }

    /// Hosts the list can show: vault hosts are hidden while their password
    /// manager is switched off.
    fn visible_host_count(&self) -> usize {
        self.store.served_hosts().count()
    }

    /// Moves the form where the user asked, asking first when that would
    /// drop unsaved changes to the open host.
    fn switch_editor(&mut self, next: EditorSwitch) {
        if self.editor.as_ref().is_some_and(|editor| editor.saving) {
            self.set_status_key("busy");
            return;
        }
        let leaves = match next {
            EditorSwitch::Select(id) | EditorSwitch::Test(id) => self.selected != Some(id),
            // Deleting the open host drops its edits anyway.
            EditorSwitch::Delete(id) => self.selected != Some(id),
            EditorSwitch::New(_) => true,
        };
        if leaves
            && (self.pending_local_commit.is_some()
                || self
                    .editor
                    .as_ref()
                    .is_some_and(HostEditor::has_unsaved_changes))
        {
            self.pending_switch = Some(next);
            return;
        }
        self.apply_switch(next);
    }

    fn apply_switch(&mut self, next: EditorSwitch) {
        match next {
            // The open host keeps its form; reverting is its own button.
            EditorSwitch::Select(id) => {
                if self.selected != Some(id) {
                    self.select(id);
                }
            }
            EditorSwitch::Delete(id) => {
                if self.selected != Some(id) {
                    self.select(id);
                }
                self.open_delete_prompt();
            }
            EditorSwitch::Test(id) => {
                // Right-clicking the open host keeps its form; test it like
                // the editor's own button.
                if self.selected != Some(id) {
                    self.select(id);
                }
                self.start_test();
            }
            EditorSwitch::New(group) => self.new_service_host(group),
        }
    }

    fn select(&mut self, id: Uuid) {
        self.pending_local_commit = None;
        self.selected = Some(id);
        self.editor = self
            .store
            .hosts
            .iter()
            .find(|host| host.id == id)
            .cloned()
            .map(|profile| HostEditor::load(profile).with_vault_destination(&self.store));
        self.set_status_key("status_ready");
    }

    /// Reloads the open non-draft editor when it has no unsaved edits (or, when
    /// `allow_pending_tag_edit` is true, only the pending tag change itself)
    /// and its still-existing stored host changed substantively. Pre-existing
    /// dirty drafts and externally deleted hosts stay untouched so callers
    /// still abort cleanly.
    fn reload_clean_stale_editor(
        &mut self,
        requested_id: Uuid,
        allow_pending_tag_edit: bool,
    ) -> bool {
        let can_reload = self.editor.as_ref().is_some_and(|editor| {
            let dirty = if allow_pending_tag_edit {
                editor.has_non_tag_unsaved_changes()
            } else {
                editor.has_unsaved_changes()
            };
            !editor.draft
                && !editor.saving
                && !editor.tags_saving
                && !dirty
                && editor.profile.id == requested_id
                && !editor.matches_stored_original(&self.store)
        });
        if !can_reload {
            return false;
        }
        let Some(stored) = self
            .store
            .served_hosts()
            .find(|host| host.id == requested_id)
            .cloned()
        else {
            return false;
        };
        self.pending_local_commit = None;
        self.selected = Some(stored.id);
        self.editor = Some(HostEditor::load(stored).with_vault_destination(&self.store));
        true
    }

    /// Applies a targeted update to the latest store. A failed save leaves the
    /// window's store and editor as they were.
    fn mutate_store<T>(
        &mut self,
        update: impl FnOnce(&mut HostStore) -> Result<T, String>,
    ) -> Result<T, String> {
        self.mutate_store_if_changed(|store| update(store).map(|value| (value, true)))
    }

    fn mutate_store_if_changed<T>(
        &mut self,
        update: impl FnOnce(&mut HostStore) -> Result<(T, bool), String>,
    ) -> Result<T, String> {
        let _writer = crate::storage::try_write_lock_bounded(GUI_CRED_LOCK_TIMEOUT)?;
        let mut latest = HostStore::load().map_err(|error| error.to_string())?;
        let (value, changed) = update(&mut latest)?;
        if changed {
            latest.save().map_err(|error| error.to_string())?;
        }
        let refreshed = !self.store.same_revision(&latest);
        if self.store.theme != latest.theme {
            theme::apply_theme(&self.repaint_context, latest.theme);
        }
        self.store = latest;
        self.clear_stale_credential_items();
        if refreshed {
            reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
            self.stop_deleted_tunnels();
        }
        Ok(value)
    }

    /// Same as [`mutate_store_if_changed`], additionally holding a bounded
    /// cross-process `credentials.lock` across store load, save, and optional
    /// post-save credential/session cleanup so credential mutations serialize
    /// strictly with workers in other processes without freezing the GUI.
    fn mutate_store_with_credential_lock_and_after_save<T>(
        &mut self,
        update: impl FnOnce(&mut HostStore) -> Result<(), String>,
        after_save: impl FnOnce(&HostStore) -> T,
    ) -> Result<T, String> {
        let _locks =
            crate::storage::acquire_write_and_credential_lock(Some(GUI_CRED_LOCK_TIMEOUT))?;
        let mut latest = HostStore::load().map_err(|error| error.to_string())?;
        update(&mut latest)?;
        latest.save().map_err(|error| error.to_string())?;
        let outcome = after_save(&latest);
        let refreshed = !self.store.same_revision(&latest);
        if self.store.theme != latest.theme {
            theme::apply_theme(&self.repaint_context, latest.theme);
        }
        self.store = latest;
        self.clear_stale_credential_items();
        if refreshed {
            reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
            self.stop_deleted_tunnels();
        }
        Ok(outcome)
    }

    fn refresh_hosts(&mut self) -> Result<(), String> {
        self.refresh_hosts_inner(false)
    }

    fn refresh_hosts_preserving_editor(&mut self) -> Result<(), String> {
        self.refresh_hosts_inner(true)
    }

    fn refresh_hosts_inner(&mut self, preserve_editor: bool) -> Result<(), String> {
        let fresh = HostStore::load().map_err(|error| error.to_string())?;
        if self.store.same_revision(&fresh) {
            return Ok(());
        }
        self.apply_reloaded_store(fresh, preserve_editor, true);
        Ok(())
    }

    /// Installs a freshly loaded or updated store snapshot (e.g. from transfer
    /// recovery) through the normal editor, dialog, selection, credential-panel,
    /// and tunnel reconciliation path without clobbering an active error status.
    pub(super) fn install_store_snapshot(&mut self, fresh: HostStore) {
        if self.store.same_revision(&fresh) {
            return;
        }
        self.apply_reloaded_store(fresh, false, false);
    }

    fn apply_reloaded_store(
        &mut self,
        fresh: HostStore,
        preserve_editor: bool,
        announce_kept_edits: bool,
    ) {
        let kept_edits = self
            .editor
            .as_ref()
            .is_some_and(HostEditor::has_unsaved_changes);
        let keep_fingerprint_prompt = self.fingerprint_prompt.as_ref().is_some_and(|prompt| {
            let target_unchanged = self
                .store
                .hosts
                .iter()
                .find(|host| host.id == prompt.host_id)
                .is_some_and(|old| {
                    fresh
                        .hosts
                        .iter()
                        .find(|host| host.id == prompt.host_id)
                        .is_some_and(|new| {
                            new.connection_details_equal(old)
                                && new.host_fingerprint == old.host_fingerprint
                        })
                });
            let retry_unchanged = prompt.retry_test.is_none_or(|retry_id| {
                chain_matches_snapshot(retry_id, &self.store.hosts, &fresh.hosts)
            });
            target_unchanged && retry_unchanged
        });
        let changed_test_ids: HashSet<Uuid> = self
            .store
            .hosts
            .iter()
            .filter_map(|old| {
                let unchanged =
                    fresh
                        .hosts
                        .iter()
                        .find(|new| new.id == old.id)
                        .is_some_and(|new| {
                            new.connection_details_equal(old)
                                && new.host_fingerprint == old.host_fingerprint
                        });
                (!unchanged).then_some(old.id)
            })
            .collect();
        if !preserve_editor {
            reconcile_host_editor(&mut self.editor, &mut self.selected, &fresh);
        } else if let Some(editor) = self.editor.as_mut()
            && !editor.draft
            && let Some(stored) = fresh
                .hosts
                .iter()
                .find(|host| host.id == editor.original.id)
            && stored.matches_substantive(&editor.original)
        {
            editor.original.sync_background_verification(stored);
            editor.profile.sync_background_verification(stored);
        }
        if self.store.theme != fresh.theme {
            theme::apply_theme(&self.repaint_context, fresh.theme);
        }
        self.store = fresh;
        self.clear_stale_credential_items();
        self.stop_deleted_tunnels();
        self.invalidate_dependent_tests(&changed_test_ids);
        self.batch_selected
            .retain(|id| self.store.served_hosts().any(|host| host.id == *id));
        if self.testing_all {
            self.test_states
                .retain(|id, _| self.store.served_hosts().any(|host| host.id == *id));
        } else {
            self.test_states.clear();
        }
        if !keep_fingerprint_prompt {
            self.fingerprint_prompt = None;
        }
        self.legacy_ssh_prompt = None;
        self.delete_prompt = false;
        self.delete_confirm_snapshot = None;
        self.persistence_prompt = None;
        self.batch_delete_prompt = false;
        self.batch_delete_snapshot = None;
        // Only worth saying when the form kept edits over the new data.
        if announce_kept_edits && kept_edits {
            self.set_status_key("hosts_refreshed");
        }
    }

    /// Opens the form on a new local host; nothing is stored until Save.
    fn new_host(&mut self) {
        self.pending_local_commit = None;
        let mut editor = HostEditor::fresh(HostProfile::new(String::new()));
        editor.draft = true;
        self.selected = None;
        self.editor = Some(editor);
    }

    /// Opens the form on a new host of a password manager's folder or vault;
    /// the first save creates the item.
    pub(super) fn new_vault_host(&mut self, provider: VaultProvider) {
        if !self.service_ready(services::HostGroup::of_provider(Some(provider))) {
            self.set_status_key(match provider {
                VaultProvider::Bitwarden => "bw_not_configured",
                VaultProvider::OnePassword => "op_not_configured",
            });
            return;
        }
        self.pending_local_commit = None;
        let mut profile = HostProfile::new(String::new());
        profile.ssh_auth = SshAuth::Password;
        profile.vault = Some(VaultHostRef {
            item_id: profile.id,
            item_name: String::new(),
            revision_date: String::new(),
            provider,
            external_id: None,
            metadata_complete: false,
        });
        let mut editor = HostEditor::fresh(profile).with_vault_destination(&self.store);
        editor.draft = true;
        editor.saved_password_mode = None;
        self.selected = None;
        self.editor = Some(editor);
    }

    /// Reloads the open saved host from the store, dropping its edits.
    fn revert_editor(&mut self) {
        self.pending_local_commit = None;
        if let Some(id) = self.selected
            && self.editor.as_ref().is_some_and(|editor| !editor.draft)
        {
            if self.store.served_hosts().any(|host| host.id == id) {
                self.select(id);
            } else {
                self.editor = None;
                reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
                self.set_status_key("status_ready");
            }
        }
    }

    /// Closes an unsaved new host; the store never saw it.
    fn discard_draft(&mut self) {
        if self
            .editor
            .as_ref()
            .is_some_and(|editor| editor.draft && !editor.saving)
        {
            self.pending_local_commit = None;
            self.editor = None;
            self.selected = None;
            self.set_status_key("status_ready");
        }
    }

    fn start_file_picker(
        &mut self,
        pick: impl FnOnce() -> Option<PathBuf> + Send + 'static,
        apply: impl FnOnce(&mut Self, PathBuf) + 'static,
    ) {
        if self.file_picker.is_some() {
            return;
        }
        let (sender, result) = mpsc::channel();
        let context = self.repaint_context.clone();
        std::thread::spawn(move || {
            let _ = sender.send(pick());
            context.request_repaint();
        });
        self.file_picker = Some(FilePicker {
            result,
            apply: Box::new(apply),
        });
    }

    fn poll_file_picker(&mut self) {
        let Some(picker) = &self.file_picker else {
            return;
        };
        let path = match picker.result.try_recv() {
            Ok(path) => path,
            Err(mpsc::TryRecvError::Disconnected) => None,
            Err(mpsc::TryRecvError::Empty) => return,
        };
        if let Some(picker) = self.file_picker.take()
            && let Some(path) = path
        {
            (picker.apply)(self, path);
        }
    }

    fn download_import_template(&mut self) {
        self.start_file_picker(
            || {
                rfd::FileDialog::new()
                    .add_filter("CSV", &["csv"])
                    .set_file_name("codex-hosts-import-template.csv")
                    .save_file()
            },
            Self::write_import_template,
        );
    }

    fn write_import_template(&mut self, path: PathBuf) {
        match write_file_atomically(&path, &import::template_bytes()) {
            Ok(()) => {
                let path = path.display().to_string();
                self.set_status_format("template_saved", &[("path", path.as_str())]);
            }
            Err(error) => {
                self.set_status_format("template_save_failed", &[("error", &error.to_string())]);
            }
        }
    }

    fn import_hosts_from_template(&mut self) {
        self.start_file_picker(
            || {
                rfd::FileDialog::new()
                    .add_filter("CSV", &["csv"])
                    .pick_file()
            },
            |app, path| {
                if app.import_window_open {
                    app.import_template_file(path);
                }
            },
        );
    }

    fn import_template_file(&mut self, path: PathBuf) {
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        let batch = fs::read(&path)
            .map(Zeroizing::new)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                import::parse_template(bytes.as_slice(), &self.store.hosts)
                    .map_err(|error| error.to_string())
            });
        let batch = match batch {
            Ok(batch) => batch,
            Err(error) => {
                self.set_status_format("import_failed", &[("error", error.as_str())]);
                return;
            }
        };
        let mut written_creds: Vec<(HostProfile, CredentialKind, [u8; 32])> = Vec::new();
        let has_credentials = batch
            .hosts
            .iter()
            .any(|item| imported_credential(item).is_some());
        if has_credentials {
            let stage_result: Result<(), String> = (|| {
                let _cred_lock =
                    crate::storage::try_credential_lock_bounded(GUI_CRED_LOCK_TIMEOUT)?;
                for item in &batch.hosts {
                    if let Some((kind, secret)) = imported_credential(item) {
                        let verifier =
                            credentials::cleanup_slot_verifier(item.profile.id, kind, secret)
                                .map_err(|error| {
                                    self.catalog.format(
                                        "credential_error",
                                        &[("error", &error.to_string())],
                                    )
                                })?
                                .unwrap_or([0u8; 32]);
                        credentials::store(item.profile.id, kind, secret).map_err(|error| {
                            self.catalog
                                .format("credential_error", &[("error", &error.to_string())])
                        })?;
                        written_creds.push((item.profile.clone(), kind, verifier));
                    }
                }
                Ok(())
            })();
            if let Err(primary) = stage_result {
                let rollback_err = rollback_import_credentials(&written_creds);
                self.set_status(
                    StatusKind::Error,
                    with_rollback_error(&self.catalog, primary, rollback_err),
                );
                return;
            }
        }
        let first_id = batch.hosts.first().map(|item| item.profile.id);
        let count = batch.hosts.len();
        let contains_sensitive_values = batch.contains_sensitive_values;
        let mut updated = self.store.clone();
        updated
            .hosts
            .extend(batch.hosts.into_iter().map(|item| item.profile));
        if let Err(error) = updated.save() {
            let rollback_err = rollback_import_credentials(&written_creds);
            let primary = self
                .catalog
                .format("storage_error", &[("error", &error.to_string())]);
            self.set_status(
                StatusKind::Error,
                with_rollback_error(&self.catalog, primary, rollback_err),
            );
            return;
        }
        self.store = updated;
        let editor_busy = self.pending_local_commit.is_some()
            || self
                .editor
                .as_ref()
                .is_some_and(|editor| editor.saving || editor.has_unsaved_changes());
        if let Some(id) = first_id
            && !editor_busy
        {
            self.select(id);
            self.scroll_to_selected = true;
        }
        self.import_window_open = false;
        if contains_sensitive_values {
            self.set_status_format(
                "import_succeeded_with_credentials",
                &[("count", &count.to_string())],
            );
            self.import_cleanup_prompt = Some(ImportCleanupPrompt {
                path,
                imported_count: count,
            });
        } else {
            self.set_status_format("import_succeeded", &[("count", &count.to_string())]);
        }
    }

    fn request_batch_export(&mut self) {
        retain_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
        if self.batch_selected.is_empty() {
            self.set_status_key("batch_nothing_selected");
            return;
        }
        self.batch_export_window_open = true;
    }

    fn selected_export_bytes(&self) -> Result<Vec<u8>, String> {
        let selected = self
            .store
            .served_hosts()
            .filter(|host| self.batch_selected.contains(&host.id))
            .cloned()
            .collect::<Vec<_>>();
        import::export_bytes(&selected, &self.store.hosts).map_err(|error| error.to_string())
    }

    fn export_batch_to_directory(&mut self) {
        self.start_file_picker(
            || rfd::FileDialog::new().pick_folder(),
            |app, directory| {
                if app.batch_export_window_open {
                    let result = app.selected_export_bytes().and_then(|bytes| {
                        write_unique_export(&directory, &bytes).map_err(|error| error.to_string())
                    });
                    app.finish_batch_export(result);
                }
            },
        );
    }

    fn export_batch_to_file(&mut self) {
        self.start_file_picker(
            || {
                rfd::FileDialog::new()
                    .add_filter("CSV", &["csv"])
                    .set_file_name("codex-hosts-export.csv")
                    .save_file()
            },
            |app, path| {
                if app.batch_export_window_open {
                    let result = app
                        .selected_export_bytes()
                        .and_then(|bytes| {
                            write_file_atomically(&path, &bytes).map_err(|error| error.to_string())
                        })
                        .map(|()| path);
                    app.finish_batch_export(result);
                }
            },
        );
    }

    fn finish_batch_export(&mut self, result: Result<PathBuf, String>) {
        match result {
            Ok(path) => {
                let path = path.display().to_string();
                self.set_status_format("batch_export_succeeded", &[("path", path.as_str())]);
                self.batch_export_window_open = false;
                self.batch_mode = false;
                self.batch_selected.clear();
            }
            Err(error) => {
                self.set_status_format("batch_export_failed", &[("error", error.as_str())]);
            }
        }
    }

    fn write_callback(&mut self, status: &'static str, alias: Option<&str>) -> Result<(), String> {
        if self.callback_written {
            return Ok(());
        }
        let should_replace = match self.pending_callback.as_ref() {
            None => true,
            Some(pending) => should_replace_callback(pending.status.as_str(), status),
        };
        if should_replace {
            self.pending_callback = Some(EditorCallback::status(status, alias.map(str::to_owned)));
        }
        self.flush_callback()
    }

    fn write_error_callback(&mut self, code: &'static str, message: &str) -> Result<(), String> {
        if self.callback_written {
            return Ok(());
        }
        let should_replace = match self.pending_callback.as_ref() {
            None => true,
            Some(pending) => should_replace_callback(pending.status.as_str(), "error"),
        };
        if should_replace {
            self.pending_callback = Some(EditorCallback::error(code, message));
        }
        self.flush_callback()
    }

    fn flush_callback(&mut self) -> Result<(), String> {
        if self.callback_written {
            return Ok(());
        }
        let Some(callback) = self.pending_callback.clone() else {
            return Ok(());
        };
        let Some(path) = self.launch.result_path.as_deref() else {
            self.callback_written = true;
            self.pending_callback = None;
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(&callback).map_err(|error| error.to_string())?;
        fs::write(path, bytes).map_err(|error| error.to_string())?;
        self.callback_written = true;
        self.pending_callback = None;
        Ok(())
    }

    fn start_fido_setup_operation(&mut self, action: FidoSetupAction) {
        let Some(prompt) = self.fido_setup_prompt.as_mut() else {
            return;
        };
        if prompt.operation.is_some() {
            return;
        }
        let pin = std::mem::take(&mut prompt.pin);
        let recover_existing_message = self.catalog.text("fido_recover_existing").to_owned();
        let recovery_cancelled_message = self.catalog.text("fido_recovery_cancelled").to_owned();
        let enrollment_cancelled_message =
            self.catalog.text("fido_enrollment_cancelled").to_owned();
        let (sender, receiver) = mpsc::channel();
        let repaint_context = self.repaint_context.clone();
        prompt.identity = None;
        prompt.status = Some(self.catalog.text("fido_wait_touch").to_owned());
        prompt.operation = Some(receiver);
        thread::spawn(move || {
            let result = (|| -> Result<Vec<FidoKeyInfo>, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| error.to_string())?;
                let keys = match action {
                    FidoSetupAction::CreateRecommended => {
                        let enrollment = fido::recoverable_enrollment();
                        vec![
                            runtime
                                .block_on(fido::enroll(
                                    enrollment.algorithm,
                                    enrollment.application,
                                    enrollment.user_id,
                                    enrollment.flags,
                                    pin,
                                ))
                                .map_err(|error| {
                                    if matches!(
                                        &error,
                                        fido::FidoError::RecoverableCredentialExists
                                    ) {
                                        recover_existing_message.clone()
                                    } else if matches!(
                                        &error,
                                        fido::FidoError::WindowsEnrollmentCancelled
                                    ) {
                                        enrollment_cancelled_message.clone()
                                    } else {
                                        error.to_string()
                                    }
                                })?,
                        ]
                    }
                    FidoSetupAction::CreateCompatible => {
                        let enrollment = fido::compatible_enrollment();
                        vec![
                            runtime
                                .block_on(fido::enroll(
                                    enrollment.algorithm,
                                    enrollment.application,
                                    enrollment.user_id,
                                    enrollment.flags,
                                    pin,
                                ))
                                .map_err(|error| error.to_string())?,
                        ]
                    }
                    FidoSetupAction::RecoverResident => runtime
                        .block_on(fido::load_resident(pin))
                        .map_err(|error| match error {
                            fido::FidoError::WindowsRecoveryCancelled { prompt } => {
                                recovery_cancelled_message.replace("{step}", &prompt.to_string())
                            }
                            _ => error.to_string(),
                        })?,
                };
                if keys.is_empty() {
                    return Err(
                        "No resident SSH credentials were found on the security key.".to_owned(),
                    );
                }
                keys.iter()
                    .map(fido::save_handle)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| error.to_string())
            })();
            if sender.send(result).is_ok() {
                repaint_context.request_repaint();
            }
        });
    }
}

impl eframe::App for HostsApp {
    // eframe's default clear color is near-black regardless of theme; `App::ui`
    // draws without a panel frame, so the window background must follow the theme.
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn on_exit(&mut self) {
        self.file_transfer = None;
        self.tunnels_window.cancel_start();
        self.tunnels.stop_all();
        self.cancel_vault_work_for_exit();
        self.forget_window_scoped_session();
    }

    fn logic(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
        if self.close_after_startup_error {
            let _ = self.flush_callback();
            context.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        self.poll_file_picker();
        self.poll_file_transfer();
        self.poll_tunnels();
        self.poll_tests();
        self.poll_vault_work();
        if !self.hidden && !self.exiting {
            self.version.poll(context, !self.launch.codex_edit);
        }
        let mut restore = false;
        let mut open_secrets = false;
        if let Some(tray) = &self.tray {
            while let Some(event) = tray.poll() {
                match event {
                    crate::tray::Event::Open => restore = true,
                    crate::tray::Event::Secrets => {
                        restore = true;
                        open_secrets = true;
                    }
                    crate::tray::Event::Exit => {
                        self.exiting = true;
                        self.temporary = None;
                        context.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    crate::tray::Event::Unavailable => {
                        self.tray_available = false;
                        restore = true;
                    }
                }
            }
        }
        let mut requested = false;
        if let Some(temporary) = &mut self.temporary {
            if open_secrets {
                temporary.visible = true;
            }
            requested = temporary.logic(context);
            restore |= requested;
        }
        if restore && !self.exiting {
            self.version.check_local_binary_update(context);
            self.host_refresh_pending = true;
            self.hidden = false;
            if let Some(tray) = &self.tray {
                tray.cancel_trim();
            }
            context.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            context.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            context.send_viewport_cmd(egui::ViewportCommand::Focus);
            // Windows may refuse the focus to a background process; the
            // taskbar button then flashes until the user switches over.
            if requested && !context.input(|input| input.viewport().focused.unwrap_or(false)) {
                context.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Critical,
                ));
            }
        }
        if self.host_refresh_pending && self.tests_idle() && !self.testing_all {
            self.host_refresh_pending = false;
            if let Err(error) = self.refresh_hosts() {
                self.set_status_format("storage_error", &[("error", &error)]);
            }
        }
        if should_hide_to_tray(
            context.input(|i| i.viewport().close_requested()),
            self.launch.codex_edit,
            self.exiting,
            self.hidden,
            restore,
        ) {
            context.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.tray_available {
                self.hidden = true;
                context.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                if let Some(tray) = &self.tray {
                    tray.schedule_trim();
                }
            } else {
                self.set_status_key("tray_unavailable");
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.hidden {
            return;
        }
        self.render(ui);
    }
}

impl HostsApp {
    fn can_save_with_shortcut(&self) -> bool {
        !self.shortcuts_blocked()
            && !self.batch_mode
            && self.file_transfer.is_none()
            && !self.tunnels_window.open
            && !self.testing_all
            && self.editor.as_ref().is_some_and(|editor| {
                !editor.saving && !self.editor_locked_by_vault_job(editor.profile.id)
            })
            && !self.selected.is_some_and(|id| self.host_test_running(id))
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) -> bool {
        if self.shortcuts_blocked() {
            return false;
        }
        // Status popovers track their own open state. egui tracks menus and combos here.
        let popup_open = egui::Popup::is_any_open(ctx);
        if theme::has_unmodified_key(ctx, egui::Key::Escape) {
            if !popup_open {
                self.close_with_escape(ctx);
            }
            return false;
        }
        if self.file_transfer.is_some()
            || self.tunnels_window.open
            || popup_open
            || self.logging_panel.open
            || self.activity.open
            || self.version.open
        {
            return false;
        }
        let command = |key| theme::consume_command_key(ctx, key);
        if self.can_save_with_shortcut() && command(egui::Key::S) {
            return true;
        }
        if self.launch.codex_edit {
            return false;
        }
        if command(egui::Key::F) {
            let search = egui::Id::new(host_list::HOST_SEARCH_INPUT);
            let mut state = egui::TextEdit::load_state(ctx, search).unwrap_or_default();
            state
                .cursor
                .set_char_range(Some(egui::text::CCursorRange::two(
                    egui::text::CCursor::new(0),
                    egui::text::CCursor::new(self.host_filter.search.chars().count()),
                )));
            state.store(ctx, search);
            ctx.memory_mut(|memory| memory.request_focus(search));
        } else if !self.batch_mode {
            if command(egui::Key::N) {
                self.switch_editor(EditorSwitch::New(services::HostGroup::Local));
            } else if !ctx.egui_wants_keyboard_input() {
                for (key, forward) in [(egui::Key::ArrowUp, false), (egui::Key::ArrowDown, true)] {
                    if theme::consume_unmodified_key(ctx, key) {
                        self.select_adjacent_host(forward);
                        break;
                    }
                }
            }
        }
        false
    }

    fn close_with_escape(&mut self, ctx: &egui::Context) {
        if self.logging_panel.open {
            self.logging_panel.open = false;
        } else if self.activity.open {
            self.activity.open = false;
        } else if self.version.open {
            self.version.open = false;
        } else if self
            .file_transfer
            .as_ref()
            .is_some_and(|window| !window.is_running())
        {
            self.file_transfer = None;
        } else if self.tunnels_window.open {
            self.tunnels_window.open = false;
        } else if !self.batch_mode
            && (!self.host_filter.search.is_empty() || !self.host_filter.tags.is_empty())
        {
            let search = egui::Id::new(host_list::HOST_SEARCH_INPUT);
            let search_focused = ctx
                .memory(|memory| memory.has_focus(search) || memory.had_focus_last_frame(search));
            // egui can release the focused widget before the Escape event reaches the app.
            let previous =
                ctx.data(|data| data.get_temp::<egui::Id>(egui::Id::new("hosts_previous_focus")));
            let released =
                previous.is_some_and(|id| ctx.memory(|memory| memory.had_focus_last_frame(id)));
            if !search_focused && (ctx.egui_wants_keyboard_input() || released) {
                return;
            }
            self.host_filter = HostFilter::default();
            ctx.memory_mut(|memory| memory.surrender_focus(search));
        } else {
            return;
        }
        theme::consume_unmodified_key(ctx, egui::Key::Escape);
    }

    /// Full window layout; separate from `App::ui` so headless tests can drive it.
    fn render(&mut self, ui: &mut egui::Ui) {
        let context = ui.ctx().clone();
        let save_from_keyboard = self.handle_shortcuts(&context);
        let panel_fill = ui.visuals().panel_fill;
        egui::Panel::top("toolbar")
            .frame(
                egui::Frame::new()
                    .fill(panel_fill)
                    .inner_margin(egui::Margin::symmetric(8, 8)),
            )
            .show(ui, |ui| self.toolbar(ui, &context));
        if self.batch_mode {
            egui::Panel::top("selection_bar")
                .frame(egui::Frame::new().fill(panel_fill))
                .show_separator_line(false)
                .show(ui, |ui| self.selection_bar(ui));
        }
        egui::Panel::bottom("status_bar")
            .exact_size(
                theme::control_height(ui).max(ui.text_style_height(&egui::TextStyle::Body)) + 10.0,
            )
            .frame(egui::Frame::new().fill(panel_fill))
            .show(ui, |ui| self.status_bar(ui));
        self.handle_local_restart(&context);
        let window_width = ui.available_width();
        let sidebar_max = (window_width * 0.36).clamp(240.0, 440.0);
        let sidebar_width = self
            .sidebar_width
            .unwrap_or((64.0 + window_width * 0.24).clamp(254.0, 384.0))
            .clamp(240.0, sidebar_max);
        let list_response = egui::Panel::left("host_list")
            // Rows run edge to edge; the list inset is applied per row so the selection bar
            // can sit flush against the window edge.
            .frame(egui::Frame::new().fill(panel_fill))
            .resizable(true)
            .default_size(sidebar_width)
            // Until the user drags the divider the list follows the window width; a
            // dragged width is kept but never allowed past a third of the window.
            .size_range(if self.sidebar_width.is_some() {
                240.0..=sidebar_max
            } else {
                sidebar_width..=sidebar_width
            })
            .show(ui, |ui| self.host_list(ui));
        let shown_width = list_response.response.rect.width();
        if self
            .sidebar_width
            .is_some_and(|width| (width - shown_width).abs() > 0.5)
        {
            self.sidebar_width = Some(shown_width);
        }
        if self.sidebar_width.is_none()
            && ui
                .ctx()
                .read_response(egui::Id::new("host_list").with("__resize"))
                .is_some_and(|response| response.dragged())
        {
            self.sidebar_width = Some(shown_width);
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(panel_fill))
            .show(ui, |ui| self.editor_panel(ui, &context));
        // Let the form apply any text edits delivered in the same input frame.
        if save_from_keyboard && self.can_save_with_shortcut() {
            self.save(&context);
        }
        self.show_file_transfer(&context);
        self.show_tunnels(&context);
        self.show_dialogs(&context);
        self.toasts(&context);
        if let Some(temporary) = &mut self.temporary {
            temporary.set_suppress_toasts(
                self.activity.open || self.version.open || self.logging_panel.open,
            );
            temporary.show(&context, &self.catalog);
            if let Some(on) = temporary.take_approval_default_change()
                && let Err(error) = self.mutate_store(|store| {
                    store.temporary_call_approval = on;
                    Ok(())
                })
            {
                self.set_status_format("storage_error", &[("error", &error)]);
            }
        }
        let focus = context.memory(|memory| memory.focused());
        if let Some(focus) = focus {
            context.data_mut(|data| data.insert_temp(egui::Id::new("hosts_previous_focus"), focus));
        } else {
            context.data_mut(|data| data.remove::<egui::Id>(egui::Id::new("hosts_previous_focus")));
        }
    }
}

impl Drop for HostsApp {
    fn drop(&mut self) {
        if self.launch.codex_edit && !self.callback_written {
            if self.pending_callback.is_some() {
                let _ = self.flush_callback();
            } else {
                let alias = self
                    .editor
                    .as_ref()
                    .map(|editor| editor.profile.alias.clone());
                let _ = self.write_callback("cancelled", alias.as_deref());
            }
        }
    }
}

fn reconcile_host_editor(
    editor: &mut Option<HostEditor>,
    selected: &mut Option<Uuid>,
    store: &HostStore,
) {
    let current = selected.and_then(|id| store.served_hosts().find(|host| host.id == id));
    // Preserve dirty and in-flight editors even if their stored host was
    // removed externally; clean editors still fall back to the next host.
    if editor
        .as_ref()
        .is_some_and(|editor| editor.saving || editor.tags_saving || editor.has_unsaved_changes())
    {
        return;
    }
    let host = current.or_else(|| store.served_hosts().next());
    *selected = host.map(|host| host.id);
    *editor = host
        .cloned()
        .map(|profile| HostEditor::load(profile).with_vault_destination(store));
}

fn should_hide_to_tray(
    close_requested: bool,
    codex_edit: bool,
    exiting: bool,
    hidden: bool,
    restoring: bool,
) -> bool {
    close_requested && !codex_edit && !exiting && !hidden && !restoring
}

fn should_replace_callback(existing: &str, new: &str) -> bool {
    fn priority(status: &str) -> u8 {
        match status {
            "trusted" => 2,
            "saved" | "error" => 1,
            _ => 0,
        }
    }

    priority(new) > priority(existing) || new == existing
}

fn rollback_import_credentials(
    written: &[(HostProfile, CredentialKind, [u8; 32])],
) -> Option<String> {
    if written.is_empty() {
        return None;
    }
    let mut deferred: Vec<(Uuid, String, crate::storage::PendingCredentialSlot)> = Vec::new();
    let mut failed_aliases = Vec::new();
    match crate::storage::try_credential_lock_bounded(GUI_CRED_LOCK_TIMEOUT) {
        Ok(_cred_lock) => {
            for (host, kind, verifier) in written {
                if credentials::delete(host.id, *kind).is_err() {
                    failed_aliases.push(host.alias.clone());
                    if let Some(slot_kind) = credentials::kind_to_slot(*kind) {
                        deferred.push((
                            host.id,
                            host.alias.clone(),
                            crate::storage::PendingCredentialSlot {
                                kind: slot_kind,
                                secret_hash: *verifier,
                            },
                        ));
                    }
                }
            }
        }
        Err(_) => {
            for (host, kind, verifier) in written {
                failed_aliases.push(host.alias.clone());
                if let Some(slot_kind) = credentials::kind_to_slot(*kind) {
                    deferred.push((
                        host.id,
                        host.alias.clone(),
                        crate::storage::PendingCredentialSlot {
                            kind: slot_kind,
                            secret_hash: *verifier,
                        },
                    ));
                }
            }
        }
    }
    // Persist deferred cleanup intents off the GUI thread so write/storage
    // contention never blocks rendering; `queue_deferred_rollback_cleanups`
    // notifies the GUI on success or retains intents in memory on failure.
    if !deferred.is_empty() {
        std::thread::spawn(move || {
            for (host_id, alias, slot) in deferred {
                let _ = transfer::queue_deferred_rollback_cleanups(host_id, &alias, vec![slot]);
            }
        });
    }
    (!failed_aliases.is_empty()).then(|| failed_aliases.join(", "))
}

fn restore_credential_snapshots(
    snapshots: &[(Uuid, credentials::CredentialSnapshot)],
) -> Result<(), String> {
    let mut errors = Vec::new();
    for (id, snapshot) in snapshots {
        if let Err(error) = credentials::restore(*id, snapshot) {
            errors.push(format!("{id}: {error}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

fn push_batch_failure(
    failed: &mut Vec<(Uuid, String, String)>,
    id: Uuid,
    alias: String,
    reason: String,
) {
    if !failed.iter().any(|(existing, _, _)| *existing == id) {
        failed.push((id, alias, reason));
    }
}

fn with_rollback_error(catalog: &Catalog, primary: String, rollback: Option<String>) -> String {
    match rollback {
        Some(rollback) => catalog.format(
            "error_with_rollback_failed",
            &[("primary", &primary), ("rollback", &rollback)],
        ),
        None => primary,
    }
}

fn imported_credential(item: &import::ImportedHost) -> Option<(CredentialKind, &str)> {
    match (item.profile.protocol, item.profile.ssh_auth) {
        (Protocol::Telnet, _) | (Protocol::Ssh, SshAuth::Password) => (!item.password.is_empty())
            .then_some((
                credentials::login_password_kind(&item.profile),
                item.password.as_str(),
            )),
        (Protocol::Ssh, SshAuth::PrivateKey) => (!item.key_passphrase.is_empty())
            .then_some((CredentialKind::KeyPassphrase, item.key_passphrase.as_str())),
        (Protocol::Ssh, SshAuth::SshAgent) => None,
    }
}

fn export_file_name(index: u32) -> String {
    if index == 0 {
        "codex-hosts-export.csv".to_owned()
    } else {
        format!("codex-hosts-export-{index}.csv")
    }
}

fn write_file_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".codex-hosts-export-{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_unique_export(directory: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    for index in 0..=u32::MAX {
        let path = directory.join(export_file_name(index));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(error);
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no available export file name",
    ))
}

fn batch_has_external_dependents(hosts: &[HostProfile], selected: &HashSet<Uuid>) -> bool {
    hosts.iter().any(|host| {
        !selected.contains(&host.id)
            && host
                .jump_host
                .is_some_and(|jump_id| selected.contains(&jump_id))
    })
}

/// Whether `dependent` transitively jumps through `ancestor` in `jump_map`.
pub(super) fn depends_on(
    mut current: Uuid,
    ancestor: Uuid,
    jump_map: &HashMap<Uuid, Uuid>,
) -> bool {
    for _ in 0..jump_map.len() {
        let Some(&next) = jump_map.get(&current) else {
            return false;
        };
        if next == ancestor {
            return true;
        }
        current = next;
    }
    false
}

/// Orders batch-deleted vault hosts leaves-first across the full selected
/// `jump_map` (including local intermediaries) so dependents are always deleted
/// before their jump hosts; if a dependent fails to delete, its jump host is
/// preserved instead of leaving a broken SSH chain.
fn topological_delete_order(
    mut hosts: Vec<HostProfile>,
    jump_map: &HashMap<Uuid, Uuid>,
) -> Vec<HostProfile> {
    let mut ordered = Vec::with_capacity(hosts.len());
    while !hosts.is_empty() {
        let pos = hosts
            .iter()
            .position(|candidate| {
                !hosts.iter().any(|other| {
                    other.id != candidate.id && depends_on(other.id, candidate.id, jump_map)
                })
            })
            .unwrap_or(0);
        ordered.push(hosts.remove(pos));
    }
    ordered
}

#[cfg(test)]
fn batch_all_selected(hosts: &[HostProfile], selected: &HashSet<Uuid>) -> bool {
    !hosts.is_empty() && hosts.iter().all(|host| selected.contains(&host.id))
}

fn retain_visible_selection(store: &HostStore, filter: &HostFilter, selected: &mut HashSet<Uuid>) {
    let visible = store
        .served_hosts()
        .filter(|host| filter.matches(host))
        .map(|host| host.id)
        .collect::<HashSet<_>>();
    selected.retain(|id| visible.contains(id));
}

fn toggle_visible_selection(store: &HostStore, filter: &HostFilter, selected: &mut HashSet<Uuid>) {
    let visible = store
        .served_hosts()
        .filter(|host| filter.matches(host))
        .map(|host| host.id)
        .collect::<HashSet<_>>();
    if !visible.is_empty() && visible.iter().all(|id| selected.contains(id)) {
        selected.clear();
    } else {
        *selected = visible;
    }
}

/// `YYYY-MM-DD HH:MM UTC` for a Unix timestamp; the store keeps UTC seconds and
/// the value only needs to be recognisable, so no time-zone crate is pulled in.
pub(super) fn format_unix_utc(stamp: u64) -> String {
    let days = stamp / 86_400;
    let seconds = stamp % 86_400;
    // Civil-from-days (Howard Hinnant), valid for any date after 1970.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3600,
        (seconds % 3600) / 60
    )
}
