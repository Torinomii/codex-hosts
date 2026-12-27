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
use serde::Serialize;
use uuid::Uuid;
use zeroize::Zeroizing;

mod activity;
mod bitwarden;
mod dialogs;
mod file_transfer;
mod host_form;
mod host_list;
mod jobs;
mod logging;
mod onepassword;
#[cfg(test)]
mod probe_tests;
mod services;
mod status;
pub(crate) mod theme;
mod toolbar;
mod transfer;
mod tunnels;
mod vault_cache;
mod vaults;
mod version;

pub(crate) use theme::{configure_fonts, forget_password_history};

use crate::vault_hosts::HostWrite;
use bitwarden::VaultTask;
use codex_hosts_bw::FieldEdit;
use status::{StatusKind, StatusMessage};
use theme::apply_style;

use crate::connection;
use crate::credentials::{self, CredentialKind};
use crate::fido::{self, FidoKeyInfo};
use crate::i18n::Catalog;
use crate::import;
use crate::model::{
    AuthPersistence, HostFilter, HostProfile, Prefill, Protocol, SshAuth, VaultHostRef,
    VaultProvider, normalize_tags,
};
use crate::ssh::{RemoteFailure, TOTAL_TIMEOUT_CODE, VerifiedHostKey};
use crate::storage::HostStore;

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub codex_edit: bool,
    pub show_temporary: bool,
    pub prefill: Prefill,
    pub result_path: Option<PathBuf>,
    pub observed_fingerprint: Option<String>,
    pub observed_algorithm: Option<String>,
}

#[derive(Clone)]
struct PendingCallback {
    status: &'static str,
    alias: Option<String>,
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
}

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

/// The item write that changes only the tags of a vault host, built from
/// the stored mirror so nothing else in the form leaks into it.
fn tags_write(stored: &HostProfile, tags: &[String]) -> HostWrite {
    HostWrite {
        provider: stored.vault_provider().unwrap_or_default(),
        item_id: Some(stored.id),
        external_id: stored.vault().and_then(|vault| vault.external_id.clone()),
        name: stored.alias.clone(),
        host_uri: item_uri(stored),
        username: stored.username.clone(),
        password: FieldEdit::Keep,
        description: stored.description.clone(),
        tags: normalize_tags(tags),
        expected_revision: stored
            .vault
            .as_ref()
            .map(|vault| vault.revision_date.clone())
            .unwrap_or_default(),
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
            // The item holds the password; the form only offers to replace it.
            (Some(PasswordMode::Password), None)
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
        }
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

    fn matches_stored_original(&self, store: &HostStore) -> bool {
        store.hosts.iter().any(|host| host == &self.original)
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
        // Key and Agent logins leave the item password alone.
        let password = if !self.needs_password() {
            FieldEdit::Keep
        } else {
            match self.password_mode {
                PasswordMode::Password if !self.password.is_empty() => {
                    FieldEdit::Set(self.password.clone())
                }
                PasswordMode::Password => FieldEdit::Keep,
                PasswordMode::NoPassword => FieldEdit::Clear,
            }
        };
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
            tags: normalize_tags(profile.tags.iter().chain(std::iter::once(&self.tag_input))),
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
            // An existing item keeps its password; a new one needs one.
            return self.draft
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
            || self.profile.vault != self.original.vault
            || (self.is_vault_host() && !self.password.is_empty())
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
    snapshot: Arc<Vec<HostProfile>>,
    refreshed: Vec<(crate::vault_hosts::ItemKey, crate::vault_hosts::HostFacts)>,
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
    batch_export_window_open: bool,
    /// The copy-or-move dialog, while open.
    transfer_prompt: Option<transfer::TransferPrompt>,
    sidebar_width: Option<f32>,
    /// Scroll the host list so the selected row is visible on the next frame.
    scroll_to_selected: bool,
    launch: LaunchOptions,
    callback_written: bool,
    pending_callback: Option<PendingCallback>,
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
    /// The session the window unlocked, reused by its own vault jobs.
    vault_session: Option<codex_hosts_bw::SessionKey>,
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

        if launch.codex_edit && startup_error.is_none() {
            let alias = launch
                .prefill
                .alias
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| store.next_neutral_alias());
            if let Some(existing) = store.find_alias(&alias) {
                selected = Some(existing.id);
            } else if launch.observed_fingerprint.is_some() {
                selected = None;
                startup_error = Some(format!("HOST_NOT_FOUND: {alias}"));
            } else {
                let mut draft = HostProfile::new(alias);
                draft.apply_prefill(&launch.prefill);
                if let Some(jump_alias) = launch.prefill.jump_alias.as_deref() {
                    draft.jump_host = store.find_alias(jump_alias).map(|host| host.id);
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
        }

        let mut editor = selected
            .and_then(|id| store.hosts.iter().find(|host| host.id == id))
            .cloned()
            .map(|profile| {
                if created_now == Some(profile.id) {
                    HostEditor::fresh(profile)
                } else {
                    HostEditor::load(profile)
                }
            });
        if launch.codex_edit
            && launch.observed_fingerprint.is_none()
            && let Some(editor) = &mut editor
        {
            editor.profile.apply_prefill(&launch.prefill);
            if let Some(jump_alias) = launch.prefill.jump_alias.as_deref() {
                editor.profile.jump_host = store.find_alias(jump_alias).map(|host| host.id);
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
            batch_export_window_open: false,
            transfer_prompt: None,
            sidebar_width: None,
            scroll_to_selected: true,
            launch,
            callback_written: false,
            pending_callback: None,
            credential_services: None,
            unlock_prompt: None,
            approval_unlock: None,
            vault_job: None,
            onepassword: onepassword::OnePasswordUi::default(),
            pending_vault_save: None,
            vault_session: None,
            vault_state: None,
            setup_done: None,
            pending_switch: None,
            vault_policy_checked: None,
            vault_note: None,
            vault_problems: Vec::new(),
            collapsed_groups: host_list::GroupFolds::default(),
        };
        app.clear_stale_window_sessions();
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
            && self
                .editor
                .as_ref()
                .is_some_and(HostEditor::has_unsaved_changes)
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
                self.delete_prompt = true;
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
        self.selected = Some(id);
        self.editor = self
            .store
            .hosts
            .iter()
            .find(|host| host.id == id)
            .cloned()
            .map(HostEditor::load);
        self.set_status_key("status_ready");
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
        let _writer = crate::storage::write_lock();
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
        if refreshed {
            reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
            self.stop_deleted_tunnels();
        }
        Ok(value)
    }

    fn refresh_hosts(&mut self) -> Result<(), String> {
        let fresh = HostStore::load().map_err(|error| error.to_string())?;
        if self.store.same_revision(&fresh) {
            return Ok(());
        }
        let kept_edits = self
            .editor
            .as_ref()
            .is_some_and(HostEditor::has_unsaved_changes);
        reconcile_host_editor(&mut self.editor, &mut self.selected, &fresh);
        if self.store.theme != fresh.theme {
            theme::apply_theme(&self.repaint_context, fresh.theme);
        }
        self.store = fresh;
        self.stop_deleted_tunnels();
        self.batch_selected
            .retain(|id| self.store.served_hosts().any(|host| host.id == *id));
        self.test_states.clear();
        self.fingerprint_prompt = None;
        self.legacy_ssh_prompt = None;
        self.delete_prompt = false;
        self.persistence_prompt = None;
        self.batch_delete_prompt = false;
        // Only worth saying when the form kept edits over the new data.
        if kept_edits {
            self.set_status_key("hosts_refreshed");
        }
        Ok(())
    }

    /// Opens the form on a new local host; nothing is stored until Save.
    fn new_host(&mut self) {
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
        let mut profile = HostProfile::new(String::new());
        profile.ssh_auth = SshAuth::Password;
        profile.vault = Some(VaultHostRef {
            item_id: profile.id,
            item_name: String::new(),
            revision_date: String::new(),
            provider,
            external_id: None,
        });
        let mut editor = HostEditor::fresh(profile);
        editor.draft = true;
        editor.saved_password_mode = None;
        self.selected = None;
        self.editor = Some(editor);
    }

    /// Reloads the open saved host from the store, dropping its edits.
    fn revert_editor(&mut self) {
        if let Some(id) = self.selected
            && self.editor.as_ref().is_some_and(|editor| !editor.draft)
        {
            self.select(id);
        }
    }

    /// Closes an unsaved new host; the store never saw it.
    fn discard_draft(&mut self) {
        if self
            .editor
            .as_ref()
            .is_some_and(|editor| editor.draft && !editor.saving)
        {
            self.editor = None;
            self.selected = None;
            self.set_status_key("status_ready");
        }
    }

    /// Validates the form and works out what a save writes, without writing.
    fn plan_editor_save(&mut self) -> Result<SavePlan, String> {
        self.refresh_hosts()?;
        if self
            .editor
            .as_ref()
            .is_some_and(|editor| !editor.draft && !editor.matches_stored_original(&self.store))
        {
            return Err(self.catalog.text("host_changed").to_owned());
        }
        let saving = Self::vault_key(self.editor_group(), |texts| texts.saving);
        let editor = self.editor.as_mut().ok_or_else(|| "NO_EDITOR".to_owned())?;
        if editor.saving {
            return Err(self.catalog.text(saving).to_owned());
        }
        let missing = editor.missing_required_fields();
        if !missing.is_empty() {
            editor.show_required = true;
            editor.focus_first_missing = true;
            return Err(self.catalog.format(
                "validation_required_count",
                &[("count", &missing.len().to_string())],
            ));
        }
        editor.show_required = false;
        let editor = self.editor.as_ref().ok_or_else(|| "NO_EDITOR".to_owned())?;
        if let Some(issue) = editor.profile.validation_issue() {
            return Err(self.catalog.text(issue.translation_key()).to_owned());
        }
        if self.store.hosts.iter().any(|host| {
            host.id != editor.profile.id
                && host.alias.eq_ignore_ascii_case(editor.profile.alias.trim())
        }) {
            return Err(self.catalog.text("validation_alias").to_owned());
        }

        if editor.password_value_missing() {
            if let Some(error) = editor.password_read_error.as_deref() {
                return Err(self.catalog.format("credential_error", &[("error", error)]));
            }
            return Err(self.catalog.text("password_required").to_owned());
        }

        let invalidate_test_state = editor.test_result_is_stale();
        let store_password = editor.should_store_password();
        let store_key_passphrase = editor.should_store_key_passphrase();
        let clear_login_password = editor.should_clear_login_password();
        let mut profile = editor.profile.clone();
        let old_password_kind = credentials::login_password_kind(&editor.original);
        // Never reuse a host-wide slot for a new login identity, even when
        // switching to key/Agent auth without saving a password yet.
        if !editor.is_vault_host()
            && (editor.login_user_changed()
                || (store_password && profile.login_password_id.is_none()))
        {
            profile.login_password_id = Some(Uuid::new_v4());
        }
        let password_kind = credentials::login_password_kind(&profile);
        let credential_update = if store_password {
            Some((
                password_kind,
                match editor.password_mode {
                    PasswordMode::Password => editor.password.clone(),
                    PasswordMode::NoPassword => Zeroizing::new(String::new()),
                },
            ))
        } else if store_key_passphrase {
            Some((CredentialKind::KeyPassphrase, editor.key_passphrase.clone()))
        } else {
            None
        };
        let (sudo_settings, mut sudo_updates) = editor
            .sudo_changes()
            .map_err(|key| self.catalog.text(key).to_owned())?;
        if clear_login_password || (!editor.is_vault_host() && password_kind != old_password_kind) {
            sudo_updates.push((old_password_kind, None));
        }
        profile.advanced.sudo = sudo_settings;
        profile.tags = normalize_tags(
            profile
                .tags
                .iter()
                .chain(std::iter::once(&editor.tag_input)),
        );
        profile.alias = profile.alias.trim().to_owned();
        profile.address = profile.address.trim().to_owned();
        profile.username = profile.username.trim().to_owned();
        profile.private_key_path = profile.private_key_path.trim().to_owned();
        profile.agent_key_fingerprint = profile.agent_key_fingerprint.trim().to_owned();
        if let Some(sudo) = &mut profile.advanced.sudo {
            for credential in &mut sudo.credentials {
                credential.username = credential.username.trim().to_owned();
            }
            if profile.protocol == Protocol::Telnet {
                sudo.enabled = false;
            }
            if *sudo == crate::model::SudoSettings::default() {
                profile.advanced.sudo = None;
            }
        }
        if let Some(su) = &mut profile.advanced.su {
            if profile.protocol == Protocol::Telnet {
                su.enabled = false;
            }
            if *su == crate::model::SuSettings::default() {
                profile.advanced.su = None;
            }
        }
        if invalidate_test_state {
            profile.verified = false;
        }
        if profile.protocol == Protocol::Telnet {
            profile.auth_persistence = profile.effective_auth_persistence();
            profile.jump_host = None;
            profile.host_fingerprint = None;
            profile.host_key_algorithm = None;
            profile.host_key_first_seen_unix = None;
            profile.host_key_last_verified_unix = None;
        }
        Ok(SavePlan {
            original: editor.original.clone(),
            id: editor.profile.id,
            profile,
            credential_update,
            sudo_updates,
            store_password,
            store_key_passphrase,
            clear_login_password,
            invalidate_test_state,
            is_new: editor.draft,
            then_test: false,
            then_test_all: false,
        })
    }

    /// Saves the form. A vault-backed host is written to its Bitwarden item
    /// first, on a worker; `Ok(false)` means that write is still running and
    /// the store is updated when it finishes.
    fn persist_editor(&mut self) -> Result<bool, String> {
        let plan = self.plan_editor_save()?;
        let vault_host = self.editor.as_ref().is_some_and(HostEditor::is_vault_host);
        if vault_host {
            if self.vault_job_running() {
                return Err(self.catalog.text("busy").to_owned());
            }
            let editor = self.editor.as_mut().ok_or_else(|| "NO_EDITOR".to_owned())?;
            editor.saving = true;
            let write = editor.vault_write();
            self.pending_vault_save = Some(plan);
            self.start_vault_task(VaultTask::Save(write));
            return Ok(false);
        }
        self.commit_editor_save(plan)?;
        Ok(true)
    }

    /// Writes the planned save into the store and Credential Manager.
    fn commit_editor_save(&mut self, plan: SavePlan) -> Result<(), String> {
        let SavePlan {
            id,
            original,
            mut profile,
            credential_update,
            mut sudo_updates,
            store_password,
            store_key_passphrase,
            clear_login_password,
            invalidate_test_state,
            is_new,
            then_test: _,
            then_test_all: _,
        } = plan;
        let vault_save = profile.is_vault_host();
        let _writer = crate::storage::write_lock();
        let baseline = if vault_save {
            HostStore::load().map_err(|error| error.to_string())?
        } else {
            self.store.clone()
        };
        let mut updated_store = baseline.clone();
        if vault_save
            && updated_store.hosts.iter().any(|host| {
                host.id != id
                    && host.id != profile.id
                    && host.alias.eq_ignore_ascii_case(&profile.alias)
            })
        {
            return Err(self.catalog.text("validation_alias").to_owned());
        }
        if is_new {
            if updated_store.hosts.iter().any(|host| host.id == profile.id) {
                return Err(self.catalog.text("host_changed").to_owned());
            }
            updated_store.hosts.push(profile.clone());
        } else {
            let stored = updated_store
                .hosts
                .iter_mut()
                .find(|host| host.id == id)
                .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?;
            // Port-forward presets are edited from the Port forwarding window,
            // not the Host Editor, so keep whatever presets are currently saved.
            profile.advanced.port_forwards = stored.advanced.port_forwards.clone();
            if vault_save {
                if original.host_fingerprint != stored.host_fingerprint {
                    return Err(self.catalog.text("host_changed").to_owned());
                }
                let mut latest_original = original;
                copy_host_verification(stored, &mut latest_original);
                latest_original.advanced.port_forwards = stored.advanced.port_forwards.clone();
                if &latest_original != stored {
                    return Err(self.catalog.text("host_changed").to_owned());
                }
                if !invalidate_test_state {
                    copy_host_verification(stored, &mut profile);
                }
            }
            stored.clone_from(&profile);
        }
        let draft_id = id;
        let id = profile.id;

        if !sudo_updates.is_empty() {
            if let Some((kind, secret)) = &credential_update {
                sudo_updates.push((*kind, Some(secret.clone())));
            }
            credentials::save_transaction(id, &sudo_updates, || {
                updated_store.save().map_err(|error| error.to_string())
            })
            .map_err(|error| {
                self.catalog
                    .format("credential_error", &[("error", &error)])
            })?;
        } else if let Some((kind, secret)) = credential_update.as_ref() {
            match credentials::snapshot_kind(id, *kind) {
                Ok(snapshot) => {
                    if let Err(error) = credentials::store(id, *kind, secret.as_str()) {
                        return Err(self
                            .catalog
                            .format("credential_error", &[("error", &error.to_string())]));
                    }
                    if let Err(error) = updated_store.save() {
                        let rollback = credentials::restore_kind(id, *kind, snapshot.as_ref())
                            .err()
                            .map(|error| error.to_string());
                        let primary = self
                            .catalog
                            .format("storage_error", &[("error", &error.to_string())]);
                        return Err(with_rollback_error(primary, rollback));
                    }
                }
                Err(_) => {
                    if let Err(error) = updated_store.save() {
                        return Err(self
                            .catalog
                            .format("storage_error", &[("error", &error.to_string())]));
                    }
                    if let Err(error) = credentials::store(id, *kind, secret.as_str()) {
                        let rollback = baseline
                            .save_recovery_baseline_after(&updated_store)
                            .err()
                            .map(|error| format!("host metadata: {error}"));
                        let primary = self
                            .catalog
                            .format("credential_error", &[("error", &error.to_string())]);
                        return Err(with_rollback_error(primary, rollback));
                    }
                }
            }
        } else if let Err(error) = updated_store.save() {
            return Err(self
                .catalog
                .format("storage_error", &[("error", &error.to_string())]));
        }

        self.store = updated_store;
        self.stop_deleted_tunnels();
        if invalidate_test_state {
            self.test_states.remove(&id);
            crate::ssh::invalidate_profile(id);
        }
        let Some(editor) = self
            .editor
            .as_mut()
            .filter(|editor| editor.profile.id == draft_id && (!vault_save || editor.saving))
        else {
            return Ok(());
        };
        editor.profile = profile.clone();
        editor.original = profile;
        editor.sudo = SudoDraft::load(&editor.profile);
        editor.first_save = false;
        editor.network_device_forced_session = false;
        editor.confirmed_persistence = None;
        editor.tag_input.clear();
        editor.draft = false;
        editor.saving = false;
        if store_password {
            editor.saved_password_mode = Some(editor.password_mode);
            editor.password_read_error = None;
            editor.password.clear();
        }
        if clear_login_password {
            editor.saved_password_mode = None;
            editor.password_read_error = None;
            editor.password.clear();
        }
        if editor.is_vault_host() {
            editor.saved_password_mode = Some(editor.password_mode);
            editor.password.clear();
        }
        if store_key_passphrase {
            editor.has_key_passphrase = true;
            editor.key_passphrase_read_error = None;
            editor.key_passphrase.clear();
        }
        if is_new {
            self.selected = Some(id);
            self.scroll_to_selected = true;
        }
        Ok(())
    }

    /// The item write finished: the store takes the host as the item now
    /// describes it, plus the local settings from the form.
    pub(super) fn finish_vault_save(
        &mut self,
        key: &crate::vault_hosts::ItemKey,
        facts: &crate::vault_hosts::HostFacts,
    ) {
        let item_id = key.id;
        let Some(mut plan) = self.pending_vault_save.take() else {
            // No form save pending: a tag write. The stored mirror takes
            // what the item says now.
            let revision = self
                .store
                .hosts
                .iter()
                .find(|host| crate::vault_hosts::ItemKey::of(host).as_ref() == Some(key))
                .and_then(HostProfile::vault)
                .map(|vault| vault.revision_date.clone());
            let conflict = self.catalog.text("host_changed").to_owned();
            let result = self.mutate_store_if_changed(|store| {
                let position = store
                    .hosts
                    .iter()
                    .position(|host| crate::vault_hosts::ItemKey::of(host).as_ref() == Some(key))
                    .ok_or_else(|| conflict.clone())?;
                let current = store.hosts[position]
                    .vault()
                    .ok_or_else(|| conflict.clone())?;
                if !revision.as_ref().is_some_and(|expected| {
                    crate::vault_hosts::same_revision(&current.revision_date, expected)
                }) && !crate::vault_hosts::same_revision(&current.revision_date, &facts.revision)
                {
                    return Err(conflict);
                }
                let changed = crate::vault_hosts::refresh_mirror(&mut store.hosts, key, facts);
                Ok((store.hosts[position].clone(), changed))
            });
            match result {
                Ok(stored) => {
                    if let Some(editor) = self
                        .editor
                        .as_mut()
                        .filter(|editor| editor.profile.id == item_id)
                    {
                        editor.original.tags = stored.tags;
                        editor.original.vault.clone_from(&stored.vault);
                        editor.profile.vault = stored.vault;
                    }
                    self.set_status_key("status_tags_saved");
                }
                Err(error) => self.set_status_format("storage_error", &[("error", &error)]),
            }
            return;
        };
        if plan.is_new {
            plan.profile.id = item_id;
            plan.profile.login_password_id = None;
        }
        crate::vault_hosts::apply(facts, key, &mut plan.profile);
        let saved_alias = plan.profile.alias.clone();
        let then_test = plan.then_test;
        let then_test_all = plan.then_test_all;
        let group = services::HostGroup::of_provider(Some(key.provider));
        match self.commit_editor_save(plan) {
            Ok(()) if then_test_all => self.run_all_tests(),
            Ok(()) if then_test => {
                self.start_test_host(item_id);
                self.set_status_key("testing");
            }
            Ok(()) => {
                self.set_vault_status(group, |texts| texts.saved);
                if self.launch.codex_edit {
                    match self.write_callback("saved", Some(&saved_alias)) {
                        Ok(()) => self
                            .repaint_context
                            .send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(error) => {
                            self.set_status_format("callback_error", &[("error", &error)])
                        }
                    }
                }
            }
            Err(error) => self.editor_save_failed(error),
        }
    }

    /// A vault save did not happen; the form stays a draft.
    pub(super) fn editor_save_failed(&mut self, error: String) {
        self.pending_vault_save = None;
        if let Some(editor) = self.editor.as_mut() {
            editor.saving = false;
        }
        self.set_status(StatusKind::Error, error);
    }

    /// The host's item is in the provider's trash or archive: its mirror and
    /// local secrets go too.
    pub(super) fn finish_vault_delete(&mut self, item_id: Uuid, provider: VaultProvider) {
        if !self.remove_vault_mirrors(&[item_id]) {
            return;
        }
        self.set_vault_status(services::HostGroup::of_provider(Some(provider)), |texts| {
            texts.deleted
        });
    }

    /// Reconcile the completed remote deletions before touching local secrets.
    fn remove_vault_mirrors(&mut self, ids: &[Uuid]) -> bool {
        if ids.is_empty() {
            return true;
        }
        let result = self.mutate_store_if_changed(|store| {
            let removed: Vec<_> = store
                .hosts
                .extract_if(.., |host| host.is_vault_host() && ids.contains(&host.id))
                .collect();
            let changed = !removed.is_empty();
            Ok((removed, changed))
        });
        match result {
            Ok(removed) => {
                for host in removed {
                    let _ = credentials::delete_host(&host);
                }
                self.forget_removed_hosts(ids);
                true
            }
            Err(error) => {
                self.set_status_format("storage_error", &[("error", &error)]);
                false
            }
        }
    }

    /// Writes only the tag list; every other field in the form stays a draft until Save.
    fn persist_tags(&mut self) -> Result<(), String> {
        self.refresh_hosts()?;
        let editor = self.editor.as_ref().ok_or_else(|| "NO_EDITOR".to_owned())?;
        if !editor.matches_stored_original(&self.store) {
            return Err(self.catalog.text("host_changed").to_owned());
        }
        let id = editor.profile.id;
        let tags = editor.profile.tags.clone();
        let mut updated_store = self.store.clone();
        updated_store
            .hosts
            .iter_mut()
            .find(|host| host.id == id)
            .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?
            .tags
            .clone_from(&tags);
        updated_store.save().map_err(|error| {
            self.catalog
                .format("storage_error", &[("error", &error.to_string())])
        })?;
        self.store = updated_store;
        if let Some(editor) = &mut self.editor {
            editor.original.tags = tags;
        }
        Ok(())
    }

    fn save_tags(&mut self) {
        // A Codex draft and a new host are written only by their Save, so
        // Cancel or discarding leaves the store untouched.
        if self.launch.codex_edit || self.editor.as_ref().is_some_and(|editor| editor.draft) {
            return;
        }

        // Tags of a vault host live in its item: the write goes there first
        // and the store follows when it lands.
        if let Some(write) = self
            .editor
            .as_ref()
            .filter(|editor| editor.is_vault_host())
            .and_then(|editor| {
                self.store
                    .hosts
                    .iter()
                    .find(|host| host.id == editor.profile.id)
                    .map(|stored| tags_write(stored, &editor.profile.tags))
            })
        {
            if self.vault_job_running() {
                self.set_status_key("busy");
                return;
            }
            self.start_vault_task(VaultTask::Save(write));
            self.set_vault_status(self.editor_group(), |texts| texts.saving);
            return;
        }
        match self.persist_tags() {
            Ok(()) => self.set_status_key("status_tags_saved"),
            Err(error) => self.set_status(StatusKind::Error, error),
        }
    }

    /// Opens the confirmation for a changed persistence value and remembers
    /// what to run once the user has answered; false means nothing to confirm.
    fn ask_persistence_confirmation(&mut self, then: PendingAction) -> bool {
        let Some(editor) = self.editor.as_ref() else {
            return false;
        };
        let Some((from, to)) = editor.persistence_change() else {
            return false;
        };
        self.persistence_prompt = Some(PersistencePrompt {
            alias: editor.profile.alias.trim().to_owned(),
            from,
            to,
            then,
        });
        true
    }

    pub(super) fn apply_persistence_choice(&mut self, confirm: bool, context: &egui::Context) {
        let Some(prompt) = self.persistence_prompt.take() else {
            return;
        };
        let Some(editor) = self.editor.as_mut() else {
            return;
        };
        if !confirm {
            // A change is undone; a first save keeps what the user picked.
            if prompt.from.is_some() {
                editor.profile.auth_persistence = editor.original.auth_persistence;
            }
            self.set_status_key("status_cancelled");
            return;
        }
        editor.confirmed_persistence = Some(prompt.to);
        match prompt.then {
            PendingAction::Save => self.save(context),
            PendingAction::Test => self.start_test(),
            PendingAction::TestAll => self.start_all_tests(),
        }
    }

    fn save(&mut self, context: &egui::Context) {
        if self.ask_persistence_confirmation(PendingAction::Save) {
            return;
        }
        match self.persist_editor() {
            Ok(false) => self.set_vault_status(self.editor_group(), |texts| texts.saving),
            Ok(true) => {
                self.set_status_key("status_saved");
                if self.launch.codex_edit {
                    let alias = self
                        .editor
                        .as_ref()
                        .map(|editor| editor.profile.alias.clone())
                        .unwrap_or_default();
                    match self.write_callback("saved", Some(&alias)) {
                        Ok(()) => context.send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(error) => {
                            self.set_status_format("callback_error", &[("error", &error)])
                        }
                    }
                }
            }
            Err(error) => self.set_status(StatusKind::Error, error),
        }
    }

    fn start_test(&mut self) {
        if self.ask_persistence_confirmation(PendingAction::Test) {
            return;
        }
        // A vault host with nothing to save is tested as stored: writing
        // the unchanged item would only cost a round of password-manager
        // calls before the test. One being written is tested after it.
        let (saving, unchanged_vault_host) =
            self.editor.as_ref().map_or((false, false), |editor| {
                (
                    editor.saving,
                    editor.is_vault_host() && !editor.has_unsaved_changes(),
                )
            });
        let saved = if saving && self.pending_vault_save.is_some() {
            Ok(false)
        } else if unchanged_vault_host {
            self.refresh_hosts().map(|()| true)
        } else {
            self.persist_editor()
        };
        match saved {
            Ok(true) => {}
            Ok(false) => {
                if let Some(plan) = self.pending_vault_save.as_mut() {
                    plan.then_test = true;
                }
                self.set_vault_status(self.editor_group(), |texts| texts.saving);
                return;
            }
            Err(error) => {
                self.set_status(StatusKind::Error, error);
                return;
            }
        }
        let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id) else {
            return;
        };
        self.start_test_host(id);
        self.set_status_key("testing");
    }

    fn host_test_running(&self, id: Uuid) -> bool {
        self.test_operations.contains_key(&id)
    }

    fn start_test_host(&mut self, id: Uuid) {
        self.start_test_host_after(id, None);
    }

    fn start_test_host_after(&mut self, id: Uuid, not_before: Option<Instant>) {
        if self.testing_all
            || self.host_test_running(id)
            || !self
                .store
                .hosts
                .iter()
                .any(|host| host.id == id && self.store.serves(host))
        {
            return;
        }
        self.start_test_workers(vec![id], Arc::new(self.store.hosts.clone()), not_before);
    }

    fn start_test_workers(
        &mut self,
        ids: Vec<Uuid>,
        hosts: Arc<Vec<HostProfile>>,
        not_before: Option<Instant>,
    ) {
        let mut senders = HashMap::new();
        let mut receivers = Vec::new();
        for id in ids {
            if hosts.iter().any(|host| host.id == id) {
                let (sender, receiver) = mpsc::channel();
                senders.insert(id, sender);
                receivers.push((id, receiver));
            }
        }
        let ids = receivers.iter().map(|(id, _)| *id).collect();
        let repaint = self.repaint_context.clone();
        let worker = connection::probes::start(
            Arc::clone(&hosts),
            ids,
            connection::probes::Limits {
                not_before,
                ..Default::default()
            },
            move |id, outcome| {
                if let Some(sender) = senders.get(&id)
                    && sender.send(outcome).is_ok()
                {
                    repaint.request_repaint();
                }
            },
        );
        for (id, receiver) in receivers {
            self.test_operations.insert(
                id,
                TestOperation {
                    receiver,
                    _worker: Arc::clone(&worker),
                    snapshot: Arc::clone(&hosts),
                },
            );
            self.test_states.insert(id, HostTestState::Testing);
        }
    }

    fn tests_idle(&self) -> bool {
        self.test_operations.is_empty() && self.probe_updates.is_empty()
    }

    fn start_all_tests(&mut self) {
        if !self.tests_idle() {
            return;
        }
        if self.ask_persistence_confirmation(PendingAction::TestAll) {
            return;
        }
        if self
            .editor
            .as_ref()
            .is_some_and(HostEditor::has_unsaved_changes)
        {
            match self.persist_editor() {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(plan) = &mut self.pending_vault_save {
                        plan.then_test_all = true;
                    }
                    self.set_vault_status(self.editor_group(), |texts| texts.saving);
                    return;
                }
                Err(error) => {
                    self.set_status(StatusKind::Error, error);
                    return;
                }
            }
        }
        self.run_all_tests();
    }

    fn run_all_tests(&mut self) {
        let ids: Vec<_> = self.store.served_hosts().map(|host| host.id).collect();
        if ids.is_empty() {
            self.set_status_key("test_all_empty");
            return;
        }
        let hosts = Arc::new(self.store.hosts.clone());
        self.test_states.clear();
        self.test_states
            .extend(ids.iter().copied().map(|id| (id, HostTestState::Testing)));
        self.testing_all = true;
        self.start_test_workers(ids, hosts, None);
        self.set_status_key("testing_all");
    }

    fn poll_tests(&mut self) {
        if !self.tests_idle() {
            self.repaint_context
                .request_repaint_after(Duration::from_millis(250));
        }
        let mut completed = Vec::new();
        for (&id, operation) in &self.test_operations {
            match operation.receiver.try_recv() {
                Ok(outcome) => completed.push((id, outcome)),
                Err(mpsc::TryRecvError::Disconnected) => completed.push((
                    id,
                    connection::probes::Outcome::failed(RemoteFailure::new(
                        "TEST_WORKER_STOPPED",
                        "The connection test worker stopped unexpectedly.",
                    )),
                )),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        for (id, outcome) in completed {
            if let Some(operation) = self.test_operations.remove(&id) {
                let verified = outcome
                    .result
                    .as_ref()
                    .map_or_else(|_| Vec::new(), |result| result.verified_host_keys.clone());
                if !outcome.refreshed.is_empty() || !verified.is_empty() {
                    self.probe_updates.push(ProbeUpdate {
                        snapshot: operation.snapshot,
                        refreshed: outcome.refreshed,
                        verified,
                    });
                }
            }
            self.finish_test(id, outcome.result);
        }
        if (!self.testing_all || self.test_operations.is_empty())
            && !self.probe_updates.is_empty()
            && !self.save_probe_updates()
        {
            return;
        }
        if self.testing_all && self.tests_idle() {
            self.testing_all = false;
            let succeeded = self
                .test_states
                .values()
                .filter(|state| **state == HostTestState::Succeeded)
                .count()
                .to_string();
            let failed = self
                .test_states
                .values()
                .filter(|state| **state == HostTestState::Failed)
                .count()
                .to_string();
            let text = self.catalog.format(
                "status_test_all_done",
                &[("succeeded", &succeeded), ("failed", &failed)],
            );
            let kind = if failed == "0" {
                StatusKind::Success
            } else {
                StatusKind::Warning
            };
            self.set_status(kind, text);
        }
    }

    fn save_probe_updates(&mut self) -> bool {
        if let Some(retry_at) = self.probe_retry_at {
            let now = Instant::now();
            if now < retry_at {
                self.repaint_context
                    .request_repaint_after(retry_at.saturating_duration_since(now));
                return false;
            }
        }
        let updates = std::mem::take(&mut self.probe_updates);
        match self.mutate_store_if_changed(|store| {
            let mut changed = false;
            for update in &updates {
                changed |= merge_probe_updates(store, update);
            }
            Ok(((), changed))
        }) {
            Ok(()) => {
                self.probe_save_retries = 0;
                self.probe_retry_at = None;
                if let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id) {
                    self.sync_editor_verification_from_store(id);
                }
                true
            }
            Err(_) if self.probe_save_retries < 5 => {
                self.probe_updates = updates;
                self.probe_save_retries += 1;
                let delay = Duration::from_millis(50 * u64::from(self.probe_save_retries));
                self.probe_retry_at = Some(Instant::now() + delay);
                self.repaint_context.request_repaint_after(delay);
                false
            }
            Err(error) => {
                self.probe_save_retries = 0;
                self.probe_retry_at = None;
                if self.test_operations.is_empty() {
                    self.testing_all = false;
                }
                self.set_status_format("storage_error", &[("error", &error)]);
                false
            }
        }
    }

    fn finish_test(&mut self, id: Uuid, result: Result<crate::ssh::RemoteResult, RemoteFailure>) {
        match result {
            Ok(result) => {
                self.test_states.insert(id, HostTestState::Succeeded);
                let identity = result.stdout.trim().to_owned();
                if !self.testing_all && self.selected == Some(id) {
                    self.set_status_format("status_test_ok", &[("identity", identity.as_str())]);
                }
            }
            Err(error) if error.code == "SSH_LEGACY_REQUIRED" => {
                if !self.testing_all
                    && self.selected == Some(id)
                    && let Some(details) = error.legacy_ssh_needed
                {
                    self.test_states.insert(id, HostTestState::Testing);
                    self.legacy_ssh_prompt = Some(LegacySshPrompt {
                        details,
                        retry_test: id,
                    });
                } else {
                    self.test_states.insert(id, HostTestState::Failed);
                }
            }
            Err(error)
                if matches!(error.code, "HOSTKEY_UNKNOWN" | "HOSTKEY_MISMATCH")
                    && error
                        .host_key
                        .as_ref()
                        .is_some_and(|details| details.observed_fingerprint.is_some()) =>
            {
                if !self.testing_all && self.selected == Some(id) {
                    let details = error.host_key.unwrap_or_default();
                    self.test_states.insert(id, HostTestState::Testing);
                    self.fingerprint_prompt = Some(FingerprintPrompt {
                        host_id: error.host_id.unwrap_or(id),
                        alias: error
                            .host_alias
                            .map(|value| value.into_string())
                            .unwrap_or_default(),
                        expected: details
                            .expected_fingerprint
                            .map(|value| value.into_string()),
                        observed: details
                            .observed_fingerprint
                            .map(|value| value.into_string())
                            .unwrap_or_default(),
                        expected_algorithm: details
                            .expected_algorithm
                            .map(|value| value.into_string()),
                        observed_algorithm: details
                            .observed_algorithm
                            .map(|value| value.into_string()),
                        observed_endpoint: details.observed_endpoint,
                        retry_test: Some(id),
                        retry_not_before: details.retry_not_before,
                        close_after_choice: false,
                    });
                } else {
                    self.test_states.insert(id, HostTestState::Failed);
                }
            }
            Err(error) => {
                self.test_states.insert(id, HostTestState::Failed);
                if !self.testing_all && self.selected == Some(id) {
                    if matches!(error.code, "TEST_TIMEOUT" | TOTAL_TIMEOUT_CODE) {
                        self.set_status_key("status_test_timeout");
                    } else {
                        self.set_status_format("status_test_failed", &[("error", error.code)]);
                    }
                }
            }
        }
    }

    fn sync_editor_verification_from_store(&mut self, id: Uuid) {
        let Some(stored) = self.store.hosts.iter().find(|host| host.id == id) else {
            return;
        };
        let Some(editor) = self
            .editor
            .as_mut()
            .filter(|editor| editor.profile.id == id)
        else {
            return;
        };
        if !stored.connection_details_equal(&editor.original) {
            return;
        }
        for profile in [&mut editor.profile, &mut editor.original] {
            copy_host_verification(stored, profile);
        }
    }

    fn apply_legacy_ssh_choice(&mut self, enable: bool) {
        let Some(prompt) = self.legacy_ssh_prompt.take() else {
            return;
        };
        let target = prompt.retry_test;
        if !enable {
            self.test_states.insert(target, HostTestState::Failed);
            self.set_status_key("status_cancelled");
            return;
        }
        let details = &prompt.details;
        let id = details.hop_host_id;
        let previous = self.store.hosts.iter().find(|host| host.id == id).cloned();
        let conflict = self.catalog.text("host_changed").to_owned();
        if let Err(error) = self.mutate_store(|store| {
            let route_matches = probe_uses_hop(store, target, id);
            let host = store
                .hosts
                .iter_mut()
                .find(|host| host.id == id)
                .ok_or_else(|| conflict.clone())?;
            if !route_matches
                || host.protocol != Protocol::Ssh
                || host.alias != details.alias
                || host.address != details.address
                || host.port != details.port
                || !previous.as_ref().is_some_and(|old| {
                    host.connection_details_equal(old)
                        && host.vault == old.vault
                        && host.host_fingerprint == old.host_fingerprint
                })
            {
                return Err(conflict);
            }
            host.advanced.allow_legacy_ssh = true;
            host.verified = false;
            Ok(())
        }) {
            self.set_status_format("storage_error", &[("error", &error)]);
            self.legacy_ssh_prompt = Some(prompt);
            return;
        }
        if let Some(editor) = &mut self.editor
            && editor.profile.id == id
        {
            for profile in [&mut editor.original, &mut editor.profile] {
                profile.advanced.allow_legacy_ssh = true;
                profile.verified = false;
            }
        }
        crate::ssh::invalidate_profile(id);
        self.test_states.remove(&id);
        self.start_test_host_after(target, details.retry_not_before);
        self.set_status_key("testing");
    }

    fn apply_fingerprint_choice(&mut self, trust: bool, context: &egui::Context) {
        let Some(prompt) = self.fingerprint_prompt.take() else {
            return;
        };
        if !trust {
            if let Some(target) = prompt.retry_test {
                self.test_states.insert(target, HostTestState::Failed);
            }
            self.set_status_key("status_cancelled");
            if prompt.close_after_choice {
                match self.write_callback("cancelled", Some(&prompt.alias)) {
                    Ok(()) => context.send_viewport_cmd(egui::ViewportCommand::Close),
                    Err(error) => {
                        self.set_status_format("callback_error", &[("error", &error)]);
                        self.fingerprint_prompt = Some(prompt);
                    }
                }
            }
            return;
        }

        let previous = self
            .store
            .hosts
            .iter()
            .find(|host| host.id == prompt.host_id)
            .cloned();
        let conflict = self.catalog.text("host_changed").to_owned();
        if let Err(error) = self.mutate_store(|store| {
            if prompt
                .retry_test
                .is_some_and(|target| !probe_uses_hop(store, target, prompt.host_id))
            {
                return Err(conflict);
            }
            let host = store
                .hosts
                .iter_mut()
                .find(|host| host.id == prompt.host_id)
                .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?;
            if !previous.as_ref().is_some_and(|previous| {
                host.protocol == Protocol::Ssh
                    && host.alias == prompt.alias
                    && prompt
                        .observed_endpoint
                        .as_ref()
                        .is_none_or(|(address, port)| {
                            host.address == *address && host.port == *port
                        })
                    && host.connection_details_equal(previous)
                    && host.vault == previous.vault
                    && host.host_fingerprint == prompt.expected
                    && host.host_key_algorithm == prompt.expected_algorithm
            }) {
                return Err(conflict);
            }
            host.host_fingerprint = Some(prompt.observed.clone());
            host.host_key_algorithm = prompt.observed_algorithm.clone();
            host.host_key_first_seen_unix = None;
            host.host_key_last_verified_unix = None;
            host.verified = false;
            Ok(())
        }) {
            self.set_status_format("storage_error", &[("error", &error)]);
            self.fingerprint_prompt = Some(prompt);
            return;
        }

        if let Some(editor) = &mut self.editor
            && editor.profile.id == prompt.host_id
        {
            editor.profile.host_fingerprint = Some(prompt.observed.clone());
            editor.profile.host_key_algorithm = prompt.observed_algorithm.clone();
            editor.profile.host_key_first_seen_unix = None;
            editor.profile.host_key_last_verified_unix = None;
            editor.profile.verified = false;
            editor.original.host_fingerprint = Some(prompt.observed.clone());
            editor.original.host_key_algorithm = prompt.observed_algorithm.clone();
            editor.original.host_key_first_seen_unix = None;
            editor.original.host_key_last_verified_unix = None;
            editor.original.verified = false;
        }
        if prompt.close_after_choice {
            match self.write_callback("trusted", Some(&prompt.alias)) {
                Ok(()) => context.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(error) => {
                    self.set_status_format("callback_error", &[("error", &error)]);
                }
            }
        } else if let Some(target) = prompt.retry_test {
            self.start_test_host_after(target, prompt.retry_not_before);
            if self.selected == Some(target) {
                self.set_status_key("testing");
            }
        }
    }

    fn remove_selected(&mut self) {
        let Some(id) = self.selected else {
            return;
        };
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        if batch_has_external_dependents(&self.store.hosts, &HashSet::from([id])) {
            self.set_status_key("chain_in_use");
            return;
        }
        let Some(profile) = self.store.served_hosts().find(|host| host.id == id) else {
            return;
        };
        if profile.is_vault_host() {
            self.start_vault_task(VaultTask::Delete(id));
        } else {
            self.remove_local_hosts(&[id]);
        }
    }

    fn forget_removed_hosts(&mut self, ids: &[Uuid]) {
        for id in ids {
            self.stop_host_tunnels(*id);
            crate::ssh::invalidate_profile(*id);
            self.test_operations.remove(id);
            self.test_states.remove(id);
            self.batch_selected.remove(id);
        }
        if self.selected.is_some_and(|id| ids.contains(&id)) {
            self.selected = None;
            self.editor = None;
            reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
        }
    }

    fn remove_local_hosts(&mut self, ids: &[Uuid]) -> bool {
        let mut removable: HashSet<_> = ids.iter().copied().collect();
        loop {
            let previous = removable.len();
            let required: Vec<_> = self
                .store
                .hosts
                .iter()
                .filter(|host| !removable.contains(&host.id))
                .filter_map(|host| host.jump_host)
                .collect();
            removable.retain(|id| !required.contains(id));
            if removable.len() == previous {
                break;
            }
        }
        let profiles: Vec<_> = self
            .store
            .served_hosts()
            .filter(|host| removable.contains(&host.id) && !host.is_vault_host())
            .cloned()
            .collect();
        if !profiles.is_empty() {
            let snapshots = match profiles
                .iter()
                .map(|host| credentials::snapshot_host(host).map(|snapshot| (host.id, snapshot)))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(snapshots) => snapshots,
                Err(error) => {
                    self.set_status_format("credential_error", &[("error", &error.to_string())]);
                    return false;
                }
            };
            for profile in &profiles {
                if let Err(error) = credentials::delete_host(profile) {
                    let error = with_rollback_error(
                        error.to_string(),
                        restore_credential_snapshots(&snapshots).err(),
                    );
                    self.set_status_format("credential_error", &[("error", &error)]);
                    return false;
                }
            }
            let removed: Vec<_> = profiles.iter().map(|host| host.id).collect();
            let mut updated = self.store.clone();
            updated.hosts.retain(|host| !removed.contains(&host.id));
            if let Err(error) = updated.save() {
                let error = with_rollback_error(
                    error.to_string(),
                    restore_credential_snapshots(&snapshots).err(),
                );
                self.set_status_format("storage_error", &[("error", &error)]);
                return false;
            }
            self.store = updated;
            self.forget_removed_hosts(&removed);
        }
        if removable.len() != ids.len() {
            self.set_status_key("chain_in_use");
            return false;
        }
        true
    }

    fn begin_batch_mode(&mut self) {
        self.batch_mode = true;
        self.batch_selected.clear();
        self.set_status_key("batch_select_hint");
    }

    fn toggle_batch_selection(&mut self) {
        toggle_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
    }

    fn cancel_batch_mode(&mut self) {
        self.batch_mode = false;
        self.batch_selected.clear();
        self.batch_delete_prompt = false;
        self.batch_export_window_open = false;
        self.set_status_key("status_ready");
    }

    fn request_batch_delete(&mut self) {
        retain_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
        if self.batch_selected.is_empty() {
            self.set_status_key("batch_nothing_selected");
            return;
        }
        if batch_has_external_dependents(&self.store.hosts, &self.batch_selected) {
            self.set_status_key("chain_in_use");
            return;
        }
        self.batch_delete_prompt = true;
    }

    /// The local part waits until the vault items have been taken care of.
    fn remove_batch(&mut self) {
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        retain_visible_selection(&self.store, &self.host_filter, &mut self.batch_selected);
        if self.batch_selected.is_empty() {
            self.set_status_key("batch_nothing_selected");
            return;
        }
        if batch_has_external_dependents(&self.store.hosts, &self.batch_selected) {
            self.set_status_key("chain_in_use");
            return;
        }
        let (vault_hosts, local_hosts): (Vec<_>, Vec<_>) = self
            .store
            .served_hosts()
            .filter(|host| self.batch_selected.contains(&host.id))
            .cloned()
            .partition(HostProfile::is_vault_host);
        let local_ids: Vec<_> = local_hosts.iter().map(|host| host.id).collect();
        if vault_hosts.is_empty() {
            if !self.remove_local_hosts(&local_ids) {
                return;
            }
            self.set_status_key("batch_deleted");
        } else {
            if self.vault_job_running() {
                self.set_status_key("busy");
                return;
            }
            let count = vault_hosts.len().to_string();
            self.start_vault_task(VaultTask::DeleteMany(vault_hosts, local_ids));
            self.set_status_format("batch_deleting_items", &[("count", &count)]);
        }
        self.batch_mode = false;
        self.batch_selected.clear();
    }

    fn finish_batch_vault_delete(&mut self, report: transfer::RemovalReport, local_ids: &[Uuid]) {
        if !self.remove_vault_mirrors(&report.removed) {
            return;
        }
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        let local_complete = self.remove_local_hosts(local_ids);
        match report.failed.first() {
            Some((alias, error))
                if local_complete || self.status.text == self.catalog.text("chain_in_use") =>
            {
                self.set_status_format(
                    "batch_delete_item_failed",
                    &[
                        ("count", &report.failed.len().to_string()),
                        ("alias", alias.as_str()),
                        ("error", error.as_str()),
                    ],
                )
            }
            None if local_complete => self.set_status_key("batch_deleted"),
            _ => {}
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
        match fs::write(&path, import::template_bytes()) {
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
        let imported_ids = batch
            .hosts
            .iter()
            .map(|item| item.profile.clone())
            .collect::<Vec<_>>();
        for item in &batch.hosts {
            if let Some((kind, secret)) = imported_credential(item)
                && let Err(error) = credentials::store(item.profile.id, kind, secret)
            {
                rollback_import_credentials(&imported_ids);
                self.set_status_format("credential_error", &[("error", &error.to_string())]);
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
            rollback_import_credentials(&imported_ids);
            self.set_status_format("storage_error", &[("error", &error.to_string())]);
            return;
        }
        self.store = updated;
        if let Some(id) = first_id {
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
                            fs::write(&path, bytes).map_err(|error| error.to_string())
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
            Some(pending) => should_replace_callback(pending.status, status),
        };
        if should_replace {
            self.pending_callback = Some(PendingCallback {
                status,
                alias: alias.map(str::to_owned),
            });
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
        #[derive(Serialize)]
        struct Callback<'a> {
            status: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            alias: Option<&'a str>,
        }
        let bytes = serde_json::to_vec_pretty(&Callback {
            status: callback.status,
            alias: callback.alias.as_deref(),
        })
        .map_err(|error| error.to_string())?;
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
        self.forget_window_scoped_session();
    }

    fn logic(&mut self, context: &egui::Context, _frame: &mut eframe::Frame) {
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
            && self.editor.as_ref().is_some_and(|editor| !editor.saving)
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
            let alias = self
                .editor
                .as_ref()
                .map(|editor| editor.profile.alias.clone());
            let _ = self.write_callback("cancelled", alias.as_deref());
        }
    }
}

fn probe_uses_hop(store: &HostStore, target: Uuid, hop: Uuid) -> bool {
    store
        .served_hosts()
        .find(|host| host.id == target)
        .and_then(|host| crate::model::resolve_ssh_chain(host, &store.hosts).ok())
        .is_some_and(|chain| chain.iter().any(|host| host.id == hop))
}

fn reconcile_host_editor(
    editor: &mut Option<HostEditor>,
    selected: &mut Option<Uuid>,
    store: &HostStore,
) {
    let current = selected.and_then(|id| store.served_hosts().find(|host| host.id == id));
    if editor.as_ref().is_some_and(|editor| {
        (editor.saving || editor.has_unsaved_changes()) && (editor.draft || current.is_some())
    }) {
        return;
    }
    let host = current.or_else(|| store.served_hosts().next());
    *selected = host.map(|host| host.id);
    *editor = host.cloned().map(HostEditor::load);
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
            "saved" => 1,
            _ => 0,
        }
    }

    priority(new) > priority(existing) || new == existing
}

fn rollback_import_credentials(hosts: &[HostProfile]) {
    for host in hosts {
        let _ = credentials::delete_host(host);
    }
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

fn with_rollback_error(primary: String, rollback: Option<String>) -> String {
    match rollback {
        Some(rollback) => format!("{primary}; rollback failed: {rollback}"),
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

fn copy_host_verification(source: &HostProfile, target: &mut HostProfile) {
    target.verified = source.verified;
    target.host_fingerprint.clone_from(&source.host_fingerprint);
    target
        .host_key_algorithm
        .clone_from(&source.host_key_algorithm);
    target.host_key_first_seen_unix = source.host_key_first_seen_unix;
    target.host_key_last_verified_unix = source.host_key_last_verified_unix;
}

fn merge_probe_updates(store: &mut HostStore, update: &ProbeUpdate) -> bool {
    let ProbeUpdate {
        snapshot,
        refreshed,
        verified,
    } = update;
    let mut changed = false;
    for (key, facts) in refreshed {
        let Some(old) = snapshot.iter().find(|host| host.id == key.id) else {
            continue;
        };
        if store.served_hosts().any(|current| {
            crate::vault_hosts::ItemKey::of(current).as_ref() == Some(key)
                && current.vault == old.vault
                && current.connection_details_equal(old)
        }) {
            changed |= crate::vault_hosts::refresh_mirror(&mut store.hosts, key, facts);
        }
    }
    for verified in verified {
        let Some(mut tested) = snapshot
            .iter()
            .find(|host| host.id == verified.host_id)
            .cloned()
        else {
            continue;
        };
        if let Some((key, facts)) = refreshed.iter().find(|(key, _)| key.id == tested.id) {
            crate::vault_hosts::apply(facts, key, &mut tested);
        }
        if store.served_hosts().any(|host| host.id == tested.id)
            && let Some(current) = store.hosts.iter_mut().find(|host| host.id == tested.id)
            && current.connection_details_equal(&tested)
            && crate::vault_hosts::ItemKey::of(current) == crate::vault_hosts::ItemKey::of(&tested)
        {
            changed |= apply_verified_host_key(current, verified);
        }
    }
    changed
}

fn apply_verified_host_key(host: &mut HostProfile, verified: &VerifiedHostKey) -> bool {
    if host.id != verified.host_id
        || host.host_fingerprint.as_deref() != Some(verified.fingerprint.as_str())
    {
        return false;
    }

    let first_seen = host
        .host_key_first_seen_unix
        .or(Some(verified.verified_at_unix));
    let last_verified = Some(
        host.host_key_last_verified_unix
            .unwrap_or_default()
            .max(verified.verified_at_unix),
    );
    let changed = !host.verified
        || host.host_key_algorithm.as_deref() != Some(verified.algorithm.as_str())
        || host.host_key_first_seen_unix != first_seen
        || host.host_key_last_verified_unix != last_verified;

    host.verified = true;
    host.host_key_algorithm = Some(verified.algorithm.clone());
    host.host_key_first_seen_unix = first_seen;
    host.host_key_last_verified_unix = last_verified;
    changed
}

fn export_file_name(index: u32) -> String {
    if index == 0 {
        "codex-hosts-export.csv".to_owned()
    } else {
        format!("codex-hosts-export-{index}.csv")
    }
}

fn write_unique_export(directory: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    for index in 0..=u32::MAX {
        let path = directory.join(export_file_name(index));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Finds the painted rectangle of an exact text run in a frame's output shapes.
    pub(super) fn find_text_rect(
        shapes: &[egui::epaint::ClippedShape],
        text: &str,
    ) -> Option<egui::Rect> {
        fn find(shape: &egui::Shape, text: &str) -> Option<egui::Rect> {
            match shape {
                egui::Shape::Text(shape) if shape.galley.job.text == text => {
                    Some(shape.galley.rect.translate(shape.pos.to_vec2()))
                }
                egui::Shape::Vec(shapes) => shapes.iter().find_map(|shape| find(shape, text)),
                _ => None,
            }
        }
        shapes.iter().find_map(|shape| find(&shape.shape, text))
    }

    pub(super) fn click_events(pos: egui::Pos2) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: Default::default(),
            },
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: Default::default(),
            },
        ]
    }

    pub(super) fn key_event(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn input_frame(
        app: &mut HostsApp,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    WINDOW_SIZES[0].into(),
                )),
                events,
                ..Default::default()
            },
            |ui| app.render(ui),
        )
    }

    #[test]
    fn keyboard_shortcuts_save_focus_search_navigate_and_respect_unsaved_changes() {
        if !in_isolated_store(
            "ui::tests::keyboard_shortcuts_save_focus_search_navigate_and_respect_unsaved_changes",
        ) {
            return;
        }
        let _guard = crate::credentials::test_lock();
        let ctx = egui::Context::default();
        configure_fonts(&ctx, "en");
        apply_style(&ctx);
        let host = HostProfile {
            alias: "match-one".into(),
            address: "example.test".into(),
            username: "test-user".into(),
            ssh_auth: SshAuth::SshAgent,
            ..Default::default()
        };
        let mut app = metadata_test_app(&ctx, "en", host.clone());
        let skipped = HostProfile::new("skip".into());
        let next = HostProfile::new("match-two".into());
        app.store.hosts.extend([skipped, next.clone()]);
        app.store.save().unwrap();
        app.host_filter.search = "match".into();
        let command = egui::Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let event = |key| vec![key_event(key, egui::Modifiers::NONE)];
        input_frame(&mut app, &ctx, vec![]);
        input_frame(&mut app, &ctx, event(egui::Key::ArrowDown));
        assert_eq!(app.selected, Some(next.id));
        input_frame(&mut app, &ctx, event(egui::Key::ArrowUp));
        assert_eq!(app.selected, Some(host.id));
        assert_eq!(app.host_filter.search, "match");
        input_frame(&mut app, &ctx, vec![key_event(egui::Key::F, command)]);
        let search = egui::Id::new(host_list::HOST_SEARCH_INPUT);
        assert!(ctx.memory(|memory| memory.has_focus(search)));
        let state = egui::TextEdit::load_state(&ctx, search).unwrap();
        let selection = state.cursor.char_range().unwrap().as_sorted_char_range();
        assert_eq!(selection.start, egui::text::CCursor::new(0).index);
        assert_eq!(selection.end, egui::text::CCursor::new(5).index);
        let copied = input_frame(&mut app, &ctx, vec![egui::Event::Copy]);
        assert!(
            copied
                .platform_output
                .commands
                .contains(&egui::OutputCommand::CopyText("match".into())),
            "clipboard: {:?}, focus: {:?}, selection: {:?}, search: {:?}",
            copied.platform_output.commands,
            ctx.memory(|memory| memory.focused()),
            egui::TextEdit::load_state(&ctx, search)
                .unwrap()
                .cursor
                .char_range(),
            app.host_filter.search,
        );
        input_frame(&mut app, &ctx, event(egui::Key::ArrowDown));
        assert_eq!(
            app.selected,
            Some(host.id),
            "arrows stay in the focused field"
        );
        input_frame(&mut app, &ctx, event(egui::Key::Escape));
        assert!(app.host_filter.search.is_empty());
        assert!(!ctx.memory(|memory| memory.has_focus(search)));
        app.editor.as_mut().unwrap().profile.description = "from keyboard".into();
        input_frame(&mut app, &ctx, vec![key_event(egui::Key::N, command)]);
        assert!(matches!(
            app.pending_switch,
            Some(EditorSwitch::New(services::HostGroup::Local))
        ));
        app.pending_switch = None;
        let shown = input_frame(&mut app, &ctx, vec![]);
        let description = find_text_rect(&shown.shapes, "from keyboard").unwrap();
        input_frame(&mut app, &ctx, click_events(description.center()));
        assert!(ctx.text_edit_focused());
        input_frame(&mut app, &ctx, vec![key_event(egui::Key::A, command)]);
        input_frame(
            &mut app,
            &ctx,
            vec![
                egui::Event::Text("saved from the focused field".into()),
                key_event(egui::Key::S, command),
            ],
        );
        assert_eq!(
            HostStore::load()
                .unwrap()
                .find_alias(&host.alias)
                .unwrap()
                .description,
            "saved from the focused field"
        );
        input_frame(&mut app, &ctx, vec![key_event(egui::Key::N, command)]);
        assert!(app.editor.as_ref().unwrap().draft);
        assert!(app.selected.is_none());
    }

    #[test]
    fn escape_closes_the_top_layer_and_respects_modal_and_popup_ownership() {
        let ctx = egui::Context::default();
        let original = HostProfile::new("first".into());
        let mut app = metadata_test_app(&ctx, "en", original.clone());
        app.store.hosts.push(HostProfile::new("second".into()));
        app.host_filter.tags.push("filtered".into());
        app.tunnels_window.open = true;
        app.logging_panel.open = true;
        let escape = || vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)];
        // Modified Escape (e.g. Ctrl+Escape) and shortcuts behind open popovers must not fire.
        let ctrl_escape = vec![key_event(egui::Key::Escape, egui::Modifiers::COMMAND)];
        let _ = ctx.run_ui(
            egui::RawInput {
                events: ctrl_escape.clone(),
                ..Default::default()
            },
            |_| assert!(!app.handle_shortcuts(&ctx)),
        );
        assert!(app.logging_panel.open && app.tunnels_window.open);
        let alt_gr = egui::Modifiers {
            alt: true,
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let ctrl_shift = egui::Modifiers {
            shift: true,
            ctrl: true,
            command: true,
            ..Default::default()
        };
        for (key, modifiers) in [
            (egui::Key::F, egui::Modifiers::COMMAND),
            (egui::Key::N, egui::Modifiers::COMMAND),
            (egui::Key::S, egui::Modifiers::COMMAND),
        ] {
            let _ = ctx.run_ui(
                egui::RawInput {
                    events: vec![key_event(key, modifiers)],
                    ..Default::default()
                },
                |_| assert!(!app.handle_shortcuts(&ctx)),
            );
        }
        assert!(app.pending_switch.is_none());
        assert!(
            !ctx.memory(|memory| memory.has_focus(egui::Id::new(host_list::HOST_SEARCH_INPUT)))
        );
        // Closing a top-layer popover in batch mode must not also cancel batch mode on the same frame.
        app.batch_mode = true;
        input_frame(&mut app, &ctx, escape());
        assert!(!app.logging_panel.open && app.tunnels_window.open && app.batch_mode);
        // Ctrl+Escape in full render must not close tunnels or cancel batch mode.
        input_frame(&mut app, &ctx, ctrl_escape);
        assert!(app.tunnels_window.open && app.batch_mode);
        app.batch_mode = false;
        assert_eq!(app.host_filter.tags, ["filtered"]);
        let menu = egui::Id::new("test_combo");
        egui::Popup::open_id(&ctx, menu);
        input_frame(&mut app, &ctx, escape());
        assert!(app.tunnels_window.open);
        egui::Popup::close_id(&ctx, menu);
        input_frame(&mut app, &ctx, escape());
        assert!(!app.tunnels_window.open);
        // AltGr+S (Ctrl+Alt+S) and Ctrl+Shift+N must never trigger Save or New Host.
        for (key, modifiers) in [(egui::Key::S, alt_gr), (egui::Key::N, ctrl_shift)] {
            let _ = ctx.run_ui(
                egui::RawInput {
                    events: vec![key_event(key, modifiers)],
                    ..Default::default()
                },
                |_| assert!(!app.handle_shortcuts(&ctx)),
            );
        }
        assert!(app.pending_switch.is_none());
        assert!(!app.editor.as_ref().unwrap().draft);
        // codex_edit never opens file transfer even via direct helper.
        app.launch.codex_edit = true;
        app.open_file_transfer_for(original.id);
        assert!(app.file_transfer.is_none());
        app.launch.codex_edit = false;
        input_frame(&mut app, &ctx, escape());
        assert!(app.host_filter.tags.is_empty());

        let assert_blocked = |app: &mut HostsApp| {
            app.host_filter.search = "first".into();
            for (key, modifiers) in [
                (egui::Key::S, egui::Modifiers::COMMAND),
                (egui::Key::F, egui::Modifiers::COMMAND),
                (egui::Key::N, egui::Modifiers::COMMAND),
                (egui::Key::ArrowUp, egui::Modifiers::NONE),
                (egui::Key::ArrowDown, egui::Modifiers::NONE),
                (egui::Key::Escape, egui::Modifiers::NONE),
            ] {
                // Keep the modal state fixed while checking every shortcut.
                let _ = ctx.run_ui(
                    egui::RawInput {
                        events: vec![key_event(key, modifiers)],
                        ..Default::default()
                    },
                    |_| assert!(!app.handle_shortcuts(&ctx)),
                );
            }
            assert_eq!(app.selected, Some(original.id));
            assert_eq!(app.host_filter.search, "first");
            assert!(app.pending_switch.is_none());
            assert!(app.status.text.is_empty());
            assert!(
                !ctx.memory(|memory| memory.has_focus(egui::Id::new(host_list::HOST_SEARCH_INPUT)))
            );
        };
        app.delete_prompt = true;
        assert_blocked(&mut app);
        app.delete_prompt = false;
        #[cfg(windows)]
        {
            let mut secrets = crate::temporary_secrets::isolated_test_app();
            secrets.visible = true;
            app.temporary = Some(secrets);
            assert_blocked(&mut app);
            crate::temporary_secrets::add_test_pending_approval(app.temporary.as_mut().unwrap());
            assert!(!app.temporary.as_ref().unwrap().visible);
            assert_blocked(&mut app);
        }
    }

    #[test]
    fn theme_picker_fits_all_toolbars_and_persists_light_dark_and_system() {
        use crate::storage::ThemePreference;
        if !in_isolated_store(
            "ui::tests::theme_picker_fits_all_toolbars_and_persists_light_dark_and_system",
        ) {
            return;
        }
        let _guard = crate::credentials::test_lock();
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let ctx = egui::Context::default();
            configure_fonts(&ctx, locale);
            apply_style(&ctx);
            let mut app = layout_test_app(&ctx, locale);
            let hosts = std::mem::take(&mut app.store.hosts);
            app.store = HostStore::load().unwrap();
            app.store.hosts = hosts;
            app.store.theme = ThemePreference::System;
            app.store.bitwarden.enabled = true;
            app.store.bitwarden.cli_path = Some("bw.exe".into());
            app.store.bitwarden.profile = Some(Default::default());
            app.store.onepassword.enabled = true;
            app.store.onepassword.cli_path = Some("op.exe".into());
            app.store.onepassword.account = Some(Default::default());
            #[cfg(windows)]
            {
                app.temporary = Some(crate::temporary_secrets::isolated_test_app());
            }
            app.store.save().unwrap();
            let id = egui::Id::new("toolbar_theme_button");
            let toolbar = run_full_window(&mut app, &ctx, WINDOW_SIZES[0]);
            let panel = egui::containers::panel::PanelState::load(&ctx, egui::Id::new("toolbar"))
                .unwrap()
                .outer_rect;
            let button = ctx.read_response(id).unwrap().rect;
            assert!(
                panel.contains_rect(button) && (button.width() - button.height()).abs() < 1.0,
                "{locale}: {button:?}"
            );
            let texts = painted_texts(&toolbar.shapes);
            for key in [
                "credential_services",
                "language",
                "tray_exit",
                "tunnel_title",
            ] {
                assert!(
                    texts
                        .iter()
                        .any(|(text, rect, _)| text == app.catalog.text(key)
                            && panel.contains_rect(*rect)),
                    "{locale}: {key}"
                );
            }
            for provider in services::HostGroup::VAULTS {
                let (label, _) = app
                    .service_chip(provider, &ctx.global_style().visuals)
                    .unwrap();
                assert!(
                    texts
                        .iter()
                        .any(|(text, rect, _)| text == &format!("●  {label}")
                            && panel.contains_rect(*rect)),
                    "{locale}: {label}"
                );
            }
            for (text, rect, clip) in texts
                .iter()
                .filter(|(_, rect, _)| rect.center().y < panel.bottom())
            {
                assert!(
                    panel.contains_rect(*rect)
                        && clip.expand(1.0).contains_rect(*rect)
                        && !button.intersects(*rect),
                    "{locale}: {text} {rect:?}, theme {button:?}, panel {panel:?}"
                );
            }
            for (key, theme, egui_theme) in [
                (
                    "theme_light",
                    ThemePreference::Light,
                    egui::ThemePreference::Light,
                ),
                (
                    "theme_dark",
                    ThemePreference::Dark,
                    egui::ThemePreference::Dark,
                ),
                (
                    "theme_system",
                    ThemePreference::System,
                    egui::ThemePreference::System,
                ),
            ] {
                let button = ctx.read_response(id).unwrap().rect;
                input_frame(&mut app, &ctx, click_events(button.center()));
                let output = input_frame(&mut app, &ctx, vec![]);
                let choice = find_text_rect(&output.shapes, app.catalog.text(key)).unwrap();
                input_frame(&mut app, &ctx, click_events(choice.center()));
                assert_eq!(app.store.theme, theme, "{locale}");
                assert_eq!(HostStore::load().unwrap().theme, theme, "{locale}");
                assert_eq!(
                    ctx.options(|options| options.theme_preference),
                    egui_theme,
                    "{locale}"
                );
            }
            let mut fresh = HostStore::load().unwrap();
            fresh.theme = ThemePreference::Dark;
            fresh.save().unwrap();
            app.refresh_hosts().unwrap();
            assert_eq!(ctx.theme(), egui::Theme::Dark);
        }
    }

    /// Re-runs the named test in a child process with its own data directory, so the real
    /// save path never touches this user's host list. Only the child gets `true`.
    pub(super) fn in_isolated_store(test: &str) -> bool {
        if std::env::var_os("CODEX_HOSTS_ISOLATED_TEST").is_some() {
            return true;
        }
        let directory =
            std::env::temp_dir().join(format!("codex-hosts-isolated-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads=1"])
            .env("CODEX_HOSTS_ISOLATED_TEST", "1")
            .env("CODEX_HOSTS_DATA_DIR", &directory)
            .output()
            .unwrap();
        fs::remove_dir_all(&directory).unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated test failed: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    pub(super) fn metadata_test_app(
        context: &egui::Context,
        locale: &str,
        profile: HostProfile,
    ) -> HostsApp {
        let editor = HostEditor {
            sudo: SudoDraft::default(),
            tag_input: String::new(),
            profile: profile.clone(),
            original: profile.clone(),
            password: Zeroizing::new(String::new()),
            key_passphrase: Zeroizing::new(String::new()),
            password_mode: PasswordMode::Password,
            saved_password_mode: None,
            password_read_error: None,
            has_key_passphrase: false,
            key_passphrase_read_error: None,
            show_required: false,
            focus_first_missing: false,
            network_device_forced_session: false,
            first_save: false,
            confirmed_persistence: None,
            draft: false,
            saving: false,
        };
        let mut store = HostStore::default();
        store.hosts.push(profile.clone());
        HostsApp {
            temporary: None,
            tray: None,
            exiting: false,
            hidden: false,
            tray_available: false,
            host_refresh_pending: false,
            store,
            catalog: Catalog::for_locale(Some(locale)),
            selected: Some(profile.id),
            editor: Some(editor),
            status: StatusMessage::info(""),
            version: version::VersionPopover::default(),
            activity: activity::ActivityPopover::default(),
            logging_panel: logging::LoggingPanel::default(),
            test_operations: HashMap::new(),
            probe_updates: Vec::new(),
            probe_save_retries: 0,
            probe_retry_at: None,
            test_states: HashMap::new(),
            testing_all: false,
            repaint_context: context.clone(),
            fingerprint_prompt: None,
            legacy_ssh_prompt: None,
            delete_prompt: false,
            persistence_prompt: None,
            import_window_open: false,
            file_picker: None,
            file_transfer: None,
            tunnels: {
                let repaint = context.clone();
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
            batch_export_window_open: false,
            transfer_prompt: None,
            sidebar_width: None,
            scroll_to_selected: false,
            launch: LaunchOptions::default(),
            callback_written: false,
            pending_callback: None,
            credential_services: None,
            unlock_prompt: None,
            approval_unlock: None,
            vault_job: None,
            onepassword: onepassword::OnePasswordUi::default(),
            pending_vault_save: None,
            vault_session: None,
            vault_state: None,
            setup_done: None,
            pending_switch: None,
            vault_policy_checked: None,
            vault_note: None,
            vault_problems: Vec::new(),
            collapsed_groups: host_list::GroupFolds::default(),
        }
    }

    /// Every painted text run with its clip rectangle.
    pub(super) fn painted_texts(
        shapes: &[egui::epaint::ClippedShape],
    ) -> Vec<(String, egui::Rect, egui::Rect)> {
        fn collect(
            shape: &egui::Shape,
            clip: egui::Rect,
            out: &mut Vec<(String, egui::Rect, egui::Rect)>,
        ) {
            match shape {
                egui::Shape::Text(text) => out.push((
                    text.galley.job.text.clone(),
                    text.galley.rect.translate(text.pos.to_vec2()),
                    clip,
                )),
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        collect(shape, clip, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        for shape in shapes {
            collect(&shape.shape, shape.clip_rect, &mut out);
        }
        out
    }

    fn layout_test_app(context: &egui::Context, locale: &str) -> HostsApp {
        let selected = HostProfile {
            alias: "production-web-frontend-01".into(),
            address: "web-frontend-01.internal.example.com".into(),
            description: "long description ".repeat(6),
            tags: vec!["production".into(), "web".into(), "frontend".into()],
            verified: true,
            ..Default::default()
        };
        let mut app = metadata_test_app(context, locale, selected);
        for index in 0..12 {
            // Alternate tagged and untagged hosts so uneven row heights would show up.
            app.store.hosts.push(HostProfile {
                alias: format!("host-{index}"),
                address: format!("10.0.{index}.1"),
                tags: if index % 2 == 0 {
                    vec!["lab".into()]
                } else {
                    Vec::new()
                },
                ..Default::default()
            });
        }
        app.set_status_key("status_ready");
        app
    }

    const WINDOW_SIZES: [[f32; 2]; 5] = [
        [820.0, 620.0],
        [1040.0, 760.0],
        [1280.0, 800.0],
        [1600.0, 1000.0],
        [1920.0, 1080.0],
    ];

    fn run_full_window(
        app: &mut HostsApp,
        context: &egui::Context,
        size: [f32; 2],
    ) -> egui::FullOutput {
        let mut output = None;
        for _ in 0..4 {
            output = Some(context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(size[0], size[1]),
                    )),
                    predicted_dt: 0.1,
                    ..Default::default()
                },
                |ui| app.render(ui),
            ));
        }
        output.unwrap()
    }

    fn assert_layout_invariants(
        app: &HostsApp,
        output: &egui::FullOutput,
        size: [f32; 2],
        label: &str,
    ) {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(size[0], size[1]));
        let texts = painted_texts(&output.shapes);
        assert!(!texts.is_empty(), "{label}: nothing painted");
        for (text, rect, clip) in &texts {
            let visible = rect.intersect(*clip);
            if visible.is_negative() {
                continue; // scrolled out of view
            }
            assert!(
                rect.left() >= clip.left() - 1.0 && rect.right() <= clip.right() + 1.0,
                "{label}: text {text:?} is cut horizontally: {rect:?} clip {clip:?}"
            );
            assert!(
                screen.contains_rect(visible),
                "{label}: text {text:?} leaves the window: {rect:?}"
            );
        }
        let find = |key: &str| {
            let wanted = app.catalog.text(key);
            texts
                .iter()
                .find(|(text, _, _)| text == wanted)
                .map(|(_, rect, _)| *rect)
                .unwrap_or_else(|| panic!("{label}: missing control {key}"))
        };
        let toolbar_y = find("credential_services").center().y;
        for key in ["tray_exit", "language"] {
            let rect = find(key);
            assert!(
                (rect.center().y - toolbar_y).abs() < 4.0,
                "{label}: toolbar control {key} wrapped to another row"
            );
        }
        // The list's own actions sit in a menu beside the list title.
        let menu = texts
            .iter()
            .find(|(text, _, _)| text == "⋯")
            .map(|(_, rect, _)| *rect)
            .unwrap_or_else(|| panic!("{label}: missing host actions menu"));
        assert!(
            menu.center().y > toolbar_y + 10.0,
            "{label}: menu below the toolbar"
        );
        assert!(
            menu.right() < size[0] * 0.5,
            "{label}: menu beside the host list"
        );
        let save = find("save");
        let test = find("test_connection");
        assert!(
            save.bottom() < size[1] - 20.0,
            "{label}: save button hidden"
        );
        assert!((save.center().y - test.center().y).abs() < 4.0);
        let status = find("status_ready");
        assert!(status.bottom() <= size[1] && status.top() > save.bottom());
        let list_title = texts
            .iter()
            .find(|(text, _, _)| text.starts_with(&format!("{} (", app.catalog.text("nav_title"))))
            .expect("host list title");
        assert!(
            list_title.1.left() < size[0] * 0.3,
            "{label}: list title {:?} at {:?}",
            list_title.0,
            list_title.1
        );
        assert!(find("section_basic").left() > list_title.1.right());
        let details_title = find("editor_edit_title");
        assert!(
            (list_title.1.center().y - details_title.center().y).abs() <= 3.0
                && (list_title.1.height() - details_title.height()).abs() <= 1.0,
            "{label}: pane title text must share a size and baseline"
        );
        // The row for the selected host must be readable in the list.
        assert!(
            texts
                .iter()
                .any(|(text, _, _)| text.starts_with("production-web"))
        );
        // Every list row must have the same pitch regardless of how many lines it fills.
        let mut alias_tops = texts
            .iter()
            .filter(|(text, rect, _)| text.starts_with("host-") && rect.left() < size[0] * 0.3)
            .map(|(_, rect, _)| rect.top())
            .collect::<Vec<_>>();
        alias_tops.sort_by(f32::total_cmp);
        let pitches = alias_tops
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .collect::<Vec<_>>();
        assert!(pitches.len() >= 3, "{label}: expected several visible rows");
        for pitch in &pitches {
            assert!(
                (pitch - pitches[0]).abs() < 1.0,
                "{label}: uneven row pitch {pitches:?}"
            );
        }
        // Design decision: two-column rows from 1040 up, stacked labels only near the minimum size.
        let alias_label = find("alias");
        let alias_field_top = texts
            .iter()
            .filter(|(text, rect, _)| {
                text == "production-web-frontend-01" && rect.left() > alias_label.left()
            })
            .map(|(_, rect, _)| rect.top())
            .fold(f32::MAX, f32::min);
        if size[0] >= 1040.0 {
            assert!(
                (alias_field_top - alias_label.top()).abs() < 12.0,
                "{label}: alias field should sit beside its label"
            );
        } else {
            assert!(
                alias_field_top > alias_label.bottom(),
                "{label}: alias field should stack under its label"
            );
        }
    }

    #[test]
    fn toolbar_shows_only_enabled_credential_services() {
        let ctx = egui::Context::default();
        configure_fonts(&ctx, "en");
        let mut app = layout_test_app(&ctx, "en");
        app.store.bitwarden.cli_path = Some("bw.exe".into());
        app.store.bitwarden.profile = Some(Default::default());
        app.store.onepassword.cli_path = Some("op.exe".into());
        app.store.onepassword.account = Some(Default::default());
        for (bitwarden, onepassword) in [(true, true), (false, true), (false, false), (true, false)]
        {
            app.store.bitwarden.enabled = bitwarden;
            app.store.onepassword.enabled = onepassword;
            let frame = run_full_window(&mut app, &ctx, WINDOW_SIZES[2]);
            let texts = painted_texts(&frame.shapes);
            for (name, enabled) in [("Bitwarden ·", bitwarden), ("1Password ·", onepassword)] {
                let visible = texts
                    .iter()
                    .any(|(text, rect, _)| rect.top() < 60.0 && text.contains(name));
                assert_eq!(visible, enabled, "{name}");
            }
        }
    }

    #[test]
    fn version_cell_toggles_across_the_entire_painted_footer_cell() {
        for (size, scale) in [(WINDOW_SIZES[0], 1.0), (WINDOW_SIZES[2], 1.5)] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(scale);
            configure_fonts(&ctx, "en");
            apply_style(&ctx);
            let mut app = layout_test_app(&ctx, "en");
            let shown = run_full_window(&mut app, &ctx, size);
            let label =
                find_text_rect(&shown.shapes, concat!("v", env!("CARGO_PKG_VERSION"))).unwrap();
            let bar = egui::containers::panel::PanelState::load(&ctx, egui::Id::new("status_bar"))
                .unwrap()
                .outer_rect;
            // Locate the visible divider, independently of the button's own hit rectangle.
            let divider = shown
                .shapes
                .iter()
                .filter_map(|shape| {
                    if let egui::Shape::LineSegment { points: [a, b], .. } = &shape.shape
                        && a.x == b.x
                        && a.x < label.left()
                        && a.y.min(b.y) <= label.center().y
                        && a.y.max(b.y) >= label.center().y
                        && a.y.min(b.y) >= bar.top() - 1.0
                    {
                        Some(a.x)
                    } else {
                        None
                    }
                })
                .max_by(f32::total_cmp)
                .expect("version cell divider");
            let cell = egui::Rect::from_min_max(egui::pos2(divider, bar.top()), bar.right_bottom());
            assert!(label.width() > 10.0 && cell.contains_rect(label));
            for x in [cell.left() + 1.0, label.center().x, cell.right() - 1.0] {
                for y in [cell.top() + 1.0, label.center().y, cell.bottom() - 1.0] {
                    let pos = egui::pos2(x, y);
                    for expected in [true, false] {
                        click_full_window(&mut app, &ctx, pos);
                        assert_eq!(
                            app.version.open, expected,
                            "click {pos:?}, cell {cell:?}, label {label:?}"
                        );
                    }
                }
            }
            click_full_window(
                &mut app,
                &ctx,
                egui::pos2(cell.left() - 12.0, cell.center().y),
            );
            assert!(
                !app.version.open,
                "the neighboring host count opened the popup"
            );
        }
    }

    fn click_full_window(app: &mut HostsApp, ctx: &egui::Context, pos: egui::Pos2) {
        // A native backend may deliver movement, press and release in separate frames.
        for event in click_events(pos) {
            let _ = ctx.run_ui(
                egui::RawInput {
                    events: vec![event],
                    ..Default::default()
                },
                |ui| app.render(ui),
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn version_cell_stays_clickable_beside_the_secret_editor_and_respects_modals() {
        let ctx = egui::Context::default();
        configure_fonts(&ctx, "en");
        apply_style(&ctx);
        let size = WINDOW_SIZES[2];
        let mut app = layout_test_app(&ctx, "en");
        let mut secrets = crate::temporary_secrets::isolated_test_app();
        secrets.visible = true;
        app.temporary = Some(secrets);
        let shown = run_full_window(&mut app, &ctx, size);
        let pos = find_text_rect(&shown.shapes, concat!("v", env!("CARGO_PKG_VERSION")))
            .unwrap()
            .center();
        let editor = ctx
            .memory(|m| m.area_rect(egui::Id::new("temporary_secrets_window")))
            .unwrap();
        assert!(!editor.contains(pos));
        click_full_window(&mut app, &ctx, pos);
        assert!(
            app.version.open,
            "the uncovered version number did not open beside the editor"
        );
        assert!(app.temporary.as_ref().unwrap().visible);

        app.import_window_open = true;
        run_full_window(&mut app, &ctx, size);
        click_full_window(&mut app, &ctx, pos);
        assert!(
            !app.version.open,
            "the version popup should yield to a modal"
        );
        app.import_window_open = false;
        run_full_window(&mut app, &ctx, size);
        click_full_window(&mut app, &ctx, pos);
        assert!(
            app.version.open,
            "the cell should respond after the modal closes"
        );
    }

    #[test]
    fn version_button_opens_an_anchored_popover_and_keeps_batch_selection() {
        let size = WINDOW_SIZES[0];
        for locale in ["en", "zh-CN", "zh-TW", "ja"] {
            let context = egui::Context::default();
            configure_fonts(&context, locale);
            apply_style(&context);
            let mut app = layout_test_app(&context, locale);
            app.batch_mode = true;
            let initial = run_full_window(&mut app, &context, size);
            let about =
                find_text_rect(&initial.shapes, concat!("v", env!("CARGO_PKG_VERSION"))).unwrap();
            assert!(
                about.left() > size[0] * 0.8 && about.top() > size[1] - 40.0,
                "{locale}"
            );
            assert!(find_text_rect(&initial.shapes, app.catalog.text("version_title")).is_none());

            let frame = |app: &mut HostsApp, events| {
                context.run_ui(
                    egui::RawInput {
                        events,
                        ..Default::default()
                    },
                    |ui| app.render(ui),
                )
            };
            frame(&mut app, click_events(about.center()));
            assert!(app.version.open, "{locale}");
            let shown = frame(&mut app, Vec::new());
            let dialog = context
                .memory(|memory| memory.area_rect(egui::Id::new("version_popover")))
                .unwrap();
            assert!(dialog.bottom() < about.top() && about.top() - dialog.bottom() < 25.0);
            assert!(dialog.left() < about.center().x && dialog.right() > about.center().x);
            for key in [
                "version_title",
                "version_local",
                "version_stable",
                "version_skill",
                "version_project",
            ] {
                let text = find_text_rect(&shown.shapes, app.catalog.text(key)).unwrap();
                assert!(dialog.contains_rect(text), "{locale} {key}");
            }
            let close = find_text_rect(&shown.shapes, app.catalog.text("close")).unwrap();
            assert!(dialog.contains_rect(close), "{locale}");
            let link = find_text_rect(&shown.shapes, app.catalog.text("version_project")).unwrap();
            let clicked = frame(&mut app, click_events(link.center()));
            assert!(clicked.platform_output.commands.iter().any(|command| matches!(
                command, egui::OutputCommand::OpenUrl(url) if url.url == env!("CARGO_PKG_REPOSITORY")
            )), "{locale}");
            let events = if matches!(locale, "en" | "zh-TW") {
                vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }]
            } else {
                let close = find_text_rect(&clicked.shapes, app.catalog.text("close")).unwrap();
                click_events(close.center())
            };
            frame(&mut app, events);
            assert!(!app.version.open, "{locale}: version popover still open");
            assert!(app.batch_mode, "{locale}: batch selection was cleared");
        }
    }

    #[test]
    #[cfg(windows)]
    fn activity_footer_shows_both_categories_filters_and_clears_at_minimum_size() {
        fn has_sentinel(shape: &egui::Shape) -> bool {
            match shape {
                egui::Shape::Text(text) => text.galley.job.text.contains("sentinel"),
                egui::Shape::Vec(items) => items.iter().any(has_sentinel),
                _ => false,
            }
        }
        let size = WINDOW_SIZES[0];
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let context = egui::Context::default();
            configure_fonts(&context, locale);
            apply_style(&context);
            let mut app = layout_test_app(&context, locale);
            app.batch_mode = true;
            let mut secrets = crate::temporary_secrets::isolated_test_app();
            crate::temporary_secrets::add_test_activity(&mut secrets);
            app.temporary = Some(secrets);
            let catalog = app.catalog.clone();
            let count = |key, value| catalog.format(key, &[("count", value)]);
            let frame = |app: &mut HostsApp, events| {
                let output = context.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size.into())),
                        events,
                        ..Default::default()
                    },
                    |ui| app.render(ui),
                );
                assert!(!output.shapes.iter().any(|shape| has_sentinel(&shape.shape)));
                output
            };
            let text =
                |output: &egui::FullOutput, label: &str| find_text_rect(&output.shapes, label);
            let panel_rect = || {
                context
                    .memory(|memory| memory.area_rect(egui::Id::new("activity_popover")))
                    .unwrap()
            };
            let panel_text = |output: &egui::FullOutput, label: &str| {
                let panel = panel_rect();
                output.shapes.iter().find_map(|shape| {
                    find_text_rect(std::slice::from_ref(shape), label).filter(|rect| {
                        panel.contains_rect(*rect) && shape.clip_rect.contains_rect(*rect)
                    })
                })
            };
            let initial = frame(&mut app, vec![]);
            let button_text = format!("●  {} ▴", count("activity_button_count", "3"));
            let button = text(&initial, &button_text).unwrap();
            let version = text(&initial, concat!("v", env!("CARGO_PKG_VERSION"))).unwrap();
            let footer =
                egui::containers::panel::PanelState::load(&context, egui::Id::new("status_bar"))
                    .unwrap()
                    .outer_rect;
            assert!(
                footer.contains_rect(button) && footer.contains_rect(version),
                "{locale}"
            );
            assert!(button.right() < version.left(), "{locale}");
            frame(&mut app, click_events(button.center()));
            let shown = frame(&mut app, vec![]);
            assert!(app.activity.open && !app.version.open, "{locale}");
            let panel = panel_rect();
            assert!(
                panel.bottom() < button.top()
                    && panel_text(&shown, catalog.text("activity_title")).is_some()
            );
            for label in [
                catalog.text("activity_host_badge").to_owned(),
                catalog.text("activity_secret_badge").to_owned(),
                catalog.format("activity_seconds_ago", &[("seconds", "0")]),
                "04:05:09".into(),
            ] {
                assert!(
                    panel_text(&shown, &label).is_some(),
                    "{locale}: {label}, panel {panel:?}"
                );
            }
            let hosts = text(&shown, &count("activity_hosts", "1")).unwrap();
            frame(&mut app, click_events(hosts.center()));
            let shown = frame(&mut app, vec![]);
            assert!(panel_text(&shown, catalog.text("activity_host_badge")).is_some());
            assert!(panel_text(&shown, catalog.text("activity_secret_badge")).is_none());
            let secrets = text(&shown, &count("activity_secrets", "2")).unwrap();
            frame(&mut app, click_events(secrets.center()));
            let shown = frame(&mut app, vec![]);
            assert!(panel_text(&shown, catalog.text("activity_host_badge")).is_none());
            assert!(panel_text(&shown, catalog.text("activity_secret_badge")).is_some());
            let all = text(&shown, &count("activity_all", "3")).unwrap();
            frame(&mut app, click_events(all.center()));
            let shown = frame(&mut app, vec![]);
            assert!(panel_text(&shown, catalog.text("activity_host_badge")).is_some());
            let clear = text(&shown, catalog.text("activity_clear")).unwrap();
            frame(&mut app, click_events(clear.center()));
            let shown = frame(&mut app, vec![]);
            assert!(app.activity.open);
            assert!(text(&shown, catalog.text("activity_clear")).is_none());
            assert!(panel_text(&shown, catalog.text("activity_host_badge")).is_none());
            assert!(text(&shown, catalog.text("temp_stop")).is_some());
            assert!(text(&shown, &count("activity_all", "1")).is_some());
            let hosts = text(&shown, &count("activity_hosts", "0")).unwrap();
            frame(&mut app, click_events(hosts.center()));
            let shown = frame(&mut app, vec![]);
            assert!(text(&shown, catalog.text("activity_empty")).is_some());
            frame(
                &mut app,
                vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
            assert!(!app.activity.open && app.batch_mode, "{locale}");

            frame(&mut app, click_events(version.center()));
            assert!(app.version.open);
            let shown = frame(&mut app, vec![]);
            let button_text = format!("●  {} ▴", count("activity_button_count", "1"));
            let button = text(&shown, &button_text).unwrap();
            frame(&mut app, click_events(button.center()));
            assert!(app.activity.open && !app.version.open, "{locale}");
            frame(&mut app, click_events(version.center()));
            assert!(!app.activity.open && app.version.open, "{locale}");
        }
    }

    #[test]
    fn batch_cancel_button_works_on_the_first_click_with_version_open() {
        for locale in ["en", "zh-CN", "zh-TW", "ja"] {
            let context = egui::Context::default();
            configure_fonts(&context, locale);
            apply_style(&context);
            let mut app = layout_test_app(&context, locale);
            app.begin_batch_mode();
            let initial = run_full_window(&mut app, &context, WINDOW_SIZES[0]);
            let about =
                find_text_rect(&initial.shapes, concat!("v", env!("CARGO_PKG_VERSION"))).unwrap();
            click_full_window(&mut app, &context, about.center());
            assert!(app.version.open, "{locale}");
            let shown = context.run_ui(Default::default(), |ui| app.render(ui));
            let cancel = find_text_rect(
                &shown.shapes,
                &format!("{}  (Esc)", app.catalog.text("cancel")),
            )
            .unwrap();
            let _ = context.run_ui(
                egui::RawInput {
                    events: click_events(cancel.center()),
                    ..Default::default()
                },
                |ui| app.render(ui),
            );
            assert!(!app.batch_mode, "{locale}: cancel required a second click");
            assert!(!app.version.open, "{locale}");
        }
    }

    #[test]
    fn full_window_layout_holds_at_every_size_and_locale() {
        for locale in ["en", "zh-CN", "zh-TW", "ja"] {
            for size in WINDOW_SIZES {
                let context = egui::Context::default();
                configure_fonts(&context, locale);
                apply_style(&context);
                let mut app = layout_test_app(&context, locale);
                let output = run_full_window(&mut app, &context, size);
                assert_layout_invariants(&app, &output, size, &format!("{locale} {size:?}"));
            }
        }
    }

    #[test]
    fn batch_mode_layout_holds_at_every_size_and_locale() {
        for locale in ["en", "zh-CN", "zh-TW", "ja"] {
            for size in WINDOW_SIZES {
                let context = egui::Context::default();
                configure_fonts(&context, locale);
                apply_style(&context);
                let mut app = layout_test_app(&context, locale);
                app.begin_batch_mode();
                app.batch_selected
                    .extend(app.store.hosts.iter().take(3).map(|host| host.id));
                let output = run_full_window(&mut app, &context, size);
                let label = format!("batch {locale} {size:?}");
                let texts = painted_texts(&output.shapes);
                for key in [
                    "deselect_all",
                    "select_all",
                    "export",
                    "transfer_button",
                    "delete",
                    "cancel",
                ] {
                    let wanted = app.catalog.text(key);
                    if key == "deselect_all" || key == "select_all" {
                        continue;
                    }
                    assert!(
                        texts.iter().any(|(text, _, _)| text.starts_with(wanted)),
                        "{label}: missing selection-bar control {key}"
                    );
                }
                let count = app
                    .catalog
                    .format("batch_selected_count", &[("count", "3")]);
                assert!(
                    texts.iter().any(|(text, _, _)| *text == count),
                    "{label}: count"
                );
                for (text, rect, clip) in &texts {
                    if rect.intersect(*clip).is_negative() {
                        continue;
                    }
                    assert!(
                        rect.right() <= clip.right() + 1.0,
                        "{label}: text {text:?} is cut horizontally"
                    );
                }
            }
        }
    }

    #[test]
    fn persistence_change_dialog_renders_and_cancel_reverts() {
        for locale in ["en", "zh-CN", "zh-TW", "ja"] {
            for size in WINDOW_SIZES {
                let context = egui::Context::default();
                configure_fonts(&context, locale);
                apply_style(&context);
                let mut app = layout_test_app(&context, locale);
                app.editor.as_mut().unwrap().profile.auth_persistence = AuthPersistence::Session;
                app.save(&context);
                assert!(
                    app.persistence_prompt.is_some(),
                    "{locale} {size:?}: changing persistence must ask first"
                );
                let output = run_full_window(&mut app, &context, size);
                let texts = painted_texts(&output.shapes);
                let label = format!("persistence dialog {locale} {size:?}");
                for key in [
                    "persistence_change_title",
                    "persistence_change_confirm",
                    "cancel",
                ] {
                    let wanted = app.catalog.text(key);
                    assert!(
                        texts.iter().any(|(text, _, _)| text.starts_with(wanted)),
                        "{label}: missing {key}"
                    );
                }
                let warning = app.catalog.text("persistence_warning_ssh");
                assert!(
                    texts
                        .iter()
                        .any(|(text, _, _)| text.contains(&warning[..12])),
                    "{label}: relaxing must repeat the warning"
                );
                for (text, rect, clip) in &texts {
                    if rect.intersect(*clip).is_negative() {
                        continue;
                    }
                    assert!(
                        rect.right() <= clip.right() + 1.0,
                        "{label}: text {text:?} is cut horizontally"
                    );
                }
                app.apply_persistence_choice(false, &context);
                let editor = app.editor.as_ref().unwrap();
                assert_eq!(editor.profile.auth_persistence, AuthPersistence::PerCall);
                assert!(app.persistence_prompt.is_none());
                assert_eq!(
                    app.store.hosts[0].auth_persistence,
                    AuthPersistence::PerCall,
                    "{label}: cancel writes nothing"
                );
            }
        }
    }

    #[test]
    fn a_new_host_confirms_its_proposed_persistence_on_first_save() {
        let context = egui::Context::default();
        configure_fonts(&context, "en");
        apply_style(&context);
        let mut app = layout_test_app(&context, "en");
        // Built in memory: new_host() would write the store to the real data directory.
        let profile = HostProfile::new("fresh-box".into());
        app.store.hosts.push(profile.clone());
        app.selected = Some(profile.id);
        app.editor = Some(HostEditor::fresh(profile));
        {
            let editor = app.editor.as_mut().unwrap();
            assert_eq!(editor.profile.auth_persistence, AuthPersistence::Session);
            editor.profile.address = "10.0.0.9".into();
            editor.profile.username = "deploy".into();
            editor.profile.ssh_auth = SshAuth::Password;
            editor.password_mode = PasswordMode::NoPassword;
        }
        app.save(&context);
        let prompt = app.persistence_prompt.as_ref().expect("first save asks");
        assert_eq!(prompt.from, None);
        assert_eq!(prompt.to, AuthPersistence::Session);
        let output = run_full_window(&mut app, &context, [1280.0, 800.0]);
        let texts = painted_texts(&output.shapes);
        for key in ["persistence_first_title", "persistence_first_confirm"] {
            let wanted = app.catalog.text(key);
            assert!(
                texts.iter().any(|(text, _, _)| text.starts_with(wanted)),
                "missing {key}"
            );
        }
        app.apply_persistence_choice(false, &context);
        let editor = app.editor.as_ref().unwrap();
        assert_eq!(
            editor.profile.auth_persistence,
            AuthPersistence::Session,
            "cancelling a first save keeps the proposed value in the form"
        );
        assert!(
            app.store
                .hosts
                .iter()
                .all(|host| host.auth_persistence == AuthPersistence::PerCall),
            "nothing relaxed was written"
        );
    }

    #[test]
    fn filtered_bulk_selection_never_keeps_hidden_hosts() {
        let visible = HostProfile {
            tags: vec!["prod".into()],
            ..Default::default()
        };
        let hidden = HostProfile::default();
        let filter = crate::model::HostFilter {
            search: String::new(),
            tags: vec!["PROD".into()],
        };
        let mut store = HostStore::default();
        let mut disabled = HostProfile::new("hidden vault".into());
        disabled.tags = visible.tags.clone();
        disabled.vault = Some(VaultHostRef {
            item_id: disabled.id,
            provider: VaultProvider::Bitwarden,
            ..Default::default()
        });
        store.bitwarden.enabled = false;
        store.hosts = vec![disabled.clone(), visible.clone(), hidden.clone()];
        let mut selected = HashSet::from([hidden.id]);
        toggle_visible_selection(&store, &filter, &mut selected);
        assert_eq!(selected, HashSet::from([visible.id]));
        toggle_visible_selection(&store, &filter, &mut selected);
        assert!(selected.is_empty());
        selected.extend([visible.id, hidden.id, disabled.id]);
        retain_visible_selection(&store, &filter, &mut selected);
        assert_eq!(selected, HashSet::from([visible.id]));
    }

    #[test]
    fn probe_updates_and_settings_merge_with_an_external_writer() {
        if !in_isolated_store("ui::tests::probe_updates_and_settings_merge_with_an_external_writer")
        {
            return;
        }
        let context = egui::Context::default();
        let host = HostProfile {
            alias: "tested".into(),
            host_fingerprint: Some("SHA256:old".into()),
            ..Default::default()
        };
        let mut app = metadata_test_app(&context, "en", host.clone());
        app.store.save().unwrap();
        let mut external = HostStore::load().unwrap();
        external.preferred_locale = Some("ja".into());
        external.hosts[0].description = "external edit".into();
        external.hosts[0].host_key_last_verified_unix = Some(100);
        external
            .hosts
            .push(HostProfile::new("external host".into()));
        external.save().unwrap();

        app.mutate_store(|store| {
            store.temporary_call_approval = false;
            Ok(())
        })
        .unwrap();
        let mut external = HostStore::load().unwrap();
        assert_eq!(external.preferred_locale.as_deref(), Some("ja"));
        assert!(!external.temporary_call_approval);
        external.onepassword.login_cache_minutes = 21;
        external.save().unwrap();

        app.probe_updates.push(ProbeUpdate {
            snapshot: Arc::new(vec![host.clone()]),
            refreshed: Vec::new(),
            verified: vec![VerifiedHostKey {
                host_id: host.id,
                alias: host.alias,
                fingerprint: "SHA256:old".into(),
                algorithm: "ssh-ed25519".into(),
                verified_at_unix: 80,
            }],
        });
        app.poll_tests();
        let stored = HostStore::load().unwrap();
        assert!(stored.hosts[0].verified);
        assert_eq!(stored.hosts[0].host_key_last_verified_unix, Some(100));
        assert_eq!(stored.hosts[0].description, "external edit");
        assert_eq!(stored.hosts[1].alias, "external host");
        assert_eq!(stored.onepassword.login_cache_minutes, 21);
    }

    #[test]
    fn picker_keeps_one_worker_and_applies_its_result_on_poll() {
        let context = egui::Context::default();
        let mut app = metadata_test_app(&context, "en", HostProfile::new("local".into()));
        let (release, wait) = mpsc::channel();
        app.start_file_picker(
            move || wait.recv().unwrap(),
            |app, path| {
                app.editor.as_mut().unwrap().profile.private_key_path = path.display().to_string()
            },
        );
        app.start_file_picker(
            || panic!("second picker started"),
            |_, _| panic!("second picker applied"),
        );
        app.poll_file_picker();
        assert!(app.file_picker.is_some());
        release.send(Some(PathBuf::from("test-key"))).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while app.file_picker.is_some() && Instant::now() < deadline {
            std::thread::yield_now();
            app.poll_file_picker();
        }
        assert!(app.file_picker.is_none());
        assert_eq!(
            app.editor.as_ref().unwrap().profile.private_key_path,
            "test-key"
        );
    }

    #[test]
    fn refresh_preserves_dirty_drafts_and_reloads_clean_or_deleted_hosts() {
        let original = HostProfile::new("original".into());
        let mut store = HostStore::default();
        store.hosts.push(original.clone());
        let mut selected = Some(original.id);
        let mut editor = Some(HostEditor::load(original.clone()));
        store.hosts[0].address = "external.example".into();
        reconcile_host_editor(&mut editor, &mut selected, &store);
        assert_eq!(editor.as_ref().unwrap().profile.address, "external.example");
        editor.as_mut().unwrap().profile.alias = "unrelated-local-draft".into();
        store
            .hosts
            .push(HostProfile::new("another-window-host".into()));
        reconcile_host_editor(&mut editor, &mut selected, &store);
        assert!(editor.as_ref().unwrap().matches_stored_original(&store));
        editor.as_mut().unwrap().profile.alias = "unsaved-draft".into();
        editor
            .as_mut()
            .unwrap()
            .password
            .push_str("synthetic-draft");
        store.hosts[0].address = "newer.example".into();
        reconcile_host_editor(&mut editor, &mut selected, &store);
        let draft = editor.as_ref().unwrap();
        assert_eq!(draft.profile.alias, "unsaved-draft");
        assert_eq!(draft.password.as_str(), "synthetic-draft");
        assert!(!draft.matches_stored_original(&store));
        // Explicitly discarding the draft allows the current stored profile to be loaded.
        editor = None;
        reconcile_host_editor(&mut editor, &mut selected, &store);
        assert!(editor.as_ref().unwrap().matches_stored_original(&store));
        store.hosts.clear();
        reconcile_host_editor(&mut editor, &mut selected, &store);
        assert!(editor.is_none());
        assert!(selected.is_none());
    }

    #[test]
    fn connection_changes_and_new_credentials_invalidate_test_results() {
        let profile = HostProfile {
            address: "127.0.0.1".to_owned(),
            ..HostProfile::default()
        };
        let mut editor = HostEditor {
            tag_input: String::new(),
            sudo: SudoDraft::default(),
            profile: profile.clone(),
            original: profile,
            password: Zeroizing::new(String::new()),
            key_passphrase: Zeroizing::new(String::new()),
            password_mode: PasswordMode::Password,
            saved_password_mode: Some(PasswordMode::Password),
            password_read_error: None,
            has_key_passphrase: false,
            key_passphrase_read_error: None,
            show_required: false,
            focus_first_missing: false,
            network_device_forced_session: false,
            first_save: false,
            confirmed_persistence: None,
            draft: false,
            saving: false,
        };
        assert!(!editor.test_result_is_stale());
        editor.password.push_str("replacement");
        assert!(editor.test_result_is_stale());
        editor.password.clear();
        editor.saved_password_mode = None;
        assert!(editor.password_value_missing());
        assert!(!editor.should_store_password());
        editor.password_mode = PasswordMode::NoPassword;
        assert!(editor.should_store_password());
        assert!(editor.test_result_is_stale());
        editor.saved_password_mode = Some(PasswordMode::NoPassword);
        assert!(!editor.should_store_password());
        editor.password_mode = PasswordMode::Password;
        assert!(editor.password_value_missing());
        editor.password_read_error = Some("credential lookup failed".to_owned());
        assert!(!editor.should_store_password());
        editor.password.push_str("explicit replacement");
        assert!(editor.should_store_password());
        editor.password.clear();
        editor.profile.address = "127.0.0.2".to_owned();
        assert!(editor.test_result_is_stale());
    }

    #[test]
    fn changing_login_user_requires_its_password_or_clears_the_old_password_for_key_login() {
        let context = egui::Context::default();
        let profile = HostProfile {
            username: "alice".into(),
            ..Default::default()
        };
        let mut app = metadata_test_app(&context, "en", profile);
        let editor = app.editor.as_mut().unwrap();
        editor.saved_password_mode = Some(PasswordMode::Password);
        assert!(!editor.password_value_missing());
        editor.profile.username = " alice ".into();
        assert!(!editor.password_value_missing());
        editor.profile.username = "bob".into();
        assert!(editor.password_value_missing());
        editor.password.push_str("bob login token");
        assert!(!editor.password_value_missing());
        assert!(editor.should_store_password());
        assert!(!editor.should_clear_login_password());
        editor.password.clear();
        for auth in [SshAuth::PrivateKey, SshAuth::SshAgent] {
            editor.profile.ssh_auth = auth;
            assert!(!editor.password_value_missing());
            assert!(editor.should_clear_login_password());
            editor.profile.username = "alice".into();
            assert!(!editor.should_clear_login_password());
            editor.profile.username = "bob".into();
        }
        editor.profile.ssh_auth = SshAuth::Password;
        editor.password_mode = PasswordMode::NoPassword;
        editor.saved_password_mode = Some(PasswordMode::NoPassword);
        assert!(!editor.password_value_missing());
        assert!(editor.should_store_password());
        assert!(!editor.should_clear_login_password());
    }

    #[test]
    fn user_password_drafts_allow_passwordless_rename_without_reusing_old_secrets() {
        let context = egui::Context::default();
        let id = Uuid::new_v4();
        let mut profile = HostProfile::default();
        profile.advanced.sudo = Some(crate::model::SudoSettings {
            enabled: true,
            credentials: vec![crate::model::SudoCredential {
                id,
                username: "alice".into(),
            }],
        });
        let mut app = metadata_test_app(&context, "en", profile);
        let editor = app.editor.as_mut().unwrap();
        assert!(editor.sudo_updates().unwrap().is_empty());
        editor.profile.advanced.sudo.as_mut().unwrap().credentials[0].username = "bob".into();
        assert!(editor.sudo_updates().unwrap().is_empty());
        let (passwordless, updates) = editor.sudo_changes().unwrap();
        assert_ne!(passwordless.unwrap().credentials[0].id, id);
        assert_eq!(updates.len(), 1);
        assert!(matches!(updates[0], (CredentialKind::SudoPassword(record), None) if record == id));
        editor
            .sudo
            .passwords
            .insert(id, Zeroizing::new("  ".into()));
        assert_eq!(
            editor.sudo_updates().unwrap()[0]
                .1
                .as_ref()
                .unwrap()
                .as_str(),
            "  "
        );
        assert!(editor.has_unsaved_changes());
        let (renamed, updates) = editor.sudo_changes().unwrap();
        let replacement = renamed.unwrap().credentials[0].id;
        assert_ne!(replacement, id);
        assert!(
            updates
                .iter()
                .any(|(kind, value)| *kind == CredentialKind::SudoPassword(id) && value.is_none())
        );
        assert!(updates.iter().any(|(kind, value)| *kind
            == CredentialKind::SudoPassword(replacement)
            && value.as_ref().is_some_and(|value| value.as_str() == "  ")));
        editor.profile.advanced.sudo.as_mut().unwrap().credentials[0].username = "alice".into();
        editor.sudo.passwords.clear();
        editor.sudo.cleared.insert(id);
        assert!(editor.sudo_updates().unwrap()[0].1.is_none());
        editor.sudo.cleared.clear();
        editor
            .profile
            .advanced
            .sudo
            .as_mut()
            .unwrap()
            .credentials
            .clear();
        let updates = editor.sudo_updates().unwrap();
        assert_eq!(updates.len(), 1);
        assert!(matches!(updates[0], (CredentialKind::SudoPassword(record), None) if record == id));
    }

    #[test]
    fn closing_a_new_codex_editor_keeps_its_prefilled_profile() {
        if !in_isolated_store("ui::tests::closing_a_new_codex_editor_keeps_its_prefilled_profile") {
            return;
        }
        let alias = "editor-fixture";
        let address = "editor.example.invalid";
        let result_path = crate::storage::data_directory()
            .unwrap()
            .join("result.json");
        let launch = LaunchOptions {
            codex_edit: true,
            prefill: Prefill {
                alias: Some(alias.into()),
                address: Some(address.into()),
                ..Default::default()
            },
            result_path: Some(result_path.clone()),
            ..Default::default()
        };
        let context = eframe::CreationContext::_new_kittest(egui::Context::default());
        let app = HostsApp::new(&context, launch).unwrap();
        let stored = HostStore::load().unwrap();
        let profile = stored.find_alias(alias).unwrap();
        assert_eq!(profile.address, address);
        assert!(!result_path.exists());

        drop(app);
        let result: serde_json::Value =
            serde_json::from_slice(&fs::read(result_path).unwrap()).unwrap();
        assert_eq!(result["status"], "cancelled");
        assert_eq!(result["alias"], alias);
        assert_eq!(HostStore::load().unwrap().find_alias(alias), Some(profile));
    }

    #[test]
    fn committed_callback_outcomes_cannot_be_downgraded() {
        assert!(should_replace_callback("cancelled", "saved"));
        assert!(should_replace_callback("saved", "saved"));
        assert!(should_replace_callback("saved", "trusted"));
        assert!(!should_replace_callback("saved", "cancelled"));
        assert!(!should_replace_callback("trusted", "saved"));
        assert!(!should_replace_callback("trusted", "cancelled"));
    }

    #[test]
    fn repeated_host_verification_updates_last_verified_and_requires_save() {
        let id = Uuid::new_v4();
        let mut host = HostProfile {
            id,
            host_fingerprint: Some("SHA256:example".to_owned()),
            host_key_algorithm: Some("ssh-ed25519".to_owned()),
            host_key_first_seen_unix: Some(10),
            host_key_last_verified_unix: Some(20),
            verified: true,
            ..HostProfile::default()
        };
        let verified = VerifiedHostKey {
            host_id: id,
            alias: "example".to_owned(),
            fingerprint: "SHA256:example".to_owned(),
            algorithm: "ssh-ed25519".to_owned(),
            verified_at_unix: 30,
        };

        assert!(apply_verified_host_key(&mut host, &verified));
        assert_eq!(host.host_key_first_seen_unix, Some(10));
        assert_eq!(host.host_key_last_verified_unix, Some(30));
        assert!(!apply_verified_host_key(&mut host, &verified));

        let stale = VerifiedHostKey {
            verified_at_unix: 25,
            ..verified.clone()
        };
        assert!(!apply_verified_host_key(&mut host, &stale));
        assert_eq!(host.host_key_last_verified_unix, Some(30));

        let unchanged = host.clone();
        let mismatched = VerifiedHostKey {
            fingerprint: "SHA256:different".to_owned(),
            verified_at_unix: 40,
            ..verified
        };
        assert!(!apply_verified_host_key(&mut host, &mismatched));
        assert_eq!(host, unchanged);
    }

    #[test]
    fn rollback_errors_preserve_the_primary_failure() {
        assert_eq!(
            with_rollback_error("delete failed".to_owned(), None),
            "delete failed"
        );
        assert_eq!(
            with_rollback_error(
                "delete failed".to_owned(),
                Some("restore failed".to_owned())
            ),
            "delete failed; rollback failed: restore failed"
        );
    }

    #[test]
    fn batch_delete_trashes_vault_items_before_their_mirrors_go() {
        if !in_isolated_store("ui::tests::batch_delete_trashes_vault_items_before_their_mirrors_go")
        {
            return;
        }
        let _guard = credentials::test_lock();
        let context = egui::Context::default();
        let local = HostProfile::new("local".to_owned());
        let mut vault = HostProfile::new("vault".to_owned());
        vault.vault = Some(VaultHostRef {
            provider: VaultProvider::OnePassword,
            item_id: vault.id,
            external_id: Some("op-item".to_owned()),
            item_name: "vault".to_owned(),
            revision_date: "1".to_owned(),
        });
        vault.jump_host = Some(local.id);
        let mut app = metadata_test_app(&context, "en", local.clone());
        let other = HostProfile::new("other".into());
        app.store.hosts.extend([vault.clone(), other.clone()]);
        app.select(other.id);
        app.editor.as_mut().unwrap().tag_input = "unsaved".into();
        app.store.save().unwrap();
        app.batch_mode = true;
        app.batch_selected.extend([local.id, vault.id]);

        app.remove_batch();
        let ids: Vec<Uuid> = app.store.hosts.iter().map(|host| host.id).collect();
        assert_eq!(
            ids,
            [local.id, vault.id, other.id],
            "local deletion waits for the item"
        );
        assert!(app.vault_job_running(), "the item goes on a worker");
        assert_eq!(
            app.status.text,
            app.catalog
                .format("batch_deleting_items", &[("count", "1")])
        );
        app.vault_job = None;

        app.finish_batch_vault_delete(
            transfer::RemovalReport {
                removed: Vec::new(),
                failed: vec![("vault".to_owned(), "refused".to_owned())],
            },
            &[local.id],
        );
        assert_eq!(
            app.store.hosts.len(),
            3,
            "the surviving vault host keeps its local jump"
        );
        assert_eq!(app.status.kind, StatusKind::Error);

        app.finish_batch_vault_delete(
            transfer::RemovalReport {
                removed: vec![vault.id],
                failed: Vec::new(),
            },
            &[local.id],
        );
        assert_eq!(app.store.hosts.as_slice(), std::slice::from_ref(&other));
        assert_eq!(HostStore::load().unwrap().hosts, [other]);
        assert_eq!(app.editor.as_ref().unwrap().tag_input, "unsaved");
        assert_eq!(app.status.text, app.catalog.text("batch_deleted"));
    }

    #[test]
    fn batch_delete_rejects_selected_jump_host_used_by_unselected_host() {
        let jump = HostProfile::new("jump".to_owned());
        let mut target = HostProfile::new("target".to_owned());
        target.jump_host = Some(jump.id);
        let selected = HashSet::from([jump.id]);
        assert!(batch_has_external_dependents(&[jump, target], &selected));
    }

    #[test]
    fn batch_select_all_requires_every_saved_host() {
        let first = HostProfile::default();
        let second = HostProfile::default();
        assert!(!batch_all_selected(&[], &HashSet::new()));
        assert!(!batch_all_selected(
            &[first.clone(), second.clone()],
            &HashSet::from([first.id])
        ));
        assert!(batch_all_selected(
            &[first.clone(), second.clone()],
            &HashSet::from([first.id, second.id])
        ));
    }

    #[test]
    fn export_file_names_advance_without_reusing_the_default() {
        assert_eq!(export_file_name(0), "codex-hosts-export.csv");
        assert_eq!(export_file_name(1), "codex-hosts-export-1.csv");
        assert_eq!(export_file_name(2), "codex-hosts-export-2.csv");
    }

    #[test]
    fn directory_export_advances_without_overwriting() {
        let directory = std::env::temp_dir().join(format!("codex-hosts-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let original = directory.join(export_file_name(0));
        fs::write(&original, b"original").unwrap();

        let exported = write_unique_export(&directory, b"new").unwrap();
        assert_eq!(exported, directory.join(export_file_name(1)));
        assert_eq!(fs::read(&original).unwrap(), b"original");
        assert_eq!(fs::read(&exported).unwrap(), b"new");

        fs::remove_file(original).unwrap();
        fs::remove_file(exported).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn imported_credentials_follow_the_selected_authentication_method() {
        let password_host = import::ImportedHost {
            profile: HostProfile::default(),
            password: Zeroizing::new("example-password".to_owned()),
            key_passphrase: Zeroizing::new("ignored-passphrase".to_owned()),
        };
        assert_eq!(
            imported_credential(&password_host),
            Some((CredentialKind::Password, "example-password"))
        );

        let key_host = import::ImportedHost {
            profile: HostProfile {
                ssh_auth: SshAuth::PrivateKey,
                ..HostProfile::default()
            },
            password: Zeroizing::new("ignored-password".to_owned()),
            key_passphrase: Zeroizing::new("example-passphrase".to_owned()),
        };
        assert_eq!(
            imported_credential(&key_host),
            Some((CredentialKind::KeyPassphrase, "example-passphrase"))
        );

        let agent_host = import::ImportedHost {
            profile: HostProfile {
                ssh_auth: SshAuth::SshAgent,
                ..HostProfile::default()
            },
            password: Zeroizing::new("ignored-password".to_owned()),
            key_passphrase: Zeroizing::new("ignored-passphrase".to_owned()),
        };
        assert_eq!(imported_credential(&agent_host), None);
    }

    #[test]
    fn stale_close_cannot_override_restore_or_explicit_exit() {
        assert!(should_hide_to_tray(true, false, false, false, false));
        assert!(!should_hide_to_tray(true, false, false, true, false));
        assert!(!should_hide_to_tray(true, false, false, false, true));
        assert!(!should_hide_to_tray(true, false, true, false, false));
        assert!(!should_hide_to_tray(true, true, false, false, false));
    }

    fn render_texts(app: &mut HostsApp, context: &egui::Context) -> Vec<String> {
        let mut texts = Vec::new();
        for _ in 0..3 {
            let output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1100.0, 760.0),
                    )),
                    ..Default::default()
                },
                |ui| app.render(ui),
            );
            texts = painted_texts(&output.shapes)
                .into_iter()
                .map(|(text, _, _)| text)
                .collect();
        }
        texts
    }

    #[test]
    fn unsaved_edits_ask_before_the_form_moves_elsewhere() {
        let context = egui::Context::default();
        theme::configure_fonts(&context, "en");
        let first = HostProfile::new("first".into());
        let second = HostProfile::new("second".into());
        let mut app = metadata_test_app(&context, "en", first.clone());
        app.store.hosts.push(second.clone());

        // Nothing typed: the form just moves.
        app.switch_editor(EditorSwitch::Select(second.id));
        assert_eq!(app.selected, Some(second.id));
        assert!(app.pending_switch.is_none());

        app.switch_editor(EditorSwitch::Select(first.id));
        app.editor.as_mut().unwrap().profile.description = "typed".into();
        for next in [
            EditorSwitch::Select(second.id),
            EditorSwitch::Test(second.id),
            EditorSwitch::Delete(second.id),
            EditorSwitch::New(host_list::HostGroup::Local),
        ] {
            app.switch_editor(next);
            assert_eq!(
                app.pending_switch,
                Some(next),
                "{next:?} waits for a choice"
            );
            assert_eq!(app.selected, Some(first.id), "{next:?} keeps the form");
            assert_eq!(app.editor.as_ref().unwrap().profile.description, "typed");
            let texts = render_texts(&mut app, &context);
            assert!(
                texts
                    .iter()
                    .any(|text| text == app.catalog.text("unsaved_switch_message")),
                "{next:?}: the dialog explains"
            );
            app.pending_switch = None;
        }
        // Clicking the open host again keeps the form and its edits.
        app.switch_editor(EditorSwitch::Select(first.id));
        assert!(app.pending_switch.is_none());
        assert_eq!(app.editor.as_ref().unwrap().profile.description, "typed");

        // Discarding goes where the user asked.
        app.switch_editor(EditorSwitch::Select(second.id));
        let next = app.pending_switch.take().unwrap();
        app.apply_switch(next);
        assert_eq!(app.selected, Some(second.id));
        assert!(!app.editor.as_ref().unwrap().has_unsaved_changes());
    }

    #[test]
    fn the_status_bar_counts_hosts_per_ready_store() {
        let context = egui::Context::default();
        theme::configure_fonts(&context, "en");
        let mut app = metadata_test_app(&context, "en", HostProfile::new("local".into()));
        for (alias, provider) in [
            ("vaulted", VaultProvider::Bitwarden),
            ("op-host", VaultProvider::OnePassword),
        ] {
            let mut host = HostProfile::new(alias.into());
            host.vault = Some(VaultHostRef {
                item_id: host.id,
                item_name: alias.into(),
                provider,
                ..Default::default()
            });
            app.store.hosts.push(host);
        }
        let part = |app: &HostsApp, key: &str| {
            app.catalog.format(
                "host_count_part",
                &[("name", app.catalog.text(key)), ("count", "1")],
            )
        };
        let texts = render_texts(&mut app, &context);
        assert!(
            texts.contains(&app.catalog.format("host_count", &[("count", "3")])),
            "nothing set up, one plain count: {texts:?}"
        );

        app.store.bitwarden.cli_path = Some(PathBuf::from("C:/bw/bw.exe"));
        app.store.bitwarden.profile = Some(crate::model::BitwardenProfile::default());
        app.store.onepassword.cli_path = Some(PathBuf::from("C:/op/op.exe"));
        app.store.onepassword.account = Some(crate::model::OnePasswordAccount::default());
        let texts = render_texts(&mut app, &context);
        let all = [
            part(&app, "host_count_local"),
            part(&app, "group_bitwarden"),
            part(&app, "group_onepassword"),
        ]
        .join(" · ");
        assert!(texts.contains(&all), "{texts:?}");

        // A service switched off is hidden and not counted.
        app.store.bitwarden.enabled = false;
        let texts = render_texts(&mut app, &context);
        let two = [
            part(&app, "host_count_local"),
            part(&app, "group_onepassword"),
        ]
        .join(" · ");
        assert!(texts.contains(&two), "{texts:?}");
        app.store.onepassword.enabled = false;
        let texts = render_texts(&mut app, &context);
        assert!(
            texts.contains(&app.catalog.format("host_count", &[("count", "1")])),
            "{texts:?}"
        );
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

#[cfg(test)]
mod persistence_confirmation_tests {
    use super::*;

    #[test]
    fn toggling_device_mode_keeps_default_and_manual_session_choices() {
        let _lock = credentials::test_lock();
        let fresh = HostEditor::fresh(HostProfile::default());
        let mut manual = HostEditor::load(HostProfile::default());
        manual.profile.auth_persistence = AuthPersistence::Session;
        for mut editor in [fresh, manual] {
            editor.set_network_device(true);
            assert!(!editor.network_device_forced_session);
            editor.set_network_device(false);
            assert_eq!(editor.profile.auth_persistence, AuthPersistence::Session);
        }
    }

    #[test]
    fn network_device_proposes_retention_without_overwriting_user_limits() {
        for protocol in [Protocol::Ssh, Protocol::Telnet] {
            let mut profile = HostProfile {
                protocol,
                ..Default::default()
            };
            profile.advanced.max_channels = Some(6);
            let mut editor = HostEditor::load(profile);
            assert!(!editor.profile.advanced.network_device);
            editor.set_network_device(true);
            assert_eq!(editor.profile.advanced.max_channels(), 1);
            assert_eq!(
                editor.persistence_change(),
                Some((Some(AuthPersistence::PerCall), AuthPersistence::Session))
            );
            assert!(editor.test_result_is_stale());
            let saved: HostProfile =
                serde_json::from_value(serde_json::to_value(&editor.profile).unwrap()).unwrap();
            assert!(saved.advanced.network_device);
            assert_eq!(saved.effective_auth_persistence(), AuthPersistence::Session);
            editor.set_network_device(false);
            assert_eq!(editor.profile.advanced.max_channels(), 6);
            assert_eq!(
                editor.profile.effective_auth_persistence(),
                AuthPersistence::PerCall
            );
            assert_eq!(editor.persistence_change(), None);
        }
        let mut editor = HostEditor::load(HostProfile {
            auth_persistence: AuthPersistence::Idle { minutes: 7 },
            ..Default::default()
        });
        editor.set_network_device(true);
        assert_eq!(editor.persistence_change(), None);
        assert_eq!(
            editor.profile.effective_auth_persistence(),
            AuthPersistence::Idle { minutes: 7 }
        );
    }

    #[test]
    fn persistence_is_confirmed_on_first_save_and_on_every_change() {
        let mut saved = HostEditor::load(HostProfile::new("box".into()));
        assert_eq!(saved.persistence_change(), None);
        saved.profile.auth_persistence = AuthPersistence::Session;
        assert_eq!(
            saved.persistence_change(),
            Some((Some(AuthPersistence::PerCall), AuthPersistence::Session))
        );
        saved.confirmed_persistence = Some(AuthPersistence::Session);
        assert_eq!(saved.persistence_change(), None);
        saved.profile.auth_persistence = AuthPersistence::Idle { minutes: 5 };
        assert!(
            saved.persistence_change().is_some(),
            "a different value asks again"
        );
        saved.profile.auth_persistence = AuthPersistence::PerCall;
        assert_eq!(
            saved.persistence_change(),
            None,
            "back to the original is no change"
        );

        let mut relaxed = HostProfile::new("kept".into());
        relaxed.auth_persistence = AuthPersistence::Session;
        let mut tightening = HostEditor::load(relaxed);
        tightening.profile.auth_persistence = AuthPersistence::PerCall;
        assert!(
            tightening.persistence_change().is_some(),
            "either direction is confirmed"
        );

        let mut fresh = HostEditor::fresh(HostProfile::new("new".into()));
        assert_eq!(
            fresh.profile.auth_persistence,
            AuthPersistence::Session,
            "a new SSH host proposes keeping the session"
        );
        assert_eq!(
            fresh.original.auth_persistence,
            AuthPersistence::PerCall,
            "the stored draft stays per-call until confirmed"
        );
        assert_eq!(
            fresh.persistence_change(),
            Some((None, AuthPersistence::Session)),
            "the first save confirms the proposed value"
        );
        fresh.profile.auth_persistence = AuthPersistence::PerCall;
        assert_eq!(
            fresh.persistence_change(),
            Some((None, AuthPersistence::PerCall)),
            "the first save confirms even the strict value"
        );
        fresh.confirmed_persistence = Some(AuthPersistence::PerCall);
        assert_eq!(fresh.persistence_change(), None);

        let mut telnet = HostProfile::new("tel".into());
        telnet.protocol = Protocol::Telnet;
        let fresh_telnet = HostEditor::fresh(telnet.clone());
        assert_eq!(
            fresh_telnet.profile.auth_persistence,
            AuthPersistence::PerCall
        );
        let mut telnet = HostEditor::load(telnet);
        telnet.profile.auth_persistence = AuthPersistence::Session;
        assert_eq!(telnet.persistence_change(), None);
    }
}

#[cfg(test)]
mod time_tests {
    #[test]
    fn unix_timestamps_render_as_utc_dates() {
        assert_eq!(super::format_unix_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(
            super::format_unix_utc(1_758_500_000),
            "2025-09-22 00:13 UTC"
        );
    }
}
