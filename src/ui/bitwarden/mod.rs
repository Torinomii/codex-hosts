//! Bitwarden in the window: the credential-services dialog (account setup
//! wizard, vault status, the folder's items, settings), the window's vault
//! jobs (the folder refresh here; saves, deletes and transfers for every
//! password manager through [`super::vaults`]), and the master-password
//! prompt. Every `bw` call runs on a worker thread with
//! its own runtime; the window only polls for results, so it never blocks on
//! the CLI. Master passwords live in these structs as zeroizing strings for
//! exactly as long as a dialog needs them.

mod dialogs;
mod jobs;
mod manager;
#[cfg(test)]
mod tests;

pub(super) use dialogs::{back_link, close_row};

use std::collections::{BTreeMap, HashSet};
use std::sync::mpsc::{self, Receiver};
use std::thread;

use codex_hosts_bw::{
    BwVersion, CodePrompt, FieldEdit, ItemKind, ItemSummary, LoginPatch, MasterPassword,
    SessionKey, StatusReport, TwoFactorMethod, VaultFolder, VaultStatus, VersionSupport,
};
use eframe::egui::{self, RichText};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::dialogs::dialog_shell;
use super::host_list::HostGroup;
use super::theme;
use super::transfer::{self, TransferReport, TransferRequest};
use super::vaults::{VaultAccess, Vaults, vaults_job};
use super::{EditorSwitch, HostsApp};
use crate::bitwarden::vault::LoginStep;
use crate::bitwarden::{Account, Vault, VaultError, session};
use crate::i18n::Catalog;
use crate::model::{
    BitwardenProfile, BitwardenSettings, DEFAULT_BITWARDEN_FOLDER, DEFAULT_REAUTH_IDLE_MINUTES,
    MAX_REAUTH_IDLE_MINUTES, ReauthPolicy, SYNC_MAX_AGE_CHOICES,
};
use crate::model::{HostProfile, VaultProvider};
use crate::ssh::RemoteFailure;
use crate::vault_hosts::{self, HostFacts, HostWrite, ItemKey, ItemProblem, Reconciled};

const US_SERVER: &str = "https://vault.bitwarden.com";
const EU_SERVER: &str = "https://vault.bitwarden.eu";
/// Content width of the settings tab inside the 760 px dialog.
const SETTINGS_WIDTH: f32 = 700.0;

/// The window's wording for a vault failure; `bw` output never appears.
pub(super) fn explain(catalog: &Catalog, error: &VaultError) -> String {
    let key = match error {
        VaultError::Locked => "bw_err_locked",
        VaultError::SignedOut => "bw_err_signed_out",
        VaultError::VerificationRequired => "bw_err_verification",
        VaultError::InvalidCode => "bw_err_invalid_code",
        VaultError::Network => "bw_err_network",
        VaultError::InvalidCredentials => "bw_err_invalid_credentials",
        VaultError::ItemMissing | VaultError::ItemDeleted | VaultError::PasswordMissing => {
            "bw_err_item_missing"
        }
        VaultError::ItemKindMismatch | VaultError::UsernameMismatch => "bw_err_item_mismatch",
        VaultError::SyncRequired => "bw_err_sync",
        VaultError::VersionUnverified => "bw_err_cli_unverified",
        other => return catalog.format("bw_error", &[("error", &other.to_string())]),
    };
    catalog.text(key).to_owned()
}

pub(super) fn explain_remote(catalog: &Catalog, error: &RemoteFailure) -> String {
    if let Some(text) = super::onepassword::explain_code(catalog, error) {
        return text;
    }
    match error.code {
        "BITWARDEN_LOCKED" => catalog.text("bw_err_locked").to_owned(),
        "BITWARDEN_SIGNED_OUT" => catalog.text("bw_err_signed_out").to_owned(),
        "BITWARDEN_DISABLED" => catalog.text("bw_disabled_hint").to_owned(),
        "BITWARDEN_NOT_CONFIGURED" => catalog.text("bw_not_configured").to_owned(),
        _ => catalog.format("bw_error", &[("error", &error.message)]),
    }
}

/// The window's wording for why a folder item is not served as a host.
pub(super) fn problem_key(problem: &ItemProblem) -> &'static str {
    match problem {
        ItemProblem::NotLogin => "vault_problem_not_login",
        ItemProblem::NoName => "vault_problem_no_name",
        ItemProblem::InvalidName => "vault_problem_invalid_name",
        ItemProblem::NoHostUri => "vault_problem_no_uri",
        ItemProblem::NoUsername => "vault_problem_no_username",
        ItemProblem::NameTaken => "vault_problem_name_taken",
    }
}

// ---------------------------------------------------------------------------
// Worker jobs

pub(super) use super::jobs::{Job, spawn_job};

pub(super) fn block_on<T>(future: impl std::future::Future<Output = T>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    Ok(runtime.block_on(future))
}

/// A vault error carried to the window as its classification, so the
/// dialog can word it and react to a lock.
pub(super) enum JobError {
    Vault(VaultError),
    Remote(RemoteFailure),
    /// The item changed in the vault since the editor read it.
    Conflict,
    /// The saved item does not describe a host after all.
    Problem(ItemProblem),
    /// Pre-flight check refused the operation before invoking the vault CLI.
    Preflight(vault_hosts::VaultPreflightError),
    /// Any error confirmed to have occurred strictly before a remote create or
    /// edit CLI mutation was dispatched (e.g. pre-edit sync/get or patch check).
    BeforeWrite(Box<JobError>),
    Other(String),
}

pub(super) type JobResult<T> = Result<T, JobError>;

impl From<VaultError> for JobError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<RemoteFailure> for JobError {
    fn from(error: RemoteFailure) -> Self {
        Self::Remote(error)
    }
}

impl From<vault_hosts::VaultPreflightError> for JobError {
    fn from(error: vault_hosts::VaultPreflightError) -> Self {
        Self::Preflight(error)
    }
}

impl From<vault_hosts::ArchiveError> for JobError {
    fn from(error: vault_hosts::ArchiveError) -> Self {
        match error {
            vault_hosts::ArchiveError::Preflight(error) => Self::Preflight(error),
            vault_hosts::ArchiveError::Remote(error) => Self::Remote(error),
        }
    }
}

impl From<String> for JobError {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

impl From<codex_hosts_bw::VaultParseError> for JobError {
    fn from(error: codex_hosts_bw::VaultParseError) -> Self {
        Self::Vault(VaultError::Parse(error))
    }
}

impl JobError {
    pub(super) fn before_write(error: Self) -> Self {
        match error {
            Self::BeforeWrite(_) => error,
            other => Self::BeforeWrite(Box::new(other)),
        }
    }

    pub(super) fn inner(&self) -> &Self {
        match self {
            Self::BeforeWrite(inner) => inner.inner(),
            other => other,
        }
    }

    pub(super) fn bitwarden_auth_state(&self) -> Option<VaultState> {
        match self.inner() {
            Self::Vault(VaultError::Locked) => Some(VaultState::Locked),
            Self::Vault(VaultError::SignedOut) => Some(VaultState::SignedOut),
            Self::Remote(error) if error.code == "BITWARDEN_LOCKED" => Some(VaultState::Locked),
            Self::Remote(error) if error.code == "BITWARDEN_SIGNED_OUT" => {
                Some(VaultState::SignedOut)
            }
            _ => None,
        }
    }

    pub(super) fn is_locked(&self) -> bool {
        self.bitwarden_auth_state() == Some(VaultState::Locked)
    }

    /// Whether the failure happened strictly before any remote vault create or
    /// edit was attempted, so temporary pre-write restrictions can be reverted
    /// via CAS without risking exposing newly written remote credentials.
    pub(super) fn no_remote_write_attempted(&self) -> bool {
        match self {
            Self::BeforeWrite(_) | Self::Conflict | Self::Preflight(_) => true,
            Self::Vault(
                VaultError::Locked
                | VaultError::SignedOut
                | VaultError::VerificationRequired
                | VaultError::VersionUnverified,
            ) => true,
            Self::Vault(VaultError::Run(error)) if error.before_spawn() => true,
            Self::Remote(error) => matches!(
                error.code,
                "BITWARDEN_LOCKED"
                    | "BITWARDEN_SIGNED_OUT"
                    | "BITWARDEN_DISABLED"
                    | "BITWARDEN_NOT_CONFIGURED"
                    | "BITWARDEN_CLI_UNSUPPORTED"
                    | "ONEPASSWORD_LOCKED"
                    | "ONEPASSWORD_DISABLED"
                    | "ONEPASSWORD_NOT_CONFIGURED"
                    | "ONEPASSWORD_CLI_UNSUPPORTED"
                    | "ONEPASSWORD_ITEM_CHANGED"
                    | "ONEPASSWORD_TARGET_CHANGED"
                    | "ONEPASSWORD_ITEM_MISSING"
            ),
            _ => false,
        }
    }
}

pub(super) fn word(catalog: &Catalog, error: &JobError) -> String {
    word_for(catalog, error, None)
}

pub(super) fn word_for(
    catalog: &Catalog,
    error: &JobError,
    provider: Option<VaultProvider>,
) -> String {
    match error.inner() {
        JobError::Vault(error) => explain(catalog, error),
        JobError::Remote(error) => explain_remote(catalog, error),
        JobError::Conflict => {
            let key = match provider {
                Some(VaultProvider::OnePassword) => "op_conflict",
                _ => "vault_conflict",
            };
            catalog.text(key).to_owned()
        }
        JobError::Problem(problem) => catalog.text(problem_key(problem)).to_owned(),
        JobError::Preflight(error) => match error {
            vault_hosts::VaultPreflightError::BitwardenDisabled => {
                catalog.text("bw_err_disabled").to_owned()
            }
            vault_hosts::VaultPreflightError::OnePasswordDisabled => {
                catalog.text("op_err_disabled").to_owned()
            }
            vault_hosts::VaultPreflightError::TargetChanged => {
                catalog.text("transfer_target_changed").to_owned()
            }
            vault_hosts::VaultPreflightError::HostChanged => {
                catalog.text("host_changed").to_owned()
            }
            vault_hosts::VaultPreflightError::ChainInUse => catalog.text("chain_in_use").to_owned(),
            vault_hosts::VaultPreflightError::Storage(text) => {
                catalog.format("storage_error", &[("error", text)])
            }
        },
        JobError::BeforeWrite(_) => unreachable!("inner() unwraps BeforeWrite"),
        JobError::Other(text) => text.clone(),
    }
}

/// What a worker needs from the window to report back.
#[derive(Clone)]
struct Reporter {
    repaint: egui::Context,
    catalog: Catalog,
}

impl HostsApp {
    fn reporter(&self) -> Reporter {
        Reporter {
            repaint: self.repaint_context.clone(),
            catalog: self.catalog.clone(),
        }
    }
}

/// Runs `work` against the configured account on a worker thread; the
/// classified error reaches the dialog as text.
fn vault_job<T: Send + 'static>(
    reporter: &Reporter,
    settings: BitwardenSettings,
    work: impl FnOnce(Account) -> JobResult<T> + Send + 'static,
) -> Job<Result<T, JobError>> {
    let catalog = reporter.catalog.clone();
    spawn_job(
        reporter.repaint.clone(),
        reporter.catalog.clone(),
        move || {
            let account = Account::from_settings(&settings)
                .map_err(|error| explain_remote(&catalog, &error))?;
            Ok(work(account))
        },
    )
}

/// Locks `bw` with a key codex-hosts just retired, off the window thread,
/// so the CLI's own state follows the policy and not only the stored copy.
fn lock_in_background(settings: &BitwardenSettings, key: SessionKey) {
    if let Some(account) = account_for_lock(settings) {
        thread::spawn(move || {
            let _ = block_on(async {
                let _gate = crate::bitwarden::CLI_GATE.lock().await;
                account.vault(Some(key)).lock().await
            });
        });
    }
}

/// The account to lock with, even while the switch is off: locking is
/// always allowed.
fn account_for_lock(settings: &BitwardenSettings) -> Option<Account> {
    let mut settings = settings.clone();
    settings.enabled = true;
    Account::from_settings(&settings).ok()
}

/// How often the window checks whether the idle policy has run out.
const POLICY_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// A second handle on a key a dialog keeps in memory for its own calls.
fn copy_key(key: &SessionKey) -> SessionKey {
    SessionKey::new(key.expose().to_owned())
}

/// The session a dialog holds in memory, else the stored one; otherwise a
/// vault error the caller words as "locked".
pub(super) fn unlocked(account: &Account, memory: Option<SessionKey>) -> JobResult<Vault> {
    if let Some(key) = memory {
        return Ok(account.vault(Some(key)));
    }
    match session::load(&account.profile) {
        Ok(Some(key)) => Ok(account.vault(Some(key))),
        Ok(None) => Err(VaultError::Locked.into()),
        Err(error) => Err(error.into()),
    }
}

/// Acquires `crate::bitwarden::CLI_GATE` while respecting the active GUI
/// operation's cancellation token and remaining deadline, returning a
/// pre-spawn `BwRunError` if stopped before the gate becomes available.
async fn lock_bw_cli_gate() -> JobResult<tokio::sync::MutexGuard<'static, ()>> {
    let control = codex_hosts_bw::operation::Control::current();
    if let Some(stopped) = control
        .as_ref()
        .and_then(|control| control.snapshot().stopped)
    {
        return Err(JobError::Vault(VaultError::Run(match stopped {
            codex_hosts_bw::operation::Stop::Cancelled => {
                codex_hosts_bw::BwRunError::CancelledBeforeSpawn
            }
            codex_hosts_bw::operation::Stop::TimedOut => {
                codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(std::time::Duration::ZERO)
            }
        })));
    }
    let remaining = control
        .as_ref()
        .map(|control| control.remaining(std::time::Duration::from_secs(600)));
    tokio::select! {
        biased;
        _ = codex_hosts_bw::operation::cancelled(control.as_ref()) => {
            let error = match control
                .as_ref()
                .and_then(|control| control.snapshot().stopped)
            {
                Some(codex_hosts_bw::operation::Stop::TimedOut) => {
                    codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(std::time::Duration::ZERO)
                }
                _ => codex_hosts_bw::BwRunError::CancelledBeforeSpawn,
            };
            Err(JobError::Vault(VaultError::Run(error)))
        }
        _ = async {
            match remaining {
                Some(duration) => tokio::time::sleep(duration).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            if let Some(control) = control.as_ref() {
                control.stop(codex_hosts_bw::operation::Stop::TimedOut);
            }
            Err(JobError::Vault(VaultError::Run(
                codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(
                    remaining.unwrap_or(std::time::Duration::ZERO),
                ),
            )))
        }
        gate = crate::bitwarden::CLI_GATE.lock() => Ok(gate),
    }
}

/// Serializes window-exit session retirement against unlock persistence so an
/// unlock worker already inside `persist_unlocked_session()` can never persist
/// a window-scoped session after `forget_window_scoped_session()` runs.
/// Strictly a leaf lock: never acquire `CLI_GATE`, `WRITERS`, `CRED_LOCK`, or
/// `hosts.lock` while holding `WINDOW_EXITING`.
static WINDOW_EXITING: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// Validates cancellation and live profile identity under
/// `acquire_write_and_credential_lock_cancellable`, repeating the cancellation
/// and shutdown checks AFTER `HostStore::load()` and immediately BEFORE
/// `session::store*()` inside the `WINDOW_EXITING` critical section.
fn persist_unlocked_session(
    account_id: Uuid,
    request_id: Option<Uuid>,
    key: &SessionKey,
    is_cancelled: &impl Fn() -> bool,
    cancelled_err: &impl Fn() -> JobError,
    before_store: impl FnOnce(),
) -> JobResult<()> {
    if is_cancelled() {
        return Err(cancelled_err());
    }
    let Some(_locks) =
        crate::storage::acquire_write_and_credential_lock_cancellable(None, is_cancelled)
            .map_err(JobError::Other)?
    else {
        return Err(cancelled_err());
    };
    if is_cancelled() {
        return Err(cancelled_err());
    }
    let live = crate::storage::HostStore::load().map_err(|error| {
        JobError::Preflight(vault_hosts::VaultPreflightError::Storage(error.to_string()))
    })?;
    let Some(live_profile) = live
        .bitwarden
        .profile
        .as_ref()
        .filter(|profile| profile.id == account_id)
    else {
        return Err(JobError::Preflight(
            vault_hosts::VaultPreflightError::TargetChanged,
        ));
    };
    before_store();
    let exiting = WINDOW_EXITING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if *exiting || is_cancelled() {
        return Err(cancelled_err());
    }
    match request_id {
        Some(req_id) => session::store_for_request(live_profile, req_id, key)?,
        None => session::store(live_profile, key)?,
    }
    Ok(())
}

/// Unlocks with the master password and keeps the key per the live profile's
/// current policy (bound to `request_id` under Every-call), validating under
/// `acquire_write_and_credential_lock_cancellable` and `WINDOW_EXITING` that
/// the operation was not cancelled and the profile was not removed or replaced
/// while unlocking.
fn unlock_and_store(
    account: &Account,
    password: &MasterPassword,
    request_id: Option<Uuid>,
) -> JobResult<Vault> {
    let control = codex_hosts_bw::operation::Control::current();
    let is_cancelled = || {
        control
            .as_ref()
            .is_some_and(|control| control.snapshot().stopped.is_some())
    };
    let cancelled_err = || {
        let error = match control
            .as_ref()
            .and_then(|control| control.snapshot().stopped)
        {
            Some(codex_hosts_bw::operation::Stop::TimedOut) => {
                codex_hosts_bw::BwRunError::Timeout(std::time::Duration::ZERO)
            }
            _ => codex_hosts_bw::BwRunError::Cancelled,
        };
        JobError::Vault(VaultError::Run(error))
    };
    let mut vault = account.vault(None);
    block_on(async {
        let _gate = lock_bw_cli_gate().await?;
        vault.unlock(password).await.map_err(JobError::from)
    })??;
    if let Some(key) = vault.session() {
        persist_unlocked_session(
            account.id(),
            request_id,
            key,
            &is_cancelled,
            &cancelled_err,
            || {},
        )?;
    }
    Ok(vault)
}

pub(super) fn sync_if_stale(
    account: &Account,
    vault: &mut Vault,
    max_age_seconds: u64,
) -> JobResult<()> {
    if session::sync_is_fresh(account.id(), max_age_seconds) {
        return Ok(());
    }
    block_on(async {
        let _gate = lock_bw_cli_gate().await?;
        vault.sync().await.map_err(JobError::from)
    })??;
    session::mark_synced(account.id())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Vault-backed hosts: refresh, save, delete

/// A job on a password manager the window runs for its hosts. Saves and
/// deletes go to the provider of their host; one runs at a time.
pub(super) enum VaultTask {
    /// Mirror the Bitwarden folder into the host list. A quiet refresh never
    /// asks for the master password: without a usable key it only reports
    /// the lock.
    Refresh { quiet: bool },
    /// Write the editor's draft into its item (or create it), pinned to its
    /// originating vault destination across planning, execution, and retries.
    Save(HostWrite, Option<crate::storage::VaultDestination>),
    /// Move the confirmed host's item to the provider's trash or archive,
    /// carrying the confirmed profile and local-secret snapshot across retries.
    Delete(Box<transfer::ConfirmedLocalDelete>),
    /// Copy or move hosts into another store.
    Transfer(TransferRequest),
    /// Move the current wave of vault hosts to their trash or archive while
    /// preserving the remaining staged waves for mixed SSH chains.
    DeleteMany(transfer::BatchDeletePlan),
    /// Trash or archive vault originals after a Move durably commits to `hosts.json`.
    FinishMoveRemovals(transfer::MoveCleanupSummary),
    /// Trash or archive orphaned newly-created vault items after a failed local commit
    /// so a later sync never exposes a hidden or approval-required host.
    RollbackCreated(Vec<HostProfile>, String),
    /// Retry persisting transfer security floors and identifying verified
    /// orphans off the GUI thread when the single GUI attempt hit lock contention.
    RecoverTransferWrites(Vec<transfer::TrackedVaultWrite>, String, bool),
}

pub(super) enum VaultOutcome {
    Refreshed(Reconciled, crate::storage::VaultDestination),
    Saved {
        key: ItemKey,
        facts: HostFacts,
        expected_revision: String,
        pre_write_floor: crate::storage::VaultSecurityFloor,
        pending_token: Option<Uuid>,
        destination: Option<crate::storage::VaultDestination>,
    },
    Deleted(Box<transfer::DeletedVaultItem>),
    Transferred(TransferReport, Option<Result<(), &'static str>>),
    DeletedMany(
        transfer::RemovalReport,
        transfer::BatchDeletePlan,
        Option<Result<(), &'static str>>,
    ),
    FinishedMoveRemovals(
        transfer::RemovalReport,
        transfer::MoveCleanupSummary,
        Option<Result<(), &'static str>>,
    ),
    RolledBackCreated(
        transfer::RemovalReport,
        String,
        Option<Result<(), &'static str>>,
    ),
    RecoveredTransferWrites {
        orphans: transfer::RecoveryOrphans,
        warning: Option<String>,
        error: String,
        as_storage_error: bool,
    },
}

impl From<vault_hosts::WriteFailure> for JobError {
    fn from(error: vault_hosts::WriteFailure) -> Self {
        match error {
            vault_hosts::WriteFailure::Conflict => Self::Conflict,
            vault_hosts::WriteFailure::Problem(problem) => Self::Problem(problem),
            vault_hosts::WriteFailure::BeforeWrite(error) => {
                Self::before_write(Self::Remote(error))
            }
            vault_hosts::WriteFailure::Remote(error) => Self::Remote(error),
        }
    }
}

impl HostsApp {
    fn vault_session_for(&self, profile_id: Option<Uuid>) -> Option<SessionKey> {
        let target = profile_id?;
        self.vault_session
            .as_ref()
            .filter(|(id, _)| *id == target)
            .map(|(_, key)| copy_key(key))
    }

    /// A key left under "until the window exits" by a window that did not
    /// exit cleanly is dropped, and `bw` locked, when the next main window
    /// starts.
    pub(super) fn clear_stale_window_sessions(&self) {
        if self.launch.codex_edit {
            return;
        }
        if let Some(profile) = &self.store.bitwarden.profile
            && let Ok(Some(key)) = session::take_if_window_scoped(profile)
        {
            lock_in_background(&self.store.bitwarden, key);
        }
    }

    /// Cancels all active GUI vault/wizard/unlock jobs and closes interactive
    /// wizard channels before window exit so session shutdown never blocks
    /// behind a waiting interactive login.
    pub(super) fn cancel_vault_work_for_exit(&mut self) {
        if let Some(mut manager) = self.credential_services.take() {
            if let Some(mut wizard) = manager.wizard.take() {
                wizard.login = None;
            }
            if let Some(job) = manager.job.take() {
                job.job.cancel();
            }
        }
        if let Some(mut prompt) = self.unlock_prompt.take()
            && let Some((_, job)) = prompt.job.take()
        {
            job.cancel();
        }
        if let Some(ApprovalUnlock(job)) = self.approval_unlock.take() {
            job.cancel();
        }
        if let Some(vault_job) = self.vault_job.take() {
            vault_job.job.cancel();
        }
        self.onepassword.cancel_jobs();
    }

    /// The main window is going away: under "until the window exits" the
    /// key goes immediately from Credential Manager and `bw` is locked within
    /// a bounded shutdown budget so exit never hangs behind a stalled child.
    pub(super) fn forget_window_scoped_session(&self) {
        if self.launch.codex_edit {
            return;
        }
        // Mark exiting under `WINDOW_EXITING` so any unlock worker already
        // past its cancellation check either completes `session::store*()`
        // before we call `session::take()` below or sees `*exiting == true`
        // and aborts without writing.
        {
            let mut exiting = WINDOW_EXITING
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *exiting = true;
        }
        let live_settings = crate::storage::HostStore::load()
            .ok()
            .map(|store| store.bitwarden)
            .unwrap_or_else(|| self.store.bitwarden.clone());
        if let Some(profile) = &live_settings.profile
            && profile.policy == ReauthPolicy::UntilExit
        {
            let key = session::take(profile.id)
                .ok()
                .flatten()
                .or_else(|| self.vault_session_for(Some(profile.id)));
            crate::bitwarden::clear_cached_session_for(profile.id);
            if let (Some(key), Some(account)) = (key, account_for_lock(&live_settings)) {
                let _ = block_on(async {
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                        let _gate = crate::bitwarden::CLI_GATE.lock().await;
                        account.vault(Some(key)).lock().await;
                    })
                    .await;
                });
            }
        }
    }

    /// Clears GUI-side Bitwarden session copies and matching account-status
    /// unlocked indicator for `profile_id` whenever its session is retired.
    fn clear_gui_bitwarden_session(&mut self, profile_id: Uuid, next_state: VaultState) {
        if self
            .vault_session
            .as_ref()
            .is_some_and(|(id, _)| *id == profile_id)
        {
            self.vault_session = None;
        }
        self.vault_state = Some(next_state);
        self.vault_note = match next_state {
            VaultState::Locked => Some(self.catalog.text("vault_section_locked").to_owned()),
            VaultState::SignedOut => None,
            VaultState::Unlocked => self.vault_note.take(),
        };
        if let Some(manager) = self.credential_services.as_mut() {
            if manager
                .session
                .as_ref()
                .is_some_and(|(id, _)| *id == profile_id)
            {
                manager.session = None;
            }
            if let Some(status) = manager
                .status
                .as_mut()
                .filter(|status| status.profile_id == profile_id)
            {
                status.unlocked = false;
                if next_state == VaultState::SignedOut
                    && let Some(report) = status.report.as_mut()
                {
                    report.status = VaultStatus::Unauthenticated;
                }
            }
        }
    }

    /// Retires stored and GUI Bitwarden session state ONLY when
    /// `origin_profile_id` matches the live configured profile. Returns `true`
    /// when the failure belonged to the live profile and state was updated.
    fn handle_bitwarden_auth_failure(
        &mut self,
        origin_profile_id: Option<Uuid>,
        live_profile_id: Option<Uuid>,
        next_state: VaultState,
    ) -> bool {
        let Some(profile_id) = origin_profile_id else {
            return false;
        };
        if live_profile_id != Some(profile_id) {
            return false;
        }
        let _ = session::forget(profile_id);
        crate::bitwarden::clear_cached_session_for(profile_id);
        self.clear_gui_bitwarden_session(profile_id, next_state);
        true
    }

    /// Enforces the idle policy while the window runs: once the key has not
    /// been used for the chosen time it is removed, `bw` is locked, and the
    /// window's own copies are dropped. Other processes check at their next
    /// use.
    fn enforce_vault_policy(&mut self) {
        if self.launch.codex_edit {
            return;
        }
        let settings = self.store.bitwarden.clone();
        let Some(profile) = settings.profile.as_ref() else {
            return;
        };
        if !matches!(profile.policy, ReauthPolicy::Idle { .. }) {
            return;
        }
        if self
            .vault_policy_checked
            .is_some_and(|at| at.elapsed() < POLICY_CHECK_INTERVAL)
        {
            return;
        }
        self.vault_policy_checked = Some(std::time::Instant::now());
        self.repaint_context
            .request_repaint_after(POLICY_CHECK_INTERVAL);
        if self.vault_job.is_some() {
            return;
        }
        if let Ok(Some(key)) = session::take_expired(profile) {
            let profile_id = profile.id;
            lock_in_background(&settings, key);
            self.clear_gui_bitwarden_session(profile_id, VaultState::Locked);
            if self
                .credential_services
                .as_ref()
                .is_some_and(|manager| manager.job.is_none() && manager.wizard.is_none())
            {
                self.manager_act(ManagerAction::RefreshStatus);
            }
        }
    }

    /// Re-reads the folder (syncing per the window) and updates the host
    /// list; asks for the master password when the vault is locked.
    pub(super) fn refresh_vault_hosts(&mut self) {
        if !self.store.bitwarden.available() {
            return;
        }
        self.start_vault_task(VaultTask::Refresh { quiet: false });
    }

    /// The same without a prompt, for moments the user did not ask for a
    /// read (window start, after an unlock elsewhere); skipped while another
    /// vault job runs.
    pub(super) fn refresh_vault_hosts_quietly(&mut self) {
        if !self.store.bitwarden.available() || self.vault_job.is_some() || self.launch.codex_edit {
            return;
        }
        self.start_vault_task(VaultTask::Refresh { quiet: true });
    }

    pub(super) fn vault_job_running(&self) -> bool {
        self.vault_job.is_some()
    }
}

struct CompletedVaultSave {
    key: ItemKey,
    facts: HostFacts,
    expected_revision: String,
    pre_write_floor: crate::storage::VaultSecurityFloor,
    pending_token: Option<Uuid>,
    destination: Option<crate::storage::VaultDestination>,
}

type TransferRecoverySlot =
    std::sync::Arc<std::sync::Mutex<Option<(transfer::RecoveryOrphans, Option<String>)>>>;

/// Which task a running job belongs to, kept so a lock can re-run it after
/// the prompt. The save keeps its write without the password: the editor
/// still holds the typed password and rebuilds the write.
enum VaultTaskKind {
    Refresh {
        quiet: bool,
    },
    Save(
        HostWrite,
        Option<Uuid>,
        Option<crate::storage::VaultDestination>,
        std::sync::Arc<std::sync::Mutex<Option<CompletedVaultSave>>>,
    ),
    Delete(
        Box<transfer::ConfirmedLocalDelete>,
        std::sync::Arc<std::sync::Mutex<Option<transfer::DeletedVaultItem>>>,
    ),
    Transfer(
        TransferRequest,
        std::sync::Arc<std::sync::Mutex<Vec<transfer::TrackedVaultWrite>>>,
    ),
    DeleteMany(
        transfer::BatchDeletePlan,
        std::sync::Arc<std::sync::Mutex<transfer::RemovalProgress>>,
    ),
    FinishMoveRemovals(
        transfer::MoveCleanupSummary,
        std::sync::Arc<std::sync::Mutex<transfer::RemovalProgress>>,
    ),
    RollbackCreated(
        Vec<HostProfile>,
        String,
        std::sync::Arc<std::sync::Mutex<transfer::RemovalProgress>>,
    ),
    RecoverTransferWrites(
        Vec<transfer::TrackedVaultWrite>,
        String,
        bool,
        TransferRecoverySlot,
    ),
}

impl VaultTaskKind {
    fn provider_label(&self, primary: Option<VaultProvider>, catalog: &Catalog) -> String {
        let mixed = match self {
            Self::Transfer(request, _) => {
                request.involves(VaultProvider::Bitwarden)
                    && request.involves(VaultProvider::OnePassword)
            }
            Self::DeleteMany(plan, _) => {
                plan.wave_vaults
                    .iter()
                    .any(|host| host.vault_provider() == Some(VaultProvider::Bitwarden))
                    && plan
                        .wave_vaults
                        .iter()
                        .any(|host| host.vault_provider() == Some(VaultProvider::OnePassword))
            }
            Self::RollbackCreated(hosts, _, _) => {
                hosts
                    .iter()
                    .any(|host| host.vault_provider() == Some(VaultProvider::Bitwarden))
                    && hosts
                        .iter()
                        .any(|host| host.vault_provider() == Some(VaultProvider::OnePassword))
            }
            Self::FinishMoveRemovals(summary, _) => {
                summary
                    .sources
                    .iter()
                    .any(|host| host.vault_provider() == Some(VaultProvider::Bitwarden))
                    && summary
                        .sources
                        .iter()
                        .any(|host| host.vault_provider() == Some(VaultProvider::OnePassword))
            }
            _ => false,
        };
        if mixed {
            return "Bitwarden / 1Password".to_owned();
        }
        match primary {
            Some(VaultProvider::Bitwarden) => "Bitwarden".to_owned(),
            Some(VaultProvider::OnePassword) => "1Password".to_owned(),
            None => catalog.text("group_local").to_owned(),
        }
    }

    fn into_task(self, catalog: &Catalog, editor: Option<&super::HostEditor>) -> Option<VaultTask> {
        Some(match self {
            Self::Refresh { quiet } => VaultTask::Refresh { quiet },
            Self::Delete(confirmed, _) => VaultTask::Delete(confirmed),
            Self::Transfer(request, _) => VaultTask::Transfer(request),
            Self::DeleteMany(mut plan, progress) => {
                let already_removed: HashSet<Uuid> = progress
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .removed
                    .iter()
                    .map(|item| item.host.id)
                    .collect();
                plan.wave_vaults
                    .retain(|host| !already_removed.contains(&host.id));
                VaultTask::DeleteMany(plan)
            }
            Self::FinishMoveRemovals(mut summary, progress) => {
                let snapshot = progress
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let handled: HashSet<Uuid> = snapshot
                    .removed
                    .iter()
                    .map(|item| item.host.id)
                    .chain(snapshot.adopted_ids.iter().copied())
                    .collect();
                summary.sources.retain(|host| !handled.contains(&host.id));
                for alias in snapshot.adopted {
                    if !summary.adopted.contains(&alias) {
                        summary.adopted.push(alias);
                    }
                }
                VaultTask::FinishMoveRemovals(summary)
            }
            Self::RollbackCreated(mut hosts, commit_error, progress) => {
                let snapshot = progress
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let handled: HashSet<Uuid> = snapshot
                    .removed
                    .iter()
                    .map(|item| item.host.id)
                    .chain(snapshot.adopted_ids.iter().copied())
                    .collect();
                hosts.retain(|host| !handled.contains(&host.id));
                let next_error = transfer::append_adopted_rollback_notice(
                    catalog,
                    &commit_error,
                    &snapshot.adopted,
                );
                VaultTask::RollbackCreated(hosts, next_error)
            }
            Self::RecoverTransferWrites(writes, error, as_storage_error, _) => {
                VaultTask::RecoverTransferWrites(writes, error, as_storage_error)
            }
            Self::Save(write, None, destination, _) => VaultTask::Save(write, destination),
            Self::Save(_, Some(id), destination, _) => VaultTask::Save(
                editor
                    .filter(|editor| editor.saving && editor.profile.id == id)?
                    .vault_write(),
                destination,
            ),
        })
    }
}

pub(super) struct VaultJob {
    kind: VaultTaskKind,
    provider: Option<VaultProvider>,
    bitwarden_profile_id: Option<Uuid>,
    job: Job<Result<VaultOutcome, JobError>>,
}

impl VaultJob {
    pub(super) fn affects_host(&self, id: Uuid) -> bool {
        match &self.kind {
            VaultTaskKind::Transfer(request, _) => request.involves_host(id),
            VaultTaskKind::Delete(confirmed, _) => confirmed.host.id == id,
            VaultTaskKind::DeleteMany(plan, _) => {
                plan.wave_vaults.iter().any(|host| host.id == id)
                    || plan.pending_vaults.iter().any(|host| host.id == id)
                    || plan.pending_locals.iter().any(|local| local.host.id == id)
            }
            VaultTaskKind::Save(_, Some(save_id), _, _) => *save_id == id,
            VaultTaskKind::Save(write, None, _, _) => write.item_id == Some(id),
            VaultTaskKind::FinishMoveRemovals(summary, _) => {
                summary.sources.iter().any(|host| host.id == id)
            }
            VaultTaskKind::Refresh { .. }
            | VaultTaskKind::RollbackCreated(..)
            | VaultTaskKind::RecoverTransferWrites(..) => false,
        }
    }
}

type UnlockSession = (Uuid, Option<SessionKey>);
type UnlockJob = Job<Result<UnlockSession, JobError>>;

struct UnlockFinished {
    request: Option<Uuid>,
    status: &'static str,
    profile_id: Option<Uuid>,
    session: Option<(Uuid, SessionKey)>,
}

/// The master-password prompt: raised by a tool call through the window
/// pipe, or by a window task that found the vault locked.
pub(super) struct UnlockPrompt {
    /// The waiting tool request, answered through `temporary`.
    request: Option<Uuid>,
    /// Originating Bitwarden profile UUID carried by the waiting pipe request.
    request_profile_id: Option<Uuid>,
    /// The window task to run once unlocked.
    then: Option<VaultTask>,
    master_password: Zeroizing<String>,
    /// In-flight unlock job bound to the exact `request` ID it was submitted for.
    job: Option<(Option<Uuid>, UnlockJob)>,
    error: Option<String>,
}

/// The unlock behind an allowed SSH call approval whose calls read the
/// vault: the approval dialog took the master password, the window runs it.
pub(super) struct ApprovalUnlock(UnlockJob);

// ---------------------------------------------------------------------------
// Credential services dialog

/// The dialog's two levels: every credential service, or one service.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ManagerView {
    Services,
    Bitwarden,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManagerTab {
    Account,
    Items,
    Settings,
}

struct ManagerStatus {
    profile_id: Uuid,
    report: Option<StatusReport>,
    unlocked: bool,
    version: Option<(BwVersion, VersionSupport)>,
}

/// Inline repair of a folder item that lacks what a host needs.
struct FixForm {
    id: Uuid,
    name: String,
    uri: String,
    username: String,
    expected_revision: Option<String>,
    expected_folder: Option<Uuid>,
}

enum ManagerEvent {
    Status(Uuid, ManagerStatus),
    /// The folder's items and the host list reconciled against them, with
    /// the session and exact destination that listed them.
    Items(
        Option<SessionKey>,
        Vec<ItemSummary>,
        Reconciled,
        crate::storage::VaultDestination,
    ),
    /// A write or unlock finished for the named Bitwarden profile, with the
    /// session that did it.
    Saved(Uuid, Option<SessionKey>),
    Locked(Uuid),
    LoggedOut(Uuid),
    Wizard(WizardEvent),
}

/// How the vault was last seen, for the toolbar's status.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum VaultState {
    Unlocked,
    Locked,
    SignedOut,
}

/// What the confirmation after a password manager's setup tells the user.
pub(super) struct SetupDone {
    pub(super) service: HostGroup,
    /// The account's email (or sign-in address).
    pub(super) account: String,
    /// The folder or vault whose items are the hosts.
    pub(super) place: String,
    /// Keeping the session in Credential Manager failed; the vault is
    /// unlocked for this window only.
    pub(super) store_error: Option<String>,
}

struct ManagerJob {
    profile_id: Option<Uuid>,
    job: Job<Result<ManagerEvent, JobError>>,
}

pub(super) struct CredentialServices {
    view: ManagerView,
    tab: ManagerTab,
    status: Option<ManagerStatus>,
    master_password: Zeroizing<String>,
    /// The session this dialog unlocked or loaded, paired with its owning
    /// Bitwarden profile ID.
    session: Option<(Uuid, SessionKey)>,
    wizard: Option<Wizard>,
    items: Vec<ItemSummary>,
    /// Exact Bitwarden `(profile_id, folder_id)` destination that produced `items`.
    items_destination: Option<crate::storage::VaultDestination>,
    problems: Vec<(String, ItemProblem)>,
    item_filter: String,
    fix_form: Option<FixForm>,
    idle_minutes: u32,
    sync_max_age: u64,
    job: Option<ManagerJob>,
    /// Deferred `LoadItems` requested while another manager job was running.
    pending_load_items: bool,
    message: Option<(bool, String)>,
    /// A hard-to-undo account action waiting for its confirmation.
    confirm: Option<AccountConfirm>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccountConfirm {
    Logout(Uuid),
    RemoveSetup(Uuid, Option<Uuid>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerChoice {
    Us,
    Eu,
    Custom,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WizardStep {
    Cli,
    Login,
    Code,
    Folder,
    Policy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FolderChoice {
    Existing(Uuid),
    Create,
}

/// Pinned account identity for an in-flight or authenticated Bitwarden wizard
/// login attempt, preventing a concurrent form edit from saving one account's
/// session under another account's email, server, or CLI directory.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WizardAttempt {
    profile_id: Uuid,
    email: String,
    server: String,
}

impl WizardAttempt {
    fn same_identity(&self, other: &Self) -> bool {
        self.profile_id == other.profile_id
            && self.email.trim().eq_ignore_ascii_case(other.email.trim())
            && normalize_server(&self.server) == normalize_server(&other.server)
    }
}

/// The account setup, one step at a time. The master password stays here
/// until the wizard closes and goes only to `bw` through its environment.
struct Wizard {
    id: Uuid,
    /// Snapshot of the configured Bitwarden `(profile_id, folder_id)` when the
    /// wizard opened (`None` when initially unconfigured), validated inside the
    /// final locked transaction so a stale wizard cannot overwrite or delete a
    /// concurrently configured account.
    initial_place: Option<(Uuid, Option<Uuid>)>,
    step: WizardStep,
    cli_path: String,
    /// Existing configured profile `(id, trimmed_email, normalized_server)` so
    /// reauth/folder edits reuse the existing profile while switching account
    /// or server allocates a fresh profile UUID and CLI directory.
    existing_profile: Option<(Uuid, String, String)>,
    fresh_profile_id: Uuid,
    /// Identity pinned when authentication begins and required to match on
    /// every subsequent wizard completion and Finish.
    locked_attempt: Option<WizardAttempt>,
    email: String,
    server: ServerChoice,
    custom_url: String,
    master_password: Zeroizing<String>,
    /// The two-step method picked when bw asks which one to use.
    method: TwoFactorMethod,
    /// Whether the next login passes [`Wizard::method`].
    use_method: bool,
    /// bw listed several two-step methods; the user picks one.
    choose_method: bool,
    code: String,
    /// The `bw login` that is running, while it runs.
    login: Option<LoginLink>,
    /// The window could not finish the login; offer the terminal hand-off.
    offer_terminal: bool,
    session: Option<SessionKey>,
    folders: Vec<VaultFolder>,
    /// Login items per folder, so the user sees what a folder already holds.
    folder_counts: BTreeMap<Uuid, usize>,
    folder: FolderChoice,
    new_folder: String,
    policy: ReauthPolicy,
    idle_minutes: u32,
    busy: bool,
    error: Option<String>,
}

/// The window's end of a running interactive `bw login`: bw's code prompts
/// arrive on `prompts`, the typed code leaves on `answers`, and dropping the
/// link stops the login.
struct LoginLink {
    prompts: Receiver<CodePrompt>,
    answers: tokio::sync::mpsc::UnboundedSender<Zeroizing<String>>,
    /// The code bw is waiting for now; `None` while bw works.
    waiting: Option<CodePrompt>,
}

enum WizardEvent {
    LoggedIn(WizardAttempt, SessionKey),
    /// The login ended without a session or an error (method list,
    /// unexpected prompt, stopped by the user).
    LoginStopped(LoginStep),
    /// The account is still signed out after the terminal hand-off.
    StillSignedOut,
    Folders(WizardAttempt, Vec<VaultFolder>, BTreeMap<Uuid, usize>),
    FolderReady(WizardAttempt, VaultFolder, SessionKey),
}

impl Wizard {
    fn new(settings: &BitwardenSettings) -> Self {
        let current = settings.profile.as_ref();
        let existing_profile = current.map(|profile| {
            let server = profile
                .server_url
                .as_deref()
                .map(normalize_server)
                .unwrap_or_else(|| normalize_server(US_SERVER));
            (profile.id, profile.email.trim().to_owned(), server)
        });
        let fresh_profile_id = if current.is_some() {
            Uuid::new_v4()
        } else {
            session::leftover_profile().unwrap_or_else(Uuid::new_v4)
        };
        Self {
            id: Uuid::new_v4(),
            initial_place: current.map(|profile| (profile.id, profile.folder_id)),
            step: WizardStep::Cli,
            cli_path: settings
                .cli_path
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            existing_profile,
            fresh_profile_id,
            locked_attempt: None,
            email: current
                .map(|profile| profile.email.clone())
                .unwrap_or_default(),
            server: match current.and_then(|profile| profile.server_url.as_deref()) {
                None | Some(US_SERVER) => ServerChoice::Us,
                Some(EU_SERVER) => ServerChoice::Eu,
                Some(_) => ServerChoice::Custom,
            },
            custom_url: current
                .and_then(|profile| profile.server_url.clone())
                .filter(|url| url != US_SERVER && url != EU_SERVER)
                .unwrap_or_default(),
            master_password: Zeroizing::new(String::new()),
            method: TwoFactorMethod::Authenticator,
            use_method: false,
            choose_method: false,
            code: String::new(),
            login: None,
            offer_terminal: false,
            session: None,
            folders: Vec::new(),
            folder_counts: BTreeMap::new(),
            folder: FolderChoice::Create,
            new_folder: current
                .map(|profile| profile.folder_name.clone())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| DEFAULT_BITWARDEN_FOLDER.to_owned()),
            policy: current.map(|profile| profile.policy).unwrap_or_default(),
            idle_minutes: match current.map(|profile| profile.policy) {
                Some(ReauthPolicy::Idle { minutes }) => minutes,
                _ => DEFAULT_REAUTH_IDLE_MINUTES,
            },
            busy: false,
            error: None,
        }
    }

    fn server_url(&self) -> String {
        match self.server {
            ServerChoice::Us => US_SERVER.to_owned(),
            ServerChoice::Eu => EU_SERVER.to_owned(),
            ServerChoice::Custom => self.custom_url.trim().to_owned(),
        }
    }

    fn unpinned_profile_id(&self) -> Uuid {
        let email = self.email.trim();
        let server = normalize_server(&self.server_url());
        if let Some((existing_id, existing_email, existing_server)) = &self.existing_profile
            && existing_email.eq_ignore_ascii_case(email)
            && *existing_server == server
        {
            return *existing_id;
        }
        self.fresh_profile_id
    }

    fn effective_profile_id(&self) -> Uuid {
        if let Some(locked) = &self.locked_attempt {
            return locked.profile_id;
        }
        self.unpinned_profile_id()
    }

    /// Pins the identity for a login attempt. Starting from the Login step
    /// with a different email or server clears any prior attempt and allocates
    /// a fresh CLI profile UUID so accounts never share a directory.
    fn begin_login_attempt(&mut self, reuse_locked: bool) -> WizardAttempt {
        if reuse_locked && let Some(locked) = &self.locked_attempt {
            return locked.clone();
        }
        let form_email = self.email.trim().to_owned();
        let form_server = self.server_url();
        let identity_changed = self.locked_attempt.as_ref().is_some_and(|prev| {
            !prev.email.eq_ignore_ascii_case(&form_email)
                || normalize_server(&prev.server) != normalize_server(&form_server)
        });
        if identity_changed {
            self.locked_attempt = None;
            self.session = None;
            self.fresh_profile_id = Uuid::new_v4();
        }
        let attempt = self
            .locked_attempt
            .clone()
            .unwrap_or_else(|| WizardAttempt {
                profile_id: self.unpinned_profile_id(),
                email: form_email,
                server: form_server,
            });
        self.locked_attempt = Some(attempt.clone());
        attempt
    }

    fn matches_form_identity(&self, attempt: &WizardAttempt) -> bool {
        self.locked_attempt
            .as_ref()
            .is_some_and(|locked| locked.same_identity(attempt))
            && self.email.trim().eq_ignore_ascii_case(attempt.email.trim())
            && normalize_server(&self.server_url()) == normalize_server(&attempt.server)
    }

    /// Settings for the account being set up, before it is saved.
    fn draft_settings(&self, current: &BitwardenSettings) -> BitwardenSettings {
        let (profile_id, email, server) = match &self.locked_attempt {
            Some(locked) => (
                locked.profile_id,
                locked.email.clone(),
                locked.server.clone(),
            ),
            None => (
                self.unpinned_profile_id(),
                self.email.trim().to_owned(),
                self.server_url(),
            ),
        };
        BitwardenSettings {
            enabled: true,
            cli_path: Some(std::path::PathBuf::from(self.cli_path.trim())),
            profile: Some(BitwardenProfile {
                id: profile_id,
                email,
                server_url: Some(server),
                folder_id: None,
                folder_name: String::new(),
                policy: self.chosen_policy(),
            }),
            sync_max_age_seconds: current.sync_max_age_seconds,
            login_cache_minutes: current.login_cache_minutes,
        }
    }

    fn chosen_policy(&self) -> ReauthPolicy {
        match self.policy {
            ReauthPolicy::Idle { .. } => ReauthPolicy::Idle {
                minutes: self.idle_minutes.clamp(1, MAX_REAUTH_IDLE_MINUTES),
            },
            other => other,
        }
    }
}

/// Whether the account `bw status` reports is the one being set up, so an
/// existing login is unlocked instead of repeated. A status without a server
/// URL counts as the same server.
fn same_account(status: &StatusReport, email: &str, server: &str) -> bool {
    let same_email = status
        .user_email
        .as_deref()
        .is_some_and(|known| known.trim().eq_ignore_ascii_case(email.trim()));
    let same_server = status
        .server_url
        .as_deref()
        .is_none_or(|known| normalize_server(known) == normalize_server(server));
    same_email && same_server
}

fn normalize_server(url: &str) -> String {
    let trimmed = url.trim();
    let (without_suffix, suffix) = match trimmed.find(['?', '#']) {
        Some(pos) => (&trimmed[..pos], &trimmed[pos..]),
        None => (trimmed, ""),
    };
    let Some((scheme, rest)) = without_suffix.split_once("://") else {
        return format!(
            "{}{suffix}",
            without_suffix.trim_end_matches('/').to_ascii_lowercase()
        );
    };
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], rest[pos..].trim_end_matches('/')),
        None => (rest, ""),
    };
    format!(
        "{scheme}://{}{path}{suffix}",
        authority.to_ascii_lowercase()
    )
}

enum ManagerAction {
    Close,
    OpenBitwarden,
    BackToServices,
    RefreshStatus,
    Unlock,
    Lock,
    Sync,
    Logout(Uuid),
    RemoveSetup(Uuid, Option<Uuid>),
    StartWizard,
    BrowseCli,
    SaveSettings,
    /// The re-authentication policy chosen in the Settings tab.
    SetPolicy(ReauthPolicy),
    LoadItems,
    FixItem,
    TrashItem {
        id: Uuid,
        restore: bool,
        expected_revision: Option<String>,
        expected_folder: Option<Uuid>,
    },
    NewHost,
    /// Checks the profile directory, points bw at the server, and logs in.
    WizardLogin,
    /// Logs in again in the prepared directory (after a method choice or a
    /// rejected code).
    WizardRetryLogin,
    /// Types the entered code at bw's waiting prompt.
    WizardSubmitCode,
    WizardStopLogin,
    WizardFolders,
    /// The user logged in from their own terminal; re-check and continue.
    WizardTerminalLogin,
    WizardFolderNext,
    WizardFinish,
    WizardCancel,
}

impl HostsApp {
    pub(super) fn show_vault_progress(&self, ui: &mut egui::Ui) -> bool {
        if let Some(running) = &self.vault_job {
            let service = running.kind.provider_label(running.provider, &self.catalog);
            running.job.show_with_cancel(
                ui,
                &self.catalog,
                &service,
                !matches!(running.kind, VaultTaskKind::RecoverTransferWrites(..)),
            );
        } else if let Some(job) = self
            .credential_services
            .as_ref()
            .and_then(|manager| manager.job.as_ref())
        {
            job.job.show(ui, &self.catalog, "Bitwarden");
        } else {
            return false;
        }
        true
    }

    /// Opens the credential-services dialog from the toolbar.
    pub(super) fn open_credential_services(&mut self) {
        let idle_minutes = match self
            .store
            .bitwarden
            .profile
            .as_ref()
            .map(|profile| profile.policy)
        {
            Some(ReauthPolicy::Idle { minutes }) => minutes,
            _ => DEFAULT_REAUTH_IDLE_MINUTES,
        };
        let profile_id = self.store.bitwarden.profile.as_ref().map(|p| p.id);
        let session = self
            .vault_session_for(profile_id)
            .and_then(|key| profile_id.map(|id| (id, key)));
        self.onepassword.close();
        self.credential_services = Some(CredentialServices {
            view: ManagerView::Services,
            tab: ManagerTab::Account,
            status: None,
            master_password: Zeroizing::new(String::new()),
            session,
            wizard: None,
            items: Vec::new(),
            items_destination: None,
            problems: self.vault_problems.clone(),
            item_filter: String::new(),
            fix_form: None,
            idle_minutes,
            sync_max_age: self.store.bitwarden.sync_max_age_seconds,
            job: None,
            pending_load_items: false,
            message: None,
            confirm: None,
        });
        if self.store.bitwarden.available() {
            self.manager_act(ManagerAction::RefreshStatus);
        }
    }

    /// Opens the credential services straight on the Bitwarden page.
    pub(super) fn open_bitwarden_page(&mut self) {
        self.open_credential_services();
        if self.store.bitwarden.profile.is_some() {
            self.manager_act(ManagerAction::OpenBitwarden);
        }
    }

    /// Clears cached Bitwarden sessions, status, problems, and Items-pane rows
    /// whenever the configured Bitwarden or 1Password account/folder changes externally.
    pub(super) fn clear_stale_credential_items(&mut self) {
        self.onepassword
            .invalidate_stale_dialogs(self.store.onepassword.account.as_ref(), &self.catalog);
        let current =
            crate::storage::VaultDestination::current_for(&self.store, VaultProvider::Bitwarden);
        let current_profile = self.store.bitwarden.profile.as_ref().map(|p| p.id);
        let current_place = self
            .store
            .bitwarden
            .profile
            .as_ref()
            .map(|p| (p.id, p.folder_id));
        if self
            .vault_session
            .as_ref()
            .is_some_and(|(id, _)| Some(*id) != current_profile)
        {
            self.vault_session = None;
            self.vault_state = None;
            self.vault_note = None;
            self.vault_problems.clear();
            self.vault_problems_dest = None;
        }
        if self.vault_problems_dest.is_some() && self.vault_problems_dest != current {
            self.vault_problems.clear();
            self.vault_problems_dest = None;
            self.vault_note = None;
        }
        if let Some(manager) = self.credential_services.as_mut() {
            if manager
                .session
                .as_ref()
                .is_some_and(|(id, _)| Some(*id) != current_profile)
            {
                manager.session = None;
            }
            if manager
                .status
                .as_ref()
                .is_some_and(|status| Some(status.profile_id) != current_profile)
            {
                manager.status = None;
                self.vault_state = None;
                self.vault_note = None;
            }
            if manager.items_destination != current {
                manager.items.clear();
                manager.items_destination = None;
                manager.fix_form = None;
                manager.problems.clear();
            }
            if let Some(confirm) = manager.confirm {
                let matches = match confirm {
                    AccountConfirm::Logout(id) => current_profile == Some(id),
                    AccountConfirm::RemoveSetup(id, folder) => current_place == Some((id, folder)),
                };
                if !matches {
                    manager.confirm = None;
                }
            }
            if manager
                .wizard
                .as_ref()
                .is_some_and(|wizard| wizard.initial_place != current_place)
            {
                if let Some(job) = manager.job.take() {
                    job.job.cancel();
                }
                if let Some(mut wizard) = manager.wizard.take() {
                    wizard.login = None;
                }
                manager.message = Some((true, self.catalog.text("host_changed").to_owned()));
            }
        }
    }

    pub(super) fn poll_vault_work(&mut self) {
        self.drain_pending_trashed_hosts();
        self.enforce_vault_policy();
        self.poll_vault_job();
        self.retry_pending_mirror_cleanups();
        self.retry_pending_credential_cleanups_throttled();
        self.poll_onepassword();
        self.poll_credential_services();
        self.approval_unlock();
    }

    pub(super) fn bitwarden_dialogs(&mut self, context: &egui::Context) {
        self.unlock_prompt_dialog(context);
        self.credential_services_dialog(context);
        self.setup_done_dialog(context);
    }

    pub(super) fn bitwarden_dialog_open(&self) -> bool {
        self.unlock_prompt.is_some()
            || self.credential_services.is_some()
            || self.setup_done.is_some()
    }
}
