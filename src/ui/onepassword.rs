//! 1Password in the window: its setup wizard (find `op.exe`, let the app
//! authorize codex-hosts, choose or create the vault), its page and card on
//! the credential services, its state in the toolbar and the host list, and
//! the refresh that mirrors the vault into the list. Its hosts are created,
//! edited and archived through the shared vault jobs, like Bitwarden's.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};

use super::HostsApp;
use super::bitwarden::{Job, SetupDone, back_link, block_on, close_row, problem_key, spawn_job};
use super::services::{HostGroup, ServiceCard, service_card};
use super::theme;
use crate::i18n::Catalog;
use crate::model::{OnePasswordAccount, OnePasswordSettings, VaultProvider};
use crate::onepassword::cli::{self, OpAccount, OpError, OpExecutable, OpVault};
use crate::onepassword::{self, Op};
use crate::ssh::RemoteFailure;
use crate::storage::HostStore;
use crate::vault_hosts::ItemProblem;

const INSTALL_COMMAND: &str = "winget install AgileBits.1Password.CLI";
/// The vault the wizard proposes to create: hosts are best kept apart.
const DEFAULT_VAULT: &str = "codex-hosts";

/// What the last `op` call of this window found out about the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpState {
    Connected,
    NotAuthorized,
    AppClosed,
    IntegrationOff,
    Failed,
}

impl OpState {
    fn of_error(error: &OpError) -> Self {
        match error {
            OpError::NotAuthorized | OpError::TimedOut => Self::NotAuthorized,
            OpError::AppUnavailable => Self::AppClosed,
            OpError::IntegrationOff => Self::IntegrationOff,
            // The app answered; only the item was not there.
            OpError::ItemMissing => Self::Connected,
            _ => Self::Failed,
        }
    }

    /// The state a tool-protocol code tells; `None` for codes that say
    /// nothing about the app.
    fn of_code(code: &str) -> Option<Self> {
        match code {
            "ONEPASSWORD_LOCKED" => Some(Self::NotAuthorized),
            "ONEPASSWORD_NOT_CONFIGURED" => Some(Self::IntegrationOff),
            "ONEPASSWORD_ITEM_MISSING"
            | "ONEPASSWORD_ITEM_MISMATCH"
            | "ONEPASSWORD_ITEM_CHANGED" => Some(Self::Connected),
            "ONEPASSWORD_DISABLED" | "ONEPASSWORD_TARGET_CHANGED" => None,
            code if code.starts_with("ONEPASSWORD_") => Some(Self::Failed),
            _ => None,
        }
    }

    fn status_key(self) -> &'static str {
        match self {
            Self::Connected => "op_status_connected",
            Self::NotAuthorized => "op_status_not_authorized",
            Self::AppClosed => "op_status_app_closed",
            Self::IntegrationOff => "op_status_integration_off",
            Self::Failed => "op_status_failed",
        }
    }

    fn color(self, visuals: &egui::Visuals) -> Color32 {
        match self {
            Self::Connected => theme::success_color(visuals),
            Self::Failed => visuals.error_fg_color,
            _ => visuals.warn_fg_color,
        }
    }
}

/// A failed `op` step as the window words it.
struct Failure {
    state: OpState,
    text: String,
}

impl Failure {
    fn of(catalog: &Catalog, error: &OpError) -> Self {
        Self {
            state: OpState::of_error(error),
            text: explain(catalog, error),
        }
    }
}

/// The window's wording for an `op` failure; CLI output never appears.
fn explain(catalog: &Catalog, error: &OpError) -> String {
    let key = match error {
        OpError::NotOp => "op_err_not_cli",
        OpError::IntegrationOff => "op_err_integration",
        OpError::AppUnavailable => "op_err_app",
        OpError::NotAuthorized | OpError::TimedOut => "op_err_not_authorized",
        OpError::ItemMissing => "op_err_item_missing",
        OpError::BadName => "op_err_vault_name",
        other => return catalog.format("op_err_failed", &[("error", &other.to_string())]),
    };
    catalog.text(key).to_owned()
}

/// The window's wording for a failed 1Password host operation; `None` for
/// a failure of another service.
pub(super) fn explain_code(catalog: &Catalog, error: &RemoteFailure) -> Option<String> {
    let key = match error.code {
        "ONEPASSWORD_LOCKED" => "op_err_not_authorized",
        "ONEPASSWORD_NOT_CONFIGURED" => "op_err_integration",
        "ONEPASSWORD_ITEM_MISSING" => "op_err_item_missing",
        "ONEPASSWORD_ITEM_CHANGED" => "op_conflict",
        "ONEPASSWORD_TARGET_CHANGED" => "transfer_target_changed",
        "ONEPASSWORD_CLI_UNSUPPORTED" => "op_err_not_cli",
        "ONEPASSWORD_DISABLED" => "op_err_disabled",
        code if code.starts_with("ONEPASSWORD_") => {
            return Some(catalog.format("op_err_failed", &[("error", &error.message)]));
        }
        _ => return None,
    };
    Some(catalog.text(key).to_owned())
}

enum Event {
    Checked {
        path: PathBuf,
        version: String,
        accounts: Vec<OpAccount>,
    },
    Vaults(Vec<OpVault>),
    Created(String, OpVault),
    Refreshed {
        account: OnePasswordAccount,
        reconciled: Option<crate::vault_hosts::Reconciled>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Cli,
    Authorize,
    Vault,
}

const STEPS: [(Step, &str); 3] = [
    (Step::Cli, "op_step_cli"),
    (Step::Authorize, "op_step_authorize"),
    (Step::Vault, "op_step_vault"),
];

/// The setup wizard's answers so far.
struct Wizard {
    id: uuid::Uuid,
    /// Snapshot of the configured 1Password account when the wizard opened
    /// (`None` when initially unconfigured), verified on Finish so a stale
    /// wizard never overwrites or removes a concurrently configured account.
    initial_account: Option<OnePasswordAccount>,
    step: Step,
    cli_path: String,
    /// The path was found by the search, not typed.
    found: bool,
    version: Option<String>,
    accounts: Vec<OpAccount>,
    account: usize,
    vaults: Vec<OpVault>,
    vault: usize,
    new_vault: bool,
    vault_name: String,
    error: Option<String>,
}

impl Wizard {
    fn new(settings: &OnePasswordSettings) -> Self {
        let mut wizard = Self {
            id: uuid::Uuid::new_v4(),
            initial_account: settings.account.clone(),
            step: Step::Cli,
            cli_path: String::new(),
            found: false,
            version: None,
            accounts: Vec::new(),
            account: 0,
            vaults: Vec::new(),
            vault: 0,
            new_vault: false,
            vault_name: DEFAULT_VAULT.to_owned(),
            error: None,
        };
        match &settings.cli_path {
            Some(path) if path.is_file() => wizard.cli_path = path.display().to_string(),
            _ => wizard.search(),
        }
        wizard
    }

    /// Fills in the path of the CLI where it is installed.
    fn search(&mut self) {
        let found = cli::detect();
        self.found = found.is_some();
        self.cli_path = found
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        self.version = None;
        self.accounts.clear();
    }

    fn account(&self) -> Option<&OpAccount> {
        self.accounts.get(self.account)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum View {
    #[default]
    Closed,
    Wizard,
    Page,
}

/// 1Password's part of the window.
#[derive(Default)]
pub(super) struct OnePasswordUi {
    view: View,
    wizard: Option<Wizard>,
    job: Option<Job<Result<Event, Failure>>>,
    /// What the last call found; `None` before this window's first.
    state: Option<OpState>,
    /// The line under the empty section, from the last refresh.
    note: Option<String>,
    problems: Vec<(String, ItemProblem)>,
    /// The page's last result: (is_error, text).
    message: Option<(bool, String)>,
    /// Captured account snapshot waiting for setup-removal confirmation.
    confirm_remove: Option<OnePasswordAccount>,
}

impl OnePasswordUi {
    pub(super) fn show_progress(&self, ui: &mut egui::Ui, catalog: &Catalog) -> bool {
        if let Some(job) = &self.job {
            job.show(ui, catalog, "1Password");
            true
        } else {
            false
        }
    }
    pub(super) fn reading(&self) -> bool {
        self.job.is_some()
    }

    /// The wizard or the page is open in the credential services.
    pub(super) fn setting_up(&self) -> bool {
        self.view == View::Wizard
    }

    pub(super) fn showing(&self) -> bool {
        self.view != View::Closed
    }

    pub(super) fn title<'a>(&self, catalog: &'a Catalog) -> &'a str {
        match self.view {
            View::Wizard => catalog.text("op_setup_title"),
            _ => "1Password",
        }
    }

    pub(super) fn close(&mut self) {
        self.view = View::Closed;
        self.wizard = None;
        self.confirm_remove = None;
    }

    pub(super) fn cancel_jobs(&mut self) {
        if let Some(job) = self.job.take() {
            job.cancel();
        }
        self.wizard = None;
        self.confirm_remove = None;
    }

    /// Invalidates stale wizard or setup-removal confirmations whenever the
    /// configured 1Password account changed externally.
    pub(super) fn invalidate_stale_dialogs(
        &mut self,
        current: Option<&OnePasswordAccount>,
        catalog: &Catalog,
    ) {
        if self
            .confirm_remove
            .as_ref()
            .is_some_and(|expected| Some(expected) != current)
        {
            self.confirm_remove = None;
        }
        if self
            .wizard
            .as_ref()
            .is_some_and(|wizard| wizard.initial_account.as_ref() != current)
        {
            if let Some(job) = self.job.take() {
                job.cancel();
            }
            self.wizard = None;
            if self.view == View::Wizard {
                self.view = if current.is_some() {
                    View::Page
                } else {
                    View::Closed
                };
            }
            self.message = Some((true, catalog.text("host_changed").to_owned()));
        }
    }

    /// Records what a host operation found: `None` when it succeeded, else
    /// its failure code.
    pub(super) fn note_result(&mut self, code: Option<&str>) {
        match code {
            None => self.state = Some(OpState::Connected),
            Some(code) => {
                if let Some(state) = OpState::of_code(code) {
                    self.state = Some(state);
                }
            }
        }
    }
}

/// What the user did on 1Password's card, page or wizard this frame.
#[derive(Clone)]
pub(super) enum PageAction {
    StartSetup,
    OpenPage,
    SetEnabled(bool),
    Back,
    Refresh,
    RemoveSetup(Option<OnePasswordAccount>),
    Search,
    BrowseCli,
    Check,
    Authorize,
    Finish,
    StepBack,
    CancelSetup,
    Close,
}

impl HostsApp {
    fn start_op_job(
        &mut self,
        work: impl FnOnce(&Catalog) -> Result<Event, Failure> + Send + 'static,
    ) {
        if self.onepassword.job.is_some() {
            return;
        }
        self.onepassword.message = None;
        if let Some(wizard) = self.onepassword.wizard.as_mut() {
            wizard.error = None;
        }
        let catalog = self.catalog.clone();
        self.onepassword.job = Some(spawn_job(
            self.repaint_context.clone(),
            self.catalog.clone(),
            move || Ok(work(&catalog)),
        ));
    }

    /// Lists and reconciles the vault on a worker thread (keeping the blocking
    /// credential lock off the GUI thread); the window refreshes from disk when
    /// it lands. The first `op` call of this process makes 1Password ask the user.
    pub(super) fn refresh_onepassword_hosts(&mut self) {
        let Ok(op) = Op::from_settings(&self.store.onepassword) else {
            return;
        };
        let account = op.account.clone();
        let expected_account = self.store.onepassword.account.clone();
        let expected_cli_path = self.store.onepassword.cli_path.clone();
        let fallback_baseline = crate::vault_hosts::provider_mirror_baseline(
            &self.store,
            crate::model::VaultProvider::OnePassword,
        );
        self.start_op_job(move |catalog| {
            let control = codex_hosts_bw::operation::Control::current();
            let is_cancelled = || {
                control
                    .as_ref()
                    .is_some_and(|c| c.snapshot().stopped.is_some())
            };
            let cancelled_failure = || Failure {
                state: OpState::Connected,
                text: catalog.text("op_err_failed").to_owned(),
            };
            let baseline = crate::storage::HostStore::load()
                .map(|store| {
                    crate::vault_hosts::provider_mirror_baseline(
                        &store,
                        crate::model::VaultProvider::OnePassword,
                    )
                })
                .unwrap_or(fallback_baseline);
            let (refresh_seq, items) = block_on(op.list_items_gated_with_seq())
                .map_err(|text| Failure {
                    state: OpState::Failed,
                    text,
                })?
                .map_err(|error| Failure::of(catalog, &error))?;
            if is_cancelled() {
                return Err(cancelled_failure());
            }
            let Some(_locks) =
                crate::storage::acquire_write_and_credential_lock_cancellable(None, &is_cancelled)
                    .map_err(|error| Failure {
                        state: OpState::Connected,
                        text: catalog.format("storage_error", &[("error", &error)]),
                    })?
            else {
                return Err(cancelled_failure());
            };
            if onepassword::refresh_seq_superseded(&account, refresh_seq) {
                return Ok(Event::Refreshed {
                    account,
                    reconciled: None,
                });
            }
            let mut store = HostStore::load().map_err(|error| Failure {
                state: OpState::Connected,
                text: catalog.format("storage_error", &[("error", &error.to_string())]),
            })?;
            if is_cancelled() {
                return Err(cancelled_failure());
            }
            if store.onepassword.account != expected_account
                || store.onepassword.cli_path != expected_cli_path
                || !store.onepassword.enabled
            {
                return Ok(Event::Refreshed {
                    account,
                    reconciled: None,
                });
            }
            let reconciled =
                onepassword::reconcile_with_baseline(&op, &mut store, &items, Some(&baseline));
            if is_cancelled() {
                return Err(cancelled_failure());
            }
            if reconciled.changed {
                store.save().map_err(|error| Failure {
                    state: OpState::Connected,
                    text: catalog.format("storage_error", &[("error", &error.to_string())]),
                })?;
            }
            onepassword::mark_refresh_seq_persisted(&account, refresh_seq);
            Ok(Event::Refreshed {
                account,
                reconciled: Some(reconciled),
            })
        });
    }

    /// Opens the credential services on 1Password: its page once set up,
    /// else the wizard.
    pub(super) fn open_onepassword_page(&mut self) {
        self.open_credential_services();
        if self.service_configured(HostGroup::OnePassword) {
            self.onepassword.view = View::Page;
        } else {
            self.onepassword_act(PageAction::StartSetup);
        }
    }

    pub(super) fn poll_onepassword(&mut self) {
        let Some(result) = self.onepassword.job.as_ref().and_then(|job| job.poll()) else {
            return;
        };
        self.onepassword.job = None;
        let failure = match result {
            Ok(Ok(event)) => {
                self.onepassword_event(event);
                return;
            }
            Ok(Err(failure)) => failure,
            Err(text) => Failure {
                state: OpState::Failed,
                text,
            },
        };
        let panel = &mut self.onepassword;
        panel.state = Some(failure.state);
        match panel.view {
            View::Wizard => {
                if let Some(wizard) = panel.wizard.as_mut() {
                    wizard.error = Some(failure.text);
                }
            }
            View::Page => panel.message = Some((true, failure.text)),
            View::Closed => self.set_status(super::status::StatusKind::Error, failure.text),
        }
    }

    fn onepassword_event(&mut self, event: Event) {
        let configured = self.store.onepassword.account.clone();
        let panel = &mut self.onepassword;
        match event {
            Event::Checked {
                path,
                version,
                accounts,
            } => {
                let Some(wizard) = panel.wizard.as_mut() else {
                    return;
                };
                wizard.cli_path = path.display().to_string();
                wizard.version = Some(version);
                wizard.account = configured
                    .as_ref()
                    .and_then(|known| {
                        accounts
                            .iter()
                            .position(|account| account.account_uuid == known.account_id)
                    })
                    .unwrap_or_default();
                wizard.accounts = accounts;
                wizard.step = Step::Authorize;
            }
            Event::Vaults(vaults) => {
                panel.state = Some(OpState::Connected);
                let Some(wizard) = panel.wizard.as_mut() else {
                    return;
                };
                let known = configured.as_ref().map(|known| known.vault_id.as_str());
                let chosen = vaults
                    .iter()
                    .position(|vault| Some(vault.id.as_str()) == known)
                    .or_else(|| vaults.iter().position(|vault| vault.name == DEFAULT_VAULT));
                wizard.new_vault = chosen.is_none();
                wizard.vault = chosen.unwrap_or_default();
                wizard.vaults = vaults;
                wizard.step = Step::Vault;
            }
            Event::Created(account_uuid, vault) => {
                panel.state = Some(OpState::Connected);
                self.finish_onepassword_setup(Some(account_uuid.as_str()), vault);
            }
            Event::Refreshed {
                account,
                reconciled,
            } => {
                panel.state = Some(OpState::Connected);
                self.finish_onepassword_refreshed(&account, reconciled);
            }
        }
    }

    fn finish_onepassword_refreshed(
        &mut self,
        listed_account: &OnePasswordAccount,
        reconciled: Option<crate::vault_hosts::Reconciled>,
    ) {
        if let Err(error) = self.refresh_hosts() {
            self.set_status_format("storage_error", &[("error", &error)]);
            return;
        }
        let Some(result) = reconciled else {
            return;
        };
        let Ok(op) = Op::from_settings(&self.store.onepassword) else {
            return;
        };
        if op.account.account_id != listed_account.account_id
            || op.account.vault_id != listed_account.vault_id
        {
            return;
        }
        self.forget_missing_selection();
        let mut text = self
            .catalog
            .format("op_refreshed", &[("count", &result.hosts.to_string())]);
        if !result.problems.is_empty() {
            let names: Vec<&str> = result
                .problems
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            text.push_str("  ");
            text.push_str(&self.catalog.format(
                "op_problems",
                &[
                    ("count", &result.problems.len().to_string()),
                    ("names", &names.join(", ")),
                ],
            ));
        }
        let panel = &mut self.onepassword;
        panel.note = Some(if result.hosts == 0 {
            self.catalog.text("op_section_empty").to_owned()
        } else {
            String::new()
        });
        panel.problems = result.problems;
        panel.message = Some((false, text.clone()));
        self.set_status(super::status::StatusKind::Success, text);
    }

    fn forget_missing_selection(&mut self) {
        super::reconcile_host_editor(&mut self.editor, &mut self.selected, &self.store);
    }

    fn save_onepassword_settings(
        &mut self,
        update: impl FnOnce(&mut crate::storage::HostStore) -> Result<(), String>,
    ) -> bool {
        if let Err(error) = self.mutate_store(update) {
            self.set_status_format("storage_error", &[("error", &error)]);
            return false;
        }
        self.forget_missing_selection();
        if let Err(error) = crate::vault_hosts::cache::reset(VaultProvider::OnePassword) {
            self.set_status_format("storage_error", &[("error", &error)]);
        }
        true
    }

    /// Saves the wizard's choice, closes the dialog and says what is next.
    fn finish_onepassword_setup(&mut self, expected_account_uuid: Option<&str>, vault: OpVault) {
        let Some(mut wizard) = self.onepassword.wizard.take() else {
            return;
        };
        let Some(chosen) = wizard.account().cloned() else {
            self.onepassword.wizard = Some(wizard);
            return;
        };
        if let Some(expected) = expected_account_uuid
            && chosen.account_uuid != expected
        {
            wizard.error = Some(self.catalog.text("transfer_target_changed").to_owned());
            self.onepassword.wizard = Some(wizard);
            return;
        }
        let account = OnePasswordAccount {
            account_id: chosen.account_uuid,
            url: chosen.url,
            email: chosen.email,
            vault_id: vault.id.clone(),
            vault_name: vault.name.clone(),
        };
        let previous = wizard.initial_account.clone();
        let done = SetupDone {
            service: HostGroup::OnePassword,
            account: if account.email.is_empty() {
                account.url.clone()
            } else {
                account.email.clone()
            },
            place: account.vault_name.clone(),
            store_error: None,
        };
        let conflict = self.catalog.text("host_changed").to_owned();
        if !self.save_onepassword_settings(|store| {
            if store.onepassword.account != previous {
                return Err(conflict);
            }
            let same_place = previous.as_ref().is_some_and(|known| {
                known.account_id == account.account_id && known.vault_id == account.vault_id
            });
            if !same_place {
                crate::vault_hosts::clear_provider_mirrors(store, VaultProvider::OnePassword);
            }
            store.onepassword.enabled = true;
            store.onepassword.cli_path = Some(PathBuf::from(wizard.cli_path.trim()));
            store.onepassword.account = Some(account);
            Ok(())
        }) {
            if let Some(pos) = wizard
                .vaults
                .iter()
                .position(|existing| existing.id == vault.id)
            {
                wizard.vaults[pos] = vault;
                wizard.vault = pos;
            } else {
                wizard.vaults.push(vault);
                wizard.vault = wizard.vaults.len() - 1;
            }
            wizard.new_vault = false;
            wizard.error = Some(self.status.text.clone());
            self.onepassword.wizard = Some(wizard);
            return;
        }
        self.onepassword.note = None;
        self.onepassword.problems.clear();
        self.close_credential_services();
        self.set_status_key("op_setup_done");
        self.setup_done = Some(done);
        // The vault's items become hosts right away.
        self.refresh_onepassword_hosts();
    }

    pub(super) fn onepassword_act(&mut self, act: PageAction) {
        let panel = &mut self.onepassword;
        match act {
            PageAction::StartSetup => {
                panel.wizard = Some(Wizard::new(&self.store.onepassword));
                panel.view = View::Wizard;
                panel.confirm_remove = None;
            }
            PageAction::OpenPage => {
                panel.view = View::Page;
                panel.message = None;
            }
            PageAction::SetEnabled(enabled) => {
                self.save_onepassword_settings(|store| {
                    store.onepassword.enabled = enabled;
                    Ok(())
                });
            }
            PageAction::Back => panel.close(),
            PageAction::Refresh => self.refresh_onepassword_hosts(),
            PageAction::RemoveSetup(expected_account) => {
                let conflict = self.catalog.text("host_changed").to_owned();
                if self.save_onepassword_settings(|store| {
                    if store.onepassword.account != expected_account {
                        return Err(conflict);
                    }
                    store.onepassword = OnePasswordSettings::default();
                    crate::vault_hosts::clear_provider_mirrors(store, VaultProvider::OnePassword);
                    Ok(())
                }) {
                    if self.pending_local_commit.as_ref().is_some_and(|plan| {
                        plan.profile.vault_provider() == Some(VaultProvider::OnePassword)
                    }) {
                        self.pending_local_commit = None;
                    }
                    if self.editor.as_ref().is_some_and(|editor| {
                        !editor.draft
                            && editor.profile.vault_provider() == Some(VaultProvider::OnePassword)
                    }) {
                        self.editor = None;
                        self.forget_missing_selection();
                    }
                    self.onepassword.state = None;
                    self.onepassword.message = None;
                    self.onepassword.note = None;
                    self.onepassword.problems.clear();
                    self.onepassword.close();
                }
            }
            PageAction::BrowseCli => {
                if let Some(id) = panel.wizard.as_ref().map(|wizard| wizard.id) {
                    self.start_file_picker(
                        || {
                            rfd::FileDialog::new()
                                .add_filter("op", &["exe"])
                                .pick_file()
                        },
                        move |app, path| {
                            if let Some(wizard) = app
                                .onepassword
                                .wizard
                                .as_mut()
                                .filter(|wizard| wizard.id == id && wizard.step == Step::Cli)
                            {
                                wizard.cli_path = path.display().to_string();
                                wizard.found = false;
                                wizard.version = None;
                            }
                        },
                    );
                }
            }
            PageAction::Search => {
                if let Some(wizard) = panel.wizard.as_mut() {
                    wizard.search();
                }
            }
            PageAction::Check => {
                let Some(wizard) = panel.wizard.as_ref() else {
                    return;
                };
                let path = PathBuf::from(wizard.cli_path.trim());
                self.start_op_job(move |catalog| {
                    let failed = |error: OpError| Failure::of(catalog, &error);
                    let exe = OpExecutable::new(path).map_err(failed)?;
                    let (version, accounts) = block_on(onepassword::check_cli(&exe))
                        .map_err(|text| Failure {
                            state: OpState::Failed,
                            text,
                        })?
                        .map_err(failed)?;
                    Ok(Event::Checked {
                        path: exe.path().to_path_buf(),
                        version,
                        accounts,
                    })
                });
            }
            PageAction::Authorize | PageAction::Finish => {
                let Some(wizard) = panel.wizard.as_ref() else {
                    return;
                };
                let (Some(account), Ok(exe)) = (
                    wizard.account().map(|account| account.account_uuid.clone()),
                    OpExecutable::new(wizard.cli_path.trim()),
                ) else {
                    return;
                };
                if matches!(act, PageAction::Finish) && !wizard.new_vault {
                    if let Some(vault) = wizard.vaults.get(wizard.vault).cloned() {
                        self.finish_onepassword_setup(Some(account.as_str()), vault);
                    }
                    return;
                }
                let new_vault =
                    matches!(act, PageAction::Finish).then(|| wizard.vault_name.clone());
                self.start_op_job(move |catalog| {
                    let event = match new_vault {
                        None => block_on(onepassword::list_vaults(&exe, &account))
                            .map(|listed| listed.map(Event::Vaults)),
                        Some(name) => block_on(onepassword::create_vault(&exe, &account, &name))
                            .map(|created| {
                                created.map(|vault| Event::Created(account.clone(), vault))
                            }),
                    };
                    event
                        .map_err(|text| Failure {
                            state: OpState::Failed,
                            text,
                        })?
                        .map_err(|error| Failure::of(catalog, &error))
                });
            }
            PageAction::StepBack => {
                if let Some(wizard) = panel.wizard.as_mut() {
                    wizard.error = None;
                    wizard.step = match wizard.step {
                        Step::Vault => Step::Authorize,
                        _ => Step::Cli,
                    };
                }
            }
            PageAction::CancelSetup => {
                let configured = self.service_configured(HostGroup::OnePassword);
                let panel = &mut self.onepassword;
                if let Some(job) = &panel.job {
                    job.cancel();
                }
                panel.wizard = None;
                panel.view = if configured { View::Page } else { View::Closed };
            }
            PageAction::Close => self.close_credential_services(),
        }
    }

    /// The toolbar's state word for 1Password once it is set up and on.
    pub(super) fn onepassword_chip(&self, visuals: &egui::Visuals) -> (&'static str, Color32) {
        match self.onepassword.state {
            None => ("op_status_unknown", visuals.weak_text_color()),
            Some(state) => (state.status_key(), state.color(visuals)),
        }
    }

    /// The line under the 1Password section while it is empty.
    pub(super) fn onepassword_section_note(&self) -> String {
        let key = match self.onepassword.state {
            Some(OpState::NotAuthorized) => "op_section_not_authorized",
            Some(OpState::AppClosed) => "op_section_app_closed",
            Some(OpState::IntegrationOff) => "op_err_integration",
            _ => match &self.onepassword.note {
                Some(note) => return note.clone(),
                None => "op_section_unloaded",
            },
        };
        self.catalog.text(key).to_owned()
    }
}

fn host_count(store: &HostStore) -> usize {
    store
        .hosts
        .iter()
        .filter(|host| host.vault_provider() == Some(VaultProvider::OnePassword))
        .count()
}

/// The state line of the card and the page.
fn state_text(catalog: &Catalog, settings: &OnePasswordSettings, panel: &OnePasswordUi) -> String {
    if !settings.enabled {
        return catalog.text("service_status_disabled").to_owned();
    }
    catalog
        .text(panel.state.map_or("op_status_unknown", OpState::status_key))
        .to_owned()
}

/// 1Password's card on the credential services overview.
pub(super) fn card(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    store: &HostStore,
    panel: &mut OnePasswordUi,
) -> Option<PageAction> {
    let settings = &store.onepassword;
    let configured = settings.account.is_some() && settings.cli_path.is_some();
    let mut enabled = settings.enabled;
    let status = match settings.account.as_ref().filter(|_| configured) {
        None => catalog.text("op_not_configured").to_owned(),
        Some(account) => format!(
            "{}  ·  {}  ·  {}",
            state_text(catalog, settings, panel),
            account.url,
            account.vault_name
        ),
    };
    let clicked = service_card(
        ui,
        catalog,
        ServiceCard {
            name: "1Password",
            text: catalog.text("service_onepassword_text"),
            hosts: host_count(store),
            enabled: configured.then_some(&mut enabled),
            status,
            busy: panel.reading(),
            button: Some(catalog.text(if configured {
                "service_manage"
            } else {
                "bw_start_setup"
            })),
        },
    );
    if enabled != settings.enabled {
        return Some(PageAction::SetEnabled(enabled));
    }
    clicked.then_some(if configured {
        PageAction::OpenPage
    } else {
        PageAction::StartSetup
    })
}

/// The wizard or the page, whichever is open.
pub(super) fn page(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    store: &HostStore,
    panel: &mut OnePasswordUi,
) -> Option<PageAction> {
    let busy = panel.reading();
    if panel.view == View::Wizard
        && let Some(wizard) = panel.wizard.as_mut()
    {
        return wizard_body(ui, catalog, wizard, busy);
    }
    let mut action = None;
    if back_link(ui, catalog) {
        action = Some(PageAction::Back);
    }
    ui.add_space(4.0);
    let settings = &store.onepassword;
    if let Some(account) = &settings.account {
        egui::Grid::new("op_page")
            .num_columns(2)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                ui.label(catalog.text("op_account"));
                if account.email.is_empty() {
                    ui.label(&account.url);
                } else {
                    ui.label(format!("{}  ({})", account.url, account.email));
                }
                ui.end_row();
                ui.label(catalog.text("op_vault"));
                ui.label(&account.vault_name);
                ui.end_row();
                ui.label(catalog.text("op_cli_path"));
                ui.label(
                    settings
                        .cli_path
                        .as_ref()
                        .map(|path| path.display().to_string())
                        .unwrap_or_default(),
                );
                ui.end_row();
                ui.label(catalog.text("op_state"));
                let color = match panel.state.filter(|_| settings.enabled) {
                    Some(state) => state.color(ui.visuals()),
                    None => ui.visuals().weak_text_color(),
                };
                ui.colored_label(color, state_text(catalog, settings, panel));
                ui.end_row();
                ui.label(catalog.text("op_hosts"));
                ui.label(host_count(store).to_string());
                ui.end_row();
            });
    }
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                settings.enabled && !busy,
                theme::primary_button(ui, catalog.text("vault_action_refresh")),
            )
            .clicked()
        {
            action = Some(PageAction::Refresh);
        }
        if ui
            .add_enabled(!busy, egui::Button::new(catalog.text("op_reconfigure")))
            .clicked()
        {
            action = Some(PageAction::StartSetup);
        }
        if busy {
            ui.spinner();
        }
    });
    if busy {
        prompt_callout(ui, catalog);
    }
    if let Some((is_error, text)) = &panel.message {
        let color = if *is_error {
            ui.visuals().error_fg_color
        } else {
            ui.visuals().strong_text_color()
        };
        ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
    }
    if !panel.problems.is_empty() {
        ui.add_space(6.0);
        ui.label(RichText::new(catalog.text("op_problems_title")).strong());
        for (name, problem) in &panel.problems {
            ui.label(format!("•  {name}: {}", catalog.text(problem_key(problem))));
        }
    }
    ui.add_space(12.0);
    if let Some(expected) = panel.confirm_remove.clone() {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(catalog.text("op_confirm_remove")).wrap());
            ui.horizontal(|ui| {
                if ui
                    .add(theme::danger_confirm_button(
                        ui,
                        catalog.text("bw_remove_setup"),
                    ))
                    .clicked()
                {
                    panel.confirm_remove = None;
                    action = Some(PageAction::RemoveSetup(Some(expected.clone())));
                }
                if ui.button(catalog.text("cancel")).clicked() {
                    panel.confirm_remove = None;
                }
            });
        });
    } else if ui
        .add_enabled(
            !busy,
            theme::danger_button(ui, catalog.text("bw_remove_setup")),
        )
        .clicked()
    {
        panel.confirm_remove = settings.account.clone();
    }
    if close_row(ui, catalog) {
        action = Some(PageAction::Close);
    }
    action
}

/// Says that 1Password is about to ask, and where to answer.
fn prompt_callout(ui: &mut egui::Ui, catalog: &Catalog) {
    egui::Frame::group(ui.style())
        .fill(theme::section_fill(ui.visuals()))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(catalog.text("op_prompt_title")).strong());
            ui.add(egui::Label::new(catalog.text("op_prompt_text")).wrap());
        });
}

fn wizard_body(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    wizard: &mut Wizard,
    busy: bool,
) -> Option<PageAction> {
    let keys: Vec<&str> = STEPS.iter().map(|(_, key)| *key).collect();
    let current = STEPS
        .iter()
        .position(|(step, _)| *step == wizard.step)
        .unwrap_or_default();
    let busy_text = busy.then(|| {
        catalog.text(if wizard.step == Step::Cli {
            "busy"
        } else {
            "op_waiting_prompt"
        })
    });
    super::dialogs::wizard_header(
        ui,
        catalog,
        &keys,
        current,
        wizard.error.as_deref(),
        busy_text,
    );
    let mut action = None;
    match wizard.step {
        Step::Cli => {
            ui.add(egui::Label::new(catalog.text("op_cli_hint")).wrap());
            ui.horizontal(|ui| {
                let field = ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut wizard.cli_path)
                        .desired_width(400.0)
                        .hint_text(catalog.text("op_cli_missing")),
                );
                if field.changed() {
                    wizard.found = false;
                    wizard.version = None;
                }
                if ui
                    .add_enabled(!busy, egui::Button::new(catalog.text("wizard_browse_cli")))
                    .clicked()
                {
                    action = Some(PageAction::BrowseCli);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new(catalog.text("op_search_again")))
                    .clicked()
                {
                    action = Some(PageAction::Search);
                }
            });
            if wizard.found {
                ui.label(
                    RichText::new(catalog.text("op_cli_found_auto"))
                        .small()
                        .color(theme::success_color(ui.visuals())),
                );
            }
            if wizard.cli_path.trim().is_empty() {
                ui.add_space(4.0);
                ui.add(egui::Label::new(catalog.text("op_install_hint")).wrap());
                ui.horizontal(|ui| {
                    ui.code(INSTALL_COMMAND);
                    theme::copy_button(
                        ui,
                        catalog,
                        "op_copy_command",
                        egui::Id::new("op_copy_install_command"),
                        Some(INSTALL_COMMAND),
                        true,
                    );
                });
            }
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(catalog.text("op_integration_hint"))
                        .small()
                        .weak(),
                )
                .wrap(),
            );
            let ready = !busy && std::path::Path::new(wizard.cli_path.trim()).is_file();
            action = action.or(
                wizard_buttons(ui, catalog, busy, ready, "wizard_next", false).map(
                    |act| match act {
                        PageAction::Finish => PageAction::Check,
                        other => other,
                    },
                ),
            );
        }
        Step::Authorize => {
            if let Some(version) = &wizard.version {
                ui.label(
                    RichText::new(catalog.format("op_cli_found", &[("version", version)]))
                        .small()
                        .weak(),
                );
            }
            ui.horizontal(|ui| {
                ui.label(catalog.text("op_account"));
                let label = |account: &OpAccount| {
                    if account.email.is_empty() {
                        account.url.clone()
                    } else {
                        format!("{} ({})", account.url, account.email)
                    }
                };
                if wizard.accounts.len() <= 1 {
                    ui.label(wizard.account().map(label).unwrap_or_default());
                } else {
                    let selected = wizard.account().map(label).unwrap_or_default();
                    ui.add_enabled_ui(!busy, |ui| {
                        egui::ComboBox::from_id_salt("op_account")
                            .selected_text(selected)
                            .show_ui(ui, |ui| {
                                for (index, account) in wizard.accounts.iter().enumerate() {
                                    if ui
                                        .selectable_label(index == wizard.account, label(account))
                                        .clicked()
                                    {
                                        wizard.account = index;
                                    }
                                }
                            });
                    });
                }
            });
            ui.add_space(6.0);
            prompt_callout(ui, catalog);
            let ready = !busy && wizard.account().is_some();
            action =
                wizard_buttons(ui, catalog, busy, ready, "op_authorize", true).map(
                    |act| match act {
                        PageAction::Finish => PageAction::Authorize,
                        other => other,
                    },
                );
        }
        Step::Vault => {
            ui.add(egui::Label::new(catalog.text("op_vault_text")).wrap());
            ui.add_space(4.0);
            ui.add_enabled_ui(!busy, |ui| {
                ui.radio_value(&mut wizard.new_vault, true, catalog.text("op_vault_new"));
                if wizard.new_vault {
                    ui.indent("op_vault_new", |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut wizard.vault_name).desired_width(320.0),
                        );
                    });
                }
                if !wizard.vaults.is_empty() {
                    ui.radio_value(
                        &mut wizard.new_vault,
                        false,
                        catalog.text("op_vault_existing"),
                    );
                    if !wizard.new_vault {
                        ui.indent("op_vault_existing", |ui| {
                            let selected = wizard
                                .vaults
                                .get(wizard.vault)
                                .map(|vault| vault.name.clone())
                                .unwrap_or_default();
                            egui::ComboBox::from_id_salt("op_vault")
                                .selected_text(selected)
                                .show_ui(ui, |ui| {
                                    for (index, vault) in wizard.vaults.iter().enumerate() {
                                        if ui
                                            .selectable_label(index == wizard.vault, &vault.name)
                                            .clicked()
                                        {
                                            wizard.vault = index;
                                        }
                                    }
                                });
                        });
                    }
                }
            });
            let ready = !busy
                && if wizard.new_vault {
                    !wizard.vault_name.trim().is_empty()
                } else {
                    wizard.vaults.get(wizard.vault).is_some()
                };
            action = wizard_buttons(ui, catalog, busy, ready, "op_finish", true);
        }
    }
    action
}

/// Primary, Back (after the first step) and Cancel; the primary click is
/// reported as `Finish` for the caller to name.
fn wizard_buttons(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    busy: bool,
    ready: bool,
    primary: &str,
    back: bool,
) -> Option<PageAction> {
    let mut action = None;
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(ready, theme::primary_button(ui, catalog.text(primary)))
            .clicked()
        {
            action = Some(PageAction::Finish);
        }
        if back
            && ui
                .add_enabled(!busy, egui::Button::new(catalog.text("wizard_back")))
                .clicked()
        {
            action = Some(PageAction::StepBack);
        }
        if ui.button(catalog.text("cancel")).clicked() {
            action = Some(PageAction::CancelSetup);
        }
    });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_setup_reconciles_a_dirty_editor_to_a_served_host() {
        if !super::super::tests::in_isolated_store(
            "ui::onepassword::tests::removing_setup_reconciles_a_dirty_editor_to_a_served_host",
        ) {
            return;
        }
        use crate::model::{HostProfile, VaultHostRef};
        let context = egui::Context::default();
        let mut vaulted = HostProfile::new("removed".into());
        vaulted.vault = Some(VaultHostRef {
            item_id: vaulted.id,
            provider: VaultProvider::OnePassword,
            ..Default::default()
        });
        let mut disabled = HostProfile::new("hidden".into());
        disabled.vault = Some(VaultHostRef {
            item_id: disabled.id,
            provider: VaultProvider::Bitwarden,
            ..Default::default()
        });
        let local = HostProfile::new("local".into());
        let mut app = super::super::tests::metadata_test_app(&context, "en", vaulted);
        app.store.bitwarden.enabled = false;
        app.store.hosts.extend([disabled, local.clone()]);
        app.store.save().unwrap();
        app.editor.as_mut().unwrap().tag_input = "dirty".into();

        app.onepassword_act(PageAction::RemoveSetup(None));

        assert_eq!(app.selected, Some(local.id));
        assert_eq!(app.editor.as_ref().unwrap().profile, local);
        assert_eq!(app.store.hosts.len(), 2);
    }

    #[test]
    fn codes_tell_the_state_of_the_app() {
        assert_eq!(
            OpState::of_code("ONEPASSWORD_LOCKED"),
            Some(OpState::NotAuthorized)
        );
        assert_eq!(
            OpState::of_code("ONEPASSWORD_ITEM_MISSING"),
            Some(OpState::Connected)
        );
        assert_eq!(OpState::of_code("ONEPASSWORD_DISABLED"), None);
        assert_eq!(OpState::of_code("BITWARDEN_LOCKED"), None);
        assert_eq!(
            OpState::of_error(&OpError::AppUnavailable),
            OpState::AppClosed
        );
    }

    fn window_texts(app: &mut HostsApp, context: &egui::Context) -> Vec<String> {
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
            texts = super::super::tests::painted_texts(&output.shapes)
                .into_iter()
                .map(|(text, _, _)| text)
                .collect();
        }
        texts
    }

    #[test]
    fn the_wizard_fills_in_the_cli_and_warns_before_the_prompt() {
        for locale in ["en", "zh-CN", "zh-TW", "ja"] {
            let context = egui::Context::default();
            super::super::theme::configure_fonts(&context, locale);
            let mut app = super::super::tests::metadata_test_app(
                &context,
                locale,
                crate::model::HostProfile::new("local".into()),
            );
            let catalog = app.catalog.clone();
            app.open_onepassword_page();
            assert!(
                app.onepassword.showing(),
                "{locale}: not set up, so the wizard"
            );
            {
                let wizard = app.onepassword.wizard.as_mut().unwrap();
                wizard.cli_path = "C:/op/op.exe".into();
                wizard.found = true;
            }
            let texts = window_texts(&mut app, &context);
            let has = |texts: &[String], key: &str| texts.iter().any(|t| t == catalog.text(key));
            assert!(has(&texts, "op_setup_title"), "{locale}: wizard title");
            assert!(has(&texts, "op_cli_found_auto"), "{locale}: found path");
            assert!(
                texts.iter().any(|t| t == "C:/op/op.exe"),
                "{locale}: the path is filled in"
            );

            // While the authorization call runs, the window says where the
            // 1Password prompt is and what to press.
            {
                let wizard = app.onepassword.wizard.as_mut().unwrap();
                wizard.step = Step::Authorize;
                wizard.accounts = vec![OpAccount {
                    url: "my.1password.com".into(),
                    email: "me@example.com".into(),
                    account_uuid: "TESTACCOUNTAAAAAAAAAAAAAAA".into(),
                }];
            }
            let (hold, wait) = std::sync::mpsc::channel::<()>();
            app.onepassword.job = Some(spawn_job(context.clone(), catalog.clone(), move || {
                let _ = wait.recv();
                Err("stopped".to_owned())
            }));
            let texts = window_texts(&mut app, &context);
            assert!(has(&texts, "op_prompt_title"), "{locale}: prompt callout");
            assert!(has(&texts, "op_waiting_prompt"), "{locale}: waiting line");
            drop(hold);
        }
    }

    #[test]
    fn a_set_up_1password_gets_a_menu_entry_a_section_and_a_chip() {
        let context = egui::Context::default();
        super::super::theme::configure_fonts(&context, "en");
        let mut app = super::super::tests::metadata_test_app(
            &context,
            "en",
            crate::model::HostProfile::new("local".into()),
        );
        assert!(app.ready_vaults().is_empty());
        app.store.onepassword.cli_path = Some(PathBuf::from("C:/op/op.exe"));
        app.store.onepassword.account = Some(OnePasswordAccount::default());
        assert_eq!(app.ready_vaults(), [HostGroup::OnePassword]);
        let visuals = egui::Visuals::default();
        let chip = |app: &HostsApp| {
            app.service_chip(HostGroup::OnePassword, &visuals)
                .unwrap()
                .0
        };
        assert_eq!(chip(&app), "1Password · Not checked yet");
        app.onepassword.note_result(Some("ONEPASSWORD_LOCKED"));
        assert_eq!(chip(&app), "1Password · Not authorized");
        assert_eq!(
            app.onepassword_section_note(),
            app.catalog.text("op_section_not_authorized")
        );
        app.onepassword.note_result(None);
        assert_eq!(chip(&app), "1Password · Connected");
        assert!(app.service_chip(HostGroup::Bitwarden, &visuals).is_none());
        assert_eq!(
            app.host_count_summary().as_deref(),
            Some("Local 1 · 1Password 0")
        );
    }

    #[test]
    fn only_1password_failures_are_worded_here() {
        let catalog = Catalog::for_locale(Some("en"));
        let locked = RemoteFailure::new("ONEPASSWORD_LOCKED", "x");
        assert_eq!(
            explain_code(&catalog, &locked).as_deref(),
            Some(catalog.text("op_err_not_authorized"))
        );
        let other = RemoteFailure::new("BITWARDEN_LOCKED", "x");
        assert!(explain_code(&catalog, &other).is_none());
    }

    #[test]
    fn round21_failed_remove_preserves_editor_and_failed_setup_retains_created_vault() {
        if !super::super::tests::in_isolated_store(
            "ui::onepassword::tests::round21_failed_remove_preserves_editor_and_failed_setup_retains_created_vault",
        ) {
            return;
        }
        let _guard = crate::credentials::test_lock();
        let context = egui::Context::default();
        super::super::theme::configure_fonts(&context, "en");
        let configured_account = OnePasswordAccount {
            account_id: "acct-live".into(),
            url: "my.1password.com".into(),
            email: "ops@example.com".into(),
            vault_id: "vault-live".into(),
            vault_name: "Codex Hosts".into(),
        };
        let mut op_host = crate::model::HostProfile::new("op-edge".into());
        op_host.address = "10.21.0.5".into();
        op_host.username = "ops".into();
        op_host.vault = Some(crate::model::VaultHostRef {
            provider: VaultProvider::OnePassword,
            item_id: op_host.id,
            external_id: Some("item-op-1".into()),
            item_name: "op-edge".into(),
            revision_date: "1".into(),
            metadata_complete: true,
        });
        let mut app = super::super::tests::metadata_test_app(&context, "en", op_host.clone());
        app.store.onepassword = OnePasswordSettings {
            enabled: true,
            cli_path: Some(PathBuf::from("C:/op/op.exe")),
            account: Some(configured_account.clone()),
            login_cache_minutes: 0,
        };
        app.store.save().unwrap();
        app.editor.as_mut().unwrap().profile.description = "unsaved edits".into();

        // M4: Removing setup with a mismatched expected account fails and keeps the open editor.
        let stale_account = OnePasswordAccount {
            vault_id: "vault-stale".into(),
            ..configured_account.clone()
        };
        app.onepassword_act(PageAction::RemoveSetup(Some(stale_account)));
        assert!(app.editor.is_some());
        assert_eq!(
            app.editor.as_ref().unwrap().profile.description,
            "unsaved edits"
        );
        assert!(app.store.onepassword.account.is_some());

        // M5: When saving settings fails after `op vault create`, the wizard
        // retains the returned vault and switches to existing-vault mode.
        let mut wizard = Wizard::new(&app.store.onepassword);
        wizard.cli_path = "C:/op/op.exe".into();
        wizard.step = Step::Vault;
        wizard.accounts = vec![OpAccount {
            url: "my.1password.com".into(),
            email: "ops@example.com".into(),
            account_uuid: "acct-live".into(),
        }];
        wizard.account = 0;
        wizard.new_vault = true;
        wizard.initial_account = None; // Force conflict against configured_account.
        app.onepassword.wizard = Some(wizard);
        app.finish_onepassword_setup(
            Some("acct-live"),
            OpVault {
                id: "vault-created-123".into(),
                name: "Created Vault".into(),
            },
        );
        let restored = app.onepassword.wizard.as_ref().unwrap();
        assert!(
            !restored.new_vault,
            "failed settings save must switch wizard out of create-new-vault mode"
        );
        assert_eq!(restored.vaults[restored.vault].id, "vault-created-123");

        // M4 success path: matching account removes setup and discards the non-draft editor.
        app.onepassword.wizard = None;
        app.onepassword_act(PageAction::RemoveSetup(Some(configured_account)));
        assert!(app.store.onepassword.account.is_none());
        assert!(app.editor.is_none());
    }
}
