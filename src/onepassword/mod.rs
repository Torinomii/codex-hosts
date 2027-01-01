//! 1Password as a credential store inside codex-hosts.
//!
//! The Login items of one vault are vault-backed hosts, read through the
//! official `op.exe` ([`cli`]): title = alias, first `ssh://` or `telnet://`
//! URL = endpoint, username and password = login, and the `codex-hosts`
//! section's `description` and `tags` fields. The window creates, edits and
//! archives those items like Bitwarden's. Signing in, unlocking, and
//! authorizing each process (Windows Hello) are the 1Password app's;
//! codex-hosts keeps no 1Password account credential, session, or re-authentication
//! policy. Host login snapshots have a configurable sliding idle lifetime
//! in process memory, defaulting to 60 minutes.
//! Listing never reads a password: `op item list` carries no
//! secrets, so the description and tags of a listed host stay as last read
//! from its item and are refreshed whenever the host is used.

mod cache;
pub(crate) mod cli;
mod desktop;
pub(crate) mod probe;
#[cfg(test)]
mod process_tests;

use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{HostProfile, OnePasswordAccount, OnePasswordSettings, Protocol, VaultProvider};
use crate::ssh::RemoteFailure;
use crate::storage::HostStore;
use crate::vault_hosts::{
    self, Admission, AdmittedLogin, DESCRIPTION_FIELD, HostFacts, HostWrite, ItemKey, ItemProblem,
    Listed, Reconciled, TAGS_FIELD, VaultLogin, WriteFailure,
};
use cli::{OpCall, OpError, OpExecutable, OpItem, OpItemSummary, OpRunner, RealRunner};

/// One prompt at a time: calls from this process take turns, so the first
/// one's Windows Hello authorization serves the rest.
static CLI_GATE: Mutex<()> = Mutex::const_new(());

pub(crate) fn clear_login_cache() {
    cache::clear();
}

/// Namespace of the profile ids derived from 1Password item ids.
const ITEM_NAMESPACE: Uuid = Uuid::from_u128(0x6f1d_0c2e_8a54_4c7e_9b3f_2d61_a0e4_51c7);

impl ItemKey {
    /// The key of a 1Password item; the profile id is derived from the
    /// account and the item id, so it is stable across refreshes.
    pub(crate) fn onepassword(account_id: &str, item_id: &str) -> Self {
        Self {
            provider: VaultProvider::OnePassword,
            id: Uuid::new_v5(
                &ITEM_NAMESPACE,
                format!("{account_id}/{item_id}").as_bytes(),
            ),
            external_id: Some(item_id.to_owned()),
        }
    }
}

/// `op` with the configured account and vault.
pub(crate) struct Op<R: OpRunner = RealRunner> {
    runner: R,
    exe: OpExecutable,
    pub(crate) account: OnePasswordAccount,
    cache_minutes: u32,
}

impl Op {
    /// The configured account, or the reason 1Password hosts cannot be
    /// served right now.
    pub(crate) fn from_settings(settings: &OnePasswordSettings) -> Result<Self, RemoteFailure> {
        if !settings.available() {
            cache::clear();
        }
        if !settings.enabled {
            return Err(RemoteFailure::new(
                "ONEPASSWORD_DISABLED",
                "1Password is switched off in codex-hosts; enable it under Credential services in the window.",
            ));
        }
        let (Some(account), Some(cli_path)) = (&settings.account, &settings.cli_path) else {
            return Err(RemoteFailure::new(
                "ONEPASSWORD_NOT_CONFIGURED",
                "1Password is not set up in codex-hosts; choose its vault in the credential manager first.",
            ));
        };
        let exe = OpExecutable::new(cli_path).map_err(|error| failure(error, ""))?;
        let mut op = Self::new(RealRunner, exe, account.clone());
        op.cache_minutes = settings.login_cache_minutes;
        Ok(op)
    }
}

impl<R: OpRunner> Op<R> {
    pub(crate) fn new(runner: R, exe: OpExecutable, account: OnePasswordAccount) -> Self {
        Self {
            runner,
            exe,
            account,
            cache_minutes: crate::model::DEFAULT_LOGIN_CACHE_MINUTES,
        }
    }

    async fn run(
        &self,
        make: impl Fn() -> Result<OpCall, OpError>,
    ) -> Result<Zeroizing<Vec<u8>>, OpError> {
        let result = run_with_app_start(&self.runner, &self.exe, make).await;
        if result.is_err() {
            cache::clear();
        }
        result
    }

    pub(crate) fn item_key(&self, item_id: &str) -> ItemKey {
        ItemKey::onepassword(&self.account.account_id, item_id)
    }

    /// The vault's items; nothing secret is read.
    pub(crate) async fn list_items(&self) -> Result<Vec<OpItemSummary>, OpError> {
        cache::clear();
        let (account, vault) = (&self.account.account_id, &self.account.vault_id);
        let stdout = self.run(|| OpCall::item_list(account, vault)).await?;
        cli::parse_item_list(&stdout)
    }

    /// Lists the vault's items under `CLI_GATE` while honoring the active GUI
    /// operation's cancellation and timeout budget, returning a monotonic
    /// listing sequence number stamped inside the gate so out-of-order
    /// persistence never resurrects items removed by a newer listing.
    pub(crate) async fn list_items_gated_with_seq(
        &self,
    ) -> Result<(u64, Vec<OpItemSummary>), OpError> {
        let control = codex_hosts_bw::operation::Control::current();
        if let Some(stopped) = control.as_ref().and_then(|c| c.snapshot().stopped) {
            return Err(OpError::Run(match stopped {
                codex_hosts_bw::operation::Stop::Cancelled => {
                    codex_hosts_bw::BwRunError::CancelledBeforeSpawn
                }
                codex_hosts_bw::operation::Stop::TimedOut => {
                    codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(std::time::Duration::ZERO)
                }
            }));
        }
        let remaining = control
            .as_ref()
            .map(|c| c.remaining(std::time::Duration::from_secs(600)));
        let _turn = tokio::select! {
            biased;
            _ = codex_hosts_bw::operation::cancelled(control.as_ref()) => {
                let error = match control.as_ref().and_then(|c| c.snapshot().stopped) {
                    Some(codex_hosts_bw::operation::Stop::TimedOut) => {
                        codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(std::time::Duration::ZERO)
                    }
                    _ => codex_hosts_bw::BwRunError::CancelledBeforeSpawn,
                };
                return Err(OpError::Run(error));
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
                return Err(OpError::Run(codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(
                    remaining.unwrap_or(std::time::Duration::ZERO),
                )));
            }
            gate = CLI_GATE.lock() => gate,
        };
        let items = self.list_items().await?;
        Ok((next_refresh_seq(), items))
    }

    /// One whole item, password included.
    pub(crate) async fn get_item(&self, item_id: &str) -> Result<OpItem, OpError> {
        let (account, vault) = (&self.account.account_id, &self.account.vault_id);
        let stdout = self
            .run(|| OpCall::item_get(account, vault, item_id))
            .await?;
        cli::parse_item(stdout)
    }

    /// Writes the host into its item, or creates the item. An existing item
    /// whose version is not the one the editor read is left alone.
    #[cfg(test)]
    pub(crate) async fn save(&self, write: &HostWrite) -> Result<OpItem, WriteFailure> {
        self.save_checked(write, || Ok(())).await
    }

    /// Writes the host into its item, invoking `before_write` immediately
    /// before EVERY `op item create` / `op item edit` attempt. For edits, any
    /// pre-connection retry while starting the desktop app restarts the full
    /// `get_item -> check_revision -> before_write` sequence so stale revisions
    /// or switched destinations are never written.
    pub(crate) async fn save_checked(
        &self,
        write: &HostWrite,
        before_write: impl Fn() -> Result<(), RemoteFailure>,
    ) -> Result<OpItem, WriteFailure> {
        let (account, vault) = (&self.account.account_id, &self.account.vault_id);
        let mut codex = write.codex_fields();
        let section: Vec<(&str, String)> = [DESCRIPTION_FIELD, TAGS_FIELD]
            .into_iter()
            .map(|label| (label, codex.remove(label).unwrap_or_default()))
            .collect();
        let fields = cli::ItemFields {
            title: &write.name,
            host_uri: &write.host_uri,
            username: &write.username,
            password: &write.password,
            section: &section,
        };
        let alias = write.name.as_str();
        let stdout = match write.external_id.as_deref() {
            None => {
                let json = cli::new_item_json(&fields);
                run_with_app_start_checked(&self.runner, &self.exe, alias, &before_write, || {
                    OpCall::item_create(account, vault, json.clone())
                })
                .await
            }
            Some(item_id) => {
                let mut retried = false;
                let mut startup_deadline = None;
                loop {
                    let current = self
                        .get_item(item_id)
                        .await
                        .map_err(|error| WriteFailure::BeforeWrite(failure(error, alias)))?;
                    vault_hosts::check_revision(
                        &write.expected_revision,
                        Some(&current.summary().version.to_string()),
                    )?;
                    let actual_description = current
                        .codex_field(DESCRIPTION_FIELD)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let actual_tags = vault_hosts::parse_tags(
                        &current
                            .codex_field(TAGS_FIELD)
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    );
                    let mut resolved =
                        write.resolved_codex_fields(&actual_description, &actual_tags);
                    let json = if write.tags_only {
                        let tags_section =
                            [(TAGS_FIELD, resolved.remove(TAGS_FIELD).unwrap_or_default())];
                        current.patched_codex_fields(&tags_section)
                    } else {
                        let mut edit_section: Vec<(&str, String)> = Vec::new();
                        if !write.preserve_existing_description {
                            edit_section.push((
                                DESCRIPTION_FIELD,
                                resolved.remove(DESCRIPTION_FIELD).unwrap_or_default(),
                            ));
                        }
                        edit_section
                            .push((TAGS_FIELD, resolved.remove(TAGS_FIELD).unwrap_or_default()));
                        let edit_fields = cli::ItemFields {
                            title: &write.name,
                            host_uri: &write.host_uri,
                            username: &write.username,
                            password: &write.password,
                            section: &edit_section,
                        };
                        current.patched(&edit_fields)
                    }
                    .map_err(|error| WriteFailure::BeforeWrite(failure(error, alias)))?;
                    before_write().map_err(WriteFailure::BeforeWrite)?;
                    let call = OpCall::item_edit(account, vault, item_id, json)
                        .map_err(|error| WriteFailure::BeforeWrite(failure(error, alias)))?;
                    let output = self.runner.run(&self.exe, call).await;
                    match output {
                        Ok(output) => {
                            let before_connection = cli::failed_before_app_connection(&output);
                            match cli::outcome(output) {
                                Ok(stdout) => break Ok(stdout),
                                Err(error) if error.retry_once() && before_connection => {
                                    if !advance_app_startup(
                                        &self.runner,
                                        &mut retried,
                                        &mut startup_deadline,
                                    )
                                    .await
                                    {
                                        cache::clear();
                                        break Err(AttemptError::BeforeDispatch(failure(
                                            error, alias,
                                        )));
                                    }
                                }
                                Err(error) => {
                                    cache::clear();
                                    break Err(if before_connection {
                                        AttemptError::BeforeDispatch(failure(error, alias))
                                    } else {
                                        AttemptError::Op(error)
                                    });
                                }
                            }
                        }
                        Err(error) if error.before_spawn() => {
                            cache::clear();
                            break Err(AttemptError::BeforeDispatch(failure(
                                cli::run_failure(error),
                                alias,
                            )));
                        }
                        Err(error) => {
                            cache::clear();
                            break Err(AttemptError::Op(cli::run_failure(error)));
                        }
                    }
                }
            }
        };
        let _ = vault_hosts::cache::reset(crate::model::VaultProvider::OnePassword);
        let stdout = match stdout {
            Ok(stdout) => stdout,
            Err(AttemptError::BeforeDispatch(error)) => {
                return Err(WriteFailure::BeforeWrite(error));
            }
            Err(AttemptError::Op(OpError::TimedOut)) => {
                return Err(WriteFailure::Remote(RemoteFailure::new(
                    "ONEPASSWORD_UNAVAILABLE",
                    format!(
                        "1Password timed out while saving {alias}; verify the item in 1Password before retrying."
                    ),
                )));
            }
            Err(AttemptError::Op(other)) => {
                return Err(WriteFailure::Remote(failure(other, alias)));
            }
        };
        cli::parse_item(stdout).map_err(|error| failure(error, alias).into())
    }

    /// Moves the item to the 1Password archive; an item already gone is
    /// fine.
    #[cfg(test)]
    pub(crate) async fn archive(&self, item_id: &str) -> Result<(), OpError> {
        let (account, vault) = (&self.account.account_id, &self.account.vault_id);
        let result = self
            .run(|| OpCall::item_archive(account, vault, item_id))
            .await;
        let _ = vault_hosts::cache::reset(crate::model::VaultProvider::OnePassword);
        match result {
            Ok(_) | Err(OpError::ItemMissing) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn strict_settings() -> Result<OnePasswordSettings, RemoteFailure> {
    HostStore::load()
        .map(|store| store.onepassword)
        .map_err(|error| RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error.to_string()))
}

fn verify_pinned_vault(
    pinned: &OnePasswordSettings,
    alias: &str,
) -> Result<OnePasswordSettings, RemoteFailure> {
    let live = strict_settings()?;
    let pinned_account = pinned.account.as_ref();
    let live_account = live.account.as_ref();
    let same_target = match (pinned_account, live_account) {
        (Some(a), Some(b)) => a.account_id == b.account_id && a.vault_id == b.vault_id,
        _ => false,
    };
    if !same_target {
        return Err(RemoteFailure::new(
            "ONEPASSWORD_TARGET_CHANGED",
            format!(
                "The configured 1Password account or vault changed while transferring {alias}; refresh and retry."
            ),
        ));
    }
    Ok(live)
}

fn verify_live_account(
    live: &OnePasswordSettings,
    expected: &OnePasswordAccount,
    alias: &str,
) -> Result<(), RemoteFailure> {
    if !live.enabled {
        return Err(RemoteFailure::new(
            "ONEPASSWORD_DISABLED",
            "1Password is switched off in codex-hosts; enable it under Credential services in the window.",
        ));
    }
    let matches = live.account.as_ref().is_some_and(|account| {
        account.account_id == expected.account_id && account.vault_id == expected.vault_id
    });
    if !matches {
        return Err(RemoteFailure::new(
            "ONEPASSWORD_TARGET_CHANGED",
            format!(
                "The configured 1Password account or vault changed while updating {alias}; refresh and retry."
            ),
        ));
    }
    Ok(())
}

/// Saves a host the window edited into its 1Password item (or a new one)
/// and reports the item as the host it now describes.
pub(crate) async fn save_item(write: &HostWrite) -> Result<(ItemKey, HostFacts), WriteFailure> {
    let _turn = CLI_GATE.lock().await;
    let op = Op::from_settings(&strict_settings().map_err(WriteFailure::BeforeWrite)?)
        .map_err(WriteFailure::BeforeWrite)?;
    let expected = op.account.clone();
    save_with_checked(&op, write, || {
        let live = strict_settings()?;
        verify_live_account(&live, &expected, &write.name)?;
        Op::from_settings(&live)?;
        Ok(())
    })
    .await
}

/// Saves a host into a pinned 1Password account/vault, refusing to proceed if
/// another process switched or disabled the configured 1Password target before
/// mutation dispatch.
pub(crate) async fn save_item_pinned(
    pinned: &OnePasswordSettings,
    write: &HostWrite,
) -> Result<(ItemKey, HostFacts), WriteFailure> {
    let _turn = CLI_GATE.lock().await;
    let live = verify_pinned_vault(pinned, &write.name).map_err(WriteFailure::BeforeWrite)?;
    let op = Op::from_settings(&live).map_err(WriteFailure::BeforeWrite)?;
    save_with_checked(&op, write, || {
        let latest = verify_pinned_vault(pinned, &write.name)?;
        Op::from_settings(&latest)?;
        Ok(())
    })
    .await
}

#[cfg(test)]
async fn save_with<R: OpRunner>(
    op: &Op<R>,
    write: &HostWrite,
) -> Result<(ItemKey, HostFacts), WriteFailure> {
    save_with_checked(op, write, || Ok(())).await
}

async fn save_with_checked<R: OpRunner>(
    op: &Op<R>,
    write: &HostWrite,
    before_write: impl Fn() -> Result<(), RemoteFailure>,
) -> Result<(ItemKey, HostFacts), WriteFailure> {
    let item = op.save_checked(write, before_write).await?;
    let facts = item_facts(&item).map_err(WriteFailure::Problem)?;
    Ok((op.item_key(&item.summary().id), facts))
}

/// The host items of the configured vault, as their list entries describe
/// them (no description or tags, nothing secret).
pub(crate) async fn list_hosts() -> Result<Vec<(ItemKey, HostFacts)>, RemoteFailure> {
    list_hosts_with(None).await
}

pub(crate) async fn list_hosts_pinned(
    pinned: &OnePasswordSettings,
) -> Result<Vec<(ItemKey, HostFacts)>, RemoteFailure> {
    list_hosts_with(Some(pinned)).await
}

async fn list_hosts_with(
    pinned: Option<&OnePasswordSettings>,
) -> Result<Vec<(ItemKey, HostFacts)>, RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_refresh", None);
    let outcome = async {
        let _turn = CLI_GATE.lock().await;
        let current = match pinned {
            Some(expected) => verify_pinned_vault(expected, "1Password")?,
            None => settings()?,
        };
        let op = Op::from_settings(&current)?;
        let items = op.list_items().await.map_err(|error| failure(error, ""))?;
        Ok(items
            .iter()
            .filter(|item| item.vault.id == op.account.vault_id)
            .filter_map(|item| {
                listed_facts(item, None)
                    .ok()
                    .map(|facts| (op.item_key(&item.id), facts))
            })
            .collect())
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(VaultProvider::OnePassword, false)
    });
    outcome
}

/// Archives the item behind a 1Password host after freshly verifying its
/// account, vault, item ID, revision, and local store/credential guards under
/// `credentials.lock -> hosts.lock` immediately before every CLI dispatch.
pub(crate) async fn archive_item_guarded(
    pinned: Option<&OnePasswordSettings>,
    host: &HostProfile,
    guard: &vault_hosts::DeleteLocalGuard,
) -> Result<bool, vault_hosts::ArchiveError> {
    let _turn = CLI_GATE.lock().await;
    let current = match pinned {
        Some(expected) => verify_pinned_vault(expected, &host.alias)?,
        None => strict_settings()?,
    };
    let op = Op::from_settings(&current)?;
    let item_id = external_id(host)?;
    let key = op.item_key(&item_id);
    if key.id != host.id {
        cache::clear();
        return Err(failure(OpError::BadId, &host.alias).into());
    }
    let pinned_pair = (op.account.account_id.clone(), op.account.vault_id.clone());
    let target_pin = vault_hosts::TransferTargetPin {
        provider: VaultProvider::OnePassword,
        pinned_bw: None,
        pinned_op: Some(&pinned_pair),
    };
    let mut retried = false;
    let mut startup_deadline = None;
    loop {
        let current = match op.get_item(&item_id).await {
            Ok(item) => item,
            Err(OpError::ItemMissing) => {
                // Match `Op::archive()` idempotency: an item already gone in
                // 1Password succeeds ONLY after validating the same local
                // destination, adoption, profile, secret, and dependency guards.
                cache::clear();
                let _ = crate::vault_hosts::cache::reset(VaultProvider::OnePassword);
                return match vault_hosts::acquire_delete_local_guards(&target_pin, host.id, guard)
                    .await?
                {
                    vault_hosts::DeleteGuardHold::Adopted => Ok(false),
                    vault_hosts::DeleteGuardHold::Ready { .. } => Ok(true),
                };
            }
            Err(error) => return Err(failure(error, &host.alias).into()),
        };
        if current.summary().id != item_id || current.summary().vault.id != op.account.vault_id {
            return Err(failure(OpError::Parse, &host.alias).into());
        }
        let facts =
            item_facts(&current).map_err(|problem| problem_failure(&host.alias, &problem))?;
        let expected_revision = host
            .vault()
            .map(|item_ref| item_ref.revision_date.as_str())
            .unwrap_or_default();
        if expected_revision.is_empty()
            || !vault_hosts::same_revision(expected_revision, &facts.revision)
        {
            return Err(RemoteFailure::new(
                "ONEPASSWORD_ITEM_CHANGED",
                format!(
                    "The 1Password item behind {} changed since it was last loaded; it was kept in 1Password.",
                    host.alias
                ),
            )
            .into());
        }
        // Revalidate live destination, adoption, confirmed profile/secrets,
        // and live jump-host dependents under `credentials.lock -> hosts.lock`
        // immediately before EVERY `op item delete --archive` attempt, and
        // release both locks before any desktop-start retry sleep.
        let archive_outcome = {
            let _hold = match vault_hosts::acquire_delete_local_guards(&target_pin, host.id, guard)
                .await?
            {
                vault_hosts::DeleteGuardHold::Adopted => return Ok(false),
                vault_hosts::DeleteGuardHold::Ready {
                    _cred_lock,
                    _hosts_lock,
                } => (_cred_lock, _hosts_lock),
            };
            let call = OpCall::item_archive(&op.account.account_id, &op.account.vault_id, &item_id)
                .map_err(|error| failure(error, &host.alias))?;
            op.runner.run(&op.exe, call).await.map_err(cli::run_failure)
        };
        cache::clear();
        let _ = crate::vault_hosts::cache::reset(VaultProvider::OnePassword);
        match archive_outcome {
            Ok(output) => {
                let before_connection = cli::failed_before_app_connection(&output);
                match cli::outcome(output) {
                    Ok(_) | Err(OpError::ItemMissing) => return Ok(true),
                    Err(error) if error.retry_once() && before_connection => {
                        if !advance_app_startup(&op.runner, &mut retried, &mut startup_deadline)
                            .await
                        {
                            return Err(failure(error, &host.alias).into());
                        }
                    }
                    Err(error) => return Err(failure(error, &host.alias).into()),
                }
            }
            Err(error) => return Err(failure(error, &host.alias).into()),
        }
    }
}

/// Creates a vault for the hosts, during setup.
pub(crate) async fn create_vault(
    exe: &OpExecutable,
    account: &str,
    name: &str,
) -> Result<cli::OpVault, OpError> {
    let _turn = CLI_GATE.lock().await;
    let stdout =
        run_with_app_start(&RealRunner, exe, || OpCall::vault_create(account, name)).await?;
    cli::parse_vault(&stdout)
}

enum AttemptError {
    BeforeDispatch(RemoteFailure),
    Op(OpError),
}

async fn advance_app_startup<R: OpRunner>(
    runner: &R,
    retried: &mut bool,
    startup_deadline: &mut Option<tokio::time::Instant>,
) -> bool {
    if !*retried {
        *retried = true;
        return true;
    }
    match *startup_deadline {
        None => match runner.start_desktop_app().await {
            Ok(true) => {
                *startup_deadline =
                    Some(tokio::time::Instant::now() + std::time::Duration::from_secs(15));
            }
            _ => return false,
        },
        Some(deadline) if tokio::time::Instant::now() >= deadline => return false,
        Some(_) => {}
    }
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    true
}

async fn run_with_app_start_checked<R: OpRunner>(
    runner: &R,
    exe: &OpExecutable,
    alias: &str,
    before_attempt: &impl Fn() -> Result<(), RemoteFailure>,
    make: impl Fn() -> Result<OpCall, OpError>,
) -> Result<Zeroizing<Vec<u8>>, AttemptError> {
    let mut retried = false;
    let mut startup_deadline = None;
    loop {
        before_attempt().map_err(AttemptError::BeforeDispatch)?;
        let call = make().map_err(|error| AttemptError::BeforeDispatch(failure(error, alias)))?;
        let output = match runner.run(exe, call).await {
            Ok(output) => output,
            Err(error) if error.before_spawn() => {
                cache::clear();
                return Err(AttemptError::BeforeDispatch(failure(
                    cli::run_failure(error),
                    alias,
                )));
            }
            Err(error) => {
                cache::clear();
                return Err(AttemptError::Op(cli::run_failure(error)));
            }
        };
        let before_connection = cli::failed_before_app_connection(&output);
        match cli::outcome(output) {
            Ok(stdout) => return Ok(stdout),
            Err(error) if error.retry_once() && before_connection => {
                if !advance_app_startup(runner, &mut retried, &mut startup_deadline).await {
                    cache::clear();
                    return Err(AttemptError::BeforeDispatch(failure(error, alias)));
                }
            }
            Err(error) => {
                cache::clear();
                return Err(if before_connection {
                    AttemptError::BeforeDispatch(failure(error, alias))
                } else {
                    AttemptError::Op(error)
                });
            }
        }
    }
}

/// Retains the transient-error retry, then opens the desktop app when it is
/// installed but unreachable. Only connection-to-app failures are retried;
/// authorization refusals and command errors are returned as they are.
async fn run_with_app_start<R: OpRunner>(
    runner: &R,
    exe: &OpExecutable,
    make: impl Fn() -> Result<OpCall, OpError>,
) -> Result<Zeroizing<Vec<u8>>, OpError> {
    let mut retried = false;
    let mut startup_deadline = None;
    loop {
        let output = runner.run(exe, make()?).await.map_err(cli::run_failure)?;
        let before_connection = cli::failed_before_app_connection(&output);
        match cli::outcome(output) {
            Err(error) if error.retry_once() && before_connection => {
                if !retried {
                    retried = true;
                    continue;
                }
                match startup_deadline {
                    None => {
                        if !runner.start_desktop_app().await.map_err(cli::run_failure)? {
                            return Err(error);
                        }
                        startup_deadline =
                            Some(tokio::time::Instant::now() + std::time::Duration::from_secs(15));
                    }
                    Some(deadline) if tokio::time::Instant::now() >= deadline => return Err(error),
                    Some(_) => {}
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            other => return other,
        }
    }
}

/// Checks that `exe` is the 2.x CLI and lists the accounts the app shares
/// with it; none means the app's CLI integration is off. Asks nothing.
pub(crate) async fn check_cli(
    exe: &OpExecutable,
) -> Result<(String, Vec<cli::OpAccount>), OpError> {
    let _turn = CLI_GATE.lock().await;
    let version = run_with_app_start(&RealRunner, exe, || Ok(OpCall::version())).await?;
    let (major, minor, patch) = cli::parse_version(&version)?;
    let accounts = run_with_app_start(&RealRunner, exe, || Ok(OpCall::account_list())).await?;
    let accounts = cli::parse_accounts(&accounts)?;
    if accounts.is_empty() {
        return Err(OpError::IntegrationOff);
    }
    Ok((format!("{major}.{minor}.{patch}"), accounts))
}

/// The vaults of `account`; the first call of this process makes the app
/// ask the user.
pub(crate) async fn list_vaults(
    exe: &OpExecutable,
    account: &str,
) -> Result<Vec<cli::OpVault>, OpError> {
    let _turn = CLI_GATE.lock().await;
    let stdout = run_with_app_start(&RealRunner, exe, || OpCall::vault_list(account)).await?;
    cli::parse_vaults(&stdout)
}

/// What the item's list entry says about its host. The description and tags
/// are not in the list; `known` (the current mirror) supplies them.
pub(crate) fn listed_facts(
    summary: &OpItemSummary,
    known: Option<&HostProfile>,
) -> Result<HostFacts, ItemProblem> {
    let mut facts = base_facts(summary, summary.additional_information.clone())?;
    if let Some(known) = known {
        facts.description = known.description.clone();
        facts.tags = known.tags.clone();
    }
    Ok(facts)
}

/// What the whole item says about its host.
pub(crate) fn item_facts(item: &OpItem) -> Result<HostFacts, ItemProblem> {
    let username = item.username().map_err(|_| ItemProblem::NotLogin)?;
    let mut facts = base_facts(item.summary(), username)?;
    facts.description = vault_hosts::normalize_description(
        &item
            .codex_field(DESCRIPTION_FIELD)
            .ok()
            .flatten()
            .unwrap_or_default(),
    );
    facts.tags = vault_hosts::parse_tags(
        &item
            .codex_field(TAGS_FIELD)
            .ok()
            .flatten()
            .unwrap_or_default(),
    );
    Ok(facts)
}

fn base_facts(summary: &OpItemSummary, username: Option<String>) -> Result<HostFacts, ItemProblem> {
    if !summary.is_login() {
        return Err(ItemProblem::NotLogin);
    }
    let alias = summary.title.trim();
    if alias.is_empty() {
        return Err(ItemProblem::NoName);
    }
    if !crate::model::valid_alias(alias) {
        return Err(ItemProblem::InvalidName);
    }
    let uri = summary.host_uri().ok_or(ItemProblem::NoHostUri)?;
    let username = username
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .or(uri.username.clone())
        .ok_or(ItemProblem::NoUsername)?;
    let protocol = match uri.scheme {
        codex_hosts_bw::UriScheme::Ssh => Protocol::Ssh,
        codex_hosts_bw::UriScheme::Telnet => Protocol::Telnet,
    };
    Ok(HostFacts {
        alias: alias.to_owned(),
        protocol,
        address: uri.host.clone(),
        port: uri.port_or_default(),
        username,
        description: String::new(),
        tags: Vec::new(),
        revision: summary.version.to_string(),
    })
}

/// Mirrors the vault's listing into `store.hosts`.
#[cfg(test)]
pub(crate) fn reconcile<R: OpRunner>(
    op: &Op<R>,
    store: &mut HostStore,
    items: &[OpItemSummary],
) -> Reconciled {
    reconcile_with_baseline(op, store, items, None)
}

pub(crate) fn reconcile_with_baseline<R: OpRunner>(
    op: &Op<R>,
    store: &mut HostStore,
    items: &[OpItemSummary],
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
) -> Reconciled {
    reconcile_items_for_account(&op.account, store, items, baseline)
}

fn reconcile_items_for_account(
    account: &OnePasswordAccount,
    store: &mut HostStore,
    items: &[OpItemSummary],
    baseline: Option<&std::collections::HashMap<Uuid, String>>,
) -> Reconciled {
    let mut complete_ids = std::collections::HashSet::new();
    let listed = items
        .iter()
        .filter(|item| item.vault.id == account.vault_id)
        .map(|item| {
            let key = ItemKey::onepassword(&account.account_id, &item.id);
            let version = item.version.to_string();
            let known = store.hosts.iter().find(|host| host.id == key.id);
            if known.is_some_and(|host| {
                host.vault().is_some_and(|vault| {
                    vault.metadata_complete
                        && vault_hosts::same_revision(&vault.revision_date, &version)
                })
            }) {
                complete_ids.insert(key.id);
            }
            Listed {
                facts: listed_facts(item, known),
                key,
                name: item.title.clone(),
                revision: version,
            }
        })
        .collect();
    vault_hosts::reconcile_with_options(
        store,
        VaultProvider::OnePassword,
        listed,
        baseline,
        Some(&complete_ids),
    )
}

/// A user-facing failure: only what the user can do about it.
pub(crate) fn failure(error: OpError, alias: &str) -> RemoteFailure {
    let message = match &error {
        OpError::NotOp => "The chosen file is not the 1Password CLI (op.exe 2.x); choose it again under Credential services in the codex-hosts window.".to_owned(),
        OpError::IntegrationOff => "Turn on Settings > Developer > Integrate with 1Password CLI in the 1Password app, then try again.".to_owned(),
        OpError::AppUnavailable => "Open the 1Password app, then try again.".to_owned(),
        OpError::NotAuthorized | OpError::TimedOut => "1Password did not allow the request: unlock the 1Password app and approve its prompt, then try again.".to_owned(),
        OpError::ItemMissing => format!("The 1Password item behind {alias} no longer exists."),
        OpError::BadId | OpError::BadName | OpError::Parse | OpError::Cli { .. } | OpError::Run(_) => {
            format!("1Password could not be read ({error}).")
        }
    };
    RemoteFailure::new(error.code(), message)
}

fn problem_failure(alias: &str, problem: &ItemProblem) -> RemoteFailure {
    RemoteFailure::new(
        "ONEPASSWORD_ITEM_MISMATCH",
        format!(
            "The 1Password item behind {alias} no longer describes a host: {}.",
            problem.reason()
        ),
    )
}

fn settings() -> Result<OnePasswordSettings, RemoteFailure> {
    HostStore::load_recovering()
        .map(|store| store.onepassword)
        .map_err(|error| RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error.to_string()))
}

fn external_id(host: &HostProfile) -> Result<String, RemoteFailure> {
    host.vault()
        .and_then(|vault| vault.external_id.clone())
        .ok_or_else(|| RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", "not a 1Password host"))
}

/// Reads the item and checks it still describes the host; a removed item
/// drops its mirror.
async fn read_item<R: OpRunner>(op: &Op<R>, host: &HostProfile) -> Result<OpItem, RemoteFailure> {
    let item_id = external_id(host)?;
    let dest = crate::storage::VaultDestination::OnePassword {
        account_id: op.account.account_id.clone(),
        vault_id: op.account.vault_id.clone(),
    };
    match op.get_item(&item_id).await {
        Ok(item) => Ok(item),
        Err(OpError::ItemMissing) => {
            vault_hosts::drop_mirror(&dest, host);
            Err(failure(OpError::ItemMissing, &host.alias))
        }
        Err(error) => Err(failure(error, &host.alias)),
    }
}

/// Admits a login operation for a 1Password host: reads or reuses a short-lived
/// in-memory item snapshot (the app
/// asks the user when this process is not authorized yet) and refreshes the
/// mirror, so the connection uses the endpoint, account and password the
/// vault holds now.
pub(crate) async fn admit(host: &HostProfile) -> Result<AdmittedLogin, RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_read", Some(&host.alias));
    let mut cache_hit = false;
    let outcome = async {
        let _turn = CLI_GATE.lock().await;
        let op = Op::from_settings(&settings()?)?;
        let (read, fresh) = cache::read(&op, host).await?;
        cache_hit = !fresh;
        let has_populated_password = read
            .password
            .as_ref()
            .is_some_and(|password| !password.is_empty());
        let refreshed = vault_hosts::reload_admitted_host_with_password(
            host,
            &read.key,
            &read.facts,
            has_populated_password,
        )?;
        if fresh {
            cache::remember(&op, &read)?;
        }
        Ok(AdmittedLogin {
            host: refreshed,
            admission: Admission::OnePassword {
                item_id: read.key.id,
                revision: read.facts.revision,
            },
            login: VaultLogin::OnePassword(read.password),
        })
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(VaultProvider::OnePassword, cache_hit)
    });
    outcome
}

static REFRESH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn last_persisted_refresh_map()
-> &'static std::sync::Mutex<std::collections::HashMap<(String, String), u64>> {
    static MAP: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(String, String), u64>>,
    > = std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn next_refresh_seq() -> u64 {
    REFRESH_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel)
}

/// Returns `true` if `seq` has already been superseded by a newer listing
/// persisted for `account`. Callers must hold `write_lock`.
pub(crate) fn refresh_seq_superseded(account: &OnePasswordAccount, seq: u64) -> bool {
    last_persisted_refresh_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&(account.account_id.clone(), account.vault_id.clone()))
        .is_some_and(|&persisted| persisted > seq)
}

/// Records `seq` as persisted for `account`. Callers must hold `write_lock`.
pub(crate) fn mark_refresh_seq_persisted(account: &OnePasswordAccount, seq: u64) {
    let mut map = last_persisted_refresh_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = map
        .entry((account.account_id.clone(), account.vault_id.clone()))
        .or_insert(0);
    if seq > *entry {
        *entry = seq;
    }
}

/// Reads the login password of a 1Password host from its item; the item's
/// username must still be the host's.
pub(crate) async fn resolve_login_password(
    host: &HostProfile,
) -> Result<Zeroizing<String>, RemoteFailure> {
    match login_password(host).await? {
        Some(password) => Ok(password),
        None if host.advanced.allow_empty_vault_password => Ok(Zeroizing::new(String::new())),
        None => Err(RemoteFailure::new(
            "ONEPASSWORD_ITEM_MISSING",
            format!("The 1Password item behind {} has no password.", host.alias),
        )),
    }
}

/// The password a 1Password host's item holds, `None` when it has none;
/// the item's username must still be the host's.
pub(crate) async fn login_password(
    host: &HostProfile,
) -> Result<Option<Zeroizing<String>>, RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_read", Some(&host.alias));
    let mut cache_hit = false;
    let outcome = async {
        let _turn = CLI_GATE.lock().await;
        let op = Op::from_settings(&settings()?)?;
        let (read, fresh) = cache::read(&op, host).await?;
        cache_hit = !fresh;
        if read.facts.username != host.username.trim() {
            return Err(RemoteFailure::new(
                "ONEPASSWORD_ITEM_MISMATCH",
                format!(
                    "The 1Password item behind {} now names another user; use the host again so it is refreshed.",
                    host.alias
                ),
            ));
        }
        if fresh {
            cache::remember(&op, &read)?;
        }
        Ok(read.password.filter(|password| !password.is_empty()))
    }.await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(VaultProvider::OnePassword, cache_hit)
    });
    outcome
}

pub(crate) struct TransferItemRead {
    pub(crate) password: Option<Zeroizing<String>>,
    pub(crate) revision: Option<String>,
    pub(crate) description: String,
    pub(crate) tags: Vec<String>,
}

/// Reads a 1Password host's login password and complete metadata freshly for
/// transfer (never from cache), verifying account, vault, item ID, revision,
/// endpoint and username.
pub(crate) async fn transfer_login_password(
    pinned: Option<&OnePasswordSettings>,
    host: &HostProfile,
) -> Result<TransferItemRead, RemoteFailure> {
    let _turn = CLI_GATE.lock().await;
    let current = match pinned {
        Some(expected) => verify_pinned_vault(expected, &host.alias)?,
        None => strict_settings()?,
    };
    let op = Op::from_settings(&current)?;
    let item_id = external_id(host)?;
    let key = op.item_key(&item_id);
    if key.id != host.id {
        cache::clear();
        return Err(failure(OpError::BadId, &host.alias));
    }
    let item = read_item(&op, host).await?;
    if item.summary().id != item_id || item.summary().vault.id != op.account.vault_id {
        return Err(failure(OpError::Parse, &host.alias));
    }
    let facts = item_facts(&item).map_err(|problem| problem_failure(&host.alias, &problem))?;
    if let Some(item_ref) = host.vault()
        && !item_ref.revision_date.is_empty()
        && !vault_hosts::same_revision(&item_ref.revision_date, &facts.revision)
    {
        return Err(RemoteFailure::new(
            "ONEPASSWORD_ITEM_CHANGED",
            format!(
                "The 1Password item behind {} changed since it was last loaded; refresh and retry.",
                host.alias
            ),
        ));
    }
    if facts.protocol != host.protocol
        || !facts.address.eq_ignore_ascii_case(host.address.trim())
        || facts.port != host.port
        || facts.username != host.username.trim()
    {
        return Err(RemoteFailure::new(
            "ONEPASSWORD_ITEM_MISMATCH",
            format!(
                "The 1Password item behind {} now describes another endpoint or user; refresh and retry.",
                host.alias
            ),
        ));
    }
    let password = item
        .password()
        .map_err(|error| failure(error, &host.alias))?;
    let revision = (!facts.revision.is_empty()).then_some(facts.revision);
    Ok(TransferItemRead {
        password,
        revision,
        description: facts.description,
        tags: facts.tags,
    })
}

/// Mirrors the vault before an alias lookup fails, so a host created in
/// 1Password moments ago is found. Releases `CLI_GATE` immediately after
/// listing and performs store persistence on a blocking thread with bounded,
/// drop-cancellable lock waits. `Ok(false)` when 1Password is off or not set up.
pub(crate) async fn discover() -> Result<bool, RemoteFailure> {
    let settings = settings()?;
    if !settings.available() {
        return Ok(false);
    }
    let audit = crate::logging::Span::new("vault", "vault_refresh", None);
    let outcome = async {
        let (account, refresh_seq, baseline, items) = {
            let _turn = CLI_GATE.lock().await;
            let op = Op::from_settings(&settings)?;
            let baseline = vault_hosts::provider_mirror_baseline(
                &HostStore::load().map_err(|error| {
                    RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error.to_string())
                })?,
                VaultProvider::OnePassword,
            );
            let items = op
                .list_items()
                .await
                .map_err(|error| failure(error, &op.account.vault_name))?;
            (op.account, next_refresh_seq(), baseline, items)
        };
        use std::sync::atomic::{AtomicBool, Ordering};
        struct CancelOnDrop(std::sync::Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let _guard = CancelOnDrop(std::sync::Arc::clone(&cancelled));
        tokio::task::spawn_blocking(move || {
            let is_cancelled = || cancelled.load(Ordering::Acquire);
            let cancel_err = || {
                RemoteFailure::new(
                    "ONEPASSWORD_UNAVAILABLE",
                    "The 1Password refresh was cancelled.",
                )
            };
            if is_cancelled() {
                return Err(cancel_err());
            }
            let Some(_locks) = crate::storage::acquire_write_and_credential_lock_cancellable(
                Some(std::time::Duration::from_secs(15)),
                &is_cancelled,
            )
            .map_err(|error| RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error))?
            else {
                return Err(cancel_err());
            };
            if refresh_seq_superseded(&account, refresh_seq) {
                return Ok(true);
            }
            let mut store = HostStore::load().map_err(|error| {
                RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error.to_string())
            })?;
            if is_cancelled() {
                return Err(cancel_err());
            }
            if !store.onepassword.enabled {
                return Err(RemoteFailure::new(
                    "ONEPASSWORD_DISABLED",
                    "1Password is switched off in codex-hosts; enable it under Credential services in the window.",
                ));
            }
            if !store.onepassword.account.as_ref().is_some_and(|live| {
                live.account_id == account.account_id && live.vault_id == account.vault_id
            }) {
                return Err(RemoteFailure::new(
                    "ONEPASSWORD_TARGET_CHANGED",
                    "The configured 1Password account or vault changed while refreshing; retry.",
                ));
            }
            let result = reconcile_items_for_account(&account, &mut store, &items, Some(&baseline));
            if is_cancelled() {
                return Err(cancel_err());
            }
            if result.changed {
                store.save().map_err(|error| {
                    RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error.to_string())
                })?;
            }
            mark_refresh_seq_persisted(&account, refresh_seq);
            Ok(true)
        })
        .await
        .map_err(|error| RemoteFailure::new("ONEPASSWORD_UNAVAILABLE", error.to_string()))?
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(VaultProvider::OnePassword, false)
    });
    outcome
}

#[cfg(test)]
mod tests {
    use super::cli::test_support::*;
    use super::*;

    fn account() -> OnePasswordAccount {
        OnePasswordAccount {
            account_id: ACCOUNT.to_owned(),
            url: "my.1password.com".to_owned(),
            email: String::new(),
            vault_id: VAULT.to_owned(),
            vault_name: "codex-hosts-test".to_owned(),
        }
    }

    const OTHER: &str = "testother00000000000000000";

    struct StartingRunner {
        scripted: Scripted,
        starts: std::sync::atomic::AtomicUsize,
        found: bool,
        always_unavailable: bool,
    }

    impl OpRunner for StartingRunner {
        async fn run(
            &self,
            exe: &OpExecutable,
            call: OpCall,
        ) -> Result<codex_hosts_bw::BwOutput, codex_hosts_bw::BwRunError> {
            if self.always_unavailable {
                return Ok(codex_hosts_bw::BwOutput {
                    exit_code: Some(1),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: Zeroizing::new(b"cannot connect to 1Password app".to_vec()),
                });
            }
            self.scripted.run(exe, call).await
        }

        async fn start_desktop_app(&self) -> Result<bool, codex_hosts_bw::BwRunError> {
            self.starts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.found)
        }
    }

    impl StartingRunner {
        fn new(answers: Vec<Answer>, found: bool) -> Self {
            Self {
                scripted: Scripted::new(answers),
                starts: std::sync::atomic::AtomicUsize::new(0),
                found,
                always_unavailable: false,
            }
        }
    }

    #[tokio::test]
    async fn an_unreachable_app_is_started_once_and_given_time_to_connect() {
        let error = || {
            (
                vec!["account", "list"],
                Some(1),
                String::new(),
                "cannot connect to 1Password app",
            )
        };
        let runner = StartingRunner::new(
            vec![
                error(),
                error(),
                error(),
                (vec!["account", "list"], Some(0), "[]".into(), ""),
            ],
            true,
        );
        let result = run_with_app_start(&runner, &stub_op("desktop-start"), || {
            Ok(OpCall::account_list())
        })
        .await
        .unwrap();
        assert_eq!(result.as_slice(), b"[]");
        assert_eq!(runner.starts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(runner.scripted.finished());
    }

    #[tokio::test]
    async fn authorization_and_command_failures_neither_launch_nor_repeat() {
        for message in [
            "authorization was denied",
            "no accounts configured",
            "command failed",
        ] {
            let runner = StartingRunner::new(
                vec![(vec!["account", "list"], Some(1), String::new(), message)],
                true,
            );
            let result = run_with_app_start(&runner, &stub_op("desktop-no-retry"), || {
                Ok(OpCall::account_list())
            })
            .await;
            assert!(result.is_err());
            assert_eq!(runner.starts.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert!(runner.scripted.finished());
        }
    }

    #[tokio::test]
    async fn a_missing_desktop_app_preserves_the_unavailable_error() {
        let error = || {
            (
                vec!["account", "list"],
                Some(1),
                String::new(),
                "cannot connect to 1Password app",
            )
        };
        let runner = StartingRunner::new(vec![error(), error()], false);
        let result = run_with_app_start(&runner, &stub_op("desktop-missing"), || {
            Ok(OpCall::account_list())
        })
        .await;
        assert!(matches!(result, Err(OpError::AppUnavailable)));
        assert_eq!(runner.starts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(runner.scripted.finished());
    }

    #[tokio::test]
    async fn transport_loss_does_not_repeat_a_vault_write() {
        for message in ["LostConnectionToApp", "connectionreset"] {
            let runner = StartingRunner::new(
                vec![(vec!["item", "create"], Some(1), String::new(), message)],
                true,
            );
            let result = run_with_app_start(&runner, &stub_op("desktop-write-loss"), || {
                OpCall::item_create(ACCOUNT, VAULT, Zeroizing::new(b"{}".to_vec()))
            })
            .await;
            assert!(matches!(result, Err(OpError::AppUnavailable)));
            assert_eq!(runner.starts.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(runner.scripted.payloads().len(), 1);
            assert!(runner.scripted.finished());
        }
    }

    #[tokio::test]
    async fn app_startup_stops_retrying_when_the_app_never_connects() {
        let mut runner = StartingRunner::new(Vec::new(), true);
        runner.always_unavailable = true;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            run_with_app_start(&runner, &stub_op("desktop-timeout"), || {
                Ok(OpCall::account_list())
            }),
        )
        .await
        .expect("desktop startup retry must be bounded");
        assert!(matches!(result, Err(OpError::AppUnavailable)));
        assert_eq!(runner.starts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn item_keys_are_stable_and_keep_the_op_id() {
        let key = ItemKey::onepassword(ACCOUNT, ITEM);
        assert_eq!(key, ItemKey::onepassword(ACCOUNT, ITEM));
        assert_ne!(key.id, ItemKey::onepassword(ACCOUNT, OTHER).id);
        assert_ne!(
            key.id,
            ItemKey::onepassword("OTHERACCOUNTAAAAAAAAAAAAAA", ITEM).id
        );
        assert_eq!(key.external_id.as_deref(), Some(ITEM));
        assert_eq!(key.provider, VaultProvider::OnePassword);
    }

    #[test]
    fn a_listing_mirrors_hosts_and_a_read_fills_in_description_and_tags() {
        let runner = Scripted::new(vec![
            (
                vec!["item", "list", "--vault", VAULT],
                Some(1),
                String::new(),
                "[ERROR] connecting to desktop app: cannot connect to 1Password app, make sure it is running",
            ),
            (
                vec!["item", "list", "--vault", VAULT],
                Some(0),
                item_list_json(&[
                    (ITEM, "p0-fake-host", 2, "ssh://p0@192.0.2.10:2222"),
                    (OTHER, "P0-FAKE-HOST", 1, "ssh://p0@192.0.2.10:2222"),
                ]),
                "",
            ),
            (
                vec!["item", "get", ITEM, "--vault", VAULT],
                Some(0),
                item_json(ITEM, "p0-fake-host", 3, "pw"),
                "",
            ),
        ]);
        let op = Op::new(runner.clone(), stub_op("listing"), account());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let items = runtime
            .block_on(op.list_items())
            .expect("the first 'cannot connect' is retried");
        let mut store = HostStore::default();
        let result = reconcile(&op, &mut store, &items);
        assert_eq!(result.hosts, 1);
        assert_eq!(
            result.problems,
            vec![("P0-FAKE-HOST".to_owned(), ItemProblem::NameTaken)],
            "two items with one name: the first keeps it"
        );
        let host = store.find_alias("p0-fake-host").unwrap().clone();
        assert_eq!(host.id, op.item_key(ITEM).id);
        assert_eq!((host.address.as_str(), host.port), ("192.0.2.10", 2222));
        assert_eq!(host.username, "p0");
        assert_eq!(host.vault().unwrap().revision_date, "2");
        assert!(host.tags.is_empty(), "the list carries no tags");
        assert!(
            host.vault().unwrap().metadata_is_incomplete(),
            "summary-only listing marks metadata incomplete"
        );
        // A second identical summary listing does not rewrite storage.
        let second = reconcile(&op, &mut store, &items);
        assert!(
            !second.changed,
            "identical summary listing must not rewrite"
        );

        let item = runtime.block_on(op.get_item(ITEM)).unwrap();
        let facts = item_facts(&item).unwrap();
        assert_eq!(facts.description, "P0 fake host\nmore");
        assert_eq!(facts.tags, ["p0", "test"]);
        assert_eq!(facts.revision, "3");
        let stored = store.hosts.iter_mut().find(|h| h.id == host.id).unwrap();
        vault_hosts::apply(&facts, &op.item_key(ITEM), stored);
        assert!(
            !stored.vault().unwrap().metadata_is_incomplete(),
            "full item read marks metadata complete"
        );

        // A later listing keeps what the read found.
        let again = listed_facts(&items[0], Some(stored)).unwrap();
        assert_eq!(again.tags, ["p0", "test"]);
        assert!(runner.finished());
    }

    #[tokio::test]
    async fn saving_tag_delta_on_summary_mirror_preserves_remote_metadata() {
        let initial = item_json(ITEM, "p0-fake-host", 2, "pw");
        let updated = serde_json::json!({
            "id": ITEM,
            "title": "p0-fake-host",
            "version": 3,
            "vault": { "id": VAULT, "name": "codex-hosts-test" },
            "category": "LOGIN",
            "urls": [{ "primary": true, "href": "ssh://192.0.2.10:2222" }],
            "fields": [
                { "id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "p0" },
                { "id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "pw" },
                { "id": "d", "type": "STRING", "label": "description", "section": { "id": "s", "label": "codex-hosts" }, "value": "P0 fake host" },
                { "id": "t", "type": "STRING", "label": "tags", "section": { "id": "s", "label": "codex-hosts" }, "value": "p0, test, web" }
            ]
        })
        .to_string();
        let runner = Scripted::new(vec![
            (
                vec!["item", "get", ITEM, "--vault", VAULT],
                Some(0),
                initial,
                "",
            ),
            (
                vec!["item", "edit", ITEM, "--vault", VAULT],
                Some(0),
                updated,
                "",
            ),
        ]);
        let op = Op::new(runner.clone(), stub_op("h1-preserve-meta"), account());
        let mut write = host_write(Some(ITEM), "2");
        write.description = String::new();
        write.tags = vec!["web".to_owned()];
        write.preserve_existing_description = true;
        write.tag_delta = Some((vec!["web".to_owned()], Vec::new()));
        let saved = op.save(&write).await.ok().expect("save should succeed");
        let facts = item_facts(&saved).unwrap();
        assert_eq!(facts.description, "P0 fake host");
        assert_eq!(facts.tags, vec!["p0", "test", "web"]);
        let payloads = runner.payloads();
        assert_eq!(payloads.len(), 1);
        let fields = payloads[0]["fields"].as_array().unwrap();
        assert!(
            fields.iter().any(|field| {
                field["label"] == "description" && field["value"] == "P0 fake host\nmore"
            }),
            "outgoing edit payload must preserve existing remote description verbatim: {fields:?}"
        );
        assert!(
            fields
                .iter()
                .any(|field| field["label"] == "tags" && field["value"] == "p0, test, web"),
            "outgoing edit payload must merge remote tags with delta: {fields:?}"
        );
        assert!(runner.finished());

        // A legacy serialized 1Password mirror (predating
        // `metadata_complete`) deserializes as incomplete and stays incomplete
        // across an unchanged summary refresh until a full read lands.
        let legacy_json = serde_json::json!({
            "provider": "onepassword",
            "item_id": op.item_key(ITEM).id,
            "external_id": ITEM,
            "item_name": "p0-fake-host",
            "revision_date": "2"
        });
        let legacy_ref: crate::model::VaultHostRef = serde_json::from_value(legacy_json).unwrap();
        assert!(legacy_ref.metadata_is_incomplete());
        let mut legacy_host = HostProfile::new("p0-fake-host".into());
        legacy_host.id = op.item_key(ITEM).id;
        legacy_host.address = "192.0.2.10".into();
        legacy_host.port = 2222;
        legacy_host.username = "p0".into();
        legacy_host.login_password_id = None;
        legacy_host.vault = Some(legacy_ref);
        let mut legacy_store = HostStore::default();
        legacy_store.hosts.push(legacy_host);
        let summary_items: Vec<OpItemSummary> = serde_json::from_str(&item_list_json(&[(
            ITEM,
            "p0-fake-host",
            2,
            "ssh://p0@192.0.2.10:2222",
        )]))
        .unwrap();
        let refresh = reconcile(&op, &mut legacy_store, &summary_items);
        assert!(!refresh.changed);
        assert!(
            legacy_store.hosts[0]
                .vault()
                .unwrap()
                .metadata_is_incomplete(),
            "unchanged summary refresh must keep legacy mirror incomplete"
        );

        // A tags-only write preserves the remote title, URI,
        // username, and full multiline description verbatim.
        let multiline_item = serde_json::json!({
            "id": ITEM,
            "title": "remote-renamed-title",
            "version": 4,
            "vault": { "id": VAULT, "name": "codex-hosts-test" },
            "category": "LOGIN",
            "urls": [{ "primary": true, "href": "ssh://198.51.100.77:2222" }],
            "fields": [
                { "id": "username", "type": "STRING", "purpose": "USERNAME", "label": "username", "value": "remote-user" },
                { "id": "password", "type": "CONCEALED", "purpose": "PASSWORD", "label": "password", "value": "pw" },
                { "id": "d", "type": "STRING", "label": "description", "section": { "id": "s", "label": "codex-hosts" }, "value": "line 1\nline 2" },
                { "id": "t", "type": "STRING", "label": "tags", "section": { "id": "s", "label": "codex-hosts" }, "value": "p0" }
            ]
        })
        .to_string();
        let m3_runner = Scripted::new(vec![
            (
                vec!["item", "get", ITEM, "--vault", VAULT],
                Some(0),
                multiline_item.clone(),
                "",
            ),
            (
                vec!["item", "edit", ITEM, "--vault", VAULT],
                Some(0),
                multiline_item,
                "",
            ),
        ]);
        let m3_op = Op::new(m3_runner.clone(), stub_op("m3-tags-only"), account());
        let mut tags_write = host_write(Some(ITEM), "4");
        tags_write.name = "stale-local-alias".into();
        tags_write.host_uri = "ssh://192.0.2.99:22".into();
        tags_write.username = "stale-user".into();
        tags_write.preserve_existing_description = true;
        tags_write.tag_delta = Some((vec!["New York".into()], Vec::new()));
        tags_write.tags_only = true;
        m3_op
            .save(&tags_write)
            .await
            .ok()
            .expect("tags-only save should succeed");
        let m3_payloads = m3_runner.payloads();
        assert_eq!(m3_payloads.len(), 1);
        assert_eq!(m3_payloads[0]["title"], "remote-renamed-title");
        assert_eq!(
            m3_payloads[0]["urls"][0]["href"],
            "ssh://198.51.100.77:2222"
        );
        let m3_fields = m3_payloads[0]["fields"].as_array().unwrap();
        assert!(
            m3_fields
                .iter()
                .any(|f| f["purpose"] == "USERNAME" && f["value"] == "remote-user")
        );
        assert!(
            m3_fields
                .iter()
                .any(|f| f["label"] == "description" && f["value"] == "line 1\nline 2")
        );
        let written_tags = m3_fields.iter().find(|f| f["label"] == "tags").unwrap()["value"]
            .as_str()
            .unwrap();
        assert_eq!(
            vault_hosts::parse_tags(written_tags),
            vec!["p0", "New York"]
        );
        assert!(m3_runner.finished());
    }

    fn host_write(external_id: Option<&str>, expected_revision: &str) -> HostWrite {
        HostWrite {
            provider: VaultProvider::OnePassword,
            item_id: None,
            external_id: external_id.map(str::to_owned),
            name: "p0-fake-host".to_owned(),
            host_uri: "ssh://192.0.2.11:22".to_owned(),
            username: "p0".to_owned(),
            password: codex_hosts_bw::FieldEdit::Keep,
            description: "front".to_owned(),
            tags: vec!["web".to_owned()],
            preserve_existing_description: false,
            tag_delta: None,
            tags_only: false,
            expected_revision: expected_revision.to_owned(),
        }
    }

    #[test]
    fn saving_creates_or_edits_the_item_and_leaves_a_changed_one_alone() {
        let item = |version| item_json(ITEM, "p0-fake-host", version, "pw");
        let runner = Scripted::new(vec![
            (
                vec!["item", "create", "--vault", VAULT],
                Some(0),
                item(1),
                "",
            ),
            (
                vec!["item", "get", ITEM, "--vault", VAULT],
                Some(0),
                item(3),
                "",
            ),
            (
                vec!["item", "edit", ITEM, "--vault", VAULT],
                Some(0),
                item(4),
                "",
            ),
            (
                vec!["item", "get", ITEM, "--vault", VAULT],
                Some(0),
                item(5),
                "",
            ),
            (
                vec!["item", "delete", ITEM, "--vault", VAULT],
                Some(1),
                String::new(),
                "[ERROR] \"testitem000000000000000000\" isn't an item in the \"codex-hosts-test\" vault",
            ),
        ]);
        let op = Op::new(runner.clone(), stub_op("saving"), account());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        let Ok((key, facts)) = runtime.block_on(save_with(&op, &host_write(None, ""))) else {
            panic!("a new host creates its item");
        };
        assert_eq!(key, op.item_key(ITEM));
        assert_eq!(facts.revision, "1");
        let created = &runner.payloads()[0];
        assert_eq!(created["title"], "p0-fake-host");
        assert_eq!(created["urls"][0]["href"], "ssh://192.0.2.11:22");

        let Ok((_, facts)) = runtime.block_on(save_with(&op, &host_write(Some(ITEM), "3"))) else {
            panic!("the item the editor read is edited");
        };
        assert_eq!(facts.revision, "4");
        let edited = &runner.payloads()[1];
        assert_eq!(edited["id"], ITEM, "the whole item is sent back");
        assert_eq!(edited["urls"][0]["href"], "ssh://192.0.2.11:22");

        assert!(
            matches!(
                runtime.block_on(save_with(&op, &host_write(Some(ITEM), "3"))),
                Err(WriteFailure::Conflict)
            ),
            "an item changed since it was read is not overwritten"
        );
        assert_eq!(runner.payloads().len(), 2);

        runtime
            .block_on(op.archive(ITEM))
            .expect("an item already gone counts as archived");
        assert!(runner.finished());
    }

    #[test]
    fn non_host_items_are_reported() {
        let mut items: Vec<OpItemSummary> = serde_json::from_str(&item_list_json(&[
            (ITEM, "web", 1, "https://example.com"),
            (OTHER, " ", 1, "ssh://h"),
        ]))
        .unwrap();
        assert_eq!(listed_facts(&items[0], None), Err(ItemProblem::NoHostUri));
        assert_eq!(listed_facts(&items[1], None), Err(ItemProblem::NoName));
        items[1].title = "web\tprod".to_owned();
        assert_eq!(listed_facts(&items[1], None), Err(ItemProblem::InvalidName));
        items[0].category = "PASSWORD".to_owned();
        assert_eq!(listed_facts(&items[0], None), Err(ItemProblem::NotLogin));
    }

    #[tokio::test]
    async fn write_timeout_reports_unavailable_instead_of_locked() {
        struct TimeoutRunner;
        impl OpRunner for TimeoutRunner {
            async fn run(
                &self,
                _exe: &OpExecutable,
                _call: OpCall,
            ) -> Result<codex_hosts_bw::BwOutput, codex_hosts_bw::BwRunError> {
                Err(codex_hosts_bw::BwRunError::Timeout(
                    std::time::Duration::from_secs(90),
                ))
            }
        }
        let op = Op::new(TimeoutRunner, stub_op("write-timeout"), account());
        let err = match op.save(&host_write(None, "")).await {
            Err(WriteFailure::Remote(err)) => err,
            _ => panic!("expected RemoteFailure on write timeout"),
        };
        assert_eq!(err.code, "ONEPASSWORD_UNAVAILABLE");
    }

    /// Against the real CLI and app: `CODEX_HOSTS_OP_LIVE` = "<op.exe>|<account
    /// id>|<vault id>", with a `p0-fake-host` Login item in that vault. Run
    /// with `--ignored`; the app asks once for this test process.
    #[test]
    #[ignore = "manual only: scripts/check.ps1 -Step op-live"]
    fn live_listing_and_item_read() {
        let starts_before = desktop::START_COUNT.load(std::sync::atomic::Ordering::SeqCst);
        let app = desktop::detect()
            .expect("desktop app discovery succeeds")
            .expect("a real 1Password desktop app is installed in a supported location");
        assert!(app.is_file());
        let spec = std::env::var("CODEX_HOSTS_OP_LIVE").expect("CODEX_HOSTS_OP_LIVE");
        let [exe, account_id, vault_id] = spec.split('|').collect::<Vec<_>>()[..] else {
            panic!("CODEX_HOSTS_OP_LIVE = <op.exe>|<account>|<vault>");
        };
        let op = Op::new(
            RealRunner,
            OpExecutable::new(exe).unwrap(),
            OnePasswordAccount {
                account_id: account_id.to_owned(),
                vault_id: vault_id.to_owned(),
                ..account()
            },
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (_, accounts) = runtime.block_on(check_cli(&op.exe)).unwrap();
        assert!(
            accounts
                .iter()
                .any(|account| account.account_uuid == op.account.account_id)
        );
        let items = runtime.block_on(op.list_items()).unwrap();
        let mut store = HostStore::default();
        let result = reconcile(&op, &mut store, &items);
        assert!(result.hosts > 0, "the test vault contains a host fixture");
        let host = store.find_alias("p0-fake-host").unwrap().clone();
        let item_id = host.vault().unwrap().external_id.clone().unwrap();
        let item = runtime.block_on(op.get_item(&item_id)).unwrap();
        let facts = item_facts(&item).unwrap();
        assert_eq!((facts.address.as_str(), facts.port), ("192.0.2.10", 2222));
        assert_eq!(facts.username, "p0");
        assert!(item.password().unwrap().is_some_and(|p| !p.is_empty()));
        let missing = runtime.block_on(op.get_item("zzzzzzzzzzzzzzzzzzzzzzzzzz"));
        assert_eq!(missing.unwrap_err().code(), "ONEPASSWORD_ITEM_MISSING");
        if std::env::var_os("CODEX_HOSTS_OP_EXPECT_APP_START").is_some() {
            assert!(
                desktop::START_COUNT.load(std::sync::atomic::Ordering::SeqCst) > starts_before,
                "the real desktop launch path must execute during a cold-start test"
            );
            println!("Automatic desktop launch verified.");
        }
    }

    #[test]
    fn failures_tell_the_user_what_to_do() {
        let off = failure(OpError::IntegrationOff, "box");
        assert_eq!(off.code, "ONEPASSWORD_NOT_CONFIGURED");
        assert!(off.message.contains("Integrate with 1Password CLI"));
        let gone = failure(OpError::ItemMissing, "box");
        assert!(gone.message.contains("box"));
        let disabled = Op::from_settings(&OnePasswordSettings {
            enabled: false,
            ..OnePasswordSettings::default()
        });
        assert_eq!(disabled.err().unwrap().code, "ONEPASSWORD_DISABLED");
        let unset = Op::from_settings(&OnePasswordSettings::default());
        assert_eq!(unset.err().unwrap().code, "ONEPASSWORD_NOT_CONFIGURED");
    }

    #[tokio::test]
    async fn tags_only_edit_leaves_whitespace_only_description_untouched() {
        let mut raw: serde_json::Value =
            serde_json::from_str(&item_json(ITEM, "p0-fake-host", 3, "pw")).unwrap();
        let fields = raw["fields"].as_array_mut().unwrap();
        for field in fields.iter_mut() {
            if field["label"] == "description" {
                field["value"] = serde_json::Value::String("   ".to_owned());
            }
        }
        let initial_json = raw.to_string();
        let mut updated = raw.clone();
        updated["version"] = serde_json::json!(4);
        for field in updated["fields"].as_array_mut().unwrap().iter_mut() {
            if field["label"] == "tags" {
                field["value"] = serde_json::Value::String("prod, web, lab".to_owned());
            }
        }
        let runner = Scripted::new(vec![
            (
                vec!["item", "get", ITEM, "--vault", VAULT],
                Some(0),
                initial_json,
                "",
            ),
            (
                vec!["item", "edit", ITEM, "--vault", VAULT],
                Some(0),
                updated.to_string(),
                "",
            ),
        ]);
        let op = Op::new(runner, stub_op("r19-m1-tags"), account());
        let mut write = host_write(Some(ITEM), "3");
        write.tags_only = true;
        write.preserve_existing_description = true;
        write.tags = vec!["prod".into(), "web".into(), "lab".into()];
        let saved = op.save(&write).await.ok().expect("tags-only edit succeeds");
        let facts = item_facts(&saved).unwrap();
        assert_eq!(facts.revision, "4");
        let sent = &op.runner.payloads()[0];
        let desc = sent["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|field| field["label"] == "description")
            .expect("whitespace-only description field must not be removed");
        assert_eq!(desc["value"], "   ");
        assert!(op.runner.finished());
    }
}
