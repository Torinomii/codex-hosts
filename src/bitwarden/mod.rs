//! Bitwarden as a credential store inside codex-hosts.
//!
//! The Login items of one vault folder are the vault-backed hosts
//! ([`hosts`]): each item's name, URI, username and password define a host,
//! mirrored into the host store with its local state. The items are read
//! through the official native `bw.exe` (the adapter in `codex_hosts_bw`).
//! The master password is typed only in the codex-hosts window and reaches
//! `bw` only through the child's environment; the unlocked session key is
//! kept in Credential Manager for as long as the re-authentication policy
//! allows ([`session`]); the vault cache stays in the CLI's own data
//! directory. After a short-lived in-memory login expires, the next read
//! syncs per the configured window. Nothing here holds an HTTP stack
//! or a vault SDK.

mod cache;
pub(crate) mod hosts;
pub(crate) mod probe;
pub(crate) mod prompt;
pub(crate) mod session;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod vault;

use std::time::{Duration, Instant};

use codex_hosts_bw::{BwExecutable, BwProfile, SessionKey};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{BitwardenProfile, BitwardenSettings, HostProfile};
use crate::ssh::RemoteFailure;
use crate::storage::HostStore;
use crate::vault_hosts::{self, ItemKey, ItemProblem, Reconciled};

pub(crate) use vault::{RealRunner, Vault, VaultError};

/// `bw` rewrites its data file, so calls from one process take turns.
pub(crate) static CLI_GATE: Mutex<()> = Mutex::const_new(());

pub(crate) fn clear_login_cache() {
    cache::clear();
}

/// The configured account with everything a `bw` call needs.
pub(crate) struct Account {
    pub(crate) profile: BitwardenProfile,
    exe: BwExecutable,
    data: BwProfile,
    cache_minutes: u32,
}

impl Account {
    /// The configured account, or the reason a vault-backed host cannot be
    /// served right now.
    pub(crate) fn from_settings(settings: &BitwardenSettings) -> Result<Self, RemoteFailure> {
        if !settings.available() {
            cache::clear();
        }
        if !settings.enabled {
            return Err(RemoteFailure::new(
                "BITWARDEN_DISABLED",
                "Bitwarden is switched off in codex-hosts; enable it under Credential services in the window.",
            ));
        }
        let (Some(profile), Some(cli_path)) = (&settings.profile, &settings.cli_path) else {
            return Err(RemoteFailure::new(
                "BITWARDEN_NOT_CONFIGURED",
                "Bitwarden is not set up in codex-hosts; finish the credential manager setup first.",
            ));
        };
        let exe = BwExecutable::new(cli_path).map_err(|error| {
            RemoteFailure::new("BITWARDEN_NOT_CONFIGURED", format!("bw.exe: {error}"))
        })?;
        let dir = session::data_dir(profile.id)
            .map_err(|error| RemoteFailure::new("BITWARDEN_UNAVAILABLE", error))?;
        let data = BwProfile::new(dir).map_err(|error| {
            RemoteFailure::new("BITWARDEN_UNAVAILABLE", format!("data directory: {error}"))
        })?;
        Ok(Self {
            profile: profile.clone(),
            exe,
            data,
            cache_minutes: settings.login_cache_minutes,
        })
    }

    pub(crate) fn id(&self) -> Uuid {
        self.profile.id
    }

    /// A vault handle with the given session (none for login/status calls).
    pub(crate) fn vault(&self, session: Option<SessionKey>) -> Vault {
        Vault::new(RealRunner, self.exe.clone(), self.data.clone(), session)
    }

    /// A vault handle with the stored session, when the policy still allows
    /// it; otherwise the vault counts as locked.
    pub(crate) fn unlocked_vault(&self) -> Result<Vault, RemoteFailure> {
        let session = session::load(&self.profile)
            .map_err(|error| RemoteFailure::new("BITWARDEN_UNAVAILABLE", error))?;
        match session {
            Some(session) => Ok(self.vault(Some(session))),
            None => Err(VaultError::Locked.into_remote(&self.profile.email)),
        }
    }
}

/// Admission for one host operation: the vault is usable, its cache is
/// fresh, and the item was read at `revision`. The fingerprint changes
/// whenever the session key does and the revision whenever the item does,
/// so a retained SSH session is reused neither after a lock nor after the
/// item changed elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Admission {
    pub(crate) item_id: Uuid,
    pub(crate) revision: String,
    pub(crate) session_fingerprint: u64,
}

fn settings() -> Result<BitwardenSettings, RemoteFailure> {
    HostStore::load_recovering()
        .map(|store| store.bitwarden)
        .map_err(|error| RemoteFailure::new("BITWARDEN_UNAVAILABLE", error.to_string()))
}

fn unavailable(error: impl std::fmt::Display) -> RemoteFailure {
    RemoteFailure::new("BITWARDEN_UNAVAILABLE", error.to_string())
}

/// Syncs when the cache is older than the configured window; a failed sync
/// is reported as such rather than served from old data.
async fn ensure_fresh(
    account: &Account,
    vault: &mut Vault,
    max_age_seconds: u64,
) -> Result<(), RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_refresh", None);
    let cache_hit = session::sync_is_fresh(account.id(), max_age_seconds);
    let outcome = async {
        if cache_hit {
            return Ok(());
        }
        match vault.sync().await {
            Ok(()) => session::mark_synced(account.id()).map_err(unavailable),
            Err(VaultError::Locked) => {
                let _ = session::forget(account.id());
                Err(VaultError::Locked.into_remote(&account.profile.email))
            }
            Err(VaultError::SignedOut) => {
                let _ = session::forget(account.id());
                Err(VaultError::SignedOut.into_remote(&account.profile.email))
            }
            Err(_) => Err(VaultError::SyncRequired.into_remote(&account.profile.email)),
        }
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, cache_hit)
    });
    outcome
}

/// How long a key obtained by one step of a call (a prompt, a discovery)
/// stays available to the next step within the SAME tool invocation, so one
/// tool call never asks for the master password twice under the per-call policy
/// while never leaking across MCP call boundaries.
const RECENT_SESSION_TTL: Duration = Duration::from_secs(30);

type CallSessionSlot =
    std::sync::Arc<std::sync::Mutex<Option<(Uuid, Zeroizing<String>, Instant, u64)>>>;
type CallUnlockErrorSlot = std::sync::Arc<std::sync::Mutex<Option<(Uuid, RemoteFailure)>>>;

/// Opaque handle to the current MCP tool call's Bitwarden discovery-to-admission
/// session handoff slot, propagated into worker tasks spawned by that same call.
#[derive(Clone)]
pub(crate) struct CallSessionHandle {
    slot: CallSessionSlot,
    /// Serializes interactive unlock prompts among concurrent workers of the
    /// same invocation so parallel batches issue at most one prompt and share
    /// the resulting session or terminal cancellation/failure.
    unlock_gate: std::sync::Arc<tokio::sync::Mutex<()>>,
    unlock_error: CallUnlockErrorSlot,
}

impl CallSessionHandle {
    fn new(initial: Option<(Uuid, Zeroizing<String>, Instant, u64)>) -> Self {
        Self {
            slot: std::sync::Arc::new(std::sync::Mutex::new(initial)),
            unlock_gate: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            unlock_error: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }
}

tokio::task_local! {
    static CALL_SESSION: CallSessionHandle;
}

static SESSION_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Runs `future` with a fresh invocation-scoped session handoff slot that is
/// unconditionally cleared when the future finishes, errors, or is cancelled.
pub(crate) async fn scope_call_session<F: std::future::Future>(future: F) -> F::Output {
    struct ClearOnDrop(CallSessionSlot, CallUnlockErrorSlot);
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.0.lock() {
                *slot = None;
            }
            if let Ok(mut error) = self.1.lock() {
                *error = None;
            }
        }
    }
    let handle = CallSessionHandle::new(None);
    let _clear = ClearOnDrop(
        std::sync::Arc::clone(&handle.slot),
        std::sync::Arc::clone(&handle.unlock_error),
    );
    CALL_SESSION.scope(handle, future).await
}

/// Captures the active invocation's session handoff handle so spawned child
/// tasks belonging to the same MCP tool call share it until the call ends.
pub(crate) fn current_call_session() -> Option<CallSessionHandle> {
    CALL_SESSION.try_with(Clone::clone).ok()
}

fn current_unlock_gate() -> Option<std::sync::Arc<tokio::sync::Mutex<()>>> {
    CALL_SESSION
        .try_with(|handle| std::sync::Arc::clone(&handle.unlock_gate))
        .ok()
}

/// Runs a spawned child task within the originating MCP call's session scope.
pub(crate) async fn with_call_session<F: std::future::Future>(
    handle: Option<CallSessionHandle>,
    future: F,
) -> F::Output {
    match handle {
        Some(handle) => CALL_SESSION.scope(handle, future).await,
        None => future.await,
    }
}

/// Transfers a bounded snapshot of the current invocation's session handoff
/// into an independent `CallSessionHandle` for a background task (such as
/// SFTP upload/download) that outlives the originating MCP call's return.
/// Always returns an owned handle (empty if no valid session was cached yet)
/// so multi-hop background tasks still share any session obtained during their
/// own first admission.
pub(crate) fn detach_call_session() -> CallSessionHandle {
    let epoch = SESSION_EPOCH.load(std::sync::atomic::Ordering::Acquire);
    let initial = CALL_SESSION
        .try_with(|handle| {
            let slot = handle.slot.lock().ok()?;
            let (held, key, at, held_epoch) = slot.as_ref()?;
            (*held_epoch == epoch && at.elapsed() <= RECENT_SESSION_TTL).then(|| {
                (
                    *held,
                    Zeroizing::new(key.as_str().to_owned()),
                    *at,
                    *held_epoch,
                )
            })
        })
        .ok()
        .flatten();
    CallSessionHandle::new(initial)
}

/// Runs a detached background task owning its own `CallSessionHandle`,
/// clearing its session snapshot unconditionally on completion or cancellation.
pub(crate) async fn with_owned_call_session<F: std::future::Future>(
    handle: CallSessionHandle,
    future: F,
) -> F::Output {
    struct ClearOnDrop(CallSessionSlot, CallUnlockErrorSlot);
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.0.lock() {
                *slot = None;
            }
            if let Ok(mut error) = self.1.lock() {
                *error = None;
            }
        }
    }
    let _clear = ClearOnDrop(
        std::sync::Arc::clone(&handle.slot),
        std::sync::Arc::clone(&handle.unlock_error),
    );
    CALL_SESSION.scope(handle, future).await
}

fn remember_session(profile_id: Uuid, key: &SessionKey) {
    let epoch = SESSION_EPOCH.load(std::sync::atomic::Ordering::Acquire);
    let _ = CALL_SESSION.try_with(|handle| {
        if let Ok(mut slot) = handle.slot.lock() {
            *slot = Some((
                profile_id,
                Zeroizing::new(key.expose().to_owned()),
                Instant::now(),
                epoch,
            ));
        }
        if let Ok(mut error) = handle.unlock_error.lock() {
            *error = None;
        }
    });
}

fn remember_unlock_error(profile_id: Uuid, error: &RemoteFailure) {
    let _ = CALL_SESSION.try_with(|handle| {
        if let Ok(mut slot) = handle.unlock_error.lock() {
            *slot = Some((profile_id, error.clone()));
        }
    });
}

fn recent_unlock_error(profile_id: Uuid) -> Option<RemoteFailure> {
    CALL_SESSION
        .try_with(|handle| {
            handle.unlock_error.lock().ok().and_then(|slot| {
                slot.as_ref()
                    .filter(|(id, _)| *id == profile_id)
                    .map(|(_, error)| error.clone())
            })
        })
        .ok()
        .flatten()
}

/// Returns a cloned copy of this invocation's remembered session if it belongs
/// to `profile_id`, is within `RECENT_SESSION_TTL`, and has not been globally
/// invalidated. Keeping the slot populated across admissions within the SAME
/// invocation ensures an Every-call batch prompts only once while still
/// clearing unconditionally when the invocation finishes.
fn peek_recent_session(profile_id: Uuid) -> Option<SessionKey> {
    let epoch = SESSION_EPOCH.load(std::sync::atomic::Ordering::Acquire);
    CALL_SESSION
        .try_with(|handle| {
            let mut slot = handle.slot.lock().ok()?;
            let valid = matches!(
                &*slot,
                Some((held, _, at, held_epoch))
                    if *held == profile_id
                        && *held_epoch == epoch
                        && at.elapsed() <= RECENT_SESSION_TTL
            );
            if valid {
                slot.as_ref()
                    .map(|(_, key, _, _)| SessionKey::new(key.as_str().to_owned()))
            } else {
                *slot = None;
                None
            }
        })
        .ok()
        .flatten()
}

/// Locking or retiring a session also erases its process-local snapshots.
pub(super) fn clear_cached_session(profile_id: Uuid) {
    cache::clear();
    SESSION_EPOCH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let _ = CALL_SESSION.try_with(|handle| {
        if let Ok(mut slot) = handle.slot.lock()
            && slot
                .as_ref()
                .is_some_and(|(held, _, _, _)| *held == profile_id)
        {
            *slot = None;
        }
    });
}

pub(crate) fn clear_cached_session_for(profile_id: Uuid) {
    clear_cached_session(profile_id);
}

pub(crate) fn retains_unlock() -> bool {
    settings().is_ok_and(|settings| {
        settings.available()
            && settings
                .profile
                .is_some_and(|profile| profile.policy != crate::model::ReauthPolicy::PerCall)
    })
}

/// Whether reading the vault now would ask for the master password: it is
/// set up, and neither a key from an earlier step of this call nor a stored
/// key the policy still allows is at hand. Anything unreadable counts as not
/// due; the read itself reports it.
pub(crate) fn unlock_due() -> bool {
    let Ok(settings) = settings() else {
        return false;
    };
    let epoch = SESSION_EPOCH.load(std::sync::atomic::Ordering::Acquire);
    let recent = CALL_SESSION
        .try_with(|handle| {
            handle.slot.lock().is_ok_and(|slot| {
                matches!(&*slot, Some((held, _, at, held_epoch))
                    if *held_epoch == epoch
                        && settings.available()
                        && settings.profile.as_ref().is_some_and(|profile| profile.id == *held)
                        && at.elapsed() <= RECENT_SESSION_TTL)
            })
        })
        .unwrap_or(false);
    if recent {
        return false;
    }
    match (&settings.profile, settings.available()) {
        (Some(profile), true) => matches!(session::peek(profile), Ok(false)),
        _ => false,
    }
}

/// Acquires `CLI_GATE` and returns an unlocked `Vault` for the live configured
/// Bitwarden account. Whenever interactive unlock is needed, `CLI_GATE` is
/// dropped BEFORE awaiting `prompt::request_unlock()` and reacquired afterward
/// (revalidating live settings/account) so same-process GUI unlock dialogs
/// never deadlock against `CLI_GATE`.
pub(super) async fn acquire_gated_vault() -> Result<
    (
        tokio::sync::MutexGuard<'static, ()>,
        BitwardenSettings,
        Account,
        Vault,
    ),
    RemoteFailure,
> {
    struct RequestCleanup(Option<(Uuid, Uuid)>);
    impl Drop for RequestCleanup {
        fn drop(&mut self) {
            if let Some((profile_id, req_id)) = self.0.take() {
                session::forget_for_request(profile_id, req_id);
            }
        }
    }

    let mut prompted = false;
    let mut unlocked_request: Option<(Uuid, Uuid)> = None;
    let mut acquired_session: Option<(Uuid, SessionKey)> = None;
    let mut cleanup = RequestCleanup(None);
    loop {
        let gate = CLI_GATE.lock().await;
        let current = settings()?;
        let account = Account::from_settings(&current)?;
        if let Some((orig_profile_id, session)) = acquired_session.take()
            && account.id() == orig_profile_id
        {
            remember_session(account.id(), &session);
            let vault = account.vault(Some(session));
            return Ok((gate, current, account, vault));
        }
        if let Some((orig_profile_id, req_id)) = unlocked_request.take() {
            cleanup.0 = None;
            if account.id() == orig_profile_id {
                if let Some(session) =
                    session::take_for_request(account.id(), req_id).map_err(unavailable)?
                {
                    remember_session(account.id(), &session);
                    let vault = account.vault(Some(session));
                    return Ok((gate, current, account, vault));
                }
            } else {
                session::forget_for_request(orig_profile_id, req_id);
            }
        }
        if let Some(session) = peek_recent_session(account.id()) {
            let vault = account.vault(Some(session));
            return Ok((gate, current, account, vault));
        }
        // An idle-expired key locks `bw` too before anything asks again.
        if let Ok(Some(expired)) = session::take_expired(&account.profile) {
            account.vault(Some(expired)).lock().await;
        }
        match account.unlocked_vault() {
            Ok(vault) => {
                if let Some(key) = vault.session() {
                    remember_session(account.id(), key);
                }
                return Ok((gate, current, account, vault));
            }
            Err(error) if error.code == "BITWARDEN_LOCKED" && !prompted => {
                let profile_id = account.id();
                cache::clear();
                drop(gate);
                // Coordinate concurrent workers of the same invocation so at
                // most one interactive unlock prompt is queued; sibling workers
                // await `_unlock_turn` and reuse either the accepted key or the
                // terminal rejection/cancellation.
                let unlock_gate = current_unlock_gate();
                let _unlock_turn = match unlock_gate.as_ref() {
                    Some(lock) => Some(lock.lock().await),
                    None => None,
                };
                if peek_recent_session(profile_id).is_some() {
                    prompted = true;
                    continue;
                }
                if let Some(error) = recent_unlock_error(profile_id) {
                    return Err(error);
                }
                let req_id = match prompt::request_unlock(profile_id).await {
                    Ok(req_id) => req_id,
                    Err(error) => {
                        remember_unlock_error(profile_id, &error);
                        return Err(error);
                    }
                };
                cleanup.0 = Some((profile_id, req_id));
                if let Some(session) =
                    session::take_for_request(profile_id, req_id).map_err(unavailable)?
                {
                    cleanup.0 = None;
                    remember_session(profile_id, &session);
                    acquired_session = Some((profile_id, session));
                } else if let Ok(live) = settings()
                    && let Ok(live_account) = Account::from_settings(&live)
                    && live_account.id() == profile_id
                    && let Ok(live_vault) = live_account.unlocked_vault()
                    && let Some(key) = live_vault.session()
                {
                    cleanup.0 = None;
                    remember_session(profile_id, key);
                    acquired_session = Some((profile_id, SessionKey::new(key.expose().to_owned())));
                } else {
                    unlocked_request = Some((profile_id, req_id));
                }
                prompted = true;
            }
            Err(error) => return Err(error),
        }
    }
}

fn folder_of(account: &Account) -> Result<Uuid, RemoteFailure> {
    account.profile.folder_id.ok_or_else(|| {
        RemoteFailure::new(
            "BITWARDEN_NOT_CONFIGURED",
            "No Bitwarden folder is chosen for hosts; finish the credential manager setup first.",
        )
    })
}

fn item_failure(error: VaultError, account: &Account, alias: &str) -> RemoteFailure {
    if matches!(error, VaultError::Locked | VaultError::SignedOut) {
        let _ = session::forget(account.id());
        return error.into_remote(&account.profile.email);
    }
    error.into_remote(alias)
}

fn problem_failure(alias: &str, problem: &ItemProblem) -> RemoteFailure {
    RemoteFailure::new(
        "BITWARDEN_ITEM_MISMATCH",
        format!(
            "The Bitwarden item behind {alias} no longer describes a host: {}.",
            problem.reason()
        ),
    )
}

/// An admitted login: the refreshed host, the pool key material, and the
/// session the connection will authenticate with. Under the per-call policy
/// this is the one hand-over of the key the window stored for this call.
pub(crate) struct AdmittedLogin {
    /// The host as the item describes it right now.
    pub(crate) host: HostProfile,
    pub(crate) admission: Admission,
    login: VaultLogin,
}

impl AdmittedLogin {
    pub(crate) fn into_login(self) -> VaultLogin {
        self.login
    }
}

/// What the connection authenticates with: the session the admission used
/// and, since the item was already read, its password, so the connection
/// does not start `bw` again for it. No `Debug`.
pub(crate) struct VaultLogin {
    pub(crate) session: SessionKey,
    pub(crate) password: Option<Zeroizing<String>>,
}

/// Admits a login operation for a vault-backed host: unlocks (asking the
/// user when the policy requires it), reuses a recent login or syncs and reads
/// the item, and refreshes the mirror, so the connection that follows uses
/// the endpoint, account and password the vault holds now. Every call goes
/// through here, including one that reuses a retained session.
pub(crate) async fn admit(host: &HostProfile) -> Result<AdmittedLogin, RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_read", Some(&host.alias));
    let mut cache_hit = false;
    let outcome = async {
        let (_turn, settings, account, mut vault) = acquire_gated_vault().await?;
        let (read, fresh) =
            cache::read(&account, &mut vault, settings.sync_max_age_seconds, host).await?;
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
        session::touch(account.id()).map_err(unavailable)?;
        if fresh {
            cache::remember(&account, &vault, settings.sync_max_age_seconds, &read)?;
        }
        let session = vault
            .take_session()
            .ok_or_else(|| VaultError::Locked.into_remote(&account.profile.email))?;
        Ok(AdmittedLogin {
            host: refreshed,
            admission: Admission {
                item_id: read.key.id,
                revision: read.facts.revision,
                session_fingerprint: session::fingerprint(&session),
            },
            login: VaultLogin {
                session,
                password: read.password,
            },
        })
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, cache_hit)
    });
    outcome
}

/// Reads the login password of a vault-backed host from its item, with the
/// session an admission handed over or, without one, the stored session
/// (asking the user when the policy requires it).
pub(crate) async fn resolve_login_password(
    host: &HostProfile,
    session: Option<SessionKey>,
) -> Result<Zeroizing<String>, RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_read", Some(&host.alias));
    let mut cache_hit = false;
    let outcome = async {
        let (_turn, settings, account, mut vault) = match session {
            Some(session) => {
                let gate = CLI_GATE.lock().await;
                let settings = settings()?;
                let account = Account::from_settings(&settings)?;
                let vault = account.vault(Some(session));
                (gate, settings, account, vault)
            }
            None => acquire_gated_vault().await?,
        };
        let (read, fresh) =
            cache::read(&account, &mut vault, settings.sync_max_age_seconds, host).await?;
        cache_hit = !fresh;
        if read.facts.username != host.username.trim() {
            return Err(VaultError::UsernameMismatch.into_remote(&host.alias));
        }
        if fresh {
            cache::remember(&account, &vault, settings.sync_max_age_seconds, &read)?;
        }
        session::touch(account.id()).map_err(unavailable)?;
        match read.password {
            Some(password) => Ok(password),
            None if host.advanced.allow_empty_vault_password => Ok(Zeroizing::new(String::new())),
            None => Err(VaultError::PasswordMissing.into_remote(&host.alias)),
        }
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, cache_hit)
    });
    outcome
}

async fn lock_cli_gate_cancellable() -> Result<tokio::sync::MutexGuard<'static, ()>, RemoteFailure>
{
    let control = codex_hosts_bw::operation::Control::current();
    let cancelled_error = |control: Option<&codex_hosts_bw::operation::Control>| -> RemoteFailure {
        let code = match control.and_then(|c| c.snapshot().stopped) {
            Some(codex_hosts_bw::operation::Stop::TimedOut) => "BITWARDEN_UNAVAILABLE",
            _ => "BITWARDEN_UNAVAILABLE",
        };
        RemoteFailure::new(code, "The Bitwarden refresh was cancelled.")
    };
    if control
        .as_ref()
        .is_some_and(|c| c.snapshot().stopped.is_some())
    {
        return Err(cancelled_error(control.as_ref()));
    }
    let remaining = control
        .as_ref()
        .map(|c| c.remaining(Duration::from_secs(600)));
    tokio::select! {
        biased;
        _ = codex_hosts_bw::operation::cancelled(control.as_ref()) => {
            Err(cancelled_error(control.as_ref()))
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
            Err(RemoteFailure::new(
                "BITWARDEN_UNAVAILABLE",
                "Timed out waiting for another Bitwarden operation to finish.",
            ))
        }
        gate = CLI_GATE.lock() => Ok(gate),
    }
}

static REFRESH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn last_persisted_refresh_map()
-> &'static std::sync::Mutex<std::collections::HashMap<(Uuid, Uuid), u64>> {
    static MAP: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<(Uuid, Uuid), u64>>,
    > = std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn next_refresh_seq() -> u64 {
    REFRESH_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel)
}

/// Lists the folder and mirrors it into the store (saved when something
/// changed); the listing is returned too, so a caller that shows it does
/// not start `bw` again. Acquires `CLI_GATE` cancellably for CLI commands only
/// and releases it BEFORE waiting on write/credential locks, rechecking
/// cancellation immediately before reconciliation and persistence.
pub(crate) async fn refresh_store(
    account: &Account,
    vault: &mut Vault,
    max_age_seconds: u64,
) -> Result<(Reconciled, Vec<codex_hosts_bw::ItemSummary>), RemoteFailure> {
    let audit = crate::logging::Span::new("vault", "vault_store_refresh", None);
    let outcome = async {
        let folder = folder_of(account)?;
        let baseline = vault_hosts::provider_mirror_baseline(
            &HostStore::load().map_err(unavailable)?,
            crate::model::VaultProvider::Bitwarden,
        );
        let (refresh_seq, items) = {
            let _turn = lock_cli_gate_cancellable().await?;
            cache::clear();
            ensure_fresh(account, vault, max_age_seconds).await?;
            let items = vault
                .list_items(Some(folder))
                .await
                .map_err(|error| item_failure(error, account, &account.profile.folder_name))?;
            (next_refresh_seq(), items)
        };
        persist_folder_refresh(
            account,
            vault,
            max_age_seconds,
            folder,
            refresh_seq,
            &baseline,
            items,
        )
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, false)
    });
    outcome
}

struct FolderRefresh<'a> {
    account: &'a Account,
    vault: &'a Vault,
    max_age_seconds: u64,
    folder: Uuid,
    refresh_seq: u64,
    baseline: &'a std::collections::HashMap<Uuid, String>,
    items: Vec<codex_hosts_bw::ItemSummary>,
}

fn persist_folder_refresh_with_cancel(
    refresh: FolderRefresh<'_>,
    lock_timeout: Option<Duration>,
    is_cancelled: &impl Fn() -> bool,
) -> Result<(Reconciled, Vec<codex_hosts_bw::ItemSummary>), RemoteFailure> {
    let FolderRefresh {
        account,
        vault,
        max_age_seconds,
        folder,
        refresh_seq,
        baseline,
        items,
    } = refresh;
    let cancelled = || {
        RemoteFailure::new(
            "BITWARDEN_UNAVAILABLE",
            "The Bitwarden refresh was cancelled.",
        )
    };
    if is_cancelled() {
        return Err(cancelled());
    }
    let Some(_locks) =
        crate::storage::acquire_write_and_credential_lock_cancellable(lock_timeout, is_cancelled)
            .map_err(unavailable)?
    else {
        return Err(cancelled());
    };
    let dest_key = (account.id(), folder);
    if last_persisted_refresh_map()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&dest_key)
        .is_some_and(|&persisted| persisted > refresh_seq)
    {
        return Ok((Reconciled::default(), items));
    }
    let mut store = HostStore::load().map_err(unavailable)?;
    if is_cancelled() {
        return Err(cancelled());
    }
    if !store.bitwarden.enabled {
        return Err(RemoteFailure::new(
            "BITWARDEN_DISABLED",
            "Bitwarden is switched off in codex-hosts; enable it under Credential services in the window.",
        ));
    }
    if store
        .bitwarden
        .profile
        .as_ref()
        .map(|profile| (profile.id, profile.folder_id))
        != Some((account.id(), Some(folder)))
    {
        return Err(RemoteFailure::new(
            "BITWARDEN_UNAVAILABLE",
            "The configured Bitwarden account or folder changed while refreshing; retry.",
        ));
    }
    let result = hosts::reconcile_with_baseline(&mut store, &items, folder, Some(baseline));
    // Recheck cancellation immediately after reconciliation and before any
    // persistence, session touch, or listing cache side effects.
    if is_cancelled() {
        return Err(cancelled());
    }
    if result.changed {
        store.save().map_err(unavailable)?;
    }
    {
        let mut map = last_persisted_refresh_map()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = map.entry(dest_key).or_insert(0);
        if refresh_seq > *entry {
            *entry = refresh_seq;
        }
    }
    if is_cancelled() {
        return Err(cancelled());
    }
    session::touch(account.id()).map_err(unavailable)?;
    cache::remember_listing(account, vault, max_age_seconds);
    Ok((result, items))
}

fn persist_folder_refresh(
    account: &Account,
    vault: &Vault,
    max_age_seconds: u64,
    folder: Uuid,
    refresh_seq: u64,
    baseline: &std::collections::HashMap<Uuid, String>,
    items: Vec<codex_hosts_bw::ItemSummary>,
) -> Result<(Reconciled, Vec<codex_hosts_bw::ItemSummary>), RemoteFailure> {
    let control = codex_hosts_bw::operation::Control::current();
    let is_cancelled = || {
        control
            .as_ref()
            .is_some_and(|c| c.snapshot().stopped.is_some())
    };
    persist_folder_refresh_with_cancel(
        FolderRefresh {
            account,
            vault,
            max_age_seconds,
            folder,
            refresh_seq,
            baseline,
            items,
        },
        None,
        &is_cancelled,
    )
}

/// Runs store reconciliation and persistence off the async runtime thread with
/// bounded, drop-cancellable lock acquisition so cancelling an MCP request
/// interrupts storage lock waits cleanly without holding `CLI_GATE`.
async fn persist_folder_refresh_async(
    account: Account,
    session_copy: Option<SessionKey>,
    max_age_seconds: u64,
    folder: Uuid,
    refresh_seq: u64,
    baseline: std::collections::HashMap<Uuid, String>,
    items: Vec<codex_hosts_bw::ItemSummary>,
) -> Result<(Reconciled, Vec<codex_hosts_bw::ItemSummary>), RemoteFailure> {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct CancelOnDrop(std::sync::Arc<AtomicBool>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let cancelled = std::sync::Arc::new(AtomicBool::new(false));
    let _guard = CancelOnDrop(std::sync::Arc::clone(&cancelled));
    let control = codex_hosts_bw::operation::Control::current();
    tokio::task::spawn_blocking(move || {
        let is_cancelled = || {
            cancelled.load(Ordering::Acquire)
                || control
                    .as_ref()
                    .is_some_and(|c| c.snapshot().stopped.is_some())
        };
        let vault = account.vault(session_copy);
        persist_folder_refresh_with_cancel(
            FolderRefresh {
                account: &account,
                vault: &vault,
                max_age_seconds,
                folder,
                refresh_seq,
                baseline: &baseline,
                items,
            },
            Some(Duration::from_secs(15)),
            &is_cancelled,
        )
    })
    .await
    .map_err(|error| unavailable(error.to_string()))?
}

/// Mirrors the folder before an alias lookup fails, so a host created in the
/// vault moments ago is found. Asks for the master password when the policy
/// requires it and keeps that key for the admission that follows. Releases
/// `CLI_GATE` immediately after listing so storage lock waits never block
/// concurrent Bitwarden CLI operations. `Ok(false)` when Bitwarden is off or
/// not set up.
pub(crate) async fn discover() -> Result<bool, RemoteFailure> {
    if !settings()?.available() {
        return Ok(false);
    }
    let audit = crate::logging::Span::new("vault", "vault_store_refresh", None);
    let outcome = async {
        let (settings, account, folder, refresh_seq, baseline, session_copy, items) = {
            let (_turn, settings, account, mut vault) = acquire_gated_vault().await?;
            if let Some(key) = vault.session() {
                remember_session(account.id(), key);
            }
            cache::clear();
            let folder = folder_of(&account)?;
            let baseline = vault_hosts::provider_mirror_baseline(
                &HostStore::load().map_err(unavailable)?,
                crate::model::VaultProvider::Bitwarden,
            );
            ensure_fresh(&account, &mut vault, settings.sync_max_age_seconds).await?;
            let items = vault
                .list_items(Some(folder))
                .await
                .map_err(|error| item_failure(error, &account, &account.profile.folder_name))?;
            let refresh_seq = next_refresh_seq();
            let session_copy = vault
                .session()
                .map(|key| SessionKey::new(key.expose().to_owned()));
            (
                settings,
                account,
                folder,
                refresh_seq,
                baseline,
                session_copy,
                items,
            )
        };
        persist_folder_refresh_async(
            account,
            session_copy,
            settings.sync_max_age_seconds,
            folder,
            refresh_seq,
            baseline,
            items,
        )
        .await?;
        Ok(true)
    }
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, false)
    });
    outcome
}

/// Mirrors the folder for a listing when that costs the user nothing: a
/// stored key that is not spent by being read (never under "every call")
/// and no prompt. Releases `CLI_GATE` before storage persistence. `Ok(None)`
/// when it could not run.
pub(crate) async fn refresh_quietly() -> Result<Option<Reconciled>, RemoteFailure> {
    let settings = settings()?;
    if !settings.available() {
        return Ok(None);
    }
    let fetched = {
        let _turn = CLI_GATE.lock().await;
        let account = Account::from_settings(&settings)?;
        let Some(session) = session::load_non_consuming(&account.profile).map_err(unavailable)?
        else {
            return Ok(None);
        };
        let mut vault = account.vault(Some(session));
        if cache::listing_fresh(&account, &vault, settings.sync_max_age_seconds) {
            crate::logging::Span::new("vault", "vault_refresh", None).finish(&Ok(()), || {
                vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, true)
            });
            return Ok(None);
        }
        cache::clear();
        let folder = folder_of(&account)?;
        let baseline = vault_hosts::provider_mirror_baseline(
            &HostStore::load().map_err(unavailable)?,
            crate::model::VaultProvider::Bitwarden,
        );
        ensure_fresh(&account, &mut vault, settings.sync_max_age_seconds).await?;
        let items = vault
            .list_items(Some(folder))
            .await
            .map_err(|error| item_failure(error, &account, &account.profile.folder_name))?;
        let refresh_seq = next_refresh_seq();
        let session_copy = vault
            .session()
            .map(|key| SessionKey::new(key.expose().to_owned()));
        (account, folder, refresh_seq, baseline, session_copy, items)
    };
    let (account, folder, refresh_seq, baseline, session_copy, items) = fetched;
    let audit = crate::logging::Span::new("vault", "vault_store_refresh", None);
    let outcome = persist_folder_refresh_async(
        account,
        session_copy,
        settings.sync_max_age_seconds,
        folder,
        refresh_seq,
        baseline,
        items,
    )
    .await;
    audit.finish(&outcome, || {
        vault_hosts::audit_metrics(crate::model::VaultProvider::Bitwarden, false)
    });
    outcome.map(|(reconciled, _)| Some(reconciled))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_recent_session_is_invocation_and_account_scoped_and_cleared_on_lock() {
        let first = Uuid::new_v4();
        let other = Uuid::new_v4();
        let key = SessionKey::new("synthetic-recent-session".into());
        // Outside an invocation scope, remember_session never retains across calls.
        remember_session(first, &key);
        assert!(peek_recent_session(first).is_none());

        // Inside one invocation scope, the key is reusable across admissions
        // for the same account (M11), account-scoped, and cleared on lock.
        let detached = scope_call_session(async {
            remember_session(first, &key);
            assert!(peek_recent_session(first).is_some());
            assert!(peek_recent_session(first).is_some());
            assert!(peek_recent_session(other).is_none());
            remember_session(first, &key);
            clear_cached_session(first);
            assert!(peek_recent_session(first).is_none());
            // Leave an unconsumed key and detach a copy for a background SFTP worker (M12).
            remember_session(first, &key);
            detach_call_session()
        })
        .await;

        // A subsequent invocation never inherits the previous
        // invocation's unconsumed discovery session.
        scope_call_session(async {
            assert!(peek_recent_session(first).is_none());
        })
        .await;

        // The detached SFTP handle retains its bounded copy even
        // after the originating MCP call returned, and clears it on exit.
        with_owned_call_session(detached, async {
            assert!(peek_recent_session(first).is_some());
        })
        .await;

        // Detaching from an empty scope still establishes an owned
        // task-local scope so multi-hop background SFTP remembers its first admission.
        let empty_detached = scope_call_session(async { detach_call_session() }).await;
        with_owned_call_session(empty_detached, async {
            assert!(peek_recent_session(first).is_none());
            remember_session(first, &key);
            assert!(peek_recent_session(first).is_some());
        })
        .await;
    }
}
