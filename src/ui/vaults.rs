//! Every password manager behind one interface. The window's jobs that
//! write items (saving or deleting a host, a transfer, a batch delete) ask
//! [`Vaults`] for what they need, and [`LiveVaults`] hands each request to
//! the backend of the item's provider. What is the same for every provider
//! stays out of the backends: the conflict rule
//! ([`vault_hosts::check_revision`]), the host facts an item describes, and
//! the jobs and their lock handling. Supporting another password manager
//! is one more [`VaultBackend`] and its arm in [`LiveVaults::backend`].

use codex_hosts_bw::{FieldEdit, LoginPatch, SessionKey};
use eframe::egui;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::bitwarden::{
    Job, JobError, JobResult, block_on, explain_remote, spawn_job, sync_if_stale, unlocked,
};
use crate::bitwarden::{Account, Vault, VaultError, hosts};
use crate::i18n::Catalog;
use crate::model::{BitwardenSettings, HostProfile, OnePasswordSettings, VaultProvider};
use crate::vault_hosts::{self, HostFacts, HostWrite, ItemKey};

pub(super) struct ReadTransferSecret {
    pub(super) password: Option<Zeroizing<String>>,
    pub(super) revision: Option<String>,
    pub(super) metadata: Option<(String, Vec<String>)>,
}

/// What a window job asks of the password managers, whichever holds the
/// item. The window's worker passes the real CLIs; tests pass a fake.
pub(super) trait Vaults {
    /// The login password and observed revision of the item behind `host`.
    fn read_password(&mut self, host: &HostProfile) -> JobResult<ReadTransferSecret>;
    /// The host items of `provider`'s folder or vault.
    fn list(&mut self, provider: VaultProvider) -> JobResult<Vec<(ItemKey, HostFacts)>>;
    /// Writes the item `write` names (or creates it) and reports the host
    /// it describes now. An item changed since the write's revision is
    /// left alone.
    fn save(&mut self, write: HostWrite) -> JobResult<(ItemKey, HostFacts)>;
    /// Moves the item behind `host` to its trash or archive.
    fn remove(&mut self, host: &HostProfile) -> JobResult<()>;
    /// Moves the item behind `host` to its trash or archive after enforcing
    /// `guard` under `credentials.lock -> hosts.lock` immediately before every
    /// provider mutation dispatch. Returns `Ok(true)` if removed, `Ok(false)`
    /// if skipped because `require_unadopted` detected local adoption.
    fn remove_guarded(
        &mut self,
        host: &HostProfile,
        guard: &vault_hosts::DeleteLocalGuard,
    ) -> JobResult<bool> {
        let _ = guard;
        self.remove(host).map(|()| true)
    }
    /// Moves a newly created orphan item to trash or archive ONLY after
    /// verifying under cross-process `hosts.lock` that `host.id` is still not
    /// mirrored in `hosts.json`. Returns `Ok(true)` if removed, `Ok(false)` if
    /// another process adopted it.
    fn remove_if_unadopted(&mut self, host: &HostProfile) -> JobResult<bool> {
        self.remove_guarded(
            host,
            &vault_hosts::DeleteLocalGuard {
                require_unadopted: true,
                ..Default::default()
            },
        )
    }
}

/// One password manager as a job reaches it: only what its CLI needs.
trait VaultBackend {
    fn read_password(&mut self, host: &HostProfile) -> JobResult<ReadTransferSecret>;
    fn list(&mut self) -> JobResult<Vec<(ItemKey, HostFacts)>>;
    fn save(&mut self, write: HostWrite) -> JobResult<(ItemKey, HostFacts)>;
    fn remove_guarded(
        &mut self,
        host: &HostProfile,
        guard: &vault_hosts::DeleteLocalGuard,
    ) -> JobResult<bool>;
}

/// Bitwarden through the vault the job unlocked, limited to the hosts
/// folder.
struct BitwardenBackend {
    vault: Vault,
    profile_id: Uuid,
    folder: Option<Uuid>,
}

impl BitwardenBackend {
    /// Verifies against fresh `hosts.json` that Bitwarden is still enabled and
    /// still points to the same account profile and folder before running a
    /// vault operation.
    fn verify_live_target(&self) -> JobResult<()> {
        let store = crate::storage::HostStore::load().map_err(|error| {
            JobError::Preflight(vault_hosts::VaultPreflightError::Storage(error.to_string()))
        })?;
        if !store.bitwarden.enabled {
            return Err(JobError::Preflight(
                vault_hosts::VaultPreflightError::BitwardenDisabled,
            ));
        }
        if store
            .bitwarden
            .profile
            .as_ref()
            .map(|profile| (profile.id, profile.folder_id))
            != Some((self.profile_id, self.folder))
        {
            return Err(JobError::Preflight(
                vault_hosts::VaultPreflightError::TargetChanged,
            ));
        }
        Ok(())
    }
}

impl VaultBackend for BitwardenBackend {
    fn read_password(&mut self, host: &HostProfile) -> JobResult<ReadTransferSecret> {
        let Some(item_ref) = host.vault() else {
            return Ok(ReadTransferSecret {
                password: None,
                revision: None,
                metadata: None,
            });
        };
        // Compare normalized host facts below so URI-only usernames
        // (e.g. `telnet://ops@switch.local`) and trimmed usernames match mirrors.
        let verified = block_on(async {
            let _gate = crate::bitwarden::CLI_GATE.lock().await;
            self.vault
                .read_login_for_transfer(item_ref.item_id, None)
                .await
        })??;
        if verified.summary.folder_id != self.folder {
            return Err(JobError::Conflict);
        }
        if !item_ref.revision_date.is_empty() {
            vault_hosts::check_revision(
                &item_ref.revision_date,
                verified.summary.revision_date.as_deref(),
            )?;
        }
        let facts = hosts::facts(&verified.summary).map_err(JobError::Problem)?;
        if facts.protocol != host.protocol
            || !facts.address.eq_ignore_ascii_case(host.address.trim())
            || facts.port != host.port
            || facts.username != host.username.trim()
        {
            return Err(VaultError::UsernameMismatch.into());
        }
        Ok(ReadTransferSecret {
            password: verified.password,
            revision: verified.summary.revision_date.filter(|rev| !rev.is_empty()),
            metadata: Some((facts.description, facts.tags)),
        })
    }

    fn list(&mut self) -> JobResult<Vec<(ItemKey, HostFacts)>> {
        let folder = self.folder;
        let items = block_on(async {
            let _gate = crate::bitwarden::CLI_GATE.lock().await;
            self.vault.list_items(folder).await
        })??;
        Ok(items
            .iter()
            .filter(|item| item.folder_id == folder && item.deleted_date.is_none())
            .filter_map(|item| {
                hosts::facts(item)
                    .ok()
                    .map(|facts| (ItemKey::bitwarden(item.id), facts))
            })
            .collect())
    }

    fn save(&mut self, write: HostWrite) -> JobResult<(ItemKey, HostFacts)> {
        let item = block_on(async {
            let _gate = crate::bitwarden::CLI_GATE.lock().await;
            match write.item_id {
                None => {
                    // Complete CLI version verification BEFORE the final live
                    // destination check so a slow `bw --version` probe cannot
                    // outlive the destination check, and probe errors stay BeforeWrite.
                    self.vault
                        .require_verified_for_write()
                        .await
                        .map_err(|error| JobError::before_write(error.into()))?;
                    self.verify_live_target().map_err(JobError::before_write)?;
                    Ok::<_, JobError>(
                        self.vault
                            .create_item(host_item_json(&write, self.folder))
                            .await?,
                    )
                }
                Some(id) => {
                    if write.expected_revision.is_empty() {
                        return Err(JobError::before_write(JobError::Conflict));
                    }
                    // Force a fresh sync before comparing folder and revision so
                    // local cipher cache never masks an edit or folder move made elsewhere.
                    self.vault
                        .sync()
                        .await
                        .map_err(|error| JobError::before_write(error.into()))?;
                    let current = self
                        .vault
                        .get_item(id)
                        .await
                        .map_err(|error| JobError::before_write(error.into()))?;
                    if current.summary().folder_id != self.folder {
                        return Err(JobError::before_write(JobError::Conflict));
                    }
                    vault_hosts::check_revision(
                        &write.expected_revision,
                        current.summary().revision_date.as_deref(),
                    )
                    .map_err(|error| JobError::before_write(error.into()))?;
                    let current_description = current
                        .summary()
                        .codex_field(vault_hosts::DESCRIPTION_FIELD)
                        .unwrap_or_default();
                    let current_tags = vault_hosts::parse_tags(
                        current
                            .summary()
                            .codex_field(vault_hosts::TAGS_FIELD)
                            .unwrap_or_default(),
                    );
                    let mut fields =
                        write.resolved_codex_fields(current_description, &current_tags);
                    let summary = current.summary();
                    let patch = if write.tags_only {
                        let tags_update = std::collections::BTreeMap::from([(
                            vault_hosts::TAGS_FIELD.to_owned(),
                            fields.remove(vault_hosts::TAGS_FIELD),
                        )]);
                        LoginPatch {
                            name: None,
                            username: FieldEdit::Keep,
                            password: FieldEdit::Keep,
                            host_uri: None,
                            codex_fields: None,
                            codex_field_updates: Some(tags_update),
                        }
                    } else {
                        let name = write.name.trim().to_owned();
                        let HostWrite {
                            username,
                            password,
                            host_uri,
                            preserve_existing_description,
                            ..
                        } = write;
                        let mut exact_updates = std::collections::BTreeMap::from([(
                            vault_hosts::TAGS_FIELD.to_owned(),
                            fields.remove(vault_hosts::TAGS_FIELD),
                        )]);
                        if !preserve_existing_description {
                            exact_updates.insert(
                                vault_hosts::DESCRIPTION_FIELD.to_owned(),
                                fields.remove(vault_hosts::DESCRIPTION_FIELD),
                            );
                        }
                        LoginPatch {
                            name: (name != summary.name).then_some(name),
                            username: if Some(username.as_str()) == summary.username.as_deref() {
                                FieldEdit::Keep
                            } else {
                                FieldEdit::Set(username)
                            },
                            password,
                            host_uri: Some(host_uri),
                            codex_fields: None,
                            codex_field_updates: Some(exact_updates),
                        }
                    };
                    let json = current
                        .apply_login_patch(&patch)
                        .map_err(|error| JobError::before_write(JobError::from(error)))?;
                    self.vault
                        .require_verified_for_write()
                        .await
                        .map_err(|error| JobError::before_write(error.into()))?;
                    self.verify_live_target().map_err(JobError::before_write)?;
                    Ok(self.vault.edit_item(id, json).await?)
                }
            }
        })??;
        let facts = hosts::facts(item.summary()).map_err(JobError::Problem)?;
        Ok((ItemKey::bitwarden(item.summary().id), facts))
    }

    fn remove_guarded(
        &mut self,
        host: &HostProfile,
        guard: &vault_hosts::DeleteLocalGuard,
    ) -> JobResult<bool> {
        self.remove_inner(host, guard)
    }
}

impl BitwardenBackend {
    fn remove_inner(
        &mut self,
        host: &HostProfile,
        guard: &vault_hosts::DeleteLocalGuard,
    ) -> JobResult<bool> {
        let Some(item_ref) = host.vault() else {
            return Ok(false);
        };
        if item_ref.revision_date.is_empty() {
            return Err(JobError::Conflict);
        }
        let target_pin = vault_hosts::TransferTargetPin {
            provider: VaultProvider::Bitwarden,
            pinned_bw: Some((self.profile_id, self.folder)),
            pinned_op: None,
        };
        block_on(async {
            let _gate = crate::bitwarden::CLI_GATE.lock().await;
            // Bitwarden CLI `get item` reads local cipher state; force `bw sync`
            // immediately before verifying revision and deleting.
            self.vault.sync().await?;
            let current = self.vault.get_item(item_ref.item_id).await?;
            if current.summary().folder_id != self.folder {
                return Err(JobError::Conflict);
            }
            vault_hosts::check_revision(
                &item_ref.revision_date,
                current.summary().revision_date.as_deref(),
            )?;
            // Complete CLI version verification BEFORE acquiring local locks
            // and validating live destination, profile, secret digest, and
            // jump-host dependents.
            self.vault.require_verified_for_write().await?;
            let _hold = match vault_hosts::acquire_delete_local_guards(&target_pin, host.id, guard)
                .await?
            {
                vault_hosts::DeleteGuardHold::Adopted => return Ok(false),
                vault_hosts::DeleteGuardHold::Ready {
                    _cred_lock,
                    _hosts_lock,
                } => (_cred_lock, _hosts_lock),
            };
            self.vault.delete_item(item_ref.item_id).await?;
            Ok::<bool, JobError>(true)
        })?
    }
}

/// The JSON of a new Bitwarden host item: a Login item in the folder with
/// the host URI and the codex-hosts fields.
pub(super) fn host_item_json(write: &HostWrite, folder: Option<Uuid>) -> Zeroizing<Vec<u8>> {
    let password = match &write.password {
        FieldEdit::Set(password) => serde_json::Value::String(password.as_str().to_owned()),
        FieldEdit::Keep | FieldEdit::Clear => serde_json::Value::Null,
    };
    let item = serde_json::json!({
        "type": 1,
        "name": write.name,
        "notes": null,
        "favorite": false,
        "reprompt": 0,
        "folderId": folder,
        "fields": write.codex_fields().iter().map(|(key, value)| serde_json::json!({
            "name": format!("{}{key}", codex_hosts_bw::CODEX_FIELD_PREFIX),
            "value": value,
            "type": 0,
            "linkedId": null,
        })).collect::<Vec<_>>(),
        "login": {
            "username": write.username,
            "password": password,
            "uris": [{ "match": null, "uri": write.host_uri }]
        }
    });
    Zeroizing::new(item.to_string().into_bytes())
}

/// 1Password through `op`, pinned to the account and vault configured when
/// the job started so a concurrent settings switch cannot write into another vault.
struct OnePasswordBackend {
    pinned: Option<OnePasswordSettings>,
}

impl VaultBackend for OnePasswordBackend {
    fn read_password(&mut self, host: &HostProfile) -> JobResult<ReadTransferSecret> {
        let read = block_on(crate::onepassword::transfer_login_password(
            self.pinned.as_ref(),
            host,
        ))??;
        Ok(ReadTransferSecret {
            password: read.password,
            revision: read.revision,
            metadata: Some((read.description, read.tags)),
        })
    }

    fn list(&mut self) -> JobResult<Vec<(ItemKey, HostFacts)>> {
        let items = match self.pinned.as_ref() {
            Some(pinned) => block_on(crate::onepassword::list_hosts_pinned(pinned))??,
            None => block_on(crate::onepassword::list_hosts())??,
        };
        Ok(items)
    }

    fn save(&mut self, write: HostWrite) -> JobResult<(ItemKey, HostFacts)> {
        let saved = match self.pinned.as_ref() {
            Some(pinned) => block_on(crate::onepassword::save_item_pinned(pinned, &write))??,
            None => block_on(crate::onepassword::save_item(&write))??,
        };
        Ok(saved)
    }

    fn remove_guarded(
        &mut self,
        host: &HostProfile,
        guard: &vault_hosts::DeleteLocalGuard,
    ) -> JobResult<bool> {
        let removed = block_on(crate::onepassword::archive_item_guarded(
            self.pinned.as_ref(),
            host,
            guard,
        ))??;
        Ok(removed)
    }
}

/// The password managers one job reaches.
pub(super) struct LiveVaults {
    /// Opened only when the job touches Bitwarden.
    bitwarden: Option<BitwardenBackend>,
    onepassword: OnePasswordBackend,
    onepassword_result: Option<Result<(), &'static str>>,
}

impl LiveVaults {
    pub(super) fn onepassword_result(&self) -> Option<Result<(), &'static str>> {
        self.onepassword_result
    }

    fn with_provider<T>(
        &mut self,
        provider: VaultProvider,
        work: impl FnOnce(&mut dyn VaultBackend) -> JobResult<T>,
    ) -> JobResult<T> {
        let result = work(self.backend(provider)?);
        if provider == VaultProvider::OnePassword {
            let status = match &result {
                Ok(_) => Ok(()),
                Err(error) => match error.inner() {
                    JobError::Conflict | JobError::Problem(_) | JobError::Preflight(_) => Ok(()),
                    JobError::Remote(error)
                        if matches!(
                            error.code,
                            "ONEPASSWORD_ITEM_MISSING"
                                | "ONEPASSWORD_ITEM_CHANGED"
                                | "ONEPASSWORD_TARGET_CHANGED"
                                | "ONEPASSWORD_ITEM_MISMATCH"
                        ) =>
                    {
                        Ok(())
                    }
                    JobError::Remote(error) => Err(error.code),
                    _ => Err("ONEPASSWORD_UNAVAILABLE"),
                },
            };
            if self
                .onepassword_result
                .is_none_or(|previous| previous.is_ok())
            {
                self.onepassword_result = Some(status);
            }
        }
        result
    }

    /// The backend of `provider`; one the job did not open reads as locked.
    fn backend(&mut self, provider: VaultProvider) -> JobResult<&mut dyn VaultBackend> {
        match provider {
            VaultProvider::Bitwarden => match self.bitwarden.as_mut() {
                Some(backend) => Ok(backend),
                None => Err(JobError::Vault(VaultError::Locked)),
            },
            VaultProvider::OnePassword => Ok(&mut self.onepassword),
        }
    }
}

impl Vaults for LiveVaults {
    fn read_password(&mut self, host: &HostProfile) -> JobResult<ReadTransferSecret> {
        match host.vault_provider() {
            Some(provider) => self.with_provider(provider, |backend| backend.read_password(host)),
            None => Ok(ReadTransferSecret {
                password: None,
                revision: None,
                metadata: None,
            }),
        }
    }

    fn list(&mut self, provider: VaultProvider) -> JobResult<Vec<(ItemKey, HostFacts)>> {
        self.with_provider(provider, |backend| backend.list())
    }

    fn save(&mut self, write: HostWrite) -> JobResult<(ItemKey, HostFacts)> {
        self.with_provider(write.provider, |backend| backend.save(write))
    }

    fn remove(&mut self, host: &HostProfile) -> JobResult<()> {
        self.remove_guarded(host, &vault_hosts::DeleteLocalGuard::default())
            .map(drop)
    }

    fn remove_guarded(
        &mut self,
        host: &HostProfile,
        guard: &vault_hosts::DeleteLocalGuard,
    ) -> JobResult<bool> {
        match host.vault_provider() {
            Some(provider) => {
                self.with_provider(provider, |backend| backend.remove_guarded(host, guard))
            }
            None => Ok(false),
        }
    }
}

/// What a worker needs from the window to open the password managers.
pub(super) struct VaultAccess {
    pub(super) settings: BitwardenSettings,
    /// Pinned 1Password account/vault settings for this job, if configured.
    pub(super) onepassword: Option<OnePasswordSettings>,
    /// The Bitwarden session the window holds, if any.
    pub(super) memory: Option<SessionKey>,
    pub(super) max_age: u64,
    /// The Bitwarden hosts folder.
    pub(super) folder: Option<Uuid>,
}

impl VaultAccess {
    /// The password managers in `providers`, ready for one job: Bitwarden
    /// is unlocked (and synced per the window). The inner error is a lock
    /// the window can ask about.
    fn open(
        self,
        providers: &[VaultProvider],
        catalog: &Catalog,
    ) -> Result<JobResult<LiveVaults>, String> {
        let mut vaults = LiveVaults {
            bitwarden: None,
            onepassword: OnePasswordBackend {
                pinned: self.onepassword,
            },
            onepassword_result: None,
        };
        if providers.contains(&VaultProvider::Bitwarden) {
            let account = Account::from_settings(&self.settings)
                .map_err(|error| explain_remote(catalog, &error))?;
            let opened = unlocked(&account, self.memory).and_then(|mut vault| {
                sync_if_stale(&account, &mut vault, self.max_age)?;
                Ok(vault)
            });
            match opened {
                Ok(vault) => {
                    vaults.bitwarden = Some(BitwardenBackend {
                        vault,
                        profile_id: account.id(),
                        folder: self.folder,
                    });
                }
                Err(error) => return Ok(Err(error)),
            }
        }
        Ok(Ok(vaults))
    }
}

/// Runs `work` on a worker thread against the password managers in
/// `providers`. One that is locked ends the job with the lock, which the
/// window answers with its unlock prompt and a retry.
pub(super) fn vaults_job<T: Send + 'static>(
    repaint: egui::Context,
    catalog: Catalog,
    access: VaultAccess,
    providers: Vec<VaultProvider>,
    work: impl FnOnce(&mut LiveVaults, &Catalog) -> JobResult<T> + Send + 'static,
) -> Job<Result<T, JobError>> {
    spawn_job(repaint, catalog.clone(), move || {
        let mut vaults = match access.open(&providers, &catalog)? {
            Ok(vaults) => vaults,
            Err(error) => return Ok(Err(error)),
        };
        Ok(work(&mut vaults, &catalog))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_host_item_carries_the_uri_the_fields_and_the_folder() {
        let write = HostWrite {
            provider: VaultProvider::Bitwarden,
            item_id: None,
            external_id: None,
            name: "build-box".to_owned(),
            host_uri: "ssh://10.0.0.5:2222".to_owned(),
            username: "deploy".to_owned(),
            password: FieldEdit::Set(Zeroizing::new("pw".to_owned())),
            description: " front door ".to_owned(),
            tags: vec!["prod".to_owned(), "web".to_owned()],
            preserve_existing_description: false,
            tag_delta: None,
            tags_only: false,
            expected_revision: String::new(),
        };
        let folder = Uuid::from_u128(7);
        let json: serde_json::Value =
            serde_json::from_slice(&host_item_json(&write, Some(folder))).unwrap();
        assert_eq!(json["type"], 1);
        assert_eq!(json["name"], "build-box");
        assert_eq!(json["folderId"], folder.to_string());
        assert_eq!(json["login"]["username"], "deploy");
        assert_eq!(json["login"]["password"], "pw");
        assert_eq!(json["login"]["uris"][0]["uri"], "ssh://10.0.0.5:2222");
        let fields = json["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0]["name"], "codex-hosts:description");
        assert_eq!(fields[0]["value"], "front door");
        assert_eq!(fields[1]["name"], "codex-hosts:tags");
        assert_eq!(fields[1]["value"], "prod, web");
    }

    #[test]
    fn a_password_manager_the_job_did_not_open_reads_as_locked() {
        let mut vaults = LiveVaults {
            bitwarden: None,
            onepassword: OnePasswordBackend { pinned: None },
            onepassword_result: None,
        };
        let write = HostWrite {
            provider: VaultProvider::Bitwarden,
            item_id: None,
            external_id: None,
            name: "build-box".to_owned(),
            host_uri: "ssh://10.0.0.5:22".to_owned(),
            username: "deploy".to_owned(),
            password: FieldEdit::Keep,
            description: String::new(),
            tags: Vec::new(),
            preserve_existing_description: false,
            tag_delta: None,
            tags_only: false,
            expected_revision: String::new(),
        };
        assert!(vaults.save(write).is_err_and(|error| error.is_locked()));
        assert!(
            vaults
                .list(VaultProvider::Bitwarden)
                .is_err_and(|error| error.is_locked())
        );
        // A local host has no item to read or remove.
        let local = HostProfile::new("local".to_owned());
        assert!(
            vaults
                .read_password(&local)
                .is_ok_and(|read| read.password.is_none())
        );
        assert!(vaults.remove(&local).is_ok());
    }
}
