use super::*;
use crate::bitwarden::VaultError;
use crate::model::{Protocol, SshAuth, SudoCredential, SudoSettings, VaultHostRef};

/// Password managers in memory: `items` is what a listing shows, reads
/// answer from `passwords`, saves and removals are recorded.
#[derive(Default)]
struct FakeVaults {
    items: Vec<(ItemKey, HostFacts)>,
    passwords: HashMap<Uuid, &'static str>,
    /// Provider, item written over (`None` creates), name, password.
    saved: Vec<(VaultProvider, Option<Uuid>, String, Option<String>)>,
    saved_edits: Vec<&'static str>,
    revisions: Vec<String>,
    removed: Vec<Uuid>,
    refuse_removal: bool,
    /// Calls after this many succeed fail as a locked vault.
    locked_after: Option<usize>,
    calls: usize,
}

impl FakeVaults {
    fn call(&mut self) -> JobResult<()> {
        self.calls += 1;
        if self.locked_after.is_some_and(|after| self.calls > after) {
            return Err(JobError::Vault(VaultError::Locked));
        }
        Ok(())
    }
}

impl Vaults for FakeVaults {
    fn read_password(
        &mut self,
        host: &HostProfile,
    ) -> JobResult<super::super::vaults::ReadTransferSecret> {
        self.call()?;
        Ok(super::super::vaults::ReadTransferSecret {
            password: self
                .passwords
                .get(&host.id)
                .map(|password| Zeroizing::new((*password).to_owned())),
            revision: host
                .vault()
                .map(|v| v.revision_date.clone())
                .filter(|r| !r.is_empty())
                .or_else(|| Some("r1".to_owned())),
            metadata: None,
        })
    }

    fn list(&mut self, provider: VaultProvider) -> JobResult<Vec<(ItemKey, HostFacts)>> {
        self.call()?;
        Ok(self
            .items
            .iter()
            .filter(|(key, _)| key.provider == provider)
            .cloned()
            .collect())
    }

    fn save(&mut self, write: HostWrite) -> JobResult<(ItemKey, HostFacts)> {
        self.call()?;
        let (password, edit_kind) = match &write.password {
            FieldEdit::Set(password) => (Some(password.as_str().to_owned()), "set"),
            FieldEdit::Keep => (None, "keep"),
            FieldEdit::Clear => (None, "clear"),
        };
        self.saved
            .push((write.provider, write.item_id, write.name.clone(), password));
        self.saved_edits.push(edit_kind);
        self.revisions.push(write.expected_revision.clone());
        let uri = codex_hosts_bw::parse_host_uri(&write.host_uri).unwrap();
        let key = ItemKey {
            provider: write.provider,
            id: write.item_id.unwrap_or_else(Uuid::new_v4),
            external_id: write.external_id.clone(),
        };
        let facts = HostFacts {
            alias: write.name.clone(),
            protocol: match uri.scheme {
                codex_hosts_bw::UriScheme::Ssh => Protocol::Ssh,
                codex_hosts_bw::UriScheme::Telnet => Protocol::Telnet,
            },
            port: uri.port_or_default(),
            address: uri.host,
            username: write.username.clone(),
            description: write.description.clone(),
            tags: write.tags.clone(),
            revision: "2".to_owned(),
        };
        Ok((key, facts))
    }

    fn remove(&mut self, host: &HostProfile) -> JobResult<()> {
        self.call()?;
        if self.refuse_removal {
            return Err(JobError::Other("refused".to_owned()));
        }
        self.removed.push(host.id);
        Ok(())
    }
}

fn word(error: &JobError, provider: Option<VaultProvider>) -> String {
    match error {
        JobError::Other(text) => text.clone(),
        JobError::Conflict => match provider {
            Some(VaultProvider::OnePassword) => "op-conflict".to_owned(),
            _ => "bw-conflict".to_owned(),
        },
        error if error.is_locked() => "locked".to_owned(),
        _ => "other".to_owned(),
    }
}

fn finished<T>(result: JobResult<T>) -> T {
    match result {
        Ok(report) => report,
        Err(error) => panic!("the job failed: {}", word(&error, None)),
    }
}

fn failed<T>(result: JobResult<T>) -> JobError {
    match result {
        Ok(_) => panic!("the job should have failed"),
        Err(error) => error,
    }
}

fn local_host(alias: &str) -> HostProfile {
    HostProfile {
        alias: alias.to_owned(),
        address: "10.0.0.5".to_owned(),
        port: 2222,
        username: "alice".to_owned(),
        ssh_auth: SshAuth::Password,
        tags: vec!["prod".to_owned()],
        host_fingerprint: Some("SHA256:abc".to_owned()),
        verified: true,
        login_password_id: Some(Uuid::new_v4()),
        ..HostProfile::default()
    }
}

fn vault_host(alias: &str, provider: VaultProvider) -> HostProfile {
    let mut host = local_host(alias);
    host.login_password_id = None;
    host.vault = Some(VaultHostRef {
        provider,
        item_id: host.id,
        external_id: None,
        item_name: alias.to_owned(),
        revision_date: "1".to_owned(),
        metadata_complete: false,
    });
    host
}

/// A listed Bitwarden item: `server` "same" reaches the hosts above.
fn item(alias: &str, server: &str) -> (ItemKey, HostFacts) {
    (
        ItemKey::bitwarden(Uuid::new_v4()),
        HostFacts {
            alias: alias.to_owned(),
            protocol: Protocol::Ssh,
            address: if server == "same" { "10.0.0.5" } else { server }.to_owned(),
            port: 2222,
            username: "alice".to_owned(),
            description: String::new(),
            tags: Vec::new(),
            revision: "r1".to_owned(),
        },
    )
}

fn secret(id: Uuid, kind: CredentialKind) -> Option<String> {
    credentials::load(id, kind)
        .unwrap()
        .map(|secret| secret.as_str().to_owned())
}

fn request(
    mode: TransferMode,
    target: HostGroup,
    on_conflict: OnConflict,
    sources: &[&HostProfile],
    others: &[HostProfile],
) -> TransferRequest {
    let hosts: Vec<HostProfile> = sources
        .iter()
        .map(|host| (*host).clone())
        .chain(others.iter().cloned())
        .collect();
    let ids: Vec<Uuid> = sources.iter().map(|host| host.id).collect();
    TransferRequest::new(mode, target, on_conflict, &ids, &hosts)
}

#[test]
fn free_aliases_count_up_ignoring_case() {
    let taken: HashSet<String> = ["web-copy", "WEB-COPY-2"]
        .into_iter()
        .map(str::to_ascii_lowercase)
        .collect();
    assert_eq!(
        free_alias("Web-copy", |name| taken.contains(name)),
        "Web-copy-3"
    );
    assert_eq!(free_alias("db", |name| taken.contains(name)), "db");
}

#[test]
fn a_request_skips_target_hosts_on_move_allows_same_store_copy_and_sees_known_clashes() {
    let web = local_host("web");
    let mut elsewhere = local_host("api");
    elsewhere.address = "10.9.9.9".to_owned();
    let mut vault = vault_host("vault", VaultProvider::Bitwarden);
    vault.address = "10.0.0.5".to_owned();
    let mut named = vault_host("api-copy", VaultProvider::Bitwarden);
    named.address = "10.8.8.8".to_owned();

    let moving = request(
        TransferMode::Move,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&web, &elsewhere, &vault],
        std::slice::from_ref(&named),
    );
    assert_eq!(
        moving.sources.len(),
        2,
        "a move skips hosts already in target"
    );
    assert!(moving.involves(VaultProvider::Bitwarden));
    assert!(!moving.involves(VaultProvider::OnePassword));
    assert_eq!(
        moving.known_clashes(),
        [("web".to_owned(), Clash::SameHost)]
    );

    let mut copy = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&web, &elsewhere, &vault],
        std::slice::from_ref(&named),
    );
    assert_eq!(
        copy.sources.len(),
        3,
        "a copy includes hosts already in the target store"
    );
    assert!(copy.involves(VaultProvider::Bitwarden));
    assert!(!copy.involves(VaultProvider::OnePassword));
    // `vault` reaches the same server as `web`, `api-copy` is the name
    // the copy of `api` would take, and `vault` does not clash with itself.
    assert_eq!(
        copy.known_clashes(),
        [
            ("web".to_owned(), Clash::SameHost),
            ("api".to_owned(), Clash::SameName)
        ]
    );
    copy.target_hosts.clear();
    assert!(copy.known_clashes().is_empty());
}

#[test]
fn copying_a_local_host_into_local_creates_an_independent_copy_without_self_clashing() {
    let _guard = credentials::test_lock();
    let mut source = local_host("web");
    let sudo = Uuid::new_v4();
    source.advanced.sudo = Some(SudoSettings {
        enabled: true,
        credentials: vec![SudoCredential {
            id: sudo,
            username: "root".to_owned(),
        }],
    });
    let source_login = credentials::login_password_kind(&source);
    credentials::store(source.id, source_login, "login-secret").unwrap();
    credentials::store(source.id, CredentialKind::KeyPassphrase, "key-secret").unwrap();
    credentials::store(source.id, CredentialKind::SudoPassword(sudo), "root-secret").unwrap();

    let first_req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Skip,
        &[&source],
        &[],
    );
    assert!(
        first_req.known_clashes().is_empty(),
        "never clashes with itself"
    );
    let mut vaults = FakeVaults::default();
    let first = finished(run(&first_req, &mut vaults, word));
    assert!(first.failed.is_empty() && first.skipped.is_empty());
    let copy = first.done[0].profile.clone();
    let copy_sudo = copy.advanced.sudo.as_ref().unwrap().credentials[0].id;
    let copy_login = credentials::login_password_kind(&copy);
    let first_secrets = (
        secret(copy.id, copy_login),
        secret(copy.id, CredentialKind::KeyPassphrase),
        secret(copy.id, CredentialKind::SudoPassword(copy_sudo)),
        secret(source.id, source_login),
    );

    let mut hosts = vec![source.clone()];
    let removed = merge(&mut hosts, &first);
    assert!(removed.is_empty());
    assert_eq!(hosts.len(), 2);
    assert_eq!(copy.alias, "web-copy");
    assert_ne!(copy.id, source.id);
    assert_ne!(copy_sudo, sudo);
    assert_eq!(
        first_secrets,
        (
            Some("login-secret".to_owned()),
            Some("key-secret".to_owned()),
            Some("root-secret".to_owned()),
            Some("login-secret".to_owned()),
        )
    );

    // Copying again sees `web-copy` (not `web`), so KeepBoth makes `web-copy-2`
    // and Overwrite updates `web-copy` without touching `source`.
    let second_req = TransferRequest::new(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::KeepBoth,
        &[source.id],
        &hosts,
    );
    assert_eq!(
        second_req.known_clashes(),
        [("web".to_owned(), Clash::SameName)]
    );
    let second = finished(run(&second_req, &mut vaults, word));
    let copy2 = second.done[0].profile.clone();
    assert_eq!(copy2.alias, "web-copy-2");
    assert_ne!(copy2.id, source.id);
    assert_ne!(copy2.id, copy.id);

    let overwrite_req = TransferRequest::new(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[source.id],
        &hosts,
    );
    let overwritten = finished(run(&overwrite_req, &mut vaults, word));
    assert!(overwritten.done[0].overwrote);
    assert_eq!(overwritten.done[0].profile.id, copy.id);
    assert_ne!(overwritten.done[0].profile.id, source.id);

    credentials::delete_host(&source).unwrap();
    credentials::delete_host(&copy).unwrap();
    credentials::delete_host(&copy2).unwrap();
    credentials::delete_host(&overwritten.done[0].profile).unwrap();
}

#[test]
fn copying_a_vault_host_into_the_same_vault_creates_a_new_item_without_self_clashing() {
    let _guard = credentials::test_lock();
    let source = vault_host("db", VaultProvider::Bitwarden);
    let source_key = ItemKey::of(&source).unwrap();
    let source_facts = Existing::local(&source).facts;
    let req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&source],
        &[],
    );
    assert!(req.known_clashes().is_empty());
    let mut vaults = FakeVaults {
        items: vec![(source_key, source_facts)],
        ..FakeVaults::default()
    };
    vaults.passwords.insert(source.id, "vault-secret");
    let result = finished(run(&req, &mut vaults, word));
    assert!(result.failed.is_empty() && result.skipped.is_empty());
    let copy = &result.done[0].profile;
    assert!(!result.done[0].overwrote);
    assert_eq!(copy.alias, "db-copy");
    assert_ne!(copy.id, source.id);
    assert!(copy.is_bitwarden_host());
    assert_eq!(
        vaults.saved,
        [(
            VaultProvider::Bitwarden,
            None,
            "db-copy".to_owned(),
            Some("vault-secret".to_owned()),
        )]
    );
    assert!(vaults.removed.is_empty());
}

#[test]
fn batch_copy_overwrite_never_overwrites_another_selected_original_or_collapses_same_endpoints() {
    let _guard = credentials::test_lock();
    let web = local_host("web");
    let mut web_copy = local_host("web-copy");
    web_copy.address = "10.2.2.2".to_owned();
    let req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&web, &web_copy],
        &[],
    );
    let mut vaults = FakeVaults::default();
    let result = finished(run(&req, &mut vaults, word));
    assert!(result.done.iter().all(|d| !d.overwrote));
    let mut hosts = vec![web.clone(), web_copy.clone()];
    merge(&mut hosts, &result);
    assert_eq!(hosts.len(), 4);
    assert!(hosts.iter().any(|h| h.id == web.id && h.alias == "web"));
    assert!(
        hosts
            .iter()
            .any(|h| h.id == web_copy.id && h.address == "10.2.2.2")
    );
    for d in &result.done {
        credentials::delete_host(&d.profile).unwrap();
    }

    // Two distinct sources targeting the same endpoint in one batch Move->Overwrite
    // must not collapse into a single destination and delete both originals.
    let a = local_host("a");
    let b = local_host("b");
    let move_req = request(
        TransferMode::Move,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&a, &b],
        &[],
    );
    let mut vaults = FakeVaults::default();
    let result = finished(run(&move_req, &mut vaults, word));
    assert_eq!(result.done.len(), 1);
    assert_eq!(result.skipped, [("b".to_owned(), Clash::SameHost)]);
}

#[test]
fn overwrite_preserves_password_only_when_identity_matches_and_respects_local_preservation() {
    let _guard = credentials::test_lock();
    let mut target_host = local_host("web-copy");
    target_host.address = "10.1.1.1".to_owned();
    let existing_other = Existing::local(&target_host);
    let source_b = local_host("web");
    // Identity changed (10.1.1.1 -> 10.0.0.5) and source has no password: must clear, never leak!
    for provider in [VaultProvider::Bitwarden, VaultProvider::OnePassword] {
        assert!(matches!(
            item_write(provider, &source_b, None, false, Some(&existing_other)).password,
            FieldEdit::Clear
        ));
    }

    // Local overwrite with matching identity and absent vault password preserves existing password.
    let local_target = local_host("db-local");
    let old_login = credentials::login_password_kind(&local_target);
    credentials::store(local_target.id, old_login, "preserved-secret").unwrap();
    let vault_source = vault_host("db", VaultProvider::Bitwarden);
    let req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&vault_source],
        std::slice::from_ref(&local_target),
    );
    let mut vaults = FakeVaults::default();
    let result = finished(run(&req, &mut vaults, word));
    let updated = &result.done[0].profile;
    let preserved = secret(updated.id, credentials::login_password_kind(updated));
    credentials::delete_host(&local_target).unwrap();
    credentials::delete_host(updated).unwrap();
    assert_eq!(preserved.as_deref(), Some("preserved-secret"));

    // Generated copy aliases always stay within MAX_ALIAS_BYTES.
    let long = local_host(&"a".repeat(crate::tool::MAX_ALIAS_BYTES));
    let generated = base_alias(TransferMode::Copy, &long);
    assert!(generated.len() <= crate::tool::MAX_ALIAS_BYTES);
    assert!(generated.ends_with("-copy"));
    let taken = HashSet::from([generated.to_ascii_lowercase()]);
    let numbered = free_alias(&generated, |name| taken.contains(name));
    assert!(numbered.len() <= crate::tool::MAX_ALIAS_BYTES);
    assert!(numbered.ends_with("-2"));
}

fn report(mode: TransferMode, done: Vec<(HostProfile, HostProfile)>) -> TransferReport {
    TransferReport {
        mode,
        target: HostGroup::OnePassword,
        done: done
            .into_iter()
            .map(|(source, profile)| Transferred {
                source,
                profile,
                overwrote: false,
                written: Vec::new(),
                source_secret_hash: None,
                preserved_target_login: None,
                target_stale_hashes: Vec::new(),
                pending_key_passphrase: None,
                stale: Vec::new(),
                applied_pre_write_floor: crate::storage::VaultSecurityFloor::default(),
                pending_floor_token: None,
                overwritten_base_revision: None,
                source_left: None,
            })
            .collect(),
        skipped: Vec::new(),
        failed: Vec::new(),
        deferred_removals: Vec::new(),
        snapshots: Vec::new(),
        confirmed_secret_digests: HashMap::new(),
        pinned_op_target: None,
        pinned_bw_target: None,
        committed: true,
    }
}

#[test]
fn a_move_replaces_the_originals_and_repoints_jump_hosts() {
    let jump = local_host("jump");
    let mut target = local_host("target");
    target.jump_host = Some(jump.id);
    let mut user = local_host("user");
    user.jump_host = Some(jump.id);
    let moved_jump = vault_host("jump", VaultProvider::OnePassword);
    let mut moved_target = vault_host("target", VaultProvider::OnePassword);
    moved_target.jump_host = Some(jump.id);
    let mut hosts = vec![jump.clone(), target.clone(), user.clone()];
    let removed = merge(
        &mut hosts,
        &report(
            TransferMode::Move,
            vec![
                (jump.clone(), moved_jump.clone()),
                (target.clone(), moved_target.clone()),
            ],
        ),
    );
    let removed: Vec<Uuid> = removed.iter().map(|host| host.id).collect();
    assert_eq!(removed, [jump.id, target.id]);
    let ids: Vec<Uuid> = hosts.iter().map(|host| host.id).collect();
    assert_eq!(ids, [user.id, moved_jump.id, moved_target.id]);
    assert!(
        hosts
            .iter()
            .filter(|host| host.id != moved_jump.id)
            .all(|host| host.jump_host == Some(moved_jump.id)),
        "every reference follows the moved jump host"
    );
}

#[test]
fn a_copy_keeps_the_originals_and_replaces_a_host_with_the_same_id() {
    let jump = local_host("jump");
    let mut target = local_host("target");
    target.jump_host = Some(jump.id);
    let mut copy = vault_host("jump-copy", VaultProvider::OnePassword);
    copy.advanced.require_call_approval = true;
    let early_mirror = HostProfile {
        id: copy.id,
        ..vault_host("jump-copy", VaultProvider::OnePassword)
    };
    let mut hosts = vec![jump.clone(), target.clone(), early_mirror];
    let removed = merge(
        &mut hosts,
        &report(TransferMode::Copy, vec![(jump.clone(), copy.clone())]),
    );
    assert!(removed.is_empty());
    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[1].jump_host, Some(jump.id));
    assert!(hosts[2].advanced.require_call_approval);
}

#[test]
fn a_local_host_copied_to_a_vault_carries_its_password_and_local_secrets() {
    let _guard = credentials::test_lock();
    let mut source = local_host("web");
    let sudo = Uuid::new_v4();
    source.advanced.sudo = Some(SudoSettings {
        enabled: true,
        credentials: vec![SudoCredential {
            id: sudo,
            username: "root".to_owned(),
        }],
    });
    let login = credentials::login_password_kind(&source);
    credentials::store(source.id, login, "login-secret").unwrap();
    credentials::store(source.id, CredentialKind::KeyPassphrase, "key-secret").unwrap();
    credentials::store(source.id, CredentialKind::SudoPassword(sudo), "root-secret").unwrap();
    let request = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&source],
        &[],
    );
    let mut vaults = FakeVaults::default();
    let mut result = finished(run(&request, &mut vaults, word));
    let done = &result.done[0];
    let copy = &done.profile;
    let copied_sudo = copy.advanced.sudo.as_ref().unwrap().credentials[0].clone();
    // Vault destinations stage KeyPassphrase until commit so mid-transfer
    // cancellation can never delete a concurrently synced mirror's passphrase.
    assert_eq!(
        done.pending_key_passphrase.as_deref().map(String::as_str),
        Some("key-secret")
    );
    assert_eq!(secret(copy.id, CredentialKind::KeyPassphrase), None);
    let en = Catalog::for_locale(Some("en"));
    write_pending_key_passphrases(&en, &result.done).unwrap();
    result.mark_committed();
    let done = &result.done[0];
    let copy = &done.profile;
    let checks = (
        secret(copy.id, CredentialKind::KeyPassphrase),
        secret(copy.id, CredentialKind::SudoPassword(copied_sudo.id)),
        secret(source.id, login),
        secret(source.id, CredentialKind::SudoPassword(sudo)),
    );
    credentials::delete_host(&source).unwrap();
    credentials::delete_host(copy).unwrap();

    assert_eq!(
        vaults.saved,
        [(
            VaultProvider::Bitwarden,
            None,
            "web-copy".to_owned(),
            Some("login-secret".to_owned())
        )]
    );
    assert!(result.failed.is_empty() && result.skipped.is_empty());
    assert!(vaults.removed.is_empty() && !done.overwrote);
    assert!(copy.is_bitwarden_host() && copy.login_password_id.is_none());
    assert_ne!(copy.id, source.id);
    assert_eq!((copy.address.as_str(), copy.port), ("10.0.0.5", 2222));
    assert_eq!(copy.host_fingerprint, source.host_fingerprint);
    assert_eq!(copied_sudo.username, "root");
    assert_ne!(copied_sudo.id, sudo, "the copy gets its own record");
    assert_eq!(
        checks,
        (
            Some("key-secret".to_owned()),
            Some("root-secret".to_owned()),
            Some("login-secret".to_owned()),
            Some("root-secret".to_owned())
        ),
        "the copy has the local secrets and the original keeps its own"
    );
    let kinds: Vec<CredentialKind> = done.written.iter().map(|(kind, _, _)| *kind).collect();
    assert_eq!(kinds, [CredentialKind::SudoPassword(copied_sudo.id)]);
    assert!(done.written.iter().all(|(_, before, _)| before.is_none()));
}

#[test]
fn a_vault_host_moved_to_local_stores_its_password_and_trashes_the_item() {
    let _guard = credentials::test_lock();
    let source = vault_host("db", VaultProvider::Bitwarden);
    let request = request(
        TransferMode::Move,
        HostGroup::Local,
        OnConflict::Skip,
        &[&source],
        &[],
    );
    let mut vaults = FakeVaults::default();
    vaults.passwords.insert(source.id, "vault-secret");
    let result = finished(run(&request, &mut vaults, word));
    let moved = result.done[0].profile.clone();
    let stored = secret(moved.id, credentials::login_password_kind(&moved));
    credentials::delete_host(&moved).unwrap();

    assert_eq!(stored.as_deref(), Some("vault-secret"));
    assert!(!moved.is_vault_host() && moved.login_password_id.is_some());
    assert_eq!(moved.alias, "db", "a move keeps the name");
    assert_ne!(moved.id, source.id);
    assert_eq!(vaults.removed, [source.id]);
    assert!(result.done[0].source_left.is_none());
    assert!(vaults.saved.is_empty());
}

#[test]
fn a_clash_is_skipped_by_default_and_nothing_is_written() {
    let _guard = credentials::test_lock();
    let source = local_host("web");
    let request = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&source],
        &[],
    );
    let mut vaults = FakeVaults {
        items: vec![item("web-prod", "same")],
        ..FakeVaults::default()
    };
    let result = finished(run(&request, &mut vaults, word));
    assert!(result.done.is_empty() && result.failed.is_empty());
    assert_eq!(result.skipped, [("web".to_owned(), Clash::SameHost)]);
    assert!(vaults.saved.is_empty());
}

#[test]
fn keep_both_takes_the_next_free_name_beside_a_same_named_item() {
    let _guard = credentials::test_lock();
    let source = local_host("web");
    let mut vaults = FakeVaults {
        // Unrelated servers, but the names a copy and a move would take.
        items: vec![item("web-copy", "10.1.1.1"), item("WEB", "10.2.2.2")],
        ..FakeVaults::default()
    };
    for (mode, wanted) in [
        (TransferMode::Copy, "web-copy-2"),
        (TransferMode::Move, "web-2"),
    ] {
        let request = request(
            mode,
            HostGroup::Bitwarden,
            OnConflict::KeepBoth,
            &[&source],
            &[],
        );
        let result = finished(run(&request, &mut vaults, word));
        assert_eq!(result.done[0].profile.alias, wanted, "{mode:?}");
        assert!(!result.done[0].overwrote);
    }
    assert!(vaults.saved.iter().all(|(_, over, _, _)| over.is_none()));
}

#[test]
fn overwriting_a_vault_item_with_local_no_password_clears_the_password() {
    let source = HostProfile::new("local".into());
    let existing = Existing::local(&source);
    let empty = Zeroizing::new(String::new());
    for provider in [VaultProvider::Bitwarden, VaultProvider::OnePassword] {
        assert!(matches!(
            item_write(provider, &source, Some(&empty), true, Some(&existing)).password,
            FieldEdit::Clear
        ));
        assert!(matches!(
            item_write(provider, &source, None, false, Some(&existing)).password,
            FieldEdit::Keep
        ));
    }

    // M3: Moving a vault host saved with NoPassword to Local materializes an
    // explicit empty Credential Manager record (even overwriting a same-identity
    // local host that previously had a password) and clears the vault flag.
    let _guard = credentials::test_lock();
    let mut local_target = local_host("m3-np-local");
    local_target.address = "10.23.3.1".into();
    let old_kind = credentials::login_password_kind(&local_target);
    credentials::store(local_target.id, old_kind, "old-secret").unwrap();
    let mut vault_np = vault_host("m3-np-vault", VaultProvider::Bitwarden);
    vault_np.address = "10.23.3.1".into();
    vault_np.advanced.allow_empty_vault_password = true;
    let req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&vault_np],
        std::slice::from_ref(&local_target),
    );
    let mut vaults = FakeVaults::default();
    let mut report = match run(&req, &mut vaults, |_, _| "err".into()) {
        Ok(report) => report,
        Err(_) => panic!("M3: vault NoPassword -> Local transfer must succeed"),
    };
    report.mark_committed();
    assert_eq!(report.done.len(), 1, "failed={:?}", report.failed);
    let done = &report.done[0].profile;
    assert!(!done.advanced.allow_empty_vault_password);
    let stored = credentials::load(done.id, credentials::login_password_kind(done))
        .unwrap()
        .expect("M3: vault NoPassword -> Local must materialize empty credential record");
    assert!(
        stored.is_empty(),
        "M3: empty vault password must not preserve old local password on overwrite"
    );
    // Reverse direction: Local explicit empty password -> Vault sets allow_empty_vault_password.
    let rev_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::KeepBoth,
        &[done],
        &[],
    );
    let mut rev_vaults = FakeVaults::default();
    let mut rev_report = match run(&rev_req, &mut rev_vaults, |_, _| "err".into()) {
        Ok(report) => report,
        Err(_) => panic!("M3: local NoPassword -> Vault transfer must succeed"),
    };
    rev_report.mark_committed();
    assert_eq!(rev_report.done.len(), 1, "failed={:?}", rev_report.failed);
    assert!(
        rev_report.done[0]
            .profile
            .advanced
            .allow_empty_vault_password,
        "M3: explicit empty local credential must establish vault empty-password permission"
    );
    let _ = credentials::delete_host(done);
    let _ = credentials::delete_host(&local_target);
}

#[test]
fn overwrite_writes_over_the_existing_item_and_retires_its_old_secrets() {
    let _guard = credentials::test_lock();
    let source = local_host("web");
    let (key, facts) = item("web-copy", "10.1.1.1");
    let mut mirror = vault_host("web-copy", VaultProvider::Bitwarden);
    mirror.id = key.id;
    mirror.vault.as_mut().unwrap().item_id = key.id;
    mirror.vault.as_mut().unwrap().revision_date = facts.revision.clone();
    let old_sudo = Uuid::new_v4();
    mirror.advanced.sudo = Some(SudoSettings {
        enabled: true,
        credentials: vec![SudoCredential {
            id: old_sudo,
            username: "admin".to_owned(),
        }],
    });
    credentials::store(key.id, CredentialKind::KeyPassphrase, "old-key").unwrap();
    credentials::store(key.id, CredentialKind::SudoPassword(old_sudo), "old-sudo").unwrap();
    let request = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&source],
        std::slice::from_ref(&mirror),
    );
    let mut vaults = FakeVaults {
        items: vec![(key.clone(), facts)],
        ..FakeVaults::default()
    };
    let result = finished(run(&request, &mut vaults, word));
    let done = &result.done[0];
    let stale = done.stale.clone();
    credentials::delete_host(&mirror).unwrap();

    assert!(done.overwrote);
    assert_eq!(done.profile.id, key.id, "the existing host keeps its id");
    assert_eq!(done.profile.alias, "web-copy");
    assert_eq!(
        done.profile.address, "10.0.0.5",
        "it takes the copied server"
    );
    assert_eq!(
        vaults.saved,
        [(
            VaultProvider::Bitwarden,
            Some(key.id),
            "web-copy".to_owned(),
            None
        )]
    );
    assert_eq!(
        vaults.revisions,
        ["r1"],
        "an item changed meanwhile is refused"
    );
    assert_eq!(
        stale,
        [
            CredentialKind::KeyPassphrase,
            CredentialKind::SudoPassword(old_sudo)
        ],
        "records the new settings do not use go once the store is saved"
    );
    let mut hosts = vec![source.clone(), mirror.clone()];
    merge(&mut hosts, &result);
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[1].address, "10.0.0.5");
}

#[test]
fn a_move_over_a_local_host_takes_its_id_and_the_moved_name() {
    let _guard = credentials::test_lock();
    let source = vault_host("db", VaultProvider::OnePassword);
    let mut local = local_host("db-old");
    let old_login = credentials::login_password_kind(&local);
    credentials::store(local.id, old_login, "old-login").unwrap();
    local.jump_host = None;
    let mut user = local_host("user");
    user.address = "10.7.7.7".to_owned();
    user.jump_host = Some(source.id);
    let request = request(
        TransferMode::Move,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&source],
        &[local.clone(), user.clone()],
    );
    let mut vaults = FakeVaults::default();
    vaults.passwords.insert(source.id, "new-login");
    let result = finished(run(&request, &mut vaults, word));
    let done = &result.done[0];
    let new_login = secret(
        done.profile.id,
        credentials::login_password_kind(&done.profile),
    );
    let mut hosts = vec![source.clone(), local.clone(), user.clone()];
    let removed = merge(&mut hosts, &result);
    credentials::delete_host(&done.profile).unwrap();
    credentials::delete_host(&local).unwrap();

    assert_eq!(done.profile.id, local.id);
    assert_eq!(done.profile.alias, "db");
    assert_eq!(new_login.as_deref(), Some("new-login"));
    assert!(done.stale.contains(&old_login));
    assert_eq!(vaults.removed, [source.id]);
    assert_eq!(removed.len(), 1);
    let aliases: Vec<&str> = hosts.iter().map(|host| host.alias.as_str()).collect();
    assert_eq!(aliases, ["db", "user"]);
    assert_eq!(hosts[1].jump_host, Some(local.id));
}

#[test]
fn an_item_that_cannot_be_removed_is_reported_and_the_copy_stays() {
    let _guard = credentials::test_lock();
    let source = vault_host("db", VaultProvider::OnePassword);
    let request = request(
        TransferMode::Move,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&source],
        &[],
    );
    let mut vaults = FakeVaults {
        refuse_removal: true,
        ..FakeVaults::default()
    };
    let result = finished(run(&request, &mut vaults, word));
    assert_eq!(result.done.len(), 1);
    assert_eq!(result.done[0].source_left.as_deref(), Some("refused"));
    assert_eq!(
        vaults.saved[0].3, None,
        "an item without a password stays without one"
    );
    let mut hosts = vec![source.clone()];
    merge(&mut hosts, &result);
    assert_eq!(
        hosts.len(),
        1,
        "the original mirror goes so names stay unique"
    );
    assert!(hosts[0].is_bitwarden_host());
}

#[test]
fn a_lock_before_any_write_fails_the_job_and_a_later_one_stops_the_rest() {
    let _guard = credentials::test_lock();
    let hosts = [
        vault_host("a", VaultProvider::Bitwarden),
        vault_host("b", VaultProvider::Bitwarden),
        vault_host("c", VaultProvider::Bitwarden),
    ];
    let request = request(
        TransferMode::Copy,
        HostGroup::OnePassword,
        OnConflict::KeepBoth,
        &[&hosts[0], &hosts[1], &hosts[2]],
        &[],
    );

    let mut locked = FakeVaults {
        locked_after: Some(0),
        ..FakeVaults::default()
    };
    assert!(failed(run(&request, &mut locked, word)).is_locked());
    assert!(locked.saved.is_empty());

    // The listing, then a read and a save for `a`, then `b`'s read locks.
    let mut later = FakeVaults {
        locked_after: Some(3),
        ..FakeVaults::default()
    };
    let result = finished(run(&request, &mut later, word));
    assert_eq!(result.done.len(), 1);
    assert_eq!(
        result.failed,
        [
            ("b".to_owned(), "locked".to_owned()),
            ("c".to_owned(), "locked".to_owned())
        ]
    );
}

#[test]
fn a_batch_removal_retries_after_an_early_lock_and_reports_each_failure() {
    let catalog = Catalog::for_locale(Some("en"));
    let hosts = [
        vault_host("a", VaultProvider::Bitwarden),
        vault_host("b", VaultProvider::OnePassword),
    ];
    let mut locked = FakeVaults {
        locked_after: Some(0),
        ..FakeVaults::default()
    };
    assert!(failed(remove_items(&hosts, &mut locked, None, &catalog, word)).is_locked());

    let mut refusing = FakeVaults {
        refuse_removal: true,
        ..FakeVaults::default()
    };
    let report = finished(remove_items(&hosts, &mut refusing, None, &catalog, word));
    assert!(report.removed.is_empty());
    assert_eq!(report.failed.len(), 2);

    let mut fine = FakeVaults::default();
    let tracked = std::sync::Arc::new(std::sync::Mutex::new(RemovalProgress::default()));
    let report = finished(remove_items(
        &hosts,
        &mut fine,
        Some(&tracked),
        &catalog,
        word,
    ));
    let removed_ids: Vec<Uuid> = report.removed.iter().map(|item| item.host.id).collect();
    let tracked_ids: Vec<Uuid> = tracked
        .lock()
        .unwrap()
        .removed
        .iter()
        .map(|item| item.host.id)
        .collect();
    assert_eq!(removed_ids, [hosts[0].id, hosts[1].id]);
    assert_eq!(tracked_ids, [hosts[0].id, hosts[1].id]);

    // A lock after partial batch deletion returns Err(Locked)
    // when progress tracking is provided, so already-removed items are
    // recorded and the unlock retry resumes from the remaining items.
    let mut partial_lock = FakeVaults {
        locked_after: Some(1),
        ..FakeVaults::default()
    };
    let partial_progress = std::sync::Arc::new(std::sync::Mutex::new(RemovalProgress::default()));
    assert!(
        failed(remove_items(
            &hosts,
            &mut partial_lock,
            Some(&partial_progress),
            &catalog,
            word
        ))
        .is_locked()
    );
    assert_eq!(
        partial_progress
            .lock()
            .unwrap()
            .removed
            .iter()
            .map(|item| item.host.id)
            .collect::<Vec<_>>(),
        [hosts[0].id]
    );

    // Leaves-first batch deletion refuses to
    // delete jump host J when dependent T fails to delete, including when
    // T jumps through an intermediate local host L -> J.
    let jump = vault_host("jump-j", VaultProvider::Bitwarden);
    let mut local_mid = local_host("local-l");
    local_mid.jump_host = Some(jump.id);
    let mut leaf = vault_host("leaf-t", VaultProvider::Bitwarden);
    leaf.jump_host = Some(local_mid.id);
    let jump_map = HashMap::from([(leaf.id, local_mid.id), (local_mid.id, jump.id)]);
    struct FailLeafVaults(Uuid);
    impl Vaults for FailLeafVaults {
        fn read_password(
            &mut self,
            _host: &HostProfile,
        ) -> JobResult<super::super::vaults::ReadTransferSecret> {
            unreachable!()
        }
        fn list(&mut self, _provider: VaultProvider) -> JobResult<Vec<(ItemKey, HostFacts)>> {
            unreachable!()
        }
        fn save(&mut self, _write: HostWrite) -> JobResult<(ItemKey, HostFacts)> {
            unreachable!()
        }
        fn remove(&mut self, host: &HostProfile) -> JobResult<()> {
            if host.id == self.0 {
                Err(JobError::Conflict)
            } else {
                Ok(())
            }
        }
    }
    let mut chain_vaults = FailLeafVaults(leaf.id);
    let chain_report = finished(remove_items_with_chain_guard(
        &[leaf.clone(), jump.clone()],
        &mut chain_vaults,
        None,
        &catalog,
        ChainGuard {
            reason: "chain in use",
            jump_map: &jump_map,
            check_live_store: false,
            confirmed_secret_digests: None,
        },
        word,
    ));
    assert!(chain_report.removed.is_empty());
    assert_eq!(chain_report.failed.len(), 2);
    assert_eq!(chain_report.failed[1].0, "jump-j");
    assert_eq!(chain_report.failed[1].1, "chain in use");
}

fn window(app: &mut HostsApp, context: &egui::Context, size: [f32; 2]) -> egui::FullOutput {
    let mut output = None;
    for frame in 0..4 {
        output = Some(context.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(size[0], size[1]),
                )),
                time: Some(f64::from(frame) * 0.1),
                ..Default::default()
            },
            |ui| app.render(ui),
        ));
    }
    output.unwrap()
}

#[test]
fn without_a_password_manager_move_has_no_target_but_local_copy_opens() {
    let context = egui::Context::default();
    let host = local_host("web");
    let mut app = super::super::tests::metadata_test_app(&context, "en", host.clone());
    app.open_transfer(vec![host.id], TransferMode::Move, None);
    assert!(app.transfer_prompt.is_none());
    assert_eq!(app.status.kind, StatusKind::Warning);
    assert_eq!(app.status.text, app.catalog.text("transfer_no_target"));

    app.open_transfer(vec![host.id], TransferMode::Copy, None);
    let prompt = app.transfer_prompt.as_ref().unwrap();
    assert_eq!(prompt.mode, TransferMode::Copy);
    assert_eq!(prompt.target, HostGroup::Local);
}

#[test]
fn the_transfer_dialog_offers_stores_policies_and_known_clashes_in_every_locale() {
    for locale in ["en", "ja", "zh-CN", "zh-TW"] {
        let context = egui::Context::default();
        super::super::theme::configure_fonts(&context, locale);
        super::super::theme::apply_style(&context);
        let host = local_host("web");
        let mut app = super::super::tests::metadata_test_app(&context, locale, host.clone());
        app.store
            .hosts
            .push(vault_host("web-prod", VaultProvider::Bitwarden));
        app.store.bitwarden.cli_path = Some(std::path::PathBuf::from("C:/bw/bw.exe"));
        app.store.bitwarden.profile = Some(crate::model::BitwardenProfile::default());
        app.store.onepassword.cli_path = Some(std::path::PathBuf::from("C:/op/op.exe"));
        app.store.onepassword.account = Some(crate::model::OnePasswordAccount::default());
        app.open_transfer(vec![host.id], TransferMode::Move, None);
        let prompt = app.transfer_prompt.as_ref().unwrap();
        assert_eq!(
            prompt.target,
            HostGroup::Bitwarden,
            "{locale}: first other store"
        );
        assert_eq!(
            prompt.on_conflict,
            OnConflict::Skip,
            "{locale}: safe default"
        );
        let size = [820.0, 620.0];
        let output = window(&mut app, &context, size);
        let texts = super::super::tests::painted_texts(&output.shapes);
        let catalog = app.catalog.clone();
        let target = catalog.text("group_bitwarden");
        let clashes = catalog.format(
            "transfer_clashes",
            &[
                ("target", target),
                (
                    "names",
                    &format!("web ({})", catalog.text("transfer_clash_host")),
                ),
            ],
        );
        let conflict = catalog.format("transfer_conflict", &[("target", target)]);
        let mut wanted: Vec<&str> = [
            "transfer_title",
            "group_local",
            "group_onepassword",
            "transfer_copy",
            "transfer_move_hint",
            "transfer_on_skip",
            "transfer_on_overwrite",
            "transfer_on_keep",
            "transfer_start_move",
            "cancel",
        ]
        .into_iter()
        .map(|key| catalog.text(key))
        .collect();
        wanted.extend([clashes.as_str(), conflict.as_str()]);
        for text in wanted {
            let (_, rect, _) = texts
                .iter()
                .find(|(painted, _, _)| painted.contains(text))
                .unwrap_or_else(|| panic!("{locale}: missing {text:?}"));
            assert!(
                rect.bottom() <= size[1],
                "{locale}: {text:?} is below the window"
            );
        }
        for (text, rect, clip) in &texts {
            if rect.intersect(*clip).is_negative() {
                continue;
            }
            assert!(
                rect.right() <= clip.right() + 1.0,
                "{locale}: text {text:?} is cut horizontally"
            );
        }
        assert!(app.transfer_prompt.is_some(), "the dialog stays open");
    }
}

#[test]
fn round2_transfer_guards_empty_vault_pw_stale_rev_graph_cycle_drop_rollback_and_deferred_status() {
    let _guard = credentials::test_lock();

    // H1: empty-string Bitwarden password overwriting a different endpoint clears destination password.
    let mut bw_src = vault_host("web", VaultProvider::Bitwarden);
    bw_src.address = "10.9.9.9".to_owned();
    let (key, facts) = item("web-copy", "10.1.1.1");
    let mut bw_dst = vault_host("web-copy", VaultProvider::Bitwarden);
    bw_dst.id = key.id;
    bw_dst.address = "10.1.1.1".to_owned();
    bw_dst.vault.as_mut().unwrap().item_id = key.id;
    bw_dst.vault.as_mut().unwrap().revision_date = facts.revision.clone();
    let req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&bw_src],
        std::slice::from_ref(&bw_dst),
    );
    let mut vaults = FakeVaults {
        items: vec![(key.clone(), facts.clone())],
        ..FakeVaults::default()
    };
    vaults.passwords.insert(bw_src.id, "");
    let mut res = finished(run(&req, &mut vaults, word));
    res.mark_committed();
    assert_eq!(vaults.saved_edits, ["clear"]);

    // H4: destination whose vault revision changed between confirmation and run is refused.
    let mut stale_facts = facts.clone();
    stale_facts.revision = "r2".to_owned();
    let mut stale_vaults = FakeVaults {
        items: vec![(key.clone(), stale_facts)],
        ..FakeVaults::default()
    };
    let stale_res = finished(run(&req, &mut stale_vaults, word));
    assert!(stale_res.done.is_empty());
    assert_eq!(stale_res.failed.len(), 1);
    assert!(stale_vaults.saved.is_empty());

    // H8: same-store Copy Overwrite targeting its own jump host is rejected pre-write.
    let jump = local_host("web-copy");
    let mut web = local_host("web");
    web.address = "10.2.2.2".to_owned();
    web.jump_host = Some(jump.id);
    let cycle_req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&web],
        std::slice::from_ref(&jump),
    );
    let mut vaults = FakeVaults::default();
    let cycle_res = finished(run(&cycle_req, &mut vaults, word));
    assert!(cycle_res.done.is_empty());
    assert_eq!(cycle_res.failed.len(), 1);

    // H6: dropping an uncommitted TransferReport automatically restores overwritten preimages.
    let target = local_host("rollback-target-copy");
    let target_login = credentials::login_password_kind(&target);
    credentials::store(target.id, target_login, "original-secret").unwrap();
    let src = local_host("rollback-target");
    let src_login = credentials::login_password_kind(&src);
    credentials::store(src.id, src_login, "replacement-secret").unwrap();
    let rb_req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&src],
        std::slice::from_ref(&target),
    );
    let mut vaults = FakeVaults::default();
    {
        let rb_res = finished(run(&rb_req, &mut vaults, word));
        assert_eq!(rb_res.done.len(), 1);
        // Drop rb_res without mark_committed() -> restores preimages!
    }
    assert_eq!(
        secret(target.id, target_login).as_deref(),
        Some("original-secret")
    );
    credentials::delete_host(&src).unwrap();
    credentials::delete_host(&target).unwrap();

    // L1: disabled vault mirror alias reserves the name so Local copy does not collide.
    let local_src = local_host("srv");
    let disabled_mirror = vault_host("srv-copy", VaultProvider::Bitwarden);
    let full_store = vec![local_src.clone(), disabled_mirror];
    let served = vec![local_src.clone()];
    let l1_req = TransferRequest::new_with_store(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Skip,
        &[local_src.id],
        &served,
        &full_store,
    );
    let mut vaults = FakeVaults::default();
    let mut l1_res = finished(run(&l1_req, &mut vaults, word));
    l1_res.mark_committed();
    assert_eq!(l1_res.done[0].profile.alias, "srv-copy-2");
    credentials::delete_host(&l1_res.done[0].profile).unwrap();

    // L4: HostProfile::validation_issue rejects >256-byte aliases as AliasInvalid (not empty).
    let overlong = local_host(&"x".repeat(crate::model::MAX_ALIAS_BYTES + 1));
    assert_eq!(
        overlong.validation_issue(),
        Some(crate::model::ValidationIssue::AliasInvalid)
    );

    // H7 & L2: deferred move preserves originals until cleanup and reports transfer status.
    let deferred_src = vault_host("deferred-db", VaultProvider::Bitwarden);
    let mut def_req = request(
        TransferMode::Move,
        HostGroup::Local,
        OnConflict::Skip,
        &[&deferred_src],
        &[],
    );
    def_req.defer_source_removal = true;
    let mut vaults = FakeVaults::default();
    vaults.passwords.insert(deferred_src.id, "pw");
    let mut def_res = finished(run(&def_req, &mut vaults, word));
    def_res.mark_committed();
    assert!(vaults.removed.is_empty());
    assert_eq!(def_res.deferred_removals.len(), 1);
    credentials::delete_host(&def_res.done[0].profile).unwrap();

    let context = egui::Context::default();
    let mut app = super::super::tests::metadata_test_app(&context, "en", local_host("seed"));
    let summary = MoveCleanupSummary {
        target: HostGroup::Local,
        done_count: 1,
        overwritten: 0,
        skipped: 0,
        failed: Vec::new(),
        sources: vec![deferred_src.clone()],
        source_groups: HashMap::from([(deferred_src.alias.clone(), HostGroup::of(&deferred_src))]),
        adopted: Vec::new(),
        orphans: Vec::new(),
        overwrite_notice: None,
        cred_cleanup_failed: Vec::new(),
    };
    app.finish_move_removals(
        RemovalReport {
            removed: vec![DeletedVaultItem {
                host: deferred_src.clone(),
                secret_hash: None,
            }],
            adopted: Vec::new(),
            failed: Vec::new(),
        },
        summary.clone(),
    );
    assert_eq!(app.status.kind, StatusKind::Success);
    assert!(app.status.text.contains("Moved"));
    app.finish_move_removals(
        RemovalReport {
            removed: Vec::new(),
            adopted: Vec::new(),
            failed: vec![("deferred-db".into(), "conflict".into())],
        },
        summary,
    );
    assert_eq!(app.status.kind, StatusKind::Warning);
    assert!(
        app.status
            .text
            .contains("original item could not be removed")
    );

    // #21: when both transfer failure and deferred removal failure occur, BOTH are reported.
    let both_summary = MoveCleanupSummary {
        target: HostGroup::Local,
        done_count: 1,
        overwritten: 0,
        skipped: 0,
        failed: vec![("host-b".into(), "boom".into())],
        sources: vec![deferred_src.clone()],
        source_groups: HashMap::from([(deferred_src.alias.clone(), HostGroup::of(&deferred_src))]),
        adopted: Vec::new(),
        orphans: Vec::new(),
        overwrite_notice: None,
        cred_cleanup_failed: Vec::new(),
    };
    app.finish_move_removals(
        RemovalReport {
            removed: Vec::new(),
            adopted: Vec::new(),
            failed: vec![("deferred-db".into(), "conflict".into())],
        },
        both_summary,
    );
    assert_eq!(app.status.kind, StatusKind::Error);
    assert!(app.status.text.contains("host-b"));
    assert!(app.status.text.contains("deferred-db"));

    // Retained Move sources preserve original providers across
    // unlock retries and format ALL retained sources (not just the first).
    let multi_summary = MoveCleanupSummary {
        target: HostGroup::Local,
        done_count: 2,
        overwritten: 0,
        skipped: 0,
        failed: Vec::new(),
        sources: vec![deferred_src.clone()],
        source_groups: HashMap::from([
            ("op-adopted".into(), HostGroup::OnePassword),
            (deferred_src.alias.clone(), HostGroup::Bitwarden),
        ]),
        adopted: vec!["op-adopted".into()],
        orphans: Vec::new(),
        overwrite_notice: None,
        cred_cleanup_failed: Vec::new(),
    };
    app.finish_move_removals(
        RemovalReport {
            removed: Vec::new(),
            adopted: Vec::new(),
            failed: vec![(deferred_src.alias.clone(), "conflict".into())],
        },
        multi_summary,
    );
    assert_eq!(app.status.kind, StatusKind::Warning);
    assert!(app.status.text.contains("op-adopted"));
    assert!(app.status.text.contains("1Password"));
    assert!(app.status.text.contains(&deferred_src.alias));
    assert!(app.status.text.contains("Bitwarden"));

    // Overwrite stages KeyPassphrase without touching the fixed slot
    // before commit, so even if another editor concurrently saves the exact same
    // passphrase with a new private-key path, dropping the uncommitted report never
    // reverts the slot back to the pre-transfer value.
    let mut cas_target = local_host("cas-copy");
    cas_target.ssh_auth = SshAuth::PrivateKey;
    cas_target.private_key_path = "C:/keys/old".into();
    credentials::store(cas_target.id, CredentialKind::KeyPassphrase, "old-pass").unwrap();
    let mut cas_src = local_host("cas");
    cas_src.ssh_auth = SshAuth::PrivateKey;
    cas_src.private_key_path = "C:/keys/src".into();
    credentials::store(cas_src.id, CredentialKind::KeyPassphrase, "src-pass").unwrap();
    let cas_req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&cas_src],
        std::slice::from_ref(&cas_target),
    );
    let mut vaults = FakeVaults::default();
    {
        let uncommitted = finished(run(&cas_req, &mut vaults, word));
        assert_eq!(
            uncommitted.done[0]
                .pending_key_passphrase
                .as_deref()
                .map(String::as_str),
            Some("src-pass")
        );
        // Destination fixed slot is untouched before commit.
        assert_eq!(
            secret(cas_target.id, CredentialKind::KeyPassphrase).as_deref(),
            Some("old-pass")
        );
        // Another editor saves a new key path using the exact same passphrase "src-pass".
        credentials::store(cas_target.id, CredentialKind::KeyPassphrase, "src-pass").unwrap();
        // Dropping uncommitted report must NOT revert it to "old-pass".
    }
    assert_eq!(
        secret(cas_target.id, CredentialKind::KeyPassphrase).as_deref(),
        Some("src-pass")
    );
    credentials::delete_host(&cas_src).unwrap();
    credentials::delete_host(&cas_target).unwrap();

    // #3: deleting confirmed name-clash item A must not redirect overwrite onto item B.
    let src_w = local_host("web");
    let (key_a, facts_a) = item("web-copy", "10.1.1.1");
    let (key_b, facts_b) = item("other-name", "same");
    let mut mirror_a = vault_host("web-copy", VaultProvider::Bitwarden);
    mirror_a.id = key_a.id;
    mirror_a.address = "10.1.1.1".into();
    mirror_a.vault.as_mut().unwrap().item_id = key_a.id;
    mirror_a.vault.as_mut().unwrap().revision_date = facts_a.revision.clone();
    let mut mirror_b = vault_host("other-name", VaultProvider::Bitwarden);
    mirror_b.id = key_b.id;
    mirror_b.vault.as_mut().unwrap().item_id = key_b.id;
    mirror_b.vault.as_mut().unwrap().revision_date = facts_b.revision.clone();
    let redirect_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&src_w],
        &[mirror_a, mirror_b],
    );
    // Item A removed externally; only B remains in the vault.
    let mut vaults = FakeVaults {
        items: vec![(key_b, facts_b)],
        ..FakeVaults::default()
    };
    let redirect_res = finished(run(&redirect_req, &mut vaults, word));
    assert!(redirect_res.done.is_empty());
    assert_eq!(redirect_res.failed.len(), 1);
    assert!(vaults.saved.is_empty());

    // #4: predictable alias collision with an unmirrored vault item fails BEFORE vault write.
    let local_web = local_host("web");
    let mut local_dup = local_host("web-copy");
    local_dup.address = "10.8.8.8".into();
    let (unmirrored_key, unmirrored_facts) = item("web-copy", "10.9.9.9");
    let dup_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&local_web],
        std::slice::from_ref(&local_dup),
    );
    let mut vaults = FakeVaults {
        items: vec![(unmirrored_key, unmirrored_facts)],
        ..FakeVaults::default()
    };
    let dup_res = finished(run(&dup_req, &mut vaults, word));
    assert!(dup_res.done.is_empty());
    assert_eq!(dup_res.failed.len(), 1);
    assert!(vaults.saved.is_empty());

    // #15: moving [jump, target] and [target, jump] together both succeed cleanly.
    for jump_first in [true, false] {
        let mut jump = local_host("jump");
        jump.address = "10.1.0.1".into();
        let mut target = local_host("target");
        target.address = "10.1.0.2".into();
        target.jump_host = Some(jump.id);
        let ordered = if jump_first {
            vec![&jump, &target]
        } else {
            vec![&target, &jump]
        };
        let batch_move = request(
            TransferMode::Move,
            HostGroup::Bitwarden,
            OnConflict::Skip,
            &ordered,
            &[],
        );
        let mut vaults = FakeVaults::default();
        let mut res = finished(run(&batch_move, &mut vaults, word));
        res.mark_committed();
        assert_eq!(
            res.done.len(),
            2,
            "jump_first={jump_first}: {:?}",
            res.failed
        );
        assert!(res.failed.is_empty());
    }

    // #20: 1Password conflict uses op_conflict wording, never Bitwarden.
    let en = crate::i18n::Catalog::for_locale(Some("en"));
    let op_msg = super::super::bitwarden::word_for(
        &en,
        &JobError::Conflict,
        Some(VaultProvider::OnePassword),
    );
    assert!(op_msg.contains("1Password") && !op_msg.contains("Bitwarden"));
}

#[test]
fn round4_transfer_guards_concurrent_target_secret_new_mirror_depth8_order_and_source_conflict() {
    let _guard = credentials::test_lock();

    // H2: concurrent destination login password edit during preserved-password overwrite
    // is caught at commit time before deleting the newly edited credential as stale.
    let local_target = local_host("h2-target");
    let old_login = credentials::login_password_kind(&local_target);
    credentials::store(local_target.id, old_login, "old-dest-pw").unwrap();
    let vault_source = vault_host("h2-src", VaultProvider::Bitwarden);
    let h2_req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&vault_source],
        std::slice::from_ref(&local_target),
    );
    let mut vaults = FakeVaults::default();
    let h2_report = finished(run(&h2_req, &mut vaults, word));
    assert!(
        validate_transfer_commit(&[vault_source.clone(), local_target.clone()], &h2_report).is_ok()
    );
    // Another editor updates destination password without changing hosts.json fields.
    credentials::store(local_target.id, old_login, "concurrent-dest-pw").unwrap();
    assert!(
        validate_transfer_commit(&[vault_source.clone(), local_target.clone()], &h2_report)
            .is_err()
    );
    drop(h2_report);
    assert_eq!(
        secret(local_target.id, old_login).as_deref(),
        Some("concurrent-dest-pw")
    );
    credentials::delete_host(&local_target).unwrap();

    // H4: a newly created vault host that was concurrently synchronized with
    // codex_hidden=true is rejected at commit instead of silently losing its settings.
    let src = local_host("h4-web");
    let h4_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&src],
        &[],
    );
    let mut vaults = FakeVaults::default();
    let mut h4_report = finished(run(&h4_req, &mut vaults, word));
    let mut concurrent_mirror = h4_report.done[0].profile.clone();
    concurrent_mirror.advanced.codex_hidden = true;
    assert!(validate_transfer_commit(&[src.clone(), concurrent_mirror], &h4_report).is_err());
    h4_report.mark_committed();

    // M2: moving [T, J] vs [J, T] with Overwrite at the SSH depth-8 limit succeeds in BOTH orders.
    for target_first in [true, false] {
        let mut j = local_host("src-j");
        j.address = "10.20.0.1".into();
        let mut t = local_host("src-t");
        t.address = "10.20.0.2".into();
        t.jump_host = Some(j.id);

        let mut dt = vault_host("dst-dt", VaultProvider::Bitwarden);
        dt.address = "10.20.0.2".into();
        let mut dj = vault_host("dst-dj", VaultProvider::Bitwarden);
        dj.address = "10.20.0.1".into();
        dj.jump_host = Some(dt.id);

        let mut chain = vec![dt.clone(), dj.clone()];
        let mut prev = dj.id;
        for idx in 1..=6 {
            let mut hop = vault_host(&format!("dst-c{idx}"), VaultProvider::Bitwarden);
            hop.address = format!("10.20.1.{idx}");
            hop.jump_host = Some(prev);
            prev = hop.id;
            chain.push(hop);
        }
        let mut vaults = FakeVaults {
            items: chain
                .iter()
                .map(|h| (ItemKey::of(h).unwrap(), Existing::local(h).facts))
                .collect(),
            ..FakeVaults::default()
        };
        let ordered = if target_first {
            vec![&t, &j]
        } else {
            vec![&j, &t]
        };
        let m2_req = request(
            TransferMode::Move,
            HostGroup::Bitwarden,
            OnConflict::Overwrite,
            &ordered,
            &chain,
        );
        let mut m2_res = finished(run(&m2_req, &mut vaults, word));
        m2_res.mark_committed();
        assert_eq!(
            m2_res.done.len(),
            2,
            "target_first={target_first}: {:?}",
            m2_res.failed
        );
        assert!(m2_res.failed.is_empty());
    }

    // M7: an unrelated >256-byte vault mirror does not block duplicating a valid local host.
    let valid_local = local_host("m7-ok");
    let mut oversized_mirror = vault_host(
        &"z".repeat(crate::model::MAX_ALIAS_BYTES + 1),
        VaultProvider::Bitwarden,
    );
    oversized_mirror.address = "10.30.0.1".into();
    let all_hosts = vec![valid_local.clone(), oversized_mirror];
    let served = vec![valid_local.clone()];
    let m7_req = TransferRequest::new_with_store(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Skip,
        &[valid_local.id],
        &served,
        &all_hosts,
    );
    let mut vaults = FakeVaults::default();
    let mut m7_res = finished(run(&m7_req, &mut vaults, word));
    m7_res.mark_committed();
    assert_eq!(m7_res.done.len(), 1);
    assert!(m7_res.failed.is_empty());
    credentials::delete_host(&m7_res.done[0].profile).unwrap();

    // L1: Bitwarden source conflict while copying Bitwarden -> 1Password is attributed
    // to Bitwarden, never 1Password.
    struct ConflictSourceVaults;
    impl Vaults for ConflictSourceVaults {
        fn read_password(
            &mut self,
            _host: &HostProfile,
        ) -> JobResult<super::super::vaults::ReadTransferSecret> {
            Err(JobError::Conflict)
        }
        fn list(&mut self, _provider: VaultProvider) -> JobResult<Vec<(ItemKey, HostFacts)>> {
            Ok(Vec::new())
        }
        fn save(&mut self, _write: HostWrite) -> JobResult<(ItemKey, HostFacts)> {
            unreachable!()
        }
        fn remove(&mut self, _host: &HostProfile) -> JobResult<()> {
            unreachable!()
        }
    }
    let bw_src = vault_host("l1-bw", VaultProvider::Bitwarden);
    let l1_req = request(
        TransferMode::Copy,
        HostGroup::OnePassword,
        OnConflict::Skip,
        &[&bw_src],
        &[],
    );
    let mut conflict_vaults = ConflictSourceVaults;
    let l1_res = finished(run(&l1_req, &mut conflict_vaults, word));
    assert_eq!(
        l1_res.failed,
        [("l1-bw".to_owned(), "bw-conflict".to_owned())]
    );

    // Overwriting an unmirrored remote item that is concurrently synced
    // with codex_hidden=true before commit is rejected by validate_transfer_commit.
    let src_h2 = local_host("r5-web");
    let (unmirrored_key, unmirrored_facts) = item("r5-web-copy", "10.99.0.1");
    let r5_h2_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&src_h2],
        &[],
    );
    let mut vaults = FakeVaults {
        items: vec![(unmirrored_key, unmirrored_facts)],
        ..FakeVaults::default()
    };
    let mut r5_h2_report = finished(run(&r5_h2_req, &mut vaults, word));
    assert!(r5_h2_report.done[0].overwrote);
    let mut synced_hidden = r5_h2_report.done[0].profile.clone();
    synced_hidden.advanced.codex_hidden = true;
    assert!(validate_transfer_commit(&[src_h2, synced_hidden], &r5_h2_report).is_err());
    r5_h2_report.mark_committed();

    // Copying or overwriting a hidden host records
    // both immediate mirror tightening and a VaultSecurityFloor for unmirrored items,
    // which `vault_hosts::reconcile` applies automatically on the next refresh.
    let mut hidden_src = local_host("r5-secret");
    hidden_src.advanced.codex_hidden = true;
    hidden_src.advanced.require_call_approval = true;
    let r5_h3_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&hidden_src],
        &[],
    );
    let mut vaults = FakeVaults::default();
    let mut r5_h3_report = finished(run(&r5_h3_req, &mut vaults, word));
    let writes = vec![TrackedVaultWrite {
        source_id: hidden_src.id,
        profile: r5_h3_report.done[0].profile.clone(),
        overwrote: false,
        deleted: false,
        pending_token: None,
    }];
    let mut default_mirror = r5_h3_report.done[0].profile.clone();
    default_mirror.advanced.codex_hidden = false;
    default_mirror.advanced.require_call_approval = false;
    let mut store = crate::storage::HostStore::default();
    store.hosts = vec![hidden_src.clone(), default_mirror];
    assert!(apply_vault_security_protection(&mut store, &writes));
    assert!(store.hosts[1].advanced.codex_hidden);
    assert!(store.hosts[1].advanced.require_call_approval);

    // Even if a transfer started with a visible source snapshot
    // and another window hid the source mid-flight, recovery derives the
    // live source's restrictions via `source_id`.
    let mut live_hidden_src = local_host("r8-h3-src");
    live_hidden_src.advanced.codex_hidden = true;
    let mut visible_copy = vault_host("r8-h3-dst", VaultProvider::Bitwarden);
    visible_copy.advanced.codex_hidden = false;
    let mut h3_store = crate::storage::HostStore::default();
    h3_store.hosts = vec![live_hidden_src.clone()];
    let h3_writes = vec![TrackedVaultWrite {
        source_id: live_hidden_src.id,
        profile: visible_copy.clone(),
        overwrote: false,
        deleted: false,
        pending_token: None,
    }];
    assert!(apply_vault_security_protection(&mut h3_store, &h3_writes));
    assert!(
        h3_store
            .vault_security_floors
            .get(&visible_copy.id)
            .is_some_and(|floor| floor.codex_hidden)
    );
    // `verify_fresh_before_start` also rejects a pending transfer if a source
    // was hidden in `hosts.json` while waiting for an unlock prompt.
    let mut stale_src = live_hidden_src.clone();
    stale_src.advanced.codex_hidden = false;
    let h3_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&stale_src],
        &[],
    );
    assert!(h3_req.verify_fresh_before_start(&h3_store).is_err());

    // An overwritten visible mirror tightened by this worker's
    // pre-write floor passes `validate_transfer_commit`, while any other
    // concurrent edit on that mirror is still rejected.
    let mut h1_src = local_host("r8-h1-src");
    h1_src.advanced.codex_hidden = true;
    let h1_dst = vault_host("r8-h1-src-copy", VaultProvider::Bitwarden);
    let h1_req = request(
        TransferMode::Copy,
        HostGroup::Bitwarden,
        OnConflict::Overwrite,
        &[&h1_src],
        std::slice::from_ref(&h1_dst),
    );
    let mut h1_vaults = FakeVaults {
        items: vec![(
            ItemKey::of(&h1_dst).unwrap(),
            Existing::local(&h1_dst).facts,
        )],
        ..FakeVaults::default()
    };
    let mut h1_report = finished(run(&h1_req, &mut h1_vaults, word));
    h1_report.done[0].applied_pre_write_floor = crate::storage::VaultSecurityFloor {
        codex_hidden: true,
        require_call_approval: false,
    };
    let mut pre_tightened_dst = h1_dst.clone();
    pre_tightened_dst.advanced.codex_hidden = true;
    assert!(
        validate_transfer_commit(&[h1_src.clone(), pre_tightened_dst.clone()], &h1_report).is_ok()
    );
    let mut concurrently_edited_dst = pre_tightened_dst;
    concurrently_edited_dst.description = "concurrent edit".to_owned();
    assert!(validate_transfer_commit(&[h1_src, concurrently_edited_dst], &h1_report).is_err());
    h1_report.mark_committed();

    // A PendingVaultSecurityFloor protects a newly discovered item
    // even when its server-assigned UUID was never recorded (e.g. malformed
    // `bw create` output or concurrent discovery before create returned).
    let mut h2_pending_store = crate::storage::HostStore::default();
    h2_pending_store.pending_vault_security_floors.push(
        crate::storage::PendingVaultSecurityFloor {
            token: Uuid::new_v4(),
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: None,
            provider: VaultProvider::Bitwarden,
            alias: "r8-h2-copy".to_owned(),
            protocol: crate::model::Protocol::Ssh,
            address: "10.77.0.1".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: true,
            },
        },
    );
    let (h2_key, mut h2_facts) = item("r8-h2-copy", "10.77.0.1");
    h2_facts.port = 22;
    h2_facts.username = "ops".to_owned();
    crate::vault_hosts::reconcile(
        &mut h2_pending_store,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: h2_key.clone(),
            name: h2_facts.alias.clone(),
            revision: h2_facts.revision.clone(),
            facts: Ok(h2_facts.clone()),
        }],
    );
    let h2_mirror = h2_pending_store
        .hosts
        .iter()
        .find(|h| h.id == h2_key.id)
        .unwrap();
    assert!(h2_mirror.advanced.codex_hidden);
    assert!(h2_mirror.advanced.require_call_approval);
    assert!(h2_pending_store.pending_vault_security_floors.is_empty());

    // Unhiding a mirror while keeping require_call_approval, then
    // removing and returning it across reconcile, must NOT resurrect codex_hidden.
    h2_pending_store.hosts[0].advanced.codex_hidden = false;
    h2_pending_store.vault_security_floors.remove(&h2_key.id);
    crate::vault_hosts::reconcile(&mut h2_pending_store, VaultProvider::Bitwarden, Vec::new());
    crate::vault_hosts::reconcile(
        &mut h2_pending_store,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: h2_key.clone(),
            name: h2_facts.alias.clone(),
            revision: h2_facts.revision.clone(),
            facts: Ok(h2_facts),
        }],
    );
    let m3_mirror = h2_pending_store
        .hosts
        .iter()
        .find(|h| h.id == h2_key.id)
        .unwrap();
    assert!(!m3_mirror.advanced.codex_hidden);
    assert!(m3_mirror.advanced.require_call_approval);

    // Pass 1 matches pending floors by exact alias first so another
    // newly discovered item sharing the same endpoint/username cannot steal it;
    // Pass 2 protects externally renamed items sharing that endpoint/username.
    let mut r9_h1_store = crate::storage::HostStore::default();
    r9_h1_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: Uuid::new_v4(),
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: None,
            provider: VaultProvider::Bitwarden,
            alias: "web-copy".to_owned(),
            protocol: Protocol::Ssh,
            address: "10.78.0.1".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    let (other_key, mut other_facts) = item("other", "10.78.0.1");
    other_facts.port = 22;
    other_facts.username = "ops".to_owned();
    let (named_key, mut named_facts) = item("web-copy", "10.78.0.1");
    named_facts.port = 22;
    named_facts.username = "ops".to_owned();
    // An earlier refresh discovering ONLY `other` with the same
    // endpoint/username must NOT consume `web-copy`'s pending floor, so a
    // subsequent refresh discovering `web-copy` still protects it.
    crate::vault_hosts::reconcile(
        &mut r9_h1_store,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: other_key.clone(),
            name: other_facts.alias.clone(),
            revision: other_facts.revision.clone(),
            facts: Ok(other_facts.clone()),
        }],
    );
    assert_eq!(r9_h1_store.pending_vault_security_floors.len(), 1);
    crate::vault_hosts::reconcile(
        &mut r9_h1_store,
        VaultProvider::Bitwarden,
        vec![
            crate::vault_hosts::Listed {
                key: other_key.clone(),
                name: other_facts.alias.clone(),
                revision: other_facts.revision.clone(),
                facts: Ok(other_facts),
            },
            crate::vault_hosts::Listed {
                key: named_key.clone(),
                name: named_facts.alias.clone(),
                revision: named_facts.revision.clone(),
                facts: Ok(named_facts),
            },
        ],
    );
    assert!(
        r9_h1_store
            .hosts
            .iter()
            .find(|h| h.id == named_key.id)
            .unwrap()
            .advanced
            .codex_hidden
    );
    assert!(r9_h1_store.pending_vault_security_floors.is_empty());

    // Clearing a provider's mirrors during reconfiguration preserves
    // security floors in `vault_security_floors`.
    let mut r10_reconfig = crate::storage::HostStore::default();
    let mut op_hidden = vault_host("r10-op", VaultProvider::OnePassword);
    op_hidden.advanced.codex_hidden = true;
    op_hidden.advanced.require_call_approval = true;
    r10_reconfig.hosts.push(op_hidden.clone());
    crate::vault_hosts::clear_provider_mirrors(&mut r10_reconfig, VaultProvider::OnePassword);
    assert!(r10_reconfig.hosts.is_empty());
    let saved_floor = r10_reconfig
        .vault_security_floors
        .get(&op_hidden.id)
        .unwrap();
    assert!(saved_floor.codex_hidden && saved_floor.require_call_approval);

    // Disabling Bitwarden returns localized BitwardenDisabled.
    let mut m1_store = crate::storage::HostStore::default();
    m1_store.bitwarden.enabled = false;
    let m1_src = local_host("r9-m1-src");
    let m1_req = request(
        TransferMode::Move,
        HostGroup::Bitwarden,
        OnConflict::Skip,
        &[&m1_src],
        &[],
    );
    assert_eq!(
        m1_req.verify_pinned_targets(&m1_store),
        Err(TransferPreflightError::BitwardenDisabled)
    );

    // Single locked read produces the exact same digest as local_secret_digest.
    let h6_local = local_host("r9-h6-src");
    credentials::store(
        h6_local.id,
        credentials::login_password_kind(&h6_local),
        "pw-a",
    )
    .unwrap();
    let loaded = match read_source_local_secrets(&h6_local) {
        Ok(loaded) => loaded,
        Err(_) => panic!("read_source_local_secrets failed"),
    };
    assert_eq!(loaded.digest, local_secret_digest(&h6_local).unwrap());
    assert_eq!(
        loaded.login_password.as_deref().map(String::as_str),
        Some("pw-a")
    );
    credentials::delete_host(&h6_local).unwrap();

    // When no mirror exists yet (e.g. aborted unmirrored overwrite or failed move
    // cleanup), a VaultSecurityFloor is stored and applied on next reconcile.
    let mut unmirrored_store = crate::storage::HostStore::default();
    assert!(apply_vault_security_protection(
        &mut unmirrored_store,
        &writes
    ));
    let created_key = ItemKey::of(&writes[0].profile).unwrap();
    let created_facts = Existing::local(&writes[0].profile).facts;
    crate::vault_hosts::reconcile(
        &mut unmirrored_store,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: created_key,
            name: created_facts.alias.clone(),
            revision: created_facts.revision.clone(),
            facts: Ok(created_facts),
        }],
    );
    let resurrected = unmirrored_store
        .hosts
        .iter()
        .find(|h| h.id == writes[0].profile.id)
        .unwrap();
    assert!(resurrected.advanced.codex_hidden);
    assert!(resurrected.advanced.require_call_approval);

    // Moving the item temporarily out of the folder and back
    // preserves its security floor across multiple reconciliations.
    crate::vault_hosts::reconcile(&mut unmirrored_store, VaultProvider::Bitwarden, Vec::new());
    assert!(unmirrored_store.hosts.is_empty());
    assert!(
        unmirrored_store
            .vault_security_floors
            .contains_key(&writes[0].profile.id)
    );
    let returned_key = ItemKey::of(&writes[0].profile).unwrap();
    let returned_facts = Existing::local(&writes[0].profile).facts;
    crate::vault_hosts::reconcile(
        &mut unmirrored_store,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: returned_key,
            name: returned_facts.alias.clone(),
            revision: returned_facts.revision.clone(),
            facts: Ok(returned_facts),
        }],
    );
    let returned = unmirrored_store
        .hosts
        .iter()
        .find(|h| h.id == writes[0].profile.id)
        .unwrap();
    assert!(returned.advanced.codex_hidden);
    assert!(returned.advanced.require_call_approval);
    r5_h3_report.mark_committed();

    // Multiple pending entries sharing an alias apply their
    // UNION floor so an earlier weaker attempt never masks a hidden create.
    let mut r11_h2 = crate::storage::HostStore::default();
    r11_h2
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: Uuid::new_v4(),
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: None,
            provider: VaultProvider::Bitwarden,
            alias: "dup-pending".to_owned(),
            protocol: Protocol::Ssh,
            address: "10.79.0.1".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: false,
                require_call_approval: true,
            },
        });
    r11_h2
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: Uuid::new_v4(),
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: None,
            provider: VaultProvider::Bitwarden,
            alias: "dup-pending".to_owned(),
            protocol: Protocol::Ssh,
            address: "10.79.0.1".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    let (dup_key, mut dup_facts) = item("dup-pending", "10.79.0.1");
    dup_facts.username = "ops".to_owned();
    crate::vault_hosts::reconcile(
        &mut r11_h2,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: dup_key.clone(),
            name: dup_facts.alias.clone(),
            revision: dup_facts.revision.clone(),
            facts: Ok(dup_facts),
        }],
    );
    let dup_mirror = r11_h2.hosts.iter().find(|h| h.id == dup_key.id).unwrap();
    assert!(dup_mirror.advanced.codex_hidden);
    assert!(dup_mirror.advanced.require_call_approval);
    assert_eq!(r11_h2.pending_vault_security_floors.len(), 2);

    // Pending entries are scoped to their destination vault/folder,
    // and even inside the same vault an unrelated endpoint does not consume them.
    let mut r12_h2 = crate::storage::HostStore::default();
    let dest_a = crate::storage::VaultDestination::OnePassword {
        account_id: "ACC1".to_owned(),
        vault_id: "VAULT_A".to_owned(),
    };
    r12_h2.onepassword.account = Some(crate::model::OnePasswordAccount {
        account_id: "ACC1".to_owned(),
        vault_id: "VAULT_B".to_owned(),
        ..Default::default()
    });
    r12_h2
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: Uuid::new_v4(),
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: Some(dest_a.clone()),
            provider: VaultProvider::OnePassword,
            alias: "prod".to_owned(),
            protocol: Protocol::Ssh,
            address: "10.80.0.1".to_owned(),
            port: 22,
            username: "ops".to_owned(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    let (vb_key, mut vb_facts) = item("prod", "10.80.0.99");
    vb_facts.username = "other".to_owned();
    let vb_op_key = ItemKey {
        provider: VaultProvider::OnePassword,
        id: vb_key.id,
        external_id: Some("item-b".to_owned()),
    };
    crate::vault_hosts::reconcile(
        &mut r12_h2,
        VaultProvider::OnePassword,
        vec![crate::vault_hosts::Listed {
            key: vb_op_key,
            name: vb_facts.alias.clone(),
            revision: vb_facts.revision.clone(),
            facts: Ok(vb_facts),
        }],
    );
    // Vault B must NOT consume Vault A's pending entry.
    assert_eq!(r12_h2.pending_vault_security_floors.len(), 1);
    // Switching back to Vault A with a DIFFERENT endpoint still protects
    // the alias without consuming the pending entry; matching endpoint consumes it.
    r12_h2.hosts.clear();
    r12_h2.onepassword.account.as_mut().unwrap().vault_id = "VAULT_A".to_owned();
    let (va_wrong_key, mut va_wrong_facts) = item("prod", "10.80.0.50");
    va_wrong_facts.port = 22;
    va_wrong_facts.username = "ops".to_owned();
    let va_wrong_op_key = ItemKey {
        provider: VaultProvider::OnePassword,
        id: va_wrong_key.id,
        external_id: Some("item-wrong".to_owned()),
    };
    crate::vault_hosts::reconcile(
        &mut r12_h2,
        VaultProvider::OnePassword,
        vec![crate::vault_hosts::Listed {
            key: va_wrong_op_key,
            name: va_wrong_facts.alias.clone(),
            revision: va_wrong_facts.revision.clone(),
            facts: Ok(va_wrong_facts),
        }],
    );
    assert!(r12_h2.hosts[0].advanced.codex_hidden);
    assert_eq!(r12_h2.pending_vault_security_floors.len(), 1);
    r12_h2.hosts.clear();
    let (va_key, mut va_facts) = item("prod", "10.80.0.1");
    va_facts.port = 22;
    va_facts.username = "ops".to_owned();
    let va_op_key = ItemKey {
        provider: VaultProvider::OnePassword,
        id: va_key.id,
        external_id: Some("item-a".to_owned()),
    };
    crate::vault_hosts::reconcile(
        &mut r12_h2,
        VaultProvider::OnePassword,
        vec![crate::vault_hosts::Listed {
            key: va_op_key,
            name: va_facts.alias.clone(),
            revision: va_facts.revision.clone(),
            facts: Ok(va_facts),
        }],
    );
    assert!(r12_h2.hosts[0].advanced.codex_hidden);
    assert!(r12_h2.pending_vault_security_floors.is_empty());

    // Two writers overwriting the same unmirrored item UUID
    // hold independent token-owned pending entries so rolling back writer A
    // leaves writer B's protection intact on refresh.
    let mut r11_h4 = crate::storage::HostStore::default();
    let (ov_key, mut ov_facts) = item("unmirrored-ov", "10.79.0.2");
    ov_facts.username = "ops".to_owned();
    let token_a = Uuid::new_v4();
    let token_b = Uuid::new_v4();
    for token in [token_a, token_b] {
        r11_h4
            .pending_vault_security_floors
            .push(crate::storage::PendingVaultSecurityFloor {
                token,
                item_id: Some(ov_key.id),
                base_revision: None,
                written_revision: None,
                destination: None,
                provider: VaultProvider::Bitwarden,
                alias: "unmirrored-ov".to_owned(),
                protocol: Protocol::Ssh,
                address: "10.79.0.2".to_owned(),
                port: 22,
                username: "ops".to_owned(),
                floor: crate::storage::VaultSecurityFloor {
                    codex_hidden: true,
                    require_call_approval: false,
                },
            });
    }
    // Writer A rolls back its own token only; writer B's token survives.
    r11_h4
        .pending_vault_security_floors
        .retain(|entry| entry.token != token_a);
    assert_eq!(r11_h4.pending_vault_security_floors.len(), 1);
    crate::vault_hosts::reconcile(
        &mut r11_h4,
        VaultProvider::Bitwarden,
        vec![crate::vault_hosts::Listed {
            key: ov_key.clone(),
            name: ov_facts.alias.clone(),
            revision: ov_facts.revision.clone(),
            facts: Ok(ov_facts),
        }],
    );
    let ov_mirror = r11_h4.hosts.iter().find(|h| h.id == ov_key.id).unwrap();
    assert!(ov_mirror.advanced.codex_hidden);
    // Unpromoted item-bound tokens survive reconciliation and
    // record temporary bits so a definite pre-dispatch failure can revert.
    assert_eq!(r11_h4.pending_vault_security_floors.len(), 1);
    assert_eq!(r11_h4.pending_vault_security_floors[0].token, token_b);
    assert!(
        r11_h4
            .temporary_mirror_tightenings
            .get(&ov_key.id)
            .is_some_and(|temp| temp.codex_hidden)
    );

    // BeforeWrite, VersionUnverified,
    // and Preflight are pre-write; Preflight & validation localize cleanly;
    // adopted rollback and completed remote overwrites emit explicit localized notices.
    assert!(
        JobError::Vault(crate::bitwarden::VaultError::VersionUnverified)
            .no_remote_write_attempted()
    );
    assert!(
        JobError::before_write(JobError::Vault(crate::bitwarden::VaultError::Network))
            .no_remote_write_attempted()
    );
    assert!(!JobError::Vault(crate::bitwarden::VaultError::Network).no_remote_write_attempted());
    assert!(
        JobError::Preflight(vault_hosts::VaultPreflightError::TargetChanged)
            .no_remote_write_attempted()
    );
    let en = crate::i18n::Catalog::for_locale(Some("en"));
    let zh = crate::i18n::Catalog::for_locale(Some("zh-CN"));
    assert_eq!(
        super::super::bitwarden::word_for(
            &zh,
            &JobError::Preflight(vault_hosts::VaultPreflightError::TargetChanged),
            Some(VaultProvider::Bitwarden),
        ),
        zh.text("transfer_target_changed")
    );
    assert_eq!(
        TransferValidationError::SshChain.format(&zh),
        zh.text("transfer_err_ssh_chain")
    );
    let immediate_note = en.text("transfer_err_immediate_rollback_failed");
    let adopted_msg = append_adopted_rollback_notice(
        &en,
        &format!("save failed{immediate_note}"),
        &["box-a".to_owned()],
    );
    assert!(!adopted_msg.contains(immediate_note));
    assert!(adopted_msg.contains("box-a"));
    assert!(adopted_msg.contains("kept in the vault"));
    let ow_notice = format_remote_overwrites_notice(
        &en,
        &[TrackedVaultWrite {
            source_id: Uuid::new_v4(),
            profile: vault_host("prod-db", VaultProvider::Bitwarden),
            overwrote: true,
            deleted: false,
            pending_token: None,
        }],
    )
    .unwrap();
    assert!(ow_notice.contains("prod-db"));

    // An unrelated broken SSH chain (dangling jump UUID) must not
    // block copying an unrelated valid local host.
    let ok_local = local_host("m4-ok");
    let mut broken_unrelated = local_host("m4-orphan");
    broken_unrelated.address = "10.88.0.1".into();
    broken_unrelated.jump_host = Some(Uuid::new_v4());
    let all = vec![ok_local.clone(), broken_unrelated];
    let m4_req = TransferRequest::new_with_store(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Skip,
        &[ok_local.id],
        &all,
        &all,
    );
    let mut vaults = FakeVaults::default();
    let mut m4_res = finished(run(&m4_req, &mut vaults, word));
    m4_res.mark_committed();
    assert_eq!(m4_res.done.len(), 1);
    assert!(m4_res.failed.is_empty());
    credentials::delete_host(&m4_res.done[0].profile).unwrap();

    // Rotating an overwrite target's local password between
    // transfer confirmation and unlock retry fails verify_fresh_before_start
    // with CredentialChanged even when hosts.json is unchanged.
    let r13_src = vault_host("r13-web", VaultProvider::Bitwarden);
    let r13_dst = local_host("r13-web-copy");
    let dst_kind = credentials::login_password_kind(&r13_dst);
    credentials::store(r13_dst.id, dst_kind, "before-rotate").unwrap();
    let mut r13_req = request(
        TransferMode::Copy,
        HostGroup::Local,
        OnConflict::Overwrite,
        &[&r13_src],
        std::slice::from_ref(&r13_dst),
    );
    r13_req
        .confirmed_secret_digests
        .insert(r13_dst.id, local_secret_digest(&r13_dst).unwrap());
    let mut r13_store = crate::storage::HostStore::default();
    r13_store.hosts = vec![r13_src.clone(), r13_dst.clone()];
    assert_eq!(r13_req.verify_fresh_before_start(&r13_store), Ok(()));
    credentials::store(r13_dst.id, dst_kind, "after-rotate").unwrap();
    assert_eq!(
        r13_req.verify_fresh_before_start(&r13_store),
        Err(TransferPreflightError::CredentialChanged)
    );
    credentials::delete_host(&r13_dst).unwrap();

    // Japanese rollback errors contain no English fragments.
    let ja = Catalog::for_locale(Some("ja"));
    let ja_stopped = ja.format(
        "transfer_err_rollback_stopped",
        &[("base", "保存失敗"), ("error", "ロック中")],
    );
    assert!(
        !ja_stopped.contains("rollback") && !ja_stopped.contains("vault items"),
        "unexpected English in Japanese rollback message: {ja_stopped}"
    );
    let ja_pass =
        format_passphrase_rollback_error(&ja, "保存失敗".to_owned(), vec!["復元失敗".into()]);
    assert!(
        !ja_pass.contains("restoring") && !ja_pass.contains("passphrase"),
        "unexpected English in Japanese passphrase rollback message: {ja_pass}"
    );

    // BwRunError::Spawn is pre-dispatch, and 1Password
    // item-conflict vs target-changed codes localize distinctly without English.
    assert!(
        JobError::Vault(crate::bitwarden::VaultError::Run(
            codex_hosts_bw::BwRunError::Spawn(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )),
        ))
        .no_remote_write_attempted()
    );
    assert!(
        JobError::Remote(crate::ssh::RemoteFailure::new(
            "ONEPASSWORD_TARGET_CHANGED",
            "target changed",
        ))
        .no_remote_write_attempted()
    );
    let ja_op_conflict = super::super::onepassword::explain_code(
        &ja,
        &crate::ssh::RemoteFailure::new("ONEPASSWORD_ITEM_CHANGED", "English text"),
    )
    .unwrap();
    let ja_op_target = super::super::onepassword::explain_code(
        &ja,
        &crate::ssh::RemoteFailure::new("ONEPASSWORD_TARGET_CHANGED", "English text"),
    )
    .unwrap();
    assert_eq!(ja_op_conflict, ja.text("op_conflict"));
    assert_eq!(ja_op_target, ja.text("transfer_target_changed"));
    assert_ne!(ja_op_conflict, ja_op_target);
}
