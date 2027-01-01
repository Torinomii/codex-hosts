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

#[test]
fn round15_absent_mirror_cleanup_drop_mirror_and_unmirrored_rollback() {
    if !super::tests::in_isolated_store(
        "ui::persistence_confirmation_tests::round15_absent_mirror_cleanup_drop_mirror_and_unmirrored_rollback",
    ) {
        return;
    }
    let _guard = credentials::test_lock();

    // M3: `drop_mirror` rejects empty-vs-populated revision mismatches and
    // preserves a refreshed mirror whose revision became populated.
    let mut store = HostStore::default();
    store.onepassword.enabled = true;
    store.onepassword.account = Some(crate::model::OnePasswordAccount {
        account_id: "acct-1".into(),
        vault_id: "vault-1".into(),
        ..Default::default()
    });
    let dest =
        crate::storage::VaultDestination::current_for(&store, VaultProvider::OnePassword).unwrap();
    let mut legacy = HostProfile::new("m3-host".into());
    legacy.vault = Some(VaultHostRef {
        provider: VaultProvider::OnePassword,
        item_id: legacy.id,
        external_id: Some("op-m3".into()),
        item_name: "m3-host".into(),
        revision_date: String::new(),
        metadata_complete: false,
    });
    let mut refreshed = legacy.clone();
    refreshed.vault.as_mut().unwrap().revision_date = "2".into();
    store.hosts.push(refreshed.clone());
    store.save().unwrap();
    crate::vault_hosts::drop_mirror(&dest, &legacy);
    assert_eq!(
        HostStore::load().unwrap().hosts.len(),
        1,
        "empty expected revision must not drop a mirror with a populated revision"
    );

    // M5: when a concurrent refresh already removed a deleted vault host's
    // mirror, `remove_vault_mirrors` still cleans up its verified local
    // Credential Manager slots using the captured secret digest.
    let mut m5_host = HostProfile::new("m5-host".into());
    m5_host.vault = Some(VaultHostRef {
        provider: VaultProvider::OnePassword,
        item_id: m5_host.id,
        external_id: Some("op-m5".into()),
        item_name: "m5-host".into(),
        revision_date: "1".into(),
        metadata_complete: false,
    });
    credentials::store(m5_host.id, CredentialKind::KeyPassphrase, "m5-secret").unwrap();
    let m5_digest = transfer::snapshot_local_secret_digest(&m5_host).unwrap();
    let context = egui::Context::default();
    let mut app = super::tests::metadata_test_app(&context, "en", HostProfile::new("seed".into()));
    app.store = HostStore::load().unwrap();
    let cleanup = app.remove_vault_mirrors(&[transfer::DeletedVaultItem {
        host: m5_host.clone(),
        secret_hash: Some(m5_digest),
    }]);
    assert!(matches!(
        cleanup,
        MirrorCleanup::Ok {
            ref retained,
            ref cred_failed,
        } if retained.is_empty() && cred_failed.is_empty()
    ));
    assert!(
        credentials::load(m5_host.id, CredentialKind::KeyPassphrase)
            .unwrap()
            .is_none(),
        "local passphrase must be deleted even after concurrent refresh removed mirror"
    );

    // M9: unpromoted item-bound overwrite token survives reconcile and
    // `revert_pre_write_undo` restores `codex_hidden = false` on pre-write failure.
    let mut m9_store = HostStore::load().unwrap();
    m9_store.hosts.clear();
    let m9_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "m9-item");
    let m9_token = Uuid::new_v4();
    m9_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: m9_token,
            item_id: Some(m9_key.id),
            base_revision: Some("1".into()),
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "m9-host".into(),
            protocol: Protocol::Ssh,
            address: "10.9.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    crate::vault_hosts::reconcile(
        &mut m9_store,
        VaultProvider::OnePassword,
        vec![crate::vault_hosts::Listed {
            key: m9_key.clone(),
            name: "m9-host".into(),
            revision: "1".into(),
            facts: Ok(crate::vault_hosts::HostFacts {
                alias: "m9-host".into(),
                protocol: Protocol::Ssh,
                address: "10.9.0.1".into(),
                port: 22,
                username: "ops".into(),
                description: String::new(),
                tags: Vec::new(),
                revision: "1".into(),
            }),
        }],
    );
    m9_store.save().unwrap();
    assert!(
        HostStore::load()
            .unwrap()
            .hosts
            .iter()
            .find(|h| h.id == m9_key.id)
            .unwrap()
            .advanced
            .codex_hidden
    );
    crate::vault_hosts::revert_pre_write_undo(
        Some(m9_token),
        &crate::vault_hosts::PreWriteUndo::default(),
    );
    let after_rollback = HostStore::load().unwrap();
    assert!(after_rollback.pending_vault_security_floors.is_empty());
    assert!(after_rollback.temporary_mirror_tightenings.is_empty());
    assert!(
        !after_rollback
            .hosts
            .iter()
            .find(|h| h.id == m9_key.id)
            .unwrap()
            .advanced
            .codex_hidden
    );

    // Reload_admitted_host rejects a demonstrably older
    // incoming revision even when orig_rev == stored_rev.
    let mut r16_store = HostStore::load().unwrap();
    r16_store.onepassword.enabled = true;
    r16_store.onepassword.account = Some(crate::model::OnePasswordAccount {
        account_id: "acct-1".into(),
        vault_id: "vault-1".into(),
        ..Default::default()
    });
    let r16_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r16-item");
    let mut r16_v3 = crate::vault_hosts::HostFacts {
        alias: "r16-host".into(),
        protocol: Protocol::Ssh,
        address: "10.16.0.1".into(),
        port: 22,
        username: "ops".into(),
        description: String::new(),
        tags: vec!["v3".into()],
        revision: "3".into(),
    };
    let r16_host = crate::vault_hosts::mirror(&r16_v3, &r16_key);
    r16_store.hosts = vec![r16_host.clone()];
    r16_store.save().unwrap();
    let mut r16_v2 = r16_v3.clone();
    r16_v2.revision = "2".into();
    r16_v2.tags = vec!["v2".into()];
    assert_eq!(
        crate::vault_hosts::reload_admitted_host(&r16_host, &r16_key, &r16_v2)
            .unwrap_err()
            .code,
        "STORE_WRITE_FAILED"
    );

    // Delayed tag-save completion carrying expected_revision
    // "1" and returned "2" must not overwrite a mirror already at rev "3".
    app.store = HostStore::load().unwrap();
    let r16_dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);
    app.finish_vault_save(
        &r16_key,
        &r16_v2,
        "1",
        crate::storage::VaultSecurityFloor::default(),
        None,
        r16_dest,
    );
    let stored_after = HostStore::load().unwrap();
    assert_eq!(stored_after.hosts[0].vault().unwrap().revision_date, "3");
    assert_eq!(stored_after.hosts[0].tags, vec!["v3".to_owned()]);
    r16_v3.revision = "3".into();
    assert_eq!(stored_after.hosts[0].alias, r16_v3.alias);

    // Reload_admitted_host rejects an empty incoming revision
    // even when the stored mirror's revision is also empty.
    let mut r17_empty = r16_v3.clone();
    r17_empty.revision = String::new();
    let empty_mirror = crate::vault_hosts::mirror(&r17_empty, &r16_key);
    let mut r17_store = HostStore::load().unwrap();
    r17_store.hosts = vec![empty_mirror.clone()];
    r17_store.save().unwrap();
    let mut r17_changed = r17_empty.clone();
    r17_changed.address = "10.17.99.9".into();
    assert_eq!(
        crate::vault_hosts::reload_admitted_host(&empty_mirror, &r16_key, &r17_changed)
            .unwrap_err()
            .code,
        "STORE_WRITE_FAILED"
    );

    // Ensure_security_floor clears ONLY the reinforced bit
    // from temporary_mirror_tightenings, preserving another writer's bit.
    let mut m6_store = HostStore::load().unwrap();
    let mut m6_host = crate::vault_hosts::mirror(&r16_v3, &r16_key);
    m6_host.advanced.codex_hidden = true;
    m6_host.advanced.require_call_approval = true;
    m6_store.hosts = vec![m6_host];
    m6_store.temporary_mirror_tightenings.insert(
        r16_key.id,
        crate::storage::VaultSecurityFloor {
            codex_hidden: true,
            require_call_approval: true,
        },
    );
    m6_store.save().unwrap();
    crate::vault_hosts::ensure_security_floor(
        r16_key.id,
        crate::storage::VaultSecurityFloor {
            codex_hidden: true,
            require_call_approval: false,
        },
    );
    let after_m6 = HostStore::load().unwrap();
    let temp_left = after_m6
        .temporary_mirror_tightenings
        .get(&r16_key.id)
        .copied()
        .unwrap();
    assert!(!temp_left.codex_hidden);
    assert!(temp_left.require_call_approval);

    // Tag autosave on a dirty editor whose mirror refreshed
    // to a newer revision rejects with `host_changed` instead of overwriting.
    let mut v1_facts = r16_v3.clone();
    v1_facts.revision = "1".into();
    v1_facts.tags = vec!["a".into()];
    let mut v2_facts = v1_facts.clone();
    v2_facts.revision = "2".into();
    v2_facts.tags = vec!["a".into(), "b".into()];
    let v1_mirror = crate::vault_hosts::mirror(&v1_facts, &r16_key);
    let v2_mirror = crate::vault_hosts::mirror(&v2_facts, &r16_key);
    let mut m2_store = HostStore::load().unwrap();
    m2_store.hosts = vec![v2_mirror];
    m2_store.save().unwrap();
    app.store = HostStore::load().unwrap();
    app.editor = Some(HostEditor::load(v1_mirror));
    if let Some(editor) = app.editor.as_mut() {
        editor.profile.description = "dirty draft".into();
        editor.profile.tags = vec!["a".into(), "c".into()];
    }
    app.save_tags();
    assert_eq!(app.status.text, app.catalog.text("host_changed"));
    assert!(!app.vault_job_running());

    // Finish_vault_save does NOT claim "Tags saved" when the
    // editor's displayed tags diverged from the in-flight requested tags.
    app.status.text = "prior".into();
    app.selected = Some(r16_key.id);
    if let Some(editor) = app.editor.as_mut() {
        let v2 = app.store.hosts[0].clone();
        editor.original = v2.clone();
        editor.profile = v2;
        editor.profile.tags = vec!["a".into(), "b".into(), "d".into()];
        editor.tags_saving = true;
        editor.tags_saving_requested = Some(vec!["a".into(), "b".into(), "c".into()]);
    }
    let mut v3_facts = v2_facts.clone();
    v3_facts.revision = "3".into();
    v3_facts.tags = vec!["a".into(), "b".into(), "c".into()];
    let dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);
    app.finish_vault_save(
        &r16_key,
        &v3_facts,
        "2",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest,
    );
    assert_ne!(app.status.text, app.catalog.text("status_tags_saved"));
    assert!(!app.editor.as_ref().unwrap().tags_saving);

    // Finish_vault_save refuses to report "Tags saved" when
    // a requested added tag did not survive in persisted tags.
    app.status.text = "prior-m4".into();
    app.selected = Some(r16_key.id);
    if let Some(editor) = app.editor.as_mut() {
        let v3 = app.store.hosts[0].clone();
        editor.original = v3.clone();
        editor.profile = v3;
        editor.profile.tags = vec!["a".into(), "b".into(), "c".into(), "New York".into()];
        editor.tags_saving = true;
        editor.tags_saving_requested =
            Some(vec!["a".into(), "b".into(), "c".into(), "New York".into()]);
        editor.tags_saving_delta = Some((vec!["New York".into()], Vec::new()));
    }
    let mut v4_facts = v3_facts.clone();
    v4_facts.revision = "4".into();
    // Simulate a backend that split "New York" into "New" and "York".
    v4_facts.tags = vec![
        "a".into(),
        "b".into(),
        "c".into(),
        "New".into(),
        "York".into(),
    ];
    let dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);
    app.finish_vault_save(
        &r16_key,
        &v4_facts,
        "3",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest,
    );
    assert_ne!(app.status.text, app.catalog.text("status_tags_saved"));
    // Failed tag-survival verification reports a localized
    // error status and retains the requested tags in the editor draft.
    assert_eq!(app.status.kind, StatusKind::Error);
    assert_eq!(app.status.text, app.catalog.text("status_tags_mismatch"));
    assert!(
        app.editor
            .as_ref()
            .unwrap()
            .profile
            .tags
            .contains(&"New York".to_owned()),
        "unsatisfied tag delta must remain recoverable in the draft"
    );

    // Deleting host A from disk while A is open must abort
    // Save and unchanged-host Test with `host_changed` while preserving A's
    // draft instead of switching to host B.
    let key_a = crate::vault_hosts::ItemKey::onepassword("acct-1", "r19-h2-a");
    let key_b = crate::vault_hosts::ItemKey::onepassword("acct-1", "r19-h2-b");
    let mut facts_a = v4_facts.clone();
    facts_a.alias = "host-a".into();
    facts_a.address = "10.19.1.1".into();
    let mut facts_b = v4_facts.clone();
    facts_b.alias = "host-b".into();
    facts_b.address = "10.19.1.2".into();
    let host_a = crate::vault_hosts::mirror(&facts_a, &key_a);
    let host_b = crate::vault_hosts::mirror(&facts_b, &key_b);
    let mut h2_store = HostStore::load().unwrap();
    h2_store.hosts = vec![host_a.clone(), host_b.clone()];
    h2_store.save().unwrap();
    app.store = HostStore::load().unwrap();
    app.selected = Some(host_a.id);
    app.editor = Some(HostEditor::load(host_a.clone()));
    app.editor.as_mut().unwrap().profile.alias = "host-a-edited".into();
    // Another process removes host A from disk, leaving only host B.
    let mut disk_after = HostStore::load().unwrap();
    disk_after.hosts = vec![host_b.clone()];
    disk_after.save().unwrap();
    let save_err = app
        .plan_editor_save()
        .err()
        .expect("Save must abort when host A disappears");
    assert_eq!(save_err, app.catalog.text("host_changed"));
    assert_eq!(app.editor.as_ref().unwrap().profile.id, host_a.id);
    assert_eq!(app.editor.as_ref().unwrap().profile.alias, "host-a-edited");
    // Unchanged-host Test must also abort without starting a test for B.
    app.store = h2_store;
    app.selected = Some(host_a.id);
    app.editor = Some(HostEditor::load(host_a.clone()));
    app.start_test();
    assert_eq!(app.status.kind, StatusKind::Error);
    assert_eq!(app.status.text, app.catalog.text("host_changed"));
    assert!(!app.host_test_running(host_b.id));
    assert_eq!(app.editor.as_ref().unwrap().profile.id, host_a.id);

    // Restore baseline store before testing concurrent mirror conflict recovery.
    let mut restore_l6 = HostStore::load().unwrap();
    restore_l6.hosts = vec![crate::vault_hosts::mirror(&v4_facts, &r16_key)];
    restore_l6.save().unwrap();
    app.store = HostStore::load().unwrap();

    // General refresh preserves a deleted host's dirty editor
    // instead of discarding edits and switching to another host.
    let mut m3_editor = Some(HostEditor::load(host_a.clone()));
    m3_editor.as_mut().unwrap().profile.alias = "dirty-a".into();
    let mut m3_selected = Some(host_a.id);
    let mut m3_store = HostStore::default();
    m3_store.hosts = vec![host_b.clone()];
    reconcile_host_editor(&mut m3_editor, &mut m3_selected, &m3_store);
    assert_eq!(m3_editor.as_ref().unwrap().profile.id, host_a.id);
    assert_eq!(m3_editor.as_ref().unwrap().profile.alias, "dirty-a");

    // Failed tag survival on a summary-only mirror rebases
    // the user's delta onto returned complete tags so newly discovered
    // remote tags (`keep`) are preserved in the draft.
    let m5_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r20-m5");
    let mut m5_summary_facts = v4_facts.clone();
    m5_summary_facts.alias = "r20-m5".into();
    m5_summary_facts.revision = "1".into();
    m5_summary_facts.tags = Vec::new();
    let m5_summary_mirror =
        crate::vault_hosts::mirror_with_completeness(&m5_summary_facts, &m5_key, false);
    let mut m5_store = HostStore::load().unwrap();
    m5_store.hosts = vec![m5_summary_mirror.clone()];
    m5_store.save().unwrap();
    app.store = HostStore::load().unwrap();
    app.selected = Some(m5_key.id);
    app.editor = Some(HostEditor::load(m5_summary_mirror));
    if let Some(editor) = app.editor.as_mut() {
        editor.profile.tags = vec!["new".into()];
        editor.tags_saving = true;
        editor.tags_saving_requested = Some(vec!["new".into()]);
        editor.tags_saving_delta = Some((vec!["new".into()], Vec::new()));
    }
    let mut m5_saved_facts = m5_summary_facts.clone();
    m5_saved_facts.revision = "2".into();
    m5_saved_facts.tags = vec!["keep".into()];
    let dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);
    app.finish_vault_save(
        &m5_key,
        &m5_saved_facts,
        "1",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest,
    );
    assert_eq!(app.status.kind, StatusKind::Error);
    assert_eq!(app.status.text, app.catalog.text("status_tags_mismatch"));
    let m5_ed = app.editor.as_ref().unwrap();
    assert_eq!(m5_ed.original.tags, vec!["keep".to_owned()]);
    assert_eq!(
        m5_ed.profile.tags,
        vec!["keep".to_owned(), "new".to_owned()]
    );

    // When local commit fails after a remote create succeeded,
    // `pending_local_commit` retains the created item ID and retrying Save
    // commits locally without starting another remote vault task.
    let m1_created_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r20-m1-new");
    let mut m1_new_profile = HostProfile::new("r20-m1-new".into());
    m1_new_profile.address = "10.20.1.9".into();
    m1_new_profile.username = "ops".into();
    m1_new_profile.vault = Some(crate::model::VaultHostRef {
        item_id: m1_new_profile.id,
        item_name: String::new(),
        revision_date: String::new(),
        provider: VaultProvider::OnePassword,
        external_id: None,
        metadata_complete: false,
    });
    let mut m1_editor =
        HostEditor::fresh(m1_new_profile.clone()).with_vault_destination(&app.store);
    m1_editor.draft = true;
    m1_editor.saving = true;
    let m1_draft_id = m1_editor.profile.id;
    app.editor = Some(m1_editor);
    app.pending_vault_save = Some(SavePlan {
        id: m1_draft_id,
        original: m1_new_profile.clone(),
        profile: m1_new_profile,
        credential_update: None,
        sudo_updates: Vec::new(),
        store_password: false,
        store_key_passphrase: false,
        clear_login_password: false,
        invalidate_test_state: false,
        is_new: true,
        applied_pre_write_floor: crate::storage::VaultSecurityFloor::default(),
        pending_floor_token: None,
        vault_destination: crate::storage::VaultDestination::current_for(
            &app.store,
            VaultProvider::OnePassword,
        ),
        original_secret_digest: None,
        editor_snapshot: None,
        then_test: false,
        then_test_all: false,
    });
    let m1_facts = crate::vault_hosts::HostFacts {
        alias: "r20-m1-new".into(),
        protocol: Protocol::Ssh,
        address: "10.20.1.9".into(),
        port: 22,
        username: "ops".into(),
        description: String::new(),
        tags: Vec::new(),
        revision: "1".into(),
    };
    let cred_lock = crate::storage::try_credential_lock_once().unwrap();
    let m1_dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);
    app.finish_vault_save(
        &m1_created_key,
        &m1_facts,
        "",
        crate::storage::VaultSecurityFloor::default(),
        None,
        m1_dest,
    );
    assert!(app.pending_local_commit.is_some());
    assert_eq!(app.status.kind, StatusKind::Error);
    drop(cred_lock);
    assert!(app.persist_editor().unwrap());
    assert!(
        !app.vault_job_running(),
        "retry must commit locally without duplicate create"
    );
    assert!(app.pending_local_commit.is_none());
    assert!(
        HostStore::load()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.id == m1_created_key.id)
    );

    // Restore baseline store before testing concurrent mirror conflict recovery.
    let mut restore_l6 = HostStore::load().unwrap();
    restore_l6.hosts = vec![crate::vault_hosts::mirror(&v4_facts, &r16_key)];
    restore_l6.save().unwrap();
    app.store = HostStore::load().unwrap();

    // Post-cleanup reload failure in finish_batch_vault_delete
    // still preserves accumulated remote item failure details.
    let hosts_file = crate::storage::hosts_path().unwrap();
    let saved_bytes = std::fs::read(&hosts_file).unwrap();
    let backup_file = hosts_file.with_extension("json.bak");
    std::fs::write(&backup_file, &saved_bytes).unwrap();
    std::fs::remove_file(&hosts_file).unwrap();
    let failed_host = app.store.hosts[0].clone();
    app.finish_batch_vault_delete(
        transfer::RemovalReport {
            removed: Vec::new(),
            adopted: Vec::new(),
            failed: vec![(failed_host.alias.clone(), "remote denied".into())],
        },
        transfer::BatchDeletePlan {
            wave_vaults: vec![failed_host.clone()],
            pending_vaults: Vec::new(),
            pending_locals: Vec::new(),
            confirmed_vault_secrets: HashMap::new(),
            jump_map: HashMap::new(),
            pending_mirror_cleanups: Vec::new(),
            prior_failed: Vec::new(),
            prior_retained: Vec::new(),
            prior_cleanup_failed: Vec::new(),
        },
    );
    std::fs::write(&hosts_file, &saved_bytes).unwrap();
    assert_eq!(app.status.kind, StatusKind::Error);
    assert!(
        app.status.text.contains("remote denied") && app.status.text.contains(&failed_host.alias),
        "post-cleanup reload failure must keep batch failure details: {}",
        app.status.text
    );
}

#[test]
fn round21_pending_commit_rebases_edits_accepts_mirrored_retry_and_reconciles_snapshot() {
    if !tests::in_isolated_store(
        "ui::persistence_confirmation_tests::round21_pending_commit_rebases_edits_accepts_mirrored_retry_and_reconciles_snapshot",
    ) {
        return;
    }
    let _guard = crate::credentials::test_lock();
    let context = egui::Context::default();
    theme::configure_fonts(&context, "en");
    let existing_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r21-edit");
    let v1_facts = crate::vault_hosts::HostFacts {
        alias: "r21-edit".into(),
        protocol: Protocol::Ssh,
        address: "10.21.1.1".into(),
        port: 22,
        username: "ops".into(),
        description: "v1".into(),
        tags: vec!["prod".into()],
        revision: "1".into(),
    };
    let existing_host = crate::vault_hosts::mirror(&v1_facts, &existing_key);
    let mut app = tests::metadata_test_app(&context, "en", existing_host.clone());
    app.store.onepassword = crate::model::OnePasswordSettings {
        enabled: true,
        cli_path: Some(PathBuf::from("C:/op/op.exe")),
        account: Some(crate::model::OnePasswordAccount {
            account_id: "acct-1".into(),
            url: "my.1password.com".into(),
            email: "ops@example.com".into(),
            vault_id: "vault-1".into(),
            vault_name: "Codex Hosts".into(),
        }),
        login_cache_minutes: 0,
    };
    app.store.save().unwrap();

    // M3: Existing-item edit (rev 1 -> rev 2) with local-only change whose
    // local commit fails, then refresh mirrors rev 2 into hosts.json, then retry Save.
    app.select(existing_host.id);
    let m3_editor = app.editor.as_mut().unwrap();
    m3_editor.profile.description = "v2".into();
    m3_editor.profile.advanced.network_device = true;
    let m3_plan = app.plan_editor_save().unwrap();
    app.editor.as_mut().unwrap().saving = true;
    app.pending_vault_save = Some(m3_plan);
    let v2_facts = crate::vault_hosts::HostFacts {
        description: "v2".into(),
        revision: "2".into(),
        ..v1_facts.clone()
    };
    let dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);
    let cred_lock = crate::storage::try_credential_lock_once().unwrap();
    app.finish_vault_save(
        &existing_key,
        &v2_facts,
        "1",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest.clone(),
    );
    assert!(app.pending_local_commit.is_some());
    drop(cred_lock);

    // Simulate a concurrent refresh mirroring rev 2 before retry.
    let mut refreshed = HostStore::load().unwrap();
    crate::vault_hosts::apply(&v2_facts, &existing_key, &mut refreshed.hosts[0]);
    refreshed.save().unwrap();
    assert!(
        app.persist_editor().unwrap(),
        "retrying Save after refresh mirrored rev 2 must commit local-only settings"
    );
    assert!(app.pending_local_commit.is_none());
    let saved_v2 = HostStore::load()
        .unwrap()
        .hosts
        .into_iter()
        .find(|h| h.id == existing_host.id)
        .unwrap();
    assert!(saved_v2.advanced.network_device);
    assert_eq!(saved_v2.vault().unwrap().revision_date, "2");

    // M2: After a draft remote create falls back to pending_local_commit,
    // modifying the editor before retrying Save must commit the created
    // item and rebase/preserve the newer edits instead of discarding them.
    let draft_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r21-m2-new");
    let mut draft_profile = HostProfile::new("r21-m2-new".into());
    draft_profile.address = "10.21.2.2".into();
    draft_profile.username = "ops".into();
    draft_profile.vault = Some(crate::model::VaultHostRef {
        item_id: draft_profile.id,
        item_name: String::new(),
        revision_date: String::new(),
        provider: VaultProvider::OnePassword,
        external_id: None,
        metadata_complete: false,
    });
    let mut draft_editor =
        HostEditor::fresh(draft_profile.clone()).with_vault_destination(&app.store);
    draft_editor.draft = true;
    draft_editor.saving = true;
    let draft_id = draft_editor.profile.id;
    app.editor = Some(draft_editor);
    app.pending_vault_save = Some(SavePlan {
        id: draft_id,
        original: draft_profile.clone(),
        profile: draft_profile,
        credential_update: None,
        sudo_updates: Vec::new(),
        store_password: false,
        store_key_passphrase: false,
        clear_login_password: false,
        invalidate_test_state: false,
        is_new: true,
        applied_pre_write_floor: crate::storage::VaultSecurityFloor::default(),
        pending_floor_token: None,
        vault_destination: dest.clone(),
        original_secret_digest: None,
        editor_snapshot: None,
        then_test: false,
        then_test_all: false,
    });
    let draft_facts = crate::vault_hosts::HostFacts {
        alias: "r21-m2-new".into(),
        protocol: Protocol::Ssh,
        address: "10.21.2.2".into(),
        port: 22,
        username: "ops".into(),
        description: String::new(),
        tags: Vec::new(),
        revision: "1".into(),
    };
    let cred_lock = crate::storage::try_credential_lock_once().unwrap();
    app.finish_vault_save(
        &draft_key,
        &draft_facts,
        "",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest,
    );
    assert!(app.pending_local_commit.is_some());
    drop(cred_lock);

    // Mutate the editor after local commit failed.
    let edited = app.editor.as_mut().unwrap();
    edited.profile.alias = "r21-m2-edited".into();
    edited.profile.advanced.require_call_approval = true;
    let committed_immediately = app.persist_editor().unwrap();
    assert!(
        !committed_immediately,
        "subsequent edits must not falsely report Ok(true) after committing older values"
    );
    assert!(app.pending_local_commit.is_none());
    // The created item is committed in hosts.json and the editor kept the newer edits.
    let live_after_m2 = HostStore::load().unwrap();
    assert!(live_after_m2.hosts.iter().any(|h| h.id == draft_key.id));
    let rebased = app.editor.as_ref().unwrap();
    assert!(!rebased.draft);
    assert_eq!(rebased.profile.id, draft_key.id);
    assert_eq!(rebased.original.alias, "r21-m2-new");
    assert_eq!(rebased.profile.alias, "r21-m2-edited");
    assert!(rebased.profile.advanced.require_call_approval);
    // Cancel the follow-up edit vault job and serialize behind storage
    // write_lock before running the L1 external-update check.
    app.cancel_vault_work_for_exit();
    app.pending_vault_save = None;

    // L1: install_store_snapshot reconciles a clean selected editor.
    app.select(existing_host.id);
    let fresh_ext = {
        let _write = crate::storage::write_lock();
        let mut ext = HostStore::load().unwrap();
        ext.hosts
            .iter_mut()
            .find(|h| h.id == existing_host.id)
            .unwrap()
            .description = "external-update".into();
        ext.save().unwrap();
        HostStore::load().unwrap()
    };
    app.install_store_snapshot(fresh_ext);
    assert_eq!(
        app.editor.as_ref().unwrap().profile.description,
        "external-update"
    );
}

#[test]
fn round22_create_retry_summary_retry_jump_validation_and_vault_auth_checks() {
    if !tests::in_isolated_store(
        "ui::persistence_confirmation_tests::round22_create_retry_summary_retry_jump_validation_and_vault_auth_checks",
    ) {
        return;
    }
    let _guard = crate::credentials::test_lock();
    let context = egui::Context::default();
    theme::configure_fonts(&context, "en");
    let existing_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r22-op");
    let v1_facts = crate::vault_hosts::HostFacts {
        alias: "r22-op".into(),
        protocol: Protocol::Ssh,
        address: "10.22.1.1".into(),
        port: 22,
        username: "ops".into(),
        description: "v1".into(),
        tags: vec!["prod".into()],
        revision: "1".into(),
    };
    let existing_host = crate::vault_hosts::mirror(&v1_facts, &existing_key);
    let mut app = tests::metadata_test_app(&context, "en", existing_host.clone());
    app.store.onepassword = crate::model::OnePasswordSettings {
        enabled: true,
        cli_path: Some(PathBuf::from("C:/op/op.exe")),
        account: Some(crate::model::OnePasswordAccount {
            account_id: "acct-1".into(),
            url: "my.1password.com".into(),
            email: "ops@example.com".into(),
            vault_id: "vault-1".into(),
            vault_name: "Codex Hosts".into(),
        }),
        login_cache_minutes: 0,
    };
    app.store.save().unwrap();
    let dest =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::OnePassword);

    // M1: Create-retry succeeds after a concurrent refresh inserted the
    // exact returned mirror (empty vault digest matches vault host).
    let create_key = crate::vault_hosts::ItemKey::onepassword("acct-1", "r22-create");
    let mut create_draft = HostProfile::new("r22-create".into());
    create_draft.address = "10.22.2.2".into();
    create_draft.username = "ops".into();
    create_draft.advanced.require_call_approval = true;
    create_draft.vault = Some(crate::model::VaultHostRef {
        item_id: create_draft.id,
        item_name: String::new(),
        revision_date: String::new(),
        provider: VaultProvider::OnePassword,
        external_id: None,
        metadata_complete: false,
    });
    let mut create_editor =
        HostEditor::fresh(create_draft.clone()).with_vault_destination(&app.store);
    create_editor.draft = true;
    create_editor.saving = true;
    let create_draft_id = create_editor.profile.id;
    app.editor = Some(create_editor);
    app.pending_vault_save = Some(SavePlan {
        id: create_draft_id,
        original: create_draft.clone(),
        profile: create_draft,
        credential_update: None,
        sudo_updates: Vec::new(),
        store_password: false,
        store_key_passphrase: false,
        clear_login_password: false,
        invalidate_test_state: false,
        is_new: true,
        applied_pre_write_floor: crate::storage::VaultSecurityFloor::default(),
        pending_floor_token: None,
        vault_destination: dest.clone(),
        original_secret_digest: None,
        editor_snapshot: None,
        then_test: false,
        then_test_all: false,
    });
    let create_facts = crate::vault_hosts::HostFacts {
        alias: "r22-create".into(),
        protocol: Protocol::Ssh,
        address: "10.22.2.2".into(),
        port: 22,
        username: "ops".into(),
        description: String::new(),
        tags: Vec::new(),
        revision: "1".into(),
    };
    let cred_lock = crate::storage::try_credential_lock_once().unwrap();
    app.finish_vault_save(
        &create_key,
        &create_facts,
        "",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest.clone(),
    );
    assert!(app.pending_local_commit.is_some());
    drop(cred_lock);
    // Simulate concurrent refresh inserting exact mirror before retry.
    let mut mirrored = HostStore::load().unwrap();
    mirrored
        .hosts
        .push(crate::vault_hosts::mirror(&create_facts, &create_key));
    mirrored.save().unwrap();
    assert!(
        app.persist_editor().unwrap(),
        "M1: create-retry must succeed when exact returned mirror already exists"
    );
    assert!(
        HostStore::load()
            .unwrap()
            .hosts
            .iter()
            .find(|h| h.id == create_key.id)
            .unwrap()
            .advanced
            .require_call_approval
    );

    // M2: Existing 1Password edit retry succeeds after summary-only list
    // refresh updates revision to 2 while carrying forward old description & tags.
    app.select(existing_host.id);
    let ed = app.editor.as_mut().unwrap();
    ed.profile.description = "v2".into();
    ed.profile.tags = vec!["prod".into(), "edge".into()];
    ed.profile.advanced.network_device = true;
    let m2_plan = app.plan_editor_save().unwrap();
    app.editor.as_mut().unwrap().saving = true;
    app.pending_vault_save = Some(m2_plan);
    let v2_full = crate::vault_hosts::HostFacts {
        description: "v2".into(),
        tags: vec!["prod".into(), "edge".into()],
        revision: "2".into(),
        ..v1_facts.clone()
    };
    let cred_lock = crate::storage::try_credential_lock_once().unwrap();
    app.finish_vault_save(
        &existing_key,
        &v2_full,
        "1",
        crate::storage::VaultSecurityFloor::default(),
        None,
        dest,
    );
    assert!(app.pending_local_commit.is_some());
    drop(cred_lock);
    let mut summary_store = HostStore::load().unwrap();
    let summary_facts = crate::vault_hosts::HostFacts {
        description: "v1".into(),
        tags: vec!["prod".into()],
        revision: "2".into(),
        ..v1_facts.clone()
    };
    crate::vault_hosts::reconcile_with_options(
        &mut summary_store,
        VaultProvider::OnePassword,
        vec![crate::vault_hosts::Listed {
            key: existing_key.clone(),
            name: "r22-op".into(),
            revision: "2".into(),
            facts: Ok(summary_facts),
        }],
        None,
        Some(&HashSet::new()),
    );
    summary_store.save().unwrap();
    assert!(
        app.persist_editor().unwrap(),
        "M2: retry must accept 1Password summary refresh carrying forward old description/tags"
    );
    let committed = HostStore::load()
        .unwrap()
        .hosts
        .into_iter()
        .find(|h| h.id == existing_host.id)
        .unwrap();
    assert!(committed.advanced.network_device);
    assert_eq!(committed.description, "v2");
    assert_eq!(committed.tags, vec!["prod".to_owned(), "edge".to_owned()]);

    // M11: New vault draft with SSH Agent or Private Key does not require a password.
    let mut agent_draft = HostProfile::new("vault-agent".into());
    agent_draft.address = "10.22.3.3".into();
    agent_draft.username = "ops".into();
    agent_draft.ssh_auth = SshAuth::SshAgent;
    agent_draft.vault = Some(crate::model::VaultHostRef {
        item_id: agent_draft.id,
        item_name: String::new(),
        revision_date: String::new(),
        provider: VaultProvider::OnePassword,
        external_id: None,
        metadata_complete: false,
    });
    let mut agent_editor = HostEditor::fresh(agent_draft);
    agent_editor.draft = true;
    assert!(!agent_editor.password_value_missing());

    // M10: Switching a host that another SSH host jumps through to Telnet is rejected.
    let mut jump = HostProfile::new("jump-a".into());
    jump.address = "10.22.4.1".into();
    jump.username = "ops".into();
    jump.verified = true;
    let mut behind = HostProfile::new("behind-b".into());
    behind.address = "10.22.4.2".into();
    behind.username = "ops".into();
    behind.jump_host = Some(jump.id);
    let mut chain_store = HostStore::load().unwrap();
    chain_store.hosts.push(jump.clone());
    chain_store.hosts.push(behind);
    chain_store.save().unwrap();
    app.refresh_hosts().unwrap();
    app.select(jump.id);
    let jump_ed = app.editor.as_mut().unwrap();
    jump_ed.profile.protocol = Protocol::Telnet;
    jump_ed.password_mode = PasswordMode::NoPassword;
    assert!(
        app.plan_editor_save().is_err(),
        "M10: switching an active jump host to Telnet must be rejected"
    );
}

#[test]
fn round23_vault_keep_nopassword_chain_invalidation_and_keyed_cleanup_verifiers() {
    let _creds = credentials::test_lock();

    // H2: Editing unrelated metadata on a vault host saved with NoPassword
    // must emit FieldEdit::Keep (not Clear), while actively switching from
    // Password -> NoPassword still emits FieldEdit::Clear.
    let mut vault_np = HostProfile::new("bw-nopass".into());
    vault_np.address = "10.23.1.1".into();
    vault_np.username = "ops".into();
    vault_np.advanced.allow_empty_vault_password = true;
    vault_np.vault = Some(crate::model::VaultHostRef {
        item_id: vault_np.id,
        item_name: "bw-nopass".into(),
        revision_date: "2026-01-01T00:00:00Z".into(),
        provider: VaultProvider::Bitwarden,
        external_id: None,
        metadata_complete: true,
    });
    let mut editor = HostEditor::load(vault_np.clone());
    editor.profile.description = "updated description".into();
    assert!(
        matches!(editor.vault_write().password, FieldEdit::Keep),
        "H2: unchanged NoPassword mode must emit Keep so a newly added vault password is not erased"
    );
    let mut vault_with_pw = vault_np.clone();
    vault_with_pw.advanced.allow_empty_vault_password = false;
    let mut switch_editor = HostEditor::load(vault_with_pw);
    switch_editor.password_mode = PasswordMode::NoPassword;
    assert!(
        matches!(switch_editor.vault_write().password, FieldEdit::Clear),
        "H2: actively switching Password -> NoPassword must emit Clear"
    );

    // M6: Cleanup slot verifiers are keyed HMACs distinct from raw SHA-256.
    let mut local = HostProfile::new("m6-host".into());
    local.address = "10.23.1.2".into();
    local.username = "ops".into();
    let kind = credentials::login_password_kind(&local);
    credentials::store(local.id, kind, "super-secret-m6").unwrap();
    let slots = credentials::snapshot_host_cleanup_slots(&local).unwrap();
    assert_eq!(slots.len(), 1);
    let raw_sha = PendingEditorSnapshot::hash("super-secret-m6");
    assert_ne!(
        slots[0].secret_hash, raw_sha,
        "M6: persisted cleanup verifier must not be an unsalted SHA-256 digest"
    );
    let mut cleanup = crate::storage::PendingCredentialCleanup {
        host_id: local.id,
        alias: local.alias.clone(),
        slots,
    };
    let resolved = credentials::run_pending_slot_cleanup(&mut cleanup);
    assert_eq!(resolved.len(), 1);
    assert!(cleanup.slots.is_empty());
    assert!(credentials::load(local.id, kind).unwrap().is_none());

    // M7: Overwriting a jump host's address invalidates dependent in-flight
    // tests and rejects stale results across the full SSH chain while
    // clearing stale Testing state.
    let mut jump = HostProfile::new("jump-m7".into());
    jump.address = "10.23.2.1".into();
    jump.username = "ops".into();
    jump.verified = true;
    let mut target = HostProfile::new("target-m7".into());
    target.address = "10.23.2.2".into();
    target.username = "ops".into();
    target.jump_host = Some(jump.id);
    let snapshot = vec![jump.clone(), target.clone()];
    let mut live = snapshot.clone();
    assert!(chain_matches_snapshot(target.id, &snapshot, &live));
    live[0].address = "10.23.2.99".into();
    assert!(
        !chain_matches_snapshot(target.id, &snapshot, &live),
        "M7: changing jump host address must invalidate target's snapshot match"
    );
    let context = egui::Context::default();
    theme::configure_fonts(&context, "en");
    let mut app = tests::metadata_test_app(&context, "en", live[0].clone());
    app.store.hosts = live;
    app.test_states.insert(target.id, HostTestState::Testing);
    app.invalidate_dependent_tests(&HashSet::from([jump.id]));
    assert!(
        !app.test_states.contains_key(&target.id),
        "M7: invalidating jump host must clear dependent host's Testing state"
    );

    // An unchanged broken SSH chain still matches its snapshot
    // so `INVALID_HOST_CHAIN` failures are not silently discarded.
    let missing_jump = Uuid::new_v4();
    let mut broken = HostProfile::new("broken-chain".into());
    broken.address = "10.24.1.1".into();
    broken.username = "ops".into();
    broken.jump_host = Some(missing_jump);
    assert!(
        chain_matches_snapshot(
            broken.id,
            std::slice::from_ref(&broken),
            std::slice::from_ref(&broken)
        ),
        "M8: unchanged invalid SSH chain must match snapshot so INVALID_HOST_CHAIN is reported"
    );

    // Cross-window jump-host edit rejects stale ProbeUpdate
    // for dependent target T and returns T as stale.
    let mut probe_store = HostStore::default();
    let mut live_jump = jump.clone();
    live_jump.address = "10.24.2.99".into();
    let mut live_target = target.clone();
    live_target.host_fingerprint = Some("SHA256:fp".into());
    probe_store.hosts = vec![live_jump, live_target];
    let stale_update = ProbeUpdate {
        target_id: Some(target.id),
        snapshot: Arc::new(snapshot),
        refreshed: Vec::new(),
        verified: vec![VerifiedHostKey {
            host_id: target.id,
            alias: target.alias.clone(),
            fingerprint: "SHA256:fp".into(),
            algorithm: "ssh-ed25519".into(),
            verified_at_unix: 200,
        }],
    };
    let (changed, stale_target) = merge_probe_updates(&mut probe_store, &stale_update);
    assert!(!changed);
    assert_eq!(stale_target, Some(target.id));
    assert!(!probe_store.hosts[1].verified);

    // Switching a vault host from Password to NoPassword
    // invalidates prior verification / marks test result stale.
    assert!(
        switch_editor.test_result_is_stale(),
        "M10: switching a vault host to NoPassword must mark prior test results stale"
    );

    // A probe whose own vault refresh updates username AND clears
    // stale `allow_empty_vault_password` still commits its own host-key
    // verification, while a concurrent cross-window password-mode change
    // rejects an old probe result.
    let mut bw_store = HostStore::default();
    bw_store.bitwarden.enabled = true;
    bw_store.bitwarden.cli_path = Some(PathBuf::from("C:/bw/bw.exe"));
    bw_store.bitwarden.profile = Some(Default::default());
    let mut bw_host = vault_np.clone();
    bw_host.host_fingerprint = Some("SHA256:bw-fp".into());
    bw_store.hosts = vec![bw_host.clone()];
    let refreshed_facts = crate::vault_hosts::HostFacts {
        alias: bw_host.alias.clone(),
        protocol: bw_host.protocol,
        address: bw_host.address.clone(),
        port: bw_host.port,
        username: "ops-renamed".into(),
        description: String::new(),
        tags: Vec::new(),
        revision: "2026-01-02T00:00:00Z".into(),
    };
    let bw_key = crate::vault_hosts::ItemKey::bitwarden(bw_host.id);
    let refresh_probe = ProbeUpdate {
        target_id: Some(bw_host.id),
        snapshot: Arc::new(vec![bw_host.clone()]),
        refreshed: vec![(bw_key, refreshed_facts, true)],
        verified: vec![VerifiedHostKey {
            host_id: bw_host.id,
            alias: bw_host.alias.clone(),
            fingerprint: "SHA256:bw-fp".into(),
            algorithm: "ssh-ed25519".into(),
            verified_at_unix: 300,
        }],
    };
    let (changed, stale) = merge_probe_updates(&mut bw_store, &refresh_probe);
    assert!(changed);
    assert_eq!(stale, None);
    assert_eq!(bw_store.hosts[0].username, "ops-renamed");
    assert!(!bw_store.hosts[0].advanced.allow_empty_vault_password);
    assert!(
        bw_store.hosts[0].verified,
        "probe must not reject its own verification after applying its own username/password-mode refresh"
    );

    let mut concurrent_mode = bw_host.clone();
    concurrent_mode.advanced.allow_empty_vault_password = false;
    assert!(
        !bw_host.connection_details_equal(&concurrent_mode),
        "concurrent allow_empty_vault_password change must invalidate prior probe snapshot"
    );

    // Test All batch with a shared refreshed vault jump host J
    // and target T must verify BOTH J and T without discarding T.
    let mut r26_store = HostStore::default();
    r26_store.bitwarden.enabled = true;
    r26_store.bitwarden.cli_path = Some(PathBuf::from("C:/bw/bw.exe"));
    r26_store.bitwarden.profile = Some(Default::default());
    let mut r26_jump = vault_np.clone();
    r26_jump.advanced.allow_empty_vault_password = false;
    r26_jump.host_fingerprint = Some("SHA256:j-fp".into());
    let mut r26_target = HostProfile::new("r26-target".into());
    r26_target.address = "10.26.0.2".into();
    r26_target.username = "ops".into();
    r26_target.jump_host = Some(r26_jump.id);
    r26_target.host_fingerprint = Some("SHA256:t-fp".into());
    let r26_snap = Arc::new(vec![r26_jump.clone(), r26_target.clone()]);
    r26_store.hosts = (*r26_snap).clone();
    let j_key = crate::vault_hosts::ItemKey::bitwarden(r26_jump.id);
    let j_r2 = crate::vault_hosts::HostFacts {
        alias: r26_jump.alias.clone(),
        protocol: r26_jump.protocol,
        address: r26_jump.address.clone(),
        port: r26_jump.port,
        username: "ops-new".into(),
        description: String::new(),
        tags: Vec::new(),
        revision: "2026-01-03T00:00:00Z".into(),
    };
    let u_jump = ProbeUpdate {
        target_id: Some(r26_jump.id),
        snapshot: Arc::clone(&r26_snap),
        refreshed: vec![(j_key.clone(), j_r2.clone(), true)],
        verified: vec![VerifiedHostKey {
            host_id: r26_jump.id,
            alias: r26_jump.alias.clone(),
            fingerprint: "SHA256:j-fp".into(),
            algorithm: "ssh-ed25519".into(),
            verified_at_unix: 400,
        }],
    };
    let u_target = ProbeUpdate {
        target_id: Some(r26_target.id),
        snapshot: Arc::clone(&r26_snap),
        refreshed: vec![(j_key.clone(), j_r2.clone(), true)],
        verified: vec![VerifiedHostKey {
            host_id: r26_target.id,
            alias: r26_target.alias.clone(),
            fingerprint: "SHA256:t-fp".into(),
            algorithm: "ssh-ed25519".into(),
            verified_at_unix: 400,
        }],
    };
    let (batch_changed, batch_stale) = merge_probe_batch(&mut r26_store, &[u_jump, u_target]);
    assert!(batch_changed);
    assert!(
        batch_stale.is_empty(),
        "M2: shared refreshed jump host must not mark sibling target stale"
    );
    assert!(r26_store.hosts[0].verified);
    assert!(r26_store.hosts[1].verified);

    // A rejected older refresh (bob at R2 when store already
    // advanced to alice at R3) must NOT verify alice using bob's probe.
    let mut r26_m3_store = HostStore::default();
    r26_m3_store.bitwarden.enabled = true;
    r26_m3_store.bitwarden.cli_path = Some(PathBuf::from("C:/bw/bw.exe"));
    r26_m3_store.bitwarden.profile = Some(Default::default());
    let mut r26_m3_live = r26_jump.clone();
    r26_m3_live.verified = false;
    r26_m3_live.vault.as_mut().unwrap().revision_date = "2026-01-05T00:00:00Z".into();
    r26_m3_store.hosts = vec![r26_m3_live];
    let rejected_probe = ProbeUpdate {
        target_id: Some(r26_jump.id),
        snapshot: Arc::new(vec![r26_jump.clone()]),
        refreshed: vec![(j_key, j_r2, true)],
        verified: vec![VerifiedHostKey {
            host_id: r26_jump.id,
            alias: r26_jump.alias.clone(),
            fingerprint: "SHA256:j-fp".into(),
            algorithm: "ssh-ed25519".into(),
            verified_at_unix: 450,
        }],
    };
    let (m3_changed, m3_stale) = merge_probe_updates(&mut r26_m3_store, &rejected_probe);
    assert!(!m3_changed);
    assert_eq!(m3_stale, Some(r26_jump.id));
    assert!(
        !r26_m3_store.hosts[0].verified,
        "M3: rejected R2 refresh (ops-new) must never verify R3 live host (ops)"
    );

    // `stored_matches_mirrored_edit` accepts refresh-driven
    // `allow_empty_vault_password: true -> false` when the pending edit set
    // a populated password.
    let mut r27_orig = vault_np.clone();
    r27_orig.advanced.allow_empty_vault_password = true;
    let mut r27_planned = r27_orig.clone();
    r27_planned.advanced.allow_empty_vault_password = false;
    r27_planned.advanced.network_device = true;
    r27_planned.vault.as_mut().unwrap().revision_date = "2026-01-06T00:00:00Z".into();
    let mut r27_stored = r27_orig.clone();
    r27_stored.advanced.allow_empty_vault_password = false;
    r27_stored.vault.as_mut().unwrap().revision_date = "2026-01-06T00:00:00Z".into();
    assert!(
        stored_matches_mirrored_edit(
            &r27_stored,
            &r27_orig,
            &r27_planned,
            crate::storage::VaultSecurityFloor::default(),
            false,
        ),
        "R27 M2: mirrored edit retry must accept refresh-cleared allow_empty_vault_password"
    );

    // `install_store_snapshot` preserves an active
    // `fingerprint_prompt` when its target host is unchanged across an
    // unrelated store update, and clears it if the target host changed.
    let mut fp_host = HostProfile::new("fp-keep".into());
    fp_host.address = "10.27.0.1".into();
    fp_host.username = "ops".into();
    let mut fp_app = tests::metadata_test_app(&context, "en", fp_host.clone());
    fp_app.fingerprint_prompt = Some(FingerprintPrompt {
        host_id: fp_host.id,
        alias: fp_host.alias.clone(),
        expected: None,
        observed: "SHA256:new".into(),
        expected_algorithm: None,
        observed_algorithm: Some("ssh-ed25519".into()),
        observed_endpoint: Some((fp_host.address.clone(), fp_host.port)),
        retry_test: None,
        retry_not_before: None,
        close_after_choice: true,
    });
    let mut unrelated_store = fp_app.store.clone();
    unrelated_store.hosts.push(HostProfile::new("other".into()));
    fp_app.apply_reloaded_store(unrelated_store, false, false);
    assert!(
        fp_app.fingerprint_prompt.is_some(),
        "R27 M4: unrelated store snapshot must preserve unchanged fingerprint prompt"
    );
    let mut changed_store = fp_app.store.clone();
    changed_store.hosts[0].address = "10.27.0.99".into();
    fp_app.apply_reloaded_store(changed_store, false, false);
    assert!(
        fp_app.fingerprint_prompt.is_none(),
        "R27 M4: target endpoint change must clear stale fingerprint prompt"
    );
}

#[test]
fn codex_editor_rejects_hidden_and_unknown_jump_prefill_without_mutating_store() {
    if !tests::in_isolated_store(
        "ui::persistence_confirmation_tests::codex_editor_rejects_hidden_and_unknown_jump_prefill_without_mutating_store",
    ) {
        return;
    }
    let mut visible_jump = HostProfile::new("visible-jump".into());
    visible_jump.address = "10.31.0.1".into();
    visible_jump.username = "ops".into();
    visible_jump.verified = true;

    let mut hidden_jump = HostProfile::new("hidden-jump".into());
    hidden_jump.address = "10.31.0.2".into();
    hidden_jump.username = "ops".into();
    hidden_jump.verified = true;
    hidden_jump.advanced.codex_hidden = true;

    let mut existing = HostProfile::new("existing-target".into());
    existing.address = "10.31.0.3".into();
    existing.username = "ops".into();
    existing.jump_host = Some(visible_jump.id);

    let mut store = HostStore::default();
    store.hosts = vec![visible_jump.clone(), hidden_jump.clone(), existing.clone()];
    store.save().unwrap();

    let context = eframe::CreationContext::_new_kittest(egui::Context::default());

    // Hidden jump host for a new profile must be rejected before persisting
    // anything, with the same non-disclosing error shape as an unknown jump,
    // and propagate a structured error callback for MCP.
    let hidden_result_path = crate::storage::data_directory()
        .unwrap()
        .join("hidden-jump-result.json");
    let hidden_new = HostsApp::new(
        &context,
        LaunchOptions {
            codex_edit: true,
            prefill: Prefill {
                alias: Some("new-direct-leak".into()),
                address: Some("10.31.0.9".into()),
                username: Some("ops".into()),
                jump_alias: Some("hidden-jump".into()),
                ..Default::default()
            },
            result_path: Some(hidden_result_path.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(hidden_new.editor.is_none());
    assert!(hidden_new.close_after_startup_error);
    assert_eq!(hidden_new.status.kind, StatusKind::Error);
    assert!(hidden_new.status.text.contains("ALIAS_NOT_FOUND"));
    assert!(!hidden_new.status.text.contains("HOST_HIDDEN"));
    drop(hidden_new);
    let hidden_cb: serde_json::Value =
        serde_json::from_slice(&fs::read(&hidden_result_path).unwrap()).unwrap();
    assert_eq!(hidden_cb["status"], "error");
    assert_eq!(hidden_cb["error_code"], "ALIAS_NOT_FOUND");
    assert_eq!(
        hidden_cb["error_message"],
        "No saved host is named hidden-jump."
    );
    assert!(!should_replace_callback("error", "cancelled"));
    assert!(
        HostStore::load()
            .unwrap()
            .find_alias("new-direct-leak")
            .is_none(),
        "rejected jump prefill must never persist a direct-connection profile"
    );

    let unknown_new = HostsApp::new(
        &context,
        LaunchOptions {
            codex_edit: true,
            prefill: Prefill {
                alias: Some("new-unknown-jump".into()),
                jump_alias: Some("missing-jump".into()),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(unknown_new.editor.is_none());
    assert_eq!(unknown_new.status.kind, StatusKind::Error);
    assert!(unknown_new.status.text.contains("ALIAS_NOT_FOUND"));
    assert!(
        HostStore::load()
            .unwrap()
            .find_alias("new-unknown-jump")
            .is_none()
    );

    // Hidden jump host prefill for an existing profile must reject before
    // opening/clearing the existing jump route.
    let hidden_existing = HostsApp::new(
        &context,
        LaunchOptions {
            codex_edit: true,
            prefill: Prefill {
                alias: Some("existing-target".into()),
                jump_alias: Some("hidden-jump".into()),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(hidden_existing.editor.is_none());
    assert_eq!(hidden_existing.status.kind, StatusKind::Error);
    assert_eq!(
        HostStore::load()
            .unwrap()
            .find_alias("existing-target")
            .unwrap()
            .jump_host,
        Some(visible_jump.id)
    );

    // Hidden primary host must also emit a structured
    // `HOST_HIDDEN` error callback and close immediately instead of leaving
    // MCP waiting on an open rejected window.
    let hidden_primary_result = crate::storage::data_directory()
        .unwrap()
        .join("hidden-primary-result.json");
    let hidden_primary = HostsApp::new(
        &context,
        LaunchOptions {
            codex_edit: true,
            prefill: Prefill {
                alias: Some("hidden-jump".into()),
                ..Default::default()
            },
            result_path: Some(hidden_primary_result.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(hidden_primary.editor.is_none());
    assert!(hidden_primary.close_after_startup_error);
    drop(hidden_primary);
    let primary_cb: serde_json::Value =
        serde_json::from_slice(&fs::read(&hidden_primary_result).unwrap()).unwrap();
    assert_eq!(primary_cb["status"], "error");
    assert_eq!(primary_cb["error_code"], "HOST_HIDDEN");

    // A visible served jump host still resolves normally.
    let ok_new = HostsApp::new(
        &context,
        LaunchOptions {
            codex_edit: true,
            prefill: Prefill {
                alias: Some("new-via-visible".into()),
                address: Some("10.31.0.10".into()),
                username: Some("ops".into()),
                jump_alias: Some("visible-jump".into()),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        ok_new.editor.as_ref().unwrap().profile.jump_host,
        Some(visible_jump.id)
    );
}

#[test]
fn clean_stale_editor_reloads_on_host_changed_while_preserving_dirty_and_deleted_editors() {
    if !tests::in_isolated_store(
        "ui::persistence_confirmation_tests::clean_stale_editor_reloads_on_host_changed_while_preserving_dirty_and_deleted_editors",
    ) {
        return;
    }
    let mut host = HostProfile::new("solo-host".into());
    host.address = "10.31.1.1".into();
    host.username = "ops".into();
    host.ssh_auth = SshAuth::SshAgent;
    host.description = "initial".into();

    let mut store = HostStore::default();
    store.hosts = vec![host.clone()];
    store.save().unwrap();

    let context = eframe::CreationContext::_new_kittest(egui::Context::default());
    let mut app = HostsApp::new(&context, LaunchOptions::default()).unwrap();
    assert_eq!(app.selected, Some(host.id));
    assert!(!app.editor.as_ref().unwrap().has_unsaved_changes());

    // External update changes description while main GUI editor is clean.
    let mut external = HostStore::load().unwrap();
    external.hosts[0].description = "updated externally".into();
    external.save().unwrap();

    // First Save aborts for review (`host_changed`) and reloads the clean
    // editor with the updated host so subsequent Save/Test are unblocked.
    let first_err = app.plan_editor_save().err().unwrap();
    assert_eq!(first_err, app.catalog.text("host_changed"));
    let reloaded = app.editor.as_ref().unwrap();
    assert_eq!(reloaded.profile.description, "updated externally");
    assert!(reloaded.matches_stored_original(&app.store));
    assert!(
        app.plan_editor_save().is_ok(),
        "second Save after clean reload must succeed instead of staying stuck"
    );
    drop(app);

    // Clean vault host also reloads on Test (`unchanged_vault_host` path).
    let mut vault_host = HostProfile::new("vault-solo".into());
    vault_host.address = "10.31.1.2".into();
    vault_host.username = "ops".into();
    vault_host.ssh_auth = SshAuth::Password;
    vault_host.description = "v1".into();
    vault_host.vault = Some(VaultHostRef {
        item_id: vault_host.id,
        item_name: "vault-solo".into(),
        revision_date: "1".into(),
        provider: VaultProvider::OnePassword,
        external_id: Some("op-item-1".into()),
        metadata_complete: true,
    });
    let mut vstore = HostStore::load().unwrap();
    vstore.onepassword.enabled = true;
    vstore.onepassword.account = Some(crate::model::OnePasswordAccount {
        account_id: "acct-1".into(),
        vault_id: "vault-1".into(),
        vault_name: "Infra".into(),
        ..Default::default()
    });
    vstore.hosts = vec![vault_host.clone()];
    vstore.save().unwrap();

    let mut vapp = HostsApp::new(&context, LaunchOptions::default()).unwrap();
    assert_eq!(vapp.selected, Some(vault_host.id));
    let mut vext = HostStore::load().unwrap();
    vext.hosts[0].description = "v2".into();
    vext.save().unwrap();
    vapp.start_test();
    assert_eq!(vapp.status.kind, StatusKind::Error);
    assert_eq!(vapp.status.text, vapp.catalog.text("host_changed"));
    let vreloaded = vapp.editor.as_ref().unwrap();
    assert_eq!(vreloaded.profile.description, "v2");
    assert!(vreloaded.matches_stored_original(&vapp.store));

    // Vault tag autosave after an actual tag
    // widget mutation (`editor.profile.tags` modified before `save_tags()`)
    // on a host whose SSH fingerprint changed externally at the same vault
    // revision must reload the host (when tag edit was the only change) and
    // report `host_changed` without dispatching a vault write, while
    // preserving pre-existing non-tag drafts.
    let mut vext_tag = HostStore::load().unwrap();
    vext_tag.hosts[0].tags = vec!["prod".into()];
    vext_tag.save().unwrap();
    vapp.select(vault_host.id);
    let _ = vapp.refresh_hosts();
    assert_eq!(vapp.editor.as_ref().unwrap().profile.tags, vec!["prod"]);

    let mut vext_fp = HostStore::load().unwrap();
    vext_fp.hosts[0].host_fingerprint = Some("SHA256:rotated-fp".into());
    vext_fp.save().unwrap();
    // Simulate clicking the tag chip to remove "prod" before `save_tags()`.
    vapp.editor.as_mut().unwrap().profile.tags.clear();
    vapp.save_tags();
    assert_eq!(vapp.status.kind, StatusKind::Warning);
    assert_eq!(vapp.status.text, vapp.catalog.text("host_changed"));
    assert!(!vapp.vault_job_running());
    assert_eq!(
        vapp.editor
            .as_ref()
            .unwrap()
            .profile
            .host_fingerprint
            .as_deref(),
        Some("SHA256:rotated-fp")
    );
    assert_eq!(vapp.editor.as_ref().unwrap().profile.tags, vec!["prod"]);

    // Pre-existing non-tag draft edits are preserved while still aborting
    // the stale tag write.
    vapp.editor.as_mut().unwrap().profile.description = "keep draft".into();
    let mut vext_fp2 = HostStore::load().unwrap();
    vext_fp2.hosts[0].host_fingerprint = Some("SHA256:rotated-fp-2".into());
    vext_fp2.save().unwrap();
    vapp.editor.as_mut().unwrap().profile.tags.clear();
    vapp.save_tags();
    assert_eq!(vapp.status.text, vapp.catalog.text("host_changed"));
    assert!(!vapp.vault_job_running());
    assert_eq!(
        vapp.editor.as_ref().unwrap().profile.description,
        "keep draft"
    );

    // Hosts queued in `pending_mirror_cleanups`
    // stay locked against single actions, Test All, and Batch Delete, and
    // deferred cleanup retains a mirror whose SSH fingerprint changed even
    // when all other fields and vault revision are identical.
    vapp.retain_pending_mirror_cleanups(&[transfer::DeletedVaultItem {
        host: vext_fp.hosts[0].clone(),
        secret_hash: None,
    }]);
    assert!(vapp.editor_locked_by_vault_job(vault_host.id));
    vapp.save_tags();
    assert_eq!(vapp.status.text, vapp.catalog.text("busy"));
    assert!(!vapp.vault_job_running());
    vapp.start_test();
    assert_eq!(vapp.status.text, vapp.catalog.text("busy"));
    vapp.start_all_tests();
    assert_eq!(vapp.status.text, vapp.catalog.text("busy"));
    assert!(!vapp.testing_all);
    vapp.run_all_tests();
    assert_eq!(vapp.status.text, vapp.catalog.text("busy"));
    assert!(!vapp.testing_all);
    vapp.open_delete_prompt();
    assert!(!vapp.delete_prompt);
    vapp.batch_selected.insert(vault_host.id);
    vapp.request_batch_delete();
    assert_eq!(vapp.status.text, vapp.catalog.text("busy"));
    assert!(!vapp.batch_delete_prompt);
    vapp.batch_delete_snapshot = Some((
        vec![transfer::ConfirmedLocalDelete {
            host: vext_fp2.hosts[0].clone(),
            secret_hash: [0; 32],
        }],
        Vec::new(),
    ));
    vapp.remove_batch();
    assert_eq!(vapp.status.text, vapp.catalog.text("busy"));
    assert!(!vapp.vault_job_running());

    // Deferred mirror cleanup must retain the mirror when a
    // concurrent SSH fingerprint change occurred at the same vault revision.
    vapp.mirror_cleanup_retry_at = None;
    vapp.retry_pending_mirror_cleanups();
    assert!(vapp.pending_mirror_cleanups.is_empty());
    assert_eq!(
        HostStore::load()
            .unwrap()
            .hosts
            .iter()
            .find(|h| h.id == vault_host.id)
            .and_then(|h| h.host_fingerprint.as_deref()),
        Some("SHA256:rotated-fp-2"),
        "R33 M3: deferred cleanup must retain mirror after concurrent fingerprint change"
    );
    // Final vault delete local guard (`acquire_delete_local_guards`)
    // must also reject with `HostChanged` when ONLY `host_fingerprint`
    // changed concurrently, while allowing verification-only timestamp bumps;
    // and empty-revision `drop_mirror` must likewise preserve changed fingerprints.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let op_pair = ("acct-1".to_owned(), "vault-1".to_owned());
    let op_pin = crate::vault_hosts::TransferTargetPin {
        provider: VaultProvider::OnePassword,
        pinned_bw: None,
        pinned_op: Some(&op_pair),
    };
    let guard_fp_mismatch = crate::vault_hosts::DeleteLocalGuard {
        confirmed_profile: Some(vext_fp.hosts[0].clone()),
        ..Default::default()
    };
    assert!(matches!(
        rt.block_on(crate::vault_hosts::acquire_delete_local_guards(
            &op_pin,
            vault_host.id,
            &guard_fp_mismatch,
        )),
        Err(crate::vault_hosts::VaultPreflightError::HostChanged)
    ));
    let mut expected_ver_only = vext_fp2.hosts[0].clone();
    expected_ver_only.verified = true;
    expected_ver_only.host_key_last_verified_unix = Some(999);
    let guard_ver_only = crate::vault_hosts::DeleteLocalGuard {
        confirmed_profile: Some(expected_ver_only),
        ..Default::default()
    };
    assert!(
        rt.block_on(crate::vault_hosts::acquire_delete_local_guards(
            &op_pin,
            vault_host.id,
            &guard_ver_only,
        ))
        .is_ok(),
        "verification-only timestamp difference must still pass delete guard"
    );
    let mut empty_rev_store = HostStore::load().unwrap();
    empty_rev_store.hosts[0]
        .vault
        .as_mut()
        .unwrap()
        .revision_date
        .clear();
    empty_rev_store.save().unwrap();
    let mut empty_rev_old_fp = empty_rev_store.hosts[0].clone();
    empty_rev_old_fp.host_fingerprint = Some("SHA256:old-fp".into());
    let op_dest =
        crate::storage::VaultDestination::current_for(&empty_rev_store, VaultProvider::OnePassword)
            .unwrap();
    crate::vault_hosts::drop_mirror(&op_dest, &empty_rev_old_fp);
    assert!(
        HostStore::load()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.id == vault_host.id),
        "empty-revision drop_mirror must preserve mirror after concurrent fingerprint change"
    );
    drop(vapp);

    // Dirty editor must still be preserved across external changes.
    let mut dstore = HostStore::load().unwrap();
    dstore.hosts = vec![host.clone()];
    dstore.save().unwrap();
    let mut dapp = HostsApp::new(&context, LaunchOptions::default()).unwrap();
    dapp.editor.as_mut().unwrap().profile.description = "unsaved local draft".into();
    let mut dext = HostStore::load().unwrap();
    dext.hosts[0].description = "remote edit".into();
    dext.save().unwrap();
    let dirty_err = dapp.plan_editor_save().err().unwrap();
    assert_eq!(dirty_err, dapp.catalog.text("host_changed"));
    assert_eq!(
        dapp.editor.as_ref().unwrap().profile.description,
        "unsaved local draft"
    );
    drop(dapp);

    // Externally deleted host must still be preserved in a clean editor
    // rather than silently switching to another host.
    let mut other = HostProfile::new("other-host".into());
    other.address = "10.31.1.3".into();
    other.username = "ops".into();
    other.ssh_auth = SshAuth::SshAgent;
    let mut del_store = HostStore::load().unwrap();
    del_store.hosts = vec![host.clone(), other.clone()];
    del_store.save().unwrap();
    let mut del_app = HostsApp::new(&context, LaunchOptions::default()).unwrap();
    assert_eq!(del_app.selected, Some(host.id));
    let mut removed = HostStore::load().unwrap();
    removed.hosts.retain(|candidate| candidate.id != host.id);
    removed.save().unwrap();
    let del_err = del_app.plan_editor_save().err().unwrap();
    assert_eq!(del_err, del_app.catalog.text("host_changed"));
    assert_eq!(del_app.editor.as_ref().unwrap().profile.id, host.id);
}
