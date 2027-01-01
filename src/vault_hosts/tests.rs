use super::guards::recompute_temporary_mirror_bits;
use super::*;
use crate::storage::HostStore;

#[test]
fn an_approved_call_refuses_a_target_the_vault_moved_after_approval() {
    let shown = HostProfile {
        alias: "web".into(),
        address: "10.0.0.5".into(),
        port: 22,
        username: "alice".into(),
        ..HostProfile::default()
    };
    assert!(keep_approved_target(&shown, &shown.clone(), true).is_ok());
    let moves = [
        HostProfile {
            username: "root".into(),
            ..shown.clone()
        },
        HostProfile {
            address: "10.0.0.6".into(),
            ..shown.clone()
        },
        HostProfile {
            port: 2222,
            ..shown.clone()
        },
        HostProfile {
            protocol: Protocol::Telnet,
            ..shown.clone()
        },
    ];
    for moved in &moves {
        let error = keep_approved_target(&shown, moved, true).unwrap_err();
        assert_eq!(error.code, "APPROVAL_TARGET_CHANGED");
        // Without an approval the vault item applies at once, as documented.
        assert!(keep_approved_target(&shown, moved, false).is_ok());
    }
}

fn facts(alias: &str, address: &str) -> HostFacts {
    HostFacts {
        alias: alias.to_owned(),
        protocol: Protocol::Ssh,
        address: address.to_owned(),
        port: 22,
        username: "u".to_owned(),
        description: String::new(),
        tags: Vec::new(),
        revision: "1".to_owned(),
    }
}

fn listed(provider: VaultProvider, id: u8, alias: &str) -> Listed {
    let host_facts = facts(alias, "h");
    Listed {
        key: ItemKey {
            provider,
            id: Uuid::from_u128(u128::from(id)),
            external_id: (provider == VaultProvider::OnePassword).then(|| format!("op{id}")),
        },
        name: alias.to_owned(),
        revision: host_facts.revision.clone(),
        facts: Ok(host_facts),
    }
}

#[test]
fn tags_and_descriptions_are_normalized() {
    assert_eq!(parse_tags(" a,b;c\nd  e "), ["a", "b", "c", "d", "e"]);
    assert_eq!(
        format_tags(&["b".to_owned(), "a".to_owned(), "b".to_owned()]),
        "b, a"
    );
    assert_eq!(
        normalize_description(" front door \r\nsecond "),
        "front door \nsecond"
    );
}

#[test]
fn reconcile_keeps_to_its_own_provider() {
    let mut store = HostStore::default();
    store.hosts.push(HostProfile::new("local".to_owned()));
    let bitwarden = vec![listed(VaultProvider::Bitwarden, 1, "shared-name")];
    assert!(reconcile(&mut store, VaultProvider::Bitwarden, bitwarden).changed);

    let onepassword = vec![
        listed(VaultProvider::OnePassword, 2, "Shared-Name"),
        listed(VaultProvider::OnePassword, 3, "LOCAL"),
        listed(VaultProvider::OnePassword, 4, "op-only"),
    ];
    let result = reconcile(&mut store, VaultProvider::OnePassword, onepassword);
    assert_eq!(result.hosts, 1);
    assert_eq!(
        result.problems,
        vec![
            ("Shared-Name".to_owned(), ItemProblem::NameTaken),
            ("LOCAL".to_owned(), ItemProblem::NameTaken),
        ]
    );
    let op = store.find_alias("op-only").unwrap();
    assert_eq!(op.vault_provider(), Some(VaultProvider::OnePassword));
    assert_eq!(op.vault().unwrap().external_id.as_deref(), Some("op4"));

    // An empty 1Password listing removes only 1Password mirrors.
    let gone = reconcile(&mut store, VaultProvider::OnePassword, Vec::new());
    assert!(gone.changed);
    assert!(store.find_alias("shared-name").unwrap().is_bitwarden_host());
    assert!(store.find_alias("local").is_some());
    assert!(store.find_alias("op-only").is_none());
}

#[test]
fn older_stores_read_as_bitwarden_and_are_written_unchanged() {
    let old = r#"{"item_id":"00000000-0000-0000-0000-000000000009","item_name":"box","revision_date":"r"}"#;
    let read: VaultHostRef = serde_json::from_str(old).unwrap();
    assert_eq!(read.provider, VaultProvider::Bitwarden);
    assert_eq!(read.external_id, None);
    assert_eq!(serde_json::to_string(&read).unwrap(), old);

    let op = VaultHostRef {
        provider: VaultProvider::OnePassword,
        external_id: Some("abc".to_owned()),
        ..read
    };
    let written = serde_json::to_string(&op).unwrap();
    assert!(written.contains(r#""provider":"onepassword""#));
    assert_eq!(serde_json::from_str::<VaultHostRef>(&written).unwrap(), op);
}

#[test]
fn a_moved_endpoint_drops_the_trust_and_local_state_survives() {
    let item = ItemKey::bitwarden(Uuid::from_u128(9));
    let mut host = mirror(&facts("box", "10.0.0.5"), &item);
    assert_eq!(host.id, item.id);
    host.advanced.require_call_approval = true;
    host.host_fingerprint = Some("SHA256:old".to_owned());
    host.verified = true;
    assert!(!apply(&facts("box", "10.0.0.5"), &item, &mut host));
    assert!(host.verified);
    assert!(apply(&facts("box", "10.0.0.6"), &item, &mut host));
    assert!(!host.verified && host.host_fingerprint.is_none());
    assert!(host.advanced.require_call_approval);
}

#[test]
fn a_revision_is_the_same_after_the_server_rounds_it() {
    assert_eq!(revision_millis("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        revision_millis("2000-03-01T00:00:01.5Z"),
        Some(951_868_801_500)
    );
    // A write's reply and the next read of the same edit.
    assert!(same_revision(
        "2026-11-07T12:35:03.9233333Z",
        "2026-11-07T12:35:03.922Z"
    ));
    assert!(same_revision(
        "2026-11-07T12:00:14.88Z",
        "2026-11-07T12:00:14.879Z"
    ));
    assert!(!same_revision(
        "2026-11-07T12:35:04.9233333Z",
        "2026-11-07T12:35:03.922Z"
    ));
    // Counters compare as they are.
    assert!(same_revision("7", "7"));
    assert!(!same_revision("8", "7"));
    for odd in [
        "",
        "7",
        "2026-11-07 12:35:03Z",
        "2026-11-07T12:35:03",
        "2026-13-07T12:35:03Z",
        "2026-11-07T12:35:03.Z",
        "2026-11-07T12:35:03.9x3Z",
        "+026-11-07T12:35:03Z",
    ] {
        assert_eq!(revision_millis(odd), None, "{odd}");
    }
}

#[test]
fn every_provider_writes_only_over_the_revision_it_read() {
    assert!(
        check_revision("", None).is_ok(),
        "a write that read nothing"
    );
    assert!(check_revision("7", Some("7")).is_ok());
    assert!(matches!(
        check_revision("7", Some("8")),
        Err(WriteFailure::Conflict)
    ));
    assert!(matches!(
        check_revision("7", None),
        Err(WriteFailure::Conflict)
    ));
    assert!(check_revision("2026-11-07T12:35:03.922Z", Some("2026-11-07T12:35:03.923Z")).is_ok());
    assert!(matches!(
        check_revision("2026-11-07T12:35:03.922Z", Some("2026-11-07T12:36:00.000Z")),
        Err(WriteFailure::Conflict)
    ));
}

#[test]
fn a_rounded_revision_leaves_the_mirror_as_it_is() {
    let written = HostFacts {
        revision: "2026-11-07T12:35:03.922Z".to_owned(),
        ..facts("box", "10.0.0.5")
    };
    let read = HostFacts {
        revision: "2026-11-07T12:35:03.923Z".to_owned(),
        ..written.clone()
    };
    let item = ItemKey::bitwarden(Uuid::from_u128(9));
    let mut host = mirror(&written, &item);
    assert!(!apply(&read, &item, &mut host));
    assert_eq!(host.vault.as_ref().unwrap().revision_date, written.revision);

    let later = HostFacts {
        revision: "2026-11-07T12:40:00.000Z".to_owned(),
        ..written.clone()
    };
    assert!(apply(&later, &item, &mut host));
    assert_eq!(host.vault.as_ref().unwrap().revision_date, later.revision);
}

#[test]
fn admitted_access_revalidates_visibility_and_approval_requirements_for_mcp() {
    let shown = mirror(
        &facts("box", "10.0.0.5"),
        &ItemKey::bitwarden(Uuid::from_u128(1)),
    );
    let mut hidden = shown.clone();
    hidden.advanced.codex_hidden = true;
    assert_eq!(
        check_admitted_access(&shown, &hidden, true, true)
            .unwrap_err()
            .code,
        "HOST_HIDDEN"
    );
    // GUI calls (`enforce_mcp_policy == false`) may still inspect hidden hosts.
    assert!(check_admitted_access(&shown, &hidden, false, false).is_ok());

    let mut tightened = shown.clone();
    tightened.advanced.require_call_approval = true;
    assert_eq!(
        check_admitted_access(&shown, &tightened, true, false)
            .unwrap_err()
            .code,
        "APPROVAL_TARGET_CHANGED"
    );
    assert!(check_admitted_access(&shown, &tightened, true, true).is_ok());

    // Vault-backed Telnet hosts never enforce SSH-only call approval.
    let mut telnet = tightened.clone();
    telnet.protocol = Protocol::Telnet;
    assert!(check_admitted_access(&telnet, &telnet, true, false).is_ok());
    let mut hidden_telnet = telnet.clone();
    hidden_telnet.advanced.codex_hidden = true;
    assert_eq!(
        check_admitted_access(&telnet, &hidden_telnet, true, false)
            .unwrap_err()
            .code,
        "HOST_HIDDEN"
    );

    // Local alias, endpoint, or username drift is rejected
    // during MCP admission even when `approved == false`.
    let local_dev = HostProfile {
        alias: "dev".into(),
        protocol: Protocol::Telnet,
        address: "10.0.0.10".into(),
        port: 23,
        username: "ops".into(),
        ..HostProfile::default()
    };
    assert!(check_admitted_access(&local_dev, &local_dev, true, false).is_ok());
    for mutated in [
        HostProfile {
            alias: "prod".into(),
            ..local_dev.clone()
        },
        HostProfile {
            address: "10.0.0.99".into(),
            ..local_dev.clone()
        },
        HostProfile {
            port: 2323,
            ..local_dev.clone()
        },
        HostProfile {
            username: "root".into(),
            ..local_dev.clone()
        },
    ] {
        assert_eq!(
            check_admitted_access(&local_dev, &mutated, true, false)
                .unwrap_err()
                .code,
            "APPROVAL_TARGET_CHANGED"
        );
    }
}

#[test]
fn overlapping_pending_creates_merge_endpoint_restrictions_despite_alias_match() {
    // `alpha` at X (hidden) renamed remotely to
    // `beta` while `beta` at Y OR at the SAME endpoint X (approval-only)
    // never materialized. Discovered `beta` at X must inherit BOTH
    // restrictions and preserve ambiguous tokens.
    for beta_address in ["10.50.0.2", "10.50.0.1"] {
        let mut store = HostStore::default();
        store
            .pending_vault_security_floors
            .push(crate::storage::PendingVaultSecurityFloor {
                token: Uuid::new_v4(),
                item_id: None,
                base_revision: None,
                written_revision: None,
                destination: None,
                provider: VaultProvider::Bitwarden,
                alias: "alpha".into(),
                protocol: Protocol::Ssh,
                address: "10.50.0.1".into(),
                port: 22,
                username: "ops".into(),
                floor: crate::storage::VaultSecurityFloor {
                    codex_hidden: true,
                    require_call_approval: false,
                },
            });
        store
            .pending_vault_security_floors
            .push(crate::storage::PendingVaultSecurityFloor {
                token: Uuid::new_v4(),
                item_id: None,
                base_revision: None,
                written_revision: None,
                destination: None,
                provider: VaultProvider::Bitwarden,
                alias: "beta".into(),
                protocol: Protocol::Ssh,
                address: beta_address.into(),
                port: 22,
                username: "ops".into(),
                floor: crate::storage::VaultSecurityFloor {
                    codex_hidden: false,
                    require_call_approval: true,
                },
            });
        let key = ItemKey::bitwarden(Uuid::from_u128(42));
        let discovered = HostFacts {
            alias: "beta".into(),
            protocol: Protocol::Ssh,
            address: "10.50.0.1".into(),
            port: 22,
            username: "ops".into(),
            description: String::new(),
            tags: Vec::new(),
            revision: "rev-1".into(),
        };
        reconcile(
            &mut store,
            VaultProvider::Bitwarden,
            vec![Listed {
                key: key.clone(),
                name: "beta".into(),
                revision: discovered.revision.clone(),
                facts: Ok(discovered),
            }],
        );
        let host = store.hosts.iter().find(|h| h.id == key.id).unwrap();
        assert!(host.advanced.codex_hidden, "beta_address={beta_address}");
        assert!(
            host.advanced.require_call_approval,
            "beta_address={beta_address}"
        );
        assert_eq!(
            store.pending_vault_security_floors.len(),
            2,
            "ambiguous pending tokens stay until ownership is clear"
        );
    }
}

#[test]
fn superseded_pending_floors_are_pruned_without_dropping_active_writers() {
    // A verified save 2 -> 3 clears ONLY
    // demonstrably older base revision 1, while preserving active revision
    // 2, newer concurrent revision 4, and unparseable revisions.
    let item_id = Uuid::new_v4();
    let abandoned = Uuid::new_v4();
    let active = Uuid::new_v4();
    let newer = Uuid::new_v4();
    let unknown = Uuid::new_v4();
    let own = Uuid::new_v4();
    let mut store = HostStore::default();
    for (token, base_revision) in [
        (abandoned, Some("1".to_owned())),
        (active, Some("2".to_owned())),
        (newer, Some("4".to_owned())),
        (unknown, Some("opaque-rev".to_owned())),
        (own, Some("2".to_owned())),
    ] {
        store
            .pending_vault_security_floors
            .push(crate::storage::PendingVaultSecurityFloor {
                token,
                item_id: Some(item_id),
                base_revision,
                written_revision: None,
                destination: None,
                provider: VaultProvider::OnePassword,
                alias: "router".into(),
                protocol: Protocol::Ssh,
                address: "10.60.0.1".into(),
                port: 22,
                username: "admin".into(),
                floor: crate::storage::VaultSecurityFloor {
                    codex_hidden: true,
                    require_call_approval: false,
                },
            });
    }
    prune_superseded_pending_floors(&mut store, item_id, Some(own), Some("2"), Some("3"));
    let remaining: Vec<Uuid> = store
        .pending_vault_security_floors
        .iter()
        .map(|entry| entry.token)
        .collect();
    assert_eq!(remaining, vec![active, newer, unknown]);

    // An earlier unrestricted commit (1 -> 2) is rejected when
    // another writer has already recorded `written_revision = "3"`.
    let mut h5_store = HostStore::default();
    let token_b = Uuid::new_v4();
    h5_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: token_b,
            item_id: Some(item_id),
            base_revision: Some("2".to_owned()),
            written_revision: Some("3".to_owned()),
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "router".into(),
            protocol: Protocol::Ssh,
            address: "10.60.0.1".into(),
            port: 22,
            username: "admin".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    assert_eq!(
        commit_vault_security_floors(&mut h5_store, item_id, None, Some("1"), Some("2"), false,),
        Err(VaultPreflightError::HostChanged)
    );
    // Writer B's own commit (2 -> 3) succeeds and clears its own token.
    assert_eq!(
        commit_vault_security_floors(
            &mut h5_store,
            item_id,
            Some(token_b),
            Some("2"),
            Some("3"),
            false,
        ),
        Ok(())
    );
    assert!(h5_store.pending_vault_security_floors.is_empty());
}

#[test]
fn round15_calendar_revisions_baseline_reconcile_and_promoted_floor_retirement() {
    // Invalid calendar dates are rejected instead of normalized.
    assert!(!revision_is_strictly_older(
        "2026-02-31T00:00:00Z",
        "2026-03-10T00:00:00Z"
    ));
    assert!(!revision_is_strictly_older(
        "2026-02-29T00:00:00Z",
        "2026-03-01T00:00:00Z"
    ));
    assert!(!revision_is_strictly_older(
        "1900-02-29T00:00:00Z",
        "1900-03-01T00:00:00Z"
    ));
    assert!(!revision_is_strictly_older(
        "2026-04-31T00:00:00Z",
        "2026-05-01T00:00:00Z"
    ));
    assert!(revision_is_strictly_older(
        "2024-02-29T00:00:00Z",
        "2024-03-01T00:00:00Z"
    ));
    assert!(revision_is_strictly_older(
        "2000-02-29T00:00:00Z",
        "2000-03-01T00:00:00Z"
    ));

    // Stale listing cannot drop a newly committed mirror or
    // downgrade an existing mirror to an older revision.
    let mut store = HostStore::default();
    let existing_key = ItemKey::onepassword("acct-1", "existing");
    let mut existing_v1 = facts("edge", "10.0.0.1");
    existing_v1.revision = "1".into();
    let mut existing_v2 = facts("edge-v2", "10.0.0.2");
    existing_v2.revision = "2".into();
    store.hosts.push(mirror(&existing_v1, &existing_key));
    let baseline = provider_mirror_baseline(&store, VaultProvider::OnePassword);

    // Concurrent process advances `existing` to v2 and commits a brand-new host.
    apply(&existing_v2, &existing_key, &mut store.hosts[0]);
    let newcomer_key = ItemKey::onepassword("acct-1", "newcomer");
    let mut newcomer_facts = facts("fresh", "10.0.0.9");
    newcomer_facts.revision = "1".into();
    let mut newcomer_host = mirror(&newcomer_facts, &newcomer_key);
    newcomer_host.private_key_path = "C:/keys/fresh".into();
    store.hosts.push(newcomer_host);

    let stale_result = reconcile_with_baseline(
        &mut store,
        VaultProvider::OnePassword,
        vec![Listed {
            key: existing_key.clone(),
            name: "edge".into(),
            revision: existing_v1.revision.clone(),
            facts: Ok(existing_v1),
        }],
        Some(&baseline),
    );
    assert_eq!(stale_result.hosts, 2);
    let kept_existing = store
        .hosts
        .iter()
        .find(|h| h.id == existing_key.id)
        .unwrap();
    assert_eq!(kept_existing.alias, "edge-v2");
    assert_eq!(kept_existing.vault().unwrap().revision_date, "2");
    let kept_newcomer = store
        .hosts
        .iter()
        .find(|h| h.id == newcomer_key.id)
        .unwrap();
    assert_eq!(kept_newcomer.private_key_path, "C:/keys/fresh");

    // A promoted floor (`written_revision = "2"`) is retired by
    // a verified superseding save `2 -> 3`, whereas an active unpromoted
    // writer starting from `base_revision = "2"` is preserved.
    let mut m8_store = HostStore::default();
    let m8_key = ItemKey::onepassword("acct-1", "m8");
    let mut m8_v3 = facts("m8", "10.1.0.1");
    m8_v3.revision = "3".into();
    let mut m8_mirror = mirror(&m8_v3, &m8_key);
    m8_mirror.advanced.codex_hidden = false;
    m8_store.hosts.push(m8_mirror);
    let promoted_tok = Uuid::new_v4();
    m8_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: promoted_tok,
            item_id: Some(m8_key.id),
            base_revision: Some("1".into()),
            written_revision: Some("2".into()),
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "m8".into(),
            protocol: Protocol::Ssh,
            address: "10.1.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    commit_vault_security_floors(&mut m8_store, m8_key.id, None, Some("2"), Some("3"), true)
        .unwrap();
    assert!(m8_store.pending_vault_security_floors.is_empty());
    assert!(!m8_store.hosts[0].advanced.codex_hidden);

    // Unpromoted active writer from base "2" survives `2 -> 3` and stays merged.
    let active_tok = Uuid::new_v4();
    m8_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: active_tok,
            item_id: Some(m8_key.id),
            base_revision: Some("2".into()),
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "m8".into(),
            protocol: Protocol::Ssh,
            address: "10.1.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    commit_vault_security_floors(&mut m8_store, m8_key.id, None, Some("2"), Some("3"), true)
        .unwrap();
    assert_eq!(m8_store.pending_vault_security_floors.len(), 1);
    assert_eq!(m8_store.pending_vault_security_floors[0].token, active_tok);
    assert!(m8_store.hosts[0].advanced.codex_hidden);
}

#[test]
fn round16_revision_seconds_baseline_alias_guards_and_per_bit_temp_rollback() {
    // Invalid second 60 must not normalize to the next minute.
    assert!(!same_revision(
        "2026-12-01T12:34:60Z",
        "2026-12-01T12:35:00Z"
    ));

    // Stale listing cannot resurrect a mirror deleted after baseline.
    let mut m1_store = HostStore::default();
    let gone_key = ItemKey::onepassword("acct-1", "gone");
    let mut gone_v1 = facts("gone-host", "10.2.0.1");
    gone_v1.revision = "1".into();
    m1_store.hosts.push(mirror(&gone_v1, &gone_key));
    let m1_base = provider_mirror_baseline(&m1_store, VaultProvider::OnePassword);
    m1_store.hosts.clear();
    reconcile_with_baseline(
        &mut m1_store,
        VaultProvider::OnePassword,
        vec![Listed {
            key: gone_key.clone(),
            name: "gone-host".into(),
            revision: gone_v1.revision.clone(),
            facts: Ok(gone_v1),
        }],
        Some(&m1_base),
    );
    assert!(
        m1_store.hosts.is_empty(),
        "deleted mirror must not be resurrected by stale baseline listing"
    );

    // Rejected rename of a baseline-changed mirror reserves its
    // surviving alias so a newcomer cannot create a duplicate alias.
    let mut m2_store = HostStore::default();
    m2_store.hosts.push(HostProfile::new("taken".into()));
    let a_key = ItemKey::onepassword("acct-1", "item-a");
    let mut a_v1 = facts("old", "10.3.0.1");
    a_v1.revision = "1".into();
    m2_store.hosts.push(mirror(&a_v1, &a_key));
    let m2_base = provider_mirror_baseline(&m2_store, VaultProvider::OnePassword);
    let mut a_v2 = a_v1.clone();
    a_v2.revision = "2".into();
    apply(&a_v2, &a_key, &mut m2_store.hosts[1]);
    let mut a_v3 = facts("taken", "10.3.0.1");
    a_v3.revision = "3".into();
    let b_key = ItemKey::onepassword("acct-1", "item-b");
    let mut b_v1 = facts("old", "10.3.0.2");
    b_v1.revision = "1".into();
    let m2_res = reconcile_with_baseline(
        &mut m2_store,
        VaultProvider::OnePassword,
        vec![
            Listed {
                key: a_key.clone(),
                name: "taken".into(),
                revision: a_v3.revision.clone(),
                facts: Ok(a_v3),
            },
            Listed {
                key: b_key,
                name: "old".into(),
                revision: b_v1.revision.clone(),
                facts: Ok(b_v1),
            },
        ],
        Some(&m2_base),
    );
    assert_eq!(
        m2_store
            .hosts
            .iter()
            .filter(|h| h.alias.eq_ignore_ascii_case("old"))
            .count(),
        1,
        "duplicate alias must never be created"
    );
    assert_eq!(m2_res.problems.len(), 2);

    // An incomplete listing omitting revision_date must not
    // erase a populated stored revision.
    let mut m3_store = HostStore::default();
    let m3_key = ItemKey::bitwarden(Uuid::new_v4());
    let mut m3_populated = facts("bw-rev", "10.4.0.1");
    m3_populated.revision = "2026-12-01T10:00:00Z".into();
    m3_store.hosts.push(mirror(&m3_populated, &m3_key));
    let mut m3_empty = m3_populated.clone();
    m3_empty.revision.clear();
    reconcile(
        &mut m3_store,
        VaultProvider::Bitwarden,
        vec![Listed {
            key: m3_key,
            name: "bw-rev".into(),
            revision: m3_empty.revision.clone(),
            facts: Ok(m3_empty),
        }],
    );
    assert_eq!(
        m3_store.hosts[0].vault().unwrap().revision_date,
        "2026-12-01T10:00:00Z"
    );

    // Per-bit rollback independence,
    // preservation of temporary bits on concurrent visible commit,
    // exclusion of temporary bits in clear_provider_mirrors, and unbound
    // pre-create candidate cleanup.
    let mut h2_store = HostStore::default();
    let h2_key = ItemKey::onepassword("acct-1", "h2");
    let mut h2_v1 = facts("h2", "10.5.0.1");
    h2_v1.revision = "1".into();
    let mut h2_m1 = mirror(&h2_v1, &h2_key);
    h2_m1.advanced.codex_hidden = true;
    h2_store.hosts.push(h2_m1.clone());
    let tok_a = Uuid::new_v4();
    let tok_c = Uuid::new_v4();
    h2_store.temporary_mirror_tightenings.insert(
        h2_key.id,
        crate::storage::VaultSecurityFloor {
            codex_hidden: true,
            require_call_approval: false,
        },
    );
    h2_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: tok_a,
            item_id: Some(h2_key.id),
            base_revision: Some("1".into()),
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "h2".into(),
            protocol: Protocol::Ssh,
            address: "10.5.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    // Writer B explicitly commits rev 2 with codex_hidden = true.
    h2_store.hosts[0].vault.as_mut().unwrap().revision_date = "2".into();
    commit_vault_security_floors(&mut h2_store, h2_key.id, None, Some("1"), Some("2"), true)
        .unwrap();
    // Writer C temporarily sets require_call_approval = true at rev 2.
    h2_store.hosts[0].advanced.require_call_approval = true;
    h2_store.temporary_mirror_tightenings.insert(
        h2_key.id,
        crate::storage::VaultSecurityFloor {
            codex_hidden: false,
            require_call_approval: true,
        },
    );
    h2_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: tok_c,
            item_id: Some(h2_key.id),
            base_revision: Some("2".into()),
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "h2".into(),
            protocol: Protocol::Ssh,
            address: "10.5.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: false,
                require_call_approval: true,
            },
        });
    // Writer A rolls back its historical `codex_hidden` tightening:
    // B's committed `codex_hidden = true` MUST NOT be cleared!
    h2_store
        .pending_vault_security_floors
        .retain(|entry| entry.token != tok_a);
    recompute_temporary_mirror_bits(
        &mut h2_store,
        h2_key.id,
        Some((
            &h2_m1,
            crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        )),
    );
    assert!(h2_store.hosts[0].advanced.codex_hidden);
    assert!(h2_store.hosts[0].advanced.require_call_approval);

    // M11: clear_provider_mirrors persists ONLY durable `codex_hidden`,
    // excluding C's temporary `require_call_approval`.
    clear_provider_mirrors(&mut h2_store, VaultProvider::OnePassword);
    let durable = h2_store.vault_security_floors.get(&h2_key.id).unwrap();
    assert!(durable.codex_hidden);
    assert!(!durable.require_call_approval);

    // M10: concurrent visible save (rev 2 -> rev 3) keeps unpromoted
    // Writer A's temporary hidden marker so A's rollback restores visible.
    let mut m10_store = HostStore::default();
    let m10_key = ItemKey::onepassword("acct-1", "m10");
    let mut m10_v3 = facts("m10", "10.6.0.1");
    m10_v3.revision = "3".into();
    let mut m10_mirror = mirror(&m10_v3, &m10_key);
    m10_mirror.advanced.codex_hidden = false;
    m10_store.hosts.push(m10_mirror);
    let m10_tok = Uuid::new_v4();
    m10_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: m10_tok,
            item_id: Some(m10_key.id),
            base_revision: Some("2".into()),
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "m10".into(),
            protocol: Protocol::Ssh,
            address: "10.6.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    commit_vault_security_floors(&mut m10_store, m10_key.id, None, Some("2"), Some("3"), true)
        .unwrap();
    assert!(m10_store.hosts[0].advanced.codex_hidden);
    assert!(
        m10_store
            .temporary_mirror_tightenings
            .get(&m10_key.id)
            .is_some_and(|temp| temp.codex_hidden)
    );
    m10_store
        .pending_vault_security_floors
        .retain(|entry| entry.token != m10_tok);
    recompute_temporary_mirror_bits(&mut m10_store, m10_key.id, None);
    assert!(!m10_store.hosts[0].advanced.codex_hidden);
    assert!(m10_store.temporary_mirror_tightenings.is_empty());

    // M12: unbound pre-create token tightening an unrelated newly discovered
    // mirror (same endpoint, different alias) records `temporary_create_claims`
    // so rolling back the create restores that mirror's visibility.
    let mut m12_store = HostStore::default();
    let create_tok = Uuid::new_v4();
    m12_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: create_tok,
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "alias-a".into(),
            protocol: Protocol::Ssh,
            address: "10.7.0.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    let b_other_key = ItemKey::onepassword("acct-1", "unrelated-b");
    let mut b_other_facts = facts("alias-b", "10.7.0.1");
    b_other_facts.username = "ops".into();
    reconcile(
        &mut m12_store,
        VaultProvider::OnePassword,
        vec![Listed {
            key: b_other_key.clone(),
            name: "alias-b".into(),
            revision: b_other_facts.revision.clone(),
            facts: Ok(b_other_facts),
        }],
    );
    assert!(m12_store.hosts[0].advanced.codex_hidden);
    assert_eq!(
        m12_store.temporary_create_claims.get(&create_tok),
        Some(&vec![b_other_key.id])
    );
    m12_store
        .pending_vault_security_floors
        .retain(|entry| entry.token != create_tok);
    let claimed = m12_store
        .temporary_create_claims
        .remove(&create_tok)
        .unwrap();
    for host_id in claimed {
        recompute_temporary_mirror_bits(&mut m12_store, host_id, None);
    }
    assert!(!m12_store.hosts[0].advanced.codex_hidden);
    assert!(m12_store.temporary_mirror_tightenings.is_empty());

    // Stale existing mirrors reserve their current aliases
    // before Phase 1 renames in BOTH listing orders, preventing duplicates.
    for a_first in [true, false] {
        let mut m3_store = HostStore::default();
        let key_a = ItemKey::onepassword("acct-1", "m3-a");
        let key_b = ItemKey::onepassword("acct-1", "m3-b");
        let mut facts_a_v1 = facts("one", "10.17.0.1");
        facts_a_v1.revision = "1".into();
        let mut facts_b_v2 = facts("two", "10.17.0.2");
        facts_b_v2.revision = "2".into();
        m3_store.hosts = vec![mirror(&facts_a_v1, &key_a), mirror(&facts_b_v2, &key_b)];
        let baseline = provider_mirror_baseline(&m3_store, VaultProvider::OnePassword);

        let mut facts_a_v2 = facts("two", "10.17.0.1");
        facts_a_v2.revision = "2".into();
        let mut facts_b_stale = facts("two", "10.17.0.2");
        facts_b_stale.revision = "1".into();
        let listed = if a_first {
            vec![
                Listed {
                    key: key_a.clone(),
                    name: "two".into(),
                    revision: facts_a_v2.revision.clone(),
                    facts: Ok(facts_a_v2),
                },
                Listed {
                    key: key_b.clone(),
                    name: "two".into(),
                    revision: facts_b_stale.revision.clone(),
                    facts: Ok(facts_b_stale),
                },
            ]
        } else {
            vec![
                Listed {
                    key: key_b.clone(),
                    name: "two".into(),
                    revision: facts_b_stale.revision.clone(),
                    facts: Ok(facts_b_stale),
                },
                Listed {
                    key: key_a.clone(),
                    name: "two".into(),
                    revision: facts_a_v2.revision.clone(),
                    facts: Ok(facts_a_v2),
                },
            ]
        };
        let res = reconcile_with_baseline(
            &mut m3_store,
            VaultProvider::OnePassword,
            listed,
            Some(&baseline),
        );
        assert!(
            res.problems
                .iter()
                .any(|(_, p)| *p == ItemProblem::NameTaken),
            "a_first={a_first}: stale B reserves 'two' so A rename conflicts"
        );
        let aliases: std::collections::HashSet<String> = m3_store
            .hosts
            .iter()
            .map(|h| h.alias.to_ascii_lowercase())
            .collect();
        assert_eq!(aliases.len(), m3_store.hosts.len(), "no duplicate aliases");
    }

    // Consuming an exact pre-create match on pass 2 recomputes
    // previously claimed unrelated mirror `other` so its temporary flag clears.
    let mut m5_store = HostStore::default();
    let tok_m5 = Uuid::new_v4();
    m5_store
        .pending_vault_security_floors
        .push(crate::storage::PendingVaultSecurityFloor {
            token: tok_m5,
            item_id: None,
            base_revision: None,
            written_revision: None,
            destination: None,
            provider: VaultProvider::OnePassword,
            alias: "web-copy".into(),
            protocol: Protocol::Ssh,
            address: "10.17.5.1".into(),
            port: 22,
            username: "ops".into(),
            floor: crate::storage::VaultSecurityFloor {
                codex_hidden: true,
                require_call_approval: false,
            },
        });
    let other_key = ItemKey::onepassword("acct-1", "m5-other");
    let mut other_facts = facts("other", "10.17.5.1");
    other_facts.username = "ops".into();
    let exact_key = ItemKey::onepassword("acct-1", "m5-exact");
    let mut exact_facts = facts("web-copy", "10.17.5.1");
    exact_facts.username = "ops".into();
    reconcile(
        &mut m5_store,
        VaultProvider::OnePassword,
        vec![Listed {
            key: other_key.clone(),
            name: "other".into(),
            revision: other_facts.revision.clone(),
            facts: Ok(other_facts.clone()),
        }],
    );
    assert!(
        m5_store
            .hosts
            .iter()
            .find(|h| h.id == other_key.id)
            .unwrap()
            .advanced
            .codex_hidden
    );
    reconcile(
        &mut m5_store,
        VaultProvider::OnePassword,
        vec![
            Listed {
                key: other_key.clone(),
                name: "other".into(),
                revision: other_facts.revision.clone(),
                facts: Ok(other_facts),
            },
            Listed {
                key: exact_key.clone(),
                name: "web-copy".into(),
                revision: exact_facts.revision.clone(),
                facts: Ok(exact_facts),
            },
        ],
    );
    assert!(
        m5_store
            .hosts
            .iter()
            .find(|h| h.id == exact_key.id)
            .unwrap()
            .advanced
            .codex_hidden
    );
    assert!(
        !m5_store
            .hosts
            .iter()
            .find(|h| h.id == other_key.id)
            .unwrap()
            .advanced
            .codex_hidden,
        "unrelated `other` must have its temporary restriction restored when token is consumed"
    );
    assert!(m5_store.temporary_create_claims.is_empty());
    assert!(m5_store.temporary_mirror_tightenings.is_empty());

    // Multiword and punctuation tags round-trip losslessly
    // without splitting or dropping, while simple tags stay human-readable.
    assert_eq!(format_tags(&["prod".into(), "web".into()]), "prod, web");
    let tricky = vec![
        "New York".to_owned(),
        ";".to_owned(),
        "a, b".to_owned(),
        "[rack-1]".to_owned(),
        "v1:[\"x\"]".to_owned(),
    ];
    let encoded = format_tags(&tricky);
    assert!(encoded.starts_with(ENCODED_TAGS_PREFIX));
    assert_eq!(parse_tags(&encoded), tricky);

    // Legacy literal JSON-shaped and `v1:`-prefixed
    // tags are never silently reinterpreted as encoded arrays unless they are
    // canonical `format_tags` outputs.
    assert_eq!(parse_tags("[]"), vec!["[]".to_owned()]);
    assert_eq!(parse_tags("[\"prod\"]"), vec!["[\"prod\"]".to_owned()]);
    assert_eq!(parse_tags("v1:[]"), vec!["v1:[]".to_owned()]);
    assert_eq!(
        parse_tags("v1:[\"prod\"]"),
        vec!["v1:[\"prod\"]".to_owned()]
    );
    let roundtrip_v1 = vec!["v1:[]".to_owned(), "v1:[\"prod\"]".to_owned()];
    assert_eq!(parse_tags(&format_tags(&roundtrip_v1)), roundtrip_v1);

    // An older invalid summary (`NoHostUri` at rev 2) must not
    // evict or report a stale problem against a newer valid mirror (rev 3).
    let mut stale_invalid_store = HostStore::default();
    let m2_key = ItemKey::onepassword("acct-1", "r20-m2");
    let mut m2_v3 = facts("r20-m2", "10.20.2.3");
    m2_v3.revision = "3".into();
    let mut m2_mirror = mirror(&m2_v3, &m2_key);
    m2_mirror.advanced.require_call_approval = true;
    stale_invalid_store.hosts.push(m2_mirror);
    let m2_baseline = provider_mirror_baseline(&stale_invalid_store, VaultProvider::OnePassword);
    let m2_res = reconcile_with_baseline(
        &mut stale_invalid_store,
        VaultProvider::OnePassword,
        vec![Listed {
            key: m2_key.clone(),
            name: "r20-m2".into(),
            revision: "2".into(),
            facts: Err(ItemProblem::NoHostUri),
        }],
        Some(&m2_baseline),
    );
    assert!(!m2_res.changed);
    assert!(m2_res.problems.is_empty());
    let kept = stale_invalid_store
        .hosts
        .iter()
        .find(|h| h.id == m2_key.id)
        .expect("newer valid mirror must survive older invalid summary");
    assert!(kept.advanced.require_call_approval);
    assert_eq!(kept.vault().unwrap().revision_date, "3");

    // Unicode case-folding removes `équipe` when delta drops `Équipe`.
    let unicode_write = HostWrite {
        provider: VaultProvider::OnePassword,
        item_id: Some(Uuid::new_v4()),
        external_id: Some("item-u".into()),
        name: "u".into(),
        host_uri: "ssh://10.0.0.1:22".into(),
        username: "ops".into(),
        password: codex_hosts_bw::FieldEdit::Keep,
        description: String::new(),
        tags: Vec::new(),
        preserve_existing_description: true,
        tag_delta: Some((Vec::new(), vec!["Équipe".into()])),
        tags_only: true,
        expected_revision: "1".into(),
    };
    let resolved_u = unicode_write.resolved_codex_fields("", &["équipe".into(), "ops".into()]);
    assert_eq!(resolved_u.get(TAGS_FIELD).map(String::as_str), Some("ops"));

    // Check_incoming_revision_fresh rejects empty and older revisions.
    assert!(check_incoming_revision_fresh("8", "").is_err());
    assert!(check_incoming_revision_fresh("8", "7").is_err());
    assert!(check_incoming_revision_fresh("8", "8").is_ok());
    assert!(check_incoming_revision_fresh("8", "9").is_ok());
}
