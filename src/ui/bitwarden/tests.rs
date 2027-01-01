use super::dialogs::{account_tab, ps_login_commands, sync_window_label, wizard_body};
use super::*;

fn status(email: Option<&str>, server: Option<&str>) -> StatusReport {
    StatusReport {
        status: VaultStatus::Locked,
        server_url: server.map(str::to_owned),
        user_email: email.map(str::to_owned),
        last_sync: None,
    }
}

#[test]
fn an_existing_login_is_reused_only_for_the_same_account_and_server() {
    assert!(same_account(
        &status(Some("Me@Example.com"), Some("https://vault.bitwarden.com/")),
        " me@example.com ",
        US_SERVER,
    ));
    assert!(same_account(
        &status(Some("me@example.com"), None),
        "me@example.com",
        EU_SERVER,
    ));
    assert!(!same_account(
        &status(Some("me@example.com"), Some(US_SERVER)),
        "other@example.com",
        US_SERVER,
    ));
    assert!(!same_account(
        &status(Some("me@example.com"), Some(US_SERVER)),
        "me@example.com",
        EU_SERVER,
    ));
    assert!(!same_account(&status(None, Some(US_SERVER)), "", US_SERVER));
}

#[test]
fn the_sync_window_reads_as_a_limit() {
    assert_eq!(
        sync_window_label(&Catalog::for_locale(Some("en")), 300),
        "At most every 5 minutes"
    );
}

fn render_wizard(context: &egui::Context, catalog: &Catalog, wizard: &mut Wizard) -> Vec<String> {
    let mut texts = Vec::new();
    for _ in 0..2 {
        let output = context.run_ui(egui::RawInput::default(), |ui| {
            wizard_body(ui, catalog, wizard);
        });
        texts = output
            .shapes
            .iter()
            .flat_map(|shape| shape_texts(&shape.shape))
            .collect();
    }
    texts
}

fn shape_texts(shape: &egui::Shape) -> Vec<String> {
    match shape {
        egui::Shape::Text(text) => vec![text.galley.job.text.clone()],
        egui::Shape::Vec(shapes) => shapes.iter().flat_map(shape_texts).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn the_code_step_follows_the_prompt_bw_shows_and_offers_the_terminal_last() {
    for locale in ["en", "zh-CN", "zh-TW", "ja"] {
        let catalog = Catalog::for_locale(Some(locale));
        let context = egui::Context::default();
        super::super::theme::configure_fonts(&context, locale);
        let mut wizard = Wizard::new(&BitwardenSettings::default());
        wizard.email = "me@example.com".to_owned();
        wizard.step = WizardStep::Code;
        let (_prompts_sender, prompts) = mpsc::channel();
        let (answers, _answers_receiver) = tokio::sync::mpsc::unbounded_channel();
        wizard.login = Some(LoginLink {
            prompts,
            answers,
            waiting: Some(CodePrompt::NewDevice),
        });
        let has = |texts: &[String], key: &str| texts.iter().any(|text| text == catalog.text(key));
        let texts = render_wizard(&context, &catalog, &mut wizard);
        let new_device = catalog.format("wizard_new_device_text", &[("email", "me@example.com")]);
        assert!(texts.contains(&new_device), "{locale}: new-device wording");
        assert!(
            !has(&texts, "method_authenticator"),
            "{locale}: no method choice"
        );
        assert!(
            has(&texts, "wizard_stop_login"),
            "{locale}: the login can be stopped"
        );
        assert!(
            !has(&texts, "wizard_terminal_title"),
            "{locale}: no terminal while bw waits"
        );

        wizard.login.as_mut().unwrap().waiting = Some(CodePrompt::TwoStep);
        let texts = render_wizard(&context, &catalog, &mut wizard);
        assert!(
            has(&texts, "wizard_two_step_text"),
            "{locale}: two-step wording"
        );

        // A finished attempt: retry, or the terminal as the last resort.
        wizard.login = None;
        let texts = render_wizard(&context, &catalog, &mut wizard);
        assert!(has(&texts, "wizard_retry_login"), "{locale}: retry");
        assert!(
            has(&texts, "wizard_terminal_title"),
            "{locale}: terminal fall-back"
        );

        wizard.choose_method = true;
        let texts = render_wizard(&context, &catalog, &mut wizard);
        assert!(
            has(&texts, "wizard_method_text"),
            "{locale}: method wording"
        );
        assert!(has(&texts, "method_email"), "{locale}: method choice");
        assert!(
            has(&texts, "wizard_next"),
            "{locale}: continue with the method"
        );
    }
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
fn a_finished_setup_says_so_and_the_toolbar_shows_the_vault() {
    for locale in ["en", "zh-CN", "zh-TW", "ja"] {
        let context = egui::Context::default();
        super::super::theme::configure_fonts(&context, locale);
        let mut app = super::super::tests::metadata_test_app(
            &context,
            locale,
            crate::model::HostProfile {
                alias: "example".into(),
                address: "server.example.com".into(),
                port: 22,
                ..Default::default()
            },
        );
        let catalog = app.catalog.clone();
        app.store.bitwarden.cli_path = Some(std::path::PathBuf::from("C:/bw/bw.exe"));
        app.store.bitwarden.profile = Some(BitwardenProfile {
            email: "me@example.com".into(),
            folder_name: "codex-hosts".into(),
            ..BitwardenProfile::default()
        });
        app.vault_state = Some(VaultState::Unlocked);
        app.setup_done = Some(SetupDone {
            service: HostGroup::Bitwarden,
            account: "me@example.com".into(),
            place: "codex-hosts".into(),
            store_error: None,
        });
        let texts = window_texts(&mut app, &context);
        let has = |key: &str| texts.iter().any(|text| text == catalog.text(key));
        assert!(has("bw_done_title"), "{locale}: completion title");
        assert!(
            texts.contains(&catalog.format(
                "bw_done_text",
                &[("account", "me@example.com"), ("place", "codex-hosts")]
            )),
            "{locale}: completion text"
        );
        assert!(
            has("bw_done_add_host") && has("bw_done_close"),
            "{locale}: next steps"
        );
        let chip = format!("●  Bitwarden · {}", catalog.text("bw_status_unlocked"));
        assert!(
            texts.contains(&chip),
            "{locale}: vault state in the toolbar"
        );

        app.setup_done = None;
        for (state, key) in [
            (VaultState::Locked, "bw_status_locked"),
            (VaultState::SignedOut, "bw_status_signed_out"),
        ] {
            app.vault_state = Some(state);
            let texts = window_texts(&mut app, &context);
            let chip = format!("●  Bitwarden · {}", catalog.text(key));
            assert!(
                texts.contains(&chip),
                "{locale}: {state:?} vault in the toolbar"
            );
        }
    }
}

#[test]
fn hard_to_undo_account_actions_ask_first() {
    let catalog = Catalog::for_locale(Some("zh-TW"));
    let context = egui::Context::default();
    super::super::theme::configure_fonts(&context, "zh-TW");
    let settings = BitwardenSettings {
        enabled: true,
        cli_path: Some(std::path::PathBuf::from("C:/bw/bw.exe")),
        profile: Some(BitwardenProfile {
            email: "me@example.com".into(),
            ..BitwardenProfile::default()
        }),
        ..BitwardenSettings::default()
    };
    let mut manager = CredentialServices {
        view: ManagerView::Bitwarden,
        tab: ManagerTab::Account,
        status: None,
        master_password: Zeroizing::new(String::new()),
        session: None,
        wizard: None,
        items: Vec::new(),
        items_destination: None,
        problems: Vec::new(),
        item_filter: String::new(),
        fix_form: None,
        idle_minutes: 5,
        sync_max_age: 0,
        job: None,
        pending_load_items: false,
        message: None,
        confirm: Some(AccountConfirm::RemoveSetup(
            settings.profile.as_ref().unwrap().id,
            settings.profile.as_ref().unwrap().folder_id,
        )),
    };
    let mut action = None;
    let output = context.run_ui(egui::RawInput::default(), |ui| {
        account_tab(ui, &catalog, &settings, &mut manager, &mut action);
    });
    let texts: Vec<String> = output
        .shapes
        .iter()
        .flat_map(|shape| shape_texts(&shape.shape))
        .collect();
    assert!(
        texts
            .iter()
            .any(|text| text == catalog.text("bw_confirm_remove"))
    );
    assert!(action.is_none(), "nothing happens before the confirmation");
    assert!(
        !texts
            .iter()
            .any(|text| text == catalog.text("bw_reconfigure")),
        "the confirmation replaces the account buttons"
    );
}

#[test]
fn a_policy_chosen_in_settings_is_saved_and_applied_at_once() {
    if !super::super::tests::in_isolated_store(
        "ui::bitwarden::tests::a_policy_chosen_in_settings_is_saved_and_applied_at_once",
    ) {
        return;
    }
    let _guard = crate::credentials::test_lock();
    let context = egui::Context::default();
    let mut app = super::super::tests::metadata_test_app(
        &context,
        "en",
        crate::model::HostProfile::new("local".into()),
    );
    app.store.bitwarden = BitwardenSettings {
        enabled: true,
        cli_path: Some(std::path::PathBuf::from("C:/bw/bw.exe")),
        profile: Some(BitwardenProfile {
            email: "me@example.com".into(),
            policy: ReauthPolicy::Permanent,
            ..BitwardenProfile::default()
        }),
        ..BitwardenSettings::default()
    };
    app.store.save().unwrap();
    let profile = app.store.bitwarden.profile.clone().unwrap();
    session::store(&profile, &SessionKey::new("kept".into())).unwrap();
    app.vault_session = Some((profile.id, SessionKey::new("kept".into())));
    app.vault_state = Some(VaultState::Unlocked);
    app.credential_services = Some(CredentialServices {
        view: ManagerView::Bitwarden,
        tab: ManagerTab::Settings,
        status: None,
        master_password: Zeroizing::new(String::new()),
        session: Some((profile.id, SessionKey::new("kept".into()))),
        wizard: None,
        items: Vec::new(),
        items_destination: None,
        problems: Vec::new(),
        item_filter: String::new(),
        fix_form: None,
        idle_minutes: 5,
        sync_max_age: 0,
        job: None,
        pending_load_items: false,
        message: None,
        confirm: None,
    });

    app.manager_act(ManagerAction::SetPolicy(ReauthPolicy::Idle { minutes: 9 }));
    let saved = crate::storage::HostStore::load()
        .unwrap()
        .bitwarden
        .profile
        .unwrap();
    assert_eq!(saved.policy, ReauthPolicy::Idle { minutes: 9 }, "saved");
    assert!(session::peek(&saved).unwrap(), "idle keeps the key for now");

    app.manager_act(ManagerAction::SetPolicy(ReauthPolicy::PerCall));
    let saved = crate::storage::HostStore::load()
        .unwrap()
        .bitwarden
        .profile
        .unwrap();
    let retired = !session::peek(&saved).unwrap();
    let _ = session::forget(saved.id);
    assert_eq!(saved.policy, ReauthPolicy::PerCall);
    assert!(retired, "every call retires the kept key");
    assert!(app.vault_session.is_none());
    assert_eq!(app.vault_state, Some(VaultState::Locked));
    assert!(
        app.credential_services
            .as_ref()
            .is_some_and(|manager| manager.session.is_none()),
        "the dialog drops its copy too"
    );
}

#[test]
fn enforce_vault_policy_does_not_schedule_repaints_without_idle_policy() {
    let context = egui::Context::default();
    let mut app = super::super::tests::metadata_test_app(
        &context,
        "en",
        crate::model::HostProfile::new("local".into()),
    );
    app.enforce_vault_policy();
    assert!(
        app.vault_policy_checked.is_none(),
        "no idle timer is armed when Bitwarden is unconfigured"
    );

    app.store.bitwarden.profile = Some(BitwardenProfile {
        email: "me@example.com".into(),
        policy: ReauthPolicy::Permanent,
        ..BitwardenProfile::default()
    });
    app.enforce_vault_policy();
    assert!(
        app.vault_policy_checked.is_none(),
        "non-idle Bitwarden policy does not arm periodic repaints"
    );

    app.store.bitwarden.profile.as_mut().unwrap().policy = ReauthPolicy::Idle { minutes: 5 };
    app.enforce_vault_policy();
    assert!(
        app.vault_policy_checked.is_some(),
        "idle Bitwarden policy arms periodic policy checks"
    );
}

#[test]
fn round15_prespawn_classification_and_account_scoped_session_invalidation() {
    // Pre-spawn cancellation and timeout classify as
    // definitive pre-write failures, whereas post-spawn cancellation and
    // timeout remain uncertain.
    assert!(
        JobError::Vault(VaultError::Run(
            codex_hosts_bw::BwRunError::CancelledBeforeSpawn
        ))
        .no_remote_write_attempted()
    );
    assert!(
        JobError::Vault(VaultError::Run(
            codex_hosts_bw::BwRunError::TimeoutBeforeSpawn(std::time::Duration::from_secs(1))
        ))
        .no_remote_write_attempted()
    );
    assert!(
        !JobError::Vault(VaultError::Run(codex_hosts_bw::BwRunError::Cancelled))
            .no_remote_write_attempted()
    );
    assert!(
        !JobError::Vault(VaultError::Run(codex_hosts_bw::BwRunError::Timeout(
            std::time::Duration::from_secs(1)
        )))
        .no_remote_write_attempted()
    );

    // Switching the Bitwarden profile invalidates cached
    // in-memory sessions, status, and problems tied to the previous account.
    let context = egui::Context::default();
    let mut app = super::super::tests::metadata_test_app(
        &context,
        "en",
        crate::model::HostProfile::new("local".into()),
    );
    let profile_a = BitwardenProfile {
        id: Uuid::new_v4(),
        email: "a@example.com".into(),
        folder_id: Some(Uuid::new_v4()),
        ..BitwardenProfile::default()
    };
    let profile_b = BitwardenProfile {
        id: Uuid::new_v4(),
        email: "b@example.com".into(),
        folder_id: Some(Uuid::new_v4()),
        ..BitwardenProfile::default()
    };
    let dest_a = crate::storage::VaultDestination::Bitwarden {
        profile_id: profile_a.id,
        folder_id: profile_a.folder_id,
    };
    app.store.bitwarden.profile = Some(profile_a.clone());
    app.vault_session = Some((profile_a.id, SessionKey::new("key-a".into())));
    app.vault_state = Some(VaultState::Unlocked);
    app.vault_problems = vec![("bad".into(), ItemProblem::NoUsername)];
    app.vault_problems_dest = Some(dest_a.clone());
    app.credential_services = Some(CredentialServices {
        view: ManagerView::Bitwarden,
        tab: ManagerTab::Items,
        status: Some(ManagerStatus {
            profile_id: profile_a.id,
            report: None,
            unlocked: true,
            version: None,
        }),
        master_password: Zeroizing::new(String::new()),
        session: Some((profile_a.id, SessionKey::new("key-a".into()))),
        wizard: None,
        items: Vec::new(),
        items_destination: Some(dest_a),
        problems: vec![("bad".into(), ItemProblem::NoUsername)],
        item_filter: String::new(),
        fix_form: None,
        idle_minutes: 5,
        sync_max_age: 0,
        job: None,
        pending_load_items: false,
        message: None,
        confirm: None,
    });
    assert!(app.vault_session_for(Some(profile_a.id)).is_some());
    assert!(app.vault_session_for(Some(profile_b.id)).is_none());

    app.store.bitwarden.profile = Some(profile_b.clone());
    app.clear_stale_credential_items();
    assert!(app.vault_session.is_none());
    assert!(app.vault_state.is_none());
    assert!(app.vault_problems.is_empty());
    let manager = app.credential_services.as_ref().unwrap();
    assert!(manager.session.is_none());
    assert!(manager.status.is_none());
    assert!(manager.problems.is_empty());
    assert!(manager.items_destination.is_none());

    // Reconfiguring the same email+server keeps the existing
    // profile UUID; switching email or server allocates a fresh UUID.
    let existing_settings = BitwardenSettings {
        enabled: true,
        profile: Some(BitwardenProfile {
            id: profile_a.id,
            email: "A@Example.com".into(),
            server_url: Some(US_SERVER.into()),
            ..BitwardenProfile::default()
        }),
        ..BitwardenSettings::default()
    };
    let mut wizard = Wizard::new(&existing_settings);
    assert_eq!(wizard.effective_profile_id(), profile_a.id);
    wizard.email = "a@example.com".into();
    assert_eq!(wizard.effective_profile_id(), profile_a.id);
    wizard.email = "b@example.com".into();
    assert_ne!(wizard.effective_profile_id(), profile_a.id);
    wizard.email = "a@example.com".into();
    wizard.server = ServerChoice::Eu;
    assert_ne!(wizard.effective_profile_id(), profile_a.id);

    // Pinning an authentication attempt rejects a mid-flight
    // identity edit, keeps draft_settings pinned to the attempt, and
    // allocates a fresh profile UUID when switching to another account.
    let mut pinned = Wizard::new(&existing_settings);
    pinned.email = "b@example.com".into();
    let attempt_b = pinned.begin_login_attempt(false);
    assert_ne!(attempt_b.profile_id, profile_a.id);
    assert!(pinned.matches_form_identity(&attempt_b));
    pinned.email = "c@example.com".into();
    assert!(
        !pinned.matches_form_identity(&attempt_b),
        "editing email while login runs must reject B's completion"
    );
    let draft = pinned.draft_settings(&existing_settings);
    assert_eq!(draft.profile.as_ref().unwrap().email, "b@example.com");
    assert_eq!(draft.profile.as_ref().unwrap().id, attempt_b.profile_id);
    let attempt_c = pinned.begin_login_attempt(false);
    assert_ne!(
        attempt_c.profile_id, attempt_b.profile_id,
        "switching to account C allocates a clean profile UUID"
    );

    // Normalize_server lowercases scheme+host while
    // preserving case-sensitive custom URL path segments.
    assert_eq!(
        normalize_server("HTTPS://Vault.Example.COM/TenantA/"),
        "https://vault.example.com/TenantA"
    );
    assert_ne!(
        normalize_server("https://vault.example.com/TenantA"),
        normalize_server("https://vault.example.com/tenanta")
    );
    assert!(!same_account(
        &status(
            Some("me@example.com"),
            Some("https://vault.example.com/TenantA")
        ),
        "me@example.com",
        "https://vault.example.com/tenanta",
    ));
    assert!(same_account(
        &status(
            Some("me@example.com"),
            Some("HTTPS://VAULT.EXAMPLE.COM/TenantA/")
        ),
        "me@example.com",
        "https://vault.example.com/TenantA",
    ));

    // Trailing-slash normalization applies only to the path,
    // keeping query and fragment suffixes verbatim.
    assert_eq!(
        normalize_server("https://vault.example.com/Tenant/?scope=A/"),
        "https://vault.example.com/Tenant?scope=A/"
    );
    assert_ne!(
        normalize_server("https://vault.example.com/Tenant?scope=A/"),
        normalize_server("https://vault.example.com/Tenant?scope=A")
    );
    assert_ne!(
        normalize_server("https://vault.example.com/Tenant#frag/"),
        normalize_server("https://vault.example.com/Tenant#frag")
    );

    // Switching to the Items tab while a manager job is active
    // defers LoadItems instead of replacing the active job.
    let busy_manager = CredentialServices {
        view: ManagerView::Bitwarden,
        tab: ManagerTab::Account,
        status: None,
        master_password: Zeroizing::new(String::new()),
        session: None,
        wizard: None,
        items: Vec::new(),
        items_destination: None,
        problems: Vec::new(),
        item_filter: String::new(),
        fix_form: None,
        idle_minutes: 5,
        sync_max_age: 0,
        job: Some(ManagerJob {
            profile_id: existing_settings.profile.as_ref().map(|p| p.id),
            job: spawn_job(context.clone(), Catalog::for_locale(Some("en")), || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                Ok(Ok(ManagerEvent::Locked(Uuid::new_v4())))
            }),
        }),
        pending_load_items: false,
        message: None,
        confirm: None,
    };
    let mut defer_app = super::super::tests::metadata_test_app(
        &context,
        "en",
        crate::model::HostProfile::new("local".into()),
    );
    defer_app.store.bitwarden = existing_settings.clone();
    defer_app.credential_services = Some(busy_manager);
    defer_app.manager_act(ManagerAction::LoadItems);
    let mgr = defer_app.credential_services.as_ref().unwrap();
    assert!(mgr.pending_load_items);
    assert!(mgr.job.is_some());

    // Invalidating locked_attempt on Login identity edit yields
    // the exact same profile UUID for terminal handoff and completion.
    let mut handoff = Wizard::new(&existing_settings);
    handoff.email = "b@example.com".into();
    let first_attempt = handoff.begin_login_attempt(false);
    handoff.email = "c@example.com".into();
    if handoff.locked_attempt.as_ref().is_some_and(|prev| {
        !prev.email.eq_ignore_ascii_case(handoff.email.trim())
            || normalize_server(&prev.server) != normalize_server(&handoff.server_url())
    }) {
        handoff.locked_attempt = None;
        handoff.session = None;
        handoff.fresh_profile_id = Uuid::new_v4();
    }
    let displayed_id = handoff.effective_profile_id();
    assert_ne!(displayed_id, first_attempt.profile_id);
    let completion_attempt = handoff.begin_login_attempt(false);
    assert_eq!(completion_attempt.profile_id, displayed_id);

    // Terminal handoff quotes every dynamic PowerShell argument
    // as an escaped single-quoted literal so `&`, `$`, and `'` stay verbatim.
    let commands = ps_login_commands(
        r"C:\Program Files\Bitwarden's\bw.exe",
        r"C:\Users\O'Neil\AppData\bw",
        Some("https://vault.example/Tenant?scope=A&region=B"),
        "o'neil@example.com",
    );
    assert!(commands.contains("$env:BITWARDENCLI_APPDATA_DIR = 'C:\\Users\\O''Neil\\AppData\\bw'"));
    assert!(commands.contains(
            "& 'C:\\Program Files\\Bitwarden''s\\bw.exe' config server 'https://vault.example/Tenant?scope=A&region=B'"
        ));
    assert!(
        commands
            .contains("& 'C:\\Program Files\\Bitwarden''s\\bw.exe' login 'o''neil@example.com'")
    );

    // Replacing the queued unlock request cancels the previous
    // request's in-flight unlock job and clears its form state.
    let req_a = Uuid::new_v4();
    let req_b = Uuid::new_v4();
    defer_app.open_unlock_prompt(Some(req_a), None);
    {
        let prompt = defer_app.unlock_prompt.as_mut().unwrap();
        prompt.master_password = Zeroizing::new("secret-a".into());
        prompt.job = Some((
            Some(req_a),
            spawn_job(
                context.clone(),
                Catalog::for_locale(Some("en")),
                move || {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    Ok(Ok((profile_a.id, None)))
                },
            ),
        ));
    }
    defer_app.open_unlock_prompt(Some(req_b), None);
    let prompt = defer_app.unlock_prompt.as_ref().unwrap();
    assert_eq!(prompt.request, Some(req_b));
    assert!(prompt.job.is_none());
    assert!(prompt.master_password.is_empty());

    // External Bitwarden account change invalidates a stale
    // open wizard and removal confirmation.
    defer_app.store.bitwarden = existing_settings.clone();
    if let Some(manager) = defer_app.credential_services.as_mut() {
        manager.wizard = Some(Wizard::new(&existing_settings));
        manager.confirm = Some(AccountConfirm::RemoveSetup(
            profile_a.id,
            profile_a.folder_id,
        ));
    }
    defer_app.store.bitwarden.profile = Some(profile_b.clone());
    defer_app.clear_stale_credential_items();
    let mgr = defer_app.credential_services.as_ref().unwrap();
    assert!(mgr.wizard.is_none());
    assert!(mgr.confirm.is_none());
}

#[test]
fn unlock_cancelled_after_store_load_never_persists_session() {
    if !super::super::tests::in_isolated_store(
        "ui::bitwarden::tests::unlock_cancelled_after_store_load_never_persists_session",
    ) {
        return;
    }
    let _guard = crate::credentials::test_lock();
    let profile = BitwardenProfile {
        id: Uuid::new_v4(),
        email: "cancel-race@example.com".into(),
        policy: ReauthPolicy::Permanent,
        ..BitwardenProfile::default()
    };
    let mut store = crate::storage::HostStore::default();
    store.bitwarden = BitwardenSettings {
        enabled: true,
        cli_path: Some(std::path::PathBuf::from("C:/bw/bw.exe")),
        profile: Some(profile.clone()),
        ..BitwardenSettings::default()
    };
    store.save().unwrap();
    let _ = session::forget(profile.id);

    let control = codex_hosts_bw::operation::Control::new(std::time::Duration::from_secs(10));
    let barrier_loaded = std::sync::Arc::new(std::sync::Barrier::new(2));
    let barrier_cancelled = std::sync::Arc::new(std::sync::Barrier::new(2));
    let worker_control = control.clone();
    let b_loaded = std::sync::Arc::clone(&barrier_loaded);
    let b_cancelled = std::sync::Arc::clone(&barrier_cancelled);
    let account_id = profile.id;
    let handle = std::thread::spawn(move || {
        let is_cancelled = || worker_control.snapshot().stopped.is_some();
        let cancelled_err =
            || JobError::Vault(VaultError::Run(codex_hosts_bw::BwRunError::Cancelled));
        let key = SessionKey::new("never-store-this-key".into());
        persist_unlocked_session(
            account_id,
            None,
            &key,
            &is_cancelled,
            &cancelled_err,
            || {
                b_loaded.wait();
                b_cancelled.wait();
            },
        )
    });
    // Wait until the worker has finished HostStore::load() + profile check.
    barrier_loaded.wait();
    control.stop(codex_hosts_bw::operation::Stop::Cancelled);
    barrier_cancelled.wait();

    let result = handle.join().unwrap();
    assert!(matches!(
        result,
        Err(JobError::Vault(VaultError::Run(
            codex_hosts_bw::BwRunError::Cancelled
        )))
    ));
    assert!(
        !session::peek(&profile).unwrap(),
        "session cancelled after HostStore::load() must not be persisted"
    );
    let _ = session::forget(profile.id);
}

#[test]
fn round21_bitwarden_auth_cleanup_and_recovery_guards() {
    if !super::super::tests::in_isolated_store(
        "ui::bitwarden::tests::round21_bitwarden_auth_cleanup_and_recovery_guards",
    ) {
        return;
    }
    let _guard = crate::credentials::test_lock();
    let context = egui::Context::default();
    super::super::theme::configure_fonts(&context, "en");
    let profile_a = BitwardenProfile {
        id: Uuid::new_v4(),
        email: "a@example.com".into(),
        policy: ReauthPolicy::Permanent,
        folder_id: Some(Uuid::new_v4()),
        ..BitwardenProfile::default()
    };
    let profile_b = BitwardenProfile {
        id: Uuid::new_v4(),
        email: "b@example.com".into(),
        policy: ReauthPolicy::Permanent,
        folder_id: Some(Uuid::new_v4()),
        ..BitwardenProfile::default()
    };
    let mut bw_host = HostProfile::new("bw-node".into());
    bw_host.address = "10.21.9.1".into();
    bw_host.username = "ops".into();
    bw_host.vault = Some(crate::model::VaultHostRef {
        provider: VaultProvider::Bitwarden,
        item_id: bw_host.id,
        external_id: None,
        item_name: "bw-node".into(),
        revision_date: "2026-01-01T00:00:00Z".into(),
        metadata_complete: true,
    });
    let mut app = super::super::tests::metadata_test_app(&context, "en", bw_host.clone());
    app.store.bitwarden = BitwardenSettings {
        enabled: true,
        cli_path: Some(std::path::PathBuf::from("C:/bw/bw.exe")),
        profile: Some(profile_a.clone()),
        ..BitwardenSettings::default()
    };
    app.store.save().unwrap();
    session::store(&profile_a, &SessionKey::new("key-a".into())).unwrap();
    app.vault_session = Some((profile_a.id, SessionKey::new("key-a".into())));
    app.vault_state = Some(VaultState::Unlocked);
    app.credential_services = Some(CredentialServices {
        view: ManagerView::Bitwarden,
        tab: ManagerTab::Account,
        status: Some(ManagerStatus {
            profile_id: profile_a.id,
            report: None,
            unlocked: true,
            version: None,
        }),
        master_password: Zeroizing::new(String::new()),
        session: Some((profile_a.id, SessionKey::new("key-a".into()))),
        wizard: None,
        items: Vec::new(),
        items_destination: None,
        problems: Vec::new(),
        item_filter: String::new(),
        fix_form: None,
        idle_minutes: 5,
        sync_max_age: 0,
        job: None,
        pending_load_items: false,
        message: None,
        confirm: None,
    });

    // M4: failed Bitwarden RemoveSetup preserves open edited host.
    app.editor.as_mut().unwrap().profile.description = "unsaved-bw".into();
    app.manager_act(ManagerAction::RemoveSetup(profile_b.id, None));
    assert!(app.editor.is_some());
    assert_eq!(
        app.editor.as_ref().unwrap().profile.description,
        "unsaved-bw"
    );

    // L2: switching policy to Every call clears manager.status.unlocked.
    app.manager_act(ManagerAction::SetPolicy(ReauthPolicy::PerCall));
    assert!(
        !app.credential_services
            .as_ref()
            .unwrap()
            .status
            .as_ref()
            .unwrap()
            .unlocked
    );
    if let Some(job) = app
        .credential_services
        .as_mut()
        .and_then(|mgr| mgr.job.take())
    {
        job.job.cancel();
    }

    // M6: BeforeWrite(Vault(SignedOut)) in poll_vault_job retires session &
    // clears manager unlocked indicator without opening unlock_prompt.
    app.store.bitwarden.profile.as_mut().unwrap().policy = ReauthPolicy::Permanent;
    app.store.save().unwrap();
    session::store(&profile_a, &SessionKey::new("key-a2".into())).unwrap();
    app.vault_session = Some((profile_a.id, SessionKey::new("key-a2".into())));
    app.vault_state = Some(VaultState::Unlocked);
    if let Some(mgr) = app.credential_services.as_mut() {
        mgr.session = Some((profile_a.id, SessionKey::new("key-a2".into())));
        mgr.status.as_mut().unwrap().unlocked = true;
    }
    app.vault_job = Some(VaultJob {
        kind: VaultTaskKind::Refresh { quiet: false },
        provider: Some(VaultProvider::Bitwarden),
        bitwarden_profile_id: Some(profile_a.id),
        job: spawn_job(context.clone(), app.catalog.clone(), || {
            Ok(Err(JobError::before_write(JobError::Vault(
                VaultError::SignedOut,
            ))))
        }),
    });
    for _ in 0..100 {
        app.poll_vault_job();
        if app.vault_job.is_none() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(app.vault_job.is_none());
    assert_eq!(app.vault_state, Some(VaultState::SignedOut));
    assert!(app.vault_session.is_none());
    assert!(app.unlock_prompt.is_none());
    assert!(!session::peek(&profile_a).unwrap());
    let mgr = app.credential_services.as_ref().unwrap();
    assert!(mgr.session.is_none());
    assert!(!mgr.status.as_ref().unwrap().unlocked);
    if let Some(job) = app
        .credential_services
        .as_mut()
        .and_then(|mgr| mgr.job.take())
    {
        job.job.cancel();
    }

    // M7: A stale Locked error from profile A must never retire live profile B.
    app.store.bitwarden.profile = Some(profile_b.clone());
    app.store.save().unwrap();
    session::store(&profile_b, &SessionKey::new("key-b".into())).unwrap();
    app.vault_session = Some((profile_b.id, SessionKey::new("key-b".into())));
    app.vault_state = Some(VaultState::Unlocked);
    if let Some(mgr) = app.credential_services.as_mut() {
        mgr.session = Some((profile_b.id, SessionKey::new("key-b".into())));
        mgr.status = Some(ManagerStatus {
            profile_id: profile_b.id,
            report: None,
            unlocked: true,
            version: None,
        });
        mgr.job = Some(ManagerJob {
            profile_id: Some(profile_a.id),
            job: spawn_job(context.clone(), app.catalog.clone(), || {
                Ok(Err(JobError::Vault(VaultError::Locked)))
            }),
        });
    }
    for _ in 0..100 {
        app.poll_credential_services();
        if app
            .credential_services
            .as_ref()
            .is_none_or(|mgr| mgr.job.is_none())
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        session::peek(&profile_b).unwrap(),
        "stale profile A auth failure must not forget live profile B session"
    );
    assert_eq!(app.vault_state, Some(VaultState::Unlocked));
    assert!(app.vault_session.is_some());
    assert!(
        app.credential_services
            .as_ref()
            .unwrap()
            .status
            .as_ref()
            .unwrap()
            .unlocked
    );
    let _ = session::forget(profile_b.id);

    // M1: Save receipt recorded before promotion failure is still routed to
    // finish_vault_save instead of losing the created item.
    let created_key = ItemKey::bitwarden(Uuid::new_v4());
    let mut draft = HostProfile::new("m1-created".into());
    draft.address = "10.21.9.2".into();
    draft.username = "ops".into();
    draft.vault = Some(crate::model::VaultHostRef {
        provider: VaultProvider::Bitwarden,
        item_id: draft.id,
        external_id: None,
        item_name: String::new(),
        revision_date: String::new(),
        metadata_complete: true,
    });
    let mut draft_editor =
        super::super::HostEditor::fresh(draft.clone()).with_vault_destination(&app.store);
    draft_editor.draft = true;
    draft_editor.saving = true;
    let write_no_pw = draft_editor.vault_write();
    let draft_id = draft_editor.profile.id;
    app.editor = Some(draft_editor);
    let dest_b =
        crate::storage::VaultDestination::current_for(&app.store, VaultProvider::Bitwarden);
    app.pending_vault_save = Some(super::super::SavePlan {
        id: draft_id,
        original: draft.clone(),
        profile: draft,
        credential_update: None,
        sudo_updates: Vec::new(),
        store_password: false,
        store_key_passphrase: false,
        clear_login_password: false,
        invalidate_test_state: false,
        is_new: true,
        applied_pre_write_floor: crate::storage::VaultSecurityFloor::default(),
        pending_floor_token: None,
        vault_destination: dest_b.clone(),
        original_secret_digest: None,
        editor_snapshot: None,
        then_test: false,
        then_test_all: false,
    });
    let saved_receipt = std::sync::Arc::new(std::sync::Mutex::new(Some(CompletedVaultSave {
        key: created_key.clone(),
        facts: HostFacts {
            alias: "m1-created".into(),
            protocol: crate::model::Protocol::Ssh,
            address: "10.21.9.2".into(),
            port: 22,
            username: "ops".into(),
            description: String::new(),
            tags: Vec::new(),
            revision: "2026-01-02T00:00:00Z".into(),
        },
        expected_revision: String::new(),
        pre_write_floor: crate::storage::VaultSecurityFloor::default(),
        pending_token: None,
        destination: dest_b.clone(),
    })));
    app.vault_job = Some(VaultJob {
        kind: VaultTaskKind::Save(write_no_pw, Some(draft_id), dest_b, saved_receipt),
        provider: Some(VaultProvider::Bitwarden),
        bitwarden_profile_id: Some(profile_b.id),
        job: spawn_job(context.clone(), app.catalog.clone(), || {
            Ok(Err(JobError::Other("promotion blocked".into())))
        }),
    });
    for _ in 0..100 {
        app.poll_vault_job();
        if app.vault_job.is_none() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        crate::storage::HostStore::load()
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.id == created_key.id),
        "M1 receipt must commit the created item even when promotion failed"
    );

    // M17: Cancelled RecoverTransferWrites preserves unverified orphan alias notice.
    let orphan_write = transfer::TrackedVaultWrite {
        source_id: bw_host.id,
        profile: bw_host.clone(),
        overwrote: false,
        deleted: false,
        pending_token: None,
    };
    let empty_recovery: TransferRecoverySlot = std::sync::Arc::new(std::sync::Mutex::new(None));
    app.vault_job = Some(VaultJob {
        kind: VaultTaskKind::RecoverTransferWrites(
            vec![orphan_write],
            "transfer failed".into(),
            false,
            empty_recovery,
        ),
        provider: None,
        bitwarden_profile_id: None,
        job: spawn_job(context.clone(), app.catalog.clone(), || {
            Err("cancelled".into())
        }),
    });
    for _ in 0..100 {
        app.poll_vault_job();
        if app.vault_job.is_none() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        app.status.text.contains("bw-node"),
        "aborted recovery must report unverified orphan aliases: {}",
        app.status.text
    );

    // M8: Completed trash receipt is drained before HostStore::load() fails
    // and queued into pending_mirror_cleanups when hosts.json is unreadable.
    let hosts_file = crate::storage::hosts_path().unwrap();
    let backup_bytes = std::fs::read(&hosts_file).unwrap();
    let backup_file = hosts_file.with_extension("json.bak");
    let _ = std::fs::remove_file(&backup_file);
    std::fs::write(&hosts_file, b"{corrupt").unwrap();
    let receipt_slot =
        std::sync::Arc::new(std::sync::Mutex::new(Some(transfer::DeletedVaultItem {
            host: bw_host.clone(),
            secret_hash: None,
        })));
    app.pending_trashed_hosts.push(receipt_slot);
    app.poll_credential_services();
    std::fs::write(&hosts_file, &backup_bytes).unwrap();
    assert!(
        app.pending_mirror_cleanups
            .iter()
            .any(|item| item.host.id == bw_host.id),
        "M8: failed HostStore::load() must still queue trashed host for deferred cleanup"
    );
}

#[test]
fn window_exit_serializes_with_unlock_session_persistence() {
    if !super::super::tests::in_isolated_store(
        "ui::bitwarden::tests::window_exit_serializes_with_unlock_session_persistence",
    ) {
        return;
    }
    let _guard = crate::credentials::test_lock();
    let context = egui::Context::default();
    super::super::theme::configure_fonts(&context, "en");
    let profile = BitwardenProfile {
        id: Uuid::new_v4(),
        email: "exit-race@example.com".into(),
        policy: ReauthPolicy::UntilExit,
        ..BitwardenProfile::default()
    };
    let mut app =
        super::super::tests::metadata_test_app(&context, "en", HostProfile::new("local".into()));
    app.store.bitwarden = BitwardenSettings {
        enabled: true,
        cli_path: Some(std::path::PathBuf::from("C:/bw/bw.exe")),
        profile: Some(profile.clone()),
        ..BitwardenSettings::default()
    };
    app.store.save().unwrap();
    let _ = session::forget(profile.id);

    let barrier_before_store = std::sync::Arc::new(std::sync::Barrier::new(2));
    let barrier_after_exit = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = std::sync::Arc::clone(&barrier_before_store);
    let b2 = std::sync::Arc::clone(&barrier_after_exit);
    let account_id = profile.id;
    let handle = std::thread::spawn(move || {
        let is_cancelled = || false;
        let cancelled_err =
            || JobError::Vault(VaultError::Run(codex_hosts_bw::BwRunError::Cancelled));
        let key = SessionKey::new("never-after-exit".into());
        persist_unlocked_session(
            account_id,
            None,
            &key,
            &is_cancelled,
            &cancelled_err,
            || {
                b1.wait();
                b2.wait();
            },
        )
    });

    // Pause worker right after cancellation check, run window exit cleanup, then resume.
    barrier_before_store.wait();
    app.forget_window_scoped_session();
    barrier_after_exit.wait();

    let result = handle.join().unwrap();
    assert!(matches!(
        result,
        Err(JobError::Vault(VaultError::Run(
            codex_hosts_bw::BwRunError::Cancelled
        )))
    ));
    assert!(
        !session::peek(&profile).unwrap(),
        "M13: unlock paused before store must not persist after window exit"
    );
    let _ = session::forget(profile.id);
}
