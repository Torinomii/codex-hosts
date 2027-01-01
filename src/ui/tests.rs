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
    assert!(!ctx.memory(|memory| memory.has_focus(egui::Id::new(host_list::HOST_SEARCH_INPUT))));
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

/// Re-runs the named test in a hermetic child process backed by a fresh
/// sandboxed data directory and test keyring.
pub(super) fn in_isolated_store(test: &str) -> bool {
    crate::test_support::run_isolated(test)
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
        tags_saving: false,
        tags_saving_requested: None,
        tags_saving_delta: None,
        vault_destination: None,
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
        delete_confirm_snapshot: None,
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
        batch_delete_snapshot: None,
        batch_export_window_open: false,
        transfer_prompt: None,
        sidebar_width: None,
        scroll_to_selected: false,
        launch: LaunchOptions::default(),
        callback_written: false,
        pending_callback: None,
        close_after_startup_error: false,
        credential_services: None,
        unlock_prompt: None,
        approval_unlock: None,
        vault_job: None,
        onepassword: onepassword::OnePasswordUi::default(),
        pending_vault_save: None,
        pending_local_commit: None,
        vault_session: None,
        vault_state: None,
        setup_done: None,
        pending_switch: None,
        vault_policy_checked: None,
        vault_note: None,
        vault_problems: Vec::new(),
        vault_problems_dest: None,
        pending_mirror_cleanups: Vec::new(),
        pending_trashed_hosts: Vec::new(),
        mirror_cleanup_retry_at: None,
        credential_cleanup_retry_at: None,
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
    for (bitwarden, onepassword) in [(true, true), (false, true), (false, false), (true, false)] {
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
        let label = find_text_rect(&shown.shapes, concat!("v", env!("CARGO_PKG_VERSION"))).unwrap();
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
        let text = |output: &egui::FullOutput, label: &str| find_text_rect(&output.shapes, label);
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
    if !in_isolated_store("ui::tests::probe_updates_and_settings_merge_with_an_external_writer") {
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
        target_id: Some(host.id),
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
        tags_saving: false,
        tags_saving_requested: None,
        tags_saving_delta: None,
        vault_destination: None,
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
    assert!(updates.iter().any(
        |(kind, value)| *kind == CredentialKind::SudoPassword(replacement)
            && value.as_ref().is_some_and(|value| value.as_str() == "  ")
    ));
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
    let en = Catalog::for_locale(Some("en"));
    let ja = Catalog::for_locale(Some("ja"));
    assert_eq!(
        with_rollback_error(&en, "delete failed".to_owned(), None),
        "delete failed"
    );
    assert_eq!(
        with_rollback_error(
            &en,
            "delete failed".to_owned(),
            Some("restore failed".to_owned())
        ),
        "delete failed; rollback failed: restore failed"
    );
    let ja_msg = with_rollback_error(&ja, "削除失敗".to_owned(), Some("復元失敗".to_owned()));
    assert!(ja_msg.contains("削除失敗") && ja_msg.contains("復元失敗"));
    assert!(!ja_msg.contains("rollback failed"));
}

#[test]
fn batch_delete_trashes_vault_items_before_their_mirrors_go() {
    if !in_isolated_store("ui::tests::batch_delete_trashes_vault_items_before_their_mirrors_go") {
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
        metadata_complete: false,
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

    app.request_batch_delete();
    assert!(app.batch_delete_prompt);
    app.batch_delete_prompt = false;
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

    let confirmed_local =
        transfer::snapshot_confirmed_local_deletes(std::slice::from_ref(&local)).unwrap();
    let jump_map = HashMap::from([(vault.id, local.id)]);
    app.finish_batch_vault_delete(
        transfer::RemovalReport {
            removed: Vec::new(),
            adopted: Vec::new(),
            failed: vec![("vault".to_owned(), "refused".to_owned())],
        },
        transfer::BatchDeletePlan {
            wave_vaults: vec![vault.clone()],
            pending_vaults: Vec::new(),
            pending_locals: confirmed_local.clone(),
            confirmed_vault_secrets: HashMap::new(),
            jump_map: jump_map.clone(),
            pending_mirror_cleanups: Vec::new(),
            prior_failed: Vec::new(),
            prior_retained: Vec::new(),
            prior_cleanup_failed: Vec::new(),
        },
    );
    assert_eq!(
        app.store.hosts.len(),
        3,
        "the surviving vault host keeps its local jump"
    );
    assert_eq!(app.status.kind, StatusKind::Error);
    assert_eq!(
        app.status.text,
        app.catalog.format(
            "batch_delete_item_failed",
            &[("count", "2"), ("alias", "vault"), ("error", "refused")],
        ),
        "both surviving selected hosts are counted while preserving root failure"
    );

    app.finish_batch_vault_delete(
        transfer::RemovalReport {
            removed: vec![transfer::DeletedVaultItem {
                host: vault.clone(),
                secret_hash: None,
            }],
            adopted: Vec::new(),
            failed: Vec::new(),
        },
        transfer::BatchDeletePlan {
            wave_vaults: vec![vault.clone()],
            pending_vaults: Vec::new(),
            pending_locals: confirmed_local,
            confirmed_vault_secrets: HashMap::new(),
            jump_map,
            pending_mirror_cleanups: Vec::new(),
            prior_failed: Vec::new(),
            prior_retained: Vec::new(),
            prior_cleanup_failed: Vec::new(),
        },
    );
    assert_eq!(app.store.hosts.as_slice(), std::slice::from_ref(&other));
    assert_eq!(HostStore::load().unwrap().hosts, [other]);
    assert_eq!(app.editor.as_ref().unwrap().tag_input, "unsaved");
    assert_eq!(app.status.text, app.catalog.text("batch_deleted"));
}

#[test]
fn round13_delete_confirmation_snapshot_staged_chain_and_retained_mirror() {
    if !in_isolated_store(
        "ui::tests::round13_delete_confirmation_snapshot_staged_chain_and_retained_mirror",
    ) {
        return;
    }
    let _guard = credentials::test_lock();
    let context = egui::Context::default();

    // H3: rotating a local host's password while the delete confirmation
    // dialog is open rejects deletion with `host_changed` instead of
    // adopting the rotated password into the confirmation snapshot.
    let local_target = HostProfile::new("rotated-local".to_owned());
    let login_kind = credentials::login_password_kind(&local_target);
    credentials::store(local_target.id, login_kind, "original-pw").unwrap();
    let mut app = metadata_test_app(&context, "en", local_target.clone());
    app.store.save().unwrap();
    app.open_delete_prompt();
    assert!(app.delete_prompt);
    credentials::store(local_target.id, login_kind, "rotated-pw").unwrap();
    app.delete_prompt = false;
    app.remove_selected();
    assert_eq!(app.status.text, app.catalog.text("host_changed"));
    assert_eq!(HostStore::load().unwrap().hosts.len(), 1);
    assert_eq!(
        credentials::load(local_target.id, login_kind)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("rotated-pw")
    );
    credentials::delete_host(&local_target).unwrap();

    // M7: if a vault mirror was edited locally while its remote deletion
    // was in flight, remove_vault_mirrors retains it and reports Warning.
    let mut vault_item = HostProfile::new("edited-mirror".to_owned());
    vault_item.vault = Some(VaultHostRef {
        provider: VaultProvider::OnePassword,
        item_id: vault_item.id,
        external_id: Some("op-edited".to_owned()),
        item_name: "edited-mirror".to_owned(),
        revision_date: "1".to_owned(),
        metadata_complete: false,
    });
    app.store.hosts = vec![vault_item.clone()];
    app.store.save().unwrap();
    let mut edited_on_disk = app.store.clone();
    edited_on_disk.hosts[0].description = "local concurrent edit".to_owned();
    edited_on_disk.save().unwrap();
    app.finish_vault_delete(
        transfer::DeletedVaultItem {
            host: vault_item.clone(),
            secret_hash: None,
        },
        VaultProvider::OnePassword,
    );
    assert_eq!(app.status.kind, StatusKind::Warning);
    assert!(app.status.text.contains("edited-mirror"));
    assert_eq!(HostStore::load().unwrap().hosts.len(), 1);

    // M3: mixed chain `vault child -> local mid -> vault jump` dispatches
    // ONLY `vault child` in wave 1, holding `vault jump` until `local mid`
    // is durably removed.
    let mut vault_jump = HostProfile::new("vault-jump".to_owned());
    vault_jump.vault = Some(VaultHostRef {
        provider: VaultProvider::OnePassword,
        item_id: vault_jump.id,
        external_id: Some("op-jump".to_owned()),
        item_name: "vault-jump".to_owned(),
        revision_date: "1".to_owned(),
        metadata_complete: false,
    });
    let mut local_mid = HostProfile::new("local-mid".to_owned());
    local_mid.jump_host = Some(vault_jump.id);
    let mut vault_child = HostProfile::new("vault-child".to_owned());
    vault_child.vault = Some(VaultHostRef {
        provider: VaultProvider::OnePassword,
        item_id: vault_child.id,
        external_id: Some("op-child".to_owned()),
        item_name: "vault-child".to_owned(),
        revision_date: "1".to_owned(),
        metadata_complete: false,
    });
    vault_child.jump_host = Some(local_mid.id);
    app.store.hosts = vec![vault_jump.clone(), local_mid.clone(), vault_child.clone()];
    app.store.save().unwrap();
    app.batch_mode = true;
    app.batch_selected
        .extend([vault_jump.id, local_mid.id, vault_child.id]);
    app.request_batch_delete();
    assert!(app.batch_delete_prompt);
    app.batch_delete_prompt = false;
    app.remove_batch();
    // Wave 1 must have started for vault_child only; local_mid and vault_jump
    // are still in hosts.json waiting on Wave 1.
    assert!(app.vault_job_running());
    assert_eq!(app.store.hosts.len(), 3);
    app.vault_job = None;
    // Simulate Wave 1 success for vault_child, while local_mid fails to
    // delete because its password was rotated concurrently -> Wave 2 MUST
    // NOT dispatch vault_jump!
    let confirmed_mid =
        transfer::snapshot_confirmed_local_deletes(std::slice::from_ref(&local_mid)).unwrap();
    let mid_kind = credentials::login_password_kind(&local_mid);
    credentials::store(local_mid.id, mid_kind, "rotated-mid").unwrap();
    let jump_map = HashMap::from([
        (vault_child.id, local_mid.id),
        (local_mid.id, vault_jump.id),
    ]);
    app.finish_batch_vault_delete(
        transfer::RemovalReport {
            removed: vec![transfer::DeletedVaultItem {
                host: vault_child.clone(),
                secret_hash: None,
            }],
            adopted: Vec::new(),
            failed: Vec::new(),
        },
        transfer::BatchDeletePlan {
            wave_vaults: vec![vault_child],
            pending_vaults: vec![vault_jump.clone()],
            pending_locals: confirmed_mid,
            confirmed_vault_secrets: HashMap::new(),
            jump_map,
            pending_mirror_cleanups: Vec::new(),
            prior_failed: Vec::new(),
            prior_retained: Vec::new(),
            prior_cleanup_failed: Vec::new(),
        },
    );
    assert!(
        !app.vault_job_running(),
        "vault_jump must NOT be dispatched when local_mid survived"
    );
    assert_eq!(app.status.kind, StatusKind::Error);
    assert!(app.store.hosts.iter().any(|h| h.id == vault_jump.id));
    assert!(app.store.hosts.iter().any(|h| h.id == local_mid.id));
    credentials::delete_host(&local_mid).unwrap();

    // Two overlapping failed pre-writes (A tightens hidden,
    // B keeps hidden; A rolls back first, then B rolls back) restore the
    // mirror to visible once both exit.
    let mut visible_mirror = HostProfile::new("overlap-mirror".to_owned());
    visible_mirror.vault = Some(VaultHostRef {
        provider: VaultProvider::OnePassword,
        item_id: visible_mirror.id,
        external_id: Some("op-overlap".to_owned()),
        item_name: "overlap-mirror".to_owned(),
        revision_date: "1".to_owned(),
        metadata_complete: false,
    });
    let op_account = crate::model::OnePasswordAccount {
        account_id: "ACC".to_owned(),
        vault_id: "VAULT".to_owned(),
        ..Default::default()
    };
    app.store.onepassword.enabled = true;
    app.store.onepassword.account = Some(op_account);
    app.store.hosts = vec![visible_mirror.clone()];
    app.store.save().unwrap();
    let pin_pair = ("ACC".to_owned(), "VAULT".to_owned());
    let pin = crate::vault_hosts::TransferTargetPin {
        provider: VaultProvider::OnePassword,
        pinned_bw: None,
        pinned_op: Some(&pin_pair),
    };
    let token_a = Uuid::new_v4();
    let token_b = Uuid::new_v4();
    let pending_a = crate::storage::PendingVaultSecurityFloor {
        token: token_a,
        item_id: Some(visible_mirror.id),
        base_revision: Some("1".to_owned()),
        written_revision: None,
        destination: None,
        provider: VaultProvider::OnePassword,
        alias: "overlap-mirror".to_owned(),
        protocol: Protocol::Ssh,
        address: "10.0.0.1".to_owned(),
        port: 22,
        username: "ops".to_owned(),
        floor: crate::storage::VaultSecurityFloor {
            codex_hidden: true,
            require_call_approval: false,
        },
    };
    let undo_a = crate::vault_hosts::tighten_editor_mirror(
        &pin,
        visible_mirror.id,
        &visible_mirror,
        crate::storage::VaultSecurityFloor {
            codex_hidden: true,
            require_call_approval: false,
        },
        Some(&pending_a),
    )
    .unwrap();
    let tightened_mirror = HostStore::load().unwrap().hosts[0].clone();
    assert!(tightened_mirror.advanced.codex_hidden);
    let mut pending_b = pending_a.clone();
    pending_b.token = token_b;
    let undo_b = crate::vault_hosts::tighten_editor_mirror(
        &pin,
        visible_mirror.id,
        &tightened_mirror,
        crate::storage::VaultSecurityFloor::default(),
        Some(&pending_b),
    )
    .unwrap();
    // A fails first: hidden stays set while B is still active.
    crate::vault_hosts::revert_pre_write_undo(Some(token_a), &undo_a);
    assert!(HostStore::load().unwrap().hosts[0].advanced.codex_hidden);
    // B fails second: mirror returns to visible and temporary bits clear.
    crate::vault_hosts::revert_pre_write_undo(Some(token_b), &undo_b);
    let after_both = HostStore::load().unwrap();
    assert!(!after_both.hosts[0].advanced.codex_hidden);
    assert!(after_both.temporary_mirror_tightenings.is_empty());
    assert!(after_both.pending_vault_security_floors.is_empty());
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

#[test]
fn unix_timestamps_render_as_utc_dates() {
    assert_eq!(super::format_unix_utc(0), "1970-01-01 00:00 UTC");
    assert_eq!(
        super::format_unix_utc(1_758_500_000),
        "2025-09-22 00:13 UTC"
    );
}
