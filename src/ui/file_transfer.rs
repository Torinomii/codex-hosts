use super::{Catalog, HostProfile, HostsApp, ProbeUpdate, Protocol, RemoteFailure, egui};
use crate::sftp::{self, Direction, FileTransferResult, TransferProgress, TransferRequest};
use crate::ssh::{self, OperationLimits};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(super) struct TransferWindow {
    id: Uuid,
    host: HostProfile,
    direction: Direction,
    local_path: String,
    remote_path: String,
    overwrite: bool,
    create_parents: bool,
    state: State,
}

enum State {
    Ready,
    Running(Running),
    Complete(FileTransferResult),
    Error(RemoteFailure),
}

struct Running {
    snapshot: Arc<Vec<HostProfile>>,
    cancellation: CancellationToken,
    progress: watch::Receiver<TransferProgress>,
    result: mpsc::Receiver<Result<FileTransferResult, RemoteFailure>>,
    started: Instant,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

enum Action {
    Browse,
    Start,
    Close,
}

impl HostsApp {
    pub(super) fn saved_transfer_host(&self) -> Option<&HostProfile> {
        let id = self.editor.as_ref()?.profile.id;
        self.store
            .served_hosts()
            .find(|host| host.id == id && host.protocol == Protocol::Ssh)
    }

    pub(super) fn open_file_transfer(&mut self) {
        if let Some(id) = self.saved_transfer_host().map(|host| host.id) {
            self.open_file_transfer_for(id);
        }
    }

    pub(super) fn open_file_transfer_for(&mut self, host_id: Uuid) {
        if self.launch.codex_edit {
            return;
        }
        if self
            .file_transfer
            .as_ref()
            .is_some_and(TransferWindow::is_running)
        {
            return;
        }
        if self.tests_idle() && !self.testing_all {
            self.host_refresh_pending = false;
            if let Err(error) = self.refresh_hosts() {
                self.set_status_format("storage_error", &[("error", &error)]);
            }
        }
        if let Some(host) = self
            .store
            .served_hosts()
            .find(|host| host.id == host_id && host.protocol == Protocol::Ssh)
        {
            self.file_transfer = Some(TransferWindow::new(host.clone()));
        }
    }

    pub(super) fn poll_file_transfer(&mut self) {
        let Some(window) = self.file_transfer.as_mut() else {
            return;
        };
        let State::Running(running) = &window.state else {
            return;
        };
        let result = match running.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => {
                self.repaint_context
                    .request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => Err(RemoteFailure::new(
                "SFTP_FAILED",
                "The file transfer worker stopped unexpectedly.",
            )),
        };
        window.state = match result {
            Ok(result) => {
                self.probe_updates.push(ProbeUpdate {
                    target_id: Some(window.host.id),
                    snapshot: Arc::clone(&running.snapshot),
                    refreshed: Vec::new(),
                    verified: result.verified_host_keys.clone(),
                });
                State::Complete(result)
            }
            Err(error) => {
                if error.code == "APPROVAL_TARGET_CHANGED" {
                    self.host_refresh_pending = true;
                }
                State::Error(error)
            }
        };
    }

    pub(super) fn show_file_transfer(&mut self, ctx: &egui::Context) {
        if self.launch.codex_edit {
            return;
        }
        let can_browse = self.file_picker.is_none() && !self.has_blocking_modal();
        let Some(window) = self.file_transfer.as_mut() else {
            return;
        };
        let action = window.show(ctx, &self.catalog, can_browse);
        match action {
            Some(Action::Browse) => {
                let (id, direction) = (window.id, window.direction);
                self.start_file_picker(
                    move || {
                        let dialog = rfd::FileDialog::new();
                        match direction {
                            Direction::Upload => dialog.pick_file(),
                            Direction::Download => dialog.save_file(),
                        }
                    },
                    move |app, path| {
                        if let Some(window) = app.file_transfer.as_mut().filter(|window| {
                            window.id == id && window.direction == direction && !window.is_running()
                        }) {
                            window.local_path = path.display().to_string();
                        }
                    },
                );
            }
            Some(Action::Start) => {
                let authorized_host = self.store.served_hosts().find(|host| {
                    host.id == window.host.id && host.connection_details_equal(&window.host)
                });
                if let Some(host) = authorized_host {
                    window.host = host.clone();
                    window.start(Arc::new(self.store.hosts.clone()), ctx.clone());
                } else {
                    window.state = State::Error(RemoteFailure::new(
                        "APPROVAL_TARGET_CHANGED",
                        "The saved host changed after this transfer window opened.",
                    ));
                }
            }
            Some(Action::Close) => self.file_transfer = None,
            None => {}
        }
    }
}

impl TransferWindow {
    fn new(host: HostProfile) -> Self {
        Self {
            id: Uuid::new_v4(),
            host,
            direction: Direction::Upload,
            local_path: String::new(),
            remote_path: String::new(),
            overwrite: false,
            create_parents: false,
            state: State::Ready,
        }
    }

    pub(super) fn is_running(&self) -> bool {
        matches!(self.state, State::Running(_))
    }

    fn accept_drop(&mut self, ctx: &egui::Context) {
        let files = ctx.input(|input| input.raw.dropped_files.clone());
        if let Some(path) = files
            .into_iter()
            .filter_map(|file| file.path)
            .find(|path| !path.as_os_str().is_empty() && !path.is_dir())
        {
            self.local_path = path.display().to_string();
            if self.direction == Direction::Upload
                && self.remote_path.trim().is_empty()
                && let Some(name) = path.file_name().and_then(|name| name.to_str())
            {
                self.remote_path = format!("/tmp/{name}");
            }
        }
    }

    fn start(&mut self, snapshot: Arc<Vec<HostProfile>>, context: egui::Context) {
        let request = TransferRequest {
            direction: self.direction,
            local_path: PathBuf::from(&self.local_path),
            remote_path: self.remote_path.clone(),
            overwrite: self.overwrite,
            create_parents: self.create_parents,
            mode: None,
            atomic: Some(true),
            resume: false,
        };
        let host = self.host.clone();
        let hosts = Arc::clone(&snapshot);
        let cancellation = CancellationToken::new();
        let cancel = cancellation.clone();
        let (send_progress, progress) = watch::channel(TransferProgress::default());
        let (sender, result) = mpsc::channel();
        ssh::runtime().spawn(crate::bitwarden::scope_call_session(async move {
            let limits = OperationLimits {
                connect_timeout: Some(host.advanced.connect_timeout_s
                    .map_or(crate::mcp::DEFAULT_CONNECT_TIMEOUT, |seconds| Duration::from_secs(u64::from(seconds)))),
                // Start authorizes the displayed endpoint, including for vault admission.
                approved: true,
                ..Default::default()
            };
            let repaint = context.clone();
            let callback: sftp::ProgressCallback = Arc::new(move |progress| {
                send_progress.send_replace(progress);
                repaint.request_repaint();
            });
            let direction = request.direction;
            let event = if direction == Direction::Upload { "upload_file" } else { "download_file" };
            let audit = crate::logging::Span::new("sftp", event, Some(&host.alias));
            let result = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(RemoteFailure::new("CANCELLED", "The file transfer was cancelled.")),
                prepared = request.prepare(&host) => match prepared {
                    Ok(prepared) => prepared.run(&host, &hosts, limits, &cancel, Some(callback)).await,
                    Err(error) => Err(error),
                },
            };
            audit.finish(&result, || {
                let mut metrics = result.as_ref().map_or_else(|_| serde_json::json!({}), FileTransferResult::audit_metrics);
                metrics["direction"] = serde_json::json!(direction);
                metrics["atomic"] = serde_json::json!(true);
                metrics["resume"] = serde_json::json!(false);
                metrics["background"] = serde_json::json!(false);
                metrics
            });
            let _ = sender.send(result);
            context.request_repaint();
        }));
        self.state = State::Running(Running {
            snapshot,
            cancellation,
            progress,
            result,
            started: Instant::now(),
        });
    }

    fn show(&mut self, ctx: &egui::Context, catalog: &Catalog, can_browse: bool) -> Option<Action> {
        let mut open = true;
        let mut action = None;
        let mut cancel = false;
        let running = self.is_running();
        let accepts_drop = !running && can_browse;
        if accepts_drop {
            self.accept_drop(ctx);
        }
        let hovering = accepts_drop && ctx.input(|input| !input.raw.hovered_files.is_empty());
        egui::Window::new(catalog.text("sftp_title"))
            .id(egui::Id::new("sftp_file_transfer"))
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .default_width(460.0)
            .resizable(false)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.label(egui::RichText::new(&self.host.alias).strong());
                ui.label(super::host_list::host_address(&self.host));
                ui.add_space(8.0);
                if hovering {
                    egui::Frame::new()
                        .fill(super::theme::accent_bar_fill(ui.visuals()))
                        .corner_radius(6)
                        .inner_margin(8)
                        .show(ui, |ui| ui.label(catalog.text("sftp_drop_hint")));
                }
                let mut submit = false;
                ui.add_enabled_ui(!running, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.selectable_value(
                            &mut self.direction,
                            Direction::Upload,
                            catalog.text("sftp_upload"),
                        );
                        ui.selectable_value(
                            &mut self.direction,
                            Direction::Download,
                            catalog.text("sftp_download"),
                        );
                    });
                    ui.label(catalog.text("sftp_local_path"));
                    ui.horizontal(|ui| {
                        let field = ui.add(
                            egui::TextEdit::singleline(&mut self.local_path)
                                .id_salt("sftp_local_path_input")
                                .desired_width((ui.available_width() - 110.0).max(100.0)),
                        );
                        submit |= can_browse && super::theme::submitted_with_enter(ui, &field);
                        if !self.local_path.is_empty() {
                            field
                                .on_hover_text(&self.local_path)
                                .on_disabled_hover_text(&self.local_path);
                        }
                        if ui
                            .add_enabled(can_browse, egui::Button::new(catalog.text("sftp_browse")))
                            .clicked()
                        {
                            action = Some(Action::Browse);
                        }
                    });
                    ui.label(catalog.text("sftp_remote_path"));
                    let field = ui.add(
                        egui::TextEdit::singleline(&mut self.remote_path)
                            .id_salt("sftp_remote_path_input")
                            .hint_text("/tmp/file.bin")
                            .desired_width(f32::INFINITY),
                    );
                    submit |= can_browse && super::theme::submitted_with_enter(ui, &field);
                    if !self.remote_path.is_empty() {
                        field
                            .on_hover_text(&self.remote_path)
                            .on_disabled_hover_text(&self.remote_path);
                    }
                    ui.checkbox(&mut self.overwrite, catalog.text("sftp_overwrite"));
                    ui.checkbox(
                        &mut self.create_parents,
                        catalog.text("sftp_create_parents"),
                    );
                });
                ui.add_space(8.0);
                match &self.state {
                    State::Ready => {}
                    State::Running(running) => show_progress(ui, catalog, running),
                    State::Complete(result) => {
                        ui.label(catalog.format(
                            "sftp_complete",
                            &[
                                (
                                    "bytes",
                                    &sftp::format_bytes(result.bytes_transferred as f64),
                                ),
                                (
                                    "elapsed",
                                    &format!("{:.1}", result.duration_ms as f64 / 1000.0),
                                ),
                            ],
                        ));
                        ui.add(
                            egui::Label::new(egui::RichText::new(&result.sha256).monospace())
                                .wrap(),
                        );
                        super::theme::copy_button(
                            ui,
                            catalog,
                            "sftp_copy_sha256",
                            egui::Id::new(("sftp_copy_sha256", self.id, &result.sha256)),
                            Some(&result.sha256),
                            false,
                        );
                        if let Some(warning) = &result.warning {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(warning).color(ui.visuals().warn_fg_color),
                                )
                                .wrap(),
                            );
                        }
                    }
                    State::Error(error) => {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(error_text(catalog, error))
                                    .color(ui.visuals().error_fg_color),
                            )
                            .wrap(),
                        );
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if let State::Running(running) = &self.state {
                        if ui
                            .add_enabled(
                                !running.cancellation.is_cancelled(),
                                egui::Button::new(catalog.text("cancel")),
                            )
                            .clicked()
                        {
                            cancel = true;
                        }
                    } else {
                        let can_start = can_browse
                            && !self.local_path.is_empty()
                            && !self.remote_path.is_empty();
                        let start = ui
                            .add_enabled(
                                can_start,
                                super::theme::primary_button(ui, catalog.text("sftp_start")),
                            )
                            .clicked();
                        if can_start && (start || submit) {
                            action = Some(Action::Start);
                        }
                        let key = if matches!(self.state, State::Ready) {
                            "cancel"
                        } else {
                            "close"
                        };
                        if ui.button(catalog.text(key)).clicked() {
                            action = Some(Action::Close);
                        }
                    }
                });
            });
        if running
            && (cancel || !open)
            && let State::Running(running) = &self.state
        {
            running.cancellation.cancel();
            return None;
        }
        if !open { Some(Action::Close) } else { action }
    }
}

fn show_progress(ui: &mut egui::Ui, catalog: &Catalog, running: &Running) {
    let progress = running.progress.borrow();
    let elapsed = running
        .started
        .elapsed()
        .max(progress.elapsed)
        .as_secs_f64();
    let fraction = progress
        .total_bytes
        .filter(|total| *total != 0)
        .map(|total| (progress.bytes_transferred as f64 / total as f64).clamp(0.0, 1.0) as f32);
    let mut bar = egui::ProgressBar::new(fraction.unwrap_or_default());
    if fraction.is_some() {
        bar = bar.show_percentage();
    }
    ui.add(bar);
    let bytes = sftp::format_bytes(progress.bytes_transferred as f64);
    let total = progress
        .total_bytes
        .map(|total| sftp::format_bytes(total as f64));
    let speed = sftp::format_bytes(progress.bytes_transferred as f64 / elapsed.max(0.001));
    ui.label(
        catalog.format(
            "sftp_progress",
            &[
                ("bytes", &bytes),
                (
                    "total",
                    total
                        .as_deref()
                        .unwrap_or_else(|| catalog.text("sftp_unknown_size")),
                ),
                ("speed", &speed),
                ("elapsed", &format!("{elapsed:.1}")),
            ],
        ),
    );
    if running.cancellation.is_cancelled() {
        ui.label(catalog.text("sftp_cancelling"));
    }
}

fn error_text(catalog: &Catalog, error: &RemoteFailure) -> String {
    let key = match error.code {
        "BITWARDEN_LOCKED" => "sftp_vault_locked",
        "APPROVAL_TARGET_CHANGED" => "sftp_host_changed",
        "CANCELLED" => "sftp_cancelled",
        _ => "sftp_error",
    };
    let base = catalog.format(key, &[("code", error.code), ("error", &error.message)]);
    if error.code == "CANCELLED"
        && let Some(detail) = error
            .message
            .strip_prefix("The SFTP operation was cancelled.")
            .map(str::trim)
            .filter(|note| !note.is_empty())
    {
        return format!("{base} {detail}");
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::{
        click_events, find_text_rect, key_event, metadata_test_app, painted_texts,
    };

    const SHA256: &str = "8cf19e5cf2eb57a4cae22b27b126e4954bf547e35ca79fb3c261c8ef29716b47";

    fn screen() -> egui::Rect {
        egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(820.0, 620.0))
    }

    fn frame(
        context: &egui::Context,
        events: Vec<egui::Event>,
        mut content: impl FnMut(&mut egui::Ui),
    ) -> egui::FullOutput {
        context.run_ui(
            egui::RawInput {
                screen_rect: Some(screen()),
                events,
                ..Default::default()
            },
            |ui| content(ui),
        )
    }

    fn host() -> HostProfile {
        HostProfile {
            alias: "transfer-fixture".into(),
            address: "example.test".into(),
            username: "sftp-user".into(),
            ..Default::default()
        }
    }

    fn assert_fits(output: &egui::FullOutput, label: &str, locale: &str) {
        let texts = painted_texts(&output.shapes);
        assert!(
            texts.iter().any(|(text, bounds, clip)| {
                text == label
                    && screen().contains_rect(*bounds)
                    && clip.expand(1.0).contains_rect(*bounds)
            }),
            "{locale}: missing or clipped {label:?}"
        );
    }

    #[test]
    fn transfer_form_progress_and_checksum_fit_at_820_by_620_in_every_locale() {
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let ctx = egui::Context::default();
            crate::ui::theme::configure_fonts(&ctx, locale);
            crate::ui::theme::apply_style(&ctx);
            let catalog = Catalog::for_locale(Some(locale));
            let mut window = TransferWindow::new(host());
            window.local_path = "C:/transfer/data.bin".into();
            window.remote_path = "~/data.bin".into();
            let mut render = |events| {
                frame(&ctx, events, |_| {
                    window.show(&ctx, &catalog, true);
                })
            };
            render(vec![]);
            let initial = render(vec![]);
            for key in [
                "sftp_title",
                "sftp_upload",
                "sftp_download",
                "sftp_local_path",
                "sftp_remote_path",
                "sftp_browse",
                "sftp_overwrite",
                "sftp_create_parents",
                "sftp_start",
                "cancel",
            ] {
                assert_fits(&initial, catalog.text(key), locale);
            }
            for text in [
                "transfer-fixture",
                "sftp-user@example.test:22",
                "C:/transfer/data.bin",
                "~/data.bin",
            ] {
                assert_fits(&initial, text, locale);
            }
            let download = find_text_rect(&initial.shapes, catalog.text("sftp_download")).unwrap();
            let overwrite =
                find_text_rect(&initial.shapes, catalog.text("sftp_overwrite")).unwrap();
            let parents =
                find_text_rect(&initial.shapes, catalog.text("sftp_create_parents")).unwrap();
            render(click_events(download.center()));
            render(click_events(overwrite.center()));
            render(click_events(parents.center()));
            assert!(window.direction == Direction::Download, "{locale}");
            assert!(window.overwrite && window.create_parents, "{locale}");

            let (_progress, progress) = watch::channel(TransferProgress {
                bytes_transferred: 8 * 1024 * 1024,
                total_bytes: Some(16 * 1024 * 1024),
                elapsed: Duration::from_secs(2),
                ..Default::default()
            });
            let (_send, result) = mpsc::channel();
            window.state = State::Running(Running {
                snapshot: Arc::new(vec![host()]),
                cancellation: CancellationToken::new(),
                progress,
                result,
                started: Instant::now(),
            });
            frame(&ctx, vec![], |_| {
                window.show(&ctx, &catalog, true);
            });
            let running = frame(&ctx, vec![], |_| {
                window.show(&ctx, &catalog, true);
            });
            assert_fits(&running, "50%", locale);
            assert_fits(
                &running,
                &catalog.format(
                    "sftp_progress",
                    &[
                        ("bytes", "8.0 MiB"),
                        ("total", "16.0 MiB"),
                        ("speed", "4.0 MiB"),
                        ("elapsed", "2.0"),
                    ],
                ),
                locale,
            );
            let cancel = find_text_rect(&running.shapes, catalog.text("cancel")).unwrap();
            frame(&ctx, click_events(cancel.center()), |_| {
                window.show(&ctx, &catalog, true);
            });
            assert!(
                matches!(&window.state, State::Running(running) if running.cancellation.is_cancelled()),
                "{locale}"
            );

            window.state = State::Complete(FileTransferResult {
                schema_version: 1,
                status: "ok",
                host_alias: "transfer-fixture".into(),
                direction: Direction::Download,
                protocol: "sftp",
                local_path: window.local_path.clone().into(),
                remote_path: window.remote_path.clone(),
                resolved_remote_path: window.remote_path.clone(),
                resumed_from_bytes: 0,
                bytes_transferred: 16 * 1024 * 1024,
                sha256: SHA256.into(),
                duration_ms: 3000,
                verified_host_keys: Vec::new(),
                warning: None,
            });
            frame(&ctx, vec![], |_| {
                window.show(&ctx, &catalog, true);
            });
            let complete = frame(&ctx, vec![], |_| {
                window.show(&ctx, &catalog, true);
            });
            assert_fits(&complete, SHA256, locale);
            assert_fits(
                &complete,
                &catalog.format(
                    "sftp_complete",
                    &[("bytes", "16.0 MiB"), ("elapsed", "3.0")],
                ),
                locale,
            );
            assert_fits(&complete, catalog.text("sftp_copy_sha256"), locale);
            let copy = find_text_rect(&complete.shapes, catalog.text("sftp_copy_sha256")).unwrap();
            let copied = frame(&ctx, click_events(copy.center()), |_| {
                window.show(&ctx, &catalog, true);
            });
            assert!(
                copied.platform_output.commands.iter().any(|command| {
                    matches!(command, egui::OutputCommand::CopyText(text) if text == SHA256)
                }),
                "{locale}"
            );
            let feedback = frame(&ctx, vec![], |_| {
                window.show(&ctx, &catalog, true);
            });
            assert_fits(&feedback, catalog.text("copy_feedback"), locale);
        }
    }

    #[test]
    fn dropping_a_file_prefills_upload_paths_and_enter_submits_the_form() {
        let context = egui::Context::default();
        let catalog = Catalog::for_locale(Some("en"));
        let mut window = TransferWindow::new(host());
        let path = PathBuf::from("C:/input/example.bin");
        let drop_file = |path: PathBuf| egui::DroppedFile {
            path: Some(path),
            ..Default::default()
        };
        let show =
            |window: &mut TransferWindow, can_browse, dropped_files, hovered_files, events| {
                let mut action = None;
                let output = context.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen()),
                        dropped_files,
                        hovered_files,
                        events,
                        ..Default::default()
                    },
                    |_| {
                        action = window.show(&context, &catalog, can_browse);
                    },
                );
                (output, action)
            };
        show(&mut window, true, vec![], vec![], vec![]);
        let (hovered, _) = show(
            &mut window,
            true,
            vec![],
            vec![egui::HoveredFile::default()],
            vec![],
        );
        assert_fits(&hovered, catalog.text("sftp_drop_hint"), "en");
        show(
            &mut window,
            false,
            vec![drop_file(path.clone())],
            vec![],
            vec![],
        );
        assert!(window.local_path.is_empty());
        let (_, action) = show(
            &mut window,
            true,
            vec![
                drop_file(PathBuf::new()),
                drop_file(std::env::temp_dir()),
                drop_file(path.clone()),
                drop_file("C:/input/other.bin".into()),
            ],
            vec![],
            vec![],
        );
        assert!(
            action.is_none(),
            "a drop fills in paths without starting a transfer"
        );
        assert_eq!(window.local_path, path.display().to_string());
        assert_eq!(window.remote_path, "/tmp/example.bin");

        let (ready, _) = show(&mut window, true, vec![], vec![], vec![]);
        for label in [path.display().to_string(), "/tmp/example.bin".into()] {
            let field = find_text_rect(&ready.shapes, &label).unwrap().center();
            show(&mut window, true, vec![], vec![], click_events(field));
            let (_, started) = show(
                &mut window,
                true,
                vec![],
                vec![],
                vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
            );
            assert!(matches!(started, Some(Action::Start)), "{label}");
        }
        window.direction = Direction::Download;
        window.remote_path.clear();
        show(
            &mut window,
            true,
            vec![drop_file("C:/input/download.bin".into())],
            vec![],
            vec![],
        );
        assert!(window.remote_path.is_empty());
        let previous = window.local_path.clone();
        let (_send_progress, progress) = watch::channel(TransferProgress::default());
        let (_sender, result) = mpsc::channel();
        window.state = State::Running(Running {
            snapshot: Arc::new(vec![host()]),
            progress,
            result,
            cancellation: CancellationToken::new(),
            started: Instant::now(),
        });
        let (running, action) = show(
            &mut window,
            true,
            vec![drop_file(path)],
            vec![egui::HoveredFile::default()],
            vec![],
        );
        assert_eq!(window.local_path, previous);
        assert!(
            action.is_none()
                && find_text_rect(&running.shapes, catalog.text("sftp_drop_hint")).is_none()
        );
        let mut app = metadata_test_app(&context, "en", host());
        app.file_transfer = Some(window);
        let escape = || vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)];
        frame(&context, escape(), |ui| app.render(ui));
        assert!(app.file_transfer.as_ref().unwrap().is_running());
        app.file_transfer.as_mut().unwrap().state = State::Ready;
        frame(&context, escape(), |ui| app.render(ui));
        assert!(app.file_transfer.is_none());
    }

    #[test]
    fn host_editor_offers_file_transfer_only_for_saved_ssh_hosts() {
        let context = egui::Context::default();
        let mut app = metadata_test_app(&context, "en", host());
        let label = app.catalog.text("sftp_title").to_owned();
        let render = |app: &mut HostsApp| frame(&context, vec![], |ui| app.render(ui));
        render(&mut app);
        assert_fits(&render(&mut app), &label, "en");
        app.editor.as_mut().unwrap().draft = true;
        assert!(find_text_rect(&render(&mut app).shapes, &label).is_none());
        app.editor.as_mut().unwrap().draft = false;
        app.launch.codex_edit = true;
        assert!(find_text_rect(&render(&mut app).shapes, &label).is_none());
        app.launch.codex_edit = false;
        app.store.hosts[0].protocol = Protocol::Telnet;
        assert!(find_text_rect(&render(&mut app).shapes, &label).is_none());
    }
}
