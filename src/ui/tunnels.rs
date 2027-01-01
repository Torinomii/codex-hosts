use std::sync::{Arc, mpsc};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    Catalog, HostProfile, HostStore, HostsApp, ProbeUpdate, Protocol, RemoteFailure, egui,
};
use crate::model::{DEFAULT_LOOPBACK, MAX_PORT_FORWARDS, PortForwardRule};
use crate::ssh::{self, OperationLimits};
use crate::tunnel::{self, TunnelSnapshot, TunnelSpec, TunnelState};

pub(super) struct TunnelsWindow {
    pub(super) open: bool,
    host: Option<Uuid>,
    local_bind: String,
    local_port: String,
    remote_host: String,
    remote_port: String,
    label: String,
    pending: Option<PendingStart>,
    error: Option<RemoteFailure>,
}

impl Default for TunnelsWindow {
    fn default() -> Self {
        Self {
            open: false,
            host: None,
            local_bind: DEFAULT_LOOPBACK.into(),
            local_port: String::new(),
            remote_host: DEFAULT_LOOPBACK.into(),
            remote_port: String::new(),
            label: String::new(),
            pending: None,
            error: None,
        }
    }
}

struct PendingStart {
    host_id: Uuid,
    alias: String,
    mapping: String,
    snapshot: Arc<Vec<HostProfile>>,
    cancel: CancellationToken,
    receiver: mpsc::Receiver<Result<TunnelSnapshot, RemoteFailure>>,
}

impl Drop for PendingStart {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

enum Action {
    Start(Uuid, TunnelSpec),
    Save(Uuid, TunnelSpec),
    Remove(Uuid, Uuid),
    Stop(Uuid),
    Dismiss(Uuid),
}

impl HostsApp {
    pub(super) fn tunnels_button_text(&self) -> String {
        let count = self.tunnels.running_count();
        if count == 0 {
            self.catalog.text("tunnel_title").into()
        } else {
            self.catalog
                .format("tunnel_title_count", &[("count", &count.to_string())])
        }
    }

    pub(super) fn open_tunnels(&mut self, host: Option<Uuid>) {
        if self.launch.codex_edit {
            return;
        }
        if self.tests_idle() && !self.testing_all {
            self.host_refresh_pending = false;
            if let Err(error) = self.refresh_hosts() {
                self.set_status_format("storage_error", &[("error", &error)]);
            }
        }
        if host.is_some() {
            self.tunnels_window.host = host;
        }
        self.tunnels_window.open = true;
    }

    pub(super) fn show_tunnels(&mut self, ctx: &egui::Context) {
        if self.launch.codex_edit {
            return;
        }
        if !self.tunnels_window.open {
            return;
        }
        let allow_submit = !self.has_blocking_modal();
        let action = self.tunnels_window.show(
            ctx,
            &self.catalog,
            &self.store,
            &self.tunnels.list(),
            allow_submit,
        );
        match action {
            Some(Action::Start(host, spec)) => self.start_tunnel(host, spec, ctx.clone()),
            Some(Action::Save(host, spec)) => match spec.preset() {
                Ok(rule) => self.update_presets(host, Some(rule), None),
                Err(error) => self.tunnels_window.error = Some(error),
            },
            Some(Action::Remove(host, rule)) => self.update_presets(host, None, Some(rule)),
            Some(Action::Stop(id)) => {
                self.tunnels.stop(id);
            }
            Some(Action::Dismiss(id)) => self.tunnels.dismiss(id),
            None => {}
        }
    }

    fn update_presets(
        &mut self,
        host_id: Uuid,
        add: Option<PortForwardRule>,
        remove: Option<Uuid>,
    ) {
        let missing = self.catalog.text("tunnel_host_changed").to_owned();
        let limit = self.catalog.format(
            "tunnel_preset_limit",
            &[("count", &MAX_PORT_FORWARDS.to_string())],
        );
        let mut limit_exceeded = false;
        let result = self.mutate_store(|store| {
            if !ssh_hosts(store).any(|host| host.id == host_id) {
                return Err(missing);
            }
            let rules = &mut store
                .hosts
                .iter_mut()
                .find(|host| host.id == host_id)
                .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?
                .advanced
                .port_forwards;
            if let Some(rule) = add {
                rules.push(rule);
                if !PortForwardRule::valid_presets(rules) {
                    limit_exceeded = true;
                    return Err(limit);
                }
            }
            if let Some(id) = remove {
                rules.retain(|rule| rule.id != id);
            }
            Ok(())
        });
        match result {
            Ok(()) => self.tunnels_window.error = None,
            Err(error) => {
                let code = if limit_exceeded {
                    "TUNNEL_INVALID_SPEC"
                } else {
                    "STORE_WRITE_FAILED"
                };
                self.tunnels_window.error = Some(RemoteFailure::new(code, error))
            }
        }
    }

    fn start_tunnel(&mut self, host_id: Uuid, spec: TunnelSpec, context: egui::Context) {
        let Some(host) = ssh_hosts(&self.store)
            .find(|host| host.id == host_id)
            .cloned()
        else {
            return;
        };
        let mapping = match spec.validate().and_then(|(local, remote)| {
            crate::tool::validate_profile(&host)?;
            Ok(mapping(local, remote, spec.remote_port))
        }) {
            Ok(mapping) => mapping,
            Err(error) => {
                self.tunnels_window.error = Some(error);
                return;
            }
        };
        let snapshot = Arc::new(self.store.hosts.clone());
        let hosts = Arc::clone(&snapshot);
        let cancel = CancellationToken::new();
        let cancellation = cancel.clone();
        let tunnels = Arc::clone(&self.tunnels);
        let alias = host.alias.clone();
        let (sender, receiver) = mpsc::channel();
        ssh::runtime().spawn(crate::bitwarden::scope_call_session(async move {
            let limits = OperationLimits {
                connect_timeout: Some(
                    host.advanced
                        .connect_timeout_s
                        .map_or(crate::mcp::DEFAULT_CONNECT_TIMEOUT, |seconds| {
                            Duration::from_secs(u64::from(seconds))
                        }),
                ),
                // The GUI's Start action authorizes the current saved target.
                approved: true,
                ..Default::default()
            };
            let result = tunnels
                .start(&host, &hosts, spec, limits, &cancellation)
                .await;
            if let Err(mpsc::SendError(Ok(tunnel))) = sender.send(result) {
                tunnels.stop(tunnel.id);
            }
            context.request_repaint();
        }));
        self.tunnels_window.pending = Some(PendingStart {
            host_id,
            alias,
            mapping,
            snapshot,
            cancel,
            receiver,
        });
        self.tunnels_window.error = None;
    }

    pub(super) fn poll_tunnels(&mut self) {
        let Some(pending) = self.tunnels_window.pending.as_ref() else {
            return;
        };
        let result = match pending.receiver.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err(RemoteFailure::new(
                "TUNNEL_FAILED",
                "The port forwarding worker stopped unexpectedly.",
            )),
        };
        match result {
            Ok(tunnel) if pending.cancel.is_cancelled() => {
                self.tunnels.stop(tunnel.id);
            }
            Ok(tunnel) => self.probe_updates.push(ProbeUpdate {
                target_id: Some(pending.host_id),
                snapshot: Arc::clone(&pending.snapshot),
                refreshed: Vec::new(),
                verified: tunnel.verified_host_keys,
            }),
            Err(error) => {
                if error.code == "APPROVAL_TARGET_CHANGED" {
                    self.host_refresh_pending = true;
                }
                self.tunnels_window.error = Some(error);
            }
        }
        self.tunnels_window.pending = None;
    }

    pub(super) fn stop_host_tunnels(&mut self, host_id: Uuid) {
        if self
            .tunnels_window
            .pending
            .as_ref()
            .is_some_and(|pending| pending.host_id == host_id)
        {
            self.tunnels_window.cancel_start();
        }
        self.tunnels.stop_for_host(host_id);
    }

    pub(super) fn stop_deleted_tunnels(&mut self) {
        let valid: std::collections::HashSet<_> =
            ssh_hosts(&self.store).map(|host| host.id).collect();
        if self
            .tunnels_window
            .pending
            .as_ref()
            .is_some_and(|pending| !valid.contains(&pending.host_id))
        {
            self.tunnels_window.cancel_start();
        }
        self.tunnels.stop_unless_hosts_valid(&valid);
    }
}

fn ssh_hosts(store: &HostStore) -> impl Iterator<Item = &HostProfile> {
    store
        .served_hosts()
        .filter(|host| host.protocol == Protocol::Ssh)
}

impl TunnelsWindow {
    pub(super) fn is_starting(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn cancel_start(&self) {
        if let Some(pending) = &self.pending {
            pending.cancel.cancel();
        }
    }

    fn spec(&self) -> Result<TunnelSpec, RemoteFailure> {
        let port = |text: &str| {
            text.trim().parse::<u16>().map_err(|_| {
                RemoteFailure::new(
                    "TUNNEL_INVALID_SPEC",
                    "Enter a valid local and remote port.",
                )
            })
        };
        Ok(TunnelSpec {
            local_bind: self.local_bind.clone(),
            local_port: if self.local_port.trim().is_empty() {
                0
            } else {
                port(&self.local_port)?
            },
            remote_host: self.remote_host.clone(),
            remote_port: port(&self.remote_port)?,
            label: self.label.clone(),
        })
    }

    fn show(
        &mut self,
        ctx: &egui::Context,
        catalog: &Catalog,
        store: &HostStore,
        tunnels: &[TunnelSnapshot],
        allow_submit: bool,
    ) -> Option<Action> {
        let hosts: Vec<_> = ssh_hosts(store).collect();
        if !hosts.iter().any(|host| Some(host.id) == self.host) {
            self.host = hosts.first().map(|host| host.id);
        }
        let mut open = self.open;
        let mut action = None;
        let max_height = (ctx.content_rect().height() - 64.0).max(150.0);
        egui::Window::new(catalog.text("tunnel_title"))
            .id(egui::Id::new("port_forwarding"))
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .default_width(510.0)
            .max_width(620.0)
            .default_height(max_height.min(530.0))
            .max_height(max_height)
            .vscroll(true)
            .collapsible(false)
            .show(ctx, |ui| {
                action = self.show_form(ui, catalog, &hosts, allow_submit);
                ui.separator();
                ui.heading(catalog.text("tunnel_active"));
                if let Some(pending) = &self.pending {
                    show_starting(ui, catalog, pending);
                }
                if tunnels.is_empty() && self.pending.is_none() {
                    ui.label(catalog.text("tunnel_no_active"));
                }
                for tunnel in tunnels {
                    action = show_tunnel(ui, catalog, tunnel).or(action.take());
                }
                ui.separator();
                ui.heading(catalog.text("tunnel_presets"));
                if hosts
                    .iter()
                    .all(|host| host.advanced.port_forwards.is_empty())
                {
                    ui.label(catalog.text("tunnel_no_presets"));
                }
                for host in &hosts {
                    for rule in &host.advanced.port_forwards {
                        ui.push_id(rule.id, |ui| {
                            action = show_preset(ui, catalog, host, rule, self.pending.is_none())
                                .or(action.take());
                        });
                    }
                }
            });
        self.open = open;
        if open
            && tunnels
                .iter()
                .any(|tunnel| matches!(tunnel.state, TunnelState::Running))
        {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        action
    }

    fn show_form(
        &mut self,
        ui: &mut egui::Ui,
        catalog: &Catalog,
        hosts: &[&HostProfile],
        allow_submit: bool,
    ) -> Option<Action> {
        ui.heading(catalog.text("tunnel_quick"));
        let selected = hosts.iter().find(|host| Some(host.id) == self.host);
        let mut submit = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(catalog.text("tunnel_host"));
            egui::ComboBox::from_id_salt("tunnel_host")
                .width(310.0)
                .selected_text(selected.map_or_else(
                    || catalog.text("tunnel_no_hosts").to_owned(),
                    |host| {
                        format!(
                            "{} · {}",
                            host.alias,
                            tunnel::remote_address(&host.address, host.port)
                        )
                    },
                ))
                .truncate()
                .show_ui(ui, |ui| {
                    for host in hosts {
                        ui.selectable_value(&mut self.host, Some(host.id), &host.alias);
                    }
                });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(catalog.text("tunnel_local_bind"));
            egui::ComboBox::from_id_salt("tunnel_bind")
                .selected_text(&self.local_bind)
                .width(100.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.local_bind,
                        DEFAULT_LOOPBACK.to_owned(),
                        DEFAULT_LOOPBACK,
                    );
                    ui.selectable_value(&mut self.local_bind, "::1".to_owned(), "::1");
                });
            ui.label(catalog.text("tunnel_local_port"));
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.local_port)
                    .desired_width(88.0)
                    .hint_text(catalog.text("tunnel_auto_port"))
                    .char_limit(5),
            );
            submit |= allow_submit && super::theme::submitted_with_enter(ui, &field);
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(catalog.text("tunnel_remote_host"));
            let field =
                ui.add(egui::TextEdit::singleline(&mut self.remote_host).desired_width(145.0));
            submit |= allow_submit && super::theme::submitted_with_enter(ui, &field);
            ui.label(catalog.text("tunnel_remote_port"));
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.remote_port)
                    .desired_width(60.0)
                    .hint_text("1111")
                    .char_limit(5),
            );
            submit |= allow_submit && super::theme::submitted_with_enter(ui, &field);
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(catalog.text("tunnel_label"));
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.label)
                    .desired_width(220.0)
                    .char_limit(80),
            );
            submit |= allow_submit && super::theme::submitted_with_enter(ui, &field);
        });
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            let can_start = self.host.is_some() && self.pending.is_none();
            let start_pressed = ui
                .add_enabled(
                    can_start,
                    super::theme::primary_button(ui, catalog.text("tunnel_start")),
                )
                .clicked();
            let start =
                can_start && (start_pressed || (submit && !self.remote_port.trim().is_empty()));
            let save = ui
                .add_enabled(
                    self.host.is_some(),
                    egui::Button::new(catalog.text("tunnel_save_preset")),
                )
                .clicked();
            if (start || save)
                && let Some(host) = self.host
            {
                match self.spec() {
                    Ok(spec) if start => action = Some(Action::Start(host, spec)),
                    Ok(spec) => action = Some(Action::Save(host, spec)),
                    Err(error) => self.error = Some(error),
                }
            }
        });
        if let Some(error) = &self.error {
            let message = match error.code {
                "TUNNEL_INVALID_SPEC" => catalog.text("tunnel_invalid_spec"),
                "APPROVAL_TARGET_CHANGED" => catalog.text("tunnel_host_changed"),
                "TUNNEL_BIND_FAILED" => catalog.text("tunnel_bind_failed"),
                "TUNNEL_LIMIT" => catalog.text("tunnel_limit"),
                "BITWARDEN_LOCKED" => catalog.text("sftp_vault_locked"),
                "CANCELLED" => catalog.text("tunnel_cancelled"),
                _ => &error.message,
            };
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!("{} · {message}", error.code),
            );
        }
        action
    }
}

fn mapping(local: impl std::fmt::Display, remote: &str, port: u16) -> String {
    format!("{local} → {}", tunnel::remote_address(remote, port))
}

fn show_starting(ui: &mut egui::Ui, catalog: &Catalog, pending: &PendingStart) {
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(ui.visuals().hyperlink_color, "●");
        ui.label(catalog.text("tunnel_starting"));
        ui.spinner();
        ui.label(&pending.alias);
        if ui.button(catalog.text("cancel")).clicked() {
            pending.cancel.cancel();
        }
    });
    ui.label(&pending.mapping);
}

fn show_tunnel(ui: &mut egui::Ui, catalog: &Catalog, tunnel: &TunnelSnapshot) -> Option<Action> {
    let (status, color) = match &tunnel.state {
        TunnelState::Running => ("tunnel_running", super::theme::success_color(ui.visuals())),
        TunnelState::Stopped => ("tunnel_stopped", ui.visuals().weak_text_color()),
        TunnelState::Failed { .. } => ("tunnel_failed", ui.visuals().error_fg_color),
    };
    let running = matches!(tunnel.state, TunnelState::Running);
    let mut action = None;
    ui.push_id(tunnel.id, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(color, "●");
            ui.label(catalog.text(status));
            ui.strong(&tunnel.host_alias);
            if !tunnel.label.is_empty() {
                ui.label(&tunnel.label);
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(mapping(
                tunnel.local_addr,
                &tunnel.remote_host,
                tunnel.remote_port,
            ));
            if running {
                let url = tunnel::url_hint(tunnel.local_addr);
                if ui
                    .button(catalog.text("tunnel_open"))
                    .on_hover_text(&url)
                    .clicked()
                {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url.clone()));
                }
                super::theme::copy_button(
                    ui,
                    catalog,
                    "tunnel_copy",
                    egui::Id::new(("tunnel_copy", tunnel.id)),
                    Some(&url),
                    false,
                )
                .on_hover_text(&url);
                if ui.button(catalog.text("tunnel_stop")).clicked() {
                    action = Some(Action::Stop(tunnel.id));
                }
            } else if ui.button(catalog.text("tunnel_dismiss")).clicked() {
                action = Some(Action::Dismiss(tunnel.id));
            }
        });
        if let TunnelState::Failed { code, message } = &tunnel.state {
            let message = if *code == "TUNNEL_DISCONNECTED" {
                catalog.text("tunnel_disconnected")
            } else {
                message
            };
            ui.colored_label(color, format!("{code} · {message}"));
        }
        ui.label(catalog.format(
            "tunnel_stats",
            &[
                ("active", &tunnel.active_connections.to_string()),
                ("total", &tunnel.total_connections.to_string()),
                ("sent", &crate::sftp::format_bytes(tunnel.bytes_tx as f64)),
                (
                    "received",
                    &crate::sftp::format_bytes(tunnel.bytes_rx as f64),
                ),
            ],
        ));
        ui.add_space(5.0);
    });
    action
}

fn show_preset(
    ui: &mut egui::Ui,
    catalog: &Catalog,
    host: &HostProfile,
    rule: &PortForwardRule,
    can_start: bool,
) -> Option<Action> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.strong(&host.alias);
        if !rule.label.is_empty() {
            ui.label(&rule.label);
        }
    });
    let local = tunnel::remote_address(&rule.local_bind, rule.local_port);
    ui.horizontal_wrapped(|ui| {
        ui.label(mapping(local, &rule.remote_host, rule.remote_port));
        if ui
            .add_enabled(can_start, egui::Button::new(catalog.text("tunnel_start")))
            .clicked()
        {
            action = Some(Action::Start(host.id, rule.into()));
        }
        if ui.button(catalog.text("tunnel_remove")).clicked() {
            action = Some(Action::Remove(host.id, rule.id));
        }
    });
    ui.add_space(5.0);
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tests::{
        click_events, find_text_rect, in_isolated_store, key_event, metadata_test_app,
        painted_texts,
    };

    #[test]
    fn toolbar_preselects_the_active_saved_ssh_host() {
        if !in_isolated_store("ui::tunnels::tests::toolbar_preselects_the_active_saved_ssh_host") {
            return;
        }
        let context = egui::Context::default();
        let host = HostProfile::new("selected-ssh".into());
        let mut app = metadata_test_app(&context, "en", host.clone());
        app.store
            .hosts
            .insert(0, HostProfile::new("first-ssh".into()));
        app.store.save().unwrap();
        let mut render = |events| {
            context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(820.0, 620.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.render(ui),
            )
        };
        render(vec![]);
        let output = render(vec![]);
        let toolbar_button = painted_texts(&output.shapes)
            .into_iter()
            .filter(|(label, _, _)| label == "Port forwarding")
            .min_by(|(_, a, _), (_, b, _)| a.top().total_cmp(&b.top()))
            .unwrap()
            .1;
        render(click_events(toolbar_button.center()));
        assert!(app.tunnels_window.open);
        assert_eq!(app.tunnels_window.host, Some(host.id));
    }

    #[test]
    fn enter_submits_the_quick_tunnel_and_copy_feedback_belongs_to_its_tunnel() {
        let context = egui::Context::default();
        let catalog = Catalog::for_locale(Some("en"));
        let host = HostProfile::new("ssh-test".into());
        let active = TunnelSnapshot {
            id: Uuid::new_v4(),
            host_id: host.id,
            host_alias: host.alias.clone(),
            label: "Running".into(),
            local_addr: "[::1]:32111".parse().unwrap(),
            remote_host: "localhost".into(),
            remote_port: 8080,
            state: TunnelState::Running,
            active_connections: 0,
            total_connections: 0,
            bytes_tx: 0,
            bytes_rx: 0,
            verified_host_keys: vec![],
        };
        let mut window = TunnelsWindow {
            host: Some(host.id),
            local_port: "43210".into(),
            remote_host: "localhost".into(),
            remote_port: "8080".into(),
            label: "Quick web service".into(),
            ..Default::default()
        };
        let render = |window: &mut TunnelsWindow, events| {
            let mut action = None;
            let output = context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(590.0, 620.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    action = window.show_form(ui, &catalog, &[&host], true);
                    show_tunnel(ui, &catalog, &active);
                },
            );
            (output, action)
        };
        render(&mut window, vec![]);
        let (output, _) = render(&mut window, vec![]);
        for name in ["43210", "localhost", "8080", "Quick web service"] {
            let field = find_text_rect(&output.shapes, name).unwrap();
            render(&mut window, click_events(field.center()));
            let (_, action) = render(
                &mut window,
                vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
            );
            assert!(
                matches!(action, Some(Action::Start(id, spec)) if id == host.id && spec.remote_port == 8080),
                "{name}"
            );
        }
        let copy = find_text_rect(&output.shapes, catalog.text("tunnel_copy")).unwrap();
        let (copied, _) = render(&mut window, click_events(copy.center()));
        assert!(
            copied
                .platform_output
                .commands
                .contains(&egui::OutputCommand::CopyText(tunnel::url_hint(
                    active.local_addr
                )))
        );
        let (feedback, _) = render(&mut window, vec![]);
        assert!(find_text_rect(&feedback.shapes, catalog.text("copy_feedback")).is_some());
        assert!(!super::super::theme::copy_is_recent(
            &context,
            egui::Id::new(("tunnel_copy", Uuid::new_v4()))
        ));
    }

    #[test]
    fn toolbar_editor_and_tunnel_rows_fit_at_820_by_620_in_all_locales() {
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(820.0, 620.0));
        for locale in ["en", "ja", "zh-CN", "zh-TW"] {
            let ctx = egui::Context::default();
            super::super::theme::configure_fonts(&ctx, locale);
            super::super::theme::apply_style(&ctx);
            let host = HostProfile {
                alias: "fixture-ssh".into(),
                address: "example.test".into(),
                username: "test-user".into(),
                ..HostProfile::default()
            };
            let mut app = metadata_test_app(&ctx, locale, host.clone());
            let preset = TunnelSpec {
                local_port: 8080,
                remote_port: 8888,
                label: "Saved web service".into(),
                ..TunnelSpec::default()
            }
            .preset()
            .unwrap();
            app.store.hosts[0].advanced.port_forwards.push(preset);
            let active = TunnelSnapshot {
                id: Uuid::new_v4(),
                host_id: host.id,
                host_alias: host.alias.clone(),
                label: "Live web service".into(),
                local_addr: "127.0.0.1:32111".parse().unwrap(),
                remote_host: "127.0.0.1".into(),
                remote_port: 1111,
                state: TunnelState::Running,
                active_connections: 2,
                total_connections: 6,
                bytes_tx: 42,
                bytes_rx: 3 * 1024 * 1024,
                verified_host_keys: vec![],
            };
            let catalog = app.catalog.clone();
            let mut overlay = TunnelsWindow {
                open: true,
                host: Some(host.id),
                ..Default::default()
            };
            let frame = |show_overlay, app: &mut HostsApp, overlay: &mut TunnelsWindow| {
                ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| {
                        app.render(ui);
                        if show_overlay {
                            overlay.show(
                                &ctx,
                                &catalog,
                                &app.store,
                                std::slice::from_ref(&active),
                                true,
                            );
                        }
                    },
                )
            };
            let fits = |rect: egui::Rect, clip: egui::Rect| {
                screen.expand(1.0).contains_rect(rect) && clip.expand(1.0).contains_rect(rect)
            };
            frame(false, &mut app, &mut overlay);
            let output = frame(false, &mut app, &mut overlay);
            let texts = painted_texts(&output.shapes);
            assert_eq!(
                texts
                    .iter()
                    .filter(|(text, rect, clip)| {
                        text == catalog.text("tunnel_title") && fits(*rect, *clip)
                    })
                    .count(),
                2,
                "{locale}: toolbar and editor buttons"
            );
            frame(true, &mut app, &mut overlay);
            let output = frame(true, &mut app, &mut overlay);
            let texts = painted_texts(&output.shapes);
            for label in [
                catalog.text("tunnel_quick"),
                catalog.text("tunnel_host"),
                catalog.text("tunnel_local_port"),
                catalog.text("tunnel_remote_port"),
                catalog.text("tunnel_save_preset"),
                catalog.text("tunnel_active"),
                catalog.text("tunnel_open"),
                catalog.text("tunnel_copy"),
                catalog.text("tunnel_stop"),
                catalog.text("tunnel_presets"),
                catalog.text("tunnel_remove"),
                "Live web service",
                "127.0.0.1:32111 → 127.0.0.1:1111",
                "Saved web service",
                "127.0.0.1:8080 → 127.0.0.1:8888",
            ] {
                assert!(
                    texts
                        .iter()
                        .any(|(text, bounds, clip)| text == label && fits(*bounds, *clip)),
                    "{locale}: missing or clipped {label:?}"
                );
            }
            app.launch.codex_edit = true;
            let output = frame(false, &mut app, &mut overlay);
            assert!(
                !painted_texts(&output.shapes)
                    .iter()
                    .any(|(text, _, _)| text == catalog.text("tunnel_title"))
            );
        }
    }
}
