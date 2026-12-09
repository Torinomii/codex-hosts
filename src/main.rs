#![cfg_attr(windows, windows_subsystem = "windows")]

mod activity;
mod approval;
mod approval_ui;
mod bitwarden;
mod connection;
mod credentials;
mod fido;
mod i18n;
mod import;
mod logging;
mod mcp;
mod model;
mod onepassword;
mod sftp;
mod ssh;
mod storage;
mod su;
mod sudo;
mod telnet;
mod temporary_secrets;
mod tool;
mod tray;
mod tunnel;
mod ui;
mod vault_hosts;

use std::path::PathBuf;

use eframe::egui;
use model::{Prefill, Protocol, SshAuth};

fn main() {
    let exit_code = match parse_args(std::env::args().skip(1).collect()) {
        Ok(LaunchMode::Gui(options)) => {
            logging::init(if options.codex_edit { "editor" } else { "gui" });
            launch_gui(*options)
        }
        Ok(LaunchMode::TemporarySecrets(session)) => {
            let _ = session;
            logging::init("gui");
            launch_gui(ui::LaunchOptions {
                show_temporary: true,
                ..Default::default()
            })
        }
        Ok(LaunchMode::Mcp) => {
            logging::init("mcp");
            mcp::run()
        }
        Ok(LaunchMode::Version) => {
            println!("codex-hosts {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Err(error) => {
            eprintln!("codex-hosts: {error}");
            std::process::exit(2)
        }
    };
    logging::shutdown(exit_code);
    std::process::exit(exit_code);
}

fn launch_gui(options: ui::LaunchOptions) -> i32 {
    let restore = if options.codex_edit {
        Ok(false)
    } else {
        temporary_secrets::restore_existing(options.show_temporary)
    };
    if matches!(restore, Ok(true)) {
        return 0;
    }
    let preferred_locale = storage::HostStore::load_recovering()
        .ok()
        .and_then(|store| store.preferred_locale);
    let catalog = i18n::Catalog::for_locale(preferred_locale.as_deref());
    let title = catalog.text("app_title").to_owned();
    if restore.is_err() {
        rfd::MessageDialog::new()
            .set_title(&title)
            .set_description(catalog.text("temp_incompatible_holder"))
            .show();
        return 1;
    }
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png"))
        .expect("embedded application icon is valid");
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_icon(icon)
            .with_inner_size([1040.0, 760.0])
            .with_min_inner_size([820.0, 620.0]),
        ..Default::default()
    };
    i32::from(
        eframe::run_native(
            "Codex Hosts",
            native_options,
            Box::new(move |creation_context| {
                tray::use_embedded_window_icon(creation_context);
                Ok(Box::new(ui::HostsApp::new(creation_context, options)?))
            }),
        )
        .is_err(),
    )
}

enum LaunchMode {
    TemporarySecrets(uuid::Uuid),
    Gui(Box<ui::LaunchOptions>),
    Mcp,
    Version,
}

fn parse_args(args: Vec<String>) -> Result<LaunchMode, String> {
    if args.first().is_some_and(|arg| arg == "--temporary-secrets") {
        if args.len() != 2 {
            return Err("temporary secrets requires only a session UUID".into());
        }
        return uuid::Uuid::parse_str(&args[1])
            .map(LaunchMode::TemporarySecrets)
            .map_err(|_| "invalid session UUID".into());
    }
    if args.first().is_some_and(|arg| arg == "--mcp") {
        if args.len() != 1 {
            return Err("--mcp accepts no other arguments".into());
        }
        return Ok(LaunchMode::Mcp);
    }
    if args.first().is_some_and(|arg| arg == "--version") {
        if args.len() != 1 {
            return Err("--version accepts no other arguments".into());
        }
        return Ok(LaunchMode::Version);
    }
    let mut options = ui::LaunchOptions::default();
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        match flag {
            "--codex-edit" => options.codex_edit = true,
            "--alias" => options.prefill.alias = Some(next_value(&args, &mut index, flag)?),
            "--description" => options.prefill.description = Some(next_value(&args, &mut index, flag)?),
            "--tag" => options.prefill.tags.get_or_insert_with(Vec::new).push(next_value(&args, &mut index, flag)?),
            "--host" => options.prefill.address = Some(next_value(&args, &mut index, flag)?),
            "--port" => {
                options.prefill.port = Some(
                    next_value(&args, &mut index, flag)?
                        .parse::<u16>()
                        .map_err(|_| "invalid port".to_owned())?,
                )
            }
            "--user" => options.prefill.username = Some(next_value(&args, &mut index, flag)?),
            "--sudo-enabled" => options.prefill.sudo_enabled = Some(next_value(&args, &mut index, flag)?.parse().map_err(|_| "--sudo-enabled needs true or false".to_owned())?),
            "--su-enabled" => options.prefill.su_enabled = Some(next_value(&args, &mut index, flag)?.parse().map_err(|_| "--su-enabled needs true or false".to_owned())?),
            "--sudo-auth-user" => options.prefill.sudo_users.get_or_insert_with(Vec::new).push(next_value(&args, &mut index, flag)?),
            "--sudo-auth-users" => options.prefill.sudo_users = Some(serde_json::from_str(&next_value(&args, &mut index, flag)?).map_err(|_| "--sudo-auth-users needs a JSON username array".to_owned())?),
            "--protocol" => {
                options.prefill.protocol =
                    Some(match next_value(&args, &mut index, flag)?.as_str() {
                        "ssh" => Protocol::Ssh,
                        "telnet" => Protocol::Telnet,
                        _ => return Err("invalid protocol".to_owned()),
                    })
            }
            "--auth" => {
                options.prefill.ssh_auth =
                    Some(match next_value(&args, &mut index, flag)?.as_str() {
                        "password" => SshAuth::Password,
                        "private-key" | "private_key" | "fido" | "fido-handle"
                        | "fido_handle" => SshAuth::PrivateKey,
                        "ssh-agent" | "ssh_agent" | "agent" => SshAuth::SshAgent,
                        _ => return Err(
                            "invalid authentication method; use password, private-key/fido-handle (key file or direct FIDO handle), or ssh-agent (running SSH Agent/Pageant)"
                                .to_owned(),
                        ),
                    })
            }
            "--key-path" => {
                options.prefill.private_key_path = Some(next_value(&args, &mut index, flag)?)
            }
            "--agent-key-fingerprint" => {
                options.prefill.agent_key_fingerprint = Some(next_value(&args, &mut index, flag)?)
            }
            "--jump-host" => {
                options.prefill.jump_alias = Some(next_value(&args, &mut index, flag)?)
            }
            "--observed-fingerprint" => {
                options.observed_fingerprint = Some(next_value(&args, &mut index, flag)?)
            }
            "--observed-algorithm" => {
                options.observed_algorithm = Some(next_value(&args, &mut index, flag)?)
            }
            "--result-file" => {
                options.result_path = Some(PathBuf::from(next_value(&args, &mut index, flag)?))
            }
            _ => return Err(format!("unknown argument: {flag}")),
        }
        index += 1;
    }

    Ok(LaunchMode::Gui(Box::new(options)))
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

impl From<Prefill> for ui::LaunchOptions {
    fn from(prefill: Prefill) -> Self {
        Self {
            prefill,
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_prefill_distinguishes_omission_and_explicit_values() {
        let args = [
            "--codex-edit",
            "--alias",
            "example",
            "--description",
            " notes\n中文 ",
            "--tag",
            " Prod ",
            "--tag",
            "web",
            "--tag",
            "prod",
        ];
        let LaunchMode::Gui(options) =
            parse_args(args.into_iter().map(str::to_owned).collect()).unwrap()
        else {
            panic!("expected editor")
        };
        let mut host = crate::model::HostProfile::default();
        host.apply_prefill(&options.prefill);
        assert_eq!(host.description, " notes\n中文 ");
        assert_eq!(host.tags, ["Prod", "web"]);
        let LaunchMode::Gui(options) = parse_args(vec![]).unwrap() else {
            panic!("expected GUI")
        };
        assert!(options.prefill.description.is_none() && options.prefill.tags.is_none());
    }

    #[test]
    fn fido_handle_cli_alias_selects_direct_key_file_route() {
        let mode = parse_args(vec!["--auth".to_owned(), "fido-handle".to_owned()]).unwrap();
        let LaunchMode::Gui(options) = mode else {
            panic!("expected GUI launch mode");
        };
        assert_eq!(options.prefill.ssh_auth, Some(SshAuth::PrivateKey));
    }

    #[test]
    fn invalid_authentication_error_explains_agent_and_direct_fido_routes() {
        let error = parse_args(vec!["--auth".to_owned(), "hardware-key".to_owned()])
            .err()
            .expect("invalid authentication must fail");
        assert!(error.contains("fido-handle"));
        assert!(error.contains("SSH Agent/Pageant"));
    }
    #[test]
    fn mcp_and_version_modes_take_no_other_arguments() {
        assert!(matches!(
            parse_args(vec!["--mcp".into()]).unwrap(),
            LaunchMode::Mcp
        ));
        assert!(matches!(
            parse_args(vec!["--version".into()]).unwrap(),
            LaunchMode::Version
        ));
        assert!(parse_args(vec!["--mcp".into(), "--alias".into(), "x".into()]).is_err());
        assert!(parse_args(vec!["--alias".into(), "x".into(), "--mcp".into()]).is_err());
    }

    #[test]
    fn temporary_mode_accepts_only_an_opaque_uuid() {
        let id = uuid::Uuid::new_v4();
        assert!(
            matches!(parse_args(vec!["--temporary-secrets".into(), id.to_string()]).unwrap(), LaunchMode::TemporarySecrets(value) if value == id)
        );
        assert!(parse_args(vec!["--temporary-secrets".into(), "not-a-session".into()]).is_err());
        assert!(
            parse_args(vec![
                "--temporary-secrets".into(),
                id.to_string(),
                "--secret".into(),
                "not-accepted".into()
            ])
            .is_err()
        );
    }
}
