#![cfg_attr(windows, windows_subsystem = "windows")]

mod activity;
mod approval;
mod approval_ui;
mod binary;
mod bitwarden;
mod connection;
mod credentials;
mod editor_contract;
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
#[cfg(test)]
mod test_support;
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
        Ok(LaunchMode::RestartGui(pid)) => {
            if !wait_for_previous_gui(pid, 15_000) {
                std::process::exit(1);
            }
            logging::init("gui");
            launch_gui(ui::LaunchOptions::default())
        }
        Ok(LaunchMode::Mcp) if std::env::var_os("CODEX_HOSTS_NO_HOT_RELOAD").is_none() => {
            mcp::supervisor::run()
        }
        Ok(LaunchMode::Mcp | LaunchMode::McpWorker) => {
            logging::init("mcp");
            mcp::run()
        }
        Ok(LaunchMode::Version) => {
            println!("codex-hosts {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Ok(LaunchMode::Capabilities) => {
            // Pure metadata. Do not start logging, MCP, a GUI or any host provider.
            println!("{}", mcp::device_capabilities());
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

#[cfg(windows)]
fn wait_for_previous_gui(pid: u32, timeout_ms: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: the handle is owned here, used only for waiting and closed exactly once.
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            // A fast shutdown may have already removed the process object.
            return std::io::Error::last_os_error().raw_os_error()
                == Some(ERROR_INVALID_PARAMETER as i32);
        }
        let exited = WaitForSingleObject(process, timeout_ms) == WAIT_OBJECT_0;
        CloseHandle(process);
        exited
    }
}

#[cfg(not(windows))]
fn wait_for_previous_gui(_pid: u32, _timeout_ms: u32) -> bool {
    true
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
        wgpu_options: low_memory_wgpu_options(),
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

fn low_memory_wgpu_options() -> eframe::WgpuConfiguration {
    use eframe::wgpu;

    let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    #[cfg(windows)]
    {
        // Restrict Windows to DX12 so wgpu does not probe Vulkan/OpenGL drivers
        // into memory; Windows 10+ always provides DX12 via hardware or WARP.
        setup.instance_descriptor.backends =
            wgpu::Backends::from_env().unwrap_or(wgpu::Backends::DX12);
    }
    // Prefer integrated/low-power GPUs when available and automatically fall
    // back to Windows WARP on GPU-less Remote Desktop hosts.
    setup.power_preference =
        wgpu::PowerPreference::from_env().unwrap_or(wgpu::PowerPreference::LowPower);
    setup.device_descriptor = std::sync::Arc::new(|adapter| {
        let base_limits = if adapter.get_info().backend == wgpu::Backend::Gl {
            wgpu::Limits::downlevel_webgl2_defaults()
        } else {
            wgpu::Limits::default()
        };
        wgpu::DeviceDescriptor {
            label: Some("codex-hosts wgpu device"),
            required_limits: wgpu::Limits {
                max_texture_dimension_2d: adapter.limits().max_texture_dimension_2d.min(8192),
                ..base_limits
            },
            memory_hints: wgpu::MemoryHints::Manual {
                suballocated_device_memory_block_size: (4 * 1024 * 1024)..(8 * 1024 * 1024),
            },
            ..Default::default()
        }
    });
    eframe::WgpuConfiguration {
        surface: eframe::SurfaceConfig::LOW_LATENCY,
        wgpu_setup: eframe::egui_wgpu::WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
}

enum LaunchMode {
    TemporarySecrets(uuid::Uuid),
    Gui(Box<ui::LaunchOptions>),
    RestartGui(u32),
    Mcp,
    McpWorker,
    Version,
    Capabilities,
}

fn parse_args(args: Vec<String>) -> Result<LaunchMode, String> {
    if args.first().is_some_and(|arg| arg == "--capabilities") {
        if args.len() != 1 {
            return Err("--capabilities accepts no other arguments".into());
        }
        return Ok(LaunchMode::Capabilities);
    }
    if args.first().is_some_and(|arg| arg == "--temporary-secrets") {
        if args.len() != 2 {
            return Err("temporary secrets requires only a session UUID".into());
        }
        return uuid::Uuid::parse_str(&args[1])
            .map(LaunchMode::TemporarySecrets)
            .map_err(|_| "invalid session UUID".into());
    }
    if args.first().is_some_and(|arg| arg == "--wait-pid") {
        return args
            .get(1)
            .filter(|_| args.len() == 2)
            .and_then(|arg| arg.parse::<u32>().ok())
            .filter(|pid| *pid != 0)
            .map(LaunchMode::RestartGui)
            .ok_or_else(|| "--wait-pid requires one positive process ID".into());
    }
    if args
        .first()
        .is_some_and(|arg| matches!(arg.as_str(), "--mcp" | "--mcp-worker"))
    {
        if args.len() != 1 {
            return Err(format!("{} accepts no other arguments", args[0]));
        }
        return Ok(if args[0] == "--mcp" {
            LaunchMode::Mcp
        } else {
            LaunchMode::McpWorker
        });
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
            "--allow-legacy-ssh" => options.prefill.allow_legacy_ssh = Some(next_value(&args, &mut index, flag)?.parse().map_err(|_| "--allow-legacy-ssh needs true or false".to_owned())?),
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
            "--allow-legacy-ssh",
            "true",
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
        assert!(host.advanced.allow_legacy_ssh);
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
    #[cfg(windows)]
    fn restart_timeout_does_not_start_a_second_gui_while_the_first_is_alive() {
        assert!(!super::wait_for_previous_gui(std::process::id(), 0));
    }

    #[test]
    fn mcp_and_version_modes_take_no_other_arguments() {
        assert!(matches!(
            parse_args(vec!["--mcp-worker".into()]),
            Ok(LaunchMode::McpWorker)
        ));
        assert!(parse_args(vec!["--mcp-worker".into(), "--mcp".into()]).is_err());
        assert!(matches!(
            parse_args(vec!["--wait-pid".into(), "123".into()]),
            Ok(LaunchMode::RestartGui(123))
        ));
        assert!(parse_args(vec!["--wait-pid".into(), "0".into()]).is_err());
        assert!(parse_args(vec!["--wait-pid".into(), "123".into(), "--mcp".into()]).is_err());
        assert!(matches!(
            parse_args(vec!["--capabilities".into()]).unwrap(),
            LaunchMode::Capabilities
        ));
        assert!(parse_args(vec!["--capabilities".into(), "--mcp".into()]).is_err());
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
