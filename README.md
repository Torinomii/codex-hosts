<h1 align="center">codex-hosts</h1>

<p align="center">Your saved hosts. Your credentials. Codex at work.</p>

<p align="center">
  <a href="Cargo.toml"><img src="https://img.shields.io/static/v1?label=version&message=0.4.6&color=2563eb" alt="v0.4.6" /></a>
  <a href="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml"><img src="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml/badge.svg" alt="Build release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-D22128.svg" alt="Apache 2.0 License" /></a>
  <img src="https://img.shields.io/badge/Windows-10%2B-0078D4?logo=windows&logoColor=white" alt="Windows 10 or newer" />
  <a href="https://linux.do/"><img src="https://img.shields.io/badge/LINUX-DO-FFB003" alt="LINUX DO Community" /></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="docs/readme/README_zh-CN.md">简体中文</a> · <a href="docs/readme/README_zh-TW.md">繁體中文</a> · <a href="docs/readme/README_ja.md">日本語</a>
</p>

<p align="center">
  <a href="https://github.com/Torinomii/codex-hosts/releases">Download</a> · <a href="#installation">Installation</a> · <a href="#quick-start">Quick start</a> · <a href="#release-history">Release history</a> · <a href="#technical-reference">Technical reference</a>
</p>

A Windows SSH / Telnet host manager and MCP server for Codex. Save hosts once—locally, or in Bitwarden or 1Password—then let Codex run commands, transfer files over SFTP, forward remote ports to localhost, or run local commands with memory-only secrets. Passwords, key passphrases, and FIDO PINs stay local and never enter chat or tool parameters.

<p align="center">
  <img src="Main.png" alt="Codex Hosts main window with local, Bitwarden and 1Password hosts" width="960" />
</p>

## At a glance

| Capability | What you can do |
| --- | --- |
| Host management | Save SSH / Telnet hosts (including network devices) with notes and tags; search, filter, import, export, and batch-manage them. |
| Credential stores | Keep logins in Windows Credential Manager, a Bitwarden folder, or a 1Password vault. |
| Authentication | Passwords, OpenSSH private keys, FIDO / YubiKey handles, Windows OpenSSH Agent, or Pageant. |
| Remote commands | Run commands, pipe exact `stdin`, switch users explicitly with `sudo` / `su`, or run commands in parallel across hosts. |
| File transfer (SFTP) | Stream files and directory trees of any size over native SFTP with atomic uploads, resume, background jobs, and SHA-256 checksums. |
| Port forwarding | Open loopback-only SSH local tunnels (through saved jump chains) to reach remote services locally. |
| Connections & approval | Verified host keys, jump chains, optional legacy SSH algorithms, configurable session retention, optional per-call GUI approval, and default-off audit logging. |
| Temporary secrets | Hold API keys and tokens in process memory only and inject them into a local program's environment. |

## What's new in 0.4.6

- **Network device mode:** opt-in serial SSH / Telnet CLI support for switches, routers, and firewalls with session reuse, automatic paging, bounded log reads, and offline-previewed DCFOS diagnostic and configuration helpers.
- **Legacy SSH algorithms opt-in:** explicit per-host **Legacy SSH algorithms** switch under Advanced settings for older devices, with an interactive confirmation prompt when modern defaults are rejected.
- **Automatic MCP hot-reload & lower footprint:** `--mcp` automatically loads newly built binaries once idle (with an in-app restart prompt for the desktop window), alongside memory-mapped fonts, lower GPU usage, and automatic tray working-set trimming.

## Installation

The quickest way is to ask Codex. Paste this into Codex:

```text
Install the latest release of codex-hosts from https://github.com/Torinomii/codex-hosts/releases/latest (verify .sha256). Ask me for a permanent install folder first, extract there, run pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage -NonInteractive -Install (ask before -ReplaceExisting; no copy fallback), then register the MCP server per skill/codex-hosts/references/setup.md.
```

Codex downloads and verifies the latest Release, installs it where you choose, and registers the MCP server without compiling.

| Route | Requirements | Entry point |
| --- | --- | --- |
| Ask Codex (recommended) | Codex + GitHub Release requirements | The prompt above |
| GitHub Release | 64-bit Windows 10+ · PowerShell 7.2+ | `install.cmd` or the command below |
| Source checkout | The above + Rust 1.92+, MSVC, and Windows SDK | `scripts/install.cmd` or `scripts/install-local-skill.ps1` |

For a **manual installation**, install the package first, then register the MCP server.

### 1. Install the package

Download `codex-hosts-windows-x86_64.zip` from the [Releases page](https://github.com/Torinomii/codex-hosts/releases), verify it against `.sha256` (`(Get-FileHash .\codex-hosts-windows-x86_64.zip).Hash`), extract it to a permanent folder, and run:

```powershell
pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage
```

Double-clicking `install.cmd` runs the same guided installer. **Keep the extracted directory in place**—the installed Skill is a symbolic link to it.

### 2. Register the MCP server

Add this to `%USERPROFILE%\.codex\config.toml` (or a workspace `.codex\config.toml`), replacing `<user>` with your Windows account name:

```toml
[mcp_servers.codex-hosts]
command = "C:\\Users\\<user>\\.codex\\skills\\codex-hosts\\bin\\codex-hosts.exe"
args = ["--mcp"]
startup_timeout_sec = 20
tool_timeout_sec = 86400
```

<details>
<summary><strong>Build from source</strong></summary>

```powershell
git clone https://github.com/Torinomii/codex-hosts.git
cd codex-hosts
pwsh -NoProfile -File .\scripts\install-local-skill.ps1
```

The script checks PowerShell, Rust, MSVC, and the Windows SDK, and prompts before building or creating links. Replaced paths are kept as `.codex-hosts.backup-*`. To build manually, run `cargo build --locked --release --target x86_64-pc-windows-msvc --target-dir target`, then install with `-SkipBuild`. If symlink creation is denied, enable Windows Developer Mode or run an elevated PowerShell.

| Option | Effect |
| --- | --- |
| `-CodexHome <directory>` | Install under another Codex home instead of `CODEX_HOME` / `%USERPROFILE%\.codex` |
| `-NonInteractive -Build -Install` | Unattended build and install; add `-ReplaceExisting` to replace an old installation |
| `-SkipBuild` / `-SkipInstall` | Use an existing build / build only |

</details>

## Quick start

### 1. Choose where to store hosts

Open `codex-hosts.exe`. Local storage works out of the box. To use Bitwarden or 1Password, open **Credential services** and select **Start setup…**.

| Storage | Requirements | Where data lives |
| --- | --- | --- |
| Local (default) | Built into Windows | Host profiles in `hosts.json`; saved login passwords in Windows Credential Manager |
| Bitwarden | Official Bitwarden CLI (`bw.exe`); bitwarden.com, bitwarden.eu, or self-hosted account | Login items in one folder |
| 1Password | 1Password desktop app (**Settings › Developer › Integrate with 1Password CLI** enabled) + `op.exe` | Login items in one vault (dedicated vault recommended) |

<details>
<summary><strong>Moving or copying hosts between stores</strong></summary>

Right-click a host (**Move to** / **Copy to**) or use **Batch manage › Move / copy…** to transfer hosts across local storage, Bitwarden, and 1Password. Passwords, key passphrases, sudo/su passwords, host-key trust, and Advanced settings travel with the host; name or endpoint clashes offer **Skip** (default), **Overwrite**, or **Keep both**.

Deleting or moving a vault host sends the original Bitwarden item to trash or archives the 1Password item so it can be restored, and concurrent vault edits are detected rather than silently overwritten.

</details>

### 2. Add a host

Choose **New host**, pick the target store if a vault is configured, fill in alias, address, port, username, protocol, and authentication method, then save.

| Authentication | Uses |
| --- | --- |
| Password | Password stored in Windows Credential Manager or the Bitwarden / 1Password item |
| Key file / hardware key | OpenSSH private-key file or `*_sk` FIDO handle |
| SSH Agent / Pageant | Identity loaded in a running Windows OpenSSH Agent or Pageant |

### 3. Use hosts from Codex

Name the saved alias and what you want done:

```text
Connect to example and run hostname.
Check disk usage on web-1 and web-2.
Upload ./dist to /var/www/app on staging.
Forward remote port 3000 on dev-box to localhost so I can open it in my browser.
```

The Skill discovers the host, verifies keys, authenticates, and returns structured results automatically.

## Security boundaries

| Control | Behaviour |
| --- | --- |
| Login credentials | Stored in Windows Credential Manager or the vault item; never in profiles, tool parameters, command lines, or results. FIDO PINs are never saved. |
| Password managers | Bitwarden master passwords are entered only in `codex-hosts`; 1Password unlocks only in the 1Password app. |
| Host identity | Unknown or changed SSH host keys require your confirmation on every hop. |
| Call approval | Optional per-host **Approve each Codex call** reviews every SSH command, SFTP operation, and tunnel before connecting (single-use; never reused across calls). |
| Sudo / su | Execution user is explicit per call; saved-password supply requires separate permission. |
| Temporary secrets | Memory-only, approved per field by default, cleared when the tray app exits. |
| Local store & logs | MCP verifies `hosts.json` is owned by the current Windows user or `BUILTIN\Administrators` (printing an `icacls /setowner` hint if mismatched). Audit logging is off by default and excludes all secrets, arguments, and command I/O. |

> **Telnet is unencrypted.** Credentials, commands, and output travel in plaintext. Use it only on trusted networks; prefer SSH.

<details>
<summary><strong>Credential storage, vault caching, and session retention</strong></summary>

- **Vault cache:** Bitwarden and 1Password host details and login passwords cache in process memory for 60 idle minutes by default (configurable `0–1440` min or manually cleared under **Credential services › Login information cache**; `0` disables caching). Bitwarden skips login caching under its every-call unlock policy.
- **Session retention (SSH):** Each host chooses between **Re-authenticate on every operation** (default for imported/existing hosts), **Keep for the Codex session** (proposed for new hosts; closes on exit, drop, or `disconnect`), or **Disconnect after idle time**. Standard Telnet hosts always re-authenticate.
- **Network devices:** Enabling **Network device** under Connection switches a host to serial SSH / Telnet CLI mode (proposing session retention; the strictest jump-host policy still applies; use `disconnect` to release). Commands run sequentially with automatic paging, never auto-elevate, save, or replay, and require regular-shell hosts for `exec_stdin`, `exec_sudo`, and `exec_su` (see [`tool-protocol.md`](skill/codex-hosts/references/tool-protocol.md)).

</details>

<details>
<summary><strong>Temporary secrets</strong></summary>

`codex-hosts` can hold memory-only API keys and tokens unrelated to host login and inject them into a local program's environment without returning them to Codex. Every field requires approval by default (toggleable per field or window-wide in the app). Values survive Codex restarts and clear only when the tray app exits, you sign out, or Windows restarts.

See [`temporary-secrets.md`](skill/codex-hosts/references/temporary-secrets.md).

</details>

## Release history

<details>
<summary><strong>0.4.5 · Native SFTP, SSH port forwarding, and optional audit logs</strong></summary>

- **Native SFTP transfers:** stream files and recursive directory trees of any size over SSH, with atomic staging, verified resume, background transfer management, and full-file SHA-256 verification.
- **SSH port forwarding:** loopback-only local TCP forwarding through saved SSH hosts and jump chains, available both as MCP tools and in the desktop **Port forwarding** window.
- **Activity history & optional audit logs:** unified History Events panel for host calls and temporary-secret runs, plus default-off JSONL audit/debug logging that never records credentials or command output.

</details>

<details>
<summary><strong>0.4.4 · Multi-host store transfer and reusable temporary secrets</strong></summary>

- Move or copy multiple hosts at once between Windows Credential Manager, Bitwarden and 1Password.
- Codex can reuse saved API keys and tokens across runs. Only you can clear those values in the temporary secrets window.

</details>

<details>
<summary><strong>0.4.0 · Bitwarden and 1Password hosts</strong></summary>

- **Bitwarden hosts:** the Login items of one folder are hosts; description and tags are stored in `codex-hosts:` custom fields. Each use re-reads the item through the official `bw` CLI after a sync no older than the chosen window, and a host created in the folder is found by alias right away.
- **Bitwarden unlock:** choose how long the vault stays unlocked (every call, idle time, until exit, until locked). Supports bitwarden.com, bitwarden.eu, self-hosted servers and new-device verification.
- **1Password hosts:** the Login items of one vault are hosts, read through the official `op` CLI and the 1Password desktop app. Setup finds `op.exe` and can create the vault.
- **Editing:** vault hosts are created, edited and deleted in the same editor as local hosts; a concurrent change in the vault is reported instead of overwritten.
- **Codex:** `list_hosts` reports `credential_source`, and new `BITWARDEN_*` / `ONEPASSWORD_*` error codes say what the user has to do. Sudo and su reuse the password read from the item.

[Compare changes](https://github.com/Torinomii/codex-hosts/compare/v0.3.3...v0.4.0)

</details>

<details>
<summary><strong>0.3.3 · Sudo / su, call approval and guided installation</strong></summary>

- **Sudo / su:** `exec_sudo` and `exec_su` run an absolute program with exact arguments as an explicitly chosen user. Separate Advanced switches allow supplying saved passwords; passwordless execution works with them off.
- **Call approval:** an optional per-host switch reviews each SSH call, including probes, user switches and batches, before it connects. Kept connections never reuse an approval.
- **Temporary secrets:** each field has its own approval switch, on by default; a window-wide switch sets them all. Saving or clearing fields cancels waiting runs.
- **Credential safety:** saved passwords stay bound to their accounts; changing a login never hands another account's password over.
- **Installation:** Release and source installs use symbolic links only, through a step-by-step script with environment checks and backups.

[Compare changes](https://github.com/Torinomii/codex-hosts/compare/v0.3.2...v0.3.3)

</details>

<details>
<summary><strong>0.3.2 · Complete Skill directory linking</strong></summary>

- The installed `codex-hosts` Skill links to the whole source Skill directory, keeping `SKILL.md`, `agents` and `references` together.

[Compare changes](https://github.com/Torinomii/codex-hosts/compare/v0.3.1...v0.3.2)

</details>

<details>
<summary><strong>0.3.1 · MCP tools, session persistence and connection reliability</strong></summary>

- **MCP server:** `codex-hosts.exe --mcp` serves Codex over stdio, with risk annotations on every tool. The older file-based tool mode keeps working.
- **Authentication persistence:** each host re-authenticates per call, keeps the session for the Codex session, or drops it after an idle time.
- **Editor:** required fields are marked, and an **Advanced** card holds per-host tuning (channels, timeouts, keepalive, remote environment, hiding from Codex, Telnet prompts).
- Cancelling a Codex call closes the channel; long work belongs in the remote host's `tmux` / `screen`.
- More reliable Telnet logins, jump-hop cleanup and idle timing; Releases carry a SHA-256 checksum.

[Compare changes](https://github.com/Torinomii/codex-hosts/compare/v0.3.0...v0.3.1)

</details>

<details>
<summary><strong>0.3.0 · Host manager redesign, descriptions and tags</strong></summary>

- **Descriptions and tags:** search and filter by notes or tags; `list_hosts` returns them and filters by `tags`, and `exec` accepts `stdin`.
- **Redesigned window:** resizable host list, grouped host details, status bar and notices, batch selection, and light and dark themes.

[Compare changes](https://github.com/Torinomii/codex-hosts/compare/v0.2.3...v0.3.0)

</details>

## Technical reference

<details>
<summary><strong>MCP tools (31 tools)</strong></summary>

Every tool returns identical JSON in `structuredContent` and text, with MCP risk annotations distinguishing read-only, idempotent, and code-executing tools.

| Tools | Purpose |
| --- | --- |
| `list_hosts` | List saved hosts with non-secret metadata, trust state, `credential_source`, `auth_persistence`, `require_call_approval`, and sudo/su flags |
| `agent_identities`, `fido_identities` | Inspect loaded SSH Agent keys and local FIDO `*_sk` handles |
| `probe`, `batch_probe` | Check the device prompt or run `hostname` on regular hosts. Report unknown or changed host keys |
| `exec`, `exec_stdin`, `exec_many`, `batch_exec` | Run single, stdin-piped, multi-command, or explicit multi-host commands |
| `exec_cli_config`, `ssh_cli_help`, `exec_cli_clear` | Preview DCFOS NAT, fixed VPN help or a single targeted clear offline. Live calls follow saved host and jump-host approval settings. No automatic save or replay. |
| `ssh_cli_trace_check` | Check a proposed IPv4/UDP filter offline. Optional readback only checks debug and filter status. No packet capture or trace changes. |
| `exec_sudo`, `exec_su` | Run an absolute program with exact argv as an explicitly specified `user` |
| `sftp_stat`, `sftp_list` | Read-only remote SFTP metadata and directory listing |
| `upload_file`, `download_file`, `upload_dir`, `download_dir` | Native SFTP streaming transfers with atomic staging, resume, exclusions, and optional `background:true` |
| `transfer_status`, `transfer_cancel` | Inspect, long-poll (`wait_ms`), or cancel background SFTP transfers |
| `tunnel_start`, `tunnel_list`, `tunnel_stop` | Manage loopback-only SSH local TCP port forwards (`127.0.0.1` / `::1`) |
| `disconnect` | Drop retained SSH and device Telnet sessions and stop matching active tunnels (keeps background SFTP transfers) |
| `open_host_editor` | Open the desktop editor prefilled with non-secret details or a reported host key |
| `temporary_secrets_open`, `_status`, `_run` | Declare, check, and run local programs using memory-only secret fields |

For full schemas, approvals, sudo/su requirements, SFTP, port forwarding, and error recovery, see [`SKILL.md`](skill/codex-hosts/SKILL.md) and its references ([approvals.md](skill/codex-hosts/references/approvals.md), [sudo.md](skill/codex-hosts/references/sudo.md), [su.md](skill/codex-hosts/references/su.md), [file-transfer.md](skill/codex-hosts/references/file-transfer.md), [port-forwarding.md](skill/codex-hosts/references/port-forwarding.md)).

</details>

<details>
<summary><strong>Limits, timeouts, and client prompts</strong></summary>

- **Command output:** up to **1 MiB** per `exec`/`exec_stdin`; **8 MiB** shared across `exec_many` or a batch (up to **2 MiB** per host, **8 MiB** total JSON); check `output_truncated`. Ordinary Telnet fails with `OUTPUT_LIMIT` at **1 MiB**.
- **Timeouts:** defaults are **120 s** to connect and **10 min** per command (or the host's Advanced settings), capped at 24 hours; SFTP idle timeout is **60 s**. Commands are never retried automatically.
- **Concurrency & capacities:** up to 4 foreground calls, 16 active tunnels (64 streams each), and 16 background SFTP transfers per MCP server. Jump chains support up to 8 verified SSH hops with Agent forwarding always disabled.
- **Long-running work:** run multi-minute jobs under `tmux` / `screen` on the remote host; see [`long-running.md`](skill/codex-hosts/references/long-running.md).
- **Optional client prompts on read-only open-world tools:** `probe`, `batch_probe`, `sftp_stat`, `sftp_list`, `ssh_cli_help`, and `ssh_cli_trace_check` still authenticate and may require a hardware touch. To prompt in Codex as well:

```toml
[mcp_servers.codex-hosts.tools.probe]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.batch_probe]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.sftp_stat]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.sftp_list]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.ssh_cli_help]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.ssh_cli_trace_check]
approval_mode = "prompt"
```

</details>

<details>
<summary><strong>FIDO / security keys, SSH Agent, and CSV</strong></summary>

- **FIDO:** OpenSSH `id_ecdsa_sk` and `id_ed25519_sk` handles work directly without an Agent; credentials created in the app use ECDSA-SK. Private keys never leave the hardware device.
- **SSH Agent:** delegates to a running Windows OpenSSH Agent or Pageant without starting or configuring services.
- **CSV:** host import/export supports optional `description` and JSON-array `tags` columns (e.g. `["prod","web"]`).

</details>

## License

This project is licensed under the [Apache License 2.0](LICENSE).
