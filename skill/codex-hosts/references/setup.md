# Installation, registration, and version checks

Install the Skill directory as a symbolic link (PowerShell 7.2+):

| Source | Command |
|---|---|
| Source checkout | `pwsh -NoProfile -File .\scripts\install-local-skill.ps1` |
| Extracted release ZIP | `pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage` (or `install.cmd`) |

Let the user confirm link replacements (backups are kept). Use `-CodexHome` for another client's Skill home; rerun if the source/release folder moves.

Register the linked binary in `~/.codex/config.toml` (or workspace `.codex/config.toml`) with the actual user path:

```toml
[mcp_servers.codex-hosts]
command = "C:\\Users\\<user>\\.codex\\skills\\codex-hosts\\bin\\codex-hosts.exe"
args = ["--mcp"]
startup_timeout_sec = 20
tool_timeout_sec = 86400
```

- `tool_timeout_sec` (seconds) includes user approval wait time; remote tool timeout parameters are in milliseconds.
- To prompt in the client on read-only open-world calls, configure `approval_mode = "prompt"` for `probe`, `batch_probe`, `sftp_stat`, `sftp_list`, `ssh_cli_help`, and `ssh_cli_trace_check`.
- **Automatic hot reload**: `--mcp` runs a transparent stdio supervisor that reloads a newly replaced binary once idle (without active tunnels or background transfers), replaying initialization and emitting `notifications/tools/list_changed`. After local source edits, rebuild via `pwsh -NoProfile -File .\scripts\reload-local.ps1`; set `CODEX_HOSTS_NO_HOT_RELOAD=1` to disable.
- **Version checks**: click the lower-right version in the app to compare **Installed app** with **Installed Skill** ([VERSION](../VERSION)), or run `bin\codex-hosts.exe --version | more` from the Skill folder.
- **Schema mismatch**: treat the running server's `initialize` instructions and live tool schemas as authoritative. If they differ from this Skill, report the mismatch so the user can update or restart the server/session.
