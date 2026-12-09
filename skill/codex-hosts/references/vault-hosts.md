# Bitwarden and 1Password hosts

Vault hosts are Login items in the user's configured Bitwarden folder or 1Password vault (`name`/`title` = alias, `ssh://` or `telnet://` URI = endpoint, login fields = credentials). Never ask for vault credentials in chat or run `bw`/`op` directly—codex-hosts invokes them and the user completes prompts.

| Behavior | Bitwarden | 1Password |
|---|---|---|
| `list_hosts` | Reads local mirrors (quiet refresh if session reusable; 60 s background window). | Reads last known local mirrors; never queries 1Password during listing. |
| Absent alias | Exact-alias host call can discover a new folder item even within the 60 s window. | Exact-alias host call (or user refresh) can discover a new/renamed item. |
| Unlock | User enters master password in codex-hosts (combined with SSH approval dialog when required). | User unlocks/approves in the 1Password desktop app (e.g. Windows Hello); declining returns `ONEPASSWORD_LOCKED`. |

- Wait on the pending call while the user responds. On locked, signed-out, disabled, or unconfigured errors, report the code and retry only after the user confirms recovery.
- On `*_ITEM_MISSING` / `*_ITEM_MISMATCH`, repair in the vault provider (use `open_host_editor` only if the alias still matches a listed vault profile; opening an unknown alias creates a local profile). See [errors.md#editor-temporary-secrets--vaults](errors.md#editor-temporary-secrets--vaults).
- **Process-memory cache**: defaults to 60 idle minutes (user-configurable `0–1440` under **Credential services**; `0` disables caching; user can clear caches across GUI/MCP). Bitwarden skips login caching under its every-call unlock policy. External edits in 1Password may remain unseen until cache expiry or manual clear.
- Privileged `exec_sudo`/`exec_su` can reuse a vault login password only when the corresponding supply switch is on and the prompt matches that account ([sudo.md](sudo.md), [su.md](su.md)).
