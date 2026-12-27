# Host editor and host-key confirmation

Under Connection, **Network device** enables serial CLI mode on SSH or Telnet. The editor proposes keeping one terminal for the session unless a custom idle interval is already set. Confirm changes to authentication retention in the app. Regular Telnet hosts always authenticate per call. See [device command behavior](tool-protocol.md).

Use `open_host_editor` to create/edit a host profile or confirm an unknown/changed SSH host key. The tool opens a desktop window and waits up to 1 hour (`EDITOR_TIMEOUT` leaves the window open).

## Create or edit a host

```json
{"alias":"example","host":"server.example.com","port":22,"user":"operator","protocol":"ssh","auth":"password","description":"staging web","tags":["staging","web"]}
```

- **No secrets in parameters**: passwords, passphrases, and PINs are typed by the user in the window.
- **Exact alias**: existing alias opens that profile with given fields prefilled into the draft; unknown local alias creates and saves a prefilled profile immediately when the window opens. For an alias absent from `list_hosts`, try the requested host operation first so Bitwarden/1Password discovery can run before offering local creation.
- **`auth`**: `password`, `private-key` (covers both key files and FIDO `*_sk` handles; alias `fido-handle`), or `ssh-agent` (SSH Agent / Pageant only—not the general hardware-key route).
- **`jump_host`**: must be an existing verified SSH alias. An empty or unknown value clears the draft's jump host—omit it to keep the saved chain.
- **`allow_legacy_ssh`**: prefills the Advanced **Legacy SSH algorithms** switch on SSH hosts (off by default); only offer on `SSH_LEGACY_REQUIRED` after explaining the weaker algorithms.
- **`description` / `tags`**: omit to keep saved values; `description:""` clears notes; `tags:[""]` clears tags (trimmed, case-insensitively deduplicated).
- **Policy switches**: `require_call_approval` and `auth_persistence` have no tool parameters—the user sets them in the app (do not suggest an auth-persistence option).
- **Sudo/su settings**: `sudo_enabled` and `su_enabled` independently control saved-password supply (`user` in the editor is always the SSH/Telnet login user—there are no saved execution targets). `sudo_users` replaces the shared account-password record list (`[]` clears records; matching names keep saved passwords)—omit `sudo_users` unless intentionally editing that list. See [sudo.md](sudo.md) and [su.md](su.md).

## Confirm a host key

Pass the failing hop's `host_alias` and both observed fields from `HOSTKEY_UNKNOWN` or `HOSTKEY_MISMATCH`:

```json
{"alias":"example","observed_fingerprint":"SHA256:…","observed_algorithm":"ssh-ed25519"}
```

The alias must already exist (an unknown alias shows `HOST_NOT_FOUND` and closing yields `cancelled`). Accepting pins the key; `verified` turns true on the next successful probe/operation.

## While open

- A pending call is normal; tell the user which fields need attention (the window may flash on the taskbar behind Codex).
- Do not open a second editor for the same alias or close existing app windows.

## Result

- `saved`: profile and entered credentials saved; proceed.
- `trusted`: host key pinned; retry only the affected unstarted operation once.
- `cancelled`: user declined/closed; stop the host operation (a newly created local profile saved on open may remain).
- `EDITOR_NO_RESULT` / `EDITOR_TIMEOUT` / other errors: report and stop; check stored state with `list_hosts` before reopening.
