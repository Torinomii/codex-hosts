# Sudo (`exec_sudo`)

SSH-only privileged execution using an absolute `program`, separate `args`, and an **explicit required `user`** on every call (including `"root"`):

```json
{"alias":"example","program":"/usr/bin/id","args":["-un"],"user":"root"}
```

## Invocation & remote requirements

- Pass exact argv strings (whitespace, quoting, empty args preserved; NUL rejected). For shell scripts, invoke an interpreter explicitly, e.g. `program:"/bin/sh", args:["-c", "systemctl status nginx"]`, so approval review sees the full script.
- No `command`, `stdin`, PTY, or batch support; the target process receives stdin EOF.
- Requires `/usr/bin/sudo`, `/bin/sh`, and sudoers permission to run the fixed `/bin/sh` launcher as `user` without a TTY or extra PAM challenge. Narrow sudoers rules allowing only the final binary can reject the launcher—report the failure without changing policy or retrying automatically.

## Password supply & permissions

- `list_hosts.sudo_enabled` reports whether saved-password supply is permitted (independent of `su_enabled`); `false` still allows passwordless (`NOPASSWD`) or cached sudo. An empty `sudo_credentials` list does not mean sudo is unavailable; `sudo_login_password_available` indicates whether the SSH login password can be reused.
- When `sudo` actually prompts for a password:
  - With `sudo_enabled:false`, returns `SUDO_AUTO_AUTH_DISABLED` before reading any secret.
  - With `sudo_enabled:true`, matches sudo's actual authentication username: an explicit non-empty account password overrides, else the same current SSH user's saved login password is reused (never key passphrases, Agent credentials, or another user's SSH password). `rootpw`/`targetpw`/`runaspw` may request another user's password.
  - Password is sent at most once (`SUDO_AUTH_REPEATED` stops on a second prompt). A read error or rejected password stops without fallback.
- Only the outer `exec_sudo` authentication is handled; `sudo` inside caller scripts or `exec`/`exec_stdin` never receives automatic passwords. Do not elevate an entire mixed-permission script to compensate.

## Approvals, results & errors

- If `require_call_approval:true` on the target or any SSH jump hop, whole-call approval runs before connecting (even for passwordless sudo); see [approvals.md](approvals.md).
- Result adds `sudo_user`. Non-zero target exit after launch is `remote_error`; `SUDO_START_FAILED`, timeout, or cancellation leaves execution uncertain—inspect remote state before retrying.
- On `SUDO_AUTO_AUTH_DISABLED` or `SUDO_CREDENTIAL_MISSING`, open [host-editor.md](host-editor.md) (`sudo_enabled`, optional `sudo_users`); saving alone does not authorize replaying the call. See [errors.md#privileged-execution](errors.md#privileged-execution).
