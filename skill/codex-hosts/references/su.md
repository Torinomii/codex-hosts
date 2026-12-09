# Su (`exec_su`)

SSH-only user switching using an absolute `program`, separate `args`, and an **explicit required `user`** on every call:

```json
{"alias":"example","program":"/usr/bin/id","args":["-un"],"user":"bob"}
```

## Invocation & remote requirements

- Pass exact argv strings (empty strings, quotes, Unicode, newlines preserved; NUL rejected). For scripts, use an explicit interpreter, e.g. `program:"/bin/sh", args:["-c", "visible script"]`.
- No `command`, `stdin`, PTY, or batch support; the target receives stdin EOF.
- Requires util-linux `/usr/bin/su`, `/usr/bin/env`, `/bin/sh`, and a standard Linux-PAM `LC_ALL=C` `Password: ` prompt when authentication is needed. Runs `/bin/sh -c` without a login shell or PTY and keeps the current directory. Restricted shells, TTY policies, non-util-linux `su`, or extra PAM prompts may fail—report without retrying.

## Password supply & permissions

- `su` authenticates the **target `user`** (unlike ordinary `sudo`, which authenticates the current SSH user). Never substitute another user's SSH password, key passphrase, or Agent credential.
- `list_hosts.su_enabled` controls saved-password supply independently of `sudo_enabled`. Passwords are optional: root-to-user or passwordless PAM policies run without loading or sending any password even when `su_enabled:false` or `sudo_credentials` is empty.
- When `su` actually prompts for a password:
  - With `su_enabled:false`, returns `SU_AUTO_AUTH_DISABLED` before reading any secret.
  - With `su_enabled:true`, uses the target user's saved password from the shared account-password list (or the SSH login password only if the login username matches `user` exactly). Sent at most once (`SU_AUTH_REPEATED` stops); read failures or rejections stop without fallback.
- Only the outer `exec_su` authentication is handled; inner `su`/`sudo` calls inside scripts receive no automatic password supply. Do not fall back automatically between `exec_sudo` and `exec_su`.

## Approvals, results & errors

- If `require_call_approval:true` on the target or any SSH jump hop, whole-call approval runs before connecting (even for passwordless root-to-user); see [approvals.md](approvals.md).
- Result adds `su_user`. Non-zero target exit after launch is `remote_error`; `SU_START_FAILED`, timeout, or cancellation leaves execution uncertain—inspect remote state before retrying.
- On `SU_AUTO_AUTH_DISABLED` or `SU_CREDENTIAL_MISSING`, open [host-editor.md](host-editor.md) (`su_enabled`, shared `sudo_users`); saving alone does not authorize replaying the call. See [errors.md#privileged-execution](errors.md#privileged-execution).
