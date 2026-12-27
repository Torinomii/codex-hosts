# Approval dialogs

App approval dialogs require the user's decision. Explain what needs review and wait; never approve your own request, disable approval, resubmit automatically, or switch tools/accounts to bypass a denial.

## Separate controls

| Control | Default & owner | Authorizes |
|---|---|---|
| Client tool approval | Client config | Calling an MCP tool (independent of app dialogs) |
| Host `require_call_approval` | Off; user edits in host Advanced settings | One complete SSH/SFTP/tunnel call before connecting |
| Host `sudo_enabled` / `su_enabled` | Off; independent host Advanced settings | Supplying saved account passwords (not remote sudoers/PAM policy) |
| Temporary field `requires_approval` | Inherits window default (initially on); user changes in app | One local `temporary_secrets_run` referencing that field |

Call approval never supplies a password, trusts a host key, or overrides sudoers/PAM. A retained SSH or device Telnet session still requires fresh approval for each call covered by the policy.

## SSH, SFTP & tunnel approvals

- Device CLI previews run offline. Live calls use the saved target and jump-host settings. When all switches are off, Codex Hosts skips the call approval dialog. If a review is enabled, it includes every line and help key in order. Vault unlock and host key trust remain independent.

- **Scope**: if `require_call_approval:true` on any execution target or SSH jump hop, one GUI review runs before connecting for **all 19 remote SSH operations**: `probe`, `batch_probe`, `exec`, `exec_stdin`, `exec_many`, `batch_exec`, `exec_sudo`, `exec_su`, `exec_cli_config`, `ssh_cli_help`, `ssh_cli_trace_check`, `exec_cli_clear`, `upload_file`, `download_file`, `upload_dir`, `download_dir`, `sftp_stat`, `sftp_list`, and `tunnel_start` (mixed batches include their Telnet targets in the same review).
- **What is reviewed**: exact targets, jump hops, commands, exact `stdin`, `exec_sudo`/`exec_su` execution `user`, SFTP operation/paths/flags, or `ssh -L <local>:<remote>` mapping. For `tunnel_start`, the local loopback port binds before review and releases immediately if rejected/cancelled.
- **Behavior**: one review covers the whole call (including all hosts in a batch or files in a directory transfer). Waiting calls stay pending; tell the user to check the app (it may flash on the taskbar) and wait. Do not re-submit or open an editor to approve.
- **Frozen queue & lifetime**: the dialog displays a frozen batch (later arrivals wait in the next batch; queue cap 16; 5-minute expiry). Decisions are single-use.
- **Vault integration**: for a locked Bitwarden host with call approval enabled, the same dialog collects the master password and unlocks before approving. For 1Password, the 1Password desktop app may prompt separately after approval (`ONEPASSWORD_LOCKED` if declined).

## Temporary-secret run approvals

- If any field in `temporary_secrets_run`'s `env` reports `requires_approval:true`, the run waits for user approval inside the temporary secrets window (5-minute expiry; shows program, argv, cwd, timeout, and var→field names without values).
- Each approval decides **only that single run** (unlike SSH batch review). Only one local child runs at a time; if all referenced fields have approval off, the run starts immediately or waits as `queued`.
- Saving, replacing, clearing a field, or changing approval switches cancels pending/queued runs (an already-running child keeps its starting environment).
- SSH review takes UI precedence when both kinds are pending.
- `saved`, Allowed, `pending`, `queued`, and `running` are **not** completion; poll `temporary_secrets_status` for the returned `operation_id` and require `status:"completed"` with `exit_code:0`.

## Failures and retries

| Outcome | Action |
|---|---|
| `APPROVAL_CANCELLED` | Report rejection/cancellation and stop; never resubmit or bypass. |
| `APPROVAL_EXPIRED` | Ask whether the user wants a new call; never re-prompt automatically. |
| `APPROVAL_UNAVAILABLE` | GUI/IPC unavailable, incompatible holder, or review queue full. Resolve app state with the user; never disable policy. |
| `APPROVAL_TARGET_CHANGED` | Endpoint or login changed after approval; execution stopped on affected targets. Inspect per-host batch results, verify the updated target, and request fresh approval only for unstarted work. |
| Local run `cancelled` / `expired` | Report terminal state and wait for a new user request. |
| Lost response / timeout / client cancel | Do not assume non-execution. SSH has no resumable approval handle; inspect remote state read-only. Reconcile local runs via `temporary_secrets_status`. |
