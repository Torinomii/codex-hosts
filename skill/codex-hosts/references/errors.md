# Errors and recovery

Inspect the error `code` per call or host before retrying. Whenever execution is uncertain (timeout, cancellation, lost response, `STDIN_WRITE_FAILED`), inspect remote state read-only and let the user decide about a retry. Never replay a full batch on partial failure.

## Device CLI

If VPN help reports `CLI_UNEXPECTED_OUTPUT` while entering global configuration mode, the client has sent `configure` but has not sent the help keys or a clear command. An unrecognized line before or after the echo, invalid UTF-8, or a clipped line can cause this result. The code alone cannot identify which occurred. Keep the prompt checks strict. For a separately authorized no-clear diagnostic use only `ssh_cli_help` with `topic:"show_session_id"`. Default preview stays offline. With `request:true` the same PTY path sends `configure`, then only after the expected prompt sends `show session id ?` without Enter. Stop on unexpected output or interaction. Do not retry a clear as a diagnostic.

`INVALID_TRACE_FILTER` rejects an invalid IPv4 pair or unsupported destination port. `CLI_TRACE_INCOMPLETE` leaves the baseline unknown. Never treat a timeout, truncated table, pager or missing prompt as an empty device. Do not start or remove any diagnostics on this evidence.

`INVALID_CLI_TARGET` rejects unsupported or non-single targets. `CLI_HELP_INCOMPLETE` stops if help is paged, ambiguous, oversized or incomplete. `CLI_SYNTAX_UNVERIFIED` means operator verification is missing or device help did not identify the expected argument. Never fall back to a broader clear. After failure or timeout verify state read-only.

For bounded read-only logs, `INVALID_CLI_LIMIT` rejects the wrong mode, command type or line range. `CLI_ECHO_MISSING` means the client could not identify the start of the requested output. `OUTPUT_LIMIT` may indicate that the requested sample exceeds the byte budget. A disconnect before either the requested line count or the returning prompt still fails with `CLI_INCOMPLETE`. Never interpret a truncated sample as proof that no matching entry exists.

Network devices reject `INVALID_CLI_COMMAND` before connecting. `CLI_UNSUPPORTED` or `STDIN_UNSUPPORTED` indicates an OS shell feature. `CLI_PTY_FAILED` or `CLI_SHELL_FAILED` means the SSH PTY or shell channel could not open (no command was sent). `CLI_VIEW_NOT_RESTORED`, `CLI_PAGER_STALLED`, `CLI_CLOSE_FAILED`, `CLI_INTERACTION_REQUIRED` and `CLI_PROMPT_MISMATCH` stop the operation. The attempted line may have taken effect. Inspect state before any further action. `TELNET_POOL_LIMIT` means all device slots are busy.

`CLI_NOT_SENT` stops a device batch before a new line when the terminal ended or has pending input. `CLI_EMPTY_RESPONSE` means the prompt returned but the empty body was unverified. A complete, echoed, untruncated `show debug` can establish an empty debug response. For supported date-filtered log queries, require a successful row with `log_filter_result: "no_match"` before reporting that the query returned no rows. This says nothing about retention or date coverage.

`CLI_INCOMPLETE` means the channel ended without a verified complete response. On a recognized date filter, `log_filter_result: "unknown"` means the matching rows cannot be determined. Partial rows, a zero exit status or a partial prompt cannot establish zero matches. Check `failure.step` and `failure.may_have_applied`. A subsequent `COMMAND_CANCELLED` row was never sent. A pre-prompt closure on a reused SSH transport may reconnect once for an unsent restricted read-only query only. Never retry after transmission.

`INVALID_CLI_QUERY` rejects commands outside the single read-only query format. `INVALID_CLI_PLAN` rejects disallowed commands or mode transitions before approval. For `exec_cli_config`, stop on `CLI_PROMPT_MISMATCH`, `CLI_REJECTED`, `CLI_INTERACTION_REQUIRED`, `CLI_UNEXPECTED_OUTPUT`, `CLI_WRITE_FAILED`, `CLI_INCOMPLETE` or timeout. Use `cli_progress.completed` and `attempted_step` when present. Verify actual state read-only, including any provisional ID, before proposing separate corrective steps. Never resubmit after a denial or replay the plan.

## Host selection, connection & trust

- **Validation & store**: `INVALID_PARAMS`, `ALIAS_INVALID`, `ALIAS_NOT_FOUND`, `HOST_HIDDEN`, `HOST_CHANGED`, `PROFILE_INVALID`, `COMMANDS_REQUIRED`, `TOO_MANY_COMMANDS`, `COMMAND_INVALID`, `BATCH_ALIASES_REQUIRED`, `BATCH_TOO_LARGE`, `BATCH_ALIAS_INVALID`, `STDIN_TOO_LARGE`, `STDIN_UNSUPPORTED` (stdin on Telnet or a device), `SSH_REQUIRED` (`exec_many` outside device mode, `exec_sudo`, or `exec_su` on Telnet; also `exec_cli_config`, `ssh_cli_help`, `ssh_cli_trace_check`, `exec_cli_clear`, and `batch_exec` with `ssh_cli:true` on Telnet), `STORE_READ_FAILED`, `STORE_WRITE_FAILED`.
  - `ALIAS_NOT_FOUND` after an exact-alias call: open [host-editor.md](host-editor.md) only if local creation is intended.
  - `PROFILE_INVALID`: open the affected alias in the editor. Respect `HOST_HIDDEN`.
- **Connection & host keys**: `CONNECT_FAILED`, `CONNECT_TIMEOUT`, `HANDSHAKE_FAILED`, `SSH_LEGACY_REQUIRED`, `HOSTKEY_MISSING`, `HOSTKEY_UNKNOWN`, `HOSTKEY_MISMATCH`, `INVALID_HOST_CHAIN` (missing hop, non-SSH, cycle, or depth > 8), `JUMP_CHANNEL_FAILED`, `SSH_CONNECTION_POOL_FULL`, `SSH_POOL_FAILED`, `SSH_BATCH_RECONNECT_BLOCKED`.
  - `SSH_LEGACY_REQUIRED`: the peer rejected modern default SSH algorithms. Explain the weaker legacy algorithms and offer `open_host_editor` for the reported hop's `host_alias` with `allow_legacy_ssh:true` only if the user explicitly asks to enable it; retry once after `saved`.
  - `HOSTKEY_UNKNOWN` / `HOSTKEY_MISMATCH`: call `open_host_editor` with the failing hop's `host_alias`, `observed_fingerprint`, and `observed_algorithm`. Retry only the unstarted operation once after `trusted`.
  - `CONNECT_TIMEOUT` / `AUTH_TIMEOUT`: report failed hop and phase. `SSH_BATCH_RECONNECT_BLOCKED`: report affected hosts without restarting the batch.
- **Authentication**: `AUTH_TIMEOUT`, `CREDENTIAL_MISSING`, `CREDENTIAL_READ_FAILED`, `AUTH_FAILED` (including multi-prompt keyboard-interactive such as OTP, which is never answered), `PRIVATE_KEY_LOAD_FAILED`, `FIDO_KEY_INVALID`, `FIDO_SIGNING_FAILED`, `FIDO_AUTH_REJECTED`, `HARDWARE_AUTH_LOCK_FAILED`, `SSH_AGENT_UNAVAILABLE`, `SSH_AGENT_NO_KEYS`, `SSH_AGENT_KEY_NOT_FOUND`, `SSH_AGENT_AUTH_FAILED`, `SSH_AGENT_SIGNING_REJECTED`, `SSH_AGENT_AUTH_REJECTED`, `SSH_AGENT_TIMEOUT` (> 5 s discovery).
  - `CREDENTIAL_MISSING`: open the editor for the user to enter the password; retry once after `saved`.
  - `CREDENTIAL_READ_FAILED`: check the MCP process's Windows user and Credential Manager access (do not blindly ask for a password replacement).
  - Key / FIDO / Agent errors: see [hardware-keys.md](hardware-keys.md).

## Execution, Telnet & approvals

- **Approvals**: `APPROVAL_CANCELLED`, `APPROVAL_EXPIRED` (5 min), `APPROVAL_UNAVAILABLE` (GUI/IPC unavailable, incompatible holder, or 16-item queue full), `APPROVAL_TARGET_CHANGED` (endpoint or login changed after approval). See [approvals.md](approvals.md#failures-and-retries).
- **Execution**: `CHANNEL_OPEN_FAILED`, `REMOTE_EXEC_FAILED`, `STDIN_WRITE_FAILED` (channel closed before all stdin sent and no exit status arrived—command may have partly run), `COMMAND_TIMEOUT`, `OPERATION_TIMEOUT`, `CANCELLED`, `COMMAND_CANCELLED`, `COMMAND_WORKER_FAILED`, `BATCH_TIMEOUT`, `BATCH_CANCELLED`, `BATCH_INTERNAL_FAILED`, `BATCH_RESULT_TOO_LARGE`, `EXEC_MANY_RESULT_TOO_LARGE`, `SERIALIZE_FAILED`.
- **Telnet**: `AUTH_FAILED` (server printed login failure), `TELNET_CLOSED`, `TELNET_READ_FAILED`, `TELNET_WRITE_FAILED`, `OUTPUT_LIMIT` (ordinary Telnet output > 1 MiB fails instead of truncating), `COMMAND_TIMEOUT` (prompt never matched).

## File transfer

| Code | Recovery |
|---|---|
| `UNSUPPORTED_PROTOCOL` | Use a saved SSH host. |
| `LOCAL_FILE_ERROR` | Ensure `local_path` is absolute, upload source is a readable regular file/dir, or download parent allows creation. |
| `SFTP_INVALID_PATH` | Pass a nonempty remote path without NUL. |
| `SFTP_UNAVAILABLE` | Check remote SFTP subsystem; see [small upload fallback](file-transfer.md#small-upload-fallback-when-sftp-is-unavailable). |
| `SFTP_NOT_FOUND` | Verify source path or destination parent (`create_parents:true` creates missing destination dirs). |
| `SFTP_PERMISSION_DENIED` | Check SSH user permissions on the path. |
| `SFTP_ALREADY_EXISTS` | Use another destination or obtain permission for `overwrite:true`. |
| `SFTP_IS_DIRECTORY` | Choose a file path or use `upload_dir` / `download_dir`. |
| `SFTP_RESUME_MISMATCH` | Inspect source and partial destination before replacing or restarting. |
| `SFTP_INVALID_OPTIONS` | Resolve conflicting options: `atomic:true` vs `resume:true`; `overwrite:true` vs `skip_existing:true`; `upload_dir` `skip_existing:true` vs `resume:true`; `transfer_status` `wait_ms` requires `transfer_id`; `transfer_status` cannot combine `transfer_id` and `alias`. |
| `SFTP_LIMIT` | Add `exclude` globs or raise `max_files` within the `10000` cap (directory count & nesting depth are also bounded). |
| `SFTP_TIMEOUT` | Check connectivity and `timeout_ms`; inspect destination before retrying. |
| `SFTP_FAILED` | Inspect SSH connection, server SFTP health, and path type. |
| `TRANSFER_LIMIT` | Wait for one of the 16 background slots or cancel an active transfer. |
| `TRANSFER_NOT_FOUND` | Query `transfer_status` in the same MCP server that started it. |

After any SFTP timeout, cancellation, or mid-transfer failure, inspect the destination before retrying (direct/resume uploads and tree transfers may leave partial data or earlier files).

## Port forwarding

| Code | Recovery |
|---|---|
| `TUNNEL_INVALID_SPEC` | Use loopback `local_bind` (`127.0.0.1` / `::1`), valid `remote_host`, and `remote_port` `1–65535`. |
| `TUNNEL_LIMIT` | Stop an unused tunnel to free one of the 16 slots. |
| `TUNNEL_BIND_FAILED` | Pick an available `local_port` or use `0`. |
| `TUNNEL_NOT_FOUND` | Check `tunnel_list` in the same MCP server. |
| `TUNNEL_DISCONNECTED` | Check SSH/jump connectivity before starting a new tunnel. |
| `TUNNEL_FAILED` | Check local listener health and start a new tunnel after fixing. |
| `UNSUPPORTED_PROTOCOL` | Use a saved SSH host. |

## Privileged execution

- **Sudo**: `SUDO_AUTO_AUTH_DISABLED`, `SUDO_INVALID_INPUT`, `SUDO_INVALID_PASSWORD`, `SUDO_CREDENTIAL_MISSING`, `SUDO_CREDENTIAL_READ_FAILED`, `SUDO_AUTH_REPEATED`, `SUDO_PROTOCOL_FAILED`, `SUDO_INPUT_FAILED`, `SUDO_START_FAILED`, `SUDO_CHANNEL_CLOSED`, `SUDO_USER_REQUIRED` (internal guard; missing `user` fails schema validation first).
- **Su**: `SU_AUTO_AUTH_DISABLED`, `SU_INVALID_INPUT`, `SU_INVALID_PASSWORD`, `SU_CREDENTIAL_MISSING`, `SU_CREDENTIAL_READ_FAILED`, `SU_AUTH_REPEATED`, `SU_INPUT_FAILED`, `SU_START_FAILED`, `SU_CHANNEL_CLOSED`, `SU_USER_REQUIRED`.
- On `*_AUTO_AUTH_DISABLED` or `*_CREDENTIAL_MISSING`, open `open_host_editor` for that alias; saving alone does not authorize replaying a privileged call. Stop on rejected password, repeated prompt, credential read, or start failure. See [sudo.md](sudo.md) / [su.md](su.md).

## Editor, temporary secrets & vaults

- **Editor**: `EDITOR_ALIAS_REQUIRED`, `EDITOR_LAUNCH_FAILED`, `EDITOR_TIMEOUT` (1 h; window stays open and can still save), `EDITOR_WAIT_FAILED`, `EDITOR_NO_RESULT`, `EDITOR_RESULT_INVALID`. Check stored state before reopening ([host-editor.md#result](host-editor.md#result)).
- **Temporary secrets**: `TEMPORARY_WINDOW_INCOMPATIBLE` (see [tray restart](temporary-secrets.md#clear-and-lifetime)), `TEMPORARY_WINDOW_FAILED`, `TEMPORARY_WINDOW_TIMEOUT`, `TEMPORARY_SESSION_UNAVAILABLE`, `TEMPORARY_BUSY`, `TEMPORARY_REQUEST_INVALID`, `REQUEST_INVALID`, `PLATFORM_UNSUPPORTED`, `SECRET_MISSING`, `FIELD_LIMIT`, `FIELD_NAMES_INVALID`, `OPERATION_LIMIT`, `EXECUTION_INVALID`, `ENVIRONMENT_INVALID`.
- **Bitwarden**: `BITWARDEN_LOCKED` (master-password prompt cancelled/expired), `BITWARDEN_SIGNED_OUT`, `BITWARDEN_DISABLED`, `BITWARDEN_NOT_CONFIGURED`, `BITWARDEN_ITEM_MISSING`, `BITWARDEN_ITEM_MISMATCH`, `BITWARDEN_SYNC_REQUIRED`, `BITWARDEN_UNREACHABLE`, `BITWARDEN_VERIFICATION_REQUIRED`, `BITWARDEN_INVALID_CREDENTIALS`, `BITWARDEN_CLI_UNSUPPORTED`, `BITWARDEN_UNAVAILABLE`.
- **1Password**: `ONEPASSWORD_LOCKED` (app prompt declined/unanswered), `ONEPASSWORD_UNAVAILABLE`, `ONEPASSWORD_NOT_CONFIGURED`, `ONEPASSWORD_CLI_UNSUPPORTED`, `ONEPASSWORD_DISABLED`, `ONEPASSWORD_ITEM_MISSING`, `ONEPASSWORD_ITEM_MISMATCH`.
- Vault errors are resolved by the user in codex-hosts or the provider app ([vault-hosts.md](vault-hosts.md)). For item errors, call `open_host_editor` only while the alias still identifies a listed vault profile.
