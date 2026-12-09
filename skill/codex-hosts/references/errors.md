# Errors and recovery

Inspect the error `code` per call or host before retrying. Whenever execution is uncertain (timeout, cancellation, lost response, `STDIN_WRITE_FAILED`), inspect remote state read-only and let the user decide about a retry. Never replay a full batch on partial failure.

## Host selection, connection & trust

- **Validation & store**: `ALIAS_INVALID`, `ALIAS_NOT_FOUND`, `HOST_HIDDEN`, `PROFILE_INVALID`, `COMMANDS_REQUIRED`, `TOO_MANY_COMMANDS`, `COMMAND_INVALID`, `BATCH_ALIASES_REQUIRED`, `BATCH_TOO_LARGE`, `BATCH_ALIAS_INVALID`, `STDIN_TOO_LARGE`, `STDIN_UNSUPPORTED` (stdin on Telnet), `SSH_REQUIRED` (`exec_many`, `exec_sudo`, or `exec_su` on Telnet), `STORE_READ_FAILED`, `STORE_WRITE_FAILED`.
  - `ALIAS_NOT_FOUND` after an exact-alias call: open [host-editor.md](host-editor.md) only if local creation is intended.
  - `PROFILE_INVALID`: open the affected alias in the editor. Respect `HOST_HIDDEN`.
- **Connection & host keys**: `CONNECT_FAILED`, `CONNECT_TIMEOUT`, `HANDSHAKE_FAILED`, `HOSTKEY_MISSING`, `HOSTKEY_UNKNOWN`, `HOSTKEY_MISMATCH`, `INVALID_HOST_CHAIN` (missing hop, non-SSH, cycle, or depth > 8), `JUMP_CHANNEL_FAILED`, `SSH_CONNECTION_POOL_FULL`, `SSH_POOL_FAILED`, `SSH_BATCH_RECONNECT_BLOCKED`.
  - `HOSTKEY_UNKNOWN` / `HOSTKEY_MISMATCH`: call `open_host_editor` with the failing hop's `host_alias`, `observed_fingerprint`, and `observed_algorithm`. Retry only the unstarted operation once after `trusted`.
  - `CONNECT_TIMEOUT` / `AUTH_TIMEOUT`: report failed hop and phase. `SSH_BATCH_RECONNECT_BLOCKED`: report affected hosts without restarting the batch.
- **Authentication**: `AUTH_TIMEOUT`, `CREDENTIAL_MISSING`, `CREDENTIAL_READ_FAILED`, `AUTH_FAILED` (including multi-prompt keyboard-interactive such as OTP, which is never answered), `PRIVATE_KEY_LOAD_FAILED`, `FIDO_KEY_INVALID`, `FIDO_SIGNING_FAILED`, `FIDO_AUTH_REJECTED`, `HARDWARE_AUTH_LOCK_FAILED`, `SSH_AGENT_UNAVAILABLE`, `SSH_AGENT_NO_KEYS`, `SSH_AGENT_KEY_NOT_FOUND`, `SSH_AGENT_AUTH_FAILED`, `SSH_AGENT_SIGNING_REJECTED`, `SSH_AGENT_AUTH_REJECTED`, `SSH_AGENT_TIMEOUT` (> 5 s discovery).
  - `CREDENTIAL_MISSING`: open the editor for the user to enter the password; retry once after `saved`.
  - `CREDENTIAL_READ_FAILED`: check the MCP process's Windows user and Credential Manager access (do not blindly ask for a password replacement).
  - Key / FIDO / Agent errors: see [hardware-keys.md](hardware-keys.md).

## Execution, Telnet & approvals

- **Approvals**: `APPROVAL_CANCELLED`, `APPROVAL_EXPIRED` (5 min), `APPROVAL_UNAVAILABLE` (GUI/IPC unavailable, incompatible holder, or 16-item queue full), `APPROVAL_TARGET_CHANGED` (endpoint or login changed after approval). See [approvals.md](approvals.md#failures-and-retries).
- **Execution**: `CHANNEL_OPEN_FAILED`, `REMOTE_EXEC_FAILED`, `STDIN_WRITE_FAILED` (channel closed before all stdin sent and no exit status arrived—command may have partly run), `COMMAND_TIMEOUT`, `OPERATION_TIMEOUT`, `CANCELLED`, `COMMAND_CANCELLED`, `COMMAND_WORKER_FAILED`, `BATCH_TIMEOUT`, `BATCH_CANCELLED`, `BATCH_INTERNAL_FAILED`, `BATCH_RESULT_TOO_LARGE`, `EXEC_MANY_RESULT_TOO_LARGE`, `SERIALIZE_FAILED`.
- **Telnet**: `AUTH_FAILED` (server printed login failure), `TELNET_CLOSED`, `TELNET_READ_FAILED`, `TELNET_WRITE_FAILED`, `OUTPUT_LIMIT` (Telnet output > 1 MiB fails instead of truncating), `COMMAND_TIMEOUT` (prompt never matched).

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
