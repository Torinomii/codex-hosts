# Tool protocol

Use the running server's live schemas and `initialize` instructions as authoritative for the installed build. All parameterized tools reject unknown fields (`additionalProperties: false`) before connecting; fix invalid calls rather than dropping fields.

## Tools

| Tool | Required | Optional |
|---|---|---|
| `list_hosts` | | `tags` (must match every tag, case-insensitive) |
| `agent_identities` | | |
| `fido_identities` | | |
| `probe` | `alias` | `connect_timeout_ms`, `command_timeout_ms` |
| `exec` | `alias`, `command` | `connect_timeout_ms`, `command_timeout_ms` |
| `exec_stdin` | `alias`, `command`, `stdin` | `connect_timeout_ms`, `command_timeout_ms` |
| `exec_sudo` | `alias`, `program` (abs, SSH), `user` | `args`, `connect_timeout_ms`, `command_timeout_ms` |
| `exec_su` | `alias`, `program` (abs, SSH), `user` | `args`, `connect_timeout_ms`, `command_timeout_ms` |
| `exec_many` | `alias`, `commands` (1–64, nonempty) | `max_concurrency`, `connect_timeout_ms`, `command_timeout_ms` |
| `batch_probe` | `aliases` (1–256, unique) | `max_concurrency`, `connect_timeout_ms`, `command_timeout_ms`, `batch_timeout_ms`, `continue_on_error` (default `true`) |
| `batch_exec` | `aliases`, `command` | same as `batch_probe` |
| `sftp_stat` | `alias`, `remote_path` | `follow_symlinks` (default `true`), `connect_timeout_ms` |
| `sftp_list` | `alias`, `remote_path` | `max_entries` (default `1000`, cap `5000`), `connect_timeout_ms` |
| `upload_file` | `alias`, `local_path` (abs), `remote_path` | `overwrite`, `create_parents`, `mode` (POSIX int), `atomic` (default `true` unless `resume`), `resume`, `background`, `connect_timeout_ms`, `timeout_ms` |
| `download_file` | `alias`, `remote_path`, `local_path` (abs) | `overwrite`, `create_parents`, `resume`, `background`, `connect_timeout_ms`, `timeout_ms` |
| `upload_dir` | `alias`, `local_path` (abs), `remote_path` | `overwrite`, `skip_existing`, `create_parents`, `exclude`, `max_files` (default `2000`, cap `10000`), `atomic` (default `true` unless `resume`), `resume`, `background`, `connect_timeout_ms`, `timeout_ms` |
| `download_dir` | `alias`, `remote_path`, `local_path` (abs) | `overwrite`, `skip_existing`, `create_parents`, `exclude`, `max_files` (default `2000`, cap `10000`), `resume`, `background`, `connect_timeout_ms`, `timeout_ms` |
| `transfer_status` | | `transfer_id` (UUID), `alias` (list filter; conflicts with `transfer_id`), `wait_ms` (requires `transfer_id`, cap `60000`) |
| `transfer_cancel` | | `transfer_id` (UUID; omit to cancel all active) |
| `tunnel_start` | `alias`, `remote_port` (1–65535) | `remote_host` (`127.0.0.1`), `local_port` (`0`), `local_bind` (`127.0.0.1` or `::1`), `connect_timeout_ms` |
| `tunnel_list` | | `alias` |
| `tunnel_stop` | | `tunnel_id` (UUID; omit to stop all) |
| `disconnect` | | `alias` (matching sessions & tunnels; omit for all) |
| `open_host_editor` | `alias` | `host`, `port`, `user`, `protocol`, `auth`, `key_path`, `agent_key_fingerprint`, `jump_host`, `description`, `tags`, `sudo_enabled`, `sudo_users`, `su_enabled`, `observed_fingerprint`, `observed_algorithm` |
| `temporary_secrets_open` | `fields` | |
| `temporary_secrets_status` | `session` | |
| `temporary_secrets_run` | `session`, `program`, `cwd`, `env` | `args`, `timeout_ms` (default `60000`, range `1–600000`) |

### Key parameter rules & annotations

- **Aliases**: 1–256 bytes, matched ignoring ASCII case and surrounding whitespace.
- **Timeouts (ms)**: remote timeouts cap at `86400000` (24 h). Defaults use the host profile, else `connect_timeout_ms = 120000` and `command_timeout_ms = 600000`. SSH applies `connect_timeout_ms` per connect/handshake/auth phase; Telnet applies it to TCP only and includes login in `command_timeout_ms`. `batch_timeout_ms` (no default) starts after admission and approval; unstarted hosts after expiry return `BATCH_TIMEOUT`. SFTP idle timeout is `60000`; optional `timeout_ms` (no default) starts after approval and queueing.
- **Concurrency**: `max_concurrency` defaults to `8` (clamped `1–16`). `exec_many` also caps by the host's `max_channels`; batches cap workers by host count.
- **`stdin` (`exec_stdin`, SSH only)**: UTF-8 up to 1 MiB, written byte-for-byte with no added newline, then EOF (`""` sends immediate EOF).
- **SFTP defaults**: SSH-only; `overwrite`, `create_parents`, `skip_existing`, `resume`, and `background` default to `false`; `atomic` defaults to `true` on uploads unless `resume:true`.
- **Annotations**:
  - Read-only: `list_hosts`, `agent_identities`, `fido_identities`, `probe`, `batch_probe`, `sftp_stat`, `sftp_list`, `transfer_status`, `tunnel_list`, `temporary_secrets_status` (`probe`, `batch_probe`, `sftp_stat`, `sftp_list` still update local trust metadata `verified`).
  - Idempotent (`destructive_hint:false`): `probe`, `batch_probe`, `disconnect`, `transfer_cancel`, `tunnel_stop`.
  - Non-destructive open-world: `tunnel_start` (`tunnel_list`/`tunnel_stop` are local).
  - Code execution / destructive writes: `exec*`, `batch_exec`, `upload_*`, `download_*`, `temporary_secrets_run`.
- **Call approval**: if `require_call_approval:true` on any SSH target or jump hop, one GUI review covers that call before connecting—including commands, SFTP operations, and `tunnel_start`. See [approvals.md](approvals.md).

## Result shapes

Every tool returns `structuredContent` (plus identical JSON text) with `schema_version` (`1`) and `status`. Tool failures set `isError:true` with `{"status":"error","code":"...","message":"..."}` (plus `host_alias`, `expected_*`, `observed_*` when applicable). A completed remote command with non-zero exit returns `status:"remote_error"` with `isError:false`—always check `status` and `exit_code`.

- **`list_hosts`**: `hosts[]` with `alias`, `description`, `tags`, `address`, `port`, `username`, `protocol` (`ssh`|`telnet`), `ssh_auth` (SSH), `credential_source` (`credential_manager`|`bitwarden`|`onepassword`, password hosts only), `agent_key_fingerprint`, `jump_host`, `verified`, `auth_persistence` (`{"mode":"per_call"|"session"}` or `{"mode":"idle","minutes":N}`), `require_call_approval`, `max_channels`, `remote_env` (`auto`|`posix`|`windows`), `has_required_secret`, `has_host_fingerprint`, `host_key_algorithm`, `sudo_enabled`, `su_enabled`, `sudo_login_password_available`, `sudo_credentials[]` (`username`, `has_password`). Hidden hosts are omitted and return `HOST_HIDDEN`. `has_required_secret:false` on a local password host can mean `CREDENTIAL_MISSING` or `CREDENTIAL_READ_FAILED`—follow the actual login error.
- **`probe`, `exec`, `exec_stdin`**: `alias`, `exit_code`, `stdout`, `stderr`, `output_truncated`; SSH adds `host_fingerprint`, `host_key_algorithm`, `auth_key_fingerprint`, `verified_host_keys`. `status` is `ok` (`exit_code == 0`) or `remote_error`. `exec_sudo` / `exec_su` add `sudo_user` / `su_user`.
- **`exec_many`**: `alias`, optional SSH `host_fingerprint`/`host_key_algorithm`/`auth_key_fingerprint`/`verified_host_keys`, `results[]` in input order (`index`, `status`: `ok`|`remote_error`|`error`|`cancelled`, `exit_code`, `stdout`, `stderr`, `output_truncated`, `error_code`, `error_message`); overall `status`: `ok` | `completed_with_remote_errors` | `completed_with_errors`.
- **`batch_probe`, `batch_exec`**: `action`, `duration_ms`, `results[]` in input order, `summary` (`requested`, `succeeded`, `remote_errors`, `failed`, `cancelled`); overall `status` as `exec_many`. With `continue_on_error:false`, the first `error` or `remote_error` stops starting new hosts (`BATCH_CANCELLED`); running hosts finish.
- **`sftp_stat`**: `host_alias`, `remote_path`, `resolved_remote_path`, `verified_host_keys`, `exists`, and if present `entry_type`, `size`, `permissions`, `permissions_octal`, `uid`, `gid`, `mtime_unix`, `atime_unix`.
- **`sftp_list`**: `host_alias`, `remote_path`, `resolved_remote_path`, `verified_host_keys`, `total_entries`, `truncated`, `entries[]` (`name`, `entry_type`, `size`, `permissions`, `permissions_octal`, `mtime_unix`).
- **`upload_file`, `download_file`**: `host_alias`, `direction`, `protocol:"sftp"`, `local_path`, `remote_path`, `resolved_remote_path`, `bytes_transferred`, `resumed_from_bytes`, full-file `sha256`, `duration_ms`, `verified_host_keys`.
- **`upload_dir`, `download_dir`**: same paths/protocol/bytes/duration/keys plus `files_transferred`, `files_skipped`, `directories_created`, `symlinks_skipped`.
- **Background transfers**: start returns `status:"started"`, `transfer_id`, `host_alias`, `direction`, `kind` (`file`|`directory`), paths, known totals. `transfer_status` returns `transfer` (single ID) or `transfers[]` (newest first): `id`, `host_alias`, `direction`, `kind`, paths, byte/file counters, `current_file`, `bytes_per_sec`, `percent`, `eta_ms`, `sha256`, `duration_ms`, `verified_host_keys`, `state.status` (`connecting`|`running`|`completed`|`cancelled`|`failed` with `code`/`message`). `transfer_cancel` returns `cancelled` (new cancellations requested).
- **`tunnel_start`**: `tunnel_id`, `host_alias`, `local_address`, `remote_address`, `url_hint`, `verified_host_keys`. **`tunnel_list`**: `tunnels[]` (`id`, `host_id`, `host_alias`, `label`, `local_addr`, `remote_host`, `remote_port`, `state.status` (`running`|`stopped`|`failed`, plus `state.code`/`state.message`), `active_connections`, `total_connections`, `bytes_tx`, `bytes_rx`, `verified_host_keys`). **`tunnel_stop`**: `stopped`.
- **`agent_identities`**: `identities[]` (`fingerprint`, `algorithm`, `comment`, `certificate`, `public_key`). **`fido_identities`**: `helper_available`, `identities[]` (`path`, `fingerprint`, `algorithm`, `public_key`).
- **`disconnect`**: stops active tunnels targeting or jumping through `alias` (or all tunnels when omitted) and drops matching retained SSH sessions. Returns `disconnected` (retained SSH pool sessions closed or scheduled to close—does **not** count stopped tunnels, so a `per_call` host's tunnels stop while returning `disconnected:0`). Does **not** cancel background SFTP transfers.
- **`open_host_editor`**: `status` (`saved`|`trusted`|`cancelled`), optional `alias`.
- **`temporary_secrets_*`**: `session`, `status` (`ok`|`saved`), `fields[]` (`name`, `ready`, `requires_approval`), `operations[]` (`id`, `status`, optional `exit_code`), optional `operation_id`, optional `warning`.

## Limits & session lifecycle

- **Output budgets**: 1 MiB combined stdout+stderr per single command; 8 MiB shared across `exec_many`; per-batch host cap `min(2 MiB, 8 MiB / hosts)`; whole response capped at 8 MiB with `output_truncated:true`.
- **Foreground concurrency**: max 4 concurrent calls; same per-call host serializes; retained hosts share up to `max_channels`; batches run exclusively. Hardware-key and Agent signing serialize across processes.
- **SSH pool & jump chains**: up to 16 idle retained sessions (32 while busy). Non-retained connections close after each call. A hop retains its session only if it and every upstream hop retain sessions; a per-call hop prevents retention downstream.
- **Tunnels & background SFTP**: per MCP server, max 16 active tunnels (64 streams/tunnel; `tunnel_start` uses the foreground gate only while connecting; per-call hops use a per-tunnel keepalive transport while retained hops share their pooled keepalive session) and max 16 active background SFTP transfers (32 terminal snapshots kept; run outside the 4-call foreground gate on dedicated non-retained keepalive transports).
- **Cancellation**: drops the server-side task (`CANCELLED` if delivered), but an already-started remote command may keep running—inspect state before retrying.

For all error codes and recovery actions, see [errors.md](errors.md).
