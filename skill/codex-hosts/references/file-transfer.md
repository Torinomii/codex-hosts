# Transfer files over SSH (SFTP)

All SFTP tools require a saved SSH host and follow its pinned host keys, jump chain, and `require_call_approval` policy.

## Inspect remote paths

- `sftp_stat`: returns `exists:false` when absent; follows symlinks by default (`follow_symlinks:false` for lstat).
- `sftp_list`: accepts `.` for the SFTP login directory; sorts directories first, then ascending by name; `max_entries` defaults to `1000` (clamped `1–5000`) and reports `total_entries` and `truncated`.

## Single files (`upload_file`, `download_file`)

- Require an absolute `local_path` and nonempty NUL-free `remote_path` (`~` and `~/...` expand to the SFTP login directory). Both default to `overwrite:false` and `create_parents:false`. `upload_file` accepts integer POSIX `mode` (e.g. `384` for `0600`).
- **Atomic publish**: uploads stage to a sibling and rename on success (`atomic:true` by default unless `resume:true`); when a server lacks OpenSSH POSIX rename on an authorized overwrite, the old file is removed before renaming. Set `atomic:false` for direct writes. Downloads stream to a sibling, fsync, and publish (on Windows without overwrite, destination must be vacant).
- **Resume (`resume:true`)**: validates up to 64 KiB at the resume boundary against an existing remote file (upload) or local `.<name>.codex-hosts-part` file (download). Failed/cancelled resume downloads keep their partial. Download publication still respects `overwrite`.
- **Conflict**: `atomic:true` + `resume:true` fails with `SFTP_INVALID_OPTIONS`.
- Results include full-file lowercase `sha256`, `bytes_transferred` (this call), `resumed_from_bytes`, and `resolved_remote_path`.

## Directories (`upload_dir`, `download_dir`)

- Transfer an entire tree over one SSH connection and one SFTP channel under one approval. Creates destination root and included empty subdirectories (`create_parents:true` creates missing root ancestors). Symlinks inside the tree are skipped (`symlinks_skipped`).
- `exclude`: forward-slash globs relative to source root (`*`, `?` within a component; `**` across components; slashless patterns match at any depth, e.g. `[".git", "node_modules", "*.log"]`).
- `max_files`: default `2000`, cap `10000` (counts included source files before destination skips; directory count and nesting depth are also bounded → `SFTP_LIMIT`).
- **Option conflicts (`SFTP_INVALID_OPTIONS`)**: `overwrite:true` + `skip_existing:true`; `atomic:true` + `resume:true`; and on `upload_dir`, `skip_existing:true` + `resume:true`.
- A mid-tree failure may leave earlier files and directories in place.

## Background transfers & timeouts

- Pass `background:true` to receive `status:"started"` and `transfer_id` immediately after validation and approval (up to 16 active transfers, 32 terminal snapshots kept per MCP server, each using a dedicated non-retained keepalive SSH connection).
- `transfer_status`:
  - With `transfer_id`: inspect one transfer; optional `wait_ms` (cap `60000`) waits for completion. Returns `HOST_HIDDEN` if the target or any jump hop is hidden, removed, or disabled.
  - Without `transfer_id`: list transfers newest first; optional `alias` filter. Omits transfers whose target or jump hop is hidden, removed, or disabled; unfiltered calls include `hidden_active_count` when active hidden transfers exist.
  - Passing `wait_ms` without `transfer_id`, or both `transfer_id` and `alias`, returns `SFTP_INVALID_OPTIONS`.
- `transfer_cancel`: cancel by `transfer_id`, or omit to cancel all active transfers. Confirm completion via `transfer_status`.
- Synchronous transfers emit MCP progress notifications when the client provides a progress token.
- Timeouts: `connect_timeout_ms` per connection phase (default host setting or `120000` ms); SFTP idle timeout `60000` ms; optional `timeout_ms` (cap `86400000` ms) covers connection + transfer after approval and queueing. Inspect the destination before retrying after timeout or cancellation. See [errors.md#file-transfer](errors.md#file-transfer).

## Small upload fallback when SFTP is unavailable

On `SFTP_UNAVAILABLE`, check whether SFTP can be enabled on the host. If not and the user agrees to a small upload, use `exec_stdin` to pipe base64 into a remote decoder (e.g. `base64 -d > /path/file` on POSIX). Respect the 1 MiB UTF-8 `stdin` limit, verify SHA-256 remotely, and never embed secrets in tool parameters.
