# Temporary project secrets (memory only)

Use `temporary_secrets_open`, `temporary_secrets_status`, and `temporary_secrets_run` for local commands needing API keys or tokens unrelated to host login. No host profile is required.

## Rules

- Never read, echo, export, log, or write secret values to `.env` or any file; values reach only the chosen child's environment by field name, never shell-substituted into arguments.
- Vault IPC is restricted to the same Windows user SID. If a sandbox uses a different SID, run under the approved interactive-user context; never weaken pipe permissions. Never silently substitute an expired or different session.
- Approval semantics are independent of host call approval and sudo/su settings; see [approvals.md](approvals.md#temporary-secret-run-approvals).

## Declare & check fields

1. Choose descriptive non-secret names prefixed by project, environment, service, and purpose (e.g. `myproject-local-qwen-apikey`). Normal app launches share one vault, so reuse exact names within the session.
2. Call `temporary_secrets_open` with `{"fields":["..."]}` (up to 64 names, ≤ 256 bytes each; values up to 32 KiB, no NUL). Repeated calls reuse the `session` UUID and add new names without removing saved ones.
3. Reuse fields already reporting `ready:true` (`status` `"ok"` or `"saved"`). For missing fields, ask the user to fill the masked input in the app and save, then verify with `temporary_secrets_status`.
4. `status:"saved"` only confirms user input (declaring fields or running resets it to `"ok"` without clearing values); check each field's `ready` and `requires_approval`.

## Run a local command

```json
{"session":"<UUID>","program":"C:\\absolute\\python.exe","args":["C:\\project\\script.py"],"cwd":"C:\\project","env":{"QWEN_API_KEY":"myproject-local-qwen-apikey"},"timeout_ms":60000}
```

- Run only trusted project programs with non-secret `args`; `env` maps env-var names to declared field names. `timeout_ms` defaults to `60000` (range `1–600000`).
- Returns `operation_id`; poll `temporary_secrets_status` with the same `session` and match `operations[].id` (up to 16 recent operations kept).
- **Operation statuses**: non-terminal `pending`, `queued`, `running`; terminal `completed` (success requires `status:"completed"` **and** `exit_code:0`), `failed` (non-zero exit), `cancelled`, `expired`, `timed_out`, `spawn_failed`, `wait_failed`, `worker_failed`, `secret_missing`.
- One child runs at a time; child stdin/stdout/stderr are discarded (no output returned). The child is not sandboxed, and Stop/timeout terminates only the direct child.
- On a lost response, do **not** blindly resubmit: reconcile via `temporary_secrets_status` or ask the user (client retries pipe-busy only before sending, within 5 s).

## Clear and lifetime

- **`TEMPORARY_WINDOW_INCOMPATIBLE`**: the running tray app cannot guarantee UI-only clearing and rejected the request. Let the user decide when to discard existing values, exit the old tray app from the system tray, and relaunch the updated app (restarting MCP alone does not replace the holder).
- Only the user can clear values (per field or **Delete all**) in the app window; saved values persist across runs for the tray app's lifetime (never written to Credential Manager or disk).
- The tray app lives independently of the MCP server. If launched inside a restricted job object that prevents detachment, responses carry a `warning` that the app will close with Codex—ask the user to start the GUI manually first.
- Closing the window hides it to the tray; only tray Exit, process termination, sign-out, or reboot loses memory-only values.
