# Hardware keys and SSH Agents

## Three key routes

| Route | Profile `auth` / `ssh_auth` | Signer | Discovery tool |
|---|---|---|---|
| OpenSSH key file | `private-key` / `private_key` | codex-hosts reads key file (optional passphrase in app) | none |
| Direct FIDO handle (`*_sk`) | `private-key` / `private_key` | Hardware key via Windows `ssh-sk-helper.exe` (no Agent or vendor tool) | `fido_identities` |
| SSH Agent / Pageant | `ssh-agent` / `ssh_agent` (+ optional `agent_key_fingerprint`) | Running Windows OpenSSH Agent or Pageant | `agent_identities` |

- `fido_identities` scans saved `*_sk` handle files and reports `helper_available` (does not prove the hardware key is plugged in). Save a returned `path` as `private-key`. If no SSH FIDO handle exists, the user can create or recover one in the host editor's FIDO dialog and authorize its public key on each server (Windows/Google passkeys are not SSH identities).
- `agent_identities` lists up to 32 keys exposed by a running Agent/Pageant. Save a chosen SHA-256 `agent_key_fingerprint` as `ssh-agent` (omitting it tries exposed keys in order; never silently switch away from a pinned fingerprint).

## Prompts & sessions

- Direct FIDO and Agent signing may require a physical touch or Windows Security PIN. Signing prompts serialize across processes (one prompt at a time); authenticated channels run concurrently.
- On per-call hosts, bundle short commands with `exec_many` and leave `connect_timeout_ms` headroom for user touch/PIN. On retained-session hosts, `probe` once up front so the touch happens predictably.
- Hardware private keys stay on device; Agent forwarding is always disabled.

## Failure guidance

- `PRIVATE_KEY_LOAD_FAILED`: unreadable path, invalid OpenSSH key/handle, or missing file passphrase. Open the editor for that alias (never put a hardware PIN in the file passphrase field).
- `AUTH_FAILED` (key file): server rejected the public key; authorize it on the server or pick another key.
- `FIDO_KEY_INVALID`: file is not an `ecdsa-sk` or `ed25519-sk` handle.
- `FIDO_SIGNING_FAILED`: missing Windows FIDO helper, or device/PIN/touch failed (see error message). Do not suggest enabling SSH Agent or third-party vendor managers for direct handles.
- `FIDO_AUTH_REJECTED`: server has not authorized the FIDO public key.
- `SSH_AGENT_UNAVAILABLE`, `SSH_AGENT_NO_KEYS`, `SSH_AGENT_KEY_NOT_FOUND`: report Agent/Pageant state so the user can start or load keys; never start/enable an Agent service or clear the selected fingerprint.
- `SSH_AGENT_AUTH_FAILED`, `SSH_AGENT_SIGNING_REJECTED`, `SSH_AGENT_AUTH_REJECTED`, `SSH_AGENT_TIMEOUT` (> 5 s discovery): report exact failure and let the user inspect Agent state or server `authorized_keys`.
- `HARDWARE_AUTH_LOCK_FAILED`: cross-process prompt lock unavailable; report instead of tight-retrying.
