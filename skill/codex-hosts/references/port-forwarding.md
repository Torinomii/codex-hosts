# SSH port forwarding

`tunnel_start`, `tunnel_list`, and `tunnel_stop` manage loopback-only local TCP port forwards (`-L`) through saved SSH hosts. The final SSH host connects to `remote_host:remote_port`, so `remote_host:"127.0.0.1"` reaches a service listening on that remote host. The SSH server must allow direct TCP forwarding.

## Workflow

1. **Start**: call `tunnel_start` with `alias` and `remote_port` (`1–65535`), e.g. `{"alias":"dev","remote_port":1111}`.
   - Defaults: `local_bind:"127.0.0.1"` (only `127.0.0.1` and `::1` allowed), `local_port:0` (OS chooses a free port), `remote_host:"127.0.0.1"` (trimmed, ≤ 255 bytes, no internal whitespace/control chars).
   - Follows normal pinned host keys, jump chain, and `require_call_approval` review (`ssh -L ...`).
   - Returns `tunnel_id`, `local_address`, `remote_address`, `url_hint` (convenience HTTP URL; use the protocol's own client for non-HTTP services), and `verified_host_keys`.
2. **Inspect**: call `tunnel_list` (optional `alias` filter) to check `state.status` (`running`|`stopped`|`failed`), active/total stream counts, and tx/rx bytes. If the remote target refuses one connection, only that stream closes and the tunnel stays running.
3. **Stop**: call `tunnel_stop` with `tunnel_id` (or omit to stop all tunnels in this MCP server).

## Lifecycle & limits

- Capacity: up to 16 active tunnels per MCP server and 64 simultaneous TCP streams per tunnel.
- Per-call hops use a per-tunnel keepalive SSH transport released on shutdown; retained hops share their pooled keepalive session. A dropped SSH transport ends the tunnel (`TUNNEL_DISCONNECTED`) and releases the local listener.
- **Shutdown triggers**: `tunnel_stop`, `disconnect` (stops tunnels targeting or jumping through the given alias, or all tunnels when alias is omitted; note `disconnect`'s `disconnected` count counts retained SSH and device Telnet sessions), SSH transport drop, or MCP server exit.
- GUI-started tunnels belong to the GUI process and are separate from MCP server tunnels.
- For recovery actions, see [errors.md#port-forwarding](errors.md#port-forwarding).
