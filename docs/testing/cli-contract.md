# Burrow CLI & Test-Harness Contract (`burrow` / `burrow-service`)

This document defines the CLI interface that `crates/burrow-cli` (`burrow`) and `crates/burrow-service` (`burrow-service`) must expose so the Linux network-namespace leak-test harness (`tests/linux/`) and CI can drive Burrow deterministically without modifying host state.

## 1. Global Options & Environment Variables

All `burrow` subcommands accept these global options (or their environment variable equivalents):

| Flag | Env Var | Default (Linux) | Purpose |
| --- | --- | --- | --- |
| `--socket <PATH>` | `BURROW_SOCKET` | `/run/burrow/burrow.sock` | Path to `burrow-service` local IPC Unix socket |
| `--json` | `BURROW_OUTPUT_JSON` | `false` | Emit machine-readable JSON on stdout |
| `--timeout <SECS>` | `BURROW_TIMEOUT_SECS` | `15` | IPC/operation timeout in seconds |

The client verifies the server before sending anything: the socket peer must be uid 0 (Windows: the pipe owner must be SYSTEM or Administrators). A failing server gives exit code `3`. In **debug builds only**, `BURROW_TEST_ALLOW_UNVERIFIED_SERVER=1` skips this so tests can use an unprivileged fake service; release builds ignore the variable, so a harness driving release binaries must run `burrow-service` as root.

### `burrow-service` Isolation Flags (Test Harness)

When launched inside a test network namespace (`ip netns exec <ns> burrow-service ...`), `burrow-service` must honor isolated paths so it never touches host `/run`, `/var/lib`, or `/etc`:

| Flag | Env Var | Purpose |
| --- | --- | --- |
| `--socket <PATH>` | `BURROW_SOCKET` | Listen socket path inside test run dir |
| `--state-dir <PATH>` | `BURROW_STATE_DIR` | Persistent/ephemeral state dir (keys, profiles, tailscaled state) |
| `--run-dir <PATH>` | `BURROW_RUN_DIR` | Runtime dir for PID/socket files |
| `--mullvad-bin <PATH>` | `BURROW_MULLVAD_BIN` | Path to patched `mullvad-daemon` binary |
| `--tailscaled-bin <PATH>` | `BURROW_TAILSCALED_BIN` | Path to `tailscaled` binary |

---

## 2. Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | General / unexpected error |
| `2` | Invalid CLI arguments or validation failure (e.g. unknown mode, malformed CIDR) |
| `3` | `burrow-service` unreachable or IPC authentication/connection failed |
| `4` | Policy enforcement / fail-closed error (lockdown active, tailscaled stopped) |
| `5` | Operation timed out |

---

## 3. Commands

### `burrow status [--json]`

Returns the combined state of `burrow-service`, Mullvad tunnel/lockdown, and Tailscale.

**Required `--json` fields:**

```json
{
  "state": "connected",
  "mode": "A",
  "lockdown": true,
  "fail_closed": false,
  "mullvad": {
    "state": "connected",
    "endpoint": "198.51.100.10:51820",
    "interface": "wg0-mullvad",
    "fwmark": "0x6d6f6c65"
  },
  "tailnet": {
    "state": "running",
    "interface": "tailscale0",
    "tailnet_ip": "100.64.0.1",
    "fwmark": "0x80000"
  }
}
```

- `state`: one of `"disconnected"`, `"connecting"`, `"connected"`, `"blocked"`, `"error"`.
- `mode`: `"A"` | `"B"` | `"C"` | `"D"`.
- `lockdown`: boolean (`true` when Mullvad kill switch / nftables lockdown is enforced).
- `fail_closed`: boolean (`true` when policy/daemon failure triggered fail-closed block state).

### `burrow mode get [--json]`

Prints the active mode (`A`, `B`, `C`, or `D`), or `{"mode": "A"}` with `--json`.

### `burrow mode set <A|B|C|D> [--json]`

Transitions the orchestrator to the requested routing mode.

- P1 requires `A` (Shielded mesh: Tailscale underlay + internet forced through Mullvad) and `B` (Split mesh: Mullvad + Tailscale coexistence with explicit tailnet/underlay permits).
- Unsupported modes must exit `2` with a clear error message.
- Transitioning `B -> A` must apply and verify Mode A firewall/routing policy *before* reporting success; if verification fails, it must fail closed (exit `4`, keep lockdown active, stop `tailscaled`).

### `burrow connect [--relay <IP:PORT>] [--location <CODE>] [--wait] [--json]`

Connects the Mullvad tunnel with mesh integration enabled for the current mode.

- `--relay <IP:PORT>`: pin a specific WireGuard relay endpoint (used by the netns harness to target the fake relay `198.51.100.10:51820`).
- `--wait`: block until `state` reaches `"connected"` or fail-closed `"blocked"` (returns `0` on connected, `4` on fail-closed, `5` on timeout).

### `burrow disconnect [--wait] [--json]`

Disconnects the Mullvad tunnel and tears down Burrow-managed mesh rules cleanly (unless lockdown/always-require-VPN is explicitly configured).

### `burrow tailnet up [--login-server <URL>] [--auth-key-file <PATH|->] [--auth-key <KEY>] [--wait] [--json]`

Starts/brings up `tailscaled` under `burrow-service` supervision.

- In Mode A, `burrow-service` **must** verify Mullvad firewall/mesh policy is active *before* starting `tailscaled` (see `docs/security/threat-model.md`). If Mullvad is not connected/locked down, `burrow tailnet up` must refuse with exit code `4`.
- `--login-server <URL>`: optional custom/mock coordination server URL for isolated tests.
- `--auth-key-file <PATH|->`: read the key from a file or from stdin (one line, at most 4 KiB). Conflicts with `--auth-key`, which works but warns on stderr because argv is world-readable.
- `--wait`: wait until `tailnet.state == "running"` and `tailnet_ip` is assigned.

### `burrow tailnet down [--json]`

Stops `tailscaled` cleanly.

### `burrow tailnet status [--json]`

Returns the `tailnet` sub-object (same schema as `status --json`).

### `burrow lockdown <on|off|status> [--json]`

Controls or queries Mullvad kill-switch / lockdown enforcement.

- In Mode A, `burrow lockdown off` must be rejected with exit code `2` or `4` (lockdown is mandatory in Mode A).

### `burrow nft-check [--json]` / `burrow route-check [--json]` (Optional Diagnostics)

If implemented, reports Burrow's active `nftables` table/chain names and `fwmark` / routing table IDs for diagnostics. The test harness also inspects `ip netns exec <ns> nft list ruleset` and `ip rule show` directly.
