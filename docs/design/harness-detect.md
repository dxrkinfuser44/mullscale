# Harness detection (P0)

`burrow-service detect [--json]` reports which stock Mullvad VPN and Tailscale
installs are present and what harness mode could do with them. It is
reporting only (see `integration-research.md`, section 1 and 3.2).

## What it does and does not do

- Read-only. It never connects to either daemon's IPC endpoint, sends no
  command, opens no settings, device or state file, and changes nothing.
- Probes: service metadata (Windows: `Win32_Service` via PowerShell; Linux:
  `systemctl show`), existence of the endpoint (Windows: the pipe namespace
  is listed, never opened; Linux: `lstat` of the socket path), version
  (Windows: `ProductVersion` of the daemon exe; Linux: `dpkg-query` or
  `rpm`). Versions are filtered to a short printable charset.
- Endpoint servers are not verified. "present" only means the name exists;
  server identity checks come with the `winsys` helpers (WP6) in later phases.
- Output holds no account, key, peer or tailnet data.

## Capability matrix

| Row | Windows | Linux |
|---|---|---|
| VPN only | available on a supported Mullvad version | same |
| Mode A | refused | experimental |
| Mode B | refused | refused (direct Tailscale underlay is not implemented) |
| Mode C | refused | experimental (shielded underlay only; direct underlay is refused) |
| Mode D | refused | refused (atomic exit-node/mode transition is not implemented) |

Experimental modes are not release-ready and have not passed physical-interface
leak tests. The status command reports their availability; it does not certify
that a device is protected.

Downgrades, always toward the weaker row:

- Mullvad missing: everything `unavailable`. Tailscale missing: Linux mesh
  modes `unavailable`.
- Mullvad version unknown or not on `SUPPORTED_MULLVAD_VERSIONS` (exact
  string match): `read-only` for VPN only and the Linux mesh modes. Windows
  modes stay `refused`.
- Tailscale version unknown or not on `SUPPORTED_TAILSCALE_VERSIONS` (numeric
  core): Linux mesh modes `read-only`.

The matrix describes what the harness could do once built (P3 onward); it
does not mean those controls exist today.

## Supported versions

Constants in `crates/burrow-service/src/detect.rs`, deliberately short:
Mullvad `2026.5`, Tailscale `1.104.5`. Mullvad renumbers protobuf fields in
place between releases, so extending the list needs a per-release API check.

## Harness control (Windows)

`burrow-service harness` runs as the current, unelevated user and serves
`burrow.v1` on `\\.\pipe\burrow-harness-<user SID>`. The `burrow` command and
the app find it automatically when the installed service's pipe does not exist.
The installed Windows service (`burrow-service install`) serves the same thing
on `\\.\pipe\burrow-service`; changes there need an elevated client.

| Works | Refused |
|---|---|
| status, relay list, location | routing modes, mesh-inside-VPN |
| connect, disconnect, reconnect | split tunnelling, network profiles |
| lockdown, LAN access | leak check, diagnostics, path inspection |
| mesh status, peers, on/off, exit node | signing in or out, device sharing |

* Nothing is enforced or verified: state is always `UNMANAGED`.
* Changes to the VPN app need a checked version (`2026.5`, `2026.6`); other
  versions are status only.
* Both app pipes must be served by a privileged process before anything is
  sent. The per-user pipe must be owned by the connecting user, and the
  foreground host refuses to run elevated.
* Nothing is polled while no client is connected.
* The installed service runs this harness only with `--backend harness`, or by
  default when Burrow's own VPN daemon service (`BurrowVpnd`) is not
  installed. Otherwise it runs the **owned** backend
  ([`side-by-side.md`](side-by-side.md) §4, [`service.md`](service.md)):
  Burrow's own VPN daemon and its own tailscaled (a child process, userspace
  networking while the installed Tailscale exists) behind the fail-closed
  pipeline, next to the installed apps. There the installed Mullvad app is only
  read (never changed); while it is connected or blocking, Burrow stays
  `Blocked(ExternalVpnActive)`.
* Linux has no harness host yet.
