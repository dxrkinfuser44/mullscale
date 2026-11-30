# burrow-service: lifecycle, IPC/ACL, supervision, fail-closed

## Lifecycle

| | Linux | Windows |
|---|---|---|
| Host | systemd unit, `Type=notify` (`notify.rs`) | SCM service `burrow-service`, display name "Burrow Service", LocalSystem, auto-start (`winsvc.rs`) |
| Install | packaging | `burrow-service install [OPTIONS]` (options validated, stored as launch args after `service-run`); `burrow-service uninstall` stops then deletes |
| Entry | `runtime::run` | SCM launches `burrow-service service-run [OPTIONS]` → `winsvc::run` → `runtime_windows::run`; `burrow-service run [OPTIONS]` runs the same body in an elevated console until Ctrl+C |
| Backend | owned | `--backend owned` (default when the `BurrowVpnd` service is installed, or its state is unreadable) or `--backend harness` (installed apps, no guarantee; see [`harness-detect.md`](harness-detect.md)) |
| Stop | SIGTERM/SIGINT | `Stop`/`Shutdown`/`Preshutdown` → `StopPending` → body shutdown → `Stopped` |

Start-up order (both): driver boots first (tailscaled stopped, VPN daemon held blocked), then the API endpoint is created with its ACL, then readiness is reported.

**Windows owned backend** ([`side-by-side.md`](side-by-side.md) §4, `runtime_windows::run_owned`): the API pipe is created first (first-instance only, so a second service fails before touching a daemon) but served only after the driver has booted. Then: `adopt_or_start("BurrowVpnd")` (retried with backoff; the driver stays `Blocked(MullvadDaemonUnavailable)` meanwhile); `GrpcMullvad::for_service` on `\\.\pipe\burrow-vpnd`, which on every connection requires a privileged pipe owner, the pipe's server PID to equal the SCM PID of `BurrowVpnd`, and that process to run as LocalSystem; the shared `Driver` with `WindowsTailscaledSupervisor`, `WindowsVerifier` and the arbiter (`coexist.rs`). State lives in `%ProgramData%\Burrow` with a protected DACL (SYSTEM, Administrators). Not yet built: SSID/uplink observation, the device lease of [`dual-boot-device.md`](dual-boot-device.md) §9, split-tunnel enforcement.

## IPC and ACL

Three layers on both platforms; the third is shared (`server/acl.rs::authorize`, `RpcClass::{Read, Mutate}`).

| Layer | Linux (`server/listener.rs`) | Windows (`server/pipe.rs`) |
|---|---|---|
| Object | socket `root:burrow` 0660 (0666 with `--allow-public-read`), umask 077 | pipe `\\.\pipe\burrow-service`, protected DACL: deny `NU`; `SY`,`BA` full; `IU` read/write only with `--allow-public-read`. First instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE` (squatting fails start-up); `PIPE_REJECT_REMOTE_CLIENTS` |
| Connection | `SO_PEERCRED` uid/gid + `/proc` groups → role | `GetNamedPipeClientProcessId` → process token: LocalSystem or *enabled* Administrators (elevated) → Operator; otherwise ReadOnly with public-read, else dropped |
| RPC | `authorize(req, class)` | same |

There is no Windows operator group yet: an unelevated user is never an operator. The CLI connects to the pipe by default on Windows (`--socket` / `BURROW_SOCKET` override).

The only `unsafe` code is in `crates/burrow-winsys` (pipe DACL creation, client identity, SCM dispatcher macro; for the owned backend: pipe server PID and process user, private directory DACL, job object, read-only WFP filter enumeration, `GetIfTable2`). It declares `unsafe_code = "deny"` with a module-level allow and `// SAFETY:` on every block; `burrow-service` keeps `forbid(unsafe_code)`.

## Supervision

* Linux: tailscaled is spawned with dedicated socket/state/TUN; never auto-restarted (orchestrator decides); the patched VPN daemon is optionally spawned (`--mullvad-bin`) and restarted with backoff.
* Windows (owned): the patched VPN daemon is the SCM service `BurrowVpnd` (the name patch 0001 registers), adopted if running, else started (`runtime_windows::adopt_or_start`); it is never stopped, also not at shutdown. Burrow's tailscaled (`burrow-tailnetd`) is **not** an SCM service: `tailscale/supervisor_windows.rs` spawns Burrow's bundled `tailscaled.exe` (`--tailscaled`, default next to `burrow-service.exe`; a path inside the installed Tailscale's directory is refused) as a child process in a kill-on-close job object, with the flags and environment of side-by-side.md §2.2 (userspace flavour while an installed `Tailscale` service exists, else `--tun=BurrowTailnet`). Readiness = LocalAPI status answers on its pipe; then `CorpDNS=false`. Stop = terminate + wait. Never auto-restarted; restarts after a crash are delayed by the same backoff as on Linux.
* Windows (owned) arbiter: `coexist.rs` reads the installed Mullvad app (SCM state of `MullvadVPN`; version, tunnel state and settings over `\\.\pipe\Mullvad VPN` with the same pipe-server identity check against the `MullvadVPN` service) before every tunnel connect and every 2 s while a connection is wanted. If it is connected, connecting, in an error state, blocking (lockdown on), of an unverified version or unreadable, Burrow enters `Blocked(ExternalVpnActive)`: tailscaled stopped, own block kept, no timer retry; the pipeline re-runs when the arbiter reports it clear. Burrow never calls a mutating RPC on the installed app.

## Fail-closed sequence

1. On boot, before the API exists: stop tailscaled, keep the VPN daemon blocking.
2. Mode change / tunnel loss / verify failure: stop tailscaled → keep VPN daemon blocking → re-apply → verify → only then start tailscaled.
3. Shutdown (SIGTERM or SCM stop): driver asserts lockdown on the VPN daemon, stops tailscaled, waits (≤30 s), then exits. The VPN daemon is never told to unblock; its firewall persists across our exit.
4. Network observation (SSID, default-route uplinks) only selects a profile through `ProfileSet::resolve`; it can never disable lockdown on its own, and unknown input resolves to Mode A / strongest.
