# burrow-service: lifecycle, IPC/ACL, supervision, fail-closed

## Lifecycle

| | Linux | Windows |
|---|---|---|
| Host | systemd unit, `Type=notify` (`notify.rs`) | SCM service `burrow-service`, display name "Burrow Service", LocalSystem, auto-start (`winsvc.rs`) |
| Install | packaging | `burrow-service install [OPTIONS]` (options validated, stored as launch args after `service-run`); `burrow-service uninstall` stops then deletes |
| Entry | `runtime::run` | SCM launches `burrow-service service-run [OPTIONS]` → `winsvc::run` → `runtime_windows::run` |
| Stop | SIGTERM/SIGINT | `Stop`/`Shutdown`/`Preshutdown` → `StopPending` → body shutdown → `Stopped` |

Start-up order (both): driver boots first (tailscaled stopped, VPN daemon held blocked), then the API endpoint is created with its ACL, then readiness is reported.

**Windows status:** `runtime_windows::run` currently refuses to start (exit code 1, no daemon touched) because the VPN-daemon pipe client, Windows LocalAPI client, LUID/SSID observation and the WFP verifier are not wired yet. SCM handling, the pipe listener and daemon adopt/start are implemented as building blocks.

## IPC and ACL

Three layers on both platforms; the third is shared (`server/acl.rs::authorize`, `RpcClass::{Read, Mutate}`).

| Layer | Linux (`server/listener.rs`) | Windows (`server/pipe.rs`) |
|---|---|---|
| Object | socket `root:burrow` 0660 (0666 with `--allow-public-read`), umask 077 | pipe `\\.\pipe\burrow-service`, protected DACL: deny `NU`; `SY`,`BA` full; `IU` read/write only with `--allow-public-read`. First instance uses `FILE_FLAG_FIRST_PIPE_INSTANCE` (squatting fails start-up); `PIPE_REJECT_REMOTE_CLIENTS` |
| Connection | `SO_PEERCRED` uid/gid + `/proc` groups → role | `GetNamedPipeClientProcessId` → process token: LocalSystem or *enabled* Administrators (elevated) → Operator; otherwise ReadOnly with public-read, else dropped |
| RPC | `authorize(req, class)` | same |

There is no Windows operator group yet: an unelevated user is never an operator. The CLI connects to the pipe by default on Windows (`--socket` / `BURROW_SOCKET` override).

The only `unsafe` code is in `crates/burrow-winsys` (pipe DACL creation, client identity, SCM dispatcher macro). It declares `unsafe_code = "deny"` with a module-level allow and `// SAFETY:` on every block; `burrow-service` keeps `forbid(unsafe_code)`.

## Supervision

* Linux: tailscaled is spawned with dedicated socket/state/TUN; never auto-restarted (orchestrator decides); the patched VPN daemon is optionally spawned (`--mullvad-bin`) and restarted with backoff.
* Windows: both daemons are SCM services, adopted if running, else started (`runtime_windows::adopt_or_start`); names default to `burrow-vpnd` and `burrow-tailnetd` (no upstream branding in our names). tailscaled is stopped via `stop_service`; the VPN daemon is never stopped to change protection.

## Fail-closed sequence

1. On boot, before the API exists: stop tailscaled, keep the VPN daemon blocking.
2. Mode change / tunnel loss / verify failure: stop tailscaled → keep VPN daemon blocking → re-apply → verify → only then start tailscaled.
3. Shutdown (SIGTERM or SCM stop): driver asserts lockdown on the VPN daemon, stops tailscaled, waits (≤30 s), then exits. The VPN daemon is never told to unblock; its firewall persists across our exit.
4. Network observation (SSID, default-route uplinks) only selects a profile through `ProfileSet::resolve`; it can never disable lockdown on its own, and unknown input resolves to Mode A / strongest.
