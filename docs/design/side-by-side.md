# Side-by-side: Burrow's own tunnel next to installed Mullvad and Tailscale (Windows)

Status: design, 2026-11-30. Normative for the Windows owned backend. Supersedes the
"drop-in coexistence is impossible; switchover must be exclusive" conclusion of
[`integration-research.md`](integration-research.md) §6.1 for Windows: coexistence is
possible once the fork stops sharing global resources with the stock app (patch 0012)
and Burrow's tailscaled runs in userspace mode while stock Tailscale is installed.
Linux is out of scope for this document.

## 1. Goal and rules

Burrow runs its **own** VPN daemon (`burrow-vpnd`, the patched fork) and its **own**
tailscaled (`burrow-tailnetd`), supervised automatically by `burrow-service`, and keeps
the installed Mullvad VPN and Tailscale apps exactly as they were.

Hard rules ("do not disturb"):

1. Burrow never stops, disables, reconfigures, uninstalls or upgrades the installed apps,
   never writes their settings, state, registry keys, drivers or firewall objects, and
   never changes their prefs. Read-only status queries are allowed.
2. Burrow never deletes or re-points a driver service it did not install.
3. Burrow never removes another program's WFP filters, NRPT rules, firewall rules or adapters.
4. When the two cannot run together, Burrow **refuses or blocks itself** and says why.
   It never resolves a conflict by acting on the installed app.

## 2. Shared resources and how each is separated

### 2.1 VPN daemon (patch 0001 + new patch 0012)

| Resource | Stock | burrow-vpnd | Change |
|---|---|---|---|
| SCM service | `MullvadVPN` | `BurrowVpnd` | 0001 |
| Management pipe | `\\.\pipe\Mullvad VPN` | `\\.\pipe\burrow-vpnd` (privileged DACL, 0002) | 0001/0002 |
| Settings / cache / logs | `…\Mullvad VPN` | `…\Burrow VPN Daemon` | 0001 |
| WFP provider, persistent provider, sublayers, boot-time and persistent filter keys | `mullvadguids.cpp` | **new GUIDs for every entry** | **0012** |
| wireguard-nt adapter name, pool/tunnel type, requested adapter GUID | `"Mullvad"`, `514a3988-…` | `"Burrow"`, new GUID | **0012** |
| Userspace tun adapter name (`talpid-tunnel` Windows tun provider) | `"Mullvad"` | `"Burrow"` | **0012** |
| Split-tunnel kernel driver `mullvad-split-tunnel` | owned by stock | **not used while another install owns it** | **0012**: if the driver service exists and its binary is not under burrow-vpnd's resource dir, split tunnelling is reported unavailable and the service is neither re-pointed nor started. Today upstream calls `change_config` on it, which would re-point the stock app's driver at Burrow's copy. |
| wireguard-nt kernel driver | shared | shared | none: designed for several apps (separate pools) |

Packaging rule: Burrow's installer and uninstaller must never run the fork's
`mullvad-setup driver remove …` subcommands (`split-tunnel`, `wg-nt`, `wg-nt-abandoned`,
`wintun`, `wintun-abandoned-device`). They delete drivers and adapters that the stock app
also uses. `reset-firewall` is safe after 0012 (it only touches the fork's GUIDs).

With 0012, two daemons never delete each other's objects. They can still both block:
each daemon's block-all sublayer vetoes the other's traffic (any WFP block wins across
sublayers). That is the remaining runtime conflict, handled by the arbiter (§3).

### 2.2 tailscaled

Read from `tailscale.com@v1.104.5`:

* `cmd/tailscaled/tailscaled.go` always runs `dns.CleanUp` and `router.CleanUp` at start.
* On Windows, DNS clean-up deletes the NRPT rules listed in the **global** registry value
  `HKLM\SOFTWARE\Tailscale IPN\NRPTRuleIDs` (`net/dns/nrpt_windows.go`), so a second
  kernel-mode instance would delete the installed app's MagicDNS rules.
* The Windows router deletes and re-adds firewall rules **by name** (`Tailscale-In`,
  `wgengine/router/osrouter/router_windows.go`), and the `/firewall` subprocess uses the
  `wf` package's fixed WFP provider/sublayer keys.
* Under SCM, `tailscaled.exe` runs `svc.Run("Tailscale", …)` with its built-in service
  behaviour, so it cannot simply be registered a second time under another name.
* With `--tun=userspace-networking` the DNS clean-up fails its interface-GUID check
  (`manager_windows.go` `checkInterfaces`) and does nothing; there is no Windows router
  clean-up hook; no adapter, route, NRPT or firewall object is created.

Therefore:

| Installed Tailscale present? | burrow-tailnetd flavour |
|---|---|
| yes (service exists, running or not) | **userspace**: `--tun=userspace-networking`, SOCKS5 `127.0.0.1:1055`, HTTP proxy `127.0.0.1:1056` |
| no | **kernel**: `--tun=BurrowTailnet` (Wintun) |

Common flags and environment for both flavours (child process of `burrow-service`, never
an SCM service):

```
tailscaled.exe --socket=\\.\pipe\ProtectedPrefix\Administrators\Burrow\tailnetd
               --statedir=%ProgramData%\Burrow\tailnetd --port=41642 --tun=<…>
env TS_LOGS_DIR=%ProgramData%\Burrow\tailnetd\logs
    TS_BIND_TO_INTERFACE_BY_ROUTE=1
```

* The socket is under `ProtectedPrefix\Administrators`, which 1.104.5 requires in its
  default `--windows-mode` and which prevents pipe squatting.
* `TS_LOGS_DIR` keeps its log config (and log ID) out of `%ProgramData%\Tailscale`.
* `TS_BIND_TO_INTERFACE_BY_ROUTE=1` makes tailscaled bind each socket to the interface of
  the best route to that destination instead of the interface with the `0.0.0.0/0` route.
  With the Mullvad tunnel up that is the tunnel, so the underlay stays inside it (Mode A).
  Without it tailscaled may bind to the physical NIC, where burrow-vpnd's firewall drops
  it: no leak, but no mesh.
* Known small side effect: on exit, tailscaled calls `osshare.SetFileSharingEnabled(false)`,
  which removes the "Send with Tailscale" Explorer entry; the installed app re-adds it at
  its next netmap. Documented, not worked around.

Userspace flavour limits: apps reach the tailnet only through the SOCKS5/HTTP proxy;
inbound tailnet connections are forwarded to `127.0.0.1`; Mode C (advertise exit node)
works through netstack; Mode D affects only proxied traffic and is reported as
"proxy only". MagicDNS is off (`CorpDNS=false`) in both flavours.

## 3. Runtime arbiter

Only one kill switch can be active. `burrow-service` probes the installed apps read-only
(SCM state; for Mullvad, `GetTunnelState`/`GetSettings` over its pipe after the existing
server-identity check) and decides:

| Installed Mullvad | Burrow may connect? | While Burrow is active |
|---|---|---|
| not installed / service stopped | yes | — |
| running, disconnected, lockdown **off** | yes | if it starts connecting or turns lockdown on: Burrow enters `Blocked(ExternalVpnActive)`, stops burrow-tailnetd, keeps its own block |
| running, connecting / connected / error state | **no**: `ExternalVpnActive` | — |
| running, disconnected, lockdown **on** | **no**: `ExternalVpnActive` (its block-all would drop Burrow's relay traffic) | — |
| unknown version / pipe identity check fails | treated as active: **no** | — |

Blocked is fail-closed: both firewalls may then be blocking at once; that is intended.
The notice tells the user to disconnect (or turn lockdown off in) the installed app; Burrow
never does it for them. When the installed app returns to "disconnected, lockdown off",
the arbiter feeds a retry and the normal pipeline re-runs.

Installed Tailscale needs no arbitration: the userspace flavour shares nothing with it.
While burrow-vpnd is connected, the installed Tailscale's underlay is subject to Burrow's
firewall like any other app: it works only if routed into the tunnel, exactly as with
the stock Mullvad app. (A later option, not built: mesh permits for the installed
Tailscale adapter so it keeps working inside the tunnel.)

## 4. Automatic control

`burrow-service` (SYSTEM) on Windows gains an **owned** backend next to the harness:

```
burrow-service run --backend owned     (installed service; default when BurrowVpnd is installed)
burrow-service run --backend harness   (today's behaviour: drive the installed apps)
```

Owned backend:

1. `adopt_or_start("BurrowVpnd")`, connect to `\\.\pipe\burrow-vpnd` with the server-PID ==
   service-PID identity check.
2. Run the existing `Driver` + orchestrator (fail-closed pipeline, `modes.md`) with:
   * `MullvadControl` = `GrpcMullvad` on the fork pipe;
   * `TailscaledControl` = a Windows child-process supervisor for burrow-tailnetd
     (start only after `PolicyVerified`, kill on any failure, restart limits as on Linux);
   * `LiveVerifier` = Windows verifier: `GetMeshIntegrationStatus` from the fork plus a
     read-only WFP enumeration that the fork's provider and block-all filters exist
     (`burrow-winsys`, the only crate with `unsafe`), and the tunnel interface present;
   * the arbiter of §3 as an additional pre-connect check and a watch task.
3. Before each `ConnectMullvad`, take the device lease if this install shares a device
   ([`dual-boot-device.md`](dual-boot-device.md) §9).

Modes on Windows owned: A (both flavours), C (both; userspace via netstack), D (kernel
flavour; "proxy only" in userspace), B refused until the fork excludes tailscaled's
underlay by app identity without the split-tunnel driver.

## 5. Not verified

* Nothing here has run on a machine: the patched daemon needs `winfw.dll` (MSBuild C++) and
  Mullvad's signed driver binaries, which this host cannot build.
* Lab tests needed (VM, not the owner's PC: running either tunnel can cut remote access):
  both daemons installed and idle; stock connected then Burrow connect (refused); Burrow
  connected then stock connect (Burrow blocks, nothing leaks); stock Tailscale MagicDNS and
  `Tailscale-In` rules unchanged after burrow-tailnetd start/stop; underlay capture on the
  physical NIC shows only WireGuard to the relay.
