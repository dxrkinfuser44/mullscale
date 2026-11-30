# Integration research: drop-in (Owned) vs harness (External) backends

Status: research / proposal (2026-11-29). Not normative. Companion to [`architecture.md`](architecture.md), [`modes.md`](modes.md), [`service.md`](service.md), [`split-tunnel.md`](split-tunnel.md).

Goal: Burrow should work both as

1. **Owned / drop-in**: Burrow installs and runs its own patched VPN daemon (`burrow-vpnd`, fork = `third_party/mullvadvpn-app` @ `2026.6` + `patches/mullvad/0001..0008`) and its own tailscaled, replacing the stock apps; and
2. **External / harness**: Burrow drives an *existing* stock Mullvad VPN and stock Tailscale install without replacing them.

Source references use `third_party/mullvadvpn-app/<path>` read at tag `2026.6` (`git show 2026.6:<path>`) unless they say otherwise. Tailscale references are to `github.com/tailscale/tailscale` `main` as of 2026-11. Machine observations come from read-only service/registry metadata on the development box. No settings, keys or account data were read.

---

## 0. Key findings (TL;DR)

1. **Detection is straightforward and secret-free** (§1): SCM services `MullvadVPN` / `Tailscale`, systemd units `mullvad-daemon` / `tailscaled`, uninstall keys, and IPC endpoints `\\.\pipe\Mullvad VPN`, `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled`, `/var/run/mullvad-vpn`, `/var/run/tailscale/tailscaled.sock`. Dev box: Mullvad **2026.5** and Tailscale **1.104.5**, both running as LocalSystem and set to auto-start.
2. **Stock Mullvad blocks tailnet traffic by design.** Its firewall permits only the tunnel interface, plus the fixed LAN ranges when *allow LAN* is on. `100.64.0.0/10` is **not** a LAN range (`talpid-types/src/net/allowed_nets.rs`). Mullvad's own in-tunnel DNS also uses `100.64.0.x` addresses (`mullvad-daemon/src/dns.rs`), which overlap the tailnet CGNAT range.
3. **On Windows, harness mode cannot provide any mesh mode (A–D) fail-closed.** WFP arbitration lets Mullvad's max-weight sublayer veto third-party permits. The only stock lever is the app-path split-tunnel driver. Excluding `tailscaled.exe` pushes its underlay out of the tunnel, which leaks the ISP address. It also does not permit other apps' tailnet traffic on the Tailscale adapter. **The Windows harness must refuse A, B, C and D.** It can offer only "VPN-only, mesh stopped" plus status views.
4. **On Linux, harness mode can approximate A and D (and possibly B)** with a Burrow-owned nftables overlay that uses Mullvad's documented split-tunnel marks (`ct mark 0xf41`, `meta mark 0x6d6f6c65`). However:
   - the overlay lives outside the daemon's state machine;
   - routing-rule priorities are unpinned in stock, so stock Mullvad's rules can land before or after tailscaled's depending on start order (the reason for patch 0004);
   - any other local user can change Mullvad's settings.

   It is "Burrow-verified", not "daemon-enforced". It should ship behind an explicit *experimental, weaker guarantees* gate, and Mode C should be refused until lab-verified.
5. **The stock Mullvad management endpoint is open to every local user**: Windows DACL `Everyone: GENERIC_READ|GENERIC_WRITE` (`tipsy` `allow_everyone_create`), Unix mode `0o766` (`mullvad-management-interface/src/lib.rs::create_endpoint`). Patch 0002 is what closes this. In harness mode Burrow is therefore never the exclusive controller. It must watch `EventsListen` and treat external setting changes (lockdown off, split-tunnel edits, disconnect) as tamper events. Burrow does not *add* an escalation path, provided its own `burrow.v1` ACLs stay as they are. The real new risk is **pipe squatting on Windows** (an impostor `\\.\pipe\Mullvad VPN` while the daemon is down), so Burrow must verify the pipe *server* identity.
6. **The stock gRPC API is not wire-stable across releases.** Over the last ~2 years Mullvad renamed RPCs (`SetBlockWhenDisconnected` → `SetLockdownMode`, 2025.13), removed RPCs (OpenVPN/bridge RPCs, 2025.14; `SplitTunnelIsEnabled` → `SplitTunnelIsSupported`, 2026.1), and **renumbered message fields and enum values in place** (2025.13 `FeatureIndicator`, 2025.14 `TunnelEndpoint`, `ErrorState.Cause`, `ObfuscationType`). A client built for one release can silently send wrong values to another. The harness must gate on the **exact** version string from `GetCurrentVersion`, using per-release proto snapshots, and fall back to refusing (or at most read-only) on unknown versions.
7. **Tailscale LocalAPI**: Windows pipe SDDL `D:P(A;;GWGR;;;BU)(A;;GWGR;;;SY)`. LocalSystem is always admitted and bypasses the one-user-at-a-time lock. Every admitted identity gets read+write. Linux socket `0666`; writes need root or the operator user. Paths are `/localapi/v0/…` with no stability promise, but the `client/local` methods Burrow mirrors (`Status`, `GetPrefs`, `EditPrefs`, `Start`, `StartLoginInteractive`) are marked stable.
8. **Drop-in coexistence is impossible; switchover must be exclusive.** The fork keeps upstream's WFP provider/sublayer GUIDs (`windows/winfw/src/winfw/mullvadguids.cpp`, untouched by patch 0001). It also keeps the wireguard-nt adapter/pool name `"Mullvad"` (`talpid-wireguard/src/wireguard_nt/mod.rs:45`), the same split-tunnel driver, and the Linux `TUNNEL_FWMARK`/`TUNNEL_TABLE_ID = 0x6d6f6c65`. The stock service must be stopped *and disabled* before `burrow-vpnd` starts.
9. **Identity import is feasible but has traps.** Uninstalling the stock Mullvad app runs `mullvad-setup remove-device` (Windows full uninstall: `dist-assets/windows/installer.nsh:1197-1199`; Linux: `dist-assets/linux/before-remove.sh`). That **revokes the very device** whose `device.json` Burrow copied. Copying Tailscale state keeps the node only if the state is not TPM-sealed (`tpmseal:` / `EncryptState`), and never with two daemons on one node key at the same time.
10. **Fixed:** patch 0001 names the Windows service `BurrowVpnd` (`mullvad-daemon/src/lib.rs` `SERVICE_NAME`); `runtime_windows::DEFAULT_VPND_SERVICE` is `BurrowVpnd`, checked against the patch by the `vpnd_service_name_matches_the_daemon_patch` test. (`burrow-vpnd` remains the name of its management pipe.) tailscaled is no longer an SCM service on Windows (see [`side-by-side.md`](side-by-side.md) §2.2).

---

## 1. Detection

All probes are read-only and secret-free: service metadata, file *names* and existence, version resources, and uninstall keys. Burrow must never open the settings, device or state files during detection.

### 1.1 Windows

| Item | Mullvad VPN (stock) | Tailscale (stock) | Source |
|---|---|---|---|
| Service name / display | `MullvadVPN` / "Mullvad VPN Service" | `Tailscale` / "Tailscale" | `mullvad-daemon/src/lib.rs` (`SERVICE_NAME`, upstream value before patch 0001); Tailscale KB 1278 (`net stop Tailscale`) |
| Service binary | `C:\Program Files\Mullvad VPN\resources\mullvad-daemon.exe --run-as-service -vv` | `C:\Program Files\Tailscale\tailscaled.exe` | dev box `Win32_Service.PathName` |
| Account / start | LocalSystem, Auto | LocalSystem, Auto | dev box |
| Version | `ProductVersion` of `mullvad-daemon.exe` (e.g. `2026.5`; `FileVersion` is `0.0.0`, so do not use it); or RPC `GetCurrentVersion` | `ProductVersion` of `tailscaled.exe` (e.g. `1.104.5-t…-g…`); or `Tailscale-Version` LocalAPI response header | dev box; `ipn/localapi/localapi.go` |
| Uninstall key | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\2A356FD4-03B7-4F45-99B4-737BE580DC82` (no braces; `DisplayName "Mullvad VPN <ver>"`, `DisplayVersion`) | MSI product-code key `{…}`, which changes per version. Match on `DisplayName == "Tailscale"` and do not hard-code the GUID | `desktop/packages/mullvad-vpn/tasks/distribution.js:118` (`guid`); dev box |
| IPC | `\\.\pipe\Mullvad VPN` (override `MULLVAD_RPC_SOCKET_PATH`) | `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled` | `mullvad-paths/src/rpc_socket.rs`; tailscale `paths/paths.go` |
| Settings / state | `%SystemRoot%\System32\config\systemprofile\AppData\Local\Mullvad VPN\` (`settings.json`, `device.json`, …; LocalSystem's LocalAppData, override `MULLVAD_SETTINGS_DIR`) | `%ProgramData%\Tailscale\server-state.conf` (directory DACL: owner + Administrators only) | `mullvad-paths/src/settings.rs` → `windows.rs::get_system_service_appdata`; tailscale `cmd/tailscaled/tailscaled.go` (`--state` default), `paths/paths_windows.go` |
| Logs / cache | `%ProgramData%\Mullvad VPN\` (`daemon.log`, `cache\`, …) | `%ProgramData%\Tailscale\Logs` | `mullvad-paths/src/logs.rs`, `cache.rs`; dev box (file names only) |
| Drivers / adapters | `mullvad-split-tunnel.sys` (service `mullvad-split-tunnel`), `wintun.dll`, `wireguard.dll` (wireguard-nt, adapter/pool `"Mullvad"`), `winfw.dll` | Wintun adapter `Tailscale` (`--tun` default) | `C:\Program Files\Mullvad VPN\resources\` listing; `dist-assets/windows/installer.nsh:109-110,334`; `talpid-wireguard/src/wireguard_nt/mod.rs:45` |
| GUI autostart | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `net.mullvad.vpn` | Tailscale tray (`tailscale-ipn.exe`) | `installer.nsh:1215` |
| Policies | n/a | registry system policies (e.g. `UnattendedMode`, `ExitNodeID`, `EncryptState`). The exact key path is unverified; `HKLM\SOFTWARE\Policies\Tailscale` is commonly cited | tailscale.com/docs/features/tailscale-system-policies |

**Running check:** SCM `QueryServiceStatusEx` gives the state and PID. Readiness is when the pipe accepts a connection and its server PID equals the service PID (§4.2).

### 1.2 Linux

| Item | Mullvad VPN (stock) | Tailscale (stock) | Source |
|---|---|---|---|
| Units | `mullvad-daemon.service` (`Restart=always`, `RestartKillSignal=SIGUSR1` = "enter lockdown before stopping"), `mullvad-early-boot-blocking.service` | `tailscaled.service`, flags from `/etc/default/tailscaled` (`FLAGS=`, `PORT=`) | `dist-assets/linux/mullvad-daemon.service`; Tailscale KB 1278 |
| Binaries | `/usr/bin/mullvad-daemon`, `/usr/bin/mullvad`, `/usr/bin/mullvad-exclude`, resources `/opt/Mullvad VPN/resources/` | `/usr/sbin/tailscaled`, `/usr/bin/tailscale` | unit file `ExecStart`, `RequiresMountsFor` |
| Version | `mullvad-daemon --version` is safe (no IPC); or RPC `GetCurrentVersion`; or the package manager (`dpkg-query -W mullvad-vpn` / `rpm -q mullvad-vpn`) | `tailscaled --version`; or the LocalAPI `Tailscale-Version` header | — |
| IPC | `/var/run/mullvad-vpn` (Unix socket, `0o766` unless `MULLVAD_MANAGEMENT_SOCKET_GROUP` is set, then `0o760` + group) | `/var/run/tailscale/tailscaled.sock` (`0666`), unit passes `--socket=/run/tailscale/tailscaled.sock` | `mullvad-paths/src/rpc_socket.rs`; `mullvad-management-interface/src/lib.rs:185-226`; tailscale `paths/paths.go`, `safesocket/unixsocket.go` |
| Settings / state | `/etc/mullvad-vpn/` (`settings.json`, `device.json`), cache `/var/cache/mullvad-vpn`, logs `/var/log/mullvad-vpn` (all with `MULLVAD_*_DIR` overrides) | `/var/lib/tailscale/tailscaled.state` (`--state`/`--statedir`; Linux has no built-in default, so the unit supplies it) | `mullvad-paths/src/{settings,cache,logs}.rs`; tailscale `cmd/tailscaled/tailscaled.go` |
| Firewall / routing footprint | nft table `inet mullvad`; policy rules `not fwmark 0x6d6f6c65 lookup 0x6d6f6c65` + `lookup main suppress_prefixlength 0`; split-tunnel cgroup `mullvad-exclusions` (`net_cls` classid `0x4d9f41` v1, cgroup2 child) | iptables/nft chains `ts-*`, policy rules at priorities 5210–5270, table 52, underlay fwmark `0x80000/0xff0000` | `talpid-core/src/firewall/linux.rs`; `talpid-routing/src/unix/linux.rs`; `talpid-cgroup/src/{lib,v1}.rs`; tailscale `wgengine/router` (Linux) |

**Running check:** `systemctl show -p ActiveState,MainPID <unit>`, then connect and match the `SO_PEERCRED` pid/uid against `MainPID`/0.

### 1.3 Detection output (proposed `burrow-service detect` / `burrow doctor`)

```
vpn:   kind=stock-mullvad version=2026.5 service=MullvadVPN state=running pid=… endpoint=\\.\pipe\Mullvad VPN
       endpoint_server_verified=true api_profile=mullvad-2026.5 mesh_integration=unsupported
mesh:  kind=stock-tailscale version=1.104.5 service=Tailscale state=running endpoint=…\tailscaled
       localapi_write=true backend_state=Running state_encrypted=unknown
owned: burrow-vpnd=not-installed burrow-tailnetd=not-installed
```

---

## 2. Why stock Mullvad and Tailscale conflict, and the stock workarounds

### 2.1 Mechanics

* **Windows (WFP).** `winfw` installs a block-all baseline (`windows/winfw/src/winfw/rules/baseline/blockall.cpp`) and permits only:
  - the tunnel interface (`permitvpntunnel*.cpp`);
  - loopback, DHCP and NDP;
  - LAN when *allow LAN* is on (`permitlan*.cpp`, ranges from `ALLOWED_LAN_NETS`: `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fe80::/10`, `fc00::/7` — **not** `100.64/10`);
  - DNS only to the tunnel resolvers (`rules/dns`);
  - processes excluded by the split-tunnel driver.

  Mullvad's sublayer uses maximum weight, and its blocks win WFP arbitration, so no third-party filter can reliably punch a hole for the Tailscale adapter. Traffic from ordinary apps to `100.x` on the `Tailscale` Wintun adapter is blocked at `ALE_AUTH_CONNECT`. Inbound decrypted tailnet packets are blocked at receive/accept.
* **Linux (nftables + policy routing).** The output chain "rejects traffic that isn't marked and isn't routed through our tunnel device" (Mullvad help: *split-tunneling-with-linux-advanced*), so `oifname tailscale0` traffic is rejected. Mullvad's policy rule is added **without an explicit priority**: the kernel assigns "one less than the first non-zero priority" (see the rationale in `patches/mullvad/0004-*.patch`). The result depends on start order:
  - Mullvad (re)connects **after** tailscaled: Mullvad's rule lands at ~5209, *before* Tailscale's 5210–5270 rules, and tailnet destinations are routed into the Mullvad tunnel. This is broken but does not leak.
  - tailscaled starts **after** Mullvad: Tailscale's rule 5210 (`fwmark 0x80000/0xff0000 lookup main`) sends the tailscaled underlay to the main table and out the physical interface, where Mullvad's firewall rejects it. This is also broken without leaking; it stays broken unless the underlay is marked as excluded, and marking it as excluded is the leak.
* **DNS.** Mullvad pins DNS to in-tunnel resolvers (`10.64.0.1`, or `100.64.0.x` with content blockers) and filters other DNS. Tailscale's MagicDNS (`100.100.100.100` on the tailnet interface) and its OS DNS management (Windows NRPT, Linux systemd-resolved/resolv.conf) compete with Mullvad. Mullvad's `100.64.0.x` DNS addresses sit inside the tailnet CGNAT range.

### 2.2 Stock workarounds and their leak implications

| Workaround | Platform | What it does | Leak / guarantee implications |
|---|---|---|---|
| Mullvad split tunnelling of `tailscaled.exe` (`AddSplitTunnelApp` + `SetSplitTunnelState(true)`) | Windows | The kernel split-tunnel driver binds the process's sockets to the physical interface and the firewall permits that process. It matches by image path, so it also covers service processes | tailscaled's WireGuard, DERP, control-plane and log traffic leave via the ISP: **Mode B semantics, ISP address exposed** to peers, DERP and control. Other apps' tailnet traffic on the `Tailscale` adapter is **still blocked**, so the tailnet stays unusable for non-excluded apps. Mullvad warns excluded apps expose the real IP (mullvad.net/en/help/split-tunneling-with-the-mullvad-app). |
| `mullvad-exclude tailscaled …` / `AddSplitTunnelProcess(pid)` | Linux | Puts the process in cgroup `mullvad-exclusions`; nft marks its connections `ct mark 0xf41`, `meta mark 0x6d6f6c65`, and they route via main | Same as above: the underlay goes direct. A PID-based exclusion is lost when tailscaled restarts, which fails closed. A systemd drop-in that starts tailscaled in the cgroup survives restarts and so is persistently weaker. Mullvad notes "Tailscale for Linux can prevent Split tunneling from working". |
| Custom nft table marking traffic (`ct mark set 0x00000f41 meta mark set 0x6d6f6c65`, chain `type route hook output priority` in −200…0) | Linux | Mullvad's documented recipe for excluding destinations | Matching **by destination `100.64.0.0/10` is unsafe**: it would also exclude Mullvad's `100.64.0.x` DNS. Mullvad also warns excluded destinations stay reachable while the app is in the blocked state, and priority ≤ −201 leaks. Matching **by `oifname "tailscale0"`** (only packets already routed to the tailnet interface) is the safe variant and is the basis of the Linux overlay in §3. |
| "Local network sharing" (`SetAllowLan(true)`) | both | Permits the fixed LAN ranges | Does **not** cover `100.64/10` or `fd7a:115c:a1e0::/48`, so it does not fix Tailscale. It does widen exposure to the physical LAN. |
| Tailscale userspace networking (`--tun=userspace-networking`, SOCKS5/HTTP proxy) | both | No tailnet interface. tailscaled's own sockets carry everything | Underlay follows normal routing, so it goes into the Mullvad tunnel (Mode A-like underlay). Tailnet access works only for proxy-aware apps, inbound is limited, and it needs a reconfigured stock tailscaled, which harness mode must not do unasked. |
| Tailscale's "Mullvad exit nodes" add-on | both | Tailscale routes to Mullvad servers as exit nodes; the Mullvad app must be disconnected and "Block connections without VPN" off (Tailscale KB 1258) | Not a Burrow mode: no local Mullvad tunnel, and the underlay is direct. Out of scope. |
| `SetWireguardAllowedIps` (2025.8+) | both | Narrows the Mullvad WireGuard peer's AllowedIPs (relay constraint) | Changes routing into the tunnel, not the firewall, so it does not permit tailnet traffic. Not a workaround. |

---

## 3. Harness capability matrix

Legend:

* **STOCK**: achievable with the stock daemon API, enforced by stock components.
* **OVERLAY**: Linux only. Needs a Burrow-owned nft table and rule set next to stock Mullvad; Burrow-verified, not daemon-enforced.
* **FORK**: needs patches 0003–0008 (`SetMeshIntegration`, mesh guard, pinned rule priorities).
* **REFUSE**: harness must not offer it, because it cannot be kept fail-closed.

"Exclusive" means only Burrow can change the setting. With the stock endpoint that is never true (§4).

### 3.1 Features (independent of mode)

| Feature | Stock Mullvad API (2026.5/2026.6) | Stock tailscaled LocalAPI | Owned (fork) | Harness notes |
|---|---|---|---|---|
| Relay selection / location | `GetRelayLocations`, `SetRelaySettings` (multihop shape changed in 2026, see "great multihop migration" message) | — | same | STOCK. Version-gated (§5) |
| Protocol settings (QR, DAITA, obfuscation) | `SetQuantumResistantTunnel`, `SetEnableDaita`, `SetDaitaSettings`, `SetObfuscationSettings` | — | same | STOCK. Enum values renumbered across releases, so version-gate strictly |
| Lockdown / always-require-VPN | `SetLockdownMode` (≥2025.13; `SetBlockWhenDisconnected` before) | — | same + endpoint restricted to Burrow (patch 0002) | STOCK, **non-exclusive**: any local user can turn it off. Watch `EventsListen` → re-assert + `Blocked(ExternalTamper)` notice |
| Kill-switch on Burrow exit | daemon keeps its firewall; Linux `SIGUSR1` = lockdown-then-stop; `PrepareRestartV2(true)` | — | same | STOCK |
| Split tunnel (Burrow rule model) | Windows: app-path exclusions only (`AddSplitTunnelApp`, `SetSplitTunnelState`). Linux: PID exclusions (`AddSplitTunnelProcess`). No CIDR rules, no include rules | — | fork + Burrow compiler | Partial STOCK: only `Exclude` + executable-only rules map. CIDR/AND/Include rules, identity binding with suspend, and protected-component carve-outs are **not enforceable**. Burrow must also check `Settings.split_tunnel` for protected components (`tailscaled.exe`) added by other clients and treat that as tamper |
| Exit node (use) | — | `PATCH /localapi/v0/prefs` `ExitNodeID`, `ExitNodeAllowLANAccess` | same | STOCK on the Tailscale side. Useful only if tailnet traffic passes Mullvad's firewall (Mode D below) |
| Exit node (advertise) | — | `AdvertiseRoutes` `0.0.0.0/0, ::/0` | same | Needs forwarding tailnet→Mullvad tunnel (Mode C) |
| Mesh-inside-VPN guarantee | none | — | **FORK** (`SetMeshIntegration`/`GetMeshIntegrationStatus`, WFP `permittailnet`/`blocktailnetleaks`, nft mesh guard) | Windows: REFUSE. Linux: OVERLAY approximation only |
| DNS | `SetDnsOptions` (custom DNS, content blockers) | `CorpDNS` pref | fork mesh policy includes tailnet resolvers | Harness forces `CorpDNS=false` (no MagicDNS) so Mullvad's DNS stays authoritative. MagicDNS behind Mullvad needs FORK |
| Leak verification | daemon has a leak checker internally (`mullvad-daemon/src/leak_checker`) but no RPC; Burrow inspects live state: Linux `nft -j list table inet mullvad` + `ip -j rule`; Windows read-only `FwpmFilterEnum` by Mullvad provider GUID | `status` (peers, `CurAddr` direct vs DERP) | fork + `GetMeshIntegrationStatus` + Burrow verifier | STOCK-observable; Burrow's `RunLeakCheck` (physical-interface capture) works for both backends |
| Device / account | `GetDevice`, `LoginAccount`, … | `login-interactive`, `start` | same | STOCK, but Burrow should not handle account numbers in harness mode; defer to the stock app |

### 3.2 Modes

| Mode | Windows harness | Linux harness | Why |
|---|---|---|---|
| **A** Shielded mesh | **REFUSE** | OVERLAY (experimental, `ProtectedWeaker`-class guarantee, labelled "unverified-by-daemon") | Windows: no way to permit tailnet traffic on the `Tailscale` adapter while keeping the underlay in-tunnel. Linux: the underlay naturally follows `not fwmark 0x6d6f6c65 → tunnel table` **only if** Tailscale's 5210 rule does not pre-empt it. Burrow must (a) mark `oifname "tailscale0"` output and `iifname "tailscale0"` input with `ct mark 0xf41`/`meta mark 0x6d6f6c65` in its own `inet burrow_overlay` table, (b) verify `ip rule` ordering, and (c) verify tailscaled's underlay egresses via the Mullvad tunnel interface. Burrow cannot pin Mullvad's priorities, so a reconnect can reorder rules. That fails closed (broken, not leaking) but must be re-verified on every `TunnelState` event |
| **B** Split mesh | **REFUSE** (split-tunnelling `tailscaled.exe` exposes the ISP address *and* still blocks other apps' tailnet traffic, so the user would get the leak without a working mesh) | OVERLAY + `AddSplitTunnelProcess(tailscaled pid)` | Linux: weaker by definition; same confirmation rules as `modes.md`. The PID exclusion is dropped when tailscaled restarts (fails closed). Burrow re-adds it only after re-verify |
| **C** Mullvad-backed exit node | **REFUSE** | **REFUSE** until lab-verified | Needs forward/NAT from `tailscale0` into the Mullvad tunnel. The stock nft forward-chain behaviour and the Tailscale netfilter interplay are unverified, and a mistake leaks *other people's* traffic. Revisit with a test matrix |
| **D** Tailnet exit over Mullvad | **REFUSE** | OVERLAY (experimental) | Linux: Tailscale's exit-node default route goes to `tailscale0`, the overlay marks it, and the underlay stays in the Mullvad tunnel. If the exit node vanishes, tailscaled drops into its own block state while Mullvad keeps blocking. DNS must go to the exit node or Mullvad, never the ISP: verify with `RunLeakCheck` |
| "VPN only" (new harness-only status, not a mode) | STOCK | STOCK | Mullvad connected and lockdown asserted. Stock tailscaled is put in `WantRunning=false` (or its service stopped with user opt-in, §6.4). Tailnet shown as "unavailable in harness mode" |

**Rule:** harness mode never reports `Protected` for a mesh mode. The best state the Linux overlay can reach is a new `ProtectionStatus` value, `PROTECTED_EXTERNAL` ("verified by Burrow; enforcement shared with an external VPN app"). This value ranks below `PROTECTED` and above `PROTECTED_WEAKER` for A/D. Linux-overlay B stays `PROTECTED_WEAKER`.

---

## 4. Privilege and IPC

### 4.1 Can burrow-service (SYSTEM/root) reach the stock endpoints?

| Endpoint | ACL (stock) | Burrow as SYSTEM/root |
|---|---|---|
| `\\.\pipe\Mullvad VPN` | DACL with a single ACE: Everyone `GENERIC_READ \| GENERIC_WRITE` (`tipsy-0.7.0/src/win.rs:267` `allow_everyone_create`, used by `mullvad-management-interface/src/lib.rs::create_endpoint`). No client identity check in the daemon | yes |
| `/var/run/mullvad-vpn` | `0o766` (anyone may connect), or `0o600` + chgrp/`0o760` with `MULLVAD_MANAGEMENT_SOCKET_GROUP` | yes |
| `\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled` | `D:P(A;;GWGR;;;BU)(A;;GWGR;;;SY)` (`safesocket/pipe_windows.go`). Only admins can *create* pipes under `ProtectedPrefix\Administrators`, which prevents squatting. Server: SYSTEM is always admitted ("Always allow Windows SYSTEM user to connect", `ipn/ipnserver/server.go`). Other users get "Tailscale already in use by …" while another user is active. Windows `Permissions()` returns read+write for any admitted identity | yes, and it bypasses the single-user lock |
| `/var/run/tailscale/tailscaled.sock` | `0666`. Read for everyone; write when not `IsReadonlyConn`, i.e. root or `Prefs.OperatorUser` (`ipn/ipnauth/ipnauth_unix_creds.go`, `ipn/prefs.go`) | yes |

LocalAPI requests must use `Host: local-tailscaled.sock` and carry no `Origin`/`Referer` (otherwise 403, `ipn/localapi/localapi.go`). There is no token on Windows/Linux. Sending `Tailscale-Cap` (capability version) is recommended for diagnostics.

### 4.2 Escalation and confused-deputy analysis

* **Stock Mullvad already lets any local user control the VPN.** Burrow in harness mode does not create that capability, but it must not *extend* it:
  - Keep `burrow.v1` mutate RPCs Operator-only (`server/acl.rs`, unchanged).
  - Never expose a raw daemon passthrough.
  - Never accept paths, PIDs or service names from read-only clients.
  - Never act on another user's behalf for things the stock daemon would refuse, such as Burrow-only operations like stopping or starting SCM/systemd services, writing nft tables, or reading settings and identity files during migration.
* **Pipe squatting (Windows, high).** `\\.\pipe\Mullvad VPN` is not under `ProtectedPrefix`. While `MullvadVPN` is stopped or restarting, any user can create that pipe and serve fake `TunnelState::Connected`. Burrow would then report protection, or start tailscaled. Required mitigation (a new `crates/burrow-winsys` helper):
  1. Get `GetNamedPipeServerProcessId`.
  2. Require PID == SCM `MullvadVPN` service PID (`QueryServiceStatusEx`).
  3. Require the process token to be LocalSystem.
  4. Require `QueryFullProcessImageNameW` == the service's `ImagePath` binary under `%ProgramFiles%`.
  5. Re-check on every reconnect.

  Linux already has `check_socket_owner`/`check_peer` (`crates/burrow-service/src/mullvad/grpc.rs:144-175`); add a `MainPID` match. `/var/run` is root-owned, so squatting is unlikely there.
* **Tailscale.** Pipe squatting is prevented by `ProtectedPrefix`. The remaining risk is *races*: the user's Tailscale GUI (or any admitted user) can flip `ExitNodeID`/`WantRunning`. Burrow subscribes to `watch-ipn-bus` and treats pref changes it did not make as `PolicyInputsChanged`, which triggers re-apply/verify, or blocks in D.
* **Tamper model for harness.** Settings Burrow depends on (lockdown, split-tunnel list, DNS, relay, tunnel state, Tailscale prefs) can change underneath it. All such changes must enter the orchestrator as events. Lockdown-off and the protected-component split-tunnel case lead to `Blocked(ExternalTamper)` + `StopTailscaled` (where Burrow can stop it), never silent acceptance.
* **Owned mode.** Patch 0002 (0600 socket / default pipe DACL: SYSTEM+Administrators full, Everyone read-only) makes Burrow the sole client. Note that the default pipe DACL still grants elevated Administrators write. That is acceptable under the threat model (admin = system owner), but it should be documented.

---

## 5. Version compatibility

### 5.1 Mullvad management interface (`mullvad_daemon.management_interface.ManagementService`)

RPC-level diff between desktop release tags (computed with `git show <tag>:mullvad-management-interface/proto/management_interface.proto`):

| Release | Added | Removed / renamed | Wire-breaking message changes |
|---|---|---|---|
| 2024.3 | `SetDaitaSettings` | | |
| 2024.4 | `PrepareRestartV2`, `ClearCustomLists`, `ClearCustomApiAccessMethods`, Play purchase RPCs | | |
| 2024.5 | `GetFeatureIndicators`, `ResetSettings` | | |
| 2024.6 | `SetEnableDaita`, `SetDaitaDirectOnly` | | DAITA settings reshaped |
| 2025.1 | `NeedFullDiskPermissions` | | |
| 2025.7 | `DisableRelay`, `EnableRelay` | | |
| 2025.8 | `AppUpgrade*`, `GetAppUpgradeCacheDir`, `SetWireguardAllowedIps`, `SplitTunnelIsEnabled` | | |
| 2025.9 | `SetEnableRecents` | | |
| **2025.13** | `SetLockdownMode` | **`SetBlockWhenDisconnected` removed** | `Settings.block_when_disconnected` → `lockdown_mode` (same tag 5); `TunnelEndpoint.obfuscation` type changed; `FeatureIndicator` **enum values shifted** (LWO inserted at 8); `ObfuscationEndpoint` fields renumbered |
| **2025.14** | rollout-threshold RPCs | **`SetBridgeState`, `SetOpenvpnMssfix` removed** (OpenVPN dropped) | `TunnelEndpoint` fields **renumbered** (tunnel_type removed), `ErrorState.Cause` / generation-error **enum values shifted**, `FeatureIndicator` and `ObfuscationType` shifted again |
| 2026.1 | `GetBridges`, `LogListen`, `SetLogFilter`, `SplitTunnelIsSupported` | `SetBridgeSettings`, `SplitTunnelIsEnabled` | |
| 2026.2 | `DeleteAccount` | | |
| 2026.3 | `SetUserspaceWireguard`, multihop migration RPCs (`GetMigrationEvent`, `ClearMigrationMessage`) | | relay/multihop settings reshaped |
| 2026.4 | `ShadowsocksCiphers` | | |
| 2026.5 | `SetLogLevel`, `SetRustLogEnvFilter` | `SetLogFilter` | |
| 2026.6 | — | — | none (proto identical to 2026.5) |

Conclusions:

* There is **no compatibility contract.** Mullvad ships the proto with the daemon and CLI from one tree and reuses field/enum numbers. A missing RPC fails loudly (`UNIMPLEMENTED` → `MullvadError::Unsupported`). A renumbered enum fails **silently**: for example, an obfuscation value from 2026.x sent to 2025.13 selects a different obfuscator, and `ErrorState.Cause` decodes to the wrong reason.
* **Version-gate by exact release.** Call `GetCurrentVersion` first (it has been stable since before 2024). Strip `-betaN`/`-devN` suffixes into a `(year, minor, pre)` tuple. Then look it up in an `ApiProfile` table generated from vendored proto snapshots:
  - **Known profile:** full harness for that profile.
  - **Unknown newer release:** read-only, if a golden-message self-test passes (see below). Otherwise `Unsupported`, and the UI says "Mullvad <ver> is newer than this Burrow build supports".
  - **Older than the oldest profile:** `Unsupported`.

  The golden-message self-test decodes `GetTunnelState`/`GetSettings` with the newest profile and checks invariants: known oneof variant; `lockdown_mode` is a bool at tag 5; relay settings decode without unknown fields in the critical path.
* Keep a window of **N and N−1 desktop releases** (Mullvad ships roughly monthly; the dev box runs 2026.5, the fork is 2026.6). CI regenerates and diffs the proto for every new upstream tag (`git -C third_party/mullvadvpn-app fetch --tags`, then `git show <tag>:…proto`) and fails when a profile-relevant message changes.

### 5.2 Tailscale LocalAPI

* Paths are `/localapi/v0/…`; upstream says "not necessarily stable". The supported Go client `tailscale.com/client/local` marks `Status`, `GetPrefs`, `EditPrefs`, `Start`, `StartLoginInteractive`, `Logout` and `WhoIs` as **stable API**. Burrow should restrict itself to those, plus `watch-ipn-bus` (needed for tamper detection; treat its JSON as tolerant-reader).
* JSON with tolerant parsing (unknown fields ignored, which Burrow already does in `crates/burrow-service/src/tailscale/mod.rs` `parse_status`/`parse_prefs`). Use `PATCH prefs` with `MaskedPrefs` (`ExitNodeIDSet`, `WantRunningSet`, `CorpDNSSet`, `RouteAllSet`, `AdvertiseRoutesSet`) rather than `start` with full prefs, because a PATCH cannot clobber unknown newer pref fields. The current `start_body` (`tailscale/localapi.rs:155`) round-trips the whole prefs object, which is fine for Owned but riskier against a newer stock tailscaled.
* Version gate: the response header `Tailscale-Version`. Set a minimum version (e.g. ≥1.80) for the fields Burrow uses; there is no maximum, by tolerant design.
* Auth: see §4.1. On Windows, Burrow-as-SYSTEM gets write regardless of which desktop user "owns" Tailscale. Burrow must not use this to override a different user's tailnet profile without operator confirmation, because it would sign that user's machine into Burrow's chosen behaviour.

---

## 6. Drop-in replacement (Owned) migration

### 6.1 Coexistence conflicts: why both cannot run at once

| Resource | Stock | Fork | Conflict |
|---|---|---|---|
| WFP provider / sublayers / persistent provider | upstream GUIDs (`mullvadguids.cpp`) | **same GUIDs** (patch 0001 renames display names only) | Each daemon's `winfw` reset deletes the other's filters. Two block-all baselines with different permits block everything |
| wireguard-nt adapter / pool | `"Mullvad"` | **same** | Adapter creation collides |
| Split-tunnel driver | `mullvad-split-tunnel` (`\\.\MULLVADSPLITTUNNEL`) | same driver | Single owner |
| Linux routing | table/fwmark `0x6d6f6c65` | **same** (`mullvad-types/src/lib.rs:23-25`) | Rules and routes collide |
| Linux nft table | `inet mullvad` | `inet burrow_vpnd` | Two independent drop policies: everything blocked except what *both* permit |
| Linux cgroup | `mullvad-exclusions` | `burrow-vpnd-exclusions` | OK |
| IPC | `Mullvad VPN` / `/var/run/mullvad-vpn` | `burrow-vpnd` | OK |
| Settings / data dirs | `…\Mullvad VPN`, `/etc/mullvad-vpn` | `…\Burrow VPN Daemon`, `/etc/burrow-vpnd` | OK |
| WireGuard device key | per device | if imported, **the same key** | Two daemons with one key fight over the relay peer: flapping, and possible relay-side lockout |
| tailscaled | `Tailscale` service, adapter `Tailscale`, port 41641 (Windows default), state `server-state.conf` | `burrow-tailnetd`, must use its own `--tun`, `--port`, `--socket`, `--state` | `tailscaled` start-up runs `dns.CleanUp`/`router.CleanUp` for its tun name, so a second instance with the same `--tun` disturbs the first. The same node key in two instances → control-plane conflict |

Follow-ups for the patch series: give the fork its own WFP GUIDs, adapter name and Linux table/fwmark IDs. Coexistence would still be unsupported, but a mistaken double start would degrade to "both block" instead of "each deletes the other's filters". This is a small change to `mullvadguids.cpp`, `talpid-wireguard/src/wireguard_nt/mod.rs` and `mullvad-types/src/lib.rs`.

### 6.2 Settings import (Mullvad)

Prefer the API over files: while the stock daemon still runs, call `ExportJsonSettings` (2024+, returns a JSON patch document of user settings). Then, after the fork starts, call `ApplyJsonSettings` on the **fork**. This carries relay preferences, custom lists, DNS options, obfuscation and DAITA through Mullvad's own versioned patch format, without touching `settings.json` directly. Things it does not carry, or that need mapping:

* **Split-tunnel apps** (Windows paths / Linux PIDs): read `GetSettings().split_tunnel` and convert to Burrow `RuleDraft { action: Exclude, exe: path }`, validated by `burrow_core::split_tunnel`. Drop protected components (`tailscaled.exe`) with a visible notice.
* **Lockdown / allow-LAN / auto-connect**: map explicitly. Lockdown import is one-way: Burrow never imports `false` over a stronger Burrow default without telling the user.
* **Version skew**: if the stock version is newer than the fork base, the fork's settings migrations (`mullvad-daemon/src/migrations/`) cannot parse a future settings version. The API route degrades better; still refuse migration when `stock > fork base` unless the user accepts "settings not imported".

### 6.3 Identity import

**Mullvad device** (`device.json` in the settings dir, written by `mullvad-daemon/src/device/mod.rs` `DeviceCacher`, `DEVICE_CACHE_FILENAME = "device.json"`). Structure only:

```jsonc
// PrivateDeviceState, serde rename_all = snake_case
{ "logged_in": {                         // or the string "logged_out" / "revoked"
    "account_number": "<secret>",        // alias "account_token"
    "device": {                          // PrivateDevice
      "id": "<uuid>", "name": "<adjective noun>",
      "wg_data": {                       // mullvad-types/src/wireguard.rs WireguardData
        "private_key": "<secret, base64>",
        "addresses": { "ipv4_address": "10.x.y.z/32", "ipv6_address": "fc00:bbbb:bbbb:bb01::…/128" },
        "created": "<RFC3339>" },
      "hijack_dns": false, "created": "<RFC3339>" } } }
```

Import procedure:

1. Stop the stock daemon so it blocks (§6.4).
2. As SYSTEM/root, copy `device.json` (and `account-history.json` if present) **byte-for-byte** into the fork's settings dir with the same ACL/mode. Burrow never parses, logs or holds these bytes in a `String`; at most it holds them in a zeroizing buffer.
3. Start the fork.
4. Verify with the fork's `GetDevice` (returns the public view only).

Alternative with no secret handling at all: re-login in the fork, which creates a new device and consumes a device slot. Offer this as the fallback.

**Trap:** the stock uninstaller revokes the device (`mullvad-setup remove-device`: Windows full uninstall `installer.nsh:1197-1199`, Linux `before-remove.sh`). After importing, **do not uninstall the stock app through its uninstaller** while it still holds the same device. Either:

* keep the stock app installed but disabled (recommended); or
* uninstall with the device removed from the stock settings dir first (move the stock `device.json` aside so `remove-device` finds no device); or
* accept that a new device is created.

Document this in the migration UI.

**Tailscale node** (state store = JSON map `StateKey → []byte` base64, `ipn/store/stores.go` `FileStore`; keys in `ipn/store.go`: `_machinekey`, `_profiles`, `_current-profile` / `_current/<uid>`, `server-mode-start-key`, `_daemon` legacy, plus per-profile prefs including `Persist` with the node key). Import procedure:

1. Stop the stock `Tailscale` service.
2. Copy the state file byte-for-byte to the Burrow tailnetd `--state` path.
3. Start `burrow-tailnetd` with its own `--tun`/`--socket`/`--port`.
4. Verify via LocalAPI `status` that `Self.ID` is unchanged.

Constraints:

* **TPM-sealed state** (`tpmseal:` prefix; on-disk top-level keys exactly `key`, `nonce`, `data`; `EncryptState` policy, Windows 1.86+, Linux 1.102+) can be unsealed only by tailscaled on the same machine via the TPM. Copying works only if Burrow's tailscaled also runs with `--state=tpmseal:<path>` (same TPM). Detect the format from the top-level keys without decoding values.
* Hardware attestation keys (`--hardware-attestation`) may also be machine-bound.
* Never run both daemons on the same state. Never `tailscale up --reset` during import.
* Windows per-user profiles: if the stock install is not in unattended/server mode, the active profile is keyed by the user (`_current/<uid>`). Burrow's service-owned tailnetd should switch to server-mode semantics (`ForceDaemon`/unattended); verify the behaviour in a lab before promising "same node".

Fallback: a fresh login with an auth key / interactive URL. That gives a new node, and the tailnet admin removes the old one.

### 6.4 Safe switchover sequence (Owned)

Preconditions: Burrow services installed but stopped, detection report green, user confirmation (this is outward-facing and hard to reverse), and stock versions ≤ supported.

1. `ExportJsonSettings` and read split-tunnel/lockdown via the stock API, then `SetLockdownMode(true)` on stock.
2. Stop stock tailscaled. Windows: SCM stop `Tailscale`, then start type `Disabled`. Linux: `systemctl disable --now tailscaled`, and `mask` it to stop distro auto-start. Disable the Tailscale tray autostart.
3. Stop stock Mullvad **into blocking**. Windows: `PrepareRestartV2(true)` (what the installer uses to keep the firewall across restart), then set SCM start type `Disabled`, and remove `HKCU\…\Run\net.mullvad.vpn` for each user that has it (or leave it and accept the GUI reporting "daemon unavailable"). Linux: `systemctl kill -s SIGUSR1 mullvad-daemon` (lockdown-then-stop per the unit file), then `systemctl disable mullvad-daemon mullvad-early-boot-blocking`.
4. Copy identities (§6.3).
5. Start `burrow-vpnd`. Its `winfw` init takes over the persistent block filters: same GUIDs today, a deliberate cleanup step once the GUIDs are split. Then `ApplyJsonSettings` and set lockdown.
6. Start burrow-service. The orchestrator boots fail-closed (`modes.md`), applies and verifies Mode A, and only then starts `burrow-tailnetd`.
7. Record a `migration.json` in Burrow state: what was stopped/disabled, the original start types and Run values, and whether identities were copied (not their contents).

**Leak window:** between steps 3 and 5 the machine relies on the stock persistent/blocking firewall. Verify that the stock filters are present before step 5. Windows: enumerate filters by the Mullvad persistent provider GUID. Linux: `nft list table inet mullvad` exists with policy drop. Abort to step "revert" if they are not.

### 6.5 Revert / uninstall path

1. Stop burrow-service. The driver asserts lockdown on `burrow-vpnd` and stops tailscaled (`service.md` shutdown).
2. Stop `burrow-vpnd` into blocking (`PrepareRestartV2(true)`) and stop `burrow-tailnetd`.
3. Re-enable and start stock `MullvadVPN` and `Tailscale` with their recorded start types; restore the Run values.
4. Identities: the stock dirs still hold their original `device.json`/state (Burrow copied, never moved), so the stock apps resume the same device and node. If Burrow rotated the WireGuard key meanwhile (key rotation in the fork), the stock `device.json` is stale. The stock daemon recovers by re-validating the device (`UpdateDevice`), but this must be tested.
5. Uninstall the Burrow services/drivers. Never run `remove-device` from Burrow's uninstaller when the device was imported from stock.
6. Leave nothing listening on the old fork pipe/socket. Run the fork's firewall reset (`mullvad-setup reset-firewall` equivalent) only **after** the stock daemon has its own baseline up.

---

## 7. Recommended architecture

### 7.1 Backend traits

Keep the existing protocol seams (`MullvadControl` in `crates/burrow-service/src/mullvad/mod.rs`, `LocalApi`/`TailscaledControl` in `crates/burrow-service/src/tailscale/mod.rs`). Add a **backend layer above them** that owns lifecycle, identity verification and capabilities, so the driver and orchestrator only see capabilities.

```rust
// crates/burrow-service/src/backend/mod.rs
pub enum BackendKind { Owned, External }

/// Exact, versioned API surface we generated code for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MullvadApiProfile { Fork2026_6, Stock2026_5, Stock2026_6 /* , … */ }

#[derive(Clone, Debug)]
pub struct VpnCapabilities {
    pub kind: BackendKind,
    pub daemon_version: String,                 // bounded, validated
    pub api: Option<MullvadApiProfile>,         // None => unsupported / read-only
    pub read_only: bool,
    pub exclusive_control: bool,                // fork + patch 0002 only
    pub mesh_integration: MeshEnforcement,      // DaemonEnforced | Overlay | None
    pub lockdown: bool,
    pub split_tunnel: SplitTunnelSupport,       // Full | ExecutableExcludeOnly | PidExcludeOnly | None
    pub relay_selection: bool,
    pub dns_options: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeshEnforcement { DaemonEnforced, Overlay, None }

pub trait VpnBackend: Send + Sync + 'static {
    fn kind(&self) -> BackendKind;
    /// Detect + verify endpoint server identity + version-gate. Never touches secrets.
    fn probe(&self) -> BoxFut<'_, Result<VpnCapabilities, BackendError>>;
    /// Protocol client bound to the negotiated profile.
    fn control(&self) -> Arc<dyn MullvadControl>;
    /// Live-state verifier appropriate for this backend
    /// (fork: GetMeshIntegrationStatus + nft/WFP; stock: nft/WFP by stock provider + overlay checks).
    fn verifier(&self) -> Arc<dyn LiveVerifier>;
    /// External only: install/remove the Linux overlay. Owned: no-op (daemon enforces).
    fn apply_mesh_policy(&self, cfg: Option<&MeshConfig>) -> BoxFut<'_, Result<(), MullvadError>>;
    /// Owned only: start/stop the daemon process/service. External: Err(NotPermitted).
    fn lifecycle(&self) -> Option<&dyn DaemonLifecycle>;
}

#[derive(Clone, Debug)]
pub struct MeshCapabilities {
    pub kind: BackendKind,
    pub tailscale_version: String,
    pub can_stop_daemon: bool,      // Owned: always; External: only with explicit user opt-in
    pub can_set_exit_node: bool,
    pub can_advertise_exit_node: bool,
    pub magic_dns: bool,            // false in harness
}

pub trait MeshBackend: Send + Sync + 'static {
    fn kind(&self) -> BackendKind;
    fn probe(&self) -> BoxFut<'_, Result<MeshCapabilities, BackendError>>;
    fn localapi(&self) -> Arc<dyn LocalApi>;
    /// Owned: start/stop burrow-tailnetd. External: SCM/systemd stop only if opted in,
    /// otherwise LocalAPI WantRunning=false (weaker: tailscaled process keeps running).
    fn daemon(&self) -> Arc<dyn TailscaledControl>;
}

/// Per-mode availability derived purely from capabilities (lives in burrow-core, no I/O).
pub enum ModeAvailability { Available, AvailableWeaker(ExternalCaveat), Refused(RefusalReason) }
```

`burrow-core` gains a pure `BackendCapabilities` input (a plain struct; no service types) and a function

```rust
pub fn mode_availability(mode: RoutingMode, caps: &BackendCapabilities, os: Os) -> ModeAvailability;
```

`check_mode_request` gets an extra `&BackendCapabilities` argument and a new `ModeRequestError::UnsupportedByBackend(RefusalReason)`. The orchestrator stays pure: capabilities go in `OrchestratorConfig`. A capability change at runtime (stock daemon upgraded to an unknown version, endpoint identity check failing, a tamper event) becomes a new `Event::BackendCapabilitiesChanged`, leading to restart or `Blocked(BackendUnsupported | ExternalTamper)`.

### 7.2 Capability negotiation at start-up

1. Read config `backend = auto | owned | external`. `auto` resolves to Owned if `burrow-vpnd` is installed, else External if stock is detected, else "not installed".
2. Detect (§1), then verify the endpoint server identity (§4.2), then `GetCurrentVersion` → `MullvadApiProfile`, then probe `GetMeshIntegrationStatus` (`UNIMPLEMENTED` ⇒ stock). In Owned mode a stock-looking daemon is an error: refuse.
3. Probe tailscaled: `Tailscale-Version` header, `status`, and prefs Burrow will need.
4. Compute `BackendCapabilities` and log it (redacted). Expose it via `burrow.v1`.
5. If the persisted intent's mode is now `Refused`, fall back to "VPN only" with lockdown and raise a notice. Never fall back to a weaker *mesh* mode automatically.

### 7.3 Mode gating summary

| | Owned (fork) | External, Linux | External, Windows |
|---|---|---|---|
| A | Protected | PROTECTED_EXTERNAL (experimental opt-in) | Refused |
| B | ProtectedWeaker (confirm) | ProtectedWeaker (confirm + experimental) | Refused |
| C | Protected / Weaker | Refused (until lab matrix passes) | Refused |
| D | Protected | PROTECTED_EXTERNAL (experimental opt-in) | Refused |
| VPN only | n/a (mode A without mesh is not a Burrow mode today) | Available | Available |
| Split tunnel | full rule model | executable-exclude via PID tracking (weak), no CIDR | executable-exclude only |
| Lockdown | exclusive | non-exclusive (tamper-watched) | non-exclusive (tamper-watched) |

### 7.4 UI / CLI presentation

* A persistent **backend badge**: "Burrow VPN daemon" vs "Using installed Mullvad VPN 2026.5 + Tailscale 1.104.5 (harness)".
* Mode picker: refused modes are shown disabled with the `RefusalReason` text, for example "Requires Burrow's VPN daemon: the installed Mullvad app blocks tailnet traffic on Windows". Below that, a one-click "Switch to Burrow's daemon…" which opens the migration wizard (§6.4).
* `PROTECTED_EXTERNAL` gets its own tray state (an amber ring, distinct from weaker-mode amber) and the text "Verified by Burrow; another app also controls the VPN".
* Tamper notices: "Lockdown was turned off by another app; Burrow re-enabled it" / "tailscaled was added to Mullvad split tunnelling; mesh stopped".
* CLI: `burrow status` prints the backend line and per-mode availability. `burrow doctor` prints the detection report (§1.3). `burrow migrate plan|apply|revert` drives §6. `burrow mode set A` on a refused mode exits non-zero with the reason.
* Proto (`crates/burrow-proto/proto/burrow.proto`):
  - add `message BackendInfo { BackendKind kind; string vpn_version; string mesh_version; repeated ModeAvailability modes; Capabilities caps; }` in `State`;
  - add enum values `PROTECTION_STATUS_PROTECTED_EXTERNAL`, `BLOCK_REASON_BACKEND_UNSUPPORTED`, `BLOCK_REASON_EXTERNAL_TAMPER`, `BLOCK_REASON_ENDPOINT_IDENTITY`;
  - add RPCs `GetBackendInfo`, `PlanMigration`, `ApplyMigration`, `RevertMigration` (Operator-only, confirmation token required).

### 7.5 Phased plan with touch points

| Phase | Scope | Files |
|---|---|---|
| **P0: detection + doctor** (read-only, low risk) | §1 probes; endpoint server verification; report | new `crates/burrow-service/src/detect/{mod.rs,windows.rs,linux.rs}`; `crates/burrow-winsys/src/` (`pipe_server_pid`, `process_image_path`, `service_pid` helpers, `unsafe` confined there); `crates/burrow-service/src/main.rs` (`detect` subcommand); `crates/burrow-cli` (`doctor`) |
| **P1: backend layer + capabilities** | `VpnBackend`/`MeshBackend`; Owned impl wraps the current `GrpcMullvad`, Linux `supervisor.rs` and Windows `runtime_windows::adopt_or_start`; capability plumbing | new `crates/burrow-service/src/backend/{mod.rs,owned.rs,external.rs}`; `driver.rs` (`Deps` → built from backends; `Driver::new`); `crates/burrow-core/src/mode.rs` (`BackendCapabilities`, `mode_availability`, `check_mode_request` signature); `crates/burrow-core/src/orchestrator.rs` (+ tests: new event/block reasons, property "refused mode never reaches Active"); `crates/burrow-proto/proto/burrow.proto` + `convert.rs`; fix the `BurrowVpnd` vs `burrow-vpnd` service-name mismatch in `runtime_windows.rs:21` |
| **P2: versioned stock Mullvad client** | Vendored proto snapshots per supported release; `ApiProfile` dispatch; golden decode tests; CI drift check | `crates/burrow-service/build.rs` (compile `proto/mullvad/<release>/management_interface.proto` into `mullvad::api::v2026_5` …), new `crates/burrow-service/proto/mullvad/<release>/` (extracted with `git show <tag>:…`), `mullvad/grpc.rs` → generic over a profile adapter, new `mullvad/profiles.rs`; `scripts/` or `ci/` proto-diff job |
| **P3: External harness, VPN-only** (both OSes) | Stock Mullvad control (connect, relay, lockdown, protocol, DNS); stock Tailscale observation; `WantRunning=false` while connected; tamper watch via `EventsListen` + `watch-ipn-bus` | `backend/external.rs`; `tailscale/localapi.rs` (`PATCH prefs` with `MaskedPrefs`; Windows named-pipe transport is still to do per `service.md`); `runtime_windows.rs` (lift the start refusal for External/VPN-only once the pipe client lands) |
| **P4: Linux overlay** (experimental flag) | `inet burrow_overlay` table (oif/iif `tailscale0` marking only); `ip rule` ordering verifier; Mode A/D/B gating; leak-check integration | new `crates/burrow-service/src/overlay/linux.rs`; `policy.rs` (`LiveVerifier` for stock: inspect `inet mullvad` + overlay + rule order); `network.rs` (re-verify on `TunnelState` events) |
| **P5: Owned migration** | §6 plan/apply/revert, identity copy, start-type restore, leak-window verification | new `crates/burrow-service/src/migrate/{mod.rs,windows.rs,linux.rs}`; `winsvc.rs` (start-type changes); `persist.rs` (`migration.json`); burrow-ui wizard (`crates/burrow-ui`) |
| **P6: patch-series hygiene** | Distinct WFP GUIDs, adapter name, Linux table/fwmark for the fork | `patches/mullvad/` new patch touching `windows/winfw/src/winfw/mullvadguids.cpp`, `talpid-wireguard/src/wireguard_nt/mod.rs`, `mullvad-types/src/lib.rs` |

---

## 8. Open questions / lab tests required before claims become normative

1. Windows: confirm empirically that stock `winfw` blocks app traffic on the `Tailscale` adapter with Mullvad connected, both with and without `tailscaled.exe` split-tunnelled. This is the basis for refusing all Windows harness modes.
2. Linux: rule-order matrix (Mullvad first / tailscaled first / Mullvad reconnect while tailscaled runs) with the overlay. Confirm that no ordering puts the underlay on the physical interface in Mode A/D.
3. Linux Mode C: stock Mullvad forward-chain behaviour for `tailscale0 → wg0-mullvad` and Tailscale's own netfilter rules.
4. Whether `ExportJsonSettings`/`ApplyJsonSettings` round-trips between stock N and fork N (and N−1 → N).
5. Tailscale: does a copied (non-TPM) state file on a service-owned tailnetd keep `Self.ID` when the stock install used a per-user (non-unattended) profile?
6. Stock Windows daemon shutdown via `PrepareRestartV2(true)`: confirm that the persistent block filters remain until the next daemon start and that the fork's `winfw` init adopts or clears them.
7. Unverified Tailscale facts from this research:
   - the exact Windows registry path for system policies;
   - `IsReadonlyConn` internals (root/operator), which were inferred from `ipnauth_unix_creds.go`, `actor.go` and `prefs.go`;
   - whether the per-profile state key is `profile-<id>`.

## Sources

* Mullvad (pinned submodule, tag `2026.6`):
  - `mullvad-management-interface/proto/management_interface.proto` (and the same path at tags `2024.1`…`2026.6`)
  - `mullvad-management-interface/src/lib.rs` (`create_endpoint`, `spawn_rpc_server`)
  - `mullvad-paths/src/{rpc_socket,settings,cache,logs,windows,unix}.rs`
  - `mullvad-daemon/src/device/mod.rs`, `mullvad-types/src/{device,wireguard,lib}.rs`
  - `mullvad-daemon/src/dns.rs`, `mullvad-daemon/src/migrations/`
  - `talpid-types/src/net/allowed_nets.rs`
  - `talpid-core/src/firewall/linux.rs`, `talpid-core/src/split_tunnel/{linux,windows}/`
  - `talpid-routing/src/unix/linux.rs`, `talpid-cgroup/src/{lib,v1}.rs`
  - `talpid-wireguard/src/wireguard_nt/mod.rs`
  - `windows/winfw/src/winfw/{mullvadguids.cpp,rules/baseline/*}`
  - `mullvad-exclude/src/main.rs`
  - `dist-assets/linux/{mullvad-daemon.service,before-remove.sh}`, `dist-assets/windows/installer.nsh`
  - `desktop/packages/mullvad-vpn/tasks/distribution.js`
* `tipsy` 0.7.0 `src/win.rs` (pipe DACL), from the local cargo registry.
* Burrow:
  - `patches/mullvad/0001…0008`
  - `crates/burrow-service/src/{mullvad,tailscale}/*`, `runtime_windows.rs`, `driver.rs`, `policy.rs`
  - `crates/burrow-proto/proto/burrow.proto`
* Tailscale (`github.com/tailscale/tailscale` `main`):
  - `paths/paths.go`, `safesocket/{pipe_windows.go,unixsocket.go}`
  - `ipn/ipnserver/server.go`, `ipn/ipnauth/{ipnauth_windows.go,ipnauth_unix_creds.go,actor.go}`
  - `ipn/localapi/localapi.go`, `ipn/prefs.go`, `ipn/store.go`, `ipn/store/stores.go`
  - `cmd/tailscaled/tailscaled.go`, `client/local/local.go`
* Docs:
  - mullvad.net/en/help/split-tunneling-with-linux-advanced
  - mullvad.net/en/help/split-tunneling-with-the-mullvad-app
  - tailscale.com/kb/1105/other-vpns
  - tailscale.com/kb/1258/mullvad-exit-nodes
  - tailscale.com/kb/1278/tailscaled
  - tailscale.com/docs/features/tailscale-system-policies
* Dev-box observations (metadata only): `Win32_Service` for `MullvadVPN`/`Tailscale`, uninstall keys, binary `ProductVersion`, pipe names, `C:\Program Files\Mullvad VPN\resources` file listing.
