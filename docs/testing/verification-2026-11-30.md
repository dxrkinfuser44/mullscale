# Verification run, 2026-11-30

What was built and actually run, beyond `cargo test`. Branch
`claude/confident-bell-9r7j5v`.

## Linux: real service + patched daemon in a network namespace

Container kernel without IPv6, full capabilities. Topology: client netns
(`192.0.2.2`) ↔ veth ↔ uplink netns (`192.0.2.1`). Binaries:
`scripts/build-mullvad-daemon.sh` (pinned 2026.6 + series), tailscaled
1.82.0 from `scripts/ci/fetch-tailscaled.sh` (checksum-verified),
burrow-service / burrow CLI from the workspace.

| Check | Result |
|---|---|
| Patch series applies and the daemon builds | pass (15 patches) |
| Service spawns and drives the patched daemon | pass |
| Lockdown blocks: `sendmsg: Operation not permitted`; tcpdump on the uplink sees 0 client packets for ICMP/TCP/UDP/DNS (positive control: inbound ping captured, unanswered) | pass |
| Daemon firewall is product-neutral (`table inet burrow_vpnd`) | pass |
| SIGKILL of service and daemon: table stays, traffic stays blocked | pass |
| SIGKILL of the daemon: service restarts it (2 s), blocked throughout | pass |
| SIGTERM of the service: clean shutdown, daemon stops, firewall persists | pass |
| `tailnet up` refused until the VPN policy is verified | pass |
| Mode B needs `--confirm-weaker`, then refused as unsupported; mode unchanged | pass |
| Socket ACL: non-member `Permission denied`; `burrow` group member allowed | pass |
| Split tunnel refuses tailscaled and the VPN daemon (protected components) | pass |
| Diagnostics export: no addresses or account data | pass |
| Mesh routing rules (5200–5203) installed while connecting, withdrawn on disconnect | **failed, fixed by patch 0015** (IPv6 rule → EAFNOSUPPORT on IPv6-less kernels), pass after |
| Fresh boot blocks; Mode C + `lockdown off` actually unblocks; `lockdown on` re-blocks | **failed** (boot hold kept the daemon locked while status said "lockdown off"), **fixed in burrow-service**, pass after |

These checks are now automated in `tests/linux/ci/e2e.sh` (43 checks,
run by `.github/workflows/leak-tests.yml` on Ubuntu with IPv6 as well).
An independent review found that an earlier version killed a wrapper
subshell instead of burrow-service, so its crash/SIGTERM checks were
vacuous; the suite now starts the service so `$!` is the service, asserts
the killed processes are gone, confirms SIGTERM from the service's own log,
and has a positive control proving the wire capture sees client traffic.
On the wire, the only client flow while blocked or connecting without a
tunnel is the daemon's own API endpoint (root, TCP/443), which its firewall
permits deliberately so it can log in.

Not covered: a connected tunnel (needs a VPN account; the pinned daemon
cannot use a custom relay, so `tests/linux` cannot run as written — its
"relay" is a UDP echo, and it needs IPv6), tailscaled under supervision
while protected, Mode A traffic through the tunnel. With no VPN daemon at
all nothing blocks (the daemon's firewall is the enforcement point); the
service reports `fail_closed: false` in that state.

## burrow-ui under Xvfb (lavapipe software Vulkan)

Every screen rendered (Home dark/light, Locations + filter typing,
Tailnet, Settings pages, onboarding 1–4, shortcuts overlay); keyboard
navigation and clicks responded; no panics. `BURROW_UI_PERF=1` shows 0
renders/s at idle, frames only on input. Fixed: the window had no title.

Idle Home, release build with debug assertions, 30 s window after 8 s
settle, mean of 3 runs. Software rendering inflates draw cost.

| | CPU focused | CPU unfocused | RSS | ctx switches/s (focused) |
|---|---|---|---|---|
| before (b55a1ef, animations) | 36.2 % | 1.0 % | 251 MB | 469 |
| after (revamp) | 1.0 % | 0.8 % | 156 MB | 82 |

The old UI paused its animations after 30 s idle (CPU then ~1 %); in the
first 20 s focused it used 48–57 % vs 0.9 % now. First frame: median
160 ms before, 144 ms after.

## Windows (disposable GitHub runner, real install)

`.github/workflows/windows-e2e.yml` + `tests/windows/ci/e2e.ps1`: builds the
patched daemon (winfw, mullvad-setup), fetches tailscaled, builds the MSI
(CI-only `-AllowUnreviewedForCiTest`), installs it, exercises the service,
installs stock Mullvad VPN 2026.6 (signature checked) and Tailscale 1.104.5
(digest checked) next to it, then uninstalls Burrow. Run 46525024634 (commit 156a3f1):
**106 checks passed, 0 failed** (incl. UDP DNS probes to 1.1.1.1:53 next to
every TCP block check, with a positive control). Highlights:

* MSI: files, services (LocalSystem, manual, not started by the installer),
  no stock service names, no split-tunnel driver shipped, machine PATH,
  `%ProgramData%\Burrow` protected DACL (SYSTEM, Administrators).
* Fresh install boots fail-closed (TCP 1.1.1.1:443 refused); CLI unblocks.
* Connect without an account: traffic blocked, 30 filters under Burrow's
  own WFP provider `{4d51a57c-…}` (10 block), none under stock Mullvad's.
* Lockdown on blocks; lockdown off refused in Mode A; Mode C + off restores.
* Side by side: all four services run; split-tunnel driver is the stock one;
  WFP providers and sublayers disjoint; tailnet switches to userspace when
  stock Tailscale is installed; restarting Burrow changes nothing stock-owned.
* Arbiter: stock lockdown on → Burrow reports ExternalVpnActive, blocked,
  tailscaled not started; stock app left Disconnected afterwards.
* Uninstall: stock services/CLIs/adapter/driver untouched (do-not-disturb
  diff clean); Burrow services, files, processes, WFP filters, adapters and
  PATH entry gone; runner online. State dirs are kept by design.

Bugs this found and fixed (all were invisible to unit tests):

1. **Fail-open on every Windows install** (patch 0016): the daemon's API
   allowed-clients named `mullvad-problem-report.exe`, which Burrow does
   not ship; WinFw rejected every policy, so nothing was ever blocked.
2. **Status claimed fail-closed while the daemon could not block**: now
   published as unknown, not Blocked (test added).
3. **Lockdown off did not release the boot hold** (both OSes; test added).
4. MSI shipped the wrong WireGuard/Wintun DLL names.
5. `burrow-service run` (elevated console) failed with ERROR_INVALID_OWNER:
   API pipe owner is now SYSTEM or Administrators by context.
6. Harness: netsh writes multi-document XML; strict-mode null accesses in
   `guest/snapshot-state.ps1` (also used by the Hyper-V matrix).

Still not verified anywhere: a connected tunnel with a real account (Mode A
traffic, tailscaled under supervision while protected, device lease L1–L3).

## Supply chain

`cargo deny check`: advisories, bans, licenses, sources ok after updating
`url` to 2.5.9 (RUSTSEC-2026-0592) and `rustix` to 1.1.6
(RUSTSEC-2026-0486), and a crate-scoped NCSA exception for `libfuzzer-sys`
(pulled in by GPUI).

## Known limitations found in review

* Patch 0015 skips IPv6 mesh rules only on `EAFNOSUPPORT`. If IPv6 is a
  module that loads *after* the rules were applied, the IPv6 rule stays
  missing until the next re-apply (connect, mode change or restart).
* Patch 0016 removes the trigger (an absent permitted client) but not the
  upstream behaviour behind it: any WinFw failure to resolve a permitted
  client still rejects the whole policy, blocking one included. Burrow now
  reports that state as unprotected instead of blocked.
* `fail_closed` in `burrow --json status` is true only for protection
  Blocked; while "connecting" without a tunnel traffic is blocked but the
  field reads false (understated, not unsafe).
