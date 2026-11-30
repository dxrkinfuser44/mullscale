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

## Windows

See `.github/workflows/windows-e2e.yml` and `tests/windows/ci/e2e.ps1`
(disposable GitHub runner): builds the patched daemon, winfw, tailscaled
and the MSI (CI-only unreviewed-digest switch), installs it, checks the
service, WFP providers and fail-closed behaviour, then installs stock
Mullvad VPN and Tailscale next to it and uninstalls Burrow. Results below.
