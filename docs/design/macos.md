# macOS support: what it would take

Status: exploratory. macOS is not a supported target. CI runs `cargo check` on
macos-latest as an exploratory job that never blocks merges (`.github/workflows/ci.yml`, job `macos`).

## 1. Where the code is cfg-gated today

The code is portable by design (`burrow-service/src/lib.rs:23`). Platform code
is gated with `target_os = "linux"` or `windows`, not with `unix`. That means
macOS mostly falls through to the "neither" case instead of picking up Linux
code. The `cfg(unix)` code (`nix` `Flock`/`geteuid`, `O_NOFOLLOW`,
`UnixStream::peer_cred`, `std::os::unix`) also works on macOS. `tokio`'s
`peer_cred` uses `getpeereid` there, so `pid` comes back as `None`.

Expected `cargo check` result on macOS:

| Crate | Result |
|---|---|
| burrow-core, burrow-proto, burrow-cli | should build unchanged |
| burrow-winsys | builds as an empty crate (everything is `cfg(windows)`) |
| burrow-ui | should build: GPUI uses Metal, `tray-icon` 0.26 uses NSStatusItem natively (its `ksni` feature only applies to Linux), and the tray is created on the main thread (`burrow-ui/src/main.rs:60`). Building needs Xcode for GPUI's Metal shaders. |
| burrow-service (lib) | should build. Linux-only modules are gated: `runtime`, `notify`, `server::listener`, `mullvad::supervisor`, `tailscale::supervisor`, `network::observe/watch`, the Linux verifier in `policy`, and `acl::supplementary_groups`. `detect::collect` (`detect.rs:604`) and `share::read_local_smbios_factors` (`share.rs:77`) have fallbacks for other platforms. |
| burrow-service (bin) | **fails** |

**Likely compile breaks**

- `crates/burrow-service/src/main.rs:40`: `run(*cfg)` is not defined on macOS.
  `run` exists only at `:63` (`target_os = "linux"`) and `:89` (`windows`), so
  this is error E0425. Fix: add a `cfg(not(any(linux, windows)))` `run` that
  exits with "unsupported platform", or add a macOS runtime.
- Possible warnings, unverified: with clippy `-D warnings`, unused-code or
  unused-import warnings in burrow-service. Examples are `process.rs:91`
  (`mod unix`) and `SERVICE_WORKER_THREADS` (`main.rs:46`), whose consumers are
  only compiled on Linux or Windows.

**Builds but wrong on macOS** (fix before running for real)

- `/run` does not exist on macOS; it should be `/var/run`. Affected:
  `burrow-service/src/config.rs:12-16`, `burrow-cli/src/main.rs:30`,
  `burrow-ui/src/ipc.rs:59` and `burrow-proto/src/endpoint.rs:125` (a test).
- `burrow-ui/src/prefs.rs:76` uses XDG paths. It should use
  `~/Library/Application Support/Burrow`.
- `burrow-service/src/harness.rs:210` reports `Os::Linux` for every non-Windows
  host.
- `process.rs:106`: the child `PATH` lacks `/opt/homebrew/bin`.

## 2. `burrow_core::backend::Os`

Today the enum is `{Windows, Linux}` (`backend.rs:21`). To add macOS:

1. Add a `MacOs` variant.
2. Add the matching value to the proto enum and to `burrow-proto/src/convert.rs`.
3. Add mode-availability rules (`backend.rs:129`). Mode D through a
   userspace-networking tailscaled gets the same "proxy only" caveat as Windows.
4. Add a `TailnetFlavor` for utun.
5. Fix `harness.rs:210`.
6. Add a `detect::Platform::MacOs` variant (`detect.rs:27`).

## 3. Service side

`runtime.rs` (251 lines) is almost entirely Unix-portable. `runtime_windows.rs`
(701 lines) plus `scm.rs` and `winsvc.rs` show the size of a full port. A macOS
runtime needs:

- **launchd**: a LaunchDaemon plist (`/Library/LaunchDaemons`) instead of a
  systemd unit or SCM. There is no `sd_notify` (`notify.rs`). The daemon and
  tailscaled run either as Burrow-supervised children or as separate launchd
  jobs.
- **Peer authorization**: replace the `/proc/<pid>/status` group lookup
  (`acl.rs:174`) with `getgrouplist` for the peer uid, or with
  `LOCAL_PEERCRED`/`LOCAL_PEERPID`.
- **Process inspection**: replace `/proc/<pid>/{cmdline,exe,stat}`
  (`tailscale/supervisor.rs:224,229,409`) with `libproc`
  (`proc_pidpath`).
- **Uplink observation**: replace `/proc/net/route` and `iw` (`network.rs`)
  with `route -n get default`, or with SystemConfiguration and CoreWLAN for
  the SSID. The SSID requires Location permission from macOS 14 on.
- **Mesh guard**: write equivalents of patches 0005 (nftables) and 0006 (WFP)
  as pf rules. Upstream `talpid-core/src/firewall/macos.rs` (1055 lines,
  `pfctl` crate, anchor `"mullvad"`) is the base.
  - The patches currently gate `mesh_policy` to Linux and Windows (0008), so
    the fork should compile on macOS, but without a mesh guard.
  - macOS has no fwmark. The underlay has to be identified another way: by
    tailscaled's socket uid (pf `user`), or by the interface it binds with
    `IP_BOUND_IF`.
  - New patches are needed: a talpid-routing variant of 0004 (route-table
    based) and a policy verifier that parses `pfctl -a burrow_vpnd -sr`.
  - Patch 0001 must also rename the pf anchor (hard-coded at `macos.rs:24`)
    so it does not collide with an installed Mullvad app (the 0012
    equivalent).
- **Split tunnel**: upstream already ships `talpid-core/src/split_tunnel/macos/`
  (an extra utun plus BPF, and it needs Full Disk Access). Burrow's
  `split_tunnel` rules map onto it.
- **Tailscale**: the App Store/standalone GUI uses a Network Extension
  (system extension), which Burrow cannot run privately or side by side.
  - Use open-source `tailscaled` with a kernel utun and its own
    `--socket`/`--statedir`. This is the same model as Linux.
  - Its macOS `netns` binds sockets to the physical interface, which affects
    Mode A (underlay through the VPN). This needs verification.
  - Running it next to an installed Tailscale.app is a conflict (two utun
    owners, DNS); the coexist/harness logic must detect it.
  - DNS: both daemons use `scutil` resolvers, so precedence needs testing.

## 4. UI and packaging

GPUI is native on macOS, and the tray works through `tray-icon`. To ship:

- Build a `.app` bundle with `Info.plist` and `LSUIElement` for tray-only
  mode, and a universal (arm64 plus x86_64) build.
- Sign with a Developer ID (hardened runtime) and notarize with
  `notarytool`/`stapler`.
- Install with a `.pkg` that runs postinstall steps: install the
  LaunchDaemons for burrow-service, burrow-vpnd and tailscaled, and create
  the operator group (`dseditgroup`).
- Alternatively, ship an `SMAppService` daemon (macOS 13+) embedded in the
  app. This avoids a pkg, but the user must approve it in Login Items.

## 5. Phased plan

| # | Phase | Effort |
|---|---|---|
| 0 | Fix `main.rs:40`; make the exploratory CI job green, then gating for core, proto, cli and ui | 0.5–1 d |
| 1 | `Os::MacOs` and fixes to `/var/run`, prefs and harness; CLI and UI run against a remote or mock service (`BURROW_IPC_ENDPOINT`) | 2–3 d |
| 2 | Harness mode on macOS: detect and control installed Mullvad and Tailscale apps (no guarantees) | 3–5 d |
| 3 | Owned service runtime: launchd, acl groups, libproc, uplink watcher, tailscaled-on-utun supervisor | 1.5–2 wk |
| 4 | Fork patches for macOS: pf mesh guard, routing, anchor rename, verifier; leak-test harness on macOS | 3–5 wk (largest risk) |
| 5 | Packaging: .app, signing, notarization, pkg or SMAppService, uninstall | 1–2 wk (plus Apple account setup) |
