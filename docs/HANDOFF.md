# Burrow handoff (2026-11-30, updated same day)

## Update: branches merged (`claude/confident-bell-9r7j5v`)

Steps 1 and 2 below are done:

* Merged `t3/windows-job-spawn-state-owner`, `t3/windows-scripts-redact-device-ids`
  (includes `t3/burrow-ui-device-share-block-reasons`, the run-matrix name
  fixes and the redacting `UiCommand` Debug), `t3/burrow-device-adopt-tests`,
  `t3/gitattributes-force-lf-line-endings`, `t3/windows-ci-ps1-parse`,
  `t3/windows-side-by-side-readme`, `t3/backend-info-mode-availability`,
  `t3/mesh-target-installed-tailscale`. Fallout fixed (see git log):
  installed-target refusals now sit in `policy::installed_target_refusal`
  on top of `burrow_core::backend::mode_availability`; Windows runtime
  flavour binding; `all_modes` order; CP1252 byte in burrow-core.
* `third_party/mullvadvpn-app` pointer restored to `PINNED_REV` (the last
  commit had recorded an unfetchable fork commit).
* Step 2 checked: `tests/windows/run-matrix.ps1` commands match `burrow --help`
  and every `packaging/windows/burrow.wxs` source matches what the build and
  fetch scripts stage.
* `xattr` 0.2.3 vendored with a one-line fix (`vendor/README.md`): Linux and
  macOS builds of burrow-ui were broken by libc 0.2.190+.
* CI runs on `claude/**` pushes, fetches only the needed upstream paths
  (`scripts/ci/fetch-upstream-sparse.sh`, patched), and has an exploratory
  macOS job. macOS findings: `docs/design/macos.md`.
* burrow-ui: all animations, the dither background and the metal frame
  player removed; static, event-driven rendering; background IPC pacing
  (`docs/design/ui/perf.md`).

Steps 3 and most of 4 now run on a disposable GitHub Windows runner
(`.github/workflows/windows-e2e.yml`): daemon + MSI build, install, fail-closed,
side by side with stock Mullvad/Tailscale, uninstall: 101/101 checks pass.
Results and the bugs this found: `docs/testing/verification-2026-11-30.md`.
Linux has the same kind of CI proof: `tests/linux/ci/e2e.sh` runs the patched
daemon under burrow-service in network namespaces (38 checks). CI, Security
(cargo-deny), Linux and Windows end-to-end workflows all run on `claude/**`.

Still open, and why:
* Reviewed daemon digest in `packaging/checksums.toml`: an owner review
  gate by design (CI builds use `-AllowUnreviewedForCiTest`, which marks the
  MSI UNREVIEWED-CI-TEST).
* A connected tunnel (L1–L3, Mode A traffic through the tunnel, tailscaled
  supervised while protected): needs a VPN account on a test machine.
* Step 6 product features (Mode B on Windows, Mode D beyond proxy-only,
  vault sync): unbuilt features, refused with a clear reason today.
* `tests/linux/tests/0*.sh`: scenario scripts that need a connected relay.


Read this first when picking the project up again (by hand, or with another
agent such as Gemini 4 Hydrogen via Copilot). Design docs it relies on:
`docs/design/side-by-side.md`, `docs/design/dual-boot-device.md` (section 9),
`docs/design/modes.md`, `docs/design/harness-detect.md`.

## Rules the owner set

* Windows only for now: do nothing Linux/WSL-related.
* Keep cargo build output under 5 GB: `pwsh -File scripts/target-guard.ps1`
  after builds (cleans the largest tree first). Build with
  `CARGO_PROFILE_DEV_DEBUG=0`.
* Never disturb the installed Mullvad VPN and Tailscale apps (side-by-side.md §1).
* Never run a tunnel on the owner's PC: use a Hyper-V VM (tests/windows/).

## State of `burrow-base`

Done, unit-tested, **not run on a real machine**:

| Area | Where |
|---|---|
| Fork patches 0012 (separate WFP GUIDs/adapters/split-tunnel driver from a stock install), 0013 (device lease), 0014 (lease fixes) | `patches/mullvad/` |
| Windows owned backend: `burrow-service service-run --backend owned`, BurrowVpnd supervision, burrow-tailnetd child (userspace while stock Tailscale is installed), read-only arbiter (`ExternalVpnActive`), WFP live verifier | `crates/burrow-service/src/{runtime_windows,coexist,scm,policy/windows}.rs`, `tailscale/supervisor_windows.rs`, `crates/burrow-winsys/src/owned.rs` |
| Device lease in the service: lease taken before every connect, `DeviceShareBlocked`, `burrow device share adopt [--from-installed-app]` | `driver.rs`, `server/mod.rs`, `share.rs`, `burrow-cli` |
| Windows packaging (MSI layout, build/fetch scripts) | `packaging/windows/`, `scripts/build-mullvad-daemon.ps1`, `scripts/ci/fetch-tailscaled.ps1`, `installer/` |
| VM test harness (S1–S7, L1–L3) | `tests/windows/`, `docs/testing/windows-vm-harness.md` |

Last full check (before the packaging/harness/0014 merges, which touched no
Rust): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets
-- -D warnings`, `cargo test --workspace` (382 passed) on Windows.

## Unmerged work branches (pushed to origin)

These were still in progress when the session ended. Each has at least one
commit. Merge, then run fmt + clippy + tests:

| Branch | Content |
|---|---|
| `t3/windows-job-spawn-state-owner` | tailscaled spawned suspended into the kill-on-close job; `%ProgramData%\Burrow` owner check |
| `t3/burrow-ui-device-share-block-reasons` | UI text for `ExternalVpnActive`/`DeviceShareBlocked`, Settings "Shared device" card (complete). Review: `tests/smoke.rs` now skips lines tagged `// ui-names-provider:`; `UiCommand` derives `Debug` and would print the device id: give it a redacting `Debug` |
| `t3/burrow-device-adopt-tests` | AdoptDevice server tests (CLI + arbiter driver tests may be missing) |

## Next steps toward "fully functional" (in order)

1. Merge the three branches above; fix fmt/clippy/test fallout.
2. Fix command names assumed by `tests/windows/run-matrix.ps1` against the
   real CLI (`burrow --help`) and install paths in `packaging/windows/burrow.wxs`.
3. Get a Windows build box/VM with Visual Studio Build Tools (MSVC C++ +
   MSBuild), protoc (`PROTOC` env; protoc 29.3 win64 zip from the protobuf
   releases), and WiX. Run `scripts/build-mullvad-daemon.ps1`, then
   `scripts/ci/fetch-tailscaled.ps1`, then `packaging/windows/build-msi.ps1`.
   Add the reviewed daemon hash to `packaging/checksums.toml`.
4. Build the Hyper-V VM (`tests/windows/host/New-TestVM.ps1`), install stock
   Mullvad + Tailscale + the MSI, and run `tests/windows/run-matrix.ps1`.
   Expect to adjust the `netsh wfp` XML field names and pktmon parsing.
5. Lease scenarios L1–L3 need a real Mullvad account (uses no extra slot).
6. Open features: Mode B on Windows (refused today), mesh permits so the
   *installed* Tailscale keeps working inside Burrow's tunnel, Mode D is
   "proxy only" in userspace flavour, vault sync (optional).

## Not committed on purpose

* `third_party/mullvadvpn-app` submodule pointer: the fork commits live only
  in this PC's submodule; `patches/mullvad/*.patch` is the source of truth
  (`scripts/refresh-patches.ps1` regenerates them, `scripts/ci/apply-patches.sh`
  / `build-mullvad-daemon.ps1` apply them).
* `docs/perf/`: machine-specific performance data.
