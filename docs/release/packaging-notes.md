# Burrow Packaging & Reproducible Build Notes

## Bundled Third-Party Binary Verification

Burrow bundles two external daemons alongside `burrow-service`, `burrow` (CLI), and `burrow-ui`:
- `tailscaled` (unmodified upstream Tailscale daemon)
- `burrow-mullvad-daemon` (lightly patched Mullvad daemon built from `third_party/mullvadvpn-app` + `patches/mullvad/`)

All packaging pipelines **must** verify staged third-party binaries against `packaging/checksums.toml` before building packages:

- Linux / macOS:
  ```bash
  bash scripts/ci/verify-checksums.sh --target x86_64-unknown-linux-gnu --dir target/bundle/x86_64-unknown-linux-gnu
  ```
- Windows:
  ```powershell
  .\scripts\ci\verify-checksums.ps1 -Target x86_64-pc-windows-msvc -StagingDir target\bundle\x86_64-pc-windows-msvc
  ```

Verification fails closed if any file is missing, if `sha256` is unpinned/malformed, or if the SHA-256 digest does not match.

## Reproducible Builds

Release builds use `scripts/ci/repro-env.sh` (Linux) or `scripts/ci/repro-env.ps1` (Windows):
- `SOURCE_DATE_EPOCH`: derived from the latest git commit timestamp (`git log -1 --format=%ct`) or fallback constant.
- `CARGO_INCREMENTAL=0`: disables incremental compilation artifacts.
- `RUSTFLAGS`: sets `--remap-path-prefix` for the repository root (`/build/burrow`), Cargo home (`/build/cargo`), and rustc sysroot (`/build/rustc`) to eliminate host path leakage.
- `--locked`: enforces exact `Cargo.lock` dependency resolution.

## Platform Packages

### Debian / Ubuntu (`packaging/deb/`)
- `packaging/deb/debian/` provides standard `dpkg-buildpackage` rules (`rules`, `control`, `postinst`, `prerm`), calling `repro-env.sh` and `verify-checksums.sh` during `override_dh_auto_build`.
- `packaging/deb/cargo-deb.toml` provides the `[package.metadata.deb]` snippet for `cargo-deb`.

### RPM (`packaging/rpm/burrow.spec`)
- Supports `x86_64` and `aarch64`.
- Sources `scripts/ci/repro-env.sh`, runs `scripts/ci/verify-checksums.sh`, builds with `--locked`, and installs binaries to `/usr/bin`, bundled daemons to `/usr/libexec/burrow/`, and the systemd unit to `%{_unitdir}/burrow-service.service`.

### Arch Linux AUR (`packaging/aur/PKGBUILD`)
- Builds with `--frozen` after `cargo fetch --locked` and `verify-checksums.sh` in `prepare()`.
- Installs binaries to `/usr/bin`, bundled daemons to `/usr/lib/burrow/`, and the systemd unit to `/usr/lib/systemd/system/burrow-service.service`.

### Windows MSI (`packaging/windows/`): side-by-side owned layout
- `packaging/windows/burrow.wxs` targets **WiX Toolset v4**. `packaging/windows/build-msi.ps1` verifies checksums, builds with `repro-env.ps1` and `--locked`, and runs `wix build` with `BundleDir` defaulting to `dist\windows`.
- Staging (`dist\windows\`):
  - `scripts\build-mullvad-daemon.ps1`: applies `patches/mullvad/*.patch` with `git am` to a throwaway clone of the submodule at `PINNED_REV`, checks prerequisites (rustup + the toolchain/`x86_64-pc-windows-msvc` target upstream pins, MSBuild with MSVC x64 C++ tools via `vswhere`, `$env:PROTOC`, Mullvad's `dist-assets/binaries` with `wireguard-nt/wireguard.dll`, `wintun/wintun.dll` and `mullvad-split-tunnel.sys`, plus the `windows/libwfp` and `windows/windows-libraries` submodules winfw needs) and stops with install instructions when one is missing, builds `winfw.dll` (MSBuild) and `mullvad-daemon` + `mullvad-setup` (cargo, release), and stages `burrow-mullvad-daemon.exe`, `burrow-mullvad-setup.exe`, `winfw.dll`, `wireguard.dll`, `wintun.dll`, `mullvad-split-tunnel.sys` (staged, not shipped) and an `.attestation`. It installs nothing system-wide. `-ApplyOnly` checks the series only.
  - `scripts\ci\fetch-tailscaled.ps1`: downloads `tailscale-setup-<version>-amd64.msi` at the Windows pin in `packaging/checksums.toml` (**1.104.5**, must be in `SUPPORTED_TAILSCALE_VERSIONS`), checks `msi_sha256`, extracts with `msiexec /a` (administrative image, nothing installed), checks the Authenticode signature and `sha256` of `tailscaled.exe`, and stages it. It fails on any placeholder digest. The Linux tailscaled pin (`[upstream.tailscaled]`, 1.82.0) is separate and unchanged.
- Installed layout:

  | Path | Contents |
  |---|---|
  | `Program Files\Burrow\` | `burrow-service.exe`, `burrow.exe` (on `PATH`), `burrow-ui.exe` (Start menu), `tailscaled.exe` (burrow-service's default `--tailscaled`: next to its exe), `LICENSE.txt` |
  | `Program Files\Burrow\resources\` | `burrow-mullvad-daemon.exe`, `burrow-mullvad-setup.exe`, `winfw.dll`, `wireguard.dll`, `wintun.dll` (the daemon's resource dir, as patch 0012 expects) |
  | `ProgramData\Burrow\` | burrow-service state and tailnetd state; SDDL `O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (SYSTEM and Administrators only, inheritance cut) |
  | `ProgramData\Burrow VPN Daemon\` | created by BurrowVpnd itself (patch 0001): settings, `device-share.json`, logs, cache |

- Services (both `LocalSystem`, manual start, not started by the installer):
  - `burrow-service`: `burrow-service.exe service-run --backend owned`.
  - `BurrowVpnd` ("Burrow VPN Daemon", the name from patch 0001): `burrow-mullvad-daemon.exe --run-as-service`; started by burrow-service (`adopt_or_start`).
  - tailscaled is **not** a service: under SCM it always runs as `Tailscale`. burrow-service runs it as a child process (`side-by-side.md` 2.2).
- Uninstall (full removal only, never on a major upgrade): `StopServices` stops both Burrow services; then the fork's `burrow-mullvad-setup.exe reset-firewall` (only Burrow's own WFP GUIDs after 0012; failure aborts the uninstall so no Burrow block filter is orphaned); then `remove-device` **only if** `ProgramData\Burrow VPN Daemon\device-share.json` does not exist (AppSearch property `BURROW_SHARE_RECORD`); then the services and files are removed. `ProgramData\Burrow` stays while it holds state.
- Dev path: `installer\install.ps1 -Owned` (elevated) does the same from `dist\windows` with `sc.exe`, and `uninstall.ps1` runs the same teardown. Without `-Owned` the script still registers no service (harness backend).

#### Do-not-disturb rules (Windows)
Burrow's installer, uninstaller and dev scripts must never:
- run any `mullvad-setup driver remove …` subcommand (`split-tunnel`, `wg-nt`, `wg-nt-abandoned`, `wintun`, `wintun-abandoned-device`): they delete drivers and adapters the installed app also uses;
- stop, start, reconfigure or delete the `MullvadVPN` or `Tailscale` services, or the `mullvad-split-tunnel` driver service (Burrow does not ship that driver; patch 0012 refuses to re-point another install's copy);
- read, write or delete `Program Files\Mullvad VPN`, `Program Files\Tailscale`, `ProgramData\Mullvad VPN`, `ProgramData\Tailscale` or the `HKLM\SOFTWARE\Tailscale IPN` key;
- run `remove-device` while a share record exists (the device is also used by another install, `dual-boot-device.md`);
- run the stock app's `mullvad-setup`: only Burrow's fork (`resources\burrow-mullvad-setup.exe`), whose `reset-firewall` touches only Burrow's GUIDs.
Service matching in `uninstall.ps1` is by Burrow's own names **and** by the binary path being inside the Burrow install folder.

Not verified on a machine: no MSBuild here, so the daemon build, `wix build` and the install/uninstall flows have only been checked by parsing and inspection. The `burrow-mullvad-daemon.exe` digest stays `UNPINNED_REPLACE_WITH_VERIFIED_SHA256`, so `verify-checksums.ps1` (and the MSI build) fail closed until a reviewed build is pinned.

CI test builds only: `.github/workflows/windows-e2e.yml` builds the MSI with
`build-msi.ps1 -AllowUnreviewedForCiTest`, which passes the same switch to
`verify-checksums.ps1`. Entries that are still the `UNPINNED_...` placeholder
are then accepted and their computed digest is printed (`UNREVIEWED: <file>
(<sha256>)` plus a workflow warning) instead of failing; pinned entries are
still checked exactly and missing files still fail. The MSI is named
`burrow-<version>-<target>-UNREVIEWED-CI-TEST.msi`. Never use the switch for a
release; release builds run without it and fail closed as described above.
### Systemd Hardening (`packaging/systemd/burrow-service.service`)
`burrow-service` runs with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, and `CapabilityBoundingSet` restricted to `CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE`, with writable paths limited to `/run/burrow`, `/var/lib/burrow`, and `/var/log/burrow`.
