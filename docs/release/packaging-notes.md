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

### Windows MSI (`packaging/windows/`)
- `packaging/windows/burrow.wxs` targets **WiX Toolset v4** (`http://wixtoolset.org/schemas/v4/wxs`).
- Installs `burrow-service.exe` as an auto-start `LocalSystem` Windows service (`BurrowService`), `burrow.exe` (added to system `PATH`), `burrow-ui.exe` (with Start Menu shortcut), and bundled daemons under `Program Files\Burrow\daemons\`.
- `packaging/windows/build-msi.ps1` orchestrates checksum verification, reproducible Cargo build, and `wix build`.

### Systemd Hardening (`packaging/systemd/burrow-service.service`)
`burrow-service` runs with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, and `CapabilityBoundingSet` restricted to `CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE`, with writable paths limited to `/run/burrow`, `/var/lib/burrow`, and `/var/log/burrow`.
