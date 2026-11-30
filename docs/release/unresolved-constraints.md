# Unresolved Release & Packaging Constraints

Per `docs/plan.md`, the following constraints remain open and **must** be resolved before public binary distribution or v1.0 release:

1. **Windows Driver & Binary Code Signing**
   - Bundled WireGuard/Wintun/WFP kernel components (e.g., Wintun / WireGuardNT or any WFP callout driver used by the patched Mullvad daemon) require an **EV Code Signing Certificate** and Microsoft Hardware Dev Center attestation signing to load on Windows 10/11 with Secure Boot enabled.
   - The `.msi` installer (`burrow-*.msi`) and user-mode executables (`burrow-service.exe`, `burrow.exe`, `burrow-ui.exe`) require Authenticode signing to avoid SmartScreen blocks and to support `WinVerifyTrust` checks in the self-updater.

2. **Trademark & Product Branding**
   - Product branding must remain strictly **Burrow** (`burrow-service`, `burrow`, `burrow-ui`, `BurrowService`).
   - All Windows service names, named pipes, Linux systemd unit names, Unix sockets, config/state directories, and UI strings must avoid infringing on **Mullvad** or **Tailscale** trademarks or implying official endorsement by Mullvad VPN AB or Tailscale Inc.
   - Audit `third_party/mullvadvpn-app` patches (`patches/mullvad/`) to ensure daemon names, pipe/socket paths, and user-facing strings use Burrow identifiers.

3. **Licensing & Source Distribution Compliance**
   - Burrow and the patched Mullvad daemon are licensed under **GPL-3.0-only** (`LICENSE`).
   - `tailscaled` is licensed under **BSD-3-Clause** (compatible with GPL-3.0-only when bundled/distributed alongside GPL-3.0-only components, provided BSD-3-Clause copyright notices are preserved).
   - Distributing binaries triggers GPL-3.0 Section 6 obligations: every release must ship or offer the **Complete Corresponding Source** (including the exact pinned `third_party/mullvadvpn-app` commit, `patches/mullvad/`, and `tailscaled` source/build metadata) and preserve `LICENSE` and third-party notices in all packages.

4. **Checksum Pinning & Upstream Drift**
   - The x86_64 and aarch64 Linux `tailscaled` binaries and are pinned to binaries extracted from official Tailscale 1.82.0 packages; the x86_64 Windows `tailscaled.exe` is pinned to the official signed 1.104.5 MSI (the version burrow-service supports on Windows). All three patched `burrow-mullvad-daemon` digests remain `UNPINNED_REPLACE_WITH_VERIFIED_SHA256`, intentionally keeping packaging fail-closed until reproducible, source-attested builds are available.
   - `patches/mullvad/` and `tests/linux/` are owned by parallel implementation phases (P1/P3); `upstream-drift.yml` and `leak-tests.yml` will activate against them once populated.
