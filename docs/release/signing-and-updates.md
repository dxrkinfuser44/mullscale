# Burrow Signing & Update Design

This document defines the release signing, key management, and rollback-resistant update architecture for Burrow, aligned with the [Burrow Security Threat Model](../security/threat-model.md).

## Threat Model & Invariants

1. **Service-enforced verification:** All update metadata and artifact verification MUST occur inside the privileged `burrow-service`. Unprivileged clients (`burrow-ui`, tray, `burrow` CLI) may trigger an update check or display status, but MUST NEVER download, verify, or apply updates on behalf of the service or bypass service-side signature checks.
2. **Fail-closed behavior:** Unsigned, expired, malformed, checksum-mismatched, or version-regressing update artifacts MUST be rejected before staging or execution.
3. **Network safety during updates:** Update downloads must respect active VPN/lockdown policy; an update check or download must never bypass Mode A firewall rules.

## Signed Updates

### Metadata & Artifact Format

Each release publishes:
- Release artifacts (`.deb`, `.rpm`, `.pkg.tar.zst`, `.msi`, or standalone tarballs/installers)
- A canonical JSON manifest (`release-manifest.json`) containing:
  - `schema_version`: integer (`1`)
  - `product`: `"burrow"`
  - `version`: SemVer string (e.g., `"0.1.0"`)
  - `security_epoch`: strictly monotonic unsigned integer (`u64`) for rollback protection
  - `published_at`: RFC 3339 UTC timestamp
  - `expires_at`: RFC 3339 UTC timestamp (bounds metadata freshness to mitigate freeze attacks)
  - `artifacts`: array of `{ target, format, filename, size_bytes, sha256 }`
- A detached **Ed25519** signature (`release-manifest.json.sig`, Minisign-compatible or raw Ed25519 over canonical manifest bytes) signed by the active release signing key.

### Verification Flow in `burrow-service`

1. Fetch `release-manifest.json` and `release-manifest.json.sig`.
2. Verify the Ed25519 signature against the pinned public key(s) embedded in `burrow-service` (with key-ID matching).
3. Verify `expires_at > now()` (using monotonic/wall clock sanity bounds) to prevent replay of stale manifests.
4. Verify rollback protection: `manifest.security_epoch >= persisted_min_epoch` AND `semver(manifest.version) > current_version` (unless `security_epoch` explicitly increments for a same-version hotfix).
5. Stream the target artifact to a root/LocalSystem-owned staging directory (`0700`), computing SHA-256 and verifying exact `size_bytes` and `sha256` match.
6. On Windows, additionally verify the Authenticode signature of the `.msi` and bundled executables via `WinVerifyTrust` before invoking `msiexec`.
7. Atomically commit the new `security_epoch` only after the update is verified and applied.

## Key Handling & Rotation

- **Root / Offline Key:** An offline Ed25519 root key (stored on air-gapped hardware / YubiKey) signs key-rotation manifests authorizing intermediate release-signing keys.
- **Release Signing Key:** Hardware-backed (HSM / cloud KMS / YubiKey PIV) Ed25519 key used in the release pipeline after reproducible-build verification. Never stored as a plaintext repository secret.
- **Key Rotation & Revocation:**
  - `burrow-service` embeds a keyring of valid public keys (current + next) and a minimum-key-epoch.
  - Compromise recovery ships an emergency key-rotation manifest signed by the offline root key, revoking the compromised key ID and bumping `security_epoch`.

## Rollback Protection

- `burrow-service` persists `min_security_epoch` in privileged state (`/var/lib/burrow/update-state.json` on Linux with `0600` root ownership; `HKLM\SOFTWARE\Burrow\Update\MinSecurityEpoch` ACL'd to `SYSTEM` on Windows).
- Any manifest with `security_epoch < min_security_epoch` is rejected unconditionally.
- Package managers (`apt`, `dnf`, `pacman`) and Windows Installer (`<MajorUpgrade DowngradeErrorMessage=... />` in `packaging/windows/burrow.wxs`) provide secondary OS-level downgrade protection.
