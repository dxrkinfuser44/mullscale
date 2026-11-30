# Burrow

Burrow is an experimental VPN and mesh coordination project. **Do not rely on
it to protect traffic, and do not replace or disable a working VPN based on
Burrow's status display.**

## Current status

- Linux Mode A and shielded-underlay Mode C have policy code, but neither has
  passed real-machine or physical-interface leak tests. Modes B and D are
  refused by the service because their required transitions are not implemented.
- On Ubuntu 26.04 under WSL2 (2026-11-29) the unit tests passed, the patched
  daemon built, and install, service start-up, blocking while logged out and
  uninstall worked. Account login, connecting, any mode becoming active, reboot
  behaviour and packages are untested.
- The network leak tests in `tests/linux/` do not run yet: they stop at service
  start-up, and their fake relay is a UDP echo that the daemon cannot connect to.
- On Windows, Burrow controls installed Mullvad and Tailscale apps; it does not
  enforce routing modes or verify protection. Connect, disconnect, location,
  LAN access and lockdown were checked against a real install; turning the mesh
  app on or off and exit nodes were not.
- Dual-boot device sharing has core data structures, but daemon RPC operations
  are incomplete and sharing does not work end to end.
- Bundled daemon checksums remain unpinned.

The fail-closed Linux services can block all network traffic if enabled when
daemon startup or account login fails. Do not enable them on a machine you need
to stay online; see [installer guidance](installer/README.md).

## Development checks

```text
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
```

These checks do not prove leak-free routing. The release-blocking platform and
security gates are tracked in [the threat model](docs/security/threat-model.md)
and [the current security review](docs/security/review-2026-11-29.md).

## Windows: side-by-side with installed Mullvad/Tailscale

> **Warning:** not yet run on a real machine; test only in a VM.

`burrow-service service-run --backend owned` runs Burrow's Windows service with its own tunnel backend, so it can sit alongside an installed Mullvad or Tailscale client instead of taking over their drivers or services.

- Design: [docs/design/side-by-side.md](docs/design/side-by-side.md)
- Current state and next steps: [docs/HANDOFF.md](docs/HANDOFF.md)
- VM test harness: [docs/testing/windows-vm-harness.md](docs/testing/windows-vm-harness.md)
