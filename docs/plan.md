# Burrow implementation plan

## Source of truth and starting point

The attached build plan is authoritative. The repository is a starting codebase to inspect for reusable behavior and assets; its existing choices do not override the specification. In particular, implement the specified GPUI desktop UI and separate privileged Rust service. Treat the current Tauri/React frontend and its in-process daemon manager as prototype code to migrate from or replace, not as reasons to change the target architecture.

The target is **Burrow** (working name): a Windows and Linux desktop app that runs a lightly patched, pinned Mullvad daemon and an unmodified `tailscaled`, coordinated by `burrow-service`. The service owns combined state and is the only client of the daemons; GPUI, tray, and CLI are unprivileged clients of `burrow.proto`. The Mullvad fork's small patch series adds `MeshIntegration`, `SetMeshIntegration`, tailnet permits/routing, and Burrow-specific service/data names. The build remains GPL-3, and product branding must avoid Mullvad/Tailscale trademarks.

The existing repository has a substantial React/Tauri app, a Windows-oriented Rust/Tauri backend, and an empty root Cargo manifest. Use an initial codebase pass to map portable types, commands, visual assets, and tests into the specified structure. Do not retain direct GUI ownership of VPN daemon lifecycles or substitute the existing Tauri UI for GPUI.

## Implementation sequence

1. **Foundation and repository mapping.** Map existing implementation to the target Rust workspace; identify what can be reused versus retired. Establish GPL-3 licensing, pinned Mullvad source/revision, patch workflow, and product naming before importing upstream code.
2. **Security foundation.** Threat-model the privileged service, daemon IPC, routing/firewall transitions, updater, SSID profile matching, split-tunnel selectors, diagnostics, and supply chain. Define abuse cases and security acceptance tests before implementation; carry the threat model through each phase.
3. **P0 · Feasibility spikes.** On Linux, manually prove Mode A with nftables and policy routing; on Windows, prototype the WFP permit patch. Verify Tailscale underlay routing, route priorities and fwmark collisions, DNS behavior, netfilter compatibility, and MTU. Separately spike a pinned-GPUI window, tray icon, and tonic client against a stub service. **Gate:** tailnet ping works with Mullvad lockdown on both OSes and physical-interface capture confirms no leaks. Resolve any failed assumptions before proceeding.
4. **P1 · Linux core and service.** Add the pinned Mullvad submodule and small patch series; implement `SetMeshIntegration`, `burrow-service`, orchestrator state machine and fail-closed ordering, tailscaled supervision/LocalAPI, `burrow.proto`, and the `burrow` CLI. Deliver Linux Modes A/B and namespace-based leak tests. **Gate:** A/B pass leak tests via CLI on Ubuntu, Debian, Fedora, and Arch.
5. **P2 · GPUI MVP.** Build the unprivileged GPUI app pinned to an exact Zed revision, with gpui-component behind a thin UI module. Implement Home, Locations, Tailnet, Settings, IPC state streaming, tray menu, themes, and keyboard actions, following Burrow's visual direction (below) throughout the app. Test Linux Wayland/X11 and Windows rendering. **Gate:** daily-driver Linux MVP with at least half of daemon settings reachable.
6. **P3 · Windows core.** Implement the patched WFP permits, adapter-LUID tracking and refresh, tailscaled adopt-or-install flow, Mode B split-tunnel integration, Windows service behavior, and MSI/Hyper-V test prototype. **Gate:** Windows passes leak and chaos suites.
7. **P4 · Feature parity and QoL.** Complete Mullvad/Tailscale feature coverage and Modes C/D; add per-network auto mode, per-SSID routing/protocol profiles, IP/CIDR and executable-file split-tunnel selectors, path inspector, leak panel, diagnostics, notifications, and parity checks generated from management RPC and LocalAPI method lists. **Gate:** coverage check reaches 100% and cross-platform chaos tests pass.
8. **P5 · Hardening and release.** Add upstream-drift and compatibility CI, `cargo deny`/`cargo audit`, checksum verification, reproducible-build work where supported, signed updates, and deb/rpm/AUR/MSI packaging. Document operational/security behavior. **Gate:** beta issues triaged and no open leak bugs before v1.0.

## UI visual direction

Burrow's own design direction, specified in `docs/design/ui/design-tokens.toml` and `docs/design/ui/screens.md`, has three pillars:

- **Onboarding:** an obsidian void with a central medallion and six-pair neon signal traces that animate toward it.
- **Main-app background:** a low-contrast monochrome ordered-dither ambient texture behind the shell.
- **Object assets:** an editorial serif with mono metadata, plus brushed-chrome sculptural objects (star, torus, pill, seal) rendered offline by `burrow-assetgen`.
- Extend the same visual language (layout, typography, color, spacing, and icon/illustration treatment) consistently to every remaining screen. Decorative elements must never undermine security clarity or accessibility.

## Network profiles and split tunnelling

- Add per-network profiles keyed to the observed Wi-Fi SSID, with an explicit Mullvad tunnel protocol choice and, where configured, a routing mode. Support user-selected auto-application on network changes; unknown networks default to Mode A and the strongest protection settings.
- SSID matching is a convenience trigger, **not an identity or security boundary**: SSIDs can be spoofed. Never disable lockdown or silently permit direct underlay based only on an SSID. Any profile that selects a weaker mode must be explicitly configured and confirmed, visibly surfaced when active, and must preserve the fail-closed behavior.
- Extend split-tunnel rules to support IP addresses/CIDRs and executable files/paths, independently and in combination. Define deterministic include/exclude semantics, precedence, validation, and UI explanation before implementing platform-specific enforcement. Reject malformed or ambiguous rules rather than broadening an exclusion.
- Bind selectors to validated network/process identities where the OS supports it; treat path changes and process restarts as policy events. Do not let generic app exclusions exempt `burrow-service`, Mullvad's firewall enforcement, or Mode A tailscaled underlay. Test rule overlap, identity changes, network transitions, and leak behavior on Linux and Windows.

## Requested implementation roles

- UI design and implementation subagents: **Gemini 4 Hydrogen** and **Opus 5.5 Medium**.
- Other implementation: **Copilot Auto** and **Opus 5.5 High** only; use **Sonnet 5.5 Medium** subagents only for bounded mundane tasks.
- Confirm exact provider/model availability before execution. If any requested model cannot be selected, pause and ask rather than silently substituting another model. Keep security-sensitive design, policy, and review work with the main implementation owners.

## Safety and verification constraints

- Modes A–D are required outcomes; prioritize proving A, then implement A/B before C/D.
- Fail closed: apply and verify Mullvad firewall mesh policy before starting tailscaled; if policy application or health verification fails, maintain Mullvad's blocked state and stop tailscaled.
- The primary Mode A leak test is a physical-interface packet capture showing only WireGuard traffic to the Mullvad relay while tailnet activity is exercised.
- Test state transitions independently of network access; add Linux namespace integration, Windows WFP/packet-capture integration, and recovery/chaos tests at their respective phases.
- Security is a release-blocking property across every phase: least privilege and explicit IPC ACLs; strict validation of profile, route, CIDR, and process selectors; no secrets in logs or diagnostics; signed/verified binaries and updates; and security review plus adversarial failure-path tests for each platform policy change.
- Companion mode with the official Mullvad app is Linux-only, weaker-guarantee, and optional; it must not be presented as equivalent to fork-lite.
- Resolve licensing, trademark, Windows driver-signing, and upstream-version constraints before packaging or bundling.

## Planning status

**Wave 1 (contracts) — done, not yet committed.** These are pure contracts and logic; platform enforcement and live daemon integration are still in progress.

* Root `Cargo.toml` is now a virtual workspace (resolver 3, edition 2024, `GPL-3.0-only`, shared dependencies and lints with `unsafe_code` forbidden). Members: `burrow-proto`, `burrow-core`, `burrow-service`, `burrow-cli`, `burrow-ui`. The legacy Tauri app is excluded and untouched. Added `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `deny.toml`.
* `burrow-proto`: `proto/burrow.proto` (`burrow.v1`) covering state/event streams, connection lifecycle, routing modes, relays/location, mesh integration, tailnet, settings, per-SSID profiles, split-tunnel CRUD and validation, path inspector, leak check and diagnostics; built with pure-Rust `protox` + tonic; strict core↔wire conversions.
* `burrow-core`: routing modes A–D, the fail-closed orchestrator state machine (property-tested against arbitrary crash/restart/chaos sequences), network profiles, split-tunnel validation/analysis/evaluation and executable-identity policy events, and secret redaction.
* Design docs: `docs/design/architecture.md` (crate map, contracts, legacy retire/reuse map), `docs/design/modes.md` (mode semantics, pipeline, **explicit assumptions for the under-specified Modes B–D**), `docs/design/split-tunnel.md`.
* Gates: core and protocol tests pass (91 total on the current checkout). Earlier wave reported `cargo fmt` and `cargo clippy --workspace --all-targets -- -D warnings` passing. `cargo deny check` has not been run (cargo-deny is not installed on this host).

**Wave 2 (service, UI, CLI, Mullvad fork) — in progress.** Agents are implementing the Linux service, CLI, GPUI app, and pinned Mullvad patch series. The service workspace test currently needs its binary entry point to land before it can run.

**Runtime safety gate — deferred, not waived.** Per the user's request, do not run network/firewall simulations for now. This host has WSL1 only and no Docker/Hyper-V test environment; the two-platform lockdown/packet-capture P0 gate remains unverified and is still release-blocking. Continue code, unit, compile, and static checks without touching the host network/firewall.

Open decisions: confirm the Mode B–D definitions and conservative choices in `docs/design/modes.md`; confirm the Burrow-renamed daemon binary names in the split-tunnel protected-component denylist.
