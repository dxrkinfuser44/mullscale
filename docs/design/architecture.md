# Burrow architecture

Status: Wave 1 (contracts). Companion documents: [`modes.md`](modes.md), [`split-tunnel.md`](split-tunnel.md), [`../security/threat-model.md`](../security/threat-model.md), [`../plan.md`](../plan.md).

## Process model

```
 unprivileged                         privileged
┌──────────────┐  burrow.v1 gRPC   ┌────────────────────────────┐  management RPC  ┌──────────────────────┐
│ burrow-ui    │  over local IPC   │ burrow-service             │ ───────────────▶ │ patched VPN daemon   │
│ (GPUI, tray) │ ────────────────▶ │  · owns combined state     │                  │ (pinned fork; adds   │
├──────────────┤  Unix socket w/   │  · drives Orchestrator     │  LocalAPI        │  SetMeshIntegration) │
│ burrow (CLI) │  owner/group ACL; │  · enforces policy via     │ ───────────────▶ ├──────────────────────┤
└──────────────┘  named pipe DACL  │    platform layer          │                  │ tailscaled (stock)   │
                                   └────────────────────────────┘                  └──────────────────────┘
```

* `burrow-service` is the **only** client of both daemons. UI, tray and CLI never talk to a daemon directly.
* Every mutating RPC is authorized per call (explicit IPC ACLs). All inputs are validated with `burrow-core` before use.
* Policy decisions are made by pure code in `burrow-core`; `burrow-service` executes them and reports results back as events.

## Crate map

| Crate | Kind | Privilege | Responsibility | `unsafe` |
|---|---|---|---|---|
| `crates/burrow-core` | lib | none (pure) | Routing modes, orchestrator state machine, network profiles, split-tunnel validation/evaluation/identity, redaction. No I/O, no clock, no OS calls. | forbidden |
| `crates/burrow-proto` | lib | none | `proto/burrow.proto` (`burrow.v1`), generated prost/tonic code (`burrow_proto::v1`), strict core↔wire conversions (`burrow_proto::convert`). Built with pure-Rust `protox` (no system `protoc`). | forbidden |
| `crates/burrow-service` | lib (+ bin later) | root / SYSTEM | Daemon supervision (VPN daemon, tailscaled adopt-or-install), executes `orchestrator::Action`s, platform enforcement (nftables/policy routing on Linux, WFP on Windows), IPC server + ACLs, persistence, diagnostics export. | forbidden by default; a platform-enforcement crate needing FFI declares its own lints (see root `Cargo.toml`) |
| `crates/burrow-cli` | bin `burrow` | user | CLI client of `burrow.v1`. | forbidden |
| `crates/burrow-ui` | lib (+ bin later) | user | GPUI app pinned to an exact Zed revision, gpui-component behind a thin UI module, tray. | forbidden |

Workspace conventions: resolver 3, edition 2024, `GPL-3.0-only`, shared `[workspace.dependencies]` and `[workspace.lints]` (`unsafe_code = "forbid"`, clippy `all` + `unwrap_used`), `rust-toolchain.toml` (stable), `rustfmt.toml`, `clippy.toml`, `deny.toml` (cargo-deny: GPL-3-compatible license allowlist, OpenSSL/native-tls banned, advisories/yanked denied, unknown registries/git denied).

## Contracts other crates code against

### `burrow_core::mode`
`RoutingMode::{A,B,C,D}` with `DEFAULT`, `ALL`, `requires_mullvad_tunnel`, `runs_tailscaled`, `underlay_through_mullvad`, `compatible_with_lockdown`, `enforces_block_when_disconnected`, `protection_rank`, `is_weaker_than_default`, `display_name`, `FromStr`/`Display` (`"A"`…`"D"`); `check_mode_request(mode, lockdown_enabled, confirmed_weaker) -> Result<(), ModeRequestError>`.

### `burrow_core::orchestrator`
`Orchestrator::boot(OrchestratorConfig, PersistedIntent) -> (Orchestrator, Vec<Action>)`, `handle(Event) -> Outcome { actions, rejection }`, `snapshot() -> Snapshot`, `intent()`, `phase()`, `mode()`, `generation()`, `tailscaled_permitted()`, `protection()`. Types: `Event`, `Action`, `Phase`, `BlockReason`, `ProtectionStatus`, `Rejection`, `Generation`. Executor contract in [`modes.md`](modes.md#fail-closed-pipeline-all-modes).

### `burrow_core::profile`
`Ssid`, `ProfileId`, `ProfileName`, `ProtocolSettings` (`STRONGEST`), `TunnelProtocol`, `Obfuscation`, `NetworkProfileDraft` → `NetworkProfile::create` / `NetworkProfile::update`, `ProfileSet` (`insert`, `update`, `remove`, `get`, `iter`, `resolve(&[ObservedLink], lockdown_enabled) -> Resolution`), `ObservedLink`, `Resolution` (`mode`, `protocol`, `source`, `weaker_mode_active()`, `confirmed()`), `ResolutionSource`, `DefaultReason`, `ProfileError`.

Service flow on a network change (with auto-apply enabled): `resolve` → if mode differs, `Event::ModeChangeRequested { mode, confirmed_weaker: resolution.confirmed() }`; if protocol settings differ, apply them and send `Event::PolicyInputsChanged`; always also send `Event::NetworkChanged`.

### `burrow_core::split_tunnel`
`RuleDraft` → `SplitTunnelRule::validate(&draft, &ProtectedComponents)`; `RuleId` (`parse`, `as_str`); `RuleAction`; `Selector`; `ExecutablePath`/`PathFlavor`; `CidrSelector`; `analyze(&[SplitTunnelRule]) -> Vec<Finding>`; `RuleSet::new / with_rule / without_rule / set_suspended / evaluate(&Flow, &EvalContext, &ProtectedComponents) -> Decision`; `Egress`; `ProtectedComponents::default().with_path(..)`; identity: `IdentityTracker::{bind, observe, unbind, is_suspended}`, `ExecutableIdentity`, `FileId`, `IdentityEvent`, `IdentityObservation`, `PolicyEffect`, `SuspendCause`.

### `burrow_core::redact`
`Secret<T>` / `SecretString` (no `Serialize`, `Debug`/`Display` print `[REDACTED]`, `expose_secret()`), `Redactor::{for_logs, new(RedactionOptions), redact(&str) -> Redacted}`, `DisclosureCategory`, `SecretKind`. All daemon error strings, LocalAPI payloads and diagnostics must pass through a `Redactor` before logging/export; `Redacted.disclosed` populates `DiagnosticsBundle.disclosed_categories`.

### `burrow_proto`
`burrow_proto::v1` (messages/enums; `burrow_server::{Burrow, BurrowServer}`; `burrow_client::BurrowClient`), `API_PACKAGE`, `SERVICE_NAME`, and `burrow_proto::convert` (`routing_mode_from_proto`, `optional_routing_mode_from_proto`, `protocol_settings_from_proto`, `network_profile_draft_from_proto`, `network_profile_to_proto`, `rule_draft_from_proto`, `rule_to_proto`, `path_flavor_from_proto`, `rule_action_from_proto`, `finding_to_proto`, `decision_to_proto`, `block_reason_to_proto`, `From` impls for outbound enums). RPC names `StartConnection`/`StopConnection` (not `Connect`/`Disconnect`) avoid a collision with tonic's generated `BurrowClient::connect`. Zero enum values are always `*_UNSPECIFIED` and are rejected where a choice is required.

## Legacy prototype mapping (retire / reuse)

The repository's Tauri/React app (`src/`, `src-tauri/`, `index.html`, Vite/Tailwind config) is a **retired prototype**. It is excluded from the Cargo workspace (`exclude = ["src-tauri"]`) and left untouched; nothing in the new crates depends on it. Its architecture (GUI process owning daemon lifecycles, Windows-only route/NRPT manipulation, CLI shell-outs) contradicts the plan and the threat model.

| Legacy item | Disposition | Target |
|---|---|---|
| `src-tauri/src/daemon/` (in-GUI sidecar start/stop of `tailscaled.exe`/`mullvad-daemon.exe`, registry install detection) | **Retire** the in-GUI ownership. Install-detection ideas (registry keys, default paths) may inform tailscaled *adopt-or-install* in P3. | `burrow-service` supervision |
| `src-tauri/src/routing/` (IP Helper route-table edits, metric juggling) | **Retire.** Route metrics are not an enforcement mechanism; Mode A needs WFP permits (Windows) / nftables + policy routing (Linux) applied and verified by the service. | `burrow-service` platform layer, `orchestrator::Action::{ApplyPolicy, VerifyPolicy}` |
| `src-tauri/src/dns/` (NRPT rules, DNS priorities) | **Retire** as-is; revisit MagicDNS/NRPT interplay during P0 DNS spikes. | `burrow-service` (P0/P3) |
| `src-tauri/src/health/` (tunnel/route/DNS/adapter checks) | **Reuse concepts** (check list) only; checks become service-side health probes emitting `Event::HealthCheck{Passed,Failed}` and feed `RunLeakCheck`. | `burrow-service` |
| `src-tauri/src/commands/mullvad.rs` (CLI/pipe calls: locations, relays, protocol, port, MTU, kill switch) | **Retire implementation**; the command list seeds the parity checklist for `ListRelays`/`SetLocation`/settings RPCs. | `burrow.v1` + service |
| `src-tauri/src/commands/tailscale.rs` (CLI: peers, exit nodes, subnet routes, prefs, auth) | **Retire implementation** (service uses LocalAPI, not CLI parsing); command list seeds Tailnet RPC parity. | `burrow.v1` Tailnet RPCs |
| `src-tauri/src/types.rs` (status/peer/relay/config structs) | **Reuse field inventory** only; wire types are now defined in `burrow.proto`, domain types in `burrow-core`. | `burrow-proto`, `burrow-core` |
| `src-tauri/src/config/` (JSON config load/save/import) | **Retire**; settings, profiles and rules are owned and validated by the service (`deny_unknown_fields` drafts). | `burrow-service` persistence |
| `src-tauri/src/events/`, `state/` (Tauri event bus, shared state) | **Retire**; replaced by `SubscribeState`/`SubscribeEvents` streams and the orchestrator snapshot. | `burrow.v1` streams |
| `src-tauri/src/tray/` | **Retire**; tray is part of the GPUI client. Tray icon states (connected/partial/idle) map to `ProtectionStatus`. | `burrow-ui` |
| `src-tauri/src/updater.rs` (unverified download/install) | **Retire**; unsafe by the threat model (no signature verification). Signed, service-verified updates come in P5. | P5 |
| `src/` React UI (`App.tsx`, stores, `services/api.ts`) | **Retire**; GPUI replaces it. Screen inventory may inform GPUI screens; visual direction comes from Burrow's design direction in `docs/plan.md` and `docs/design/ui/`. | `burrow-ui` |
| `src/main.rs` (root stub "hello world") | Orphaned by the virtual workspace; harmless, left untouched. | — |
| `icons/`, `src-tauri/icons/` (app + tray `.ico`/`.png`) | **Reuse candidates** subject to the rebrand (no upstream trademarks). | `burrow-ui` assets |
