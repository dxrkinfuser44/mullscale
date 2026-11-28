# Routing modes A–D

Status: normative for `burrow-core` (`crates/burrow-core/src/mode.rs`, `orchestrator.rs`). Wire names: `burrow.v1.RoutingMode`.

The attached build specification is normative. This document and `burrow-core` must implement its routing table; the repository's earlier interpretations of C and D were incorrect.

## Summary

| Mode | Name (UI) | Mullvad tunnel | Block when not connected | tailscaled | tailscaled underlay (WireGuard/DERP/control) | Other internet traffic | Weaker than A? |
|---|---|---|---|---|---|---|---|
| **A** | Shielded mesh | connected | enforced by the mode | running | **only through the Mullvad tunnel**; never the physical interface | Mullvad tunnel (minus user split-tunnel exclusions) | — (default) |
| **B** | Split mesh | connected | enforced by the mode | running | **excluded** from the tunnel; direct via the physical interface | Mullvad tunnel (minus user exclusions) | **yes** |
| **C** | Mullvad-backed exit node | connected | enforced by the mode | running; advertises this device as exit node | inside Mullvad by default; optional direct underlay matches B | Mullvad; forwarded tailnet traffic exits via Mullvad | only when direct underlay is selected |
| **D** | Tailnet exit over Mullvad | connected | enforced by the mode | running; uses selected tailnet exit node | **inside Mullvad** | selected tailnet exit node | no; distinct egress trust |

Mode B and Mode C's optional direct-underlay variant expose the device's ISP-facing address to Tailscale and require explicit confirmation. Mode D changes the internet egress trust to the selected tailnet exit node but keeps Tailscale's underlay inside Mullvad; it is not a direct-underlay mode.

### Mode A — Shielded mesh (default)

* The physical interface carries only Mullvad's WireGuard traffic to the selected relay (the primary P0 leak test).
* The patched daemon's `SetMeshIntegration` installs mesh permits that allow tailscaled's underlay **only into the Mullvad tunnel**, and tailnet traffic only via the tailnet interface (Tailscale ACLs still apply).
* Generic split-tunnel rules can never exempt tailscaled (see `split-tunnel.md`): it is a protected component, and CIDR exclusions are compiled with a carve-out for protected components (e.g. an exclusion covering a DERP server's address must not let tailscaled reach it directly).
* Mullvad tunnel loss ⇒ tailscaled is stopped, Mullvad stays blocking, and the policy is re-applied and re-verified after reconnection before tailscaled restarts.

### Mode B — Split mesh

* Mullvad connected with block-when-disconnected for everything except tailscaled's underlay, which Burrow itself excludes from the tunnel (a system rule bound to the verified tailscaled identity; never a user rule).
* Exposes the ISP-facing address to tailnet peers, DERP and the control plane. Requires explicit confirmation to select and is surfaced as `PROTECTED_WEAKER` while active.

### Mode C — Mullvad-backed exit node

* This device advertises itself as a Tailscale exit node. Traffic forwarded from tailnet clients exits through Mullvad.
* Its own tailscaled underlay uses the shielded Mode A path by default. An explicit side-by-side underlay is also available and has Mode B's confirmation and warning requirements.

### Mode D — Tailnet exit over Mullvad

* tailscaled uses the selected tailnet exit node for internet traffic.
* The device's own tailscaled underlay (WireGuard, DERP, control-plane traffic) remains inside Mullvad. Mullvad's kill switch and lockdown stay enabled.
* Mode D is unavailable until an exit node is selected; failure to apply the exit-node preference blocks the transition rather than falling back to direct internet access.

## Fail-closed pipeline (all modes)

Implemented by `burrow_core::orchestrator::Orchestrator` (pure, events in → actions out):

```
[A/B/C/D] ConnectMullvad ──TunnelUp──▶ ApplyPolicy(gen, mode) ──PolicyApplied(gen)──▶
           VerifyPolicy(gen, mode) ──PolicyVerified(gen)──▶ StartTailscaled(gen) ──TailscaledStarted(gen)──▶ Active
```

* Every step carries a **generation**. Tunnel loss, daemon loss, health failure, network change, policy-input change, mode change, reconnect and disconnect bump the generation, so late results from an older generation are ignored and **can never start tailscaled**. A late `TailscaledStarted` for a stale generation is answered with `StopTailscaled`.
* `ApplyPolicy` applies the complete policy snapshot for the mode (mesh permits, tailnet routing, firewall, split-tunnel rules) and is always followed by `VerifyPolicy` against live firewall/routing state.
* **Any** policy-apply, policy-verify or health failure (and Mullvad daemon loss) ⇒ `Blocked(reason)` with `StopTailscaled` + `HoldMullvadBlocked`. There is no clear-network fallback. Retryable reasons back off exponentially (1 s doubling to 60 s); `MullvadDaemonUnavailable` waits for the daemon; `LockdownConflict` waits for the user.
* Service start-up is fail-closed: `boot` emits `StopTailscaled` (and `HoldMullvadBlocked` if the user wanted a connection or lockdown is on) and does nothing else until `MullvadDaemonUp`.
* tailscaled exits are re-applied/re-verified before restart; more than `max_tailscaled_restarts` (default 3) without an intervening passing health check ⇒ `Blocked(TailscaledCrashLoop)`.
* Only a user disconnect emits `DisconnectMullvad`.

Executor contract (for `burrow-service`): execute actions **serially in emission order** across calls; report each result as the matching event with the action's generation; persist `Orchestrator::intent()`; on start call `Orchestrator::boot`, then report `MullvadDaemonUp` and, if connected, `TunnelUp`.

`ProtectionStatus` (wire `ProtectionStatus`): `Protected` (Active in A/C/D with shielded underlay), `ProtectedWeaker` (Active in B or C with direct underlay), `Transitioning`, `Blocked`, `Disconnected` (user stopped; Mullvad's own lockdown setting governs traffic).

## Mode selection rules

`burrow_core::mode::check_mode_request(mode, lockdown_enabled, confirmed_weaker)`:

1. B and C with direct underlay require explicit confirmation when *selected* (mode change, connect-with-mode, profile create/update into a different weaker setting). Connecting in the already-selected setting reuses the confirmation given at selection.
2. C defaults to shielded underlay. Selecting its direct-underlay option requires the same confirmation and visible warning as B.
3. D requires a configured Tailscale exit node; it does not disable Mullvad or lockdown.
4. All modes require a connected Mullvad tunnel, enforce block-when-disconnected while active, and are compatible with global lockdown.

Network profiles (per SSID) feed the same rules — see `burrow_core::profile`: unknown/ambiguous/malformed networks resolve to Mode A with `ProtocolSettings::STRONGEST`; SSIDs are never a trust boundary.

## Assumptions

The following details make the specified modes explicit for profile handling and UI behavior.

1. **Mode C underlay default.** C starts with the shielded Mode A underlay. A user may select direct underlay, which exposes the ISP-facing address and is treated as weaker.
2. **Mode D exit node.** D requires a selected tailnet exit node and uses it for internet traffic; its Tailscale underlay remains inside Mullvad. No global lockdown change is needed.
3. **No clear fallback.** Failure to apply or verify a policy, advertise the exit node, or select a Mode D exit node blocks traffic and stops tailscaled until a verified policy can be applied.
4. **Tunnel loss in all modes** stops tailscaled and re-verifies policy after reconnection before it restarts.
5. **Network changes and policy-input changes** (split-tunnel rule edits, identity suspensions, profile protocol changes) stop tailscaled and re-run apply → verify before restarting it, so adapter identity/route staleness can never be reported as protected.
6. **Unknown start-up state.** After a service crash the real state is unknown, so tailscaled is stopped first and Mullvad held blocked if a connection was wanted or lockdown is enabled.
7. **Profiles with `auto_apply = false`** resolve to the default (Mode A, strongest) rather than "keep the current mode"; the matching profile is reported so the UI can offer it.
8. **Multiple uplinks.** A profile applies only if every active uplink is Wi-Fi on the same SSID; any wired/cellular/unknown uplink or differing SSIDs resolve to the default.
9. **Strongest protocol settings** for unknown networks are WireGuard, obfuscation `Auto`, quantum-resistant tunnels on, DAITA on.

## Transition table (orchestrator, all modes)

`burrow_core::orchestrator`. "Restart" = bump generation, `CancelRetry`, `StopTailscaled`, `HoldMullvadBlocked`, then `ConnectMullvad` (tunnel down) or `ApplyPolicy` (tunnel up). Every row applies identically to A, B, C and D unless noted.

| From phase | Event | To phase | Actions / notes |
|---|---|---|---|
| any | `ConnectRequested` / `ModeChangeRequested` (accepted) | ConnectingTunnel / ApplyingPolicy | Restart. Rejected (no state change) if weaker setting (B, C+direct) unconfirmed, or D without exit node (`ExitNodeRequired`). Cancels any in-flight pipeline: late results of the old generation are ignored, a late `TailscaledStarted` gets `StopTailscaled`. |
| any | `UnderlayChangeRequested{direct}` | Restart if mode C and connected, else unchanged | `direct=true` needs confirmation. |
| ConnectingTunnel | `TunnelUp` | ApplyingPolicy (D without exit node: Blocked(ExitNodeUnavailable)) | `ApplyPolicy(gen, mode)` |
| ApplyingPolicy | `PolicyApplied(gen)` | VerifyingPolicy | `VerifyPolicy` |
| VerifyingPolicy | `PolicyVerified(gen)` | StartingTailscaled | `StartTailscaled(gen)` (only now is tailscaled permitted) |
| StartingTailscaled | `TailscaledStarted(gen)` | Active | Protected (A, C shielded, D) / ProtectedWeaker (B, C direct) |
| Applying…Active | `TunnelDown` | ConnectingTunnel | `StopTailscaled`, `HoldMullvadBlocked` |
| Applying…Active | `NetworkChanged`, `PolicyInputsChanged`, `TailscaledExited` (≤ limit), D exit node switched | ApplyingPolicy (new gen) | `StopTailscaled`, re-apply/verify |
| connected | `PolicyApplyFailed`/`PolicyVerifyFailed`(current gen), `HealthCheckFailed` | Blocked(reason) | `StopTailscaled`, `HoldMullvadBlocked`, `ScheduleRetry` |
| connected | `MullvadDaemonDown` | Blocked(MullvadDaemonUnavailable) | waits for `MullvadDaemonUp` |
| connected, mode D | `ExitNodeSelectionChanged{false}` | Blocked(ExitNodeUnavailable) | no retry; never falls back to direct internet |
| Blocked(retryable) | `RetryTimerFired(current attempt)` | Restart | |
| Blocked(ExitNodeUnavailable) | `ExitNodeSelectionChanged{true}` | Restart | |
| any | `DisconnectRequested` | Stopped | `CancelRetry`, `StopTailscaled`, `ClearMeshPolicy`, `DisconnectMullvad` (only source of `DisconnectMullvad`) |
| any | `LockdownSettingChanged` | unchanged | recorded only; Burrow never emits an action that disables lockdown, and profiles/SSIDs cannot change it |

Property-tested invariants (`orchestrator/tests.rs`, random cross-mode event sequences, crash/restart, mid-transition chaos): tailscaled never runs unless the current generation's policy is applied **and** verified with the tunnel up; any failure while connected ⇒ Blocked + `StopTailscaled` + `HoldMullvadBlocked`; leaving Blocked always stops tailscaled first; weaker settings are entered only with confirmation; lockdown changes only via the user event; Mode D never applies policy or runs tailscaled without an exit node; `ProtectedWeaker` ⇔ weaker setting; every mode reaches both Active and Blocked under the fuzzer (coverage parity).
