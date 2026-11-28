# Burrow UI Deviations from `screens.md`

Where `docs/design/ui/screens.md` and security clarity or MVP scope diverge, security clarity wins. Section A lists implementation deviations in `crates/burrow-ui`; section C lists contract gaps (`screens.md` refers to them as `§Cn`).

## A. Implementation deviations

1. **Single command gate.** Every RPC-backed action is a `UiCommand` and passes `CommandGate` (`crates/burrow-ui/src/commands.rs`). Weakening actions return a `ConfirmWeakerDialog`; a caller-supplied `confirm_weaker: true` never skips it. Actions the service cannot represent safely (entering Mode D, D as default or profile mode, `SetExitNode` outside D, clearing the exit node in D, Mode C direct underlay) are refused with the stated reason. All mutations are refused while status is unknown.
2. **Status liveness.** The service's `SubscribeState` sends only on change, so the IPC worker also polls `GetState` every 2 s. A connected stream with no `State` for more than 5 s renders `STATUS UNKNOWN` and disables mutating controls (`screens.md` §2.3 rule 5). The revision guard resets on reconnect, because a restarted service may restart its counter. Before the first `State`, protection is `UNSPECIFIED` and renders `STATUS UNKNOWN`, never protected or disconnected. Offline commands are refused, not queued. Backoff is 250 ms … 5 s.
3. **Icons.** No icon font or icon asset set is bundled. Every status still pairs color with a distinct glyph (`●`, `▲`, `■`, `◐`, `○`, `⊘`, `?`, `◆`/`◇` for lockdown on/off) and text, and the tray icon changes *shape* per tone (disc, triangle, square, ring, diamond).
4. **Tray.** The native tray menu (`tray-icon`, KSNI backend on Linux so no GTK loop is needed) renders `TrayModel` rows as text items. The in-app 320 px popover is not built. Mode B opens the main window with the dialog, and Mode D is disabled "(needs service update)".
5. **Focus trap.** GPUI has no modal focus scope. While a modal is open the window behind it is rendered with no tab stops, so `Tab` cycles inside the modal. Initial focus goes to `Cancel` (or the first field), and `Esc` cancels and restores focus to the invoking control. Help is on `F1`, because `Shift+/` collides with typing `?` in text fields.
6. **Background texture.** GPUI's DirectX/Metal sprite sampler uses linear filtering, so `DitherBackground` (`crates/burrow-ui/src/dither_bg.rs`) computes an animated Bayer 8×8 ordered-dithered noise/gradient field at 1/3 scale and integer-upscales 3×3 into a premultiplied-BGRA `RenderImage` so dither pixels stay crisp. Paced at ≤ 30 fps, paused when the window is unfocused/occluded, and frozen to a static frame under `reduced_motion`. See `docs/design/ui/perf.md`.
7. **Fonts.** Instrument Serif / Inter / JetBrains Mono are not bundled. The UI uses the platform default sans, Georgia / DejaVu Serif for display headings, and Consolas / DejaVu Sans Mono for `code_mono`.
8. **Relay list.** Countries render as flat city groups with the relay rows always shown, capped at 300 rows with a "refine the search" note, instead of expandable country rows. There is no latency badge, because `Relay` has no latency field.
9. **Peer `Ping` action.** Not offered, because `burrow.v1` has no ping RPC. Peers have `Copy IP` and `Use as exit…`.
10. **Diagnostics disclosure.** `disclosed_categories` arrives with the bundle, so it is listed after export, before and beside the save prompt, rather than before the request.
11. **Local preferences.** Theme, accessibility overrides, pinned relays and onboarding completion are stored in a per-user `ui.toml` (`%APPDATA%\Burrow` or `$XDG_CONFIG_HOME/burrow`). The file holds no secrets and no security setting.
12. **Live-region announcements** (§C9) are not implemented yet, and no OS notifications are posted. The persistent banners and pills are the only surface.

## C. Contract gaps (UI ↔ `burrow.proto` / `burrow-service`)

`screens.md` refers to these as `§Cn`. Each entry says what the normative mode contract (`../modes.md`) needs, what the current wire contract has, and what the UI does in the meantime. Every interim behaviour is fail-closed: the control is disabled with a stated reason. None of these gaps is ever closed by chaining existing RPCs.

**C1. Mode C underlay variant (shielded vs direct).** `modes.md` makes Mode C's underlay shielded by default, with an explicitly confirmed, weaker direct (B-style) option. `RoutingMode` has only `ROUTING_MODE_C`. No request, `Settings`, `NetworkProfile` or `State` field selects or reports the underlay, and `burrow-core::RoutingMode::is_weaker_than_default` treats only B as weaker.
- *Needed:* a Mode C underlay selector (for example `MeshUnderlay { SHIELDED = default, DIRECT }`) on `SetRoutingModeRequest`, `StartConnectionRequest`, `Settings` (default mode) and `NetworkProfile`. It must be reported in `State`, require `confirm_weaker` / `confirmed_weaker` when DIRECT is selected (modes.md rule 1), and make `PROTECTED_WEAKER` and `ActiveProfile.weaker_mode_active` true for C-direct.
- *UI until then:* C is offered with shielded underlay only, the direct option and the `mode_c_direct` dialog are disabled, and the underlay is inferred only from `State.protection` while Active. It is shown as unknown, never as shielded, while transitioning or blocked.

**C2. ActiveProfile resolution detail.** `ActiveProfile` cannot tell apart "no profile matched", "a profile matched but is not auto-applied" and "ambiguous uplinks".
- *Needed:* a resolution reason and the matched (not applied) profile id.
- *UI until then:* the generic `DEFAULT` row (screens.md §5B.2).

**C3. Duplicate SSID error mapping.** `burrow-core` rejects duplicate SSIDs (`ProfileError::DuplicateSsid`), but the wire error carries no structured field or owner id for the UI to map to the SSID field.
- *Needed:* a structured `INVALID_ARGUMENT` detail naming the field and the owning profile.
- *UI until then:* a local pre-check against `ListNetworkProfiles` plus a form-level message for the server error.

**C4. Mode D exit-node binding.** `modes.md` says D needs a selected exit node, keeps Mullvad and lockdown on, and blocks on failure. Today:
- `SetExitNode` is a separate RPC that acts on tailscaled immediately in any mode.
- `SetRoutingModeRequest` / `StartConnectionRequest` cannot carry an exit node, and neither can `Settings` or `NetworkProfile`.
- No `BlockReason` names an exit-node failure.
- `State` exposes only `TailnetSummary.exit_node_id`.

*Needed:*
- An atomic "Mode D with peer X (+ `allow_lan_access`)" request.
- An exit-node field on `Settings` (for a default of D) and on `NetworkProfile`.
- The service rejects D without a valid exit-option peer, and rejects or ignores `SetExitNode` outside D. Changing the exit node while in D re-runs apply → verify.
- A `BlockReason` such as `EXIT_NODE_UNAVAILABLE`.
- Per-peer online/selected state in `State`.

*UI until then:*
- Mode D entry is disabled (picker browsable, confirm disabled), and D cannot be made the default or chosen for a profile.
- Existing D state (set from the CLI) is displayed faithfully. `SetExitNode` is used only to change the peer while already in D, or to clear a mismatched exit node outside D.

**C5. Re-confirm suspended split-tunnel identity.** No RPC re-binds a suspended exclusion to the binary now at its path.
- *UI until then:* `Re-confirm identity` and `Edit` are disabled for suspended exclusions (screens.md §5C.5).

**C6. Mode C exit-node advertising status.** The only signal is `TailnetStatus.advertised_routes`. Nothing reports tailnet-admin approval, and no `BlockReason` names an advertising failure.
- *Needed:* `exit_node_advertised`, `exit_node_approved` (or unknown), and a matching block reason. modes.md assumption 3 says advertising failure blocks traffic.
- *UI until then:* `ADVERTISED` only when both default routes are present, plus a note that approval is not visible.

**C7. Stale weaker / lockdown semantics in proto comments.** `burrow.proto` comments still say "weaker (B or D)" (`ProtectionStatus.PROTECTED_WEAKER`, `StartConnectionRequest`, `SetRoutingModeRequest`, `UpdateSettingsRequest`, `NetworkProfile.confirmed_weaker`). They contradict `modes.md`, where D is not weaker and C-direct is. `BLOCK_REASON_LOCKDOWN_CONFLICT` has no remaining mode-based cause, because every mode is lockdown-compatible.
- *Needed:* proto owner updates the comments and defines (or retires) `LOCKDOWN_CONFLICT`.
- *UI until then:* follows `modes.md`. It sends `confirm_weaker: true` only for B and for lockdown-off, and never suggests turning lockdown off to resolve a conflict.

**C8. Undefined behaviour the UI must not assert.** The following are needed from the routing owners:
- Whether user split-tunnel exclusions can ever apply to traffic Mode C forwards for peers.
- The expected DNS resolver path in Mode D.

*UI until then:* copy states only what `modes.md` says. The Mode D DNS check reports only the physical-interface result.

**C9. Live-region announcements.** GPUI has no live-region equivalent today. Protection announcements fall back to OS notifications when `notifications_enabled` (screens.md §2.4).

**C10. Implementation label drift (resolved).** `ui_mode_name` now returns the canonical names "Mullvad-backed exit node" and "Tailnet exit over Mullvad", and a unit test pins them.

**C11. Mullvad account login.** `burrow.v1` has no RPC to set or log in to the VPN account.
- *Needed:* an account-login RPC that takes the account number as a sensitive field (never logged, never echoed).
- *UI until then:* onboarding step 4 and Settings do not collect an account number. They point to the CLI.

**C12. Route / permit snapshot.** The Path Inspector table (§5D) needs the live routes, firewall marks and WFP permits. `burrow.v1` exposes only `InspectPath` (one flow) and the diagnostics bundle.
- *Needed:* a read-only, redacted snapshot RPC.
- *UI until then:* the flow query works, and the table shows this reason instead of rows.

**C13. Observed network.** `State` does not carry the observed SSID or uplink type (see also C2), so the network chip shows only the resolution, and `[Use current network]` in the profile form is disabled.

**C14. Release-signature status.** No RPC reports update or binary signature verification. The UI shows "not reported by this service version" and never claims `Verified Signature`.
