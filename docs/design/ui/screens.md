# Burrow GPUI Screen & Component Specification

This specification translates the Burrow visual language into **GPUI (Rust) + `gpui-component`** layouts using flex rows and columns (`flex_row`, `flex_col`, `gap`, `items_center`, `justify_between`, `flex_1`). All color, typography, spacing, radius, and motion tokens are defined in [`design-tokens.toml`](./design-tokens.toml).

**Normative sources.** Behaviour shown in this UI is defined elsewhere; this file only specifies how it is presented. Where wording here and a normative source disagree, the source wins and this file is a bug:

| Topic | Normative source |
|---|---|
| Routing modes A–D, "weaker" set, lockdown/Mode D interplay, fail-closed pipeline, per-SSID profile resolution | [`../modes.md`](../modes.md) |
| Split-tunnel semantics, evaluation order, validation, protected components, executable identity | [`../split-tunnel.md`](../split-tunnel.md) |
| Wire fields, enums, confirmation flags | [`crates/burrow-proto/proto/burrow.proto`](../../../crates/burrow-proto/proto/burrow.proto) |
| Known UI ↔ contract gaps and implementation deviations | [`deviations.md`](./deviations.md) |

Bare `§Cn` references below point to `deviations.md` §C (contract gaps). Every UI state that depends on an open gap is specified **fail-closed**: the control is disabled with a stated reason, and it is never emulated with a sequence of existing RPCs.

---

## 1. Visual Language & Asset Mapping (from Figma Riffs)

1. **Onboarding (`2cdb877f-48db-4fb1-9364-c13238007b14`)**: Deep obsidian `#050507` void, centered circular medallion (`burrow-emblem.svg`), and 6 mirrored pairs of neon circuit traces (`#FF2600`, `#FCD377`, `#FD7259`, `#00F6FF`, `#0004FF`, `#9900FF`) rendered with GPUI paths, outer glow, film grain, and animated light pulses converging toward the medallion. Represents traffic entering Burrow's fail-closed core and exiting through the verified WireGuard tunnel.
2. **Main-App Ambient Background (`3b13930e-4e0b-478c-bc72-24f48b3c2542`)**: Real-time animated Bayer 8×8 ordered-dithered noise/gradient field (`dither_bg.rs`) rendered at 1/3 resolution and nearest-neighbour upscaled into a `RenderImage` at `0.10` opacity (dark) / `0.05` opacity (light). Capped at ≤ 30 fps, paused when unfocused/occluded, and frozen to a static frame when OS reduced-motion is enabled.
3. **Object Assets & Typography (`764da6db-4055-4865-9b2d-a7d7285dcd75`)**:
   - **Editorial Display Serif** (`font_family_display`) for Onboarding hero and empty-state titles only.
   - **UI Sans** (`font_family_sans`) for controls, navigation, descriptions and all warning/consequence prose.
   - **Technical Mono** (`font_family_mono`, uppercase `label_mono` with `0.08em` tracking) for status badges, versions and section labels; `code_mono` (not uppercased) for IPs, CIDRs, fwmarks, SSIDs, paths and rule ids — user-entered values are **never** case-transformed.
   - **Brushed-Chrome Objects** (`star`, `torus`, `pill`, `seal` PNG frame sequences from `assets/ui/metal/manifest.json`, with embedded static `metal-*.png` poster fallbacks) used as tactile emblems (e.g., pinned location star, mesh-ring hub, verified release seal). They **never** act as sole status indicators.

---

## 2. Global Security Clarity & Accessibility Rules

### 2.1 Canonical mode names

Use these strings everywhere (UI, tray, notifications, accessible names). There is **no** "Companion" routing mode: Companion (official Mullvad app, Linux-only) is a backend/deployment variant per `docs/plan.md`, never offered in a mode selector. If it is ever surfaced it is a separate `status_weaker` "WEAKER GUARANTEES · COMPANION BACKEND" badge, not a mode.

| Wire (`RoutingMode`) | UI name | Short badge | Internet egress | Tailscale underlay | Weaker than A? | Confirmation to select |
|---|---|---|---|---|---|---|
| `ROUTING_MODE_A` | Shielded mesh (default) | `MODE A` | Mullvad | inside Mullvad | — | none |
| `ROUTING_MODE_B` | Split mesh | `MODE B` | Mullvad | **direct** (physical interface) | **yes** | `ConfirmWeakerDialog` (`mode_b`) |
| `ROUTING_MODE_C` | Mullvad-backed exit node | `MODE C` | Mullvad; traffic this device forwards for tailnet peers also exits via Mullvad | inside Mullvad (default) **or** direct (explicit option) | only with direct underlay | none for shielded underlay; `ConfirmWeakerDialog` (`mode_c_direct`) for direct underlay |
| `ROUTING_MODE_D` | Tailnet exit over Mullvad | `MODE D` | the **selected tailnet exit node** | inside Mullvad | no (distinct egress trust) | none, but an exit node must be chosen (`ExitNodePicker`, §5.7) |

In every mode the Mullvad tunnel is connected and block-when-not-verified is enforced; every mode is compatible with lockdown, and no mode turns lockdown off or requires it off.

- **Mode C** advertises this device as a Tailscale exit node. It defaults to the shielded (Mode A) underlay and is styled `status_protected`. The direct-underlay variant (B-style) is weaker, needs explicit confirmation and is styled `status_weaker`. The current contract cannot select or report the underlay variant (`deviations.md` §C1). Until it can, the direct option is rendered disabled, and the UI relies on `State.protection` to tell the variants apart (§2.2).
- **Mode D** sends internet traffic through a tailnet exit node chosen by the user. Tailscale's own underlay (WireGuard, DERP, control) stays inside Mullvad, and the Mullvad tunnel and lockdown stay on. D is not a direct-underlay mode and never uses the weaker dialog. The UI shows the different egress trust (the exit-node operator sees internet destinations) as `status_info`, not as weaker. Mode D cannot be selected without an exit node. Failure to apply the exit node blocks traffic; it never falls back to direct internet (§5.7, `deviations.md` §C4).

### 2.2 Single status model

All security indicators derive from `State` only (never from local optimistic state): `protection`, `target_mode`, `phase`, `block_reason`, `lockdown_enabled`, `active_profile`. Clients drop `State` updates whose `revision` is lower than the last applied one.

**Protection pill** (`StatusPill`, §5.1):

| `State.protection` | Glyph + icon + text | Token |
|---|---|---|
| `PROTECTED` (A) | `● [shield-check] PROTECTED · MODE A` | `status_protected` |
| `PROTECTED` (C) | `● [shield-check] PROTECTED · MODE C · EXIT NODE FOR TAILNET · VIA MULLVAD` | `status_protected` |
| `PROTECTED` (D) | `● [shield-check] PROTECTED · MODE D · INTERNET VIA TAILNET EXIT ‹node›` | `status_protected`; egress suffix repeated in an `status_info` line wherever the pill has room |
| `PROTECTED_WEAKER` (B) | `▲ [alert-triangle] WEAKER · MODE B · ISP IP VISIBLE TO TAILNET` | `status_weaker` |
| `PROTECTED_WEAKER` (C) | `▲ [alert-triangle] WEAKER · MODE C · DIRECT UNDERLAY · ISP IP VISIBLE TO TAILNET` | `status_weaker` |
| `PROTECTED_WEAKER` (any other mode) | `▲ [alert-triangle] WEAKER · MODE <x>`: the UI never downgrades a weaker status the service reports | `status_weaker` |
| `TRANSITIONING` | `◐ [loader] SECURING · <phase> · TRAFFIC HELD` | `status_neutral` (static glyph under reduced motion) |
| `BLOCKED` | `■ [lock] BLOCKED · FAIL-CLOSED · <block_reason>` | `status_lockdown` |
| `DISCONNECTED`, lockdown on | `○ [power] DISCONNECTED · LOCKDOWN HOLDING TRAFFIC` | `status_neutral` |
| `DISCONNECTED`, lockdown off | `○ [alert-octagon] DISCONNECTED · TRAFFIC NOT PROTECTED` | `status_lockdown` |
| `UNSPECIFIED` / service offline | `? [plug-off] STATUS UNKNOWN · SERVICE OFFLINE` | `status_lockdown` outline; never rendered as protected |

`<block_reason>` labels: `POLICY APPLY FAILED`, `POLICY VERIFY FAILED`, `HEALTH CHECK FAILED`, `MULLVAD DAEMON UNAVAILABLE`, `TAILSCALED CRASH LOOP`, `LOCKDOWN CONFLICT`. `LOCKDOWN CONFLICT` waits for the user. It carries the action `[Open Settings → General]`, and Burrow never resolves it silently. Because no mode conflicts with lockdown any more, the UI does not suggest turning lockdown off to resolve it (`deviations.md` §C7). The contract has no reasons yet for Mode C exit-node advertising failures or Mode D exit-node failures. Those failures appear under the generic reason the service sends (normally `POLICY APPLY FAILED`), and the UI does not invent a more specific label (§C4, §C6).

**Mode C underlay inference** (until §C1 lands): with `target_mode == C`, `PROTECTED` is rendered as shielded underlay and `PROTECTED_WEAKER` as direct underlay. In `TRANSITIONING` / `BLOCKED` the underlay variant is unknown, so the pill shows nothing about it and the Tailnet underlay line reads `UNDERLAY: CONFIRMED WHEN ACTIVE`. It is never shown as shielded.

**Exit-node mismatch** (fail-closed signal): if `State.tailnet.exit_node_id` is non-empty while `target_mode != D`, internet egress does not match the mode. A `status_weaker` strip appears in the top bar, the Home alert strip and the tray: `▲ TAILNET EXIT NODE SET OUTSIDE MODE D`, with the actions `[Clear exit node]` (`SetExitNode{peer_id: ""}`) and `[Switch to Mode D…]` (§5.7). Mode D with an empty `exit_node_id` is never shown as `PROTECTED`, whatever it is labelled. The pill appends `· NO EXIT NODE` and the UI expects the service to block.

**Lockdown pill** (`LockdownPill`) shows the *setting* `lockdown_enabled`. The live block state is the protection pill's job:
- `[lock] LOCKDOWN: ON`: `status_protected`.
- `[lock-open] LOCKDOWN: OFF — EXPLICITLY DISABLED`: `status_weaker`. Tooltip/description: "Every mode (A–D) still blocks traffic whenever the tunnel is not verified. Lockdown off only affects the disconnected state. No mode needs lockdown off."

### 2.3 Prominence rules (non-negotiable)

1. **Lockdown pill and protection pill are always visible** in the top status bar and the tray, on every screen including Settings and modals' parent window. They never collapse into an overflow menu; at narrow widths the pill text shortens to its short form (`WEAKER · MODE B`) but the accessible name keeps the full text. Exception, by rule 1a: the protection pill is left out where the same status is already shown in the content.
1a. **Service status: once per screen.** Protection / service status is stated exactly once on each screen:
    - **Home**: the hero ("Offline", "Protected", …) carries it; the top-bar protection pill is hidden on Home.
    - **Other screens, live status**: the top-bar protection pill; content does not repeat it.
    - **Other screens, service offline / status unknown** (`!status_known`, controls disabled): one inline `status_lockdown` line directly under the page title, "Status unknown: burrow-service is offline or not reporting. Controls stay disabled until live status returns." (`views::widgets::offline_notice`), and the top-bar protection pill is hidden. No second line restates it: e.g. Settings' "Settings not reported by burrow-service yet" appears only while the service is online but has not sent settings.
    - The lockdown pill, the weaker banner and the tray are unaffected.
2. **Weaker mode is always surfaced.** "Weaker" ⇔ `protection == PROTECTED_WEAKER` **or** `active_profile.weaker_mode_active` **or** `target_mode == B` **or** the target is Mode C with direct underlay (detectable only once §C1 lands; until then the `PROTECTED_WEAKER` / `weaker_mode_active` terms cover it). The target terms cover transitioning and blocked states, so a weaker *target* is never hidden. Mode C with shielded underlay and Mode D are **not** weaker and never show this banner. Mode D shows its egress line instead (§2.2). While true, a non-dismissible `WeakerModeBanner` appears in the top bar, the Home alert strip and the tray. When the weaker mode came from a network profile, the banner names it: `▲ WEAKER MODE ACTIVE: MODE B · from profile "Café" (SSID Café-Free — unverified)`.
3. **No color-only status.** Every badge, verdict and tray indicator = color + distinct glyph/icon + explicit text (table above).
4. **Weakening is never one click.** Every action that selects B or Mode C's direct underlay, turns lockdown off, sets the default mode to B or C-direct, or turns on auto-apply for such a profile goes through `ConfirmWeakerDialog` (§5.3) or the equivalent in-form gate (§5B). Connecting in an already-selected weaker mode reuses the confirmation given at selection (modes.md rule 1) — no re-prompt, but the banner remains.
5. **Fail-closed rendering.** If the IPC stream is stale (> 5 s without a `State` while connected) or the service is offline, show `STATUS UNKNOWN` and disable all mutating controls; never keep displaying the last "PROTECTED".

### 2.4 Accessibility (WCAG 2.1 AA)

1. **Contrast**: all text/background pairs `>= 4.5:1`; interactive borders and focus rings `>= 3.0:1`, in both `themes.dark` and `themes.light`.
2. **Full keyboard navigation**:
   - `Tab` / `Shift+Tab`: focus traversal with `2px` `focus_ring` outline (never suppressed).
   - `Enter` / `Space`: activate focused control.
   - `Esc`: close modal/popover (= **Cancel**, never Confirm) or clear active filter.
   - `Ctrl+1`..`Ctrl+5`: Home, Locations, Tailnet, Settings (General), Settings (Path Inspector).
   - `Ctrl+K`: focus search/filter on current screen.
   - `Ctrl+Shift+C`: Connect / Disconnect.
   - `Ctrl+L`: Settings → Leak Panel.
   - `Ctrl+N`: on Network Profiles / Split Tunnel, open the add form.
3. **Modals** trap focus, restore focus to the invoking control on close, and put initial focus on the safest control (`Cancel`, or the first field of a form). Weaker-confirmation checkboxes are never pre-checked, and the confirming button stays disabled until checked.
4. **Announcements**: protection changes are exposed through the platform accessibility API where GPUI provides it (polite for `PROTECTED`/`TRANSITIONING`, assertive for `BLOCKED`, `PROTECTED_WEAKER`, `STATUS UNKNOWN`, rule suspension). Where GPUI lacks a live-region equivalent, the same text is posted as an OS notification when `notifications_enabled` (tracked in `deviations.md` §C9).
5. **Validation errors** are rendered as text adjacent to the field (icon + message), linked as the field's accessible description, and focus moves to the first invalid field on submit. Errors never rely on red borders alone.
6. **Targets** `>= 24×24px`; toggles have visible on/off text (`ON` / `OFF`), not just knob position.
7. **Reduced motion**: all pulses/spinners become static glyphs; no information is carried only by animation.
8. **Untrusted text** (SSIDs, labels, paths, peer names) is shown in `code_mono` with control/bidi/invisible characters and leading/trailing spaces rendered visibly (`␠`, `⟨U+202E⟩`) so spoofed look-alikes are distinguishable.

---

## 3. Global App Shell (GPUI Flex Structure)

Window minimum: `960 × 640px`. Root container: `flex_col`, `w_full`, `h_full`, `bg_canvas`, with the real-time Bayer 8×8 ordered-dither `RenderImage` behind content.

- **Persistent Top Status Bar** (`flex_row`, `h: 48px`, `px: 16px`, `justify_between`, `items_center`, `border_b: 1px border_subtle`, `bg_surface`):
  - **Left (`flex_row`, `gap: 12px`, `items_center`)**:
    - Brand emblem (`burrow-emblem.svg`, `20×20px`) + `BURROW` (`label_mono`)
    - **Protection Pill** (§2.2; hidden on Home and while the service is offline, where the content states the status once, §2.3 rule 1a)
    - **Lockdown Pill** (always visible, §2.2)
    - **WeakerModeBanner** (compact pill form; present whenever §2.3 rule 2 holds)
  - **Right (`flex_row`, `gap: 10px`, `items_center`)**:
    - **Network chip** (`NetworkChip`, §5.6): e.g. `[wifi] Corp-5G · PROFILE · MODE A`, `[wifi] UNKNOWN NETWORK · MODE A DEFAULT`, `[ethernet] WIRED · MODE A DEFAULT`. Click → Settings → Network Profiles.
    - `burrow-service` IPC health indicator (`[link] SERVICE OK` / `[plug-off] SERVICE OFFLINE` / `[loader] CONNECTING`)
    - Theme toggle icon button + keyboard shortcuts help button (`?`)

- **Body Container** (`flex_row`, `flex_1`, `min_h: 0`):
  - **Left Navigation Rail** (`flex_col`, `w: 220px`, `p: 12px`, `gap: 4px`, `border_r: 1px border_subtle`, `bg_surface`):
    - Nav items (`flex_row`, `gap: 10px`, `px: 12px`, `py: 8px`, `radius: sm`):
      1. `Home` (`Ctrl+1`)
      2. `Locations` (`Ctrl+2`)
      3. `Tailnet` (`Ctrl+3`)
      4. `Settings` (`Ctrl+4`) — sub-links: General, Network Profiles, Split Tunnel, Path Inspector (`Ctrl+5`), Leak Panel (`Ctrl+L`). Split Tunnel shows a count badge `▲ 1 SUSPENDED` (text, not just a dot) when any exclusion is suspended.
    - **Rail Footer (`mt_auto`, `flex_col`, `gap: 8px`, `pt: 12px`, `border_t: 1px border_subtle`)**:
      - Quick Leak Status summary (`[shield] 0 Leaks · Verified 2m ago`)
      - App version (`[ v0.1.0 ]` in `label_mono`)
  - **Main Content Viewport** (`flex_col`, `flex_1`, `min_w: 0`, `p: 24px`, `gap: 20px`, `overflow_y_scroll`)

---

## 4. Screen Specifications

### Screen 1: Onboarding
First-run full-window wizard (`flex_col`, `items_center`, `justify_center`, `relative`).
- **Backdrop**: 6 mirrored neon traces rebuilt with GPUI paths (`onboarding_traces.rs`) with outer glow, film grain, and animated light pulses (`trace_pulse_ms: 2400`) flowing toward the medallion unless reduced-motion is active.
- **Central Medallion Header (`flex_col`, `items_center`, `gap: 12px`)**:
  - `64×64px` medallion housing `burrow-emblem.svg`
  - Step title in `display_xl` (e.g., *"Shielded mesh, fail-closed by default."*)
- **Wizard Card** (`flex_col`, `w: 520px`, `p: 24px`, `gap: 16px`, `bg_surface`, `border: 1px border_default`, `radius: lg`):
  - **Step 1 — Security Promise**: Concise 3-row (`flex_row`, `gap: 12px`) explanation of Mode A (Tailscale underlay inside Mullvad WireGuard; policy applied and verified before `tailscaled` starts; any failure blocks).
  - **Step 2 — Service & Daemon Check**: `flex_col` checklist (`burrow-service` IPC reachable, patched Mullvad daemon ready, `tailscaled` binary verified with `seal` metal object badge). Retry button if service is stopped.
  - **Step 3 — Default Mode**: `ModeCard` list (§5.2) in the order A, C, D, B, with Mode A pre-selected and labelled `RECOMMENDED`. Choosing B opens `ConfirmWeakerDialog` (`default_mode`). C is offered with shielded underlay only, because the direct option needs §C1. D is disabled with the inline reason "Mode D needs a tailnet exit node. You can choose one after signing in to Tailscale." The contract cannot store an exit node with the default mode (§C4), so D cannot be made the default from the UI. The chosen mode is sent as `UpdateSettings{default_mode}`, with `confirm_weaker: true` only when the dialog was confirmed (B).
  - **Step 4 — Account Linking**: Tailscale login trigger (`TailnetUp`; the returned `auth_url` is shown with `[Open login page]` / `[Copy link]`). Mullvad account entry is disabled with a reason until the contract has an account-login RPC (`deviations.md` §C11); the UI never collects an account number it cannot hand to the service.
  - **Footer Row (`flex_row`, `justify_between`, `items_center`, `pt: 8px`)**: Step indicator (`1 / 4` in `label_mono`) + `Back` / `Continue` buttons.

### Screen 2: Home
Primary operational dashboard (`flex_col`, `gap: 20px`).
- **Conditional Persistent Alert Strip** (shown whenever weaker mode is active/targeted, protection is `BLOCKED`, lockdown is off while disconnected, or there is an exit-node mismatch, §2.2):
  - `flex_row`, `p: 12px 16px`, `justify_between`, `items_center`, `radius: md`, `status_weaker` or `status_lockdown` styling (lockdown style wins when both apply; both messages are listed).
  - Actions: `[Inspect Mode]` and `[Switch to Mode A]` (Mode A never needs confirmation). For a profile-driven weaker mode, an extra `[Edit profile "<name>"]` link. Switching to Mode A while a weaker profile auto-applies is sent as `SetRoutingMode(A)` (source becomes `MANUAL`).
- **Hero Connection Card** (`flex_row`, `p: 20px`, `justify_between`, `items_center`, `bg_surface`, `border: 1px border_default`, `radius: lg`):
  - **Left (`flex_row`, `gap: 16px`, `items_center`)**:
    - `64×64px` emblem (`torus` metal object sequence when connected/meshed, dimmed when disconnected)
    - `flex_col`, `gap: 4px`: protection pill text in `heading_lg`, active WireGuard relay + Tailnet IPv4/IPv6 in `code_mono`, session uptime.
  - **Right (`flex_row`, `gap: 12px`, `items_center`)**:
    - Primary action button (`Connect` / `Disconnect` — `Ctrl+Shift+C`, `accent_primary`)
    - Lockdown pill
- **Dual-Tunnel Summary Row** (`flex_row`, `gap: 16px`, `w_full`):
  - **Mullvad Tunnel Card** (`flex_col`, `flex_1`, `p: 16px`, `gap: 10px`, `bg_surface`, `radius: md`):
    - Header (`flex_row`, `justify_between`): `MULLVAD EXIT` (`label_mono`) + `[Change Location]` link
    - City/Country + Relay hostname + protocol summary from `TunnelState.protocol` (`WIREGUARD · OBFS AUTO · PQ ON · DAITA ON`) + exit IP. The Mullvad tunnel is connected in every mode, and the card adds a role line per mode:
      - A / B: `INTERNET EXITS HERE`.
      - C: `INTERNET EXITS HERE · ALSO EXIT FOR TAILNET PEERS USING THIS DEVICE`.
      - D: `[info] CARRIES TAILSCALE UNDERLAY · INTERNET EXITS VIA TAILNET NODE ‹node›` (`status_info`). The exit IP is labelled `Mullvad exit (underlay)` so nobody mistakes it for the internet egress address.
  - **Tailnet Mesh Card** (`flex_col`, `flex_1`, `p: 16px`, `gap: 10px`, `bg_surface`, `radius: md`):
    - Header (`flex_row`, `justify_between`): `TAILNET MESH` (`label_mono`) + `[View Peers]` link
    - Tailnet name, device IP, MagicDNS status, peers online, underlay path: `via Mullvad tunnel` in A, D and C with shielded underlay; `▲ direct via physical interface` in B and C with direct underlay; `confirmed when active` while the C underlay is unknown (§2.2).
    - Exit-node line: C: `ADVERTISED AS EXIT NODE` / `▲ NOT ADVERTISED YET` (§4 Screen 4); D: `USING EXIT NODE ‹node›` with `[Change…]` (§5.7); A/B: hidden unless there is an exit-node mismatch.
- **Quick Controls & Recent Events Row** (`flex_row`, `gap: 16px`):
  - **Active Network Card** (`flex_col`, `flex_1`, `p: 16px`, `gap: 8px`): the same resolution states as the Network Profiles "Current network" panel (§5B.2), compact; `[Manage Profiles]` link.
  - **Verification & Leak Summary Card** (`flex_col`, `flex_1`, `p: 16px`, `gap: 8px`): last leak check timestamp, `0 physical-interface leaks`, `[Open Leak Panel]` link (`Ctrl+L`).
  - **Recent Events** list below (max 5): `ProfileApplied`, `ProtectionBlocked`, `SplitTunnelRuleSuspended`, `Notice` events, each glyph + text + relative time.

### Screen 3: Locations
Mullvad exit relay picker (`flex_col`, `gap: 16px`, `h_full`).
- **Search & Filter Row** (`flex_row`, `gap: 12px`, `items_center`):
  - Search input (`Ctrl+K`, `flex_1`, placeholder: `"Filter country, city, or relay (e.g. se-mma-wg-001)"`)
  - Filter pills (`flex_row`, `gap: 8px`): `All`, `Pinned`, `Owned Hardware`, `DAITA`, `QUIC` (filters map to `Relay.owned/daita/quic`; no multihop filter until the contract exposes one).
- **Pinned Locations Strip** (`flex_col`, `gap: 8px`, shown when favorites exist):
  - `flex_row`, `gap: 10px`, `wrap`: Compact cards with `star` metal object (`18×18px`), country/city, latency (`28 ms`), `Enter` to connect.
- **Country / City / Relay List** (`flex_col`, `flex_1`, `bg_surface`, `border: 1px border_subtle`, `radius: md`, `overflow_y_scroll`):
  - Expandable country rows (`flex_row`, `justify_between`, `px: 16px`, `py: 10px`), indented city rows, and relay rows showing hostname (`code_mono`), load/latency badge, and star toggle button. Arrow keys navigate; `Enter` selects relay. The picker is enabled in every mode because Mullvad is connected in all of them. A `status_info` header note explains what the location means in the current mode:
  - A / B: "Your internet traffic exits at this location."
  - C: "Your internet traffic, and traffic this device forwards for tailnet peers, exits at this location."
  - D: "This relay carries Tailscale's connections. Your internet traffic exits at tailnet node ‹node›, not at this location."
  - Changing location re-runs apply → verify (`TRANSITIONING`); the list says "Changing location pauses tailnet connectivity briefly; traffic stays blocked until verified."

### Screen 4: Tailnet
Tailscale mesh peer & route inspector (`flex_col`, `gap: 16px`, `h_full`).
- **Tailnet Header Row** (`flex_row`, `justify_between`, `items_center`, `p: 16px`, `bg_surface`, `radius: md`):
  - `flex_col`, `gap: 4px`: Tailnet domain, local node name, Tailscale IPv4/IPv6 (`code_mono`), Underlay badge (`UNDERLAY VIA MULLVAD TUNNEL` in A, D and shielded C; `▲ UNDERLAY DIRECT` in B and direct-underlay C; `UNDERLAY: CONFIRMED WHEN ACTIVE` for C while unknown).
  - `flex_row`, `gap: 10px`: MagicDNS toggle, Accept Subnet Routes toggle, **Exit node control** (by mode):
    - **Mode D**: `Exit node: ‹node›` (`code_mono`, visible-escaped) + `[Change…]`, which opens `ExitNodePicker` (§5.7). If the selected peer is offline or no longer offers an exit node: `■ EXIT NODE UNAVAILABLE — TRAFFIC BLOCKED`. There is no "clear" control in D; leaving D is a mode change.
    - **Mode C**: `[server] THIS DEVICE IS AN EXIT NODE`. It shows `ADVERTISED` when `TailnetStatus.advertised_routes` contains both `0.0.0.0/0` and `::/0`, and `▲ NOT ADVERTISED YET` otherwise. Helper: "Tailnet admins must approve this exit node, and tailnet ACLs decide who may use it. Burrow cannot see approval status yet." (§C6). Using a different exit node is not available while advertising.
    - **Modes A / B**: read-only `Exit node: not used in Mode <x>`, plus `[Use a tailnet exit node…]`, which opens `ExitNodePicker` to switch to Mode D. Burrow never calls `SetExitNode` on its own outside Mode D, because that would change internet egress without a mode change.
- **Exit-node peers**: the `Exit Nodes` filter below lists peers with `exit_node_option`. Their row action (added to `Actions`) is `[Use as exit (Mode D)…]`, which opens `ExitNodePicker` with that peer preselected.
- **Peer Search Row** (`flex_row`, `gap: 12px`): Search input (`Ctrl+K`) + status filter (`All`, `Online`, `Exit Nodes`).
- **Peer Table** (`flex_col`, `flex_1`, `bg_surface`, `border: 1px border_subtle`, `radius: md`):
  - Columns (`flex_row`, `px: 16px`, `py: 10px`): `Node / OS` (`flex_2`), `Tailnet IP` (`flex_1`, `code_mono`), `Path / Relay` (`flex_1`, e.g., `DERP syd` or `Direct via wg0`), `Status` (`flex_1`, icon + text: `Online` / `Idle` / `Blocked by ACL`), `Actions` (`Copy IP`, `Ping`).

### Screen 5: Settings
Split layout (`flex_row`, `gap: 20px`, `flex_1`, `min_h: 0`): Left settings sub-nav (`w: 200px`, `flex_col`, `gap: 4px`) + Right scrollable settings pane (`flex_1`, `flex_col`, `gap: 20px`).

#### 5A. General, Service & Diagnostics
- **Protection Defaults**:
  - Default routing mode (`ModeCard` list, order A, C, D, B). B is gated by `ConfirmWeakerDialog` (`default_mode`) → `UpdateSettings{default_mode: B, confirm_weaker: true}`. C is sent without confirmation (shielded underlay); the direct-underlay option is disabled until §C1 lands. D is disabled as a default: "A default of Mode D needs a saved exit node, and Burrow cannot store one yet." (§C4).
  - Lockdown toggle. Turning it **off** opens `ConfirmWeakerDialog` (`lockdown_off`) → `UpdateSettings{lockdown_enabled: false, confirm_weaker: true}`. Turning it on needs no confirmation and works the same in every mode. No mode needs lockdown off, and Burrow never changes the setting on its own.
  - Allow LAN toggle, with the note "LAN, link-local and multicast access is controlled here, not by split-tunnel rules."
  - Default protocol settings (`ProtocolSettingsGroup`, §5.5). These apply in every mode, including D, because the Mullvad tunnel always carries at least Tailscale's underlay.
- **Appearance & Accessibility**: Theme (`Obsidian Dark` / `Studio Light` / `Follow OS`), Reduced Motion override, High-contrast focus ring toggle.
- **Service & Updates**: `burrow-service` daemon status, restart/reconnect IPC button, signed update status with `seal` metal object (`Verified Signature · SHA-256`).
- **Diagnostics Export**: `flex_col` card explaining exact metadata included (redacted logs, route snapshot, no private keys/tokens) with opt-in checkboxes for IP addresses, SSIDs and hostnames (all off by default), `disclosed_categories` listed before export, + `[Export Redacted Bundle]`.

#### 5B. Network Profiles (Per-SSID)

Workflow summary: *observe network → resolve (profile or Mode A default) → user reviews/creates/edits profile → weaker selections confirmed in-form → service validates → `ProfileApplied` event updates every surface.*

##### 5B.1 Spoofable-SSID notice (always visible, not dismissible)
`flex_row`, `gap: 10px`, `p: 12px`, `status_info`, `[alert-circle]` icon:
> **SSIDs are not a security boundary.** Anyone nearby can broadcast any network name, so a profile is a convenience trigger only. Unknown, ambiguous or unmatched networks always use **Mode A (Shielded mesh)** with the strongest protocol settings. Profiles cannot change the lockdown setting.

When at least one saved profile uses a weaker setting (Mode B, or Mode C with direct underlay once §C1 lands), a second line in `status_weaker` is appended: `▲ 2 profiles can switch this device into a weaker mode when their SSID is seen.` When at least one saved profile uses Mode C, a `status_info` line is appended: `[info] 1 profile makes this device a tailnet exit node when its SSID is seen.` Neither line can be dismissed.

##### 5B.2 Current network panel
`flex_col`, `p: 16px`, `gap: 8px`, `bg_surface`, `border: 1px border_default`, `radius: md`. Header `CURRENT NETWORK` (`label_mono`). Shows the observed SSID (`code_mono`, visible-escaped, labelled "unverified") and one resolution state:

| Resolution (`active_profile.source` + context) | Display | Actions |
|---|---|---|
| `NETWORK_PROFILE` | `[check] Saved profile "<name>" applied · <mode badge>` | `[Edit profile]` |
| `DEFAULT`, no profile matches | `[shield-check] Unknown network → MODE A DEFAULT · strongest settings` | `[Save profile for this network…]` (prefills SSID, Mode A) |
| `DEFAULT`, matching profile has `auto_apply = false` or global auto-apply off | `[info] Profile "<name>" matches but is not auto-applied → MODE A DEFAULT` | `[Edit profile]`; `[Turn on auto-apply]` (weaker profiles go through `ConfirmWeakerDialog` first) |
| `DEFAULT`, ambiguous (wired/cellular/unknown uplink, several Wi-Fi SSIDs, malformed SSID) | `[shield-check] Multiple or non-Wi-Fi uplinks → MODE A DEFAULT` | none |
| `MANUAL` | `[hand] Mode set manually · <mode badge>` (profile not driving mode) | `[Return to automatic]` (only if a profile/default would apply; weaker target → confirm) |

The distinction between the three `DEFAULT` rows depends on fields not yet in `ActiveProfile` (see `deviations.md` §C2); until then the UI shows the generic `DEFAULT` row and only names a matching profile when `profile_id` is populated.

##### 5B.3 Global profile controls
`flex_row`, `justify_between`, `items_center`, `p: 16px`, `bg_surface`, `radius: md`:
- Toggle `Automatically apply saved profiles when the network changes` (`Settings.auto_apply_network_profiles`). Turning it **on** while any saved profile is weaker (B; C-direct once §C1 lands) opens `ConfirmWeakerDialog` (variant `enable_auto_apply`) listing those profiles — a client-side gate that is stricter than the wire contract.
- Button `+ Add network profile` (`Ctrl+N`). Counter text `n profiles`.

##### 5B.4 Saved profiles list
`flex_col`, `gap: 8px`, sorted: currently active first, then by name. Empty state: `display_xl` "No saved networks", body "Every network uses Mode A (Shielded mesh). Add a profile only to change protocol settings or mode for a specific Wi-Fi network."

Each row (`flex_row`, `justify_between`, `items_center`, `p: 14px`, `bg_surface`, `border: 1px border_subtle` — `status_weaker_border` when `weaker_confirmed`, `radius: md`):
- **Left (`flex_col`, `gap: 4px`)**:
  - Name (`heading_md`) + `ACTIVE NOW` tag (`status_info`, text) when it is the applied profile.
  - `SSID` + value (`code_mono`, visible-escaped).
  - Mode badge: `● MODE A · SHIELDED MESH`, `● MODE C · MULLVAD-BACKED EXIT NODE`, `● MODE D · TAILNET EXIT OVER MULLVAD` (`status_protected`); `▲ WEAKER · MODE B · SPLIT MESH` (`status_weaker`). Any profile with `weaker_confirmed = true` renders `▲ WEAKER` whatever its mode (this covers C-direct before §C1 lets the UI name it).
  - Mode C profile: an extra `[server] ADVERTISES THIS DEVICE AS EXIT NODE` tag (`status_info`).
  - Mode D profile: an extra `[info] USES THE CURRENT TAILNET EXIT NODE — BLOCKS IF NONE IS SELECTED` tag (`status_info`). Profiles cannot store an exit node yet (§C4).
  - Protocol summary (`label_mono`): `WIREGUARD · OBFS AUTO · PQ ON · DAITA ON`. It applies in every mode. Settings below the strongest default get an `[info] BELOW DEFAULT STRENGTH` tag (informational, not a weaker mode).
  - Auto-apply: `AUTO-APPLY ON` / `AUTO-APPLY OFF — never applied automatically`.
- **Right (`flex_row`, `gap: 8px`)**: `Edit`, `Delete`.

##### 5B.5 Add / Edit profile form (modal, `flex_col`, `gap: 14px`, `w: 520px`)
Fields, in focus order:
1. **Name** — required, trimmed display, `body_md`.
2. **SSID** — text input (`code_mono`) + `[Use current network]` (disabled when no single Wi-Fi SSID is observed). Live byte counter `12 / 32 BYTES`. Validation (shown inline, never auto-corrected): empty → "Enter an SSID"; > 32 bytes UTF-8 → "SSIDs are at most 32 bytes (this is 37)"; control, invisible or bidi characters, or leading/trailing whitespace → the `burrow-core` `ProfileError` message (`Ssid::new` rejects them; it is normative). Matching is exact and case-sensitive — helper text says so. The field echoes the value visible-escaped (`␠`, `⟨U+202E⟩`) so a rejected look-alike is visible. An SSID already used by another profile shows an error "Profile "<name>" already uses this SSID" and blocks save (see `deviations.md` §C3).
3. **Routing mode** — `ModeCard` radio group (§5.2) in the order A (pre-selected, `RECOMMENDED`), C, D, B. No mode is implied by an unset value; the form always submits an explicit mode.
   - **C**: the underlay sub-choice shows `Shielded (default)` selected. `Direct ▲ weaker` is disabled with "Not supported by this service version" until §C1 lands. Selecting C reveals the `status_info` box *"When a network named ‹SSID› is seen, this device advertises itself as a Tailscale exit node and forwards tailnet peers' internet traffic through Mullvad. Anyone can broadcast this name."* This box has no checkbox because C with shielded underlay is not weaker.
   - **D**: disabled for new profiles and for changing an existing profile *to* D. Reason: "Profiles cannot save an exit node yet. Use Mode D from Home or Tailnet instead." (§C4). Editing a stored D profile keeps D selected and shows the §5B.4 D tag as static text. Its other fields can still be edited.
4. **Protocol settings** — `ProtocolSettingsGroup` (§5.5), defaulting to the strongest settings (WireGuard, obfuscation Auto, quantum-resistant on, DAITA on). Enabled for every mode: the Mullvad tunnel is always used. In D it carries Tailscale's underlay, and the group's helper text says so.
5. **Auto-apply** toggle — default `ON` for new profiles; text "When off, this profile is never applied automatically and the network uses Mode A."
6. **Weaker-mode gate** (inline `status_weaker` box). It appears when B is selected, or C with direct underlay once §C1 lands. Mode D never shows it.
   - Shown with an unchecked checkbox when the server will require `confirmed_weaker`: on **create** with a weaker setting, and on **update** that moves to a *different* weaker setting (A/C/D→B now; also →C-direct and B↔C-direct once §C1 lands).
   - When editing a stored weaker profile without changing its weaker setting, the box is a static warning (no checkbox), and the stored `weaker_confirmed` badge is displayed.
   - Copy, Mode B: *"When a network named ‹SSID› is seen, tailscaled's traffic will bypass the Mullvad tunnel and your ISP-facing IP address will be visible to tailnet peers, DERP relays and the Tailscale control plane. Anyone can broadcast this name. Other traffic stays in the Mullvad tunnel and is blocked if the tunnel drops."*
   - Copy, Mode C direct underlay (pending §C1): *"When a network named ‹SSID› is seen, this device becomes a tailnet exit node and tailscaled's own traffic will bypass the Mullvad tunnel, so your ISP-facing IP address will be visible to tailnet peers, DERP relays and the Tailscale control plane. Traffic forwarded for peers still exits via Mullvad. Anyone can broadcast this name."*
   - Checkbox: *"I understand that anyone broadcasting ‹SSID› can switch this device to ‹Mode B | Mode C with direct underlay›."*
   - The primary button reads `Save weaker profile` and is disabled until the box is checked. It submits `confirmed_weaker: true`; every other save sends `confirmed_weaker: false`.
   - Profiles never change lockdown, and no profile copy mentions lockdown as a requirement.
7. **Footer**: `Cancel` (initial focus on `Esc`) + `Save`. Server `INVALID_ARGUMENT` messages map to the offending field; unmapped errors appear in a form-level `ValidationMessage`. The form never rewrites user input to make it valid.

On successful save: the list updates; if the profile now applies, a `ProfileApplied` event drives the shell surfaces (no separate client-side mode change). A toast summarises: `Saved "Home" · MODE A`. A weaker profile becoming active is **not** a toast — it is the persistent `WeakerModeBanner`.

##### 5B.6 Delete
Confirmation dialog: "Delete profile "<name>"? Network ‹SSID› will use Mode A (Shielded mesh) with the strongest settings." Deleting never weakens protection, so no weaker gate. If the profile is active now, the text adds "Burrow will re-apply and re-verify policy now; tailnet connectivity pauses briefly."

#### 5C. Split-Tunnel Rules Editor

Workflow summary: *read semantics → build rule (action + selector) → local parse → `ValidateSplitTunnelRules` dry-run on the full candidate set → review findings → save (`Create`/`UpdateSplitTunnelRule`) → service re-applies and re-verifies policy → identity tracking may later suspend exclusions.*

##### 5C.1 Mode applicability banner (always visible)
- Modes A, B: `[info] Rules apply in MODE <x>. Protected components are never affected.` (`status_info`).
- Mode C: `[info] Rules apply to this device's own traffic in MODE C. Protected components are never affected. Traffic this device forwards for tailnet peers exits via Mullvad.` (`status_info`). Whether user exclusions can ever affect forwarded traffic is not defined; see §C8.
- Mode D: `[info] MODE D — rules are not applied: internet traffic uses tailnet exit node ‹node›, and Tailscale's connections stay inside Mullvad.` (`status_info`, not weaker). Rules stay saved and take effect again when you leave D.
- Not active (`TRANSITIONING`/`BLOCKED`): `■ Policy not active — all traffic is blocked until verification passes.`

User exclusions are allowed in Mode A; protection of tailscaled and other protected components is guaranteed by precedence and enforcement carve-outs, not by locking the editor.

##### 5C.2 Semantics card (`flex_col`, `gap: 8px`, `p: 16px`, `bg_elevated`, `border: 1px border_default`, `radius: md`)
Two columns (`flex_row`, `gap: 16px`):
- **`⇢ EXCLUDE · BYPASS TUNNEL`** — in Modes A–C, matching traffic leaves through the physical interface and reveals your real IP to the destination. Mode D ignores exclusions.
- **`⛨ INCLUDE · FORCE TUNNEL`** — matching traffic always uses the Mullvad tunnel. *Include always beats Exclude, regardless of how specific either rule is.*

Footer lines: "No matching rule → Mullvad tunnel." · "A rule with both a path and an IP/CIDR matches only when **both** match." · "Rule order does not matter." · "LAN access is set in Settings → General → Allow LAN."

**Evaluation order** (collapsible, mirrors `split-tunnel.md` exactly, numbered list):
1. Policy not active → **Blocked**.
2. Tailnet destination (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) while tailscaled runs → **Tailnet**.
3. Protected component → user rules never apply. tailscaled underlay: Mullvad tunnel in A, D and shielded C; direct in B and direct-underlay C (Burrow's own system exclusion, never a user rule). Other protected components: always the Mullvad tunnel.
4. Mode D → **Tailnet** (internet traffic goes to the selected exit node; rules ignored).
5. Any matching Include → **Mullvad tunnel**.
6. Any matching, non-suspended Exclude → **Direct**.
7. Otherwise → **Mullvad tunnel**.

Note under the list: "Traffic from an unidentified program only matches IP/CIDR-only rules."

##### 5C.3 Protected components strip (`flex_row`, `wrap`, `gap: 8px`, `p: 12px`, `status_protected`, `[lock]` icon)
Title: `PROTECTED — CANNOT BE USED IN ANY RULE`. Chips (`code_mono`): `burrow-service`, `burrow`, `burrow-ui`, `burrow-daemon`, `burrow-vpn-daemon`, `mullvad-daemon`, `mullvad`, `mullvad-setup`, `tailscaled`, `tailscale`, `tailscale-ipn`, followed by any service-registered install paths. Helper: "Matched by file name in any folder (copies and renames are refused too). IP/CIDR exclusions are enforced with a carve-out so these components never bypass the tunnel."

##### 5C.4 Rule builder (`flex_col`, `gap: 10px`, `p: 16px`, `bg_surface`, `radius: md`)
1. **Action** — segmented control `Exclude (bypass)` / `Include (force tunnel)`, **no default selection**; `[Validate & Add]` is disabled until chosen.
2. **Selector** — two optional inputs side by side with an `AND` connector label shown when both are filled; at least one required ("Enter a program path, an IP/CIDR, or both").
   - **Program path** (`code_mono`) + `[Browse…]` file picker. Platform flavor is fixed to the host and shown as a tag (`WINDOWS PATH` / `UNIX PATH`). Below the input, `Canonical: c:\program files\app\app.exe` preview (Windows lowercased, `/`→`\`) so the user sees exactly what will be stored.
   - **IP / CIDR** (`code_mono`), placeholder `192.168.10.0/24 or 2001:db8::/48 or 203.0.113.7`. When Exclude is selected, helper text: "Exclusions need at least /8 (IPv4) or /16 (IPv6) and cannot touch reserved, tailnet or VPN-internal ranges."
3. **Label** — optional, ≤ 128 characters, counter shown.
4. **Consequence preview** (Exclude only, `status_weaker` text, no checkbox): "Traffic ‹from app.exe› ‹to 192.168.10.0/24› will bypass Mullvad and reveal your real IP to those destinations."
5. **`[Validate & Add]`** — runs local parse, then `ValidateSplitTunnelRules` with *existing rules + candidate*. Saving is blocked while any error finding exists.

**Field errors** (inline `ValidationMessage`, exact text from `RuleError`; examples of required coverage):

| Input | Message shape |
|---|---|
| `app.exe`, `./app`, `~/bin/app`, `C:foo.exe`, `\foo.exe` | Path must be absolute |
| `/usr/bin/../app`, `/usr//bin/app` | `.`/`..`/empty components are not allowed |
| `*`, `?`, `[`, `$`, `%`, `{…}`, backtick, `<`, `>`, `|`, `"` | Wildcards and expansion characters are not allowed |
| `\\server\share\a.exe`, `\\?\C:\a.exe`, `C:\PROGRA~1\a.exe`, `C:\a.exe:stream`, `C:\a.exe.`, `C:\CON.exe`, `C:\tool.bat` | Specific Windows-path rejection (UNC/device, 8.3 name, ADS, trailing dot/space, reserved name, must end in `.exe`) |
| `/usr/bin\app` (Unix) | Backslash not allowed in Unix paths |
| `…/tailscaled`, `C:\x\Mullvad.exe` | "‹name› is a protected component and cannot be used in rules" |
| `10.1.2.3/8` | "Host bits are set — did you mean 10.0.0.0/8?" + explicit `[Use 10.0.0.0/8]` button (user-initiated replacement, never silent) |
| `010.0.0.1`, `10.0.0.0/08`, `fe80::1%eth0`, `::ffff:1.2.3.4`, ` 10.0.0.0/8` | Leading zeros / non-canonical prefix / zone id / IPv4-mapped / whitespace not allowed |
| Exclude `0.0.0.0/0`, `10.0.0.0/7`, `2001::/15` | Exclusion too broad (min /8 IPv4, /16 IPv6) |
| Exclude `10.0.0.0/8` | Overlaps VPN-internal `10.64.0.0/10` — "use 10.0.0.0/10 and 10.128.0.0/9" (text only) |
| Exclude overlapping `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, multicast, tailnet/VPN IPv6 ranges | Overlaps reserved range ‹range› |

**Set findings** (`FindingRow`, §5.4), shown under the builder and pinned to affected rows:

| Code | Severity | UI |
|---|---|---|
| `duplicate`, `contradiction`, `shadowed_exclusion`, `too_many_rules` | error | `■` `status_lockdown` text; blocks save |
| `redundant` | warning | `▲` `status_weaker`; save allowed |
| `partial_override` | info | `[info]` `status_info`: "Include wins for the overlapping part" |

Counter `n / 512 rules`.

**Save effect notice** (shown on the button's description and briefly as `TRANSITIONING`): "Saving re-applies and re-verifies the firewall policy. Tailnet connectivity pauses briefly; traffic stays blocked until verification passes."

##### 5C.5 Active rules table (`flex_col`, `gap: 6px`)
Filter (`Ctrl+K`) + filter pills `All` / `Exclude` / `Include` / `Suspended`. Each row (`flex_row`, `justify_between`, `items_center`, `p: 12px`, `bg_surface`):
- Action badge (`⇢ EXCLUDE` / `⛨ INCLUDE`, icon + text).
- Selector (`code_mono`): `path`, `cidr`, or `path AND cidr`. Label in `body_sm` below.
- **Identity status** (`IdentityBadge`, §5.4):
  - Exclude with program path, bound: `[fingerprint] IDENTITY BOUND` (tooltip: "Bound to this exact file; if it changes, the rule pauses and traffic is tunneled").
  - Suspended (`suspended = true`), cause from the latest `SplitTunnelRuleSuspended` event:
    - `binary_replaced` → `▲ PAUSED · FILE REPLACED — traffic tunneled`
    - `process_image_mismatch` → `▲ PAUSED · DIFFERENT PROGRAM RAN FROM THIS PATH — traffic tunneled`
    - `path_missing` → `▲ PAUSED · FILE MISSING — resumes only if the same file returns`
    - unknown cause → `▲ PAUSED — traffic tunneled`
    Suspension is fail-closed (safer), so it uses `status_info` with an `[alert-circle]` icon and text, not `status_weaker`.
  - Include with program path: `NOT BOUND — includes never pause` (`status_neutral`).
  - IP/CIDR-only: `—` with accessible text "no program identity".
- Inline findings (warning/info) for the row.
- Actions: `Edit`, `Delete`; suspended rows add `[Review…]`. There is **no** enable/disable toggle (the contract has no such field); remove a rule to stop it.

**Review suspended rule** (dialog): shows path, cause, time, and: "Resuming lets the program now at this path bypass the Mullvad tunnel. If you did not update this program yourself, delete the rule." Checkbox "I trust the program currently at this path" + `Re-confirm identity` (disabled until checked) and `Delete rule`. Re-confirm requires a contract addition (`deviations.md` §C5); until it exists the button is disabled with that explanation, and **Edit is also disabled for suspended exclusions** so editing cannot silently re-bind a replaced binary.

**Edit**: opens the builder pre-filled; saving uses `UpdateSplitTunnelRule` and the rule receives a new canonical id (the UI keeps row focus by matching the returned rule). Helper: "Editing creates a new rule identity."

**Suspension notifications**: `SplitTunnelRuleSuspended` adds a Recent Events entry on Home, the rail badge `▲ n SUSPENDED`, an assertive announcement, and (if enabled) an OS notification "Split-tunnel rule paused: ‹path› changed. Its traffic is now tunneled."

##### 5C.6 Test a flow (`flex_row`, `gap: 10px`)
Destination IP + optional program path → `InspectPath`. Result: egress verdict badge (`TUNNELED` / `TAILNET` / `▲ DIRECT (BYPASS)` / `■ BLOCKED`), mode (in D, a non-tailnet destination with `EGRESS_TAILNET` is labelled `TAILNET · EXIT NODE ‹node›`), matched rule (link to row), and the explanation steps verbatim as an ordered list. Shortcut: `[Open in Path Inspector]`.

#### 5D. Path Inspector
Live view of kernel/firewall routing and permits (`flex_col`, `gap: 12px`).
- **Toolbar (`flex_row`, `justify_between`, `items_center`)**: Filter input (`Ctrl+K`) + `[Refresh Snapshot]` button + Last updated timestamp (`code_mono`).
- **Flow query** (same as 5C.6) at top.
- **Route & Permit Table** (`flex_col`, `bg_surface`, `border: 1px border_subtle`, `radius: md`). Needs a snapshot RPC that `burrow.v1` does not have yet (`deviations.md` §C12); until then the table shows that reason instead of rows:
  - Header & Rows (`flex_row`, `px: 14px`, `py: 8px`, `code_mono`):
    - `Destination / Selector` (`flex_2`, e.g., `100.64.0.0/10`, `tailscaled (underlay)`, `0.0.0.0/0`)
    - `Interface` (`flex_1`, e.g., `tailscale0`, `wg-mullvad0`, `eth0`)
    - `Mark / Policy` (`flex_1`, e.g., `fwmark 0x6d6f` / `WFP Permit #14`)
    - `Verdict` (`flex_1`, icon + text, mapped from `Egress`): `TUNNELED`, `TAILNET`, `▲ DIRECT (BYPASS)`, `■ BLOCKED (FAIL-CLOSED)`.

#### 5E. Leak Panel
Real-time fail-closed and leak-verification panel (`flex_col`, `gap: 16px`).
- **Overall Verification Banner** (`flex_row`, `justify_between`, `items_center`, `p: 16px`, `radius: md`, `status_protected` or `status_lockdown`):
  - Status icon + `NO LEAKS DETECTED — MODE <x> VERIFIED` (or `LEAK / POLICY DEGRADATION DETECTED`). In B and direct-underlay C, the passing banner adds `▲ by design, MODE <x> sends tailscaled's underlay directly`. In D it adds `[info] internet traffic exits via tailnet node ‹node› (inside Mullvad)`.
  - `[Run Verification Check]` button
- **Check Grid** (`flex_col`, `gap: 10px`), one row per `LeakCheckResult` (glyph + text + detail):
  1. **Physical-Interface Underlay Check**: Confirms only WireGuard packets to the Mullvad relay cross the physical NIC (`eth0` / `wlan0`). This is expected in A, D and shielded C. In B and direct-underlay C, tailscaled's underlay is the one allowed exception, and nothing else may be direct.
  2. **Firewall & Kill-Switch Enforcement**: Confirms nftables (Linux) / WFP (Windows) drop rules are active and verified before `tailscaled` runs, in every mode.
  3. **DNS Leak Check**: Confirms no DNS query leaves through the physical interface. In A–C, non-MagicDNS queries resolve through Mullvad tunnel DNS. The expected resolver path in D is an open decision (§C8), and the row shows only the physical-interface result until it is decided.
  4. **IPv6 & Split-Tunnel Guard**: Confirms IPv6 is tunneled or blocked, protected components are not exempted, and suspended exclusions are tunneled.

---

### Screen 6: Tray Menu
Compact `320px`-wide `flex_col` popover (`p: 12px`, `gap: 10px`, `bg_surface`, `border: 1px border_default`, `radius: lg`, `tray_shadow`). Native tray menus (see `deviations.md` item 4) render the same rows as text items with the same glyph + text strings.
1. **Header (`flex_row`, `justify_between`, `items_center`)**:
   - `burrow-emblem.svg` + `BURROW` (`label_mono`) + Lockdown pill (`[lock] LOCKDOWN ON` / `[lock-open] LOCKDOWN OFF`)
2. **Conditional Weaker-Mode Strip** (`flex_row`, `p: 8px 10px`, `radius: sm`, `status_weaker`):
   - `▲ WEAKER MODE: MODE B` or `▲ WEAKER MODE: MODE C · DIRECT UNDERLAY` (+ `· profile "<name>"` when a profile set it). Shown only under §2.3 rule 2, so **not** for shielded C or for D. The same row slot shows the exit-node mismatch strip (§2.2) when that applies.
3. **Primary Status & Toggle (`flex_row`, `justify_between`, `items_center`, `p: 10px`, `bg_elevated`, `radius: md`)**:
   - `flex_col`: protection pill text + relay hostname (`code_mono`)
   - `Connect` / `Disconnect` button
4. **Context Rows (`flex_col`, `gap: 4px`)**:
   - `Location: Stockholm, SE ›` (quick location submenu)
   - `Mode: Mode A (Shielded mesh) ›`. The submenu lists `A · Shielded mesh`, `C · Mullvad-backed exit node`, `D · Tailnet exit over Mullvad…` and `▲ B · Split mesh (weaker)…`. A and C (shielded underlay) apply immediately. Items ending in `…` open the main window, because tray menus cannot host a checkbox or picker: B opens `ConfirmWeakerDialog` and D opens `ExitNodePicker` (§5.7). D is disabled with "(needs service update)" while §C4 is open. When D is active, the row reads `Mode: Mode D · exit ‹node› ›`.
   - `Network: Corp-5G · profile "Office" ›` or `Network: unknown → Mode A default ›` (opens Network Profiles)
   - `Tailnet: 4 peers online ›`
   - `Split tunnel: ▲ 1 rule paused ›` (only when suspensions exist)
5. **Footer (`flex_row`, `justify_between`, `pt: 8px`, `border_t: 1px border_subtle`)**:
   - `Open Burrow` button + `Quit` button

---

## 5. Shared Components

Every screen above composes these; they are the only place each security string is defined.

### 5.1 `StatusPill` / `LockdownPill` / `WeakerModeBanner`
- Inputs: `State` (§2.2). Layout `flex_row`, `gap: 6px`, `px: 10px`, `py: 4px`, `radius: pill`, `label_mono`; glyph + icon + text always; short/long text variants with the long text as accessible name.
- `WeakerModeBanner` variants: `pill` (top bar), `strip` (Home, tray), `inline` (forms). Never dismissible; no close button rendered.

### 5.2 `ModeCard` (radio row)
Rendered as editorial hairline rows like the other lists (profiles, peers), not boxed cards: `flex_col`, `gap: 8px`, `py: 12px`, `border_b: 1px border_subtle` (weaker modes: `status_weaker_border`). The title row (`◉`/`○ MODE X · name`) is a focusable button with no fill or outline; selection shows as `◉` plus the selected text weight, focus as the focus ring. Content: radio + `MODE X` badge + UI name (§2.1) + one-line consequence. Canonical order: A, C, D, B.
- A · Shielded mesh — "Internet and Tailscale's connections both go through Mullvad. Nothing reaches your network outside the Mullvad tunnel." `RECOMMENDED`
- C · Mullvad-backed exit node — "This device becomes a tailnet exit node, and traffic it forwards exits via Mullvad. Tailscale's connections stay inside Mullvad by default."
  - Nested underlay choice (`flex_row`, `gap: 8px`, indented under the card, shown when C is selected): `◉ Shielded underlay (default)` / `○ ▲ Direct underlay (weaker)`. The direct option's consequence: "Tailscale connects outside Mullvad; your ISP IP is visible to tailnet peers and Tailscale." It is disabled with "Not supported by this service version" until §C1 lands. Choosing it does not commit: like B, it opens the gate or dialog (`mode_c_direct`).
- D · Tailnet exit over Mullvad — "Internet goes through a tailnet exit node you choose. Tailscale's connections, the Mullvad tunnel and lockdown all stay on." The secondary line reads `Exit node: ‹node›` or `Exit node: choose one…`. This card is not weaker and uses `border_default`, never `status_weaker_border`.
- B · Split mesh — "▲ Tailscale connects outside Mullvad. Your ISP IP is visible to tailnet peers, DERP relays and Tailscale. Other traffic stays in Mullvad."
Arrow keys move selection within the group. Selecting B or C-direct does not commit: it reveals the gate (forms) or opens `ConfirmWeakerDialog` (immediate actions). Selecting D does not commit either: it opens `ExitNodePicker` (§5.7). Disabled cards keep their focusability, and their reason text is part of the accessible description.

### 5.3 `ConfirmWeakerDialog`
Modal, `w: 460px`, `status_weaker` header `▲ CONFIRM WEAKER PROTECTION`. Variants and wire mapping:

| Variant | Trigger | Request |
|---|---|---|
| `mode_b` | Switch to B (Home, tray, Settings), connect-with-mode | `SetRoutingMode{mode: B}` / `StartConnection{mode: B}` with `confirm_weaker: true` |
| `mode_c_direct` | Switch to C with direct underlay, or change C's underlay shielded → direct | **Pending §C1**: no request exists. The variant is specified but cannot be opened; its trigger is disabled |
| `default_mode` | Default mode → B (C-direct once §C1 lands) (Settings, Onboarding) | `UpdateSettings{default_mode}` + `confirm_weaker: true` |
| `lockdown_off` | Lockdown toggle off | `UpdateSettings{lockdown_enabled: false}` + `confirm_weaker: true` |
| `enable_auto_apply` | Global or per-profile auto-apply on with weaker profiles | `UpdateSettings` / `UpdateNetworkProfile` (client-side gate only) |

Mode A, shielded C and D never open this dialog. `confirm_weaker` is `false` for them. Any `PERMISSION_DENIED` / `FAILED_PRECONDITION` the service returns is shown verbatim and never retried with `confirm_weaker: true`.

Body: mode-specific consequence text (same strings as §5B.5, minus the SSID clause), an unchecked acknowledgment checkbox, `Cancel` (initial focus, `Esc`) + `Confirm` (`status_weaker` styled, disabled until checked). The checkbox reads *"I understand that ‹Mode B | Mode C with direct underlay› exposes my ISP-facing IP address to the tailnet."* (or, for `lockdown_off`, *"I understand traffic is not blocked while Burrow is disconnected."*).

Network-profile forms use the in-form gate (§5B.5 item 6) instead of this dialog, so the user confirms exactly once per change.

### 5.4 `ValidationMessage`, `FindingRow`, `IdentityBadge`
- `ValidationMessage`: `flex_row`, `gap: 6px`, icon + `body_sm` text, severity token; attached to its field as accessible description.
- `FindingRow`: severity glyph + code (`label_mono`) + message + clickable affected rule ids (focus the row).
- `IdentityBadge`: states listed in §5C.5; glyph + text, never color alone.

### 5.5 `ProtocolSettingsGroup`
Protocol (`WireGuard`, only value; rendered as read-only select), Obfuscation (`Auto` default / `Off` / `UDP2TCP` / `Shadowsocks` / `QUIC`), Quantum-resistant toggle (default on), DAITA toggle (default on). Any value below the default shows `[info] Below default strength` (not a weaker mode, no confirmation). `UNSPECIFIED` is never sent.

### 5.6 `NetworkChip`
Icon (`wifi`/`ethernet`/`help-circle`) + SSID or uplink type (`code_mono`, truncated with full value in tooltip and accessible name) + resolution (`PROFILE "<name>"`, `MODE A DEFAULT`, `MANUAL`) + mode badge. Always prefixes SSIDs with "unverified" in its accessible name.

### 5.7 `ExitNodePicker` (Mode D selection)
Modal, `w: 460px`, `status_info` header `[route] USE A TAILNET EXIT NODE`. It is the only way into Mode D, so Mode D always has an exit node chosen before it is requested.
- **Peer list** (`flex_col`, `gap: 6px`, `max_h: 320px`, `overflow_y_scroll`, `Ctrl+K` filter): only peers with `exit_node_option = true`. Each row shows a radio, `hostname` (`code_mono`, visible-escaped), OS, and online state as glyph + text. Offline peers are listed but disabled ("offline"). There is no pre-selection, except the peer the user picked from Tailnet → `[Use as exit (Mode D)…]`. If no peer offers an exit node, the empty state reads "No tailnet device offers an exit node. A tailnet admin must enable one." and the confirm button is absent.
- **Allow LAN access** toggle (`SetExitNodeRequest.allow_lan_access`): default `OFF`, with text "Lets this device reach your local network while using the exit node."
- **Egress-trust notice** (`status_info`, no checkbox): *"Your internet traffic will exit from ‹node›. Whoever runs that device and its network can see which sites you visit, as with any exit. Your connection to ‹node› travels inside Mullvad, and Mullvad's tunnel and lockdown stay on. If ‹node› becomes unavailable, Burrow blocks internet traffic instead of sending it directly."*
- **Footer**: `Cancel` (initial focus, `Esc`) + `Use ‹node› and switch to Mode D` (`accent_primary`), disabled until a peer is selected.
- **Request**: a single atomic request that sets Mode D together with the chosen peer (§C4). The UI must **not** emulate it as `SetExitNode` followed by `SetRoutingMode(D)` (or the reverse). Either order briefly runs a mode whose policy does not match its exit-node state. Until §C4 lands, the confirm button is disabled with "Needs a service update to switch to Mode D safely." The picker stays browsable.
- **Change exit node while in D**: the same picker with the title `CHANGE EXIT NODE`. This is the one place `SetExitNode{peer_id, allow_lan_access}` may be called on its own, because the mode does not change. It goes through apply → verify (`TRANSITIONING`), and failure gives `BLOCKED`.
