# Burrow Lite — design

`crates/burrow-ui-lite` (binary `burrow-lite`) is a second desktop front-end
for Burrow: a compact, tray-first utility window. It is deliberately the
opposite of the editorial `burrow-ui` look (chrome frame sequences, dither
backdrop, serif display type, glowing traces) and is built to cost close to
nothing while it sits on screen or in the tray.

It is a presentation layer only. The view-model (`burrow_ui::state`), the
command gate (`burrow_ui::commands`), the IPC client (`burrow_ui::ipc`) and
the tray (`burrow_ui::tray`, `tray_model`) are shared with `burrow-ui`, so
every security decision (what counts as protected, which commands need a
confirmation, when controls are disabled) is the same code in both apps.

## Toolkit decision

**GPUI, the revision already pinned in `docs/design/ui/gpui-pin.md`, without
`gpui-component`.** Decided inside a ~20 minute timebox:

* The cost of `burrow-ui` is not GPUI itself but what it is asked to draw:
  `docs/design/ui/perf.md` measured the idle app with all animation switched
  off at ~1.3 % of a core, against 7 % (Home) and 16 % (Onboarding) with it.
  GPUI only presents a frame when a view is notified or input arrives, so a
  UI with no timers driving frames is close to free.
* Reusing GPUI adds **no new dependencies** (nothing new for `deny.toml`,
  no new `unsafe` surface, one text/rendering stack in the workspace) and
  lets the lite app share the tray controller, whose event loop integration
  with GPUI is already solved (`gpui-pin.md`, `tray-icon` section).
* Alternatives considered on paper, not built: `egui`/`eframe` (reactive,
  but a second windowing + GPU stack and tray integration to redo), `iced`
  (larger runtime), Slint (its own licence review and a large dependency),
  `native-windows-gui` (Windows only). None was measured, so the docs make
  no claim that GPUI is the lightest possible toolkit, only that it meets
  the targets in `perf.md` without new dependencies.
* `gpui-component` is not used: its text input blinks a caret on a timer
  (continuous frames while focused) and its theme/root setup is not needed.
  The one text field (search) is a small key-driven field with a static
  caret.

## Principles

1. **Status first.** The protection state is the largest thing in the
   window and is repeated in the header on every screen.
2. **Meaningful colour only.** Neutral surfaces; one accent (blue) for
   interaction (active tab, primary button, focus, links). Green / amber /
   red appear only on status, and always with a glyph and words
   (● protected, ▲ weaker, ■ blocked/unprotected, ○ neutral) — never colour
   alone.
3. **Nothing moves.** No animation, transition, blinking caret, spinner or
   timer-driven frame. A frame is drawn on input, on a real state change,
   or on resize/theme change.
4. **Utility density.** System UI font, 13 px body, 44 px list rows, one
   column. Works from 340 × 420 up; default 400 × 600.
5. **Fail-closed wording.** Unknown or stale status is "Status unknown"
   with controls disabled, never a stale "Protected". Mode D without an exit
   node is never "Protected". Untrusted names (peers, relays, rule labels,
   service errors) are escaped (`escape_untrusted_text`).
6. **No upstream product names** in user-visible text (enforced by
   `tests/no_product_names.rs`).

## Tokens (`src/theme.rs`)

| Token | Light | Dark | Use |
|---|---|---|---|
| `bg` | `#F4F5F7` | `#121418` | window |
| `surface` | `#FFFFFF` | `#1B1E23` | cards, rows, inputs |
| `hover` | `#ECEEF1` | `#252930` | hover / keyboard highlight |
| `border` | `#D9DDE3` | `#323741` | hairlines, control borders |
| `text` | `#15181D` | `#E7E9EC` | body text |
| `text_muted` | `#535B68` | `#A0A7B2` | labels, secondary text |
| `accent` | `#1F56D1` | `#7BA3FF` | the one accent |
| `on_accent` | `#FFFFFF` | `#0B1426` | text on accent fill |
| `good` | `#17703F` | `#4FC487` | protected |
| `warn` | `#8A5300` | `#E8B44F` | weaker protection |
| `danger` | `#B3261E` | `#FF8077` | blocked, unprotected, unknown, errors |

Every text token (including the status and accent colours) is ≥ 4.5 : 1
against `bg`, `surface` and `hover` in both themes, and `on_accent` ≥ 4.5 : 1
on `accent`; `theme::tests::all_text_tokens_meet_wcag_aa_on_every_surface`
enforces it.

Sizes: gutter 16, gap 8, radius 6, control 32, primary button 40, tab bar
40, list row 44. Type: headline 26/32 semibold, title 15/20, body 13/18,
small 12/16. Font: the platform UI font (GPUI `.SystemUIFont`: Segoe UI on
Windows).

Theme: System (default, follows the OS and re-renders on change), Light or
Dark, stored in `ui-lite.toml` next to the full app's `ui.toml` (separate
file, so the two apps never overwrite each other).

## Layout

```
┌───────────────────────────────────┐
│ Burrow                ● Protected │  header: name + live status
│ Status  Locations  Mesh  Settings │  tabs (Ctrl+1..4), accent underline
├───────────────────────────────────┤
│                                   │
│            screen body            │
│                                   │
├───────────────────────────────────┤
│ ■ error text            Dismiss   │  only when there is an error / toast
└───────────────────────────────────┘
```

## Screens

### Status (Ctrl+1)

* Card: glyph + headline in the status colour, one detail line, and the
  primary button: **Connect** (accent fill) or **Disconnect** (neutral) —
  disabled while status is unknown.
* Facts: Exit (city, country · relay, or the mesh exit node in Mode D),
  Public IP, Mesh (`On · 43 of 64 peers online`, `Sign-in needed`, `Off`),
  Lockdown.
* Alerts (amber/red left bar + glyph) for weaker mode, an exit node set
  outside Mode D, or "controls are disabled" while status is unknown.

| Service state | Headline | Tone |
|---|---|---|
| offline / connecting / stale | Status unknown | red ■ |
| Protected (and, in Mode D, an exit node is set) | Protected | green ● |
| Protected in Mode D with no exit node | Blocked | red ■ |
| ProtectedWeaker | Weaker protection | amber ▲ |
| Transitioning | Securing… | neutral ○ |
| Blocked | Blocked (fail-closed · reason) | red ■ |
| Disconnected, lockdown on | Disconnected | neutral ○ |
| Disconnected, lockdown off | Unprotected | red ■ |

### Locations (Ctrl+2)

Search field (Ctrl+K focuses it; matches city, country, code or hostname),
All / Pinned segmented control, count, then a **virtualised** list
(`uniform_list`, only visible rows are built). Row: "City, Country" over the
hostname, `✓ Current` for the connected relay, ☆/★ pin. Click or Enter
selects (`SetLocation`); ↑/↓ move the highlight while the field is focused.
Filtered rows are cached and rebuilt only when the relay list, pins, query
or current relay change.

### Mesh (Ctrl+3)

Card with this device (name · first address, **Copy IP**) and the current
exit node (**Clear**). Search field, count, virtualised peer list sorted
exit node → online → name: online dot, name, address (or "offline"),
**Copy IP**, and **Use as exit** on online exit-capable peers when the mode
is D. Enter on a highlighted peer copies its IP.

### Settings (Ctrl+4)

* Mode: radio list in strength order A, C, D, B; B is labelled `▲ weaker`.
  Changing mode goes through the shared command gate, so B opens the
  confirmation dialog (unchecked acknowledgement, Confirm disabled until
  checked).
* Lockdown: state + Turn on / Turn off (off goes through the same gate).
* Split tunnel: rules (target, Bypass VPN / Always VPN, label, ▲ paused
  when suspended) with Remove. Creating rules stays in the full app.
* Leak check: Run check + result; failing checks listed in red.
* Appearance: System / Light / Dark.
* Footer: service endpoint and liveness.

### Confirmation dialog

Scrim over the window, card with an amber "▲ Confirm weaker protection"
title, the shared consequence text, the acknowledgement checkbox and
Cancel / Confirm. Esc cancels.

## Keyboard

| Keys | Action |
|---|---|
| Ctrl+1 … Ctrl+4 | Status, Locations, Mesh, Settings |
| Ctrl+K | focus search (switches to Locations from Status/Settings) |
| ↑ / ↓, Enter | move / choose in the focused list search |
| Tab / Shift+Tab | move focus between controls (focus shown in accent) |
| Enter / Space | activate the focused control |
| Esc | cancel dialog → clear search → leave search → dismiss error → close window to the tray |

## Window and tray lifecycle

The app is tray-first. Closing the window (or Esc on an idle window)
**destroys** the window and its GPU surfaces; the model, IPC client and
tray icon keep running, and the tray's Open / Location / Mode items reopen
it (Mode B or a confirmation-needing toggle reopens it with the dialog).
While no window exists the IPC liveness probe slows to 10 s and the tailnet
refresh to 60 s (`IpcServiceHandle::set_background`); state changes still
arrive immediately over the open stream. Without a tray host, closing the
window quits.

## Known gaps

* The search field has no IME composition, caret movement or selection
  (typing, Backspace, Esc only). Non-Latin input methods need the full app.
* No screen-reader support (GPUI has no accessibility tree on this
  revision; same as `burrow-ui`).
* Not in the lite app: onboarding, network profiles, rule creation, path
  inspector, diagnostics export, mesh sign-in. They remain in `burrow-ui`
  and the CLI.
* The tray menu text comes from the shared tray model and still says
  "Tailnet" where the lite window says "Mesh".
