# Burrow UI — performance budget

Applies to `crates/burrow-ui`. The UI is fully static and event-driven: it
has **no animations and no continuous redraw drivers**. The animated dither
backdrop, the onboarding signal traces, the looping chromatic-metal
sequences and their shared animation clock were removed (2026-11-30) because
they cost CPU and GPU time while idle (≈ 6–26 % of a core on Windows, see
the history below) for decoration only.

## What replaced them

| Was | Now |
| --- | --- |
| Dither backdrop (8 Hz timer, texture uploads + patch quads) | flat `bg_canvas` theme colour |
| Onboarding traces with moving pulses (30 fps overlay) | a static emblem medallion (one rounded quad + SVG) |
| Looping metal objects (48-frame PNG sequences, decoded per object) | the single embedded poster PNG per object (`gpui::img`, decoded once and cached by GPUI) |
| `anim_clock`, `AnimOverlay`, `Backdrop`, `MetalRegistry`, `build.rs` frame embedding | removed; `AppShell` is a flat background around the cached main view |
| "Reduced motion" toggle | removed from Settings (nothing moves); the preference key is still read and written so existing `ui-prefs` files stay valid |

The metal frame sequences (`assets/ui/metal/*/<object>/frame_*.png`, both
presets, and `manifest.json`) are no longer shipped; `tools/burrow-assetgen`
can still regenerate them. The posters under `assets/ui/metal/glossy/` stay.

## When the window repaints

Only when `BurrowApp` calls `cx.notify()`, which happens only when something
displayed changed:

* IPC updates wake the UI at once (no polling latency). An incoming `State`
  identical to the current one (liveness probe) does not re-render; neither
  do offline-retry status updates nor re-fetches of identical relay / peer
  data (`data_rev` is unchanged).
* Tray actions, input, resize and theme changes.
* A housekeeping tick (500 ms focused, 5 s in the background) handles
  time-based state (status staleness, toast expiry) and preference
  persistence; it notifies only if one of those changed.

`BurrowApp` is wrapped in `AnyView::cached`, so a shell-only re-render
replays its last layout and paint. Long lists (locations / relays, tailnet
peers) render through `uniform_list` with rows cached in `views::list` until
the data (`data_rev`) or the query changes.

## Background IPC pacing

While the window is inactive, minimised or closed to the tray, the UI calls
`IpcServiceHandle::set_background(true)`: the `GetState` liveness probe slows
from 2 s to 10 s and the tailnet refresh from 10 s to 60 s. The state
subscription stays open, so real changes still arrive immediately. The
staleness threshold widens to 25 s to match; back in the foreground it
returns to 5 s once a fresh `State` arrives (or after one slow probe period),
so the pending slow probe never flashes "stale".

## How to measure

1. `cargo build -p burrow-ui --release` with
   `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` (needed for
   `BURROW_UI_SCREEN`) and `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false`.
2. `BURROW_UI_PERF=1 BURROW_UI_SCREEN=home target/release/burrow-ui`
   (screen names: `onboarding`, `home`, `locations`, `tailnet`, `general`, …).
   Once per second stderr shows `shell/s` (≈ presented frames),
   `app_render/s` and its mean ms. Expected on any idle screen: both 0/s.
3. **CPU on Windows: use `QueryProcessCycleTime`**, divided by the nominal
   clock and wall time; `TotalProcessorTime` / Task Manager are quantised to
   15.625 ms ticks and unreliable for small loads. Linux:
   `pidstat -p <pid> 1`.

## History

Before the removal (Windows 11, 1440×960 at 150 %, 120 Hz, service offline,
measured 2026-11-28): idle app with nothing animated 1.3 % of one core;
dither backdrop alone 6.6 %; Home with dither + torus up to 26 % before the
overlay was made tick-based. The idle figure (1.3 %) is now the figure for
every screen.
