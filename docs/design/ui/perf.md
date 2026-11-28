# Burrow UI — performance budget

How the animated layers (dither backdrop, onboarding traces, looping metal
objects) stay cheap. Applies to `crates/burrow-ui`.

## Frame budget

| Item | Budget | Notes |
|---|---|---|
| Presented frames | only when an animated asset changes | no `request_animation_frame`; timers on a shared grid (`anim_clock`) |
| `BurrowApp::render` (screens) | ≤ 2 ms, **only on state/input/resize/theme** | wrapped in `AnyView::cached`; animation never re-renders it |
| Shell + overlay element tree per frame | ≤ 0.5 ms | measured 0.2–0.4 ms |
| Dither mask per tick | ≤ 0.5 ms at 2138×1384 device px | test `dither_frame_cpu_cost_is_under_budget` (best of 20 runs) |
| Dither full texture upload | ≤ 5 ms, ≤ 2× per second | `DITHER_REBASE_TICKS` = 4 |
| Onboarding static traces | ≤ 20 ms once per stage size (release) | test `static_traces_rasterise_once_with_visible_glow`: 15.7 ms release, 62 ms debug at 720×960 px |
| Onboarding pulses | ≤ 12 pulses × 14 segments × 2 short strokes per frame, 30 fps | `PULSE_FPS` |
| Metal object | 1 textured quad per frame, stepped at the asset fps | frames decoded once, capped at 192 px (hero 768 px) |

## Layering (why animation is cheap)

`views/shell.rs` splits the window into three sibling views:
`Backdrop` (dither) → `BurrowApp` (cached) → `AnimOverlay` (traces, metal).
GPUI dirties a notifying view and its ancestors only, so a dither tick or an
overlay frame replays the cached main view's layout/paint instead of
rebuilding it.

## Pacing: redraw only when something changes

All animated layers read time from `anim_clock` (one process-wide epoch)
and schedule their next redraw with a timer (`cx.spawn` +
`background_executor().timer`) that wakes at the next point of their own
grid, `k / rate` seconds after the epoch (+2 ms slack so a wakeup never
lands just before its grid point). The timer notifies only its own entity.
Nothing calls `request_animation_frame`.

* **Metal objects** step at the sequence's frame rate (8 fps torus, 6–8 fps
  others). The previous per-display-frame crossfade (frame `i` blended into
  `i + 1` at 120 Hz) is no longer painted: it alone cost ~25 % of a core.
* **Dither backdrop** ticks at `DITHER_FRAME_INTERVAL` = 125 ms (8 Hz) on
  the same grid, so on Home the dither tick and the torus frame change wake
  at the same instant and GPUI presents **one** frame for both (8 frames/s,
  not 16).
* **Onboarding pulses** redraw at `PULSE_FPS` = 30.
* **Window inactive**: no timer is re-armed (renders check
  `is_window_active`); GPUI refreshes the window on activation, which
  restarts them. **Minimised**: GPUI stops drawing, so no render re-arms a
  timer; ~0 frames. GPUI exposes no occlusion state on this revision.
* **Reduced motion / modal open**: one static frame, no timers.
* **Sequence still decoding**: the poster is shown; when the background
  decode finishes, the task calls `refresh_windows()` once (no polling).

## Dither backdrop

Noise is evaluated on a coarse grid (every 4th dither cell) and bilinearly
interpolated (the field is low-frequency, so this is visually identical and
~16× cheaper), thresholded against Bayer 8×8 into a **cell mask** (one byte
per 3×3-logical-px cell), and compared with the previous mask.

A full-window texture is expensive at 1.5× (2138×1384 device px, 12 MB):
the fresh allocation alone page-faults for ~2 ms (Windows decommits freed
blocks, so splitting into tiles does not help), plus ~1 ms to expand and
~1.5 ms to upload. So the texture is re-uploaded only every
`DITHER_REBASE_TICKS` (4) ticks. In between, only the cells that differ from
the uploaded texture (~0.8 % of cells flip per tick, spread over the whole
window) are painted as run-merged quads (dot colour where a dot appeared,
opaque canvas colour where one vanished), ≤ ~3k quads at ~0.3 µs each.
Rebasing every 4 and every 8 ticks measured the same total.

Colour note: GPUI blends sprites as straight alpha (`SRC_ALPHA,
INV_SRC_ALPHA`) and its own image loaders produce straight-alpha BGRA. The
dither and metal textures are built premultiplied, so on DirectX their
alpha is applied twice (dither dots render at ≈ alpha², metal edges
slightly dark). The dither look was tuned with this, so it is kept, and the
patch quads use the texture's byte values (`dither_bg::dot_rgba`) so patched
and textured dots are pixel-identical. The onboarding trace image is
straight alpha. Fixing the other two is a look change; not done here.

## Onboarding traces

The 12 half traces (7 glow strokes + tube + hot core each, formerly ~108
full-length lyon-tessellated paths per frame) are rasterised **once per
stage size and scale factor** on the CPU into one straight-alpha image: each
layer strokes the same centre line, so the stacked "over" composite of all
layers is a function of the distance to that line, tabulated per trace and
looked up per pixel (1 px analytic AA). Geometry (arc-length resampled
points) is cached alongside it in a thread-local `TraceCache`; replaced
images are dropped from the sprite atlas at the next paint. Per frame only
the comet pulses (short strokes) and the medallion are painted. Compared
with the old path renderer the screenshot is pixel-close (mean colour of the
trace half identical, per-pixel glow profile within a few levels).

## How to measure

1. `cargo build -p burrow-ui --release` with
   `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` (needed for
   `BURROW_UI_SCREEN`) and `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false`.
2. `BURROW_UI_PERF=1 BURROW_UI_SCREEN=home target/release/burrow-ui`
   (screen names: `onboarding`, `home`, `locations`, `tailnet`, `general`, …).
   Once per second stderr shows `shell/s` (≈ presented frames),
   `app_render/s` and its mean ms, `dither_gen/s` and
   `overlay_anim_frames/s` (overlay timers armed). Expected on idle Home:
   shell ≈ dither ≈ overlay ≈ 8/s, `app_render` ≈ 0/s; Onboarding: 30/s.
3. **CPU on Windows: use `QueryProcessCycleTime`**, divided by the nominal
   clock (`Win32_Processor.MaxClockSpeed`) and wall time. Do **not** rely on
   `TotalProcessorTime` / Task Manager for these numbers: Windows charges
   process time in 15.625 ms clock ticks, and an 8 Hz timer grid (125 ms =
   8 ticks) phase-locks with them, so short frames are charged a full tick
   or nothing. Repeated 10 s runs of the same build read 1.6 %–10 % that way.
   The cycle count was stable within ±1 %. Linux: `pidstat -p <pid> 1`.
4. Unit costs: `cargo test -p burrow-ui --release dither_frame_cpu_cost -- --nocapture`,
   `cargo test -p burrow-ui --release static_traces -- --nocapture`.

## Measured (2026-11-28)

Windows 11, 1440×960 px window at 150 % (device 2138×1384 for the backdrop),
120 Hz display, service offline (no IPC traffic), other load on the machine
~25 %. Each run: launch, 6 s settle (lets the torus finish decoding), 10 s
sampled. CPU = percent of one core.

| Screen | Build | CPU (one core) | Frames/s | `BurrowApp::render` | Working set |
|---|---|---|---|---|---|
| Home | before (per-refresh overlay, crossfade) | **26 %** (tick-based) | 120–121 | 0–8/s, 0.12–0.18 ms | 237 MB |
| Home | after | **6.7 / 7.3 / 7.4 %** (cycles; tick-based 7.3 / 10.3 / 1.6 %) | 8 (5–10) | 0–1/s, 0.1 ms | 234–244 MB |
| Onboarding (step 1) | before (~140 paths/frame at display rate) | **107 %** (tick-based) | 68–85 (14 ms/frame) | 0–1/s, 0.05 ms | 726 MB |
| Onboarding (step 1) | after | **16.1 / 16.4 / 19.8 %** (cycles; tick-based 8.4 / 8.9 / 13.9 %) | 30 | 0–1/s, 0.05 ms | 150–153 MB |

The "before" numbers are tick-based. At 70–120 frames/s tick sampling
averages out, so they are comparable to the cycle numbers. At 8 frames/s it
does not (see How to measure).

Home breakdown (cycles, same build with components toggled off):

| What runs | CPU |
|---|---|
| nothing animated (idle app) | 1.3 % |
| torus only, 8 fps | 4.0 % |
| dither only, 8 Hz | 6.6 % |
| both (coalesced into 8 frames/s) | ~7 % |

Per presented frame, the shell + overlay element tree takes 0.2–0.4 ms
(timed from `AppShell::render` to the end of the overlay paint). The rest
(~3 ms of main-thread time per frame at 2138×1384) is GPUI's scene
finalisation, DirectX renderer and present, outside this crate. That puts a
floor of roughly 1.3 % + 8 × 0.35 % ≈ 4 % on Home and ≈ 10 % on Onboarding
at 30 fps, whatever the animation code does.

Status against the targets:

* **Home (< 3 %)**: not met, ~7 %. Remaining cost: GPUI per-frame floor
  (~2.8 %), dither ticks and rebases (~2.5 %), idle (~1.3 %). To go below
  3 %, fewer presented frames are needed, e.g. dither at 4 Hz and/or the
  torus at 4 fps (a look decision), or a cheaper GPUI frame.
* **Onboarding (< 8 %)**: not met, ~16 %, but 6.5× lower and RAM 726 →
  150 MB. Remaining cost: ~10 % GPUI floor at 30 fps plus pulse strokes and
  the medallion shadow. Under 8 % needs ≤ ~15 fps pulses (visibly steppy) or
  fewer pulse strokes.
* **Inactive window**: in one series the window did not become active and
  the counters showed 0 overlay frames at ~2 % CPU (idle level), consistent
  with the pause path; not separately verified with a forced focus change.
