# Burrow Lite — resource use

How `burrow-lite` keeps idle cost low, how it was measured, and the numbers
next to `burrow-ui` measured the same way on the same machine.

## What drives a frame

Nothing on a timer. GPUI presents a frame only when a view is notified, on
input, resize or OS theme change. The lite app notifies only when:

* an IPC update changes what is shown — the 2 s liveness probe re-sends an
  identical `State`, which is compared and dropped; connection-status flips
  while the service is offline are folded into one "offline" state
  (`model::display_health`), so a retrying, absent service causes no
  re-renders;
* a tray click or user input arrives;
* a one-shot deadline fires: status staleness (re-armed per `State`, fires
  only if no newer state arrived) and toast expiry (4 s, once).

There is no animation, spinner, blinking caret (the search field draws a
static caret) or polling timer. Lists are `uniform_list` (only visible rows
are built) over rows cached until the relay/peer list, pins or query change.

**Hidden.** Closing the window destroys it (GPU surfaces included); the
model, IPC worker and tray stay. While closed, the IPC liveness probe runs
every 10 s and the mesh refresh every 60 s
(`IpcServiceHandle::set_background`, opt-in, `burrow-ui` unchanged), and
the staleness threshold widens to 25 s to match. State changes still arrive
immediately over the open stream. GPUI on Windows quits when its last window
closes, so after the first frame the app opens a never-shown 1×1 pop-up
"anchor" window to stay alive in the tray.

## Method

* Build both apps the same way:
  `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false cargo build --release -p burrow-ui -p burrow-ui-lite`
  (debug assertions enable `BURROW_UI_SCREEN` / `BURROW_LITE_TAB` and the
  mock switches; same flags as `docs/design/ui/perf.md`).
* `tools/ui-lite/compare.ps1` runs `tools/ui-lite/measure.ps1` 3× per case:
  launch, 6 s settle, optional minimise / `WM_CLOSE` (+3 s), then a 10 s
  sample.
  * **CPU** = `QueryProcessCycleTime` delta / nominal clock
    (`Win32_Processor.MaxClockSpeed`) / wall time, in % of one core. Not
    `TotalProcessorTime`, which is charged in 15.6 ms ticks and is
    meaningless at these rates.
  * **Wake-ups** = context switches of all process threads over the sample
    (raw `Win32_PerfRawData_PerfProc_Thread.ContextSwitchesPersec`).
  * **Memory** = `WorkingSet64`, `PrivateMemorySize64` at the end.
* `tools/ui-lite/startup.ps1` times launch → first presented frame
  (`BURROW_LITE_STARTUP=exit` / `BURROW_UI_STARTUP=exit`, measured from the
  top of `main`), 12 runs each, **interleaved** lite/ui. Back-to-back runs of
  one exe were bimodal (~350 / ~800 ms) on this machine; interleaving removed
  that skew.
* Machine: Windows 11, 1920×1200 logical at 150 % (DPI 144), 120 Hz,
  service **offline** (no IPC traffic beyond reconnect attempts), other load
  on the machine. Window sizes are each app's default (lite 400×600 logical).
  2026-11-28.

## Results

Means of 3 runs (range in brackets).

| Case | CPU, % of one core | Context switches/s | Working set | Private |
|---|---|---|---|---|
| burrow-ui Home, visible | **5.4** (5.36–5.55) | ~580 | 197–218 MB | 233–253 MB |
| burrow-ui Locations, visible | 5.9 (5.25–6.39) | ~560 | 125–127 MB | 162–165 MB |
| burrow-ui Home, minimised | 2.0 (1.91–2.17) | ~345 | 193 MB | 228 MB |
| **lite Status, visible** | **0.76** (0.72–0.79) | ~350 | **63–64 MB** | 124–125 MB |
| lite Locations, visible | 0.78 (0.75–0.83) | ~365 | 63–64 MB | 125 MB |
| lite Status, minimised | 1.99 (1.84–2.27) | ~325 | 64 MB | 125 MB |
| **lite closed to tray** | **0.23** (0.22–0.25) | ~148 | 54–64 MB | 124–125 MB |

With mock data loaded (269 relays, 64 peers; one run each) the lite numbers
are unchanged within noise (Status 0.64 %, Locations 0.78 % / 65.5 MB,
tray 0.23 %).

First frame (median of 12, interleaved): **lite 379 ms, burrow-ui 650 ms**
(lite 337–873 ms, burrow-ui 352–1160 ms). About 130–170 ms of either is
`Application::new` (GPUI platform, DirectX device, fonts) and ~200 ms is
window + swapchain creation; the lite app adds nothing measurable on top.

## Against the targets

| Target | Result |
|---|---|
| Idle on screen ≈ 0 % CPU, renders only on change | **Partly met.** 0.76 % of a core, ~7× below burrow-ui Home, and the app itself renders 0 frames at idle. The remainder is GPUI's Windows platform: a `VSyncProvider` thread wakes on every display refresh (~120–140/s here) and calls `RedrawWindow` on every window; the main thread wakes for each, finds nothing dirty and presents nothing. Per-thread context-switch counts show exactly these two threads; app threads are ~1/s. Getting to ≈ 0 needs a GPUI change (pause the vsync thread when no window requested a frame) or another toolkit. |
| Hidden/tray: no rendering, IPC event-driven or ≥ 5 s, ~0 own wake-ups | **Met for the app** (no window, no rendering, 10 s probe / 60 s mesh refresh, reconnect backoff ≤ 5 s only while the service is down). **Process floor 0.23 %**, again GPUI's vsync thread (~145 switches/s), which keeps running for the hidden anchor window. |
| Working set clearly below burrow-ui, ≤ 50 MB if possible | **Clearly below (63 MB vs 197–218 MB on Home, 125 MB on Locations); 50 MB not met.** The floor is the GPUI process itself: DirectX/DirectComposition device, DirectWrite font system, tray, Tokio runtime. Closing the window frees its surfaces but the working set mostly stays (allocator and driver caches); it sometimes trims to ~54 MB. |
| First frame faster than burrow-ui | **Met:** 379 ms vs 650 ms median. |

Minimised costs more than visible in both apps (~2 %): GPUI keeps
invalidating the minimised window every vsync. The lite app therefore
*closes* to the tray rather than minimising; minimise is still available
from the title bar but is not the recommended path.

## Reproduce

```powershell
$env:CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS='true'
$env:CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='false'
cargo build --release -p burrow-ui -p burrow-ui-lite
pwsh tools/ui-lite/compare.ps1            # idle CPU / wake-ups / memory
pwsh tools/ui-lite/compare.ps1 -Runs 1 -Mock protected
pwsh tools/ui-lite/startup.ps1            # first frame, interleaved
```

Screenshots: `cargo build -p burrow-ui-lite; pwsh tools/ui-lite/screenshots.ps1`
(mock state, both themes; device capture via `PrintWindow`, resampled to 1×
because the test display runs at 150 %).
