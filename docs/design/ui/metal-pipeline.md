# Chromatic Metal Asset Pipeline (`burrow-assetgen`)

Offline GPU rendering pipeline for the animated **Chromatic metal** UI objects (`star`, `torus`, `pill`, `seal`), generating PNG frame sequences and `assets/ui/metal/manifest.json` for `burrow-ui`.

Shader implementation (the canonical spec): [`chromatic_metal.wgsl`](../../../tools/burrow-assetgen/src/chromatic_metal.wgsl).
Generator crate: [`tools/burrow-assetgen/`](../../../tools/burrow-assetgen/).

> The presets were tuned by eye against an external editorial reference image. That image
> and any related notes are third-party, are **not** in the repository, and must never be
> committed. To use `burrow-assetgen compare` you supply your own local reference image (see
> [Matching a reference](#matching-a-reference-compare)); `docs/design/ui/reference/` is
> git-ignored if you want a conventional place to keep it.

---

## 1. Why the Assets Are Offline

GPUI does not expose a custom WGSL fragment/post-effect shader pipeline for arbitrary UI elements or multi-pass render targets. Rather than shipping a degraded static approximation or coupling the UI runtime to a separate `wgpu` effect graph, `burrow-assetgen` pre-renders seamless 6-second loop sequences offline using `wgpu` (29.x) and `resvg` (0.45), and `burrow-ui` displays the resulting straight-alpha PNG frames via `manifest.json`.

---

## 2. Pipeline Architecture

Each shape (`star`, `torus`, `seal` from `tools/burrow-assetgen/shapes/*.svg`; `pill` generated procedurally in `tools/burrow-assetgen/src/shapes.rs`) goes through the following stages:

1. **Vector rasterisation (`shapes.rs`)**
   The shape SVG (filled `#D9D9D9`) is fitted (aspect preserved) and centred into a `round(logical_w * scale) × round(logical_h * scale)` canvas with `PADDING_LOGICAL = 8.0` logical px of margin on every side so the blurred rim never clips. `resvg` + `tiny-skia` rasterises the coverage into an `R8Unorm` alpha mask texture.
2. **Pass 1 — Horizontal Gaussian blur (`fs_blur`, `dir = (1, 0)`)**
   Separable 1-D Gaussian blur of the input alpha mask into `rgba8unorm` `intermediate1`. Out-of-bounds texels read `0.0`.
3. **Pass 2 — Vertical Gaussian blur (`fs_blur`, `dir = (0, 1)`)**
   Separable 1-D Gaussian blur of `intermediate1` into `rgba8unorm` `intermediate2`. The resulting `.r` channel is the `edgeMask` that inflates and rounds the silhouette. Runs once per shape (time-independent).
4. **Pass 3 — Main Chromatic Metal pass (`fs_main`)**
   WGSL implementation (`tools/burrow-assetgen/src/chromatic_metal.wgsl`) of the reference chromatic-metal effect:
   - Rotates UV around `(0.5, 0.5)` by `noiseAngle`.
   - Evaluates 1-octave tiled 3-D value noise (`smoothNoise3T(..., 8.0)`) at `(rUv.x / scale + phaseX, rUv.y / scale / stretchY, 0.37 + evolutionZ)`.
   - Computes `height = mix(0.5, nv * edgeMask, hi) + (dnx + dny) * 0.5 * hi * 0.3` and shifts R and B samples along the normalised noise gradient `n2` by `±chromaSep / 1000`.
   - Adds optional high-frequency grain (`smoothNoise3T(vec3f(rUv * 1000.0, 370.0), 8000.0)`) scaled by `roughness / 100 * 0.05 * edgeMask`.
   - Maps R, G, and B heights through the 7-stop chrome gradient (`ramp`) tiled `gradientRepeats` times with `fwidth`-based wrap-seam blending and 4-sample AA (`aaLookup`).
   - Computes silhouette alpha via `smoothstep(alphaThresh - alphaSoft, alphaThresh + alphaSoft, edgeMask)` and outputs premultiplied RGBA8.
5. **Readback & PNG encoding (`gpu.rs`, `png_out.rs`)**
   Each frame is copied from the GPU render target, unpremultiplied to **straight alpha** (zeroing RGB where `alpha == 0` to eliminate fringe colour and improve compression), and written in parallel as high-compression 8-bit RGBA PNGs. `tools/burrow-assetgen/src/cpu.rs` mirrors the pure shader functions line-by-line on the CPU for unit tests (ramp hard stops, noise tiling, loop seam, Gaussian kernel, unpremultiply, shape masks).

### Deviation from the Reference Effect: Scaled Blur Sigma and Radius Cap

In the reference effect, the separable Gaussian blur uses `sigma = blurStrength` and caps the kernel radius at `min(ceil(3σ), 32)` texels. In `burrow-assetgen`, both `sigma` and the `32`-texel cap scale with the output `scale` factor:

```rust
let sigma = cli.blur_strength * scale;
let radius_cap = (32.0 * scale).ceil() as i32;
let radius = ((3.0 * sigma).ceil() as i32).min(radius_cap);
```

At `1x` (`satin`), this matches the reference `sigma = 7.5`, `radius = 23` texels. At `2x` (`glossy`), scaling both `sigma` (`15.0`) and the cap (`64`) keeps the edge-mask rounding profile identical in logical pixels instead of halving the effective bevel width.

---

## 3. Parameters & Presets

Presets live in `tools/burrow-assetgen/src/params.rs` (`PRESETS`) and were fitted against
an external editorial reference image (local only, not in the repository) with
`burrow-assetgen compare` (below). `glossy` renders 48 frames at 8 fps at 2x scale (384 px
tall); `satin` renders 24 frames at 4 fps at 1x. Both are supersampled and box-downsampled.

| Parameter | Reference default | `glossy` | `satin` | Meaning |
|---|---|---|---|---|
| `blurStrength` | `7.5` | `7.5` | `7.5` | Edge-mask Gaussian sigma, logical px (scaled by render scale) |
| `noiseScale` | `50` | `70` | `150` | Noise spatial scale, % |
| `gradientRepeats` | `2` | `3` | `2` | Times the chrome ramp is tiled over the height range |
| `gradientOffset` | `0` | `-15` | `0` | Ramp offset, % |
| `roughness` | `0` | `0` | `60` | Height-space grain (dithers the gradient stops), monochrome |
| `chromaSepR` | `10` | `10` | `10` | RGB-split UV shift, % |
| `fringe` (Burrow) | `1` | `0.08` | `0.03` | Strength of the RGB-split difference term |
| `stop_soft` (Burrow) | `0` | `0.03` | `0.2` | Width (gradient t) over which hard stops blend |
| `grain_lum` (Burrow) | `0` | `0.03` | `0.03` | Additive monochrome luminance grain after the ramp |
| `grain_freq` (Burrow) | `1` | `0.5` | `1` | Grain noise cells per logical px |
| `shade` / `shade_pow` (Burrow) | `0` / `2` | `0.45` / `2.5` | `0.5` / `2` | Rim darkening from the inflated-mask slope |
| `tone_lo` / `tone_hi` (Burrow) | `0` / `1` | `0.04` / `1.0` | `0.1` / `0.97` | Output tone range (lifts the dark bands, avoids flat clipped white) |
| `supersample` | `1` | `2` | `4` | Render at `scale * n`, box-downsample (edge + stop AA) |
| `quant` | `1` | `16` | `8` | Output RGB quantisation step (grain dithers the steps); size budget knob |

Every other parameter keeps the reference default. The Burrow extensions are neutral at their
defaults, so `MetalParams::DEFAULT` still reproduces the unmodified reference effect. In addition, the edge
mask is kept in `Rgba16Float` (not `rgba8unorm`) to avoid posterised rim bands.

### Matching a reference (`compare`)

`compare` needs a reference image that you supply yourself; none ships with the repository.
Use any PNG you are entitled to use locally (for example an export kept under the git-ignored
`docs/design/ui/reference/`, or a path outside the checkout) and never commit it:

```powershell
$env:CARGO_TARGET_DIR = "target/assetgen"
cargo run --locked --release -p burrow-assetgen -- compare `
  --reference C:\path\to\local-reference.png `
  --rect 175,505,170,170 `
  --frame assets/ui/metal/satin/star/frame_000.png `
  --out $env:TEMP\star-compare.png
```

Write `--out` somewhere outside tracked paths (a temp or scratch directory), because the
side-by-side image contains a crop of the reference.

The command crops `--rect x,y,w,h` from `--reference` (required), composites the
straight-alpha frame over the crop's background colour, area-resamples it to the crop size and
prints: mean luminance, chroma energy (RMS distance from grey), grain (|lum − 4-neighbour mean|),
edge sharpness (mean luminance gradient), per-pixel luminance MAE, luminance-histogram EMD, and
a combined `score`. Noise patterns do not line up spatially, so tune on the distribution metrics
(`hist_emd`, `chroma`, `grain`, `edge`) rather than `lum_mae`. `--out` writes reference | render
side by side. The rects used while tuning the current presets (pixel coordinates in the
maintainer's local reference image; choose your own for a different image): star
`175,505,170,170`, torus `418,500,196,198`, pill `708,498,438,200`, seal `1250,505,180,185`.

Quick tuning: `--set key=value` (repeatable) overrides any tunable parameter, e.g.
`cargo run --release -p burrow-assetgen -- --out <scratch> --preset satin --only star --frames 1 --set grain_lum=0.08`.

### Current compare results

Full GPU run (Intel Iris Xe, Vulkan), rects above. The star/torus/seal geometry is original and
deliberately differs from the reference, so read these for material and lighting (`hist_emd`,
`grain`, `edge`), not silhouette; `lum_mae` is not meaningful. `glossy` frames are `frame_000`
(seal `frame_024`, loop t = 0.5); `satin` frames are `frame_000` (seal `frame_016`, loop t = 2/3,
the same time as the old 36-frame `frame_024`). Values are reference / render.

| Frame | mean_lum | grain | edge | hist_emd | score |
|---|---|---|---|---|---|
| `glossy/star` | 0.672 / 0.752 | 0.0180 / 0.0319 | 0.145 / 0.160 | 0.080 | 0.111 |
| `glossy/torus` | 0.692 / 0.741 | 0.0163 / 0.0262 | 0.120 / 0.137 | 0.055 | 0.084 |
| `glossy/pill` | 0.787 / 0.798 | 0.0095 / 0.0127 | 0.057 / 0.071 | 0.019 | 0.039 |
| `glossy/seal` | 0.706 / 0.760 | 0.0152 / 0.0160 | 0.111 / 0.101 | 0.057 | 0.074 |
| `satin/star` | 0.672 / 0.726 | 0.0180 / 0.0189 | 0.145 / 0.097 | 0.069 | 0.120 |
| `satin/torus` | 0.692 / 0.695 | 0.0163 / 0.0182 | 0.120 / 0.090 | 0.022 | 0.057 |
| `satin/pill` | 0.787 / 0.761 | 0.0095 / 0.0178 | 0.057 / 0.072 | 0.031 | 0.056 |
| `satin/seal` | 0.706 / 0.621 | 0.0152 / 0.0202 | 0.111 / 0.076 | 0.182 | 0.236 |

Before this `glossy` retune (first run with original shapes and grain, old `glossy` values) the
`glossy` scores were star 0.151, torus 0.098, pill 0.030, seal 0.158. Because single frames are
not representative of a noise loop, `glossy` was also scored on 8 frames across the loop (every
6th): mean score went from star 0.170 / torus 0.131 / pill 0.126 / seal 0.165 to star 0.104 /
torus 0.075 / pill 0.071 / seal 0.089. `glossy` grain is now slightly above the reference;
`satin/seal` at t = 2/3 is a known flat-grey frame.

### Chrome Gradient Stops

Hard stops occur where consecutive stop positions are equal:

`0.18 #FFFFFF` → `0.43 rgb(0.278, 0.302, 0.329)` → `0.43 #FFFFFF` → `0.55 #FFFFFF` → `0.55 rgb(0.247, 0.247, 0.251)` → `0.70 rgb(0.247, 0.247, 0.251)` → `0.70 #FFFFFF`

---

## 4. Loop Animation

For frame `i` in `0..frames`, normalised loop time is `t = i / frames` (`t ∈ [0, 1)`):

- **Seamless `evolution` sweep (`0% → 100%`):**
  The Z coordinate in `fs_main` is `0.37 + (evolution / 100) * 8.0`. Because `smoothNoise3T` wraps integer lattice coordinates in X and Z with `tilePeriod = 8.0`, advancing `evolution` by `100%` shifts Z by exactly `8.0` noise cells. Frame `t = 1.0` therefore evaluates the exact same noise field as `t = 0.0` (verified by `loop_end_matches_loop_start_in_noise_space` in `params.rs`), as long as `--evolution-span` is a multiple of `100`.
- **Periodic `phase` sway:**
  `phase(t) = base_phase + phase_amplitude * sin(2πt)` (default `phase_amplitude = 6.0%`), oscillating X by `±0.48` noise cells and returning smoothly to `0` at `t = 0` and `t = 1`. This adds subtle lateral shimmer so reflections do not evolve purely in place.
- **Duration and poster:**
  Both presets (`glossy` 48 frames / 8 fps, `satin` 24 frames / 4 fps) run for **6.0 seconds**. `poster.png` is an identical copy of `frame_000.png` (`t = 0`, `evolution = 0`, `phase = 0`), which matches the static (un-animated) reference look.

---

## 5. Regenerating the Assets

Run from the repository root. Always pass `--locked` (because `gpu-allocator`'s lock entry is pinned for `wgpu-hal` DX12 compatibility) and use `CARGO_TARGET_DIR=target/assetgen`:

```powershell
$env:CARGO_TARGET_DIR = "target/assetgen"
cargo run --locked --release -p burrow-assetgen
```

The renderer selects a hardware GPU (`DX12`, `Vulkan`, or `Metal`) and automatically falls back to the platform software adapter (WARP on Windows) if none is available.

### CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--out <PATH>` | `assets/ui/metal` | Output directory for `manifest.json` and `<preset>/<object>/` |
| `--preset <LIST>` | all (`glossy,satin`) | Comma-separated presets to render |
| `--only <LIST>` | all (`star,torus,pill,seal`) | Comma-separated objects to render |
| `--frames <N>` | preset (`48` / `24`) | Override frames per loop |
| `--fps <N>` | preset (`8` / `4`) | Override playback FPS (`loop = frames / fps` seconds) |
| `--scale <F>` | preset (`2.0` / `1.0`) | Override output pixels per logical pixel |
| `--software` | `false` | Force the software fallback adapter (e.g. WARP) |
| `--blur-strength <F>` | `7.5` | Edge-mask Gaussian sigma in logical pixels |
| `--evolution-span <F>` | `100.0` | Evolution travelled per loop in `%` (multiple of `100` for seamless loop) |
| `--phase-amplitude <F>` | `6.0` | Sinusoidal phase sway amplitude in `%` (allows negative values) |
| `--noise-scale <F>` | preset (`70` / `150`) | Override preset `noise_scale` (`%`) |
| `--roughness <F>` | preset (`0` / `60`) | Override preset `roughness` (`%`) |
| `--chroma-sep <F>` | `10.0` | Override `chromaSepR` RGB split (`%`) |

> **Note:** Passing `--preset` or `--only` renders only the selected subset and leaves `manifest.json` untouched. Run without `--preset` or `--only` to regenerate all outputs and rewrite `manifest.json`.

### Verification Checks

```powershell
$env:CARGO_TARGET_DIR = "target/assetgen"
cargo fmt -p burrow-assetgen
cargo clippy --locked -p burrow-assetgen --all-targets -- -D warnings
cargo test --locked -p burrow-assetgen
```

---

## 6. UI Manifest Contract (`assets/ui/metal/manifest.json`)

`manifest.json` (`version: 1`, `generator: "burrow-assetgen"`, `default_preset: "glossy"`) describes every preset and object:

```json
{
  "name": "star",
  "frames": 48,
  "fps": 8,
  "width": 384,
  "height": 384,
  "scale": 2.0,
  "logical_width": 192,
  "logical_height": 192,
  "loop": true,
  "alpha": "straight",
  "frame_pattern": "glossy/star/frame_{index:03}.png",
  "poster": "glossy/star/poster.png"
}
```

### Rules for `burrow-ui`

- **Path resolution:** `frame_pattern` and `poster` are relative to `manifest.json` (`assets/ui/metal/`). Replace `{index:03}` with the 3-digit zero-padded frame index (`000`..`frames - 1`).
- **Alpha mode:** All PNGs use **straight alpha** (`"alpha": "straight"`). Fully transparent texels have RGB zeroed.
- **Layout size:** Always lay out and display objects at `logical_width × logical_height` logical pixels (`192 × 192` for `star`, `torus`, `seal`; `430 × 192` for `pill`), regardless of backing `width × height` (`2x` for `glossy`, `1x` for `satin`).
- **Frame indexing & loop length:**
  - `loop_length_seconds = frames / fps` (`6.0 s` for both presets).
  - `frame_index = floor(time_seconds * fps) mod frames`.
- **Static & reduced-motion states:** Use `poster` (`poster.png`, identical to `frame_000.png`) when OS reduced motion is active, when the window is unfocused/occluded, or for static UI states.
- **Recommended crossfade playback:** Over one 6-second loop, `evolution` crosses 8 noise cells. Each frame therefore advances `8 / 48 ≈ 1/6` of a noise cell in `glossy` (`8 / 24 = 1/3` in `satin`), so plain nearest-frame stepping at 4–8 fps looks noticeably jumpy. **Crossfade between consecutive frames** (`i0 = floor(time * fps) mod frames`, `i1 = (i0 + 1) mod frames`, `blend = fract(time * fps)`) to achieve smooth motion without increasing frame count or PNG size.

---

## 7. Size Budget & Compression Tradeoff

The asset bundle must stay **under 15 MB** (decimal) total in the repository. Current generated
sizes (full GPU run, original star/torus/seal geometry, `glossy` with luminance grain):

| Preset | Frames / FPS | Scale | Quant | Pixel sizes (`star`/`torus`/`seal`, `pill`) | Total size |
|---|---|---|---|---|---|
| `glossy` | 48 / 8 fps | `2.0` | `16` | `384×384`, `860×384` | ≈ 11.31 MB (11,306,918 B) |
| `satin` | 24 / 4 fps | `1.0` | `8` | `192×192`, `430×192` | ≈ 3.42 MB (3,416,049 B) |
| `manifest.json` | — | — | — | — | ≈ 3.7 KB (3,713 B) |
| **Total** | — | — | — | — | **≈ 14.73 MB (14,726,680 B)** |

Grain is what costs bytes: any per-pixel noise (`satin`'s `roughness = 60%`, `glossy`'s
`grain_lum = 0.03`) defeats PNG row filtering and DEFLATE. Turning `glossy` grain on at the old
settings (`quant = 8`, `grain_freq = 1`) took `glossy` from ≈ 8 MB to ≈ 17.4 MB and the bundle to
≈ 23.5 MB. The budget is held with these knobs, in this order:

1. `glossy` `grain_freq = 0.5` (grain cells of 2 logical px; smoother noise compresses better) and
   `quant = 16` (the grain dithers the coarser steps, so they do not read as bands).
2. `satin` `quant = 8` (was `5`) and **24 frames at 4 fps** (was 36 at 6 fps; still a 6-second
   loop, so the UI crossfade contract is unchanged). `satin` is not used by the default UI.

`glossy` keeps 48 frames / 8 fps / 2x, which `presets_keep_the_ui_contract` pins.

## 8. Known Gaps & Limitations

1. **Deterministic stratified AA vs. the reference's "4-sample jittered AA":**
   `chromatic_metal.wgsl` (`aaLookup`) evaluates 4 evenly spaced stratified sub-samples across `±aaSpread / 2` pixel footprints (`((k + 0.5) / n - 0.5) * fw * aa_spread`), rather than stochastic per-pixel jitter. This avoids temporal shimmer across animated frames.
2. **Tuned presets vs. reference defaults:**
   `glossy` (`noiseScale = 70%`, `gradientRepeats = 3`, `roughness = 0%`) and `satin` (`noiseScale = 150%`, `roughness = 60%`) are owner-tuned looks from a parameter sweep rather than the literal reference-effect defaults kept in `MetalParams::DEFAULT` (`noiseScale = 50%`, `roughness = 0%`).
3. **Mostly-white frames in `glossy` (reduced, not eliminated):**
   The chrome gradient ramp spends a large fraction of `[0, 1]` at pure `#FFFFFF` (`[0.0, 0.18]`, `[0.43, 0.55]`, and `[0.70, 1.0]`). At `noiseScale = 100%` / `gradientRepeats = 2` the noise field is coarse relative to a 192 px object, so whole frames landed in one plateau and the hero torus read as a soft white (or flat grey) blob for much of the loop. `glossy` now uses `noiseScale = 70%`, `gradientRepeats = 3` and `gradientOffset = -15%`, so most frames show several sharp white/dark bands, plus `grain_lum = 0.03` on the flat stops. A few frames (around `frame_036` of the torus) are still mostly white.
4. **Scaled blur radius cap:**
   As noted in §2, `burrow-assetgen` scales the blur radius cap (`ceil(32 * scale)`) alongside `sigma` so `2x` assets match `1x` bevel proportions, whereas the reference effect uses a fixed 32-texel cap.
