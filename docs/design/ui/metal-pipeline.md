# Chromatic Metal Asset Pipeline (`burrow-assetgen`)

Offline GPU rendering pipeline for the animated **Chromatic metal** UI objects (`star`, `torus`, `pill`, `seal`), generating PNG frame sequences and `assets/ui/metal/manifest.json` for `burrow-ui`.

Reference shader specification: [`reference/chromatic-metal.md`](./reference/chromatic-metal.md).
Generator crate: [`tools/burrow-assetgen/`](../../../tools/burrow-assetgen/).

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
   Exact WGSL port (`tools/burrow-assetgen/src/chromatic_metal.wgsl`) of the Figma shader:
   - Rotates UV around `(0.5, 0.5)` by `noiseAngle`.
   - Evaluates 1-octave tiled 3-D value noise (`smoothNoise3T(..., 8.0)`) at `(rUv.x / scale + phaseX, rUv.y / scale / stretchY, 0.37 + evolutionZ)`.
   - Computes `height = mix(0.5, nv * edgeMask, hi) + (dnx + dny) * 0.5 * hi * 0.3` and shifts R and B samples along the normalised noise gradient `n2` by `±chromaSep / 1000`.
   - Adds optional high-frequency grain (`smoothNoise3T(vec3f(rUv * 1000.0, 370.0), 8000.0)`) scaled by `roughness / 100 * 0.05 * edgeMask`.
   - Maps R, G, and B heights through the 7-stop chrome gradient (`ramp`) tiled `gradientRepeats` times with `fwidth`-based wrap-seam blending and 4-sample AA (`aaLookup`).
   - Computes silhouette alpha via `smoothstep(alphaThresh - alphaSoft, alphaThresh + alphaSoft, edgeMask)` and outputs premultiplied RGBA8.
5. **Readback & PNG encoding (`gpu.rs`, `png_out.rs`)**
   Each frame is copied from the GPU render target, unpremultiplied to **straight alpha** (zeroing RGB where `alpha == 0` to eliminate fringe colour and improve compression), and written in parallel as high-compression 8-bit RGBA PNGs. `tools/burrow-assetgen/src/cpu.rs` mirrors the pure shader functions line-by-line on the CPU for unit tests (ramp hard stops, noise tiling, loop seam, Gaussian kernel, unpremultiply, shape masks).

### Deviation from Figma: Scaled Blur Sigma and Radius Cap

In Figma's reference specification, the separable Gaussian blur uses `sigma = blurStrength` and caps the kernel radius at `min(ceil(3σ), 32)` texels. In `burrow-assetgen`, both `sigma` and the `32`-texel cap scale with the output `scale` factor:

```rust
let sigma = cli.blur_strength * scale;
let radius_cap = (32.0 * scale).ceil() as i32;
let radius = ((3.0 * sigma).ceil() as i32).min(radius_cap);
```

At `1x` (`satin`), this matches Figma's `sigma = 7.5`, `radius = 23` texels. At `2x` (`glossy`), scaling both `sigma` (`15.0`) and the cap (`64`) keeps the edge-mask rounding profile identical in logical pixels instead of halving the effective bevel width.

---

## 3. Parameters & Presets

Presets live in `tools/burrow-assetgen/src/params.rs` (`PRESETS`) and were fitted against
`docs/design/ui/reference/cover-page2.png` with `burrow-assetgen compare` (below). Both presets
render 48 frames at 8 fps, 2x scale (384 px tall), supersampled and box-downsampled.

| Parameter | Figma default | `glossy` | `satin` | Meaning |
|---|---|---|---|---|
| `blurStrength` | `7.5` | `7.5` | `7.5` | Edge-mask Gaussian sigma, logical px (scaled by render scale) |
| `noiseScale` | `50` | `100` | `150` | Noise spatial scale, % |
| `roughness` | `0` | `0` | `60` | Height-space grain (dithers the gradient stops), monochrome |
| `chromaSepR` | `10` | `10` | `10` | RGB-split UV shift, % |
| `fringe` (Burrow) | `1` | `0.15` | `0.03` | Strength of the RGB-split difference term |
| `stop_soft` (Burrow) | `0` | `0.06` | `0.2` | Width (gradient t) over which hard stops blend |
| `grain_lum` (Burrow) | `0` | `0` | `0.06` | Additive monochrome luminance grain after the ramp |
| `grain_freq` (Burrow) | `1` | `1` | `1` | Grain noise cells per logical px |
| `shade` / `shade_pow` (Burrow) | `0` / `2` | `0.45` / `2.5` | `0.5` / `2` | Rim darkening from the inflated-mask slope |
| `tone_lo` / `tone_hi` (Burrow) | `0` / `1` | `0.06` / `0.98` | `0.1` / `0.97` | Output tone range (lifts the dark bands, avoids flat clipped white) |
| `supersample` | `1` | `2` | `2` | Render at `scale * n`, box-downsample (edge + stop AA) |

Every other parameter keeps the Figma default. The Burrow extensions are neutral at their
defaults, so `MetalParams::DEFAULT` still reproduces the Figma shader. In addition, the edge
mask is kept in `Rgba16Float` (not `rgba8unorm`) to avoid posterised rim bands.

### Matching the reference (`compare`)

```powershell
burrow-assetgen compare --rect 175,505,170,170 --frame assets/ui/metal/satin/star/frame_000.png --out star.png
```

The command crops `--rect x,y,w,h` from `--reference` (default: the cover), composites the
straight-alpha frame over the crop's background colour, area-resamples it to the crop size and
prints: mean luminance, chroma energy (RMS distance from grey), grain (|lum − 4-neighbour mean|),
edge sharpness (mean luminance gradient), per-pixel luminance MAE, luminance-histogram EMD, and
a combined `score`. Noise patterns do not line up spatially, so tune on the distribution metrics
(`hist_emd`, `chroma`, `grain`, `edge`) rather than `lum_mae`. `--out` writes reference | render
side by side. Cover object rects: star `175,505,170,170`, torus `418,500,196,198`,
pill `708,498,438,200`, seal `1250,505,180,185`.

Quick tuning: `--set key=value` (repeatable) overrides any tunable parameter, e.g.
`cargo run --release -p burrow-assetgen -- --out <scratch> --preset satin --only star --frames 1 --set grain_lum=0.08`.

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
  Both presets (`48 frames / 8 fps`) run for **6.0 seconds**. `poster.png` is an identical copy of `frame_000.png` (`t = 0`, `evolution = 0`, `phase = 0`), which matches the static Figma frame.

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
| `--frames <N>` | preset (`48` / `36`) | Override frames per loop |
| `--fps <N>` | preset (`8` / `6`) | Override playback FPS (`loop = frames / fps` seconds) |
| `--scale <F>` | preset (`2.0` / `1.0`) | Override output pixels per logical pixel |
| `--software` | `false` | Force the software fallback adapter (e.g. WARP) |
| `--blur-strength <F>` | `7.5` | Edge-mask Gaussian sigma in logical pixels |
| `--evolution-span <F>` | `100.0` | Evolution travelled per loop in `%` (multiple of `100` for seamless loop) |
| `--phase-amplitude <F>` | `6.0` | Sinusoidal phase sway amplitude in `%` (allows negative values) |
| `--noise-scale <F>` | preset (`100` / `150`) | Override preset `noise_scale` (`%`) |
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
- **Recommended crossfade playback:** Over one 6-second loop, `evolution` crosses 8 noise cells. Each frame therefore advances `8 / 48 ≈ 1/6` of a noise cell in `glossy` (`8 / 36 ≈ 2/9` in `satin`), so plain nearest-frame stepping at 6–8 fps looks noticeably jumpy. **Crossfade between consecutive frames** (`i0 = floor(time * fps) mod frames`, `i1 = (i0 + 1) mod frames`, `blend = fract(time * fps)`) to achieve smooth motion without increasing frame count or PNG size.

---

## 7. Size Budget & Compression Tradeoff

The asset bundle must stay **under 15 MB** total in the repository. Current generated sizes:

| Preset | Frames / FPS | Scale | Pixel sizes (`star`/`torus`/`seal`, `pill`) | Total size |
|---|---|---|---|---|
| `glossy` | 48 / 8 fps | `2.0` | `384×384`, `860×384` | ≈ 7.99 MB (7,986,324 B) |
| `satin` | 36 / 6 fps | `1.0` | `192×192`, `430×192` | ≈ 6.04 MB (6,037,125 B) |
| `manifest.json` | — | — | — | ≈ 3.6 KB (3,646 B) |
| **Total** | — | — | — | **≈ 14.03 MB (14,027,095 B)** |

`satin` enables `roughness = 60%`, which injects per-pixel high-frequency noise (`freq = 1000`). That fine grain defeats PNG row filtering and DEFLATE compression, costing roughly **4× the bytes per pixel** compared to smooth `glossy` frames. Shipping `satin` at `1x` resolution (`192×192` / `430×192`) with `36` frames (`6 fps`) instead of `2x` / `48` frames keeps the combined bundle comfortably inside the 15 MB budget while preserving the brushed grain texture.

---

## 8. Known Gaps & Limitations

1. **Deterministic stratified AA vs. Figma's "4-sample jittered AA":**
   `chromatic_metal.wgsl` (`aaLookup`) evaluates 4 evenly spaced stratified sub-samples across `±aaSpread / 2` pixel footprints (`((k + 0.5) / n - 0.5) * fw * aa_spread`), rather than stochastic per-pixel jitter. This avoids temporal shimmer across animated frames.
2. **Tuned presets vs. reference defaults:**
   `glossy` (`noiseScale = 100%`, `roughness = 0%`) and `satin` (`noiseScale = 150%`, `roughness = 60%`) are owner-tuned looks from a parameter sweep rather than the literal defaults in `chromatic-metal.md` (`noiseScale = 50%`, `roughness = 0%`).
3. **Mostly-white mid-loop frames in `glossy`:**
   Because the chrome gradient ramp spends a large fraction of `[0, 1]` at pure `#FFFFFF` (`[0.0, 0.18]`, `[0.43, 0.55]`, and `[0.70, 1.0]`), some mid-loop frames in `glossy` (at `noiseScale = 100%` without grain perturbation) land predominantly in the white plateaus and appear mostly white.
4. **Scaled blur radius cap:**
   As noted in §2, `burrow-assetgen` scales the blur radius cap (`ceil(32 * scale)`) alongside `sigma` so `2x` assets match `1x` bevel proportions, whereas Figma's shader doc specifies a fixed 32-texel cap.
