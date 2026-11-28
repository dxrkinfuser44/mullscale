//! Real-time animated ordered-dither (Bayer 8x8) background renderer.
//!
//! Computes a slowly drifting low-frequency noise/gradient field at 1/3
//! resolution, quantises it against an 8x8 Bayer threshold matrix, and
//! integer-upscales 3x3 into a premultiplied-BGRA `RenderImage` so dither
//! pixels stay crisp even when GPUI samples with linear filtering.
//!
//! The texture is regenerated at most every [`DITHER_FRAME_INTERVAL`] on a
//! timer (never per display frame), identical frames are not re-uploaded,
//! it is paused while the window is inactive or minimised, and frozen on a
//! static frame when `reduced_motion` is active.

use std::sync::Arc;
use std::time::Duration;

use gpui::RenderImage;
use image::{Frame, RgbaImage};
use smallvec::SmallVec;

use crate::theme::ResolvedTheme;

/// Downscale factor for the dither grid (1/3 scale -> 3x3 crisp blocks).
pub const DITHER_SCALE: u32 = 3;
/// Texture regeneration interval (8 fps). The field drifts slowly (~0.1
/// noise units per second), so dots flip in small clusters a few times a
/// second: it reads as a slow ambient shimmer, not motion that pulls focus.
/// Display frames in between (60/120 Hz) reuse the cached texture, and the
/// backdrop is a sibling of the cached main view, so a tick never re-renders
/// screen contents. See `docs/design/ui/perf.md`.
pub const DITHER_FRAME_INTERVAL: Duration = Duration::from_millis(125);

/// Classic 8x8 Bayer ordered-dither matrix normalised to `[0.0, 1.0)`.
#[rustfmt::skip]
const BAYER_8X8: [[f32; 8]; 8] = {
    const RAW: [[u8; 8]; 8] = [
        [ 0, 32,  8, 40,  2, 34, 10, 42],
        [48, 16, 56, 24, 50, 18, 58, 26],
        [12, 44,  4, 36, 14, 46,  6, 38],
        [60, 28, 52, 20, 62, 30, 54, 22],
        [ 3, 35, 11, 43,  1, 33,  9, 41],
        [51, 19, 59, 27, 49, 17, 57, 25],
        [15, 47,  7, 39, 13, 45,  5, 37],
        [63, 31, 55, 23, 61, 29, 53, 21],
    ];
    let mut out = [[0.0f32; 8]; 8];
    let mut y = 0;
    while y < 8 {
        let mut x = 0;
        while x < 8 {
            out[y][x] = (RAW[y][x] as f32 + 0.5) / 64.0;
            x += 1;
        }
        y += 1;
    }
    out
};

/// Fast 2D integer hash -> `[0.0, 1.0)`.
#[inline]
fn hash2(x: i32, y: i32) -> f32 {
    let mut h = (x.wrapping_mul(374_761_393)).wrapping_add(y.wrapping_mul(668_265_263)) as u32;
    h = (h ^ (h >> 13)).wrapping_mul(1_274_126_177);
    h ^= h >> 16;
    (h & 0x00FF_FFFF) as f32 / 16_777_216.0
}

/// Smooth 2D value noise in `[0.0, 1.0)`.
#[inline]
fn value_noise_2d(x: f32, y: f32) -> f32 {
    let ix = x.floor() as i32;
    let iy = y.floor() as i32;
    let fx = x - ix as f32;
    let fy = y - iy as f32;
    let sx = fx * fx * (3.0 - 2.0 * fx);
    let sy = fy * fy * (3.0 - 2.0 * fy);

    let v00 = hash2(ix, iy);
    let v10 = hash2(ix + 1, iy);
    let v01 = hash2(ix, iy + 1);
    let v11 = hash2(ix + 1, iy + 1);

    let nx0 = v00 + (v10 - v00) * sx;
    let nx1 = v01 + (v11 - v01) * sx;
    nx0 + (nx1 - nx0) * sy
}

/// Field samples are evaluated every `COARSE` dither cells and bilinearly
/// interpolated in between. The field is low-frequency (its finest octave
/// spans ~70 cells per period at 1440 px), so this is visually identical to
/// evaluating every cell and ~16x cheaper.
const COARSE: u32 = 4;

/// Pure-Rust dither frame generator, separated from GPUI window state for
/// deterministic unit testing and CPU benchmarking.
///
/// A frame is computed as a low-resolution dot mask (one byte per dither
/// cell); [`Self::generate_blocks`] also expands it into full-resolution
/// BGRA bytes, while the animated background compares masks and only builds
/// a texture ([`Self::mask_to_render_image`]) when a dot actually flipped.
#[derive(Debug, Clone)]
pub struct DitherField {
    buf: Vec<u8>,
    width: u32,
    height: u32,
    mask: Vec<u8>,
    low_w: u32,
    low_h: u32,
    block: u32,
    dot_pixel: [u8; 4],
    coarse: Vec<f32>,
}

impl Default for DitherField {
    fn default() -> Self {
        Self::new()
    }
}

/// Premultiplied BGRA dot colour for `theme` at `opacity`.
fn dot_pixel(theme: ResolvedTheme, opacity: f32) -> [u8; 4] {
    // Dark theme: crisp light-gray/white dots at subtle alpha.
    // Light theme: subtle charcoal dots.
    // Boost effective contrast slightly above raw token opacity so the
    // ordered-dither texture is perceptible against #050507 while keeping
    // foreground text >= WCAG AA (>= 4.5:1).
    let effective_opacity = match theme {
        ResolvedTheme::Dark => (opacity * 2.0).clamp(0.16, 0.24),
        ResolvedTheme::Light => (opacity * 2.0).clamp(0.08, 0.14),
    };
    let a = (effective_opacity * 255.0).round() as u8;
    let pm = |c: u16| ((c * u16::from(a)) / 255) as u8;
    match theme {
        // Premultiplied cool-white (235, 238, 245) * alpha
        ResolvedTheme::Dark => [pm(245), pm(238), pm(235), a],
        ResolvedTheme::Light => [pm(32), pm(26), pm(24), a],
    }
}

/// RGBA (0..1) a quad must be painted with to look exactly like a dot of
/// the texture. GPUI blends sprites as straight alpha, so the texture's
/// (premultiplied) bytes are shown as-is with their alpha applied once more;
/// the patch quads use the same byte values so patched and textured dots
/// are indistinguishable. (The texture's look was tuned with this.)
pub fn dot_rgba(theme: ResolvedTheme, opacity: f32) -> [f32; 4] {
    let [b, g, r, a] = dot_pixel(theme, opacity);
    [r, g, b, a].map(|c| f32::from(c) / 255.0)
}

impl DitherField {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            width: 0,
            height: 0,
            mask: Vec::new(),
            low_w: 0,
            low_h: 0,
            block: 1,
            dot_pixel: [0; 4],
            coarse: Vec::new(),
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// Full-resolution BGRA bytes of the last [`Self::generate_blocks`].
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Render one frame of the Bayer 8x8 ordered-dithered noise/gradient field
    /// at 1/3 resolution and nearest-neighbour 3x3 upscale into premultiplied
    /// BGRA bytes ready for `RenderImage`.
    pub fn generate(
        &mut self,
        viewport_w: u32,
        viewport_h: u32,
        time_secs: f32,
        theme: ResolvedTheme,
        opacity: f32,
    ) -> (u32, u32) {
        self.generate_blocks(
            viewport_w,
            viewport_h,
            DITHER_SCALE,
            time_secs,
            theme,
            opacity,
        )
    }

    /// Like [`Self::generate`] with an explicit block size in output pixels.
    /// The background passes device pixels and `block = round(3 * scale)`,
    /// so the texture maps 1:1 onto the framebuffer and stays crisp at any
    /// DPI while keeping the same on-screen dot size.
    pub fn generate_blocks(
        &mut self,
        viewport_w: u32,
        viewport_h: u32,
        block: u32,
        time_secs: f32,
        theme: ResolvedTheme,
        opacity: f32,
    ) -> (u32, u32) {
        self.generate_mask(viewport_w, viewport_h, block, time_secs, theme, opacity);
        let mut buf = std::mem::take(&mut self.buf);
        self.expand_into(&mut buf);
        self.buf = buf;
        (self.width, self.height)
    }

    /// Compute the low-resolution dot mask only. Returns `true` when it
    /// differs from the previous mask (or the size / colour changed).
    pub fn generate_mask(
        &mut self,
        viewport_w: u32,
        viewport_h: u32,
        block: u32,
        time_secs: f32,
        theme: ResolvedTheme,
        opacity: f32,
    ) -> bool {
        let block = block.max(1);
        let low_w = (viewport_w / block).max(1);
        let low_h = (viewport_h / block).max(1);
        let dot = dot_pixel(theme, opacity);
        let resized =
            (low_w, low_h, block, dot) != (self.low_w, self.low_h, self.block, self.dot_pixel);
        self.low_w = low_w;
        self.low_h = low_h;
        self.block = block;
        self.dot_pixel = dot;
        self.width = low_w * block;
        self.height = low_h * block;

        let drift_x = time_secs * 0.11;
        let drift_y = time_secs * 0.07;
        let inv_w = 1.0 / (low_w as f32);
        let inv_h = 1.0 / (low_h as f32);

        // Field at every COARSE-th cell (one extra column/row for the
        // interpolation's far edge).
        let gw = (low_w / COARSE + 2) as usize;
        let gh = (low_h / COARSE + 2) as usize;
        self.coarse.clear();
        self.coarse.reserve(gw * gh);
        for gy in 0..gh {
            let v = (gy as u32 * COARSE) as f32 * inv_h;
            let ny = v * 2.6 + drift_y;
            for gx in 0..gw {
                let u = (gx as u32 * COARSE) as f32 * inv_w;
                let nx = u * 3.4 + drift_x;
                // Two-octave low-frequency drifting field + gentle radial vignette
                let n1 = value_noise_2d(nx, ny);
                let n2 = value_noise_2d(nx * 2.0 - drift_y * 0.7, ny * 2.0 + drift_x * 0.5);
                let dx = u - 0.5;
                let dy = v - 0.45;
                let radial = 1.0 - (dx * dx + dy * dy).sqrt() * 0.85;
                self.coarse
                    .push((n1 * 0.65 + n2 * 0.35) * 0.78 + radial.clamp(0.0, 1.0) * 0.22);
            }
        }

        let cells = (low_w as usize) * (low_h as usize);
        if self.mask.len() != cells {
            self.mask = vec![2; cells]; // never equal to a real cell
        }
        let mut changed = resized;
        let inv_c = 1.0 / COARSE as f32;
        for ly in 0..low_h {
            let bayer_row = &BAYER_8X8[(ly & 7) as usize];
            let gy = (ly / COARSE) as usize;
            let fy = (ly % COARSE) as f32 * inv_c;
            let r0 = &self.coarse[gy * gw..(gy + 1) * gw];
            let r1 = &self.coarse[(gy + 1) * gw..(gy + 2) * gw];
            let row = &mut self.mask[(ly * low_w) as usize..((ly + 1) * low_w) as usize];
            for (lx, cell) in row.iter_mut().enumerate() {
                let gx = lx / COARSE as usize;
                let fx = (lx % COARSE as usize) as f32 * inv_c;
                let top = r0[gx] + (r0[gx + 1] - r0[gx]) * fx;
                let bot = r1[gx] + (r1[gx + 1] - r1[gx]) * fx;
                let raw_field = top + (bot - top) * fy;
                // Expand mid-tone contrast so Bayer clusters form clear drifting waves.
                let field = ((raw_field - 0.48) * 1.55 + 0.50).clamp(0.04, 0.96);
                let on = u8::from(field > bayer_row[lx & 7]);
                changed |= *cell != on;
                *cell = on;
            }
        }
        changed
    }

    /// Expand the mask into full-resolution premultiplied BGRA bytes:
    /// each cell row is written once, then copied for the block's other rows.
    fn expand_into(&self, buf: &mut Vec<u8>) {
        let block = self.block as usize;
        let row_stride = self.width as usize * 4;
        buf.clear();
        buf.reserve_exact(row_stride * self.height as usize);
        let on: Vec<u8> = self.dot_pixel.repeat(block);
        let off = vec![0u8; block * 4];
        for cells in self.mask.chunks_exact(self.low_w as usize) {
            let start = buf.len();
            for &c in cells {
                buf.extend_from_slice(if c == 1 { &on } else { &off });
            }
            for _ in 1..block {
                buf.extend_from_within(start..start + row_stride);
            }
        }
    }

    /// Runs of cells (merged along rows) where the current mask differs
    /// from `base`, in device pixels. `on`: a dot appeared (paint the dot
    /// colour); otherwise it vanished (paint the canvas colour over it).
    pub fn diff_runs(&self, base: &[u8]) -> Vec<DitherPatch> {
        let mut out = Vec::new();
        if base.len() != self.mask.len() {
            return out;
        }
        let w = self.low_w as usize;
        let b = self.block;
        for (ly, (cur, old)) in self
            .mask
            .chunks_exact(w)
            .zip(base.chunks_exact(w))
            .enumerate()
        {
            let mut lx = 0;
            while lx < w {
                if cur[lx] == old[lx] {
                    lx += 1;
                    continue;
                }
                let on = cur[lx] == 1;
                let start = lx;
                while lx < w && cur[lx] != old[lx] && (cur[lx] == 1) == on {
                    lx += 1;
                }
                out.push(DitherPatch {
                    x: start as u32 * b,
                    y: ly as u32 * b,
                    w: (lx - start) as u32 * b,
                    h: b,
                    on,
                });
            }
        }
        out
    }

    /// The current dot mask (one byte per cell, 0 or 1).
    pub fn mask(&self) -> &[u8] {
        &self.mask
    }

    /// The current mask as a texture (expanded into a fresh buffer, no copy
    /// kept here).
    pub fn mask_to_render_image(&self) -> Option<Arc<RenderImage>> {
        let mut buf = Vec::new();
        self.expand_into(&mut buf);
        let rgba = RgbaImage::from_raw(self.width, self.height, buf)?;
        let mut frames: SmallVec<[Frame; 1]> = SmallVec::with_capacity(1);
        frames.push(Frame::new(rgba));
        Some(Arc::new(RenderImage::new(frames)))
    }

    pub fn to_render_image(&self) -> Option<Arc<RenderImage>> {
        let rgba = RgbaImage::from_raw(self.width, self.height, self.buf.clone())?;
        let mut frames: SmallVec<[Frame; 1]> = SmallVec::with_capacity(1);
        frames.push(Frame::new(rgba));
        Some(Arc::new(RenderImage::new(frames)))
    }
}

/// Ticks per second of [`DITHER_FRAME_INTERVAL`].
pub fn dither_rate_hz() -> f64 {
    1.0 / DITHER_FRAME_INTERVAL.as_secs_f64()
}

/// One [`DitherBackground::update`] result.
#[derive(Debug, Clone, Default)]
pub struct DitherFrame {
    /// Base texture (refreshed every [`DITHER_REBASE_TICKS`] ticks).
    pub image: Option<Arc<RenderImage>>,
    /// Cells that changed since the base texture, painted as quads on top.
    pub patches: Arc<Vec<DitherPatch>>,
    /// When the next tick is due (`None`: static, nothing to schedule).
    pub next_in: Option<Duration>,
}

/// A horizontal run of dither cells (device pixels) that differs from the
/// base texture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DitherPatch {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    /// `true`: dot added (dot colour); `false`: dot removed (canvas colour).
    pub on: bool,
}

/// Ticks between full texture uploads. A full-window texture costs ~5 ms per
/// upload at 1.5x (fresh 12 MB allocation, expansion, atlas upload); in
/// between, only the ~0.8 % of cells that flip per tick are painted as run
/// quads (~0.3 us each). Rebasing twice a second keeps the patch list at
/// <= ~3k quads; 4 and 8 ticks measured the same total CPU.
pub const DITHER_REBASE_TICKS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq)]
struct DitherKey {
    w: u32,
    h: u32,
    block: u32,
    theme: ResolvedTheme,
    interactive: bool,
    opacity: f32,
}

/// Frame pacing, focus pausing, reduced-motion freezing and texture
/// recycling for the ambient background. Owned by the backdrop view, which
/// is a sibling of the (cached) main view, so a dither tick never re-renders
/// the screen contents.
pub struct DitherBackground {
    field: DitherField,
    current_image: Option<Arc<RenderImage>>,
    stale_images: Vec<Arc<RenderImage>>,
    /// Mask the current texture was built from, and ticks since then.
    base_mask: Vec<u8>,
    ticks_since_base: u32,
    patches: Arc<Vec<DitherPatch>>,
    /// Index (on the shared [`crate::anim_clock`] grid) of the last frame.
    last_frame: Option<u64>,
    key: Option<DitherKey>,
    frozen_time_secs: f32,
    /// Frames generated / textures actually replaced (identical frames are
    /// not re-uploaded).
    pub stats: (u64, u64),
}

impl std::fmt::Debug for DitherBackground {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DitherBackground")
            .field("key", &self.key)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl Default for DitherBackground {
    fn default() -> Self {
        Self::new()
    }
}

impl DitherBackground {
    pub fn new() -> Self {
        Self {
            field: DitherField::new(),
            current_image: None,
            stale_images: Vec::new(),
            base_mask: Vec::new(),
            ticks_since_base: 0,
            patches: Arc::default(),
            last_frame: None,
            key: None,
            frozen_time_secs: 0.0,
            stats: (0, 0),
        }
    }

    /// Take any previous `RenderImage`s that should be dropped from GPUI's
    /// sprite atlas during `paint`.
    pub fn drain_stale(&mut self) -> Vec<Arc<RenderImage>> {
        std::mem::take(&mut self.stale_images)
    }

    /// Regenerate the texture if its inputs changed or an animation tick is
    /// due. `device_w` / `device_h` are framebuffer pixels.
    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        device_w: u32,
        device_h: u32,
        block: u32,
        theme: ResolvedTheme,
        opacity: f32,
        interactive: bool,
        window_active: bool,
    ) -> DitherFrame {
        if device_w == 0 || device_h == 0 {
            return DitherFrame {
                image: self.current_image.clone(),
                patches: self.patches.clone(),
                next_in: None,
            };
        }
        let now = crate::anim_clock::secs();
        let rate = dither_rate_hz();
        let frame = crate::anim_clock::frame_index_at(now, rate);
        let key = DitherKey {
            w: device_w,
            h: device_h,
            block,
            theme,
            interactive,
            opacity,
        };
        let key_changed = self.key != Some(key);
        let animate = interactive && window_active;
        let due = animate && self.last_frame != Some(frame);

        if self.current_image.is_none() || key_changed || due {
            if animate {
                // Time of the grid point, so every tick advances evenly.
                self.frozen_time_secs = (frame as f64 / rate) as f32;
            }
            let changed = self.field.generate_mask(
                device_w,
                device_h,
                block,
                self.frozen_time_secs,
                theme,
                opacity,
            );
            self.stats.0 += 1;
            crate::perf::add(crate::perf::Counter::DitherGenerated, 1);
            let rebase = key_changed
                || self.current_image.is_none()
                || self.ticks_since_base + 1 >= DITHER_REBASE_TICKS;
            if rebase {
                if let Some(new_img) = self.field.mask_to_render_image() {
                    self.stats.1 += 1;
                    if let Some(old) = self.current_image.replace(new_img) {
                        self.stale_images.push(old);
                    }
                }
                self.base_mask.clear();
                self.base_mask.extend_from_slice(self.field.mask());
                self.ticks_since_base = 0;
                self.patches = Arc::default();
            } else {
                self.ticks_since_base += 1;
                if changed {
                    self.patches = Arc::new(self.field.diff_runs(&self.base_mask));
                }
            }
            self.last_frame = Some(frame);
            self.key = Some(key);
        }

        // Ticks land on the shared 8 Hz grid, so they coincide with an 8 fps
        // metal object's frame changes and share one presented frame.
        let next_in = animate.then(|| crate::anim_clock::until_next_at(now, rate));
        DitherFrame {
            image: self.current_image.clone(),
            patches: self.patches.clone(),
            next_in,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn generates_nearest_neighbor_3x3_blocks() {
        let mut field = DitherField::new();
        let (w, h) = field.generate(120, 90, 0.5, ResolvedTheme::Dark, 0.10);
        assert_eq!(w, 120);
        assert_eq!(h, 90);
        assert_eq!(field.bytes().len(), (120 * 90 * 4) as usize);

        // Every 3x3 block must have identical pixels.
        let stride = (w as usize) * 4;
        for by in 0..(h / 3) as usize {
            for bx in 0..(w / 3) as usize {
                let r0 = by * 3 * stride + bx * 3 * 4;
                let p0 = &field.bytes()[r0..r0 + 4];
                for dy in 0..3 {
                    for dx in 0..3 {
                        let off = (by * 3 + dy) * stride + (bx * 3 + dx) * 4;
                        assert_eq!(&field.bytes()[off..off + 4], p0);
                    }
                }
            }
        }
    }

    #[test]
    fn dark_and_light_themes_produce_different_dots() {
        let mut dark = DitherField::new();
        dark.generate(96, 96, 1.0, ResolvedTheme::Dark, 0.10);
        let mut light = DitherField::new();
        light.generate(96, 96, 1.0, ResolvedTheme::Light, 0.05);
        assert_ne!(dark.bytes(), light.bytes());
    }

    #[test]
    fn dither_frame_cpu_cost_is_under_budget() {
        // Robust against a loaded machine (parallel tests, CI neighbours):
        // the budget is checked against the *fastest* of several single-frame
        // runs, which measures the code's cost rather than scheduler noise.
        let mut field = DitherField::new();
        field.generate(1200, 760, 0.0, ResolvedTheme::Dark, 0.10); // warm up
        let runs = 20;
        let mut best = f64::INFINITY;
        let mut total = 0.0;
        for i in 0..runs {
            let t0 = Instant::now();
            field.generate(1200, 760, i as f32 * 0.033, ResolvedTheme::Dark, 0.10);
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            best = best.min(ms);
            total += ms;
        }
        eprintln!(
            "dither_bg 1200x760 (1/3 scale compute): best {best:.3} ms, mean {:.3} ms/frame",
            total / f64::from(runs)
        );
        // Even in unoptimized debug builds, well under a 33 ms frame.
        assert!(
            best < 33.0,
            "dither generation too slow: {best:.2} ms/frame"
        );
    }

    #[test]
    fn base_plus_patches_equals_current_mask() {
        let mut field = DitherField::new();
        field.generate_mask(300, 200, 3, 1.0, ResolvedTheme::Dark, 0.1);
        let base = field.mask().to_vec();
        field.generate_mask(300, 200, 3, 2.5, ResolvedTheme::Dark, 0.1);
        let mut rebuilt = base.clone();
        let w = (300 / 3) as usize;
        let patches = field.diff_runs(&base);
        assert!(!patches.is_empty());
        for p in &patches {
            for x in p.x / 3..(p.x + p.w) / 3 {
                rebuilt[(p.y / 3) as usize * w + x as usize] = u8::from(p.on);
            }
        }
        assert_eq!(rebuilt, field.mask());
    }
}
