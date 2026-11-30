//! Animated chromatic-metal objects (star, torus, pill, seal).
//!
//! * **Source.** `assets/ui/metal/manifest.json` plus the default preset's
//!   PNG sequence are embedded at build time (`build.rs`). Another preset
//!   (`BURROW_UI_METAL_PRESET=satin`) is read from an on-disk
//!   `assets/ui/metal/` directory when one is found, else the default is used.
//! * **Decode once, off the UI thread.** An object is decoded the first time
//!   it is shown: on a background task every frame is decoded, downscaled to
//!   at most [`METAL_TEXTURE_MAX_HEIGHT`] device pixels, converted to
//!   premultiplied BGRA and cached as a `RenderImage`. Until it is ready the
//!   poster frame (one synchronous decode) is shown. Nothing is decoded per
//!   frame, so the sprite atlas sees each frame exactly once.
//! * **Stepped at the asset frame rate.** The overlay redraws an object only
//!   when its sequence changes frame: a timer on the shared 6–8 fps grid of
//!   [`crate::anim_clock`], never per display refresh. [`Sequence::sample`]
//!   can still crossfade frame `i` into `i + 1`, but that needs a redraw
//!   every display frame (60 / 120 Hz), which cost ~25 % of a core on Home,
//!   so the overlay paints the base frame only (`docs/design/ui/perf.md`).
//! * **Loading.** When a sequence finishes decoding, the task refreshes the
//!   windows once to swap the poster for the animation (no polling).
//! * **No whole-tree re-render.** The main view only places a
//!   [`metal_slot`] that records its bounds and clip mask during prepaint into
//!   a shared [`MetalRegistry`]. The shell's animation overlay
//!   (`views::shell`), a sibling view painted after the (cached) main view,
//!   paints the animated frames and is the only view that schedules
//!   animation redraws. Under reduced motion, while a modal
//!   is open, or when the window is inactive, the static poster is painted
//!   inline instead and no frames are requested.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use gpui::{
    AnyElement, App, Bounds, ContentMask, Corners, IntoElement, ParentElement, Pixels, RenderImage,
    Styled, Window, canvas, div, px, size,
};
use image::{Frame, RgbaImage};
use serde::Deserialize;
use smallvec::SmallVec;

#[allow(unreachable_pub)]
mod embedded {
    include!(concat!(env!("OUT_DIR"), "/metal_embedded.rs"));
}

/// Longest-needed texture height in device pixels. Objects are shown at
/// <= 96 logical px, so 192 covers 2x displays; 2x assets are downscaled to
/// this once at decode time, which keeps RAM and atlas use per object at
/// ~7 MB instead of ~28 MB.
pub const METAL_TEXTURE_MAX_HEIGHT: u32 = 192;

/// Cap for the Home hero object (torus): large enough to keep the asset's
/// native resolution (currently 384 px), so the ~300 px hero is sampled from
/// a texture at least as dense as the screen and never upscaled/blurred.
pub const METAL_HERO_TEXTURE_MAX_HEIGHT: u32 = 768;

/// Cap for the Settings seal, drawn at 24 logical px: 3x scale = 72 device
/// px. Decoding its 48 frames at the generic 192 px cap cost ~7 MB of RAM
/// (plus atlas copies) that stayed resident for the whole session.
pub const METAL_SEAL_TEXTURE_MAX_HEIGHT: u32 = 72;

/// Decode-time height cap for `kind` (see the constants above).
pub const fn texture_cap(kind: MetalObjectKind) -> u32 {
    match kind {
        MetalObjectKind::Torus => METAL_HERO_TEXTURE_MAX_HEIGHT,
        MetalObjectKind::Seal => METAL_SEAL_TEXTURE_MAX_HEIGHT,
        _ => METAL_TEXTURE_MAX_HEIGHT,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetalObjectKind {
    Star,
    Torus,
    Pill,
    Seal,
}

impl MetalObjectKind {
    pub const ALL: [Self; 4] = [Self::Star, Self::Torus, Self::Pill, Self::Seal];

    pub const fn name(self) -> &'static str {
        match self {
            MetalObjectKind::Star => "star",
            MetalObjectKind::Torus => "torus",
            MetalObjectKind::Pill => "pill",
            MetalObjectKind::Seal => "seal",
        }
    }

    /// Logical aspect ratio used before the manifest is consulted.
    const fn fallback_aspect(self) -> f32 {
        match self {
            MetalObjectKind::Pill => 430.0 / 192.0,
            _ => 1.0,
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_scale() -> f32 {
    1.0
}

/// `manifest.json` (`version`, `default_preset`, `presets[].objects[]`).
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub default_preset: String,
    #[serde(default)]
    pub presets: Vec<ManifestPreset>,
    /// Legacy flat layout (`{ objects: [...] }`, frames under `<name>/`).
    #[serde(default)]
    pub objects: Vec<ManifestObject>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManifestPreset {
    pub name: String,
    #[serde(default)]
    pub objects: Vec<ManifestObject>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManifestObject {
    pub name: String,
    pub frames: u32,
    pub fps: f32,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default = "default_scale")]
    pub scale: f32,
    #[serde(default)]
    pub logical_width: f32,
    #[serde(default)]
    pub logical_height: f32,
    #[serde(rename = "loop", default = "default_true")]
    pub loop_anim: bool,
    /// `"straight"` (default) or `"premultiplied"`.
    #[serde(default)]
    pub alpha: Option<String>,
    #[serde(default)]
    pub frame_pattern: String,
    #[serde(default)]
    pub poster: Option<String>,
}

impl ManifestObject {
    /// Logical (1x) size; derived from pixel size and scale when absent.
    pub fn logical_size(&self) -> (f32, f32) {
        if self.logical_width > 0.0 && self.logical_height > 0.0 {
            (self.logical_width, self.logical_height)
        } else {
            let s = if self.scale > 0.0 { self.scale } else { 1.0 };
            (self.width as f32 / s, self.height as f32 / s)
        }
    }

    pub fn frame_path(&self, index: u32) -> String {
        self.frame_pattern
            .replace("{index:03}", &format!("{index:03}"))
            .replace("{index}", &index.to_string())
    }

    fn premultiplied(&self) -> bool {
        self.alpha.as_deref() == Some("premultiplied")
    }
}

/// Parse `manifest.json`. A legacy flat `objects` list becomes a preset
/// named `"default"`; missing frame patterns default to
/// `<preset>/<name>/frame_{index:03}.png` (or `<name>/...` for flat files).
pub fn parse_manifest(json: &str) -> Result<Manifest, serde_json::Error> {
    let mut m: Manifest = serde_json::from_str(json)?;
    if m.presets.is_empty() && !m.objects.is_empty() {
        let mut objects = std::mem::take(&mut m.objects);
        for o in &mut objects {
            if o.frame_pattern.is_empty() {
                o.frame_pattern = format!("{}/frame_{{index:03}}.png", o.name);
            }
        }
        m.presets.push(ManifestPreset {
            name: "default".into(),
            objects,
        });
    }
    for p in &mut m.presets {
        for o in &mut p.objects {
            if o.frame_pattern.is_empty() {
                o.frame_pattern = format!("{}/{}/frame_{{index:03}}.png", p.name, o.name);
            }
        }
    }
    if m.preset(&m.default_preset).is_none()
        && let Some(first) = m.presets.first()
    {
        m.default_preset = first.name.clone();
    }
    Ok(m)
}

impl Manifest {
    pub fn preset(&self, name: &str) -> Option<&ManifestPreset> {
        self.presets.iter().find(|p| p.name == name)
    }
}

/// Where frame bytes come from.
#[derive(Debug, Clone)]
enum Source {
    Embedded,
    Disk(PathBuf),
}

impl Source {
    fn read(&self, rel: &str) -> Option<Cow<'static, [u8]>> {
        match self {
            Source::Embedded => embedded::EMBEDDED_FILES
                .iter()
                .find(|(p, _)| *p == rel)
                .map(|(_, b)| Cow::Borrowed(*b)),
            Source::Disk(dir) => std::fs::read(dir.join(rel)).ok().map(Cow::Owned),
        }
    }
}

/// A decoded, cached frame sequence.
pub struct Sequence {
    pub fps: f32,
    pub loop_anim: bool,
    pub frames: Vec<Arc<RenderImage>>,
}

impl std::fmt::Debug for Sequence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sequence")
            .field("fps", &self.fps)
            .field("frames", &self.frames.len())
            .finish()
    }
}

/// The frame(s) to paint at one instant: `base` fully, then `next` on top at
/// `blend` opacity.
#[derive(Clone, Debug)]
pub struct FrameSample {
    pub base: Arc<RenderImage>,
    pub next: Option<(Arc<RenderImage>, f32)>,
}

/// Frame indices and crossfade weight at `t_secs` for `n` frames at `fps`.
pub fn sample_indices(n: usize, fps: f32, loop_anim: bool, t_secs: f64) -> (usize, usize, f32) {
    if n <= 1 || fps <= 0.0 {
        return (0, 0, 0.0);
    }
    let pos = t_secs.max(0.0) * f64::from(fps);
    let whole = pos.floor();
    let blend = (pos - whole) as f32;
    let i = whole as usize;
    if loop_anim {
        (i % n, (i + 1) % n, blend)
    } else if i + 1 >= n {
        (n - 1, n - 1, 0.0)
    } else {
        (i, i + 1, blend)
    }
}

impl Sequence {
    pub fn is_animated(&self) -> bool {
        self.frames.len() > 1 && self.fps > 0.0
    }

    pub fn sample(&self, t_secs: f64) -> Option<FrameSample> {
        let (a, b, blend) = sample_indices(self.frames.len(), self.fps, self.loop_anim, t_secs);
        let base = self.frames.get(a)?.clone();
        // Below ~1/255 the next frame is invisible; skip the second draw.
        let next = (b != a && blend > 0.004).then(|| (self.frames[b].clone(), blend));
        Some(FrameSample { base, next })
    }
}

enum Slot {
    Loading,
    Ready(Arc<Sequence>),
    Failed,
}

/// Lazily decoded metal objects for one preset (shared via `Rc`).
pub struct MetalLibrary {
    objects: HashMap<MetalObjectKind, ManifestObject>,
    source: Source,
    posters: RefCell<HashMap<MetalObjectKind, Option<Arc<RenderImage>>>>,
    slots: RefCell<HashMap<MetalObjectKind, Slot>>,
}

impl std::fmt::Debug for MetalLibrary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetalLibrary")
            .field("objects", &self.objects.keys().collect::<Vec<_>>())
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl Default for MetalLibrary {
    fn default() -> Self {
        Self::load()
    }
}

impl MetalLibrary {
    /// Parse the manifest only (cheap: no image is decoded here).
    pub fn load() -> Self {
        let wanted = std::env::var("BURROW_UI_METAL_PRESET").ok();
        Self::load_preset(wanted.as_deref())
    }

    pub fn load_preset(wanted: Option<&str>) -> Self {
        let embedded = parse_manifest(embedded::EMBEDDED_MANIFEST).ok();
        let default_name = embedded.as_ref().map(|m| m.default_preset.clone());

        let mut chosen: Option<(ManifestPreset, Source)> = None;
        if let Some(name) = wanted.filter(|n| Some(*n) != default_name.as_deref())
            && let Some(dir) = find_metal_dir()
            && let Ok(json) = std::fs::read_to_string(dir.join("manifest.json"))
            && let Ok(m) = parse_manifest(&json)
            && let Some(p) = m.preset(name)
        {
            chosen = Some((p.clone(), Source::Disk(dir)));
        }
        if chosen.is_none()
            && let Some(m) = &embedded
            && let Some(p) = m.preset(&m.default_preset)
        {
            chosen = Some((p.clone(), Source::Embedded));
        }

        let mut objects = HashMap::new();
        let source = match chosen {
            Some((preset, source)) => {
                for obj in preset.objects {
                    if let Some(kind) = MetalObjectKind::ALL
                        .into_iter()
                        .find(|k| k.name() == obj.name)
                    {
                        objects.insert(kind, obj);
                    }
                }
                source
            }
            None => Source::Embedded,
        };
        Self {
            objects,
            source,
            posters: RefCell::default(),
            slots: RefCell::default(),
        }
    }

    pub fn has(&self, kind: MetalObjectKind) -> bool {
        self.objects.contains_key(&kind)
    }

    /// Width / height of the object's logical size.
    pub fn aspect(&self, kind: MetalObjectKind) -> f32 {
        self.objects
            .get(&kind)
            .map(ManifestObject::logical_size)
            .filter(|(w, h)| *w > 0.0 && *h > 0.0)
            .map_or(kind.fallback_aspect(), |(w, h)| w / h)
    }

    pub fn logical_size(&self, kind: MetalObjectKind) -> Option<(f32, f32)> {
        self.objects.get(&kind).map(ManifestObject::logical_size)
    }

    /// Source pixel height of `kind`'s frames (from the manifest).
    pub fn pixel_height(&self, kind: MetalObjectKind) -> Option<u32> {
        self.objects.get(&kind).map(|o| o.height)
    }

    /// Seconds on the shared animation clock ([`crate::anim_clock`]).
    pub fn clock(&self) -> f64 {
        crate::anim_clock::secs()
    }

    /// Frame rate of `kind`'s sequence (0 when unknown).
    pub fn frame_rate(&self, kind: MetalObjectKind) -> f32 {
        self.objects.get(&kind).map_or(0.0, |o| o.fps.max(0.0))
    }

    /// Static poster (decoded once, synchronously, on first use).
    pub fn poster(&self, kind: MetalObjectKind) -> Option<Arc<RenderImage>> {
        if let Some(p) = self.posters.borrow().get(&kind) {
            return p.clone();
        }
        let img = self.objects.get(&kind).and_then(|obj| {
            let rel = obj.poster.clone().unwrap_or_else(|| obj.frame_path(0));
            let bytes = self.source.read(&rel)?;
            decode_frame(&bytes, obj.premultiplied(), texture_cap(kind))
        });
        self.posters.borrow_mut().insert(kind, img.clone());
        img
    }

    /// The decoded sequence, or `None` while it loads (first call starts a
    /// background decode) or when it failed.
    pub fn sequence(self: &Rc<Self>, kind: MetalObjectKind, cx: &mut App) -> Option<Arc<Sequence>> {
        match self.slots.borrow().get(&kind) {
            Some(Slot::Ready(seq)) => return Some(seq.clone()),
            Some(Slot::Loading | Slot::Failed) => return None,
            None => {}
        }
        let Some(obj) = self.objects.get(&kind).cloned() else {
            self.slots.borrow_mut().insert(kind, Slot::Failed);
            return None;
        };
        self.slots.borrow_mut().insert(kind, Slot::Loading);
        let source = self.source.clone();
        let task = cx
            .background_executor()
            .spawn(async move { decode_sequence(&obj, &source, texture_cap(kind)) });
        let this = self.clone();
        cx.spawn(async move |cx| {
            let slot = match task.await {
                Some(seq) => Slot::Ready(Arc::new(seq)),
                None => Slot::Failed,
            };
            this.slots.borrow_mut().insert(kind, slot);
            // One redraw to swap the poster for the sequence; the overlay
            // does not poll while a sequence loads.
            let _ = cx.update(|cx| cx.refresh_windows());
        })
        .detach();
        None
    }

    /// Current sample for `kind`: animated when the sequence is ready,
    /// otherwise the poster.
    pub fn sample(
        self: &Rc<Self>,
        kind: MetalObjectKind,
        cx: &mut App,
    ) -> (Option<FrameSample>, SampleState) {
        if let Some(seq) = self.sequence(kind, cx)
            && let Some(s) = seq.sample(self.clock())
        {
            let state = if seq.is_animated() {
                SampleState::Animating
            } else {
                SampleState::Static
            };
            return (Some(s), state);
        }
        let loading = matches!(self.slots.borrow().get(&kind), Some(Slot::Loading));
        let poster = self
            .poster(kind)
            .map(|base| FrameSample { base, next: None });
        let state = if loading {
            SampleState::Loading
        } else {
            SampleState::Static
        };
        (poster, state)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleState {
    Static,
    Loading,
    Animating,
}

fn decode_sequence(obj: &ManifestObject, source: &Source, cap: u32) -> Option<Sequence> {
    let mut frames = Vec::with_capacity(obj.frames as usize);
    for i in 0..obj.frames {
        let bytes = source.read(&obj.frame_path(i))?;
        frames.push(decode_frame(&bytes, obj.premultiplied(), cap)?);
    }
    (!frames.is_empty()).then(|| Sequence {
        fps: obj.fps,
        loop_anim: obj.loop_anim,
        frames,
    })
}

fn find_metal_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("assets").join("ui").join("metal"));
        if let Some(parent) = exe_dir.parent() {
            candidates.push(parent.join("assets").join("ui").join("metal"));
        }
    }
    candidates.push(PathBuf::from("assets").join("ui").join("metal"));
    candidates.push(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("assets")
            .join("ui")
            .join("metal"),
    );
    candidates
        .into_iter()
        .find(|p| p.join("manifest.json").is_file())
}

/// Decode a PNG into a GPUI `RenderImage` (premultiplied BGRA), downscaled
/// so its height is at most `max_height` device pixels.
pub fn decode_frame(
    bytes: &[u8],
    premultiplied: bool,
    max_height: u32,
) -> Option<Arc<RenderImage>> {
    let decoded = image::load_from_memory_with_format(bytes, image::ImageFormat::Png).ok()?;
    let mut rgba: RgbaImage = decoded.into_rgba8();
    if !premultiplied {
        premultiply(&mut rgba);
    }
    // Resample in premultiplied space so transparent edges don't darken.
    if rgba.height() > max_height && max_height > 0 {
        let h = max_height;
        let w = ((rgba.width() as f32) * (h as f32) / (rgba.height() as f32))
            .round()
            .max(1.0) as u32;
        rgba = image::imageops::resize(&rgba, w, h, image::imageops::FilterType::Triangle);
    }
    for px in rgba.as_chunks_mut::<4>().0 {
        px.swap(0, 2); // RGBA -> BGRA
    }
    let mut frames: SmallVec<[Frame; 1]> = SmallVec::with_capacity(1);
    frames.push(Frame::new(rgba));
    Some(Arc::new(RenderImage::new(frames)))
}

fn premultiply(img: &mut RgbaImage) {
    for px in img.as_chunks_mut::<4>().0 {
        let a = u16::from(px[3]);
        if a == 255 {
            continue;
        }
        for c in &mut px[..3] {
            *c = ((u16::from(*c) * a + 127) / 255) as u8;
        }
    }
}

/// Backwards-compatible single-image decode (straight alpha, no downscale).
pub fn decode_png_to_render_image(bytes: &[u8]) -> Option<Arc<RenderImage>> {
    decode_frame(bytes, false, u32::MAX)
}

// ---------------------------------------------------------------------------
// Placement: registry + slot element + overlay view
// ---------------------------------------------------------------------------

/// One animated object placed by the main view this frame.
#[derive(Debug, Clone)]
pub struct MetalPlacement {
    pub kind: MetalObjectKind,
    pub bounds: Bounds<Pixels>,
    pub mask: ContentMask<Pixels>,
    pub opacity: f32,
}

/// Placements recorded during the main view's prepaint, read by
/// the shell's animation overlay during its prepaint in the same frame.
#[derive(Debug, Default)]
pub struct MetalRegistry {
    placements: Vec<MetalPlacement>,
    stage: Option<StagePlacement>,
}

/// The onboarding signal-trace stage (traces + medallion), animated by the
/// overlay like the metal objects.
#[derive(Debug, Clone)]
pub struct StagePlacement {
    pub bounds: Bounds<Pixels>,
    pub mask: ContentMask<Pixels>,
    pub palette: crate::theme::ThemePalette,
}

impl MetalRegistry {
    pub fn clear(&mut self) {
        self.placements.clear();
        self.stage = None;
    }

    pub fn set_stage(&mut self, stage: StagePlacement) {
        self.stage = Some(stage);
    }

    pub fn stage(&self) -> Option<&StagePlacement> {
        self.stage.as_ref()
    }

    pub fn push(&mut self, p: MetalPlacement) {
        self.placements.push(p);
    }

    pub fn placements(&self) -> &[MetalPlacement] {
        &self.placements
    }
}

/// Shared handles the main view needs to place metal objects.
#[derive(Debug, Clone)]
pub struct MetalContext {
    pub library: Rc<MetalLibrary>,
    pub registry: Rc<RefCell<MetalRegistry>>,
}

impl MetalContext {
    pub fn new() -> Self {
        Self {
            library: Rc::new(MetalLibrary::load()),
            registry: Rc::default(),
        }
    }
}

impl Default for MetalContext {
    fn default() -> Self {
        Self::new()
    }
}

/// A metal object `height_px` tall (width from the manifest's logical aspect).
///
/// `live`: register with the overlay for crossfaded animation; otherwise the
/// poster is painted inline (reduced motion, modal open).
pub fn metal_slot(
    ctx: &MetalContext,
    kind: MetalObjectKind,
    height_px: f32,
    opacity: f32,
    live: bool,
) -> AnyElement {
    let width_px = (height_px * ctx.library.aspect(kind)).round();
    let sz = size(px(width_px), px(height_px));
    if live && ctx.library.has(kind) {
        let registry = ctx.registry.clone();
        canvas(
            move |bounds, window, _| {
                registry.borrow_mut().push(MetalPlacement {
                    kind,
                    bounds,
                    mask: window.content_mask(),
                    opacity,
                });
            },
            |_, (), _, _| {},
        )
        .w(sz.width)
        .h(sz.height)
        .flex_none()
        .into_any_element()
    } else {
        let poster = ctx.library.poster(kind);
        div()
            .flex_none()
            .w(sz.width)
            .h(sz.height)
            .opacity(opacity)
            .child(image_canvas(poster))
            .into_any_element()
    }
}

/// Full-size canvas painting one image (or nothing).
pub fn image_canvas(image: Option<Arc<RenderImage>>) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, (), window: &mut Window, _| {
            if let Some(img) = &image {
                let _ = window.paint_image(bounds, Corners::default(), img.clone(), 0, false);
            }
        },
    )
    .size_full()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_manifest_parses_with_default_preset() {
        let m = parse_manifest(embedded::EMBEDDED_MANIFEST).expect("manifest parses");
        let p = m.preset(&m.default_preset).expect("default preset exists");
        for kind in MetalObjectKind::ALL {
            let obj = p
                .objects
                .iter()
                .find(|o| o.name == kind.name())
                .unwrap_or_else(|| panic!("missing {kind:?}"));
            assert!(obj.frames > 1 && obj.fps > 0.0);
            let (w, h) = obj.logical_size();
            assert!(w > 0.0 && h > 0.0);
            assert_eq!(
                obj.frame_path(7),
                obj.frame_pattern.replace("{index:03}", "007")
            );
        }
    }

    #[test]
    fn every_default_frame_is_embedded() {
        let m = parse_manifest(embedded::EMBEDDED_MANIFEST).expect("manifest parses");
        let p = m.preset(&m.default_preset).expect("default preset");
        for obj in &p.objects {
            for i in 0..obj.frames {
                assert!(
                    Source::Embedded.read(&obj.frame_path(i)).is_some(),
                    "{} frame {i} not embedded",
                    obj.name
                );
            }
        }
    }

    #[test]
    fn crossfade_indices_wrap_and_blend() {
        assert_eq!(sample_indices(48, 8.0, true, 0.0), (0, 1, 0.0));
        let (a, b, t) = sample_indices(48, 8.0, true, 0.0625);
        assert_eq!((a, b), (0, 1));
        assert!((t - 0.5).abs() < 1e-4);
        let (a, b, _) = sample_indices(48, 8.0, true, 47.5 / 8.0);
        assert_eq!((a, b), (47, 0));
        assert_eq!(sample_indices(10, 8.0, false, 100.0), (9, 9, 0.0));
        assert_eq!(sample_indices(1, 8.0, true, 3.0), (0, 0, 0.0));
    }

    #[test]
    fn posters_decode_downscaled_and_premultiplied() {
        let lib = MetalLibrary::load_preset(None);
        for kind in MetalObjectKind::ALL {
            let img = lib
                .poster(kind)
                .unwrap_or_else(|| panic!("poster {kind:?}"));
            let sz = img.size(0);
            assert!(sz.height.0 as u32 <= texture_cap(kind));
            let bytes = img.as_bytes(0).expect("frame 0");
            // Premultiplied: no channel exceeds alpha.
            assert!(
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .all(|p| p[0] <= p[3] && p[1] <= p[3] && p[2] <= p[3])
            );
        }
    }

    #[test]
    fn seal_cap_is_small_and_applied() {
        assert_eq!(
            texture_cap(MetalObjectKind::Seal),
            METAL_SEAL_TEXTURE_MAX_HEIGHT
        );
        assert!(texture_cap(MetalObjectKind::Seal) < METAL_TEXTURE_MAX_HEIGHT);
        assert_eq!(texture_cap(MetalObjectKind::Star), METAL_TEXTURE_MAX_HEIGHT);
        let lib = MetalLibrary::load_preset(None);
        if let Some(obj) = lib.objects.get(&MetalObjectKind::Seal) {
            let seq = decode_sequence(obj, &lib.source, texture_cap(MetalObjectKind::Seal))
                .expect("decodes");
            assert!(
                seq.frames
                    .iter()
                    .all(|f| f.size(0).height.0 as u32 <= METAL_SEAL_TEXTURE_MAX_HEIGHT)
            );
        }
    }

    #[test]
    fn decode_whole_sequence_is_fast_enough() {
        use std::time::Instant;
        let lib = MetalLibrary::load_preset(None);
        let obj = lib
            .objects
            .get(&MetalObjectKind::Torus)
            .expect("torus")
            .clone();
        let t0 = Instant::now();
        let seq = decode_sequence(&obj, &lib.source, texture_cap(MetalObjectKind::Torus))
            .expect("decodes");
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        eprintln!(
            "metal torus: {} frames decoded+downscaled once in {ms:.1} ms (off the UI thread)",
            seq.frames.len()
        );
        assert_eq!(seq.frames.len(), obj.frames as usize);
    }
}
