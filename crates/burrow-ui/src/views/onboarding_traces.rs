//! Onboarding background: 6 neon signal traces, mirrored top/bottom, that
//! converge on a central dark medallion carrying the neutral Burrow emblem
//! (traced from an external editorial reference frame and its vectors;
//! that third-party material is local only and not kept in the repository).
//!
//! Geometry lives in the reference's 1622 x 2000 px space (top half; the
//! bottom half is mirrored about `y = 1000`, the medallion centre). It is
//! mapped onto the stage with a uniform scale centred on the stage, so the
//! angles of the reference survive any window size and every trace ends
//! under the medallion. Corners are filleted, the polyline is resampled at
//! uniform arc length, and light pulses travel from the stage edges into the
//! medallion.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use gpui::{
    AnyElement, AvailableSpace, Bounds, BoxShadow, Hsla, IntoElement, ParentElement, PathBuilder,
    Pixels, Point, RenderImage, Rgba, Styled, Window, canvas, div, point, px, size, svg,
};
use image::{Frame, RgbaImage};
use smallvec::SmallVec;

use crate::assets::BURROW_EMBLEM;
use crate::theme::ThemePalette;

/// Reference artboard (px).
const REF_W: f32 = 1622.0;
const REF_H: f32 = 2000.0;
const REF_CX: f32 = REF_W * 0.5;
const REF_CY: f32 = REF_H * 0.5;
/// Medallion diameter in reference px.
const REF_MEDALLION: f32 = 340.0;
/// Corner fillet radius in reference px.
const REF_FILLET: f32 = 70.0;
/// Uniform arc-length samples per half trace.
const SAMPLES: usize = 160;

/// Medallion fills (reference: #222 disc, #3A3A3A ring).
const MEDALLION_FILL: u32 = 0x222222;
const MEDALLION_RING: u32 = 0x3A3A3A;
const MEDALLION_EMBLEM: u32 = 0x4A4A4A;

#[derive(Clone, Copy)]
struct TraceSpec {
    color: u32,
    phase_offset: f32,
    /// Top-half vertices, outer end first, ending at the medallion centre
    /// column. The first vertex lies well outside the artboard so the trace
    /// reaches the stage edge at any aspect ratio.
    pts: [(f32, f32); 4],
}

const fn mirror_x(p: (f32, f32)) -> (f32, f32) {
    (REF_W - p.0, p.1)
}

const fn mirrored(color: u32, phase_offset: f32, l: [(f32, f32); 4]) -> TraceSpec {
    TraceSpec {
        color,
        phase_offset,
        pts: [
            mirror_x(l[0]),
            mirror_x(l[1]),
            mirror_x(l[2]),
            mirror_x(l[3]),
        ],
    }
}

const RED: [(f32, f32); 4] = [
    (-900.0, -126.0),
    (-100.0, 134.0),
    (690.0, 391.0),
    (690.0, REF_CY),
];
const YELLOW: [(f32, f32); 4] = [
    (328.0, -900.0),
    (328.0, 178.0),
    (738.0, 373.0),
    (738.0, REF_CY),
];
const SALMON: [(f32, f32); 4] = [
    (543.0, -900.0),
    (543.0, 113.0),
    (786.0, 356.0),
    (786.0, REF_CY),
];

const TRACES: [TraceSpec; 6] = [
    TraceSpec {
        color: 0xFF2600,
        phase_offset: 0.00,
        pts: RED,
    },
    TraceSpec {
        color: 0xFCD377,
        phase_offset: 0.37,
        pts: YELLOW,
    },
    TraceSpec {
        color: 0xFD7259,
        phase_offset: 0.71,
        pts: SALMON,
    },
    mirrored(0x00F6FF, 0.19, SALMON),
    mirrored(0x0004FF, 0.55, YELLOW),
    mirrored(0x9900FF, 0.88, RED),
];

fn hex(hex: u32, alpha: f32) -> Hsla {
    Rgba {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a: alpha,
    }
    .into()
}

/// Mix `hex` toward white by `k` (for the hot core of the neon tube).
fn hot(hex_color: u32, k: f32, alpha: f32) -> Hsla {
    let ch = |s: u32| {
        let c = ((hex_color >> s) & 0xFF) as f32 / 255.0;
        c + (1.0 - c) * k
    };
    Rgba {
        r: ch(16),
        g: ch(8),
        b: ch(0),
        a: alpha,
    }
    .into()
}

/// Fillet the polyline's interior corners with quadratic curves and return a
/// dense point list.
fn filleted(pts: &[(f32, f32)], radius: f32) -> Vec<(f32, f32)> {
    let mut out = vec![pts[0]];
    for i in 1..pts.len() - 1 {
        let (a, v, b) = (pts[i - 1], pts[i], pts[i + 1]);
        let la = ((v.0 - a.0).powi(2) + (v.1 - a.1).powi(2)).sqrt();
        let lb = ((b.0 - v.0).powi(2) + (b.1 - v.1).powi(2)).sqrt();
        if la < 1e-3 || lb < 1e-3 {
            continue;
        }
        let r = radius.min(la * 0.5).min(lb * 0.5);
        let p0 = (v.0 + (a.0 - v.0) * r / la, v.1 + (a.1 - v.1) * r / la);
        let p2 = (v.0 + (b.0 - v.0) * r / lb, v.1 + (b.1 - v.1) * r / lb);
        out.push(p0);
        for s in 1..12 {
            let u = s as f32 / 12.0;
            let iu = 1.0 - u;
            out.push((
                iu * iu * p0.0 + 2.0 * iu * u * v.0 + u * u * p2.0,
                iu * iu * p0.1 + 2.0 * iu * u * v.1 + u * u * p2.1,
            ));
        }
        out.push(p2);
    }
    out.push(pts[pts.len() - 1]);
    out
}

/// Resample a dense polyline at `n + 1` uniformly spaced arc-length points.
fn resample(dense: &[(f32, f32)], n: usize) -> Vec<(f32, f32)> {
    let mut cum = Vec::with_capacity(dense.len());
    let mut total = 0.0f32;
    cum.push(0.0);
    for w in dense.windows(2) {
        total += ((w[1].0 - w[0].0).powi(2) + (w[1].1 - w[0].1).powi(2)).sqrt();
        cum.push(total);
    }
    let mut out = Vec::with_capacity(n + 1);
    let mut seg = 0;
    for i in 0..=n {
        let target = total * i as f32 / n as f32;
        while seg + 1 < cum.len() - 1 && cum[seg + 1] < target {
            seg += 1;
        }
        let span = (cum[seg + 1] - cum[seg]).max(1e-6);
        let u = ((target - cum[seg]) / span).clamp(0.0, 1.0);
        let (a, b) = (dense[seg], dense[seg + 1]);
        out.push((a.0 + (b.0 - a.0) * u, a.1 + (b.1 - a.1) * u));
    }
    out
}

/// Reference-to-stage scale: cover the stage, within sane bounds.
fn stage_scale(w: f32, h: f32) -> f32 {
    (w / REF_W).max(h / REF_H).clamp(0.22, 0.6)
}

/// Medallion diameter in logical px for a stage of `w` x `h`.
pub fn medallion_diameter(w: f32, h: f32) -> f32 {
    (REF_MEDALLION * stage_scale(w, h))
        .round()
        .clamp(88.0, 180.0)
}

/// Stage-space sample points of one half trace (outer end first).
fn trace_points(spec: &TraceSpec, bounds: Bounds<Pixels>, top: bool) -> Vec<Point<Pixels>> {
    let w = f32::from(bounds.size.width);
    let h = f32::from(bounds.size.height);
    let s = stage_scale(w, h);
    let cx = f32::from(bounds.origin.x) + w * 0.5;
    let cy = f32::from(bounds.origin.y) + h * 0.5;
    let dense = filleted(&spec.pts, REF_FILLET);
    resample(&dense, SAMPLES)
        .into_iter()
        .map(|(rx, ry)| {
            let dy = (ry - REF_CY) * s;
            point(
                px(cx + (rx - REF_CX) * s),
                px(if top { cy + dy } else { cy - dy }),
            )
        })
        .collect()
}

fn stroke(pts: &[Point<Pixels>], width: f32, color: Hsla, window: &mut Window) {
    if pts.len() < 2 || width <= 0.0 {
        return;
    }
    let mut pb = PathBuilder::stroke(px(width));
    pb.move_to(pts[0]);
    for p in &pts[1..] {
        pb.line_to(*p);
    }
    if let Ok(path) = pb.build() {
        window.paint_path(path, color);
    }
}

/// Smooth glow falloff: (width multiplier, alpha) from widest/faintest to
/// the solid tube. Alphas follow an approximate Gaussian so stacked layers
/// read as one soft bloom instead of visible bands.
const GLOW: [(f32, f32); 7] = [
    (9.0, 0.018),
    (7.0, 0.026),
    (5.4, 0.038),
    (4.0, 0.055),
    (2.9, 0.085),
    (2.0, 0.14),
    (1.45, 0.26),
];

/// Pulse redraw rate. The traces, glow and medallion are static; only the
/// comet pulses move. 12 fps trades some smoothness for far less CPU and GPU.
pub const PULSE_FPS: f64 = 12.0;

/// Solid tube width in logical px for a stage of `w` x `h`.
fn core_width(w: f32, h: f32) -> f32 {
    (4.2 * stage_scale(w, h) * 2.0).clamp(2.0, 4.0)
}

/// Straight rgb (0..1) of `hex_color` mixed toward white by `k`.
fn rgb(hex_color: u32, k: f32) -> [f32; 3] {
    let ch = |s: u32| {
        let c = ((hex_color >> s) & 0xFF) as f32 / 255.0;
        c + (1.0 - c) * k
    };
    [ch(16), ch(8), ch(0)]
}

/// Stroke layers of one half trace, painted bottom to top:
/// (width multiplier, straight rgb, alpha): the 7 glow layers, the tube and
/// its hot core.
fn trace_layers(color: u32) -> Vec<(f32, [f32; 3], f32)> {
    let mut layers: Vec<_> = GLOW.iter().map(|&(k, a)| (k, rgb(color, 0.0), a)).collect();
    layers.push((1.0, rgb(color, 0.0), 0.95));
    layers.push((0.38, rgb(color, 0.45), 0.55));
    layers
}

/// One half trace in device pixels, relative to the stage origin.
struct DeviceTrace {
    color: u32,
    pts: Vec<(f32, f32)>,
}

/// Resolution of the per-trace distance -> colour table (steps per px).
const LUT_STEPS: f32 = 16.0;

/// Rasterise the static traces (glow + tube + hot core) once into a
/// straight-alpha BGRA buffer of `w` x `h` device pixels.
///
/// Every layer of a half trace strokes the same centre line, so the stacked
/// "over" composite of all its layers depends only on a pixel's distance to
/// that line: it is tabulated once per trace and looked up per pixel. Edges
/// get 1 px of analytic anti-aliasing, like the MSAA'd path strokes this
/// replaces (round joins; the trace ends lie off-stage or under the
/// medallion). Traces are composited in paint order.
fn rasterize_traces(traces: &[DeviceTrace], w: u32, h: u32, core_dev: f32) -> Vec<u8> {
    let (wu, hu) = (w as usize, h as usize);
    let mut acc = vec![0.0f32; wu * hu * 4];
    let mut dist = vec![f32::INFINITY; wu * hu];
    for tr in traces {
        let layers = trace_layers(tr.color);
        let reach = layers
            .iter()
            .map(|l| l.0 * core_dev * 0.5)
            .fold(0.0f32, f32::max)
            + 1.0;
        // Composite colour (premultiplied rgba) as a function of distance.
        let lut: Vec<[f32; 4]> = (0..=(reach * LUT_STEPS).ceil() as usize)
            .map(|i| {
                let d = i as f32 / LUT_STEPS;
                let mut out = [0.0f32; 4];
                for &(k, c, a) in &layers {
                    let cov = (k * core_dev * 0.5 - d + 0.5).clamp(0.0, 1.0);
                    let sa = a * cov;
                    for ch in 0..3 {
                        out[ch] = c[ch] * sa + out[ch] * (1.0 - sa);
                    }
                    out[3] = sa + out[3] * (1.0 - sa);
                }
                out
            })
            .collect();

        // Squared distance field around this trace, within the bounding box
        // of the pixels it can touch.
        let (mut bx0, mut by0, mut bx1, mut by1) = (wu, hu, 0usize, 0usize);
        for seg in tr.pts.windows(2) {
            let (a, b) = (seg[0], seg[1]);
            let x0 = (a.0.min(b.0) - reach).floor().max(0.0) as usize;
            let y0 = (a.1.min(b.1) - reach).floor().max(0.0) as usize;
            let x1 = ((a.0.max(b.0) + reach).ceil().max(0.0) as usize).min(wu);
            let y1 = ((a.1.max(b.1) + reach).ceil().max(0.0) as usize).min(hu);
            if x0 >= x1 || y0 >= y1 {
                continue;
            }
            bx0 = bx0.min(x0);
            by0 = by0.min(y0);
            bx1 = bx1.max(x1);
            by1 = by1.max(y1);
            let (dx, dy) = (b.0 - a.0, b.1 - a.1);
            let len2 = (dx * dx + dy * dy).max(1e-6);
            for y in y0..y1 {
                let py = y as f32 + 0.5 - a.1;
                let row = &mut dist[y * wu + x0..y * wu + x1];
                for (j, cell) in row.iter_mut().enumerate() {
                    let pxl = (x0 + j) as f32 + 0.5 - a.0;
                    let t = ((pxl * dx + py * dy) / len2).clamp(0.0, 1.0);
                    let (ex, ey) = (pxl - t * dx, py - t * dy);
                    let d2 = ex * ex + ey * ey;
                    if d2 < *cell {
                        *cell = d2;
                    }
                }
            }
        }
        if bx0 >= bx1 || by0 >= by1 {
            continue;
        }
        let reach2 = reach * reach;
        for y in by0..by1 {
            for x in bx0..bx1 {
                let i = y * wu + x;
                let d2 = std::mem::replace(&mut dist[i], f32::INFINITY);
                if d2 >= reach2 {
                    continue;
                }
                let src = lut[((d2.sqrt() * LUT_STEPS) as usize).min(lut.len() - 1)];
                let dst = &mut acc[i * 4..i * 4 + 4];
                let inv = 1.0 - src[3];
                for ch in 0..4 {
                    dst[ch] = src[ch] + dst[ch] * inv;
                }
            }
        }
    }
    let mut out = vec![0u8; wu * hu * 4];
    let q = |v: f32| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
    for (o, a) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(acc.as_chunks::<4>().0)
    {
        // GPUI sprites are straight-alpha BGRA (it blends with SRC_ALPHA,
        // INV_SRC_ALPHA), so un-premultiply the composite.
        let inv = if a[3] > 1e-6 { 1.0 / a[3] } else { 0.0 };
        *o = [q(a[2] * inv), q(a[1] * inv), q(a[0] * inv), q(a[3])];
    }
    out
}

/// Geometry and static image for one stage placement, built once and
/// reused by every pulse frame until the stage bounds or scale change.
struct StaticTraces {
    key: (Bounds<Pixels>, f32),
    /// Half traces in window coordinates, outer end first:
    /// (index into [`TRACES`], top half, points).
    halves: Vec<(usize, bool, Vec<Point<Pixels>>)>,
    core: f32,
    image: Option<Arc<RenderImage>>,
}

#[derive(Default)]
struct TraceCache {
    current: Option<Rc<StaticTraces>>,
    /// Replaced images, dropped from the sprite atlas at the next paint.
    stale: Vec<Arc<RenderImage>>,
}

thread_local! {
    static CACHE: RefCell<TraceCache> = RefCell::default();
}

fn build_static(bounds: Bounds<Pixels>, scale: f32) -> StaticTraces {
    let w = f32::from(bounds.size.width);
    let h = f32::from(bounds.size.height);
    let core = core_width(w, h);
    let mut halves = Vec::with_capacity(TRACES.len() * 2);
    for (i, spec) in TRACES.iter().enumerate() {
        for top in [true, false] {
            halves.push((i, top, trace_points(spec, bounds, top)));
        }
    }
    let (dw, dh) = ((w * scale).round() as u32, (h * scale).round() as u32);
    let image = (dw > 0 && dh > 0).then(|| {
        let ox = f32::from(bounds.origin.x);
        let oy = f32::from(bounds.origin.y);
        let device: Vec<DeviceTrace> = halves
            .iter()
            .map(|(i, _, pts)| DeviceTrace {
                color: TRACES[*i].color,
                pts: pts
                    .iter()
                    .map(|p| ((f32::from(p.x) - ox) * scale, (f32::from(p.y) - oy) * scale))
                    .collect(),
            })
            .collect();
        let bytes = rasterize_traces(&device, dw, dh, core * scale);
        let rgba = RgbaImage::from_raw(dw, dh, bytes).expect("buffer matches size");
        let mut frames: SmallVec<[Frame; 1]> = SmallVec::with_capacity(1);
        frames.push(Frame::new(rgba));
        Arc::new(RenderImage::new(frames))
    });
    StaticTraces {
        key: (bounds, scale),
        halves,
        core,
        image,
    }
}

/// The cached static traces for `bounds` (rebuilt only when it changes).
fn static_traces(bounds: Bounds<Pixels>, scale: f32) -> Rc<StaticTraces> {
    CACHE.with_borrow_mut(|c| {
        if let Some(cur) = &c.current
            && cur.key == (bounds, scale)
        {
            return cur.clone();
        }
        let built = Rc::new(build_static(bounds, scale));
        if let Some(old) = c.current.replace(built.clone())
            && let Some(img) = &old.image
        {
            c.stale.push(img.clone());
        }
        built
    })
}

/// Paint the 12 half traces (one cached image) and, unless
/// `reduced_motion`, the travelling light pulses. `phase` is in `[0, 1)`.
fn paint_traces(bounds: Bounds<Pixels>, phase: f32, reduced_motion: bool, window: &mut Window) {
    for old in CACHE.with_borrow_mut(|c| std::mem::take(&mut c.stale)) {
        let _ = window.drop_image(old);
    }
    let scale = window.scale_factor();
    let st = static_traces(bounds, scale);
    if let Some(img) = &st.image {
        let sz = img.size(0);
        let b = Bounds::new(
            bounds.origin,
            size(
                px(sz.width.0 as f32 / scale),
                px(sz.height.0 as f32 / scale),
            ),
        );
        let _ = window.paint_image(b, Default::default(), img.clone(), 0, false);
    }
    if reduced_motion {
        return;
    }
    let core = st.core;
    for (i, top, pts) in &st.halves {
        let spec = &TRACES[*i];
        // Comet pulse: a tail of graded segments ending in a hot head,
        // travelling from the stage edge into the medallion. The top and
        // bottom halves are offset by half a period.
        let offset = if *top { 0.0 } else { 0.5 };
        let head = (phase + spec.phase_offset + offset).fract() * 1.25 - 0.05;
        // Fade in from the edge and out before the medallion halo.
        let fade = smoothstep(-0.05, 0.1, head) * (1.0 - smoothstep(0.72, 0.88, head));
        if fade <= 0.0 {
            continue;
        }
        // Many short graded segments no wider than the tube's inner glow,
        // so square stroke caps never read as blocks.
        const TAIL: f32 = 0.18;
        const SEGS: usize = 14;
        for i in 0..SEGS {
            let t1 = head - TAIL * i as f32 / SEGS as f32;
            let t0 = head - TAIL * (i + 1) as f32 / SEGS as f32;
            let k = 1.0 - i as f32 / SEGS as f32;
            let strength = k * k * fade;
            if let Some(seg) = slice(pts, t0, t1) {
                stroke(seg, core * 1.9, hex(spec.color, 0.22 * strength), window);
                stroke(
                    seg,
                    core * 1.1,
                    hot(spec.color, 0.3 + 0.5 * k, 0.8 * strength),
                    window,
                );
            }
        }
    }
}

fn smoothstep(e0: f32, e1: f32, x: f32) -> f32 {
    let t = ((x - e0) / (e1 - e0)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Sample-index slice covering arc-length fraction `[t0, t1]`.
fn slice(pts: &[Point<Pixels>], t0: f32, t1: f32) -> Option<&[Point<Pixels>]> {
    let n = pts.len() - 1;
    let a = (t0.clamp(0.0, 1.0) * n as f32).floor() as usize;
    let b = ((t1.clamp(0.0, 1.0) * n as f32).ceil() as usize).min(n);
    (b > a).then(|| &pts[a..=b])
}

/// Full-stage canvas painting the traces and pulses.
pub fn traces_layer(phase: f32, reduced_motion: bool) -> AnyElement {
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, (), window: &mut Window, _| {
            paint_traces(bounds, phase, reduced_motion, window);
        },
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
    .into_any_element()
}

/// Dark medallion with the neutral Burrow emblem. A wide black shadow forms
/// the halo that swallows the trace ends, as in the reference.
pub fn medallion(diameter: f32) -> AnyElement {
    let ring = (diameter * 0.035).max(2.0);
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(diameter))
        .rounded(px(9999.0))
        .bg(hex(MEDALLION_FILL, 1.0))
        .border(px(ring))
        .border_color(hex(MEDALLION_RING, 1.0))
        .shadow(vec![
            BoxShadow {
                color: hex(0x000000, 0.95),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(diameter * 0.35),
                spread_radius: px(diameter * 0.12),
            },
            BoxShadow {
                color: hex(0x000000, 0.6),
                offset: point(px(0.0), px(diameter * 0.04)),
                blur_radius: px(diameter * 0.12),
                spread_radius: px(0.0),
            },
        ])
        .child(
            svg()
                .path(BURROW_EMBLEM)
                .size(px(diameter * 0.42))
                .text_color(hex(MEDALLION_EMBLEM, 1.0)),
        )
        .into_any_element()
}

/// Traces + medallion for a stage of the given size (laid out by the caller).
pub fn stage_element(bounds: Bounds<Pixels>, phase: f32, reduced_motion: bool) -> AnyElement {
    let d = medallion_diameter(f32::from(bounds.size.width), f32::from(bounds.size.height));
    div()
        .relative()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .child(traces_layer(phase, reduced_motion))
        .child(medallion(d))
        .into_any_element()
}

/// The onboarding visual stage (traces + medallion) filling its parent.
///
/// `live`: only reserve the area and record it for the shell's animation
/// overlay, which paints traces with moving pulses every display frame
/// without re-rendering the onboarding view. Otherwise (reduced motion, modal
/// open) paint a static frame inline.
pub fn stage(
    metal: &crate::metal_player::MetalContext,
    palette: &ThemePalette,
    live: bool,
) -> AnyElement {
    if live {
        let registry = metal.registry.clone();
        let palette = *palette;
        canvas(
            move |bounds, window, _| {
                registry
                    .borrow_mut()
                    .set_stage(crate::metal_player::StagePlacement {
                        bounds,
                        mask: window.content_mask(),
                        palette,
                    });
            },
            |_, (), _, _| {},
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .into_any_element()
    } else {
        canvas(
            |bounds, window, cx| {
                let mut el = stage_element(bounds, 0.3, true);
                el.prepaint_as_root(
                    bounds.origin,
                    size(
                        AvailableSpace::Definite(bounds.size.width),
                        AvailableSpace::Definite(bounds.size.height),
                    ),
                    window,
                    cx,
                );
                el
            },
            |_, mut el, window, cx| el.paint(window, cx),
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traces_end_at_medallion_centre_line() {
        for spec in &TRACES {
            let last = spec.pts[3];
            assert!((last.1 - REF_CY).abs() < 0.5);
            // Inner bundle stays inside the medallion's footprint.
            assert!((last.0 - REF_CX).abs() < REF_MEDALLION * 0.5);
        }
    }

    #[test]
    fn resample_is_uniform_and_hits_endpoints() {
        let dense = filleted(&YELLOW, REF_FILLET);
        let r = resample(&dense, 64);
        assert_eq!(r.len(), 65);
        assert_eq!(r[0], YELLOW[0]);
        let end = r[64];
        assert!((end.0 - YELLOW[3].0).abs() < 0.01 && (end.1 - YELLOW[3].1).abs() < 0.01);
        let d = |a: (f32, f32), b: (f32, f32)| ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt();
        let first = d(r[0], r[1]);
        for w in r.windows(2) {
            assert!((d(w[0], w[1]) - first).abs() < first * 0.05);
        }
    }

    #[test]
    fn traces_are_mirror_symmetric() {
        for i in 0..3 {
            let (l, r) = (TRACES[i].pts, TRACES[5 - i].pts);
            for k in 0..4 {
                assert!((l[k].0 + r[k].0 - REF_W).abs() < 0.01);
                assert!((l[k].1 - r[k].1).abs() < 0.01);
            }
        }
    }

    #[test]
    fn static_traces_rasterise_once_with_visible_glow() {
        // A 1.5x stage like the 1440x960 window's left column.
        let bounds = Bounds::new(point(px(0.0), px(0.0)), size(px(480.0), px(640.0)));
        let mut best = f64::INFINITY;
        let mut st = None;
        for _ in 0..3 {
            let t0 = std::time::Instant::now();
            st = Some(build_static(bounds, 1.5));
            best = best.min(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let st = st.expect("built");
        eprintln!("onboarding static traces 720x960 device px: {best:.1} ms (once per stage size)");
        assert_eq!(st.halves.len(), 12);
        let img = st.image.expect("image");
        let sz = img.size(0);
        assert_eq!((sz.width.0, sz.height.0), (720, 960));
        let bytes = img.as_bytes(0).expect("bytes");
        let lit = bytes.as_chunks::<4>().0.iter().filter(|p| p[3] > 0).count();
        // Traces plus glow cover a visible fraction, but not the whole stage.
        assert!(lit > 720 * 960 / 50 && lit < 720 * 960 / 2, "lit {lit}");
    }
}
