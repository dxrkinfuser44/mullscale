//! The four metal objects and their alpha-mask rasterisation.
//!
//! Source vectors come from `docs/design/ui/reference/metal-shapes/` (deduped:
//! shape-1/5 = star, shape-3/4 = torus, shape-2/6 = scalloped seal; copies
//! live in `tools/burrow-assetgen/shapes/`). The pill has no exported vector,
//! so it is generated as a fully rounded rectangle.

use anyhow::{Context, Result, anyhow};
use resvg::{tiny_skia, usvg};

/// One object to render.
#[derive(Debug, Clone)]
pub(crate) struct Shape {
    pub(crate) name: &'static str,
    /// Logical (1x) display size of the output canvas.
    pub(crate) logical_w: u32,
    pub(crate) logical_h: u32,
    svg: SvgSource,
}

#[derive(Debug, Clone)]
enum SvgSource {
    Static(&'static str),
    Pill,
}

/// Padding (logical px) between the canvas edge and the shape's bounding box.
/// Leaves room for the blurred edge mask's soft rim.
pub(crate) const PADDING_LOGICAL: f32 = 8.0;

pub(crate) fn all() -> Vec<Shape> {
    vec![
        Shape {
            name: "star",
            logical_w: 192,
            logical_h: 192,
            svg: SvgSource::Static(include_str!("../shapes/star.svg")),
        },
        Shape {
            name: "torus",
            logical_w: 192,
            logical_h: 192,
            svg: SvgSource::Static(include_str!("../shapes/torus.svg")),
        },
        Shape {
            name: "pill",
            logical_w: 430,
            logical_h: 192,
            svg: SvgSource::Pill,
        },
        Shape {
            name: "seal",
            logical_w: 192,
            logical_h: 192,
            svg: SvgSource::Static(include_str!("../shapes/seal.svg")),
        },
    ]
}

/// A rasterised shape.
#[derive(Debug, Clone)]
pub(crate) struct Mask {
    pub(crate) width: u32,
    pub(crate) height: u32,
    /// Coverage, row-major, 0..=255.
    pub(crate) alpha: Vec<u8>,
    /// Shape bounding box in canvas uv: min x, min y, max x, max y.
    pub(crate) bbox: [f32; 4],
}

impl Shape {
    fn svg_text(&self) -> String {
        match &self.svg {
            SvgSource::Static(s) => (*s).to_owned(),
            SvgSource::Pill => {
                // Same canvas aspect as the output minus padding, r = h/2.
                let w = self.logical_w as f32 - 2.0 * PADDING_LOGICAL;
                let h = self.logical_h as f32 - 2.0 * PADDING_LOGICAL;
                format!(
                    r##"<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg"><rect x="0" y="0" width="{w}" height="{h}" rx="{r}" ry="{r}" fill="#D9D9D9"/></svg>"##,
                    r = h / 2.0
                )
            }
        }
    }

    /// Rasterise the shape's coverage into a `w x h` alpha mask (0..=255),
    /// fitted (aspect preserved) and centred inside the padded canvas.
    pub(crate) fn alpha_mask(&self, scale: f32) -> Result<Mask> {
        let w = (self.logical_w as f32 * scale).round() as u32;
        let h = (self.logical_h as f32 * scale).round() as u32;
        let tree = usvg::Tree::from_str(&self.svg_text(), &usvg::Options::default())
            .with_context(|| format!("parsing SVG for {}", self.name))?;
        let size = tree.size();
        let pad = PADDING_LOGICAL * scale;
        let avail_w = w as f32 - 2.0 * pad;
        let avail_h = h as f32 - 2.0 * pad;
        let k = (avail_w / size.width()).min(avail_h / size.height());
        let tx = (w as f32 - size.width() * k) / 2.0;
        let ty = (h as f32 - size.height() * k) / 2.0;
        let mut pixmap =
            tiny_skia::Pixmap::new(w, h).ok_or_else(|| anyhow!("bad canvas size {w}x{h}"))?;
        let transform = tiny_skia::Transform::from_row(k, 0.0, 0.0, k, tx, ty);
        resvg::render(&tree, transform, &mut pixmap.as_mut());
        let alpha = pixmap.pixels().iter().map(|p| p.alpha()).collect();
        let (fw, fh) = (w as f32, h as f32);
        Ok(Mask {
            width: w,
            height: h,
            alpha,
            bbox: [
                tx / fw,
                ty / fh,
                (tx + size.width() * k) / fw,
                (ty + size.height() * k) / fh,
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_have_expected_size_and_coverage() {
        for shape in all() {
            let m = shape.alpha_mask(1.0).expect("raster");
            let (w, h, a) = (m.width, m.height, m.alpha);
            assert!(m.bbox[0] > 0.0 && m.bbox[2] < 1.0 && m.bbox[0] < m.bbox[2]);
            assert_eq!((w, h), (shape.logical_w, shape.logical_h));
            assert_eq!(a.len(), (w * h) as usize);
            // Border rows are empty (padding), centre is covered except the
            // torus hole.
            assert!(a[..w as usize].iter().all(|&v| v == 0), "{}", shape.name);
            let centre = a[(h / 2 * w + w / 2) as usize];
            if shape.name == "torus" {
                assert_eq!(centre, 0);
            } else {
                assert_eq!(centre, 255, "{}", shape.name);
            }
        }
    }
}
