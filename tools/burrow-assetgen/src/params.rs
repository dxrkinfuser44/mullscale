//! Shader parameters (reference-effect units and defaults), the
//! named presets and the loop animation.

use std::f32::consts::TAU;

use anyhow::{Result, bail};

/// Main-pass parameters, in the same units as the reference effect, plus the
/// Burrow extensions (all neutral in [`MetalParams::DEFAULT`]).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct MetalParams {
    /// "Depth", %.
    pub(crate) height_intensity: f32,
    /// %. Height-space grain (dithers the gradient stops), monochrome.
    pub(crate) roughness: f32,
    /// "RGB split", % (/1000 UV shift, used for R and B).
    pub(crate) chroma_sep: f32,
    /// "Scale", %.
    pub(crate) noise_scale: f32,
    /// Y stretch, %.
    pub(crate) stretch: f32,
    /// Degrees.
    pub(crate) noise_angle: f32,
    pub(crate) gradient_repeats: f32,
    /// %.
    pub(crate) gradient_offset: f32,
    /// %, x 8 noise cells along X.
    pub(crate) phase: f32,
    /// %, x 8 noise cells along Z.
    pub(crate) evolution: f32,
    pub(crate) alpha_thresh: f32,
    pub(crate) alpha_soft: f32,
    pub(crate) aa_samples: f32,
    pub(crate) aa_spread: f32,
    /// Burrow: width (gradient t) over which hard stops blend; 0 = hard.
    pub(crate) stop_soft: f32,
    /// Burrow: strength of the RGB split term, 0..1 (1 = reference).
    pub(crate) fringe: f32,
    /// Burrow: grain noise cells per logical px.
    pub(crate) grain_freq: f32,
    /// Burrow: additive monochrome luminance grain after the ramp, 0..1.
    pub(crate) grain_lum: f32,
    /// Burrow: rim shading strength from the inflated-mask normal, 0..1.
    pub(crate) shade: f32,
    /// Burrow: rim shading falloff exponent (higher = thinner dark rim).
    pub(crate) shade_pow: f32,
    /// Burrow: output tone range; colour = mix(tone_lo, tone_hi, ramp).
    pub(crate) tone_lo: f32,
    pub(crate) tone_hi: f32,
    /// Burrow: effect canvas = shape bbox + this many logical px.
    pub(crate) canvas_pad: f32,
    /// Per render: edge-mask Gaussian sigma in render-target px.
    pub(crate) mask_sigma_px: f32,
    /// Per object: canvas size in logical px.
    pub(crate) logical: [f32; 2],
    /// Per object: shape bounding box in canvas uv (min x, min y, max x, max y).
    pub(crate) bbox: [f32; 4],
}

impl Default for MetalParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Number of f32 slots in the `MainParams` uniform (padded to 16 bytes).
pub(crate) const MAIN_PARAM_FLOATS: usize = 32;

impl MetalParams {
    /// Reference-effect defaults (Burrow extensions neutral).
    pub(crate) const DEFAULT: Self = Self {
        height_intensity: 100.0,
        roughness: 0.0,
        chroma_sep: 10.0,
        noise_scale: 50.0,
        stretch: 200.0,
        noise_angle: 30.0,
        gradient_repeats: 2.0,
        gradient_offset: 0.0,
        phase: 0.0,
        evolution: 0.0,
        alpha_thresh: 0.5,
        alpha_soft: 0.05,
        aa_samples: 4.0,
        aa_spread: 1.0,
        stop_soft: 0.0,
        fringe: 1.0,
        grain_freq: 1.0,
        grain_lum: 0.0,
        shade: 0.0,
        shade_pow: 2.0,
        tone_lo: 0.0,
        tone_hi: 1.0,
        canvas_pad: 8.0,
        mask_sigma_px: 7.5,
        logical: [192.0, 192.0],
        bbox: [0.0, 0.0, 1.0, 1.0],
    };

    /// std140-compatible uniform bytes: scalar f32s in declaration order,
    /// matching `MainParams` in the WGSL.
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        let mut v = vec![
            self.height_intensity,
            self.roughness,
            self.chroma_sep,
            self.noise_scale,
            self.stretch,
            self.noise_angle,
            self.gradient_repeats,
            self.gradient_offset,
            self.phase,
            self.evolution,
            self.alpha_thresh,
            self.alpha_soft,
            self.aa_samples,
            self.aa_spread,
            self.stop_soft,
            self.fringe,
            self.grain_freq,
            self.grain_lum,
            self.shade,
            self.shade_pow,
            self.tone_lo,
            self.tone_hi,
            self.canvas_pad,
            self.mask_sigma_px,
            self.logical[0],
            self.logical[1],
            self.bbox[0],
            self.bbox[1],
            self.bbox[2],
            self.bbox[3],
        ];
        v.resize(MAIN_PARAM_FLOATS, 0.0);
        v.iter().flat_map(|f| f.to_le_bytes()).collect()
    }

    /// Sets one tunable parameter by its snake_case name (`--set k=v`).
    pub(crate) fn set(&mut self, key: &str, value: f32) -> Result<()> {
        let slot = match key {
            "height_intensity" => &mut self.height_intensity,
            "roughness" => &mut self.roughness,
            "chroma_sep" => &mut self.chroma_sep,
            "noise_scale" => &mut self.noise_scale,
            "stretch" => &mut self.stretch,
            "noise_angle" => &mut self.noise_angle,
            "gradient_repeats" => &mut self.gradient_repeats,
            "gradient_offset" => &mut self.gradient_offset,
            "phase" => &mut self.phase,
            "aa_samples" => &mut self.aa_samples,
            "aa_spread" => &mut self.aa_spread,
            "stop_soft" => &mut self.stop_soft,
            "fringe" => &mut self.fringe,
            "grain_freq" => &mut self.grain_freq,
            "grain_lum" => &mut self.grain_lum,
            "shade" => &mut self.shade,
            "shade_pow" => &mut self.shade_pow,
            "tone_lo" => &mut self.tone_lo,
            "tone_hi" => &mut self.tone_hi,
            "canvas_pad" => &mut self.canvas_pad,
            _ => bail!("unknown parameter {key:?}"),
        };
        *slot = value;
        Ok(())
    }
}

/// A named look: full shader parameters plus how it is rasterised.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Preset {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    /// Main-pass parameters at loop start (per-object fields are filled in
    /// at render time).
    pub(crate) params: MetalParams,
    /// "Rounding": Gaussian sigma of the edge mask, logical px.
    pub(crate) blur_strength: f32,
    /// Frames per loop.
    pub(crate) frames: u32,
    /// Playback rate; loop length = frames / fps.
    pub(crate) fps: u32,
    /// Output pixels per logical pixel.
    pub(crate) scale: f32,
    /// Render at `scale * supersample` and box-downsample (edge AA, grain).
    pub(crate) supersample: u32,
    /// Output RGB quantisation step (1 = none); keeps PNGs in budget.
    pub(crate) quant: u8,
}

/// Looks fitted against a local, untracked reference image with
/// `burrow-assetgen compare` (see docs/design/ui/metal-pipeline.md).
pub(crate) const PRESETS: [Preset; 2] = [
    Preset {
        name: "glossy",
        description: "Polished chrome: crisp but anti-aliased gradient bands, darker rim, faint RGB fringe, fine monochrome grain",
        params: MetalParams {
            noise_scale: 70.0,
            roughness: 0.0,
            gradient_repeats: 3.0,
            gradient_offset: -15.0,
            stop_soft: 0.03,
            fringe: 0.08,
            grain_freq: 0.5,
            grain_lum: 0.03,
            shade: 0.45,
            shade_pow: 2.5,
            tone_lo: 0.04,
            tone_hi: 1.0,
            ..MetalParams::DEFAULT
        },
        blur_strength: 7.5,
        frames: 48,
        fps: 8,
        scale: 2.0,
        supersample: 2,
        quant: 16,
    },
    Preset {
        name: "satin",
        description: "Soft inflated brushed chrome: smooth white-to-grey bands, darker rim, fine monochrome grain",
        params: MetalParams {
            noise_scale: 150.0,
            roughness: 60.0,
            stop_soft: 0.2,
            fringe: 0.03,
            grain_lum: 0.03,
            shade: 0.5,
            shade_pow: 2.0,
            tone_lo: 0.1,
            tone_hi: 0.97,
            ..MetalParams::DEFAULT
        },
        blur_strength: 7.5,
        frames: 24,
        fps: 4,
        scale: 1.0,
        supersample: 4,
        quant: 8,
    },
];

/// How the loop moves through the shader's parameter space.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Animation {
    /// Evolution at t = 0, %.
    pub(crate) evolution_start: f32,
    /// Evolution travelled over one loop, %. Must be a multiple of 100 for a
    /// seamless loop (z noise tiles every 8 cells = 100 %).
    pub(crate) evolution_span: f32,
    /// Phase oscillation amplitude, % (phase = start + amp * sin(2πt)).
    pub(crate) phase_amplitude: f32,
}

impl Animation {
    /// Parameters for loop position `t` in [0, 1).
    pub(crate) fn at(&self, base: MetalParams, t: f32) -> MetalParams {
        MetalParams {
            evolution: self.evolution_start + self.evolution_span * t,
            phase: base.phase + self.phase_amplitude * (TAU * t).sin(),
            ..base
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::fbm3;

    #[test]
    fn uniform_layout_is_128_bytes() {
        assert_eq!(MetalParams::default().to_bytes().len(), 128);
    }

    #[test]
    fn set_rejects_unknown_keys() {
        let mut p = MetalParams::default();
        p.set("fringe", 0.25).expect("known key");
        assert!((p.fringe - 0.25).abs() < f32::EPSILON);
        assert!(p.set("nope", 1.0).is_err());
    }

    #[test]
    fn presets_keep_the_ui_contract() {
        let names: Vec<_> = PRESETS.iter().map(|p| p.name).collect();
        assert_eq!(names, ["glossy", "satin"]);
        let g = PRESETS[0];
        assert_eq!((g.frames, g.fps), (48, 8));
        assert!((g.scale - 2.0).abs() < f32::EPSILON);
        for p in PRESETS {
            // 6 s loops for both presets.
            assert_eq!(p.frames, p.fps * 6, "{}", p.name);
            assert!(p.supersample >= 1);
        }
    }

    #[test]
    fn glossy_breaks_the_flat_white_plateaus() {
        let g = PRESETS[0];
        // The chrome gradient ramp spends a large fraction of [0, 1] at pure
        // #FFFFFF, so without grain perturbation some mid-loop frames land in
        // the white plateaus and read as a soft white blob. The glossy preset
        // must therefore add luminance grain after the ramp.
        assert!(
            g.params.grain_lum > 0.0,
            "glossy must add luminance grain to break the white plateaus"
        );
    }

    #[test]
    fn loop_end_matches_loop_start_in_noise_space() {
        let anim = Animation {
            evolution_start: 0.0,
            evolution_span: 100.0,
            phase_amplitude: 6.0,
        };
        let base = MetalParams::default();
        let p0 = anim.at(base, 0.0);
        let p1 = anim.at(base, 1.0);
        // Noise-space coordinates as computed in fs_main.
        let coord = |p: MetalParams, x: f32, y: f32| {
            [
                x / 0.5 + p.phase / 100.0 * 8.0,
                y / 0.5 / 2.0,
                0.37 + p.evolution / 100.0 * 8.0,
            ]
        };
        for k in 0..50 {
            let (x, y) = (k as f32 * 0.02, 1.0 - k as f32 * 0.02);
            let a = fbm3(coord(p0, x, y));
            let b = fbm3(coord(p1, x, y));
            assert!((a - b).abs() < 2e-4, "{a} vs {b}");
        }
    }
}
