//! CPU reference implementations of the shader's pure functions.
//!
//! These mirror `chromatic_metal.wgsl` line by line (same f32 arithmetic) so
//! the noise tiling, gradient ramp and AA blend can be unit-tested without a
//! GPU. They are not used for rendering.

/// WGSL `fract`: `x - floor(x)`.
pub(crate) fn fract(x: f32) -> f32 {
    x - x.floor()
}

fn mix(a: f32, b: f32, t: f32) -> f32 {
    a * (1.0 - t) + b * t
}

/// `hash3` from the reference shader.
pub(crate) fn hash3(p: [f32; 3]) -> f32 {
    let mut q = [
        fract(p[0] * 0.1031),
        fract(p[1] * 0.1030),
        fract(p[2] * 0.0973),
    ];
    // q += dot(q, q.yxz + 33.33)
    let d = q[0] * (q[1] + 33.33) + q[1] * (q[0] + 33.33) + q[2] * (q[2] + 33.33);
    q = [q[0] + d, q[1] + d, q[2] + d];
    fract((q[0] + q[1]) * q[2])
}

fn wrap(v: f32, period: f32) -> f32 {
    v - (v / period).floor() * period
}

/// `smoothNoise3T`: value noise tiled in x and z with `tile_period`.
pub(crate) fn smooth_noise3t(p: [f32; 3], tile_period: f32) -> f32 {
    let i = [p[0].floor(), p[1].floor(), p[2].floor()];
    let f = [fract(p[0]), fract(p[1]), fract(p[2])];
    let s = f.map(|f| f * f * (3.0 - 2.0 * f));
    let wx0 = wrap(i[0], tile_period);
    let x1w = wrap(i[0] + 1.0, tile_period);
    let wz0 = wrap(i[2], tile_period);
    let z1w = wrap(i[2] + 1.0, tile_period);
    let (y0, y1) = (i[1], i[1] + 1.0);
    let v000 = hash3([wx0, y0, wz0]);
    let v100 = hash3([x1w, y0, wz0]);
    let v010 = hash3([wx0, y1, wz0]);
    let v110 = hash3([x1w, y1, wz0]);
    let v001 = hash3([wx0, y0, z1w]);
    let v101 = hash3([x1w, y0, z1w]);
    let v011 = hash3([wx0, y1, z1w]);
    let v111 = hash3([x1w, y1, z1w]);
    mix(
        mix(mix(v000, v100, s[0]), mix(v010, v110, s[0]), s[1]),
        mix(mix(v001, v101, s[0]), mix(v011, v111, s[0]), s[1]),
        s[2],
    )
}

/// `fbm3` with one octave.
pub(crate) fn fbm3(p: [f32; 3]) -> f32 {
    smooth_noise3t(p, 8.0)
}

/// Chrome gradient stops `(position, rgb)`; equal positions are hard stops.
pub(crate) const CHROME_STOPS: [(f32, [f32; 3]); 7] = [
    (0.18, [1.0, 1.0, 1.0]),
    (0.43, [0.278, 0.302, 0.329]),
    (0.43, [1.0, 1.0, 1.0]),
    (0.55, [1.0, 1.0, 1.0]),
    (0.55, [0.247, 0.247, 0.251]),
    (0.70, [0.247, 0.247, 0.251]),
    (0.70, [1.0, 1.0, 1.0]),
];

/// `ramp(t)` from the shader.
pub(crate) fn ramp(t: f32) -> [f32; 3] {
    let mut c = CHROME_STOPS[0].1;
    for i in 1..CHROME_STOPS.len() {
        let (p0, _) = CHROME_STOPS[i - 1];
        let (p1, col) = CHROME_STOPS[i];
        let span = p1 - p0;
        let f = if span > 0.0 {
            ((t - p0) / span).clamp(0.0, 1.0)
        } else if t >= p1 {
            1.0
        } else {
            0.0
        };
        c = [
            mix(c[0], col[0], f),
            mix(c[1], col[1], f),
            mix(c[2], col[2], f),
        ];
    }
    c
}

/// `aaGradientLookupFw`: wrapped lookup that blends across the wrap seam
/// within 1.5 footprints.
pub(crate) fn aa_gradient_lookup(raw_h: f32, offset: f32, fw: f32) -> [f32; 3] {
    let t_shifted = raw_h + offset;
    let t_wrapped = fract(t_shifted);
    let fw = fw.max(1e-5);
    let dist = t_wrapped.min(1.0 - t_wrapped);
    let blend = (dist / (fw * 1.5)).clamp(0.0, 1.0);
    let t_other = if t_wrapped > 0.5 {
        t_wrapped - 1.0
    } else {
        t_wrapped + 1.0
    };
    let a = ramp(t_other.clamp(0.0, 1.0));
    let b = ramp(t_wrapped);
    [
        mix(a[0], b[0], blend),
        mix(a[1], b[1], blend),
        mix(a[2], b[2], blend),
    ]
}

/// Normalised 1-D Gaussian kernel used by the blur passes (`radius` taps each
/// side, `radius = min(ceil(3 sigma), cap)`).
pub(crate) fn gaussian_kernel(sigma: f32, radius: i32) -> Vec<f32> {
    let s = sigma.max(1e-4);
    let w: Vec<f32> = (-radius..=radius)
        .map(|i| {
            let fi = i as f32;
            (-(fi * fi) / (2.0 * s * s)).exp()
        })
        .collect();
    let sum: f32 = w.iter().sum();
    w.into_iter().map(|v| v / sum).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHITE: [f32; 3] = [1.0, 1.0, 1.0];
    const DARK_A: [f32; 3] = [0.278, 0.302, 0.329];
    const DARK_B: [f32; 3] = [0.247, 0.247, 0.251];

    fn close(a: [f32; 3], b: [f32; 3], eps: f32) -> bool {
        a.iter().zip(b.iter()).all(|(x, y)| (x - y).abs() <= eps)
    }

    #[test]
    fn ramp_is_white_before_first_stop_and_after_last() {
        assert!(close(ramp(0.0), WHITE, 1e-6));
        assert!(close(ramp(0.17), WHITE, 1e-6));
        assert!(close(ramp(0.71), WHITE, 1e-6));
        assert!(close(ramp(1.0), WHITE, 1e-6));
    }

    #[test]
    fn ramp_interpolates_the_soft_segment() {
        // Midway between 0.18 (white) and 0.43 (dark A).
        let mid = ramp(0.305);
        for ch in 0..3 {
            let expect = 0.5 * (WHITE[ch] + DARK_A[ch]);
            assert!((mid[ch] - expect).abs() < 1e-4, "ch {ch}: {mid:?}");
        }
        // Just below the hard stop we are (almost) at dark A.
        assert!(close(ramp(0.4299), DARK_A, 1e-3));
    }

    #[test]
    fn ramp_hard_stops_jump() {
        // 0.43: dark A -> white.
        assert!(close(ramp(0.43), WHITE, 1e-6));
        assert!(close(ramp(0.50), WHITE, 1e-6));
        // 0.55: white -> dark B, flat until 0.70.
        assert!(close(ramp(0.5499), WHITE, 1e-6));
        assert!(close(ramp(0.55), DARK_B, 1e-6));
        assert!(close(ramp(0.62), DARK_B, 1e-6));
        assert!(close(ramp(0.6999), DARK_B, 1e-6));
        // 0.70: dark B -> white.
        assert!(close(ramp(0.70), WHITE, 1e-6));
    }

    #[test]
    fn aa_lookup_blends_only_near_wrap_seam() {
        // Far from the seam the lookup equals the ramp.
        assert!(close(aa_gradient_lookup(0.62, 0.0, 0.001), DARK_B, 1e-6));
        assert!(close(aa_gradient_lookup(1.62, 0.0, 0.001), DARK_B, 1e-6));
        // Offset shifts the lookup.
        assert!(close(aa_gradient_lookup(0.52, 0.1, 0.001), DARK_B, 1e-6));
        // Exactly on the seam, blend == 0 → other side (clamped to 1.0 → white).
        assert!(close(aa_gradient_lookup(1.0, 0.0, 0.01), WHITE, 1e-6));
    }

    #[test]
    fn hash_is_in_unit_interval_and_deterministic() {
        for x in 0..8 {
            for y in -4..4 {
                for z in 0..8 {
                    let p = [x as f32, y as f32, z as f32];
                    let h = hash3(p);
                    assert!((0.0..1.0).contains(&h), "{p:?} -> {h}");
                    assert_eq!(h.to_bits(), hash3(p).to_bits());
                }
            }
        }
    }

    #[test]
    fn noise_interpolates_lattice_values() {
        // At integer lattice points the noise equals the hash of the
        // (wrapped) corner.
        let v = smooth_noise3t([3.0, 1.0, 5.0], 8.0);
        assert!((v - hash3([3.0, 1.0, 5.0])).abs() < 1e-6);
        let v = smooth_noise3t([9.0, 1.0, 13.0], 8.0);
        assert!((v - hash3([1.0, 1.0, 5.0])).abs() < 1e-6);
        // Range.
        for k in 0..500 {
            let t = k as f32 * 0.173;
            let n = fbm3([t, t * 0.7 - 2.0, t * 1.3]);
            assert!((0.0..=1.0).contains(&n));
        }
    }

    #[test]
    fn noise_tiles_in_x_and_z_with_period_8() {
        // This is what makes evolution 0→100 % (z += 8) and phase
        // 0→100 % (x += 8) loop seamlessly.
        for k in 0..200 {
            let x = k as f32 * 0.0731 - 3.0;
            let y = k as f32 * 0.0419 - 1.0;
            let z = 0.37 + k as f32 * 0.0313;
            let a = fbm3([x, y, z]);
            let bz = fbm3([x, y, z + 8.0]);
            let bx = fbm3([x + 8.0, y, z]);
            assert!((a - bz).abs() < 2e-4, "z wrap at {x},{y},{z}: {a} vs {bz}");
            assert!((a - bx).abs() < 2e-4, "x wrap at {x},{y},{z}: {a} vs {bx}");
        }
    }

    #[test]
    fn noise_is_continuous() {
        let mut prev = fbm3([0.0, 0.3, 0.37]);
        for k in 1..2000 {
            let x = k as f32 * 0.004;
            let n = fbm3([x, 0.3, 0.37]);
            assert!((n - prev).abs() < 0.02, "jump at x={x}");
            prev = n;
        }
    }

    #[test]
    fn gaussian_kernel_is_normalised_and_symmetric() {
        let k = gaussian_kernel(7.5, 23);
        assert_eq!(k.len(), 47);
        let sum: f32 = k.iter().sum();
        assert!((sum - 1.0).abs() < 1e-5);
        for i in 0..k.len() / 2 {
            assert!((k[i] - k[k.len() - 1 - i]).abs() < 1e-7);
        }
        assert!(k[23] > k[22]);
    }
}
