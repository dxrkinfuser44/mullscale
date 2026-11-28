// Port of the Figma "Chromatic metal" effect shader
// (docs/design/ui/reference/chromatic-metal.md). Three passes:
//   fs_blur (direction = H), fs_blur (direction = V), fs_main.
// The noise / height / gradient functions are a 1:1 port of the reference
// WGSL; `src/cpu.rs` mirrors them on the CPU for unit tests.

const PI: f32 = 3.14159265358979;

struct BlurParams {
    // (1, 0) for the horizontal pass, (0, 1) for the vertical pass.
    dir: vec2i,
    radius: i32,
    _pad0: i32,
    sigma: f32,
    _pad1: f32,
    _pad2: f32,
    _pad3: f32,
};

struct MainParams {
    height_intensity: f32, // %
    roughness: f32,        // %
    chroma_sep: f32,       // % (R and B)
    noise_scale: f32,      // %
    stretch: f32,          // %
    noise_angle: f32,      // degrees
    gradient_repeats: f32,
    gradient_offset: f32,  // %
    phase: f32,            // %
    evolution: f32,        // %
    alpha_thresh: f32,
    alpha_soft: f32,
    aa_samples: f32,
    aa_spread: f32,
    // Burrow extensions (all neutral at their defaults).
    stop_soft: f32,     // width (in t) over which hard stops blend; 0 = hard
    fringe: f32,        // 0..1 strength of the RGB split (1 = reference)
    grain_freq: f32,    // grain noise cells per logical px
    grain_lum: f32,     // additive monochrome luminance grain after the ramp
    shade: f32,         // rim shading strength from the inflated-mask normal
    shade_pow: f32,     // rim shading falloff exponent
    tone_lo: f32,       // colour = mix(tone_lo, tone_hi, ramp)
    tone_hi: f32,
    canvas_pad: f32,    // Figma canvas = shape bbox + this many logical px
    mask_sigma_px: f32, // edge-mask sigma in render-target px
    logical_w: f32,
    logical_h: f32,
    bbox_min_x: f32,
    bbox_min_y: f32,
    bbox_max_x: f32,
    bbox_max_y: f32,
    _p0: f32,
    _p1: f32,
};

@group(0) @binding(0) var src_tex: texture_2d<f32>;
@group(0) @binding(1) var<uniform> blur: BlurParams;
@group(0) @binding(2) var<uniform> params: MainParams;

struct VsOut {
    @builtin(position) pos: vec4f,
    @location(0) uv: vec2f,
};

// Full-screen triangle; uv (0,0) = top-left texel corner.
@vertex
fn vs_main(@builtin(vertex_index) vi: u32) -> VsOut {
    let x = f32((vi << 1u) & 2u);
    let y = f32(vi & 2u);
    var out: VsOut;
    out.pos = vec4f(x * 2.0 - 1.0, 1.0 - y * 2.0, 0.0, 1.0);
    out.uv = vec2f(x, y);
    return out;
}

// ---------------------------------------------------------------- blur passes

fn load_r(p: vec2i) -> f32 {
    let size = vec2i(textureDimensions(src_tex));
    if (p.x < 0 || p.y < 0 || p.x >= size.x || p.y >= size.y) {
        return 0.0;
    }
    return textureLoad(src_tex, p, 0).r;
}

// Separable Gaussian of the shape alpha. Input alpha is in .r (the CPU
// uploads the coverage mask into every channel); output goes to every channel
// of an rgba8unorm target, like the reference's intermediate textures.
@fragment
fn fs_blur(in: VsOut) -> @location(0) vec4f {
    let p = vec2i(in.pos.xy);
    let s = max(blur.sigma, 1e-4);
    var acc = 0.0;
    var wsum = 0.0;
    for (var i = -blur.radius; i <= blur.radius; i++) {
        let fi = f32(i);
        let w = exp(-(fi * fi) / (2.0 * s * s));
        acc += load_r(p + blur.dir * i) * w;
        wsum += w;
    }
    let v = acc / max(wsum, 1e-6);
    return vec4f(v, v, v, v);
}

// ---------------------------------------------------------------- main pass

fn hash3(p: vec3f) -> f32 {
    var q = fract(p * vec3f(0.1031, 0.1030, 0.0973));
    q += dot(q, q.yxz + 33.33);
    return fract((q.x + q.y) * q.z);
}

fn smoothNoise3T(p: vec3f, tilePeriod: f32) -> f32 {
    let i = floor(p);
    let f = fract(p);
    let s = f * f * (3.0 - 2.0 * f);
    let wx0 = i.x - floor(i.x / tilePeriod) * tilePeriod;
    let x1w = (i.x + 1.0) - floor((i.x + 1.0) / tilePeriod) * tilePeriod;
    let wz0 = i.z - floor(i.z / tilePeriod) * tilePeriod;
    let z1w = (i.z + 1.0) - floor((i.z + 1.0) / tilePeriod) * tilePeriod;
    let y0 = i.y;
    let y1 = i.y + 1.0;
    let v000 = hash3(vec3f(wx0, y0, wz0));
    let v100 = hash3(vec3f(x1w, y0, wz0));
    let v010 = hash3(vec3f(wx0, y1, wz0));
    let v110 = hash3(vec3f(x1w, y1, wz0));
    let v001 = hash3(vec3f(wx0, y0, z1w));
    let v101 = hash3(vec3f(x1w, y0, z1w));
    let v011 = hash3(vec3f(wx0, y1, z1w));
    let v111 = hash3(vec3f(x1w, y1, z1w));
    return mix(mix(mix(v000, v100, s.x), mix(v010, v110, s.x), s.y),
               mix(mix(v001, v101, s.x), mix(v011, v111, s.x), s.y), s.z);
}

// OCTAVES = 1.
fn fbm3(p: vec3f) -> f32 {
    return smoothNoise3T(p, 8.0);
}

fn heightAt(np: vec3f, hi: f32, em: f32, eps: f32) -> f32 {
    let nv = fbm3(np);
    let dnx = fbm3(np + vec3f(eps, 0.0, 0.0)) - fbm3(np - vec3f(eps, 0.0, 0.0));
    let dny = fbm3(np + vec3f(0.0, eps, 0.0)) - fbm3(np - vec3f(0.0, eps, 0.0));
    return mix(0.5, nv * em, hi) + (dnx + dny) * 0.5 * hi * 0.3;
}

// Chrome gradient with hard stops (equal positions). Stops are walked in
// order; a zero-length segment is a step.
fn ramp(t: f32) -> vec4f {
    let soft = params.stop_soft;
    let white = vec3f(1.0, 1.0, 1.0);
    let dark_a = vec3f(0.278, 0.302, 0.329);
    let dark_b = vec3f(0.247, 0.247, 0.251);
    var pos = array<f32, 7>(0.18, 0.43, 0.43, 0.55, 0.55, 0.70, 0.70);
    var col = array<vec3f, 7>(white, dark_a, white, white, dark_b, dark_b, white);
    var c = col[0];
    for (var i = 1; i < 7; i++) {
        let span = pos[i] - pos[i - 1];
        var f: f32;
        if (span > 0.0) {
            f = clamp((t - pos[i - 1]) / span, 0.0, 1.0);
        } else if (soft > 0.0) {
            f = smoothstep(pos[i] - 0.5 * soft, pos[i] + 0.5 * soft, t);
        } else {
            f = select(0.0, 1.0, t >= pos[i]);
        }
        c = mix(c, col[i], f);
    }
    return vec4f(c, 1.0);
}

// Reference lookup with an explicit footprint `fw` (= fwidth(tShifted)),
// so it can be evaluated for several AA sub-samples.
fn aaGradientLookupFw(rawH: f32, offset: f32, fwIn: f32) -> vec4f {
    let tShifted = rawH + offset;
    let tWrapped = fract(tShifted);
    let fw = max(fwIn, 1e-5);
    let dist = min(tWrapped, 1.0 - tWrapped);
    let blend = saturate(dist / (fw * 1.5));
    let tOther = select(tWrapped + 1.0, tWrapped - 1.0, tWrapped > 0.5);
    return mix(ramp(clamp(tOther, 0.0, 1.0)), ramp(tWrapped), blend);
}

// aaSamples sub-samples spread over +-aaSpread/2 pixel footprints, averaged.
// fwidth is taken once in uniform control flow.
fn aaLookup(h: f32) -> vec4f {
    let rawH = h * params.gradient_repeats;
    let offset = params.gradient_offset / 100.0;
    let fw = fwidth(rawH + offset);
    let n = max(i32(params.aa_samples), 1);
    var acc = vec4f(0.0);
    for (var k = 0; k < n; k++) {
        let o = ((f32(k) + 0.5) / f32(n) - 0.5) * fw * params.aa_spread;
        acc += aaGradientLookupFw(rawH + o, offset, fw);
    }
    return acc / f32(n);
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4f {
    let size = vec2f(textureDimensions(src_tex));
    let canvas_uv = in.pos.xy / size;
    // Noise space follows Figma's effect canvas: the shape's bounding box
    // grown by `canvas_pad` logical px (independent of our output padding).
    let logical = vec2f(params.logical_w, params.logical_h);
    let pad = vec2f(params.canvas_pad) / logical;
    let lo = vec2f(params.bbox_min_x, params.bbox_min_y) - pad;
    let hi_uv = vec2f(params.bbox_max_x, params.bbox_max_y) + pad;
    let uv = (canvas_uv - lo) / max(hi_uv - lo, vec2f(1e-4));

    let hi = params.height_intensity / 100.0;
    let sepR = params.chroma_sep / 1000.0;
    let sepB = params.chroma_sep / 1000.0;
    let scale = max(0.01, params.noise_scale / 100.0);
    let stretchY = max(0.01, params.stretch / 100.0);
    let phaseX = (params.phase / 100.0) * 8.0;
    let evolutionZ = (params.evolution / 100.0) * 8.0;
    let a = params.noise_angle * PI / 180.0;
    let c = uv - 0.5;
    let rUv = vec2f(c.x * cos(a) - c.y * sin(a), c.x * sin(a) + c.y * cos(a)) + 0.5;

    let pi = vec2i(in.pos.xy);
    let edgeMask = textureLoad(src_tex, pi, 0).r;
    // Inflated-surface normal from the blurred mask: slope ~1 at the rim.
    let gx = textureLoad(src_tex, pi + vec2i(1, 0), 0).r - textureLoad(src_tex, max(pi - vec2i(1, 0), vec2i(0)), 0).r;
    let gy = textureLoad(src_tex, pi + vec2i(0, 1), 0).r - textureLoad(src_tex, max(pi - vec2i(0, 1), vec2i(0)), 0).r;
    let slope = saturate(length(vec2f(gx, gy)) * 0.5 * params.mask_sigma_px * 2.5);

    let nb = vec3f(rUv.x / scale + phaseX, rUv.y / scale / stretchY, 0.37 + evolutionZ);
    let eps = 0.005 / scale;
    let nx = fbm3(nb + vec3f(eps, 0.0, 0.0)) - fbm3(nb - vec3f(eps, 0.0, 0.0));
    let ny = fbm3(nb + vec3f(0.0, eps, 0.0)) - fbm3(nb - vec3f(0.0, eps, 0.0));
    let hC = heightAt(nb, hi, edgeMask, eps);
    let n2 = normalize(vec2f(nx, ny) + 1e-6);
    // Grain in logical-px space (isotropic, same size on every object).
    let gp = canvas_uv * logical * params.grain_freq;
    let g1 = smoothNoise3T(vec3f(gp, 370.0), 8000.0) * 2.0 - 1.0;
    let g2 = smoothNoise3T(vec3f(gp * 1.37 + 17.0, 911.0), 8000.0) * 2.0 - 1.0;
    let rough = g1
        * (params.roughness / 100.0) * 0.05 * edgeMask;
    let hR = clamp(heightAt(nb + vec3f(n2 * sepR, 0.0), hi, edgeMask, eps), 0.0, 1.0);
    let hG = clamp(hC, 0.0, 1.0);
    let hB = clamp(heightAt(nb - vec3f(n2 * sepB, 0.0), hi, edgeMask, eps), 0.0, 1.0);

    // Luminance path: one height (+ grain) through the full-colour ramp, so
    // grain is monochrome. The RGB split is added on top as a grain-free
    // difference term scaled by `fringe` (fringe = 1, roughness = 0 is the
    // reference output).
    let base = aaLookup(clamp(hC + rough, 0.0, 1.0)).rgb;
    let colG = aaLookup(hG).rgb;
    let split = vec3f(aaLookup(hR).r, colG.g, aaLookup(hB).b) - colG;
    var col = clamp(base + split * params.fringe, vec3f(0.0), vec3f(1.0));
    col = mix(vec3f(params.tone_lo), vec3f(params.tone_hi), col);
    col *= 1.0 - params.shade * pow(slope, params.shade_pow);
    col += vec3f(g2 * params.grain_lum * edgeMask);
    col = clamp(col, vec3f(0.0), vec3f(1.0));

    let alpha = smoothstep(params.alpha_thresh - params.alpha_soft,
                           params.alpha_thresh + params.alpha_soft, edgeMask);
    return vec4f(col * alpha, alpha);
}
