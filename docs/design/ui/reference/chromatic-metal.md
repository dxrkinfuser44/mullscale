# "Chromatic metal" shader (source of the Metal Objects look)

Extracted from Figma file `h7UCd4vRULL649YVND19LM` (mullscale-templates), shader id
`1650660502137244741`, version 409, type **effect** (post-effect over the shape's raster).
`features.json`: `isAnimated: false` in Figma, but the owner wants the objects **fluid and moving**:
animate `evolution` (and slowly `phase`) over time.

Input: a flat shape raster (alpha mask) — the vectors in `metal-shapes/*.svg` (fill #D9D9D9).
Pipeline: 3 passes, WebGPU/WGSL.

1. **H blur** of input alpha (Gaussian, sigma = `blurStrength`, radius = min(ceil(3σ), 32) texels) → rgba8unorm intermediate1.
2. **V blur** of intermediate1 → intermediate2 ("edgeMask": inflates/rounds the shape).
3. **Main**: per pixel, `edgeMask` = blurred alpha. Rotated UV (noiseAngle) → 3D value-noise fbm (1 octave, tile period 8)
   at `(rUv.x/scale + phase*8, rUv.y/scale/stretch, 0.37 + evolution*8)`.
   `height = mix(0.5, fbm*edgeMask, heightIntensity) + (dnx+dny)*0.5*heightIntensity*0.3`.
   R and B channels re-sample height shifted along the noise normal by `chromaSepR/1000` (RGB split).
   Optional roughness: high-freq noise (freq 1000) * roughness * 0.05 * edgeMask.
   Each channel's height → `gradientRepeats`-tiled lookup into the chrome gradient (with fwidth-based AA, 4 samples, spread 1).
   Output colour = (colR.r, colG.g, colB.b); alpha = smoothstep(0.45, 0.55, edgeMask); premultiplied.

## Parameters (defaults)

| param | default | range | meaning |
|---|---|---|---|
| blurStrength ("Rounding") | 7.5 | 0–10 | Gaussian sigma (texels) for the edge mask |
| heightIntensity ("Depth") | 100 | 0–200 % | /100 |
| roughness | 0 | 0–100 % | /100 |
| chromaSepR ("RGB split") | 10 | 0–100 % | /1000 UV shift (used for both R and B) |
| noiseScale ("Scale") | 50 | 2–200 % | /100 |
| stretch | 200 | 0–500 % | /100, Y stretch |
| noiseAngle | 30 | −180–180 ° | |
| gradientRepeats | 2 | 1–10 | |
| gradientOffset | 0 | −100–100 % | /100 |
| phase | 0 | −100–100 % | /100 × 8 along X — **animate slowly** |
| evolution | 0 | −100–100 % | /100 × 8 along Z — **animate continuously** for the fluid look |
| alphaThresh / alphaSoft | 0.5 / 0.05 | fixed | |
| aaSamples / aaSpread | 4 / 1 | fixed | |

Chrome gradient stops (position: rgb), hard stops at equal positions:
0.18 #FFFFFF · 0.43 rgb(0.278,0.302,0.329) · 0.43 #FFFFFF · 0.55 #FFFFFF · 0.55 rgb(0.247,0.247,0.251) · 0.70 rgb(0.247,0.247,0.251) · 0.70 #FFFFFF

## Exact WGSL — main fragment pass

```wgsl
fn hash3(p: vec3f) -> f32 {
  var q = fract(p * vec3f(0.1031, 0.1030, 0.0973));
  q += dot(q, q.yxz + 33.33);
  return fract((q.x + q.y) * q.z);
}
fn smoothNoise3T(p: vec3f, tilePeriod: f32) -> f32 {
  let i = floor(p); let f = fract(p); let s = f * f * (3.0 - 2.0 * f);
  let wx0 = i.x - floor(i.x / tilePeriod) * tilePeriod;
  let x1w = (i.x + 1.0) - floor((i.x + 1.0) / tilePeriod) * tilePeriod;
  let wz0 = i.z - floor(i.z / tilePeriod) * tilePeriod;
  let z1w = (i.z + 1.0) - floor((i.z + 1.0) / tilePeriod) * tilePeriod;
  let y0 = i.y; let y1 = i.y + 1.0;
  let v000 = hash3(vec3f(wx0, y0, wz0)); let v100 = hash3(vec3f(x1w, y0, wz0));
  let v010 = hash3(vec3f(wx0, y1, wz0)); let v110 = hash3(vec3f(x1w, y1, wz0));
  let v001 = hash3(vec3f(wx0, y0, z1w)); let v101 = hash3(vec3f(x1w, y0, z1w));
  let v011 = hash3(vec3f(wx0, y1, z1w)); let v111 = hash3(vec3f(x1w, y1, z1w));
  return mix(mix(mix(v000, v100, s.x), mix(v010, v110, s.x), s.y),
             mix(mix(v001, v101, s.x), mix(v011, v111, s.x), s.y), s.z);
}
// fbm3 with OCTAVES = 1 is just smoothNoise3T(p, 8.0)
fn heightAt(np: vec3f, hi: f32, em: f32, eps: f32) -> f32 {
  let nv  = fbm3(np);
  let dnx = fbm3(np + vec3f(eps,0,0)) - fbm3(np - vec3f(eps,0,0));
  let dny = fbm3(np + vec3f(0,eps,0)) - fbm3(np - vec3f(0,eps,0));
  return mix(0.5, nv * em, hi) + (dnx + dny) * 0.5 * hi * 0.3;
}
fn aaGradientLookup(rawH: f32, offset: f32) -> vec4f {
  let tShifted = rawH + offset; let tWrapped = fract(tShifted);
  let fw = max(fwidth(tShifted), 1e-5);
  let dist = min(tWrapped, 1.0 - tWrapped);
  let blend = saturate(dist / (fw * 1.5));
  let tOther = select(tWrapped + 1.0, tWrapped - 1.0, tWrapped > 0.5);
  return mix(ramp(clamp(tOther, 0.0, 1.0)), ramp(tWrapped), blend);
}
@fragment fn fs_main(@location(0) uv: vec2f) -> @location(0) vec4f {
  let hi = heightIntensity/100; let sepR = chromaSepR/1000; let sepB = chromaSepR/1000;
  let scale = max(0.01, noiseScale/100); let stretchY = max(0.01, stretch/100);
  let phaseX = (phase/100)*8.0; let evolutionZ = (evolution/100)*8.0;
  let a = noiseAngle*PI/180; let c = uv - 0.5;
  let rUv = vec2f(c.x*cos(a) - c.y*sin(a), c.x*sin(a) + c.y*cos(a)) + 0.5;
  let edgeMask = blurredAlpha(uv);
  let nb = vec3f(rUv.x/scale + phaseX, rUv.y/scale/stretchY, 0.37 + evolutionZ);
  let eps = 0.005/scale;
  let nx = fbm3(nb+vec3f(eps,0,0)) - fbm3(nb-vec3f(eps,0,0));
  let ny = fbm3(nb+vec3f(0,eps,0)) - fbm3(nb-vec3f(0,eps,0));
  let hC = heightAt(nb, hi, edgeMask, eps);
  let n2 = normalize(vec2f(nx, ny) + 1e-6);
  let rough = (smoothNoise3T(vec3f(rUv*1000.0, 370.0), 8000.0)*2.0-1.0) * (roughness/100) * 0.05 * edgeMask;
  let hR = clamp(heightAt(nb + vec3f(n2*sepR, 0), hi, edgeMask, eps) + rough, 0, 1);
  let hG = clamp(hC + rough, 0, 1);
  let hB = clamp(heightAt(nb - vec3f(n2*sepB, 0), hi, edgeMask, eps) + rough, 0, 1);
  // 4-sample jittered AA lookup per channel with gradRepeats (default 2), see aaGradientLookup
  let alpha = smoothstep(0.45, 0.55, edgeMask);
  return vec4f(vec3f(colR.r, colG.g, colB.b) * alpha, alpha);
}
```

## Reference files here
- `cover-page2.png` — "Metal Objects" cover (shader applied, static frame). Header/footer text ("Figma Component Library", "Studio Clarity") is **reference-only, do not copy**.
- `metal-objects-group.png`, `metal-shapes/shape-*.svg` — raw shape vectors (star, torus, pill, scalloped seal) the shader is applied to.
- `page1-frame.png`, `onboarding-full.png`, `onboarding-traces/trace-*.svg` — onboarding: 6 neon traces (#FF2600, #FCD377, #FD7259, #00F6FF, #0004FF, #9900FF) mirrored top/bottom with outer glow + grain, converging on a dark medallion (#222222/#3A3A3A strokes). The medallion's coloured fills (#F24E1E, #FF7262, #A259FF, #1ABCFE, #33D275) are the **Figma logo — trademark, must be replaced** with the Burrow emblem. Owner says the traces are **fluid and moving** (animate light pulses flowing along the traces toward/away from the medallion).
