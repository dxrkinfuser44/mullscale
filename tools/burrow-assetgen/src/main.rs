//! `burrow-assetgen`: offline generator for UI assets GPUI cannot render
//! itself. Currently renders the animated "Chromatic metal" objects (see
//! docs/design/ui/metal-pipeline.md).

mod compare;
#[cfg(test)]
mod cpu;
mod gpu;
mod params;
mod png_out;
mod shapes;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde::Serialize;

use crate::params::{Animation, MetalParams, PRESETS, Preset};

#[derive(Debug, Parser)]
#[command(
    about = "Render the animated Chromatic-metal UI objects",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    render: RenderArgs,
}

#[derive(Debug, clap::Subcommand)]
enum Cmd {
    /// Compare a rendered frame against a region of a reference image.
    Compare(compare::CompareArgs),
}

#[derive(Debug, clap::Args)]
struct RenderArgs {
    /// Output directory (manifest.json + <preset>/<object>/frame_NNN.png).
    #[arg(long, default_value = "assets/ui/metal")]
    out: PathBuf,
    /// Presets to render (default: all of glossy, satin).
    #[arg(long, value_delimiter = ',')]
    preset: Vec<String>,
    /// Render only these objects (star, torus, pill, seal).
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Override the preset's frames per loop.
    #[arg(long)]
    frames: Option<u32>,
    /// Override the preset's playback rate (loop = frames / fps seconds).
    #[arg(long)]
    fps: Option<u32>,
    /// Override the preset's output pixels per logical pixel.
    #[arg(long)]
    scale: Option<f32>,
    /// Force the software (fallback) adapter.
    #[arg(long)]
    software: bool,
    /// "Rounding": Gaussian sigma of the edge mask in logical px (default: preset).
    #[arg(long)]
    blur_strength: Option<f32>,
    /// Override the preset's supersampling factor.
    #[arg(long)]
    supersample: Option<u32>,
    /// Override the preset's RGB quantisation step.
    #[arg(long)]
    quant: Option<u8>,
    /// Override any tunable shader parameter, e.g. `--set fringe=0.1`.
    #[arg(long, value_parser = parse_kv)]
    set: Vec<(String, f32)>,
    /// Evolution travelled per loop, % (multiple of 100 keeps it seamless).
    #[arg(long, default_value_t = 100.0)]
    evolution_span: f32,
    /// Phase sway amplitude, % (phase = base + amp * sin(2πt)).
    #[arg(long, default_value_t = 6.0, allow_hyphen_values = true)]
    phase_amplitude: f32,
    /// Override the preset's noise scale, %.
    #[arg(long)]
    noise_scale: Option<f32>,
    /// Override the preset's roughness (grain), %.
    #[arg(long)]
    roughness: Option<f32>,
    /// Override "RGB split", %.
    #[arg(long)]
    chroma_sep: Option<f32>,
}

#[derive(Debug, Serialize)]
struct Manifest {
    version: u32,
    generator: &'static str,
    /// Preset used when the UI has no preference.
    default_preset: String,
    presets: Vec<ManifestPreset>,
}

#[derive(Debug, Serialize)]
struct ManifestPreset {
    name: String,
    description: String,
    noise_scale: f32,
    roughness: f32,
    objects: Vec<ManifestObject>,
}

#[derive(Debug, Serialize)]
struct ManifestObject {
    name: String,
    frames: u32,
    fps: u32,
    width: u32,
    height: u32,
    scale: f32,
    logical_width: u32,
    logical_height: u32,
    #[serde(rename = "loop")]
    looping: bool,
    alpha: &'static str,
    /// Relative to manifest.json; `{index:03}` = zero-padded frame index.
    frame_pattern: String,
    poster: String,
}

fn parse_kv(s: &str) -> Result<(String, f32), String> {
    let (k, v) = s.split_once('=').ok_or("expected key=value")?;
    let v = v.parse::<f32>().map_err(|e| e.to_string())?;
    Ok((k.trim().to_owned(), v))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Some(Cmd::Compare(args)) => compare::run(&args),
        None => render(cli.render),
    }
}

fn render(cli: RenderArgs) -> Result<()> {
    if (cli.evolution_span / 100.0).fract().abs() > 1e-6 {
        eprintln!(
            "warning: evolution span is not a multiple of 100 %; the loop will not be seamless"
        );
    }
    let presets: Vec<&Preset> = if cli.preset.is_empty() {
        PRESETS.iter().collect()
    } else {
        cli.preset
            .iter()
            .map(|n| {
                PRESETS
                    .iter()
                    .find(|p| p.name == n)
                    .with_context(|| format!("unknown preset {n}"))
            })
            .collect::<Result<_>>()?
    };
    let partial = !cli.preset.is_empty() || !cli.only.is_empty();

    let anim = Animation {
        evolution_start: 0.0,
        evolution_span: cli.evolution_span,
        phase_amplitude: cli.phase_amplitude,
    };

    let renderer = gpu::Renderer::new(cli.software)?;
    eprintln!(
        "adapter: {} ({:?}, {:?})",
        renderer.adapter_info.name,
        renderer.adapter_info.backend,
        renderer.adapter_info.device_type
    );

    fs::create_dir_all(&cli.out).with_context(|| format!("creating {}", cli.out.display()))?;
    let mut total_bytes = 0u64;
    let mut manifest_presets = Vec::new();

    for preset in presets {
        let frames_n = cli.frames.unwrap_or(preset.frames);
        let fps = cli.fps.unwrap_or(preset.fps);
        let scale = cli.scale.unwrap_or(preset.scale);
        if frames_n == 0 || fps == 0 || scale <= 0.0 {
            bail!("frames, fps and scale must be > 0");
        }
        let ss = cli.supersample.unwrap_or(preset.supersample).max(1);
        let quant = cli.quant.unwrap_or(preset.quant).max(1);
        let rscale = scale * ss as f32;
        // Blur sigma/radius are in reference-effect texels at 1x; scale with the render.
        let sigma = cli.blur_strength.unwrap_or(preset.blur_strength) * rscale;
        let radius_cap = (32.0 * rscale).ceil() as i32;
        let radius = ((3.0 * sigma).ceil() as i32).min(radius_cap);
        let mut base = MetalParams {
            noise_scale: cli.noise_scale.unwrap_or(preset.params.noise_scale),
            roughness: cli.roughness.unwrap_or(preset.params.roughness),
            chroma_sep: cli.chroma_sep.unwrap_or(preset.params.chroma_sep),
            mask_sigma_px: sigma,
            ..preset.params
        };
        for (k, v) in &cli.set {
            base.set(k, *v)?;
        }
        let mut objects = Vec::new();
        for shape in shapes::all() {
            if !cli.only.is_empty() && !cli.only.iter().any(|n| n == shape.name) {
                continue;
            }
            let started = Instant::now();
            let mask = shape.alpha_mask(rscale)?;
            let (rw, rh) = (mask.width, mask.height);
            let (w, h) = (rw / ss, rh / ss);
            let prep = renderer.prepare(rw, rh, &mask.alpha, sigma, radius)?;
            let obj = MetalParams {
                logical: [shape.logical_w as f32, shape.logical_h as f32],
                bbox: mask.bbox,
                ..base
            };
            let rel = format!("{}/{}", preset.name, shape.name);
            let dir = cli.out.join(&rel);
            if dir.exists() {
                fs::remove_dir_all(&dir).with_context(|| format!("clearing {}", dir.display()))?;
            }
            fs::create_dir_all(&dir)?;

            let mut frames = Vec::with_capacity(frames_n as usize + 1);
            for i in 0..frames_n {
                let t = i as f32 / frames_n as f32;
                let rgba = renderer.render_frame(&prep, &anim.at(obj, t))?;
                let mut rgba = png_out::downsample(&rgba, rw, rh, ss);
                png_out::quantize(&mut rgba, quant);
                frames.push((dir.join(format!("frame_{i:03}.png")), rgba));
            }
            // Poster: loop start (evolution 0, phase 0) = the static (un-animated) look.
            let poster_rgba = frames[0].1.clone();
            frames.push((dir.join("poster.png"), poster_rgba));

            let bytes = png_out::write_all(frames, w, h)?;
            total_bytes += bytes;
            eprintln!(
                "{:>7}/{:<6} {}x{} x {} frames, {:.2} MB, {:.1}s",
                preset.name,
                shape.name,
                w,
                h,
                frames_n,
                bytes as f64 / 1e6,
                started.elapsed().as_secs_f32()
            );

            objects.push(ManifestObject {
                name: shape.name.to_owned(),
                frames: frames_n,
                fps,
                width: w,
                height: h,
                scale,
                logical_width: shape.logical_w,
                logical_height: shape.logical_h,
                looping: true,
                alpha: "straight",
                frame_pattern: format!("{rel}/frame_{{index:03}}.png"),
                poster: format!("{rel}/poster.png"),
            });
        }
        manifest_presets.push(ManifestPreset {
            name: preset.name.to_owned(),
            description: preset.description.to_owned(),
            noise_scale: base.noise_scale,
            roughness: base.roughness,
            objects,
        });
    }

    if partial {
        eprintln!("--preset/--only given: manifest.json left untouched");
    } else {
        let manifest = Manifest {
            version: 1,
            generator: "burrow-assetgen",
            default_preset: PRESETS[0].name.to_owned(),
            presets: manifest_presets,
        };
        write_manifest(&cli.out.join("manifest.json"), &manifest)?;
    }
    eprintln!("total: {:.2} MB", total_bytes as f64 / 1e6);
    Ok(())
}

fn write_manifest(path: &Path, manifest: &Manifest) -> Result<()> {
    let mut json = serde_json::to_string_pretty(manifest)?;
    json.push('\n');
    fs::write(path, json).with_context(|| format!("writing {}", path.display()))
}
