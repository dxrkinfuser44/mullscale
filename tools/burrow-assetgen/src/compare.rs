//! `compare`: crops a region of a locally supplied reference image (e.g. one
//! object in it), scales a rendered frame (composited over the
//! reference's background) to the same size and reports look metrics.
//! Patterns are noise-driven, so the distribution metrics (luminance
//! histogram distance, chroma, grain, edge sharpness) matter more than the
//! per-pixel error.

use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

#[derive(Debug, clap::Args)]
pub(crate) struct CompareArgs {
    /// Reference PNG supplied locally (not in the repository; third-party
    /// reference images must never be committed).
    #[arg(long)]
    reference: PathBuf,
    /// Reference region `x,y,w,h` in px.
    #[arg(long, value_delimiter = ',', required = true)]
    rect: Vec<u32>,
    /// Rendered frame (straight-alpha RGBA PNG).
    #[arg(long)]
    frame: PathBuf,
    /// Side-by-side composite output (reference | render).
    #[arg(long)]
    out: Option<PathBuf>,
}

struct Img {
    w: usize,
    h: usize,
    /// RGBA, 0..1.
    px: Vec<[f32; 4]>,
}

fn load(path: &PathBuf) -> Result<Img> {
    let dec = png::Decoder::new(std::io::BufReader::new(
        File::open(path).with_context(|| format!("opening {}", path.display()))?,
    ));
    let mut reader = dec.read_info()?;
    let mut buf = vec![0; reader.output_buffer_size().context("png size")?];
    let info = reader.next_frame(&mut buf)?;
    if info.bit_depth != png::BitDepth::Eight {
        bail!("{}: only 8-bit PNGs are supported", path.display());
    }
    let ch = match info.color_type {
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Indexed => bail!("indexed PNG not supported"),
    };
    let px = buf[..info.buffer_size()]
        .chunks_exact(ch)
        .map(|c| {
            let f = |v: u8| f32::from(v) / 255.0;
            match ch {
                1 => [f(c[0]), f(c[0]), f(c[0]), 1.0],
                2 => [f(c[0]), f(c[0]), f(c[0]), f(c[1])],
                3 => [f(c[0]), f(c[1]), f(c[2]), 1.0],
                _ => [f(c[0]), f(c[1]), f(c[2]), f(c[3])],
            }
        })
        .collect();
    Ok(Img {
        w: info.width as usize,
        h: info.height as usize,
        px,
    })
}

/// Area-average resample to `w x h`.
fn resample(src: &Img, w: usize, h: usize) -> Img {
    let mut px = vec![[0.0; 4]; w * h];
    for (y, row) in px.chunks_mut(w).enumerate() {
        let y0 = y * src.h / h;
        let y1 = ((y + 1) * src.h / h).max(y0 + 1);
        for (x, out) in row.iter_mut().enumerate() {
            let x0 = x * src.w / w;
            let x1 = ((x + 1) * src.w / w).max(x0 + 1);
            let mut acc = [0.0f32; 4];
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let p = src.px[sy * src.w + sx];
                    for c in 0..4 {
                        acc[c] += p[c];
                    }
                }
            }
            let n = ((y1 - y0) * (x1 - x0)) as f32;
            *out = acc.map(|v| v / n);
        }
    }
    Img { w, h, px }
}

fn lum(p: [f32; 4]) -> f32 {
    0.2126 * p[0] + 0.7152 * p[1] + 0.0722 * p[2]
}

#[derive(Debug, Default)]
struct Stats {
    mean_lum: f32,
    chroma: f32,
    grain: f32,
    edge: f32,
    hist: [f32; 16],
}

/// Statistics over pixels whose luminance is clearly above the background.
fn stats(img: &Img, bg: f32) -> Stats {
    let mut s = Stats::default();
    let mut n = 0.0;
    let l = |x: usize, y: usize| lum(img.px[y * img.w + x]);
    for y in 1..img.h - 1 {
        for x in 1..img.w - 1 {
            let c = l(x, y);
            if c < bg + 0.15 {
                continue;
            }
            let p = img.px[y * img.w + x];
            let local = (l(x - 1, y) + l(x + 1, y) + l(x, y - 1) + l(x, y + 1)) / 4.0;
            s.mean_lum += c;
            s.chroma += ((p[0] - c).powi(2) + (p[1] - c).powi(2) + (p[2] - c).powi(2)).sqrt();
            s.grain += (c - local).abs();
            s.edge +=
                ((l(x + 1, y) - l(x - 1, y)).powi(2) + (l(x, y + 1) - l(x, y - 1)).powi(2)).sqrt();
            s.hist[((c * 16.0) as usize).min(15)] += 1.0;
            n += 1.0;
        }
    }
    if n > 0.0 {
        s.mean_lum /= n;
        s.chroma /= n;
        s.grain /= n;
        s.edge /= n;
        s.hist.iter_mut().for_each(|v| *v /= n);
    }
    s
}

pub(crate) fn run(args: &CompareArgs) -> Result<()> {
    let [rx, ry, rw, rh] = args.rect[..] else {
        bail!("--rect x,y,w,h is required");
    };
    let refimg = load(&args.reference)?;
    let (rx, ry, rw, rh) = (rx as usize, ry as usize, rw as usize, rh as usize);
    if rx + rw > refimg.w || ry + rh > refimg.h {
        bail!("rect outside reference image");
    }
    let crop = Img {
        w: rw,
        h: rh,
        px: (ry..ry + rh)
            .flat_map(|y| refimg.px[y * refimg.w + rx..y * refimg.w + rx + rw].to_vec())
            .collect(),
    };
    let bgc = crop.px[0];
    let bg = lum(bgc);
    // Composite the straight-alpha frame over the reference background.
    let mut frame = load(&args.frame)?;
    for p in &mut frame.px {
        let a = p[3];
        for c in 0..3 {
            p[c] = p[c] * a + bgc[c] * (1.0 - a);
        }
        p[3] = 1.0;
    }
    let frame = resample(&frame, rw, rh);
    let (a, b) = (stats(&crop, bg), stats(&frame, bg));
    let mae = crop
        .px
        .iter()
        .zip(&frame.px)
        .map(|(p, q)| (lum(*p) - lum(*q)).abs())
        .sum::<f32>()
        / (rw * rh) as f32;
    // Earth mover's distance between the luminance histograms (in bins/16).
    let mut cum = 0.0;
    let mut emd = 0.0;
    for (x, y) in a.hist.iter().zip(&b.hist) {
        cum += x - y;
        emd += f32::abs(cum);
    }
    emd /= 16.0;
    println!("metric      reference   render");
    println!("mean_lum    {:9.4}  {:9.4}", a.mean_lum, b.mean_lum);
    println!("chroma      {:9.4}  {:9.4}", a.chroma, b.chroma);
    println!("grain       {:9.4}  {:9.4}", a.grain, b.grain);
    println!("edge        {:9.4}  {:9.4}", a.edge, b.edge);
    println!("lum_mae     {mae:9.4}");
    println!("hist_emd    {emd:9.4}");
    let score =
        emd + (a.chroma - b.chroma).abs() + (a.grain - b.grain).abs() + (a.edge - b.edge).abs();
    println!("score       {score:9.4}  (emd + |dchroma| + |dgrain| + |dedge|, lower is better)");

    if let Some(out) = &args.out {
        let w = rw * 2;
        let mut bytes = vec![0u8; w * rh * 3];
        for y in 0..rh {
            for x in 0..rw {
                for (half, img) in [(0, &crop), (1, &frame)] {
                    let p = img.px[y * rw + x];
                    let o = (y * w + half * rw + x) * 3;
                    for c in 0..3 {
                        bytes[o + c] = (p[c].clamp(0.0, 1.0) * 255.0).round() as u8;
                    }
                }
            }
        }
        let file = File::create(out).with_context(|| format!("creating {}", out.display()))?;
        let mut enc = png::Encoder::new(BufWriter::new(file), w as u32, rh as u32);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header()?;
        wr.write_image_data(&bytes)?;
        wr.finish()?;
        println!("composite   {}", out.display());
    }
    Ok(())
}
