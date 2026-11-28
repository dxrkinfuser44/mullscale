//! Premultiplied → straight alpha conversion and PNG encoding.

use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use std::thread;

use anyhow::{Context, Result, anyhow};

/// Converts premultiplied RGBA8 to straight alpha in place. Fully transparent
/// pixels get RGB = 0 (better compression, no fringe colour).
pub(crate) fn unpremultiply(rgba: &mut [u8]) {
    for px in rgba.as_chunks_mut::<4>().0 {
        let a = u32::from(px[3]);
        if a == 0 {
            px[..3].fill(0);
        } else if a < 255 {
            for c in &mut px[..3] {
                *c = ((u32::from(*c) * 255 + a / 2) / a).min(255) as u8;
            }
        }
    }
}

/// Rounds premultiplied RGB to multiples of `step` (never above alpha), so
/// smooth gradients compress better. `step <= 1` is a no-op.
pub(crate) fn quantize(rgba: &mut [u8], step: u8) {
    if step <= 1 {
        return;
    }
    let s = u32::from(step);
    for px in rgba.as_chunks_mut::<4>().0 {
        let a = px[3];
        for c in &mut px[..3] {
            let q = ((u32::from(*c) + s / 2) / s * s).min(255) as u8;
            *c = q.min(a);
        }
    }
}

/// Box-downsamples premultiplied RGBA8 by an integer factor.
pub(crate) fn downsample(rgba: &[u8], w: u32, h: u32, f: u32) -> Vec<u8> {
    if f <= 1 {
        return rgba.to_vec();
    }
    let (ow, oh, f) = ((w / f) as usize, (h / f) as usize, f as usize);
    let w = w as usize;
    let n = (f * f) as u32;
    let mut out = vec![0u8; ow * oh * 4];
    for y in 0..oh {
        for x in 0..ow {
            let mut acc = [0u32; 4];
            for dy in 0..f {
                let row = (y * f + dy) * w;
                for dx in 0..f {
                    let i = (row + x * f + dx) * 4;
                    for c in 0..4 {
                        acc[c] += u32::from(rgba[i + c]);
                    }
                }
            }
            let o = (y * ow + x) * 4;
            for c in 0..4 {
                out[o + c] = ((acc[c] + n / 2) / n) as u8;
            }
        }
    }
    out
}

fn encode(path: &PathBuf, mut rgba: Vec<u8>, w: u32, h: u32) -> Result<u64> {
    unpremultiply(&mut rgba);
    let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
    let mut enc = png::Encoder::new(BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::High);
    let mut writer = enc.write_header()?;
    writer.write_image_data(&rgba)?;
    writer.finish()?;
    Ok(std::fs::metadata(path)?.len())
}

/// Encodes all frames in parallel; returns the total bytes written.
pub(crate) fn write_all(frames: Vec<(PathBuf, Vec<u8>)>, w: u32, h: u32) -> Result<u64> {
    let workers = thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = frames.len().div_ceil(workers).max(1);
    let mut iter = frames.into_iter();
    let mut batches = Vec::new();
    loop {
        let batch: Vec<_> = iter.by_ref().take(chunk).collect();
        if batch.is_empty() {
            break;
        }
        batches.push(batch);
    }
    thread::scope(|s| {
        let handles: Vec<_> = batches
            .into_iter()
            .map(|batch| {
                s.spawn(move || -> Result<u64> {
                    batch
                        .into_iter()
                        .map(|(path, rgba)| encode(&path, rgba, w, h))
                        .sum()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| anyhow!("encoder thread panicked"))?)
            .sum()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpremultiply_roundtrips() {
        let mut px = vec![64, 32, 0, 128, 10, 10, 10, 0, 200, 100, 50, 255];
        unpremultiply(&mut px);
        assert_eq!(px, vec![128, 64, 0, 128, 0, 0, 0, 0, 200, 100, 50, 255]);
    }
}
