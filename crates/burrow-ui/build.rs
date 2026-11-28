//! Embeds the default chromatic-metal preset (`assets/ui/metal/manifest.json`
//! plus every PNG under `assets/ui/metal/<default_preset>/`) so the animated
//! objects work from an installed binary without an assets directory.
//!
//! The PNGs stay compressed in the binary; `metal_player` decodes each object
//! once, off the UI thread, the first time it is shown.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let metal_dir = manifest_dir.join("../../assets/ui/metal");
    let manifest_path = metal_dir.join("manifest.json");
    println!("cargo:rerun-if-changed={}", manifest_path.display());

    let mut out = String::new();
    let manifest = std::fs::read_to_string(&manifest_path).unwrap_or_default();
    let preset = default_preset(&manifest);

    let _ = writeln!(
        out,
        "/// `assets/ui/metal/manifest.json` (empty when absent at build time).\n\
         pub static EMBEDDED_MANIFEST: &str = {manifest:?};"
    );
    let _ = writeln!(
        out,
        "/// Every PNG of the default preset, keyed by its manifest-relative path.\n\
         pub static EMBEDDED_FILES: &[(&str, &[u8])] = &["
    );
    // Default preset only; a legacy flat manifest embeds the whole directory.
    let embed_dir = match &preset {
        Some(p) => Some(metal_dir.join(p)),
        None if !manifest.is_empty() => Some(metal_dir.clone()),
        None => None,
    };
    if let Some(embed_dir) = embed_dir {
        println!("cargo:rerun-if-changed={}", embed_dir.display());
        let mut files = Vec::new();
        collect_pngs(&embed_dir, &mut files);
        files.sort();
        for file in files {
            let rel = file
                .strip_prefix(&metal_dir)
                .expect("collected under metal_dir")
                .to_string_lossy()
                .replace('\\', "/");
            let abs = file.canonicalize().unwrap_or(file);
            let _ = writeln!(
                out,
                "    ({rel:?}, include_bytes!({:?})),",
                abs.to_string_lossy()
            );
        }
    }
    out.push_str("];\n");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets it"));
    std::fs::write(out_dir.join("metal_embedded.rs"), out).expect("write generated file");
}

/// Minimal extraction of `"default_preset": "<name>"` (no JSON dependency in
/// the build script, so `Cargo.lock` is unaffected).
fn default_preset(manifest: &str) -> Option<String> {
    let key = "\"default_preset\"";
    let rest = &manifest[manifest.find(key)? + key.len()..];
    let rest = &rest[rest.find('"')? + 1..];
    let name = &rest[..rest.find('"')?];
    let valid = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    valid.then(|| name.to_string())
}

fn collect_pngs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_pngs(&path, out);
        } else if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("png"))
        {
            out.push(path);
        }
    }
}
