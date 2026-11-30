//! Embedded UI assets from `assets/ui/` and GPUI `AssetSource` implementation.

use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};

pub const BURROW_EMBLEM: &str = "assets/ui/burrow-emblem.svg";
pub const METAL_STAR_POSTER: &str = "assets/ui/metal/glossy/star/poster.png";
pub const METAL_TORUS_POSTER: &str = "assets/ui/metal/glossy/torus/poster.png";
pub const METAL_PILL_POSTER: &str = "assets/ui/metal/glossy/pill/poster.png";
pub const METAL_SEAL_POSTER: &str = "assets/ui/metal/glossy/seal/poster.png";

/// Native pixel height of every metal poster (all are 384 px tall).
pub const METAL_POSTER_PX: f32 = 384.0;

/// Static chromatic-metal objects (single poster image each; the UI no
/// longer animates them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetalObjectKind {
    Star,
    Torus,
    Pill,
    Seal,
}

impl MetalObjectKind {
    pub const ALL: [Self; 4] = [Self::Star, Self::Torus, Self::Pill, Self::Seal];

    /// Embedded poster asset path.
    pub const fn poster(self) -> &'static str {
        match self {
            Self::Star => METAL_STAR_POSTER,
            Self::Torus => METAL_TORUS_POSTER,
            Self::Pill => METAL_PILL_POSTER,
            Self::Seal => METAL_SEAL_POSTER,
        }
    }

    /// Width / height of the poster.
    pub const fn aspect(self) -> f32 {
        match self {
            Self::Pill => 860.0 / 384.0,
            _ => 1.0,
        }
    }
}

/// Embedded asset provider for `burrow-ui` so the emblem and the static
/// metal posters work without relying on working-directory paths. GPUI
/// decodes each image once and caches it.
#[derive(Debug, Clone, Copy, Default)]
pub struct BurrowAssets;

impl BurrowAssets {
    pub fn get_bytes(path: &str) -> Option<&'static [u8]> {
        match path {
            BURROW_EMBLEM => Some(include_bytes!("../../../assets/ui/burrow-emblem.svg")),
            METAL_STAR_POSTER => Some(include_bytes!(
                "../../../assets/ui/metal/glossy/star/poster.png"
            )),
            METAL_TORUS_POSTER => Some(include_bytes!(
                "../../../assets/ui/metal/glossy/torus/poster.png"
            )),
            METAL_PILL_POSTER => Some(include_bytes!(
                "../../../assets/ui/metal/glossy/pill/poster.png"
            )),
            METAL_SEAL_POSTER => Some(include_bytes!(
                "../../../assets/ui/metal/glossy/seal/poster.png"
            )),
            _ => None,
        }
    }

    pub const fn all_paths() -> &'static [&'static str] {
        &[
            BURROW_EMBLEM,
            METAL_STAR_POSTER,
            METAL_TORUS_POSTER,
            METAL_PILL_POSTER,
            METAL_SEAL_POSTER,
        ]
    }
}

impl AssetSource for BurrowAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(Self::get_bytes(path).map(Cow::Borrowed))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(Self::all_paths()
            .iter()
            .filter(|p| p.starts_with(path))
            .map(|p| SharedString::from(*p))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_design_assets_are_embedded_and_non_empty() {
        for path in BurrowAssets::all_paths() {
            let bytes = BurrowAssets::get_bytes(path).expect("asset must be embedded");
            assert!(!bytes.is_empty(), "asset {path} must not be empty");
        }
    }
}
