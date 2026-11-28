//! Design tokens for the lite window (`docs/design/ui-lite/design.md`).
//!
//! Flat neutral surfaces, one accent, status colour only where it carries
//! meaning. Colours are plain `0xRRGGBB` so contrast is unit-tested here.

use crate::model::Tone;

/// One theme's colour tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub dark: bool,
    /// Window background.
    pub bg: u32,
    /// Raised surface (cards, list rows, inputs).
    pub surface: u32,
    /// Hovered row / pressed control.
    pub hover: u32,
    /// Hairlines and control borders.
    pub border: u32,
    pub text: u32,
    pub text_muted: u32,
    /// The one accent: active tab, primary button, focus ring, links.
    pub accent: u32,
    /// Text on an accent-filled control.
    pub on_accent: u32,
    pub good: u32,
    pub warn: u32,
    pub danger: u32,
    /// Modal scrim (with alpha 0xRRGGBBAA).
    pub scrim: u32,
}

pub const LIGHT: Palette = Palette {
    dark: false,
    bg: 0xF4F5F7,
    surface: 0xFFFFFF,
    hover: 0xECEEF1,
    border: 0xD9DDE3,
    text: 0x15181D,
    text_muted: 0x535B68,
    accent: 0x1F56D1,
    on_accent: 0xFFFFFF,
    good: 0x17703F,
    warn: 0x8A5300,
    danger: 0xB3261E,
    scrim: 0x0000_0066,
};

pub const DARK: Palette = Palette {
    dark: true,
    bg: 0x121418,
    surface: 0x1B1E23,
    hover: 0x252930,
    border: 0x323741,
    text: 0xE7E9EC,
    text_muted: 0xA0A7B2,
    accent: 0x7BA3FF,
    on_accent: 0x0B1426,
    good: 0x4FC487,
    warn: 0xE8B44F,
    danger: 0xFF8077,
    scrim: 0x0000_0099,
};

impl Palette {
    pub const fn for_dark(dark: bool) -> &'static Palette {
        if dark { &DARK } else { &LIGHT }
    }

    pub const fn tone(&self, tone: Tone) -> u32 {
        match tone {
            Tone::Good => self.good,
            Tone::Warn => self.warn,
            Tone::Danger => self.danger,
            Tone::Neutral => self.text_muted,
        }
    }
}

/// Spacing / size tokens (logical px).
pub mod size {
    pub const GUTTER: f32 = 16.0;
    pub const GAP: f32 = 8.0;
    pub const ROW_H: f32 = 44.0;
    pub const CONTROL_H: f32 = 32.0;
    pub const PRIMARY_H: f32 = 40.0;
    pub const TAB_H: f32 = 40.0;
    pub const RADIUS: f32 = 6.0;
    pub const WINDOW_W: f32 = 400.0;
    pub const WINDOW_H: f32 = 600.0;
    pub const MIN_W: f32 = 340.0;
    pub const MIN_H: f32 = 420.0;
}

/// Type scale (size px, line-height px). System UI font throughout.
pub mod text {
    pub const HEADLINE: (f32, f32) = (26.0, 32.0);
    pub const TITLE: (f32, f32) = (15.0, 20.0);
    pub const BODY: (f32, f32) = (13.0, 18.0);
    pub const SMALL: (f32, f32) = (12.0, 16.0);
}

fn channel(c: u32, shift: u32) -> f64 {
    let v = f64::from((c >> shift) & 0xFF) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

/// WCAG 2.x relative luminance of `0xRRGGBB`.
pub fn luminance(c: u32) -> f64 {
    0.2126 * channel(c, 16) + 0.7152 * channel(c, 8) + 0.0722 * channel(c, 0)
}

/// WCAG contrast ratio between two `0xRRGGBB` colours.
pub fn contrast(a: u32, b: u32) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_text_tokens_meet_wcag_aa_on_every_surface() {
        for p in [LIGHT, DARK] {
            for bg in [p.bg, p.surface, p.hover] {
                for (name, fg) in [
                    ("text", p.text),
                    ("muted", p.text_muted),
                    ("accent", p.accent),
                    ("good", p.good),
                    ("warn", p.warn),
                    ("danger", p.danger),
                ] {
                    let r = contrast(fg, bg);
                    assert!(
                        r >= 4.5,
                        "{name} {fg:06X} on {bg:06X} (dark={}) is {r:.2}:1",
                        p.dark
                    );
                }
            }
            let r = contrast(p.on_accent, p.accent);
            assert!(r >= 4.5, "on_accent (dark={}) is {r:.2}:1", p.dark);
        }
    }

    #[test]
    fn contrast_reference_values() {
        assert!((contrast(0x000000, 0xFFFFFF) - 21.0).abs() < 1e-9);
        assert!((contrast(0x777777, 0x777777) - 1.0).abs() < 1e-9);
    }
}
