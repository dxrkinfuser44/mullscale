//! Theme and design-token system loaded from `docs/design/ui/design-tokens.toml`.
//!
//! Supports Obsidian Dark and Studio Light themes, OS reduced-motion
//! collapsing, and WCAG-checked semantic security colors.

use serde::Deserialize;

const DESIGN_TOKENS_TOML: &str = include_str!("../../../docs/design/ui/design-tokens.toml");

/// User-selectable theme mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
    FollowOs,
}

impl ThemeMode {
    /// Resolve `FollowOs` into a concrete dark/light appearance.
    pub const fn resolve(self, os_is_dark: bool) -> ResolvedTheme {
        match self {
            ThemeMode::Dark => ResolvedTheme::Dark,
            ThemeMode::Light => ResolvedTheme::Light,
            ThemeMode::FollowOs => {
                if os_is_dark {
                    ResolvedTheme::Dark
                } else {
                    ResolvedTheme::Light
                }
            }
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            ThemeMode::Dark => "Obsidian Dark",
            ThemeMode::Light => "Studio Light",
            ThemeMode::FollowOs => "Follow OS",
        }
    }
}

/// Concrete resolved theme appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedTheme {
    Dark,
    Light,
}

/// Parsed RGBA color in `[0.0, 1.0]` sRGB space.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RgbaColor {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl RgbaColor {
    /// Parse `#RRGGBB` or `#RRGGBBAA` hex color strings.
    pub fn from_hex(hex: &str) -> Result<Self, TokenError> {
        let s = hex
            .strip_prefix('#')
            .ok_or_else(|| TokenError::InvalidColor(hex.to_string()))?;
        let (r, g, b, a) = match s.len() {
            6 => (
                u8::from_str_radix(&s[0..2], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
                u8::from_str_radix(&s[2..4], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
                u8::from_str_radix(&s[4..6], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
                255u8,
            ),
            8 => (
                u8::from_str_radix(&s[0..2], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
                u8::from_str_radix(&s[2..4], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
                u8::from_str_radix(&s[4..6], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
                u8::from_str_radix(&s[6..8], 16)
                    .map_err(|_| TokenError::InvalidColor(hex.to_string()))?,
            ),
            _ => return Err(TokenError::InvalidColor(hex.to_string())),
        };
        Ok(Self {
            r: f32::from(r) / 255.0,
            g: f32::from(g) / 255.0,
            b: f32::from(b) / 255.0,
            a: f32::from(a) / 255.0,
        })
    }

    /// Convert to `gpui::Rgba` (with optional alpha override).
    pub fn to_gpui(self) -> gpui::Rgba {
        gpui::Rgba {
            r: self.r,
            g: self.g,
            b: self.b,
            a: self.a,
        }
    }

    /// Return a copy with modified alpha.
    pub const fn with_alpha(self, a: f32) -> Self {
        Self { a, ..self }
    }
}

impl From<RgbaColor> for gpui::Hsla {
    fn from(c: RgbaColor) -> Self {
        c.to_gpui().into()
    }
}

/// Errors loading or validating `design-tokens.toml`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("failed to parse design-tokens.toml: {0}")]
    Parse(String),
    #[error("invalid hex color token {0:?}")]
    InvalidColor(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct DesignTokensFile {
    pub meta: MetaTokens,
    pub typography: TypographyTokens,
    pub spacing: SpacingTokens,
    pub radii: RadiiTokens,
    pub motion: MotionTokens,
    pub texture: TextureTokens,
    pub signal_traces: SignalTraceHex,
    pub themes: ThemesSection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetaTokens {
    pub schema_version: String,
    pub product: String,
    pub default_theme: String,
    pub wcag_target: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypographyTokens {
    pub font_family_display: String,
    pub font_family_sans: String,
    pub font_family_mono: String,
    pub scale: TypographyScale,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypographyScale {
    pub display_xl: TypeStyleToken,
    pub heading_lg: TypeStyleToken,
    pub heading_md: TypeStyleToken,
    pub body_md: TypeStyleToken,
    pub body_sm: TypeStyleToken,
    pub label_mono: TypeStyleToken,
    pub code_mono: TypeStyleToken,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeStyleToken {
    pub size_px: f32,
    pub line_height_px: f32,
    pub weight: u16,
    pub letter_spacing_em: f32,
    pub family: String,
    #[serde(default)]
    pub transform: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SpacingTokens {
    pub unit_px: f32,
    pub xxs: f32,
    pub xs: f32,
    pub sm: f32,
    pub md: f32,
    pub lg: f32,
    pub xl: f32,
    pub xxl: f32,
    pub xxxl: f32,
    pub layout: LayoutSpacingTokens,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LayoutSpacingTokens {
    pub window_min_width_px: f32,
    pub window_min_height_px: f32,
    pub sidebar_width_px: f32,
    pub topbar_height_px: f32,
    pub statusbar_height_px: f32,
    pub card_padding_px: f32,
    pub section_gap_px: f32,
    pub row_gap_px: f32,
    pub tray_width_px: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RadiiTokens {
    pub none: f32,
    pub xs: f32,
    pub sm: f32,
    pub md: f32,
    pub lg: f32,
    pub xl: f32,
    pub pill: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MotionTokens {
    pub instant_ms: u32,
    pub fast_ms: u32,
    pub normal_ms: u32,
    pub slow_ms: u32,
    pub trace_pulse_ms: u32,
    pub easing_standard: String,
    pub easing_decelerate: String,
    pub reduced_motion_fallback: String,
}

impl MotionTokens {
    /// Respect reduced-motion by collapsing all non-zero durations to 0.
    pub const fn effective_duration_ms(&self, base_ms: u32, reduced_motion: bool) -> u32 {
        if reduced_motion {
            self.instant_ms
        } else {
            base_ms
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TextureTokens {
    pub dither_tile_asset: String,
    pub dither_opacity_dark: f32,
    pub dither_opacity_light: f32,
    pub dither_interactive_dark: bool,
    pub dither_interactive_reduced_motion: bool,
}

impl TextureTokens {
    pub const fn dither_opacity(&self, theme: ResolvedTheme) -> f32 {
        match theme {
            ResolvedTheme::Dark => self.dither_opacity_dark,
            ResolvedTheme::Light => self.dither_opacity_light,
        }
    }

    pub const fn dither_interactive(&self, theme: ResolvedTheme, reduced_motion: bool) -> bool {
        if reduced_motion {
            return self.dither_interactive_reduced_motion;
        }
        match theme {
            ResolvedTheme::Dark => self.dither_interactive_dark,
            ResolvedTheme::Light => false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignalTraceHex {
    pub trace_dormant_dark: String,
    pub trace_dormant_light: String,
    pub tip_red_orange: String,
    pub tip_amber_gold: String,
    pub tip_coral: String,
    pub tip_cyan_teal: String,
    pub tip_cobalt: String,
    pub tip_violet: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ThemesSection {
    pub dark: RawThemeDefinition,
    pub light: RawThemeDefinition,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawThemeDefinition {
    pub name: String,
    pub appearance: String,
    pub colors: RawThemeColors,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawThemeColors {
    pub bg_canvas: String,
    pub bg_surface: String,
    pub bg_elevated: String,
    pub bg_subtle: String,
    pub bg_overlay: String,
    pub text_primary: String,
    pub text_secondary: String,
    pub text_muted: String,
    pub text_inverse: String,
    pub border_subtle: String,
    pub border_default: String,
    pub border_strong: String,
    pub focus_ring: String,
    pub accent_primary: String,
    pub accent_primary_hover: String,
    pub accent_primary_fg: String,
    pub accent_secondary: String,
    pub accent_secondary_fg: String,
    pub status_protected_bg: String,
    pub status_protected_border: String,
    pub status_protected_fg: String,
    pub status_weaker_bg: String,
    pub status_weaker_border: String,
    pub status_weaker_fg: String,
    pub status_lockdown_bg: String,
    pub status_lockdown_border: String,
    pub status_lockdown_fg: String,
    pub status_lockdown_solid: String,
    pub status_lockdown_solid_fg: String,
    pub status_info_bg: String,
    pub status_info_border: String,
    pub status_info_fg: String,
    pub status_neutral_bg: String,
    pub status_neutral_border: String,
    pub status_neutral_fg: String,
}

/// Resolved RGBA palette for a theme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThemePalette {
    pub bg_canvas: RgbaColor,
    pub bg_surface: RgbaColor,
    pub bg_elevated: RgbaColor,
    pub bg_subtle: RgbaColor,
    pub bg_overlay: RgbaColor,
    pub text_primary: RgbaColor,
    pub text_secondary: RgbaColor,
    pub text_muted: RgbaColor,
    pub text_inverse: RgbaColor,
    pub border_subtle: RgbaColor,
    pub border_default: RgbaColor,
    pub border_strong: RgbaColor,
    pub focus_ring: RgbaColor,
    pub accent_primary: RgbaColor,
    pub accent_primary_hover: RgbaColor,
    pub accent_primary_fg: RgbaColor,
    pub accent_secondary: RgbaColor,
    pub accent_secondary_fg: RgbaColor,
    pub status_protected_bg: RgbaColor,
    pub status_protected_border: RgbaColor,
    pub status_protected_fg: RgbaColor,
    pub status_weaker_bg: RgbaColor,
    pub status_weaker_border: RgbaColor,
    pub status_weaker_fg: RgbaColor,
    pub status_lockdown_bg: RgbaColor,
    pub status_lockdown_border: RgbaColor,
    pub status_lockdown_fg: RgbaColor,
    pub status_lockdown_solid: RgbaColor,
    pub status_lockdown_solid_fg: RgbaColor,
    pub status_info_bg: RgbaColor,
    pub status_info_border: RgbaColor,
    pub status_info_fg: RgbaColor,
    pub status_neutral_bg: RgbaColor,
    pub status_neutral_border: RgbaColor,
    pub status_neutral_fg: RgbaColor,
}

impl ThemePalette {
    fn from_raw(raw: &RawThemeColors) -> Result<Self, TokenError> {
        Ok(Self {
            bg_canvas: RgbaColor::from_hex(&raw.bg_canvas)?,
            bg_surface: RgbaColor::from_hex(&raw.bg_surface)?,
            bg_elevated: RgbaColor::from_hex(&raw.bg_elevated)?,
            bg_subtle: RgbaColor::from_hex(&raw.bg_subtle)?,
            bg_overlay: RgbaColor::from_hex(&raw.bg_overlay)?,
            text_primary: RgbaColor::from_hex(&raw.text_primary)?,
            text_secondary: RgbaColor::from_hex(&raw.text_secondary)?,
            text_muted: RgbaColor::from_hex(&raw.text_muted)?,
            text_inverse: RgbaColor::from_hex(&raw.text_inverse)?,
            border_subtle: RgbaColor::from_hex(&raw.border_subtle)?,
            border_default: RgbaColor::from_hex(&raw.border_default)?,
            border_strong: RgbaColor::from_hex(&raw.border_strong)?,
            focus_ring: RgbaColor::from_hex(&raw.focus_ring)?,
            accent_primary: RgbaColor::from_hex(&raw.accent_primary)?,
            accent_primary_hover: RgbaColor::from_hex(&raw.accent_primary_hover)?,
            accent_primary_fg: RgbaColor::from_hex(&raw.accent_primary_fg)?,
            accent_secondary: RgbaColor::from_hex(&raw.accent_secondary)?,
            accent_secondary_fg: RgbaColor::from_hex(&raw.accent_secondary_fg)?,
            status_protected_bg: RgbaColor::from_hex(&raw.status_protected_bg)?,
            status_protected_border: RgbaColor::from_hex(&raw.status_protected_border)?,
            status_protected_fg: RgbaColor::from_hex(&raw.status_protected_fg)?,
            status_weaker_bg: RgbaColor::from_hex(&raw.status_weaker_bg)?,
            status_weaker_border: RgbaColor::from_hex(&raw.status_weaker_border)?,
            status_weaker_fg: RgbaColor::from_hex(&raw.status_weaker_fg)?,
            status_lockdown_bg: RgbaColor::from_hex(&raw.status_lockdown_bg)?,
            status_lockdown_border: RgbaColor::from_hex(&raw.status_lockdown_border)?,
            status_lockdown_fg: RgbaColor::from_hex(&raw.status_lockdown_fg)?,
            status_lockdown_solid: RgbaColor::from_hex(&raw.status_lockdown_solid)?,
            status_lockdown_solid_fg: RgbaColor::from_hex(&raw.status_lockdown_solid_fg)?,
            status_info_bg: RgbaColor::from_hex(&raw.status_info_bg)?,
            status_info_border: RgbaColor::from_hex(&raw.status_info_border)?,
            status_info_fg: RgbaColor::from_hex(&raw.status_info_fg)?,
            status_neutral_bg: RgbaColor::from_hex(&raw.status_neutral_bg)?,
            status_neutral_border: RgbaColor::from_hex(&raw.status_neutral_border)?,
            status_neutral_fg: RgbaColor::from_hex(&raw.status_neutral_fg)?,
        })
    }
}

/// Complete parsed design tokens and resolved dark/light palettes.
#[derive(Debug, Clone)]
pub struct DesignTokens {
    pub raw: DesignTokensFile,
    pub dark: ThemePalette,
    pub light: ThemePalette,
}

impl DesignTokens {
    /// Load from the embedded `docs/design/ui/design-tokens.toml`.
    pub fn load_embedded() -> Result<Self, TokenError> {
        Self::from_toml_str(DESIGN_TOKENS_TOML)
    }

    pub fn from_toml_str(toml_str: &str) -> Result<Self, TokenError> {
        let raw: DesignTokensFile =
            toml::from_str(toml_str).map_err(|e| TokenError::Parse(e.to_string()))?;
        let dark = ThemePalette::from_raw(&raw.themes.dark.colors)?;
        let light = ThemePalette::from_raw(&raw.themes.light.colors)?;
        Ok(Self { raw, dark, light })
    }

    pub const fn palette(&self, theme: ResolvedTheme) -> &ThemePalette {
        match theme {
            ResolvedTheme::Dark => &self.dark,
            ResolvedTheme::Light => &self.light,
        }
    }
}

/// Spacing scale (px) mirroring `[spacing]` in `design-tokens.toml` on a
/// 4 px grid. Views use these instead of ad-hoc literals so rhythm stays
/// consistent; `tokens_match_constants` keeps them in sync with the TOML.
pub mod space {
    pub const XXS: f32 = 2.0;
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 12.0;
    pub const LG: f32 = 16.0;
    pub const XL: f32 = 24.0;
    pub const XXL: f32 = 32.0;
    pub const XXXL: f32 = 48.0;
    /// `spacing.layout.card_padding_px`.
    pub const CARD_PADDING: f32 = 16.0;
    /// `spacing.layout.section_gap_px`.
    pub const SECTION_GAP: f32 = 20.0;
    /// `spacing.layout.row_gap_px`.
    pub const ROW_GAP: f32 = 10.0;
    /// `spacing.layout.tray_width_px`.
    pub const TRAY_WIDTH: f32 = 320.0;
}

/// Corner radii (px) mirroring `[radii]` in `design-tokens.toml`.
pub mod radius {
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 6.0;
    pub const MD: f32 = 10.0;
    pub const LG: f32 = 14.0;
    pub const XL: f32 = 20.0;
}

/// Opacity applied to disabled, non-interactive content.
pub const DISABLED_OPACITY: f32 = 0.45;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_design_tokens_load_cleanly() {
        let tokens = DesignTokens::load_embedded().expect("design-tokens.toml must parse");
        assert_eq!(tokens.raw.meta.product, "Burrow");
        assert_eq!(tokens.raw.meta.wcag_target, "AA");
        assert_eq!(tokens.raw.spacing.layout.window_min_width_px, 960.0);
        assert_eq!(tokens.raw.spacing.layout.window_min_height_px, 640.0);
        assert_ne!(tokens.dark.bg_canvas, tokens.light.bg_canvas);
    }

    #[test]
    fn reduced_motion_collapses_durations_and_disables_interactive_dither() {
        let tokens = DesignTokens::load_embedded().expect("design-tokens.toml must parse");
        assert_eq!(
            tokens
                .raw
                .motion
                .effective_duration_ms(tokens.raw.motion.normal_ms, false),
            200
        );
        assert_eq!(
            tokens
                .raw
                .motion
                .effective_duration_ms(tokens.raw.motion.normal_ms, true),
            0
        );
        assert!(
            tokens
                .raw
                .texture
                .dither_interactive(ResolvedTheme::Dark, false)
        );
        assert!(
            !tokens
                .raw
                .texture
                .dither_interactive(ResolvedTheme::Dark, true)
        );
    }

    fn luminance(c: RgbaColor) -> f32 {
        let lin = |v: f32| {
            if v <= 0.039_28 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b)
    }

    fn contrast(a: RgbaColor, b: RgbaColor) -> f32 {
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    /// Alpha-composite `fg` over an opaque `bg`.
    fn over(fg: RgbaColor, bg: RgbaColor) -> RgbaColor {
        let mix = |f: f32, b: f32| f * fg.a + b * (1.0 - fg.a);
        RgbaColor {
            r: mix(fg.r, bg.r),
            g: mix(fg.g, bg.g),
            b: mix(fg.b, bg.b),
            a: 1.0,
        }
    }

    /// Body text, labels and status text reach WCAG AA (4.5:1) on every
    /// surface they are drawn on, in both themes; focus rings and strong
    /// borders reach the 3:1 non-text minimum.
    #[test]
    fn both_themes_meet_wcag_aa_contrast() {
        let t = DesignTokens::load_embedded().expect("design-tokens.toml must parse");
        for (name, p) in [("dark", t.dark), ("light", t.light)] {
            let surfaces = [
                ("bg_canvas", p.bg_canvas),
                ("bg_surface", p.bg_surface),
                ("bg_elevated", p.bg_elevated),
                ("bg_subtle", p.bg_subtle),
            ];
            let text = [
                ("text_primary", p.text_primary),
                ("text_secondary", p.text_secondary),
                ("text_muted", p.text_muted),
                ("accent_primary", p.accent_primary),
                ("status_protected_fg", p.status_protected_fg),
                ("status_weaker_fg", p.status_weaker_fg),
                ("status_lockdown_fg", p.status_lockdown_fg),
                ("status_info_fg", p.status_info_fg),
                ("status_neutral_fg", p.status_neutral_fg),
            ];
            for (fname, fg) in text {
                for (bname, bg) in surfaces {
                    let r = contrast(fg, bg);
                    assert!(r >= 4.5, "{name}: {fname} on {bname} is {r:.2}:1");
                }
            }
            // Status text on its own tint, and on a strip (tint at 55 % over canvas).
            for (sname, bg, fg) in [
                ("protected", p.status_protected_bg, p.status_protected_fg),
                ("weaker", p.status_weaker_bg, p.status_weaker_fg),
                ("lockdown", p.status_lockdown_bg, p.status_lockdown_fg),
                ("info", p.status_info_bg, p.status_info_fg),
                ("neutral", p.status_neutral_bg, p.status_neutral_fg),
            ] {
                let strip = over(bg.with_alpha(0.55), p.bg_canvas);
                for (what, b) in [("tint", bg), ("strip", strip)] {
                    let r = contrast(fg, b);
                    assert!(r >= 4.5, "{name}: {sname} text on {what} is {r:.2}:1");
                }
            }
            for (what, fg, bg) in [
                ("primary button", p.accent_primary_fg, p.accent_primary),
                ("primary hover", p.accent_primary_fg, p.accent_primary_hover),
                (
                    "solid lockdown",
                    p.status_lockdown_solid_fg,
                    p.status_lockdown_solid,
                ),
            ] {
                let r = contrast(fg, bg);
                assert!(r >= 4.5, "{name}: {what} label is {r:.2}:1");
            }
            for (bname, bg) in surfaces {
                let r = contrast(p.focus_ring, bg);
                assert!(r >= 3.0, "{name}: focus ring on {bname} is {r:.2}:1");
            }
            // Modal text sits on bg_surface above the scrim; the scrim itself
            // must visibly separate the sheet from the window behind it.
            let scrimmed = over(p.bg_overlay, p.bg_canvas);
            assert!(
                contrast(p.text_primary, p.bg_surface) >= 4.5,
                "{name}: modal text"
            );
            assert!(scrimmed != p.bg_surface, "{name}: scrim");
        }
    }

    #[test]
    fn tokens_match_constants() {
        let t = DesignTokens::load_embedded().expect("design-tokens.toml must parse");
        let sp = &t.raw.spacing;
        assert_eq!(
            [sp.xxs, sp.xs, sp.sm, sp.md, sp.lg, sp.xl, sp.xxl, sp.xxxl],
            [
                space::XXS,
                space::XS,
                space::SM,
                space::MD,
                space::LG,
                space::XL,
                space::XXL,
                space::XXXL
            ]
        );
        assert_eq!(sp.layout.card_padding_px, space::CARD_PADDING);
        assert_eq!(sp.layout.section_gap_px, space::SECTION_GAP);
        assert_eq!(sp.layout.row_gap_px, space::ROW_GAP);
        assert_eq!(sp.layout.tray_width_px, space::TRAY_WIDTH);
        let r = &t.raw.radii;
        assert_eq!(
            [r.xs, r.sm, r.md, r.lg, r.xl],
            [radius::XS, radius::SM, radius::MD, radius::LG, radius::XL]
        );
    }
}
