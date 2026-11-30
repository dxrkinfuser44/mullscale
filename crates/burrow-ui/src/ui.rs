//! Thin widget layer over GPUI and `gpui-component`.
//!
//! This is the only module that imports `gpui-component`, so a GPUI /
//! component upgrade touches one file (`docs/design/ui/gpui-pin.md`). Every
//! widget pairs color with a glyph and text; buttons are keyboard-focusable
//! (`Tab` / `Shift+Tab`, `Enter` / `Space`) with a visible 2 px focus ring.

use std::cell::Cell;

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, BoxShadow, ClickEvent, Context, Div, ElementId, FocusHandle, FontWeight, Hsla,
    InteractiveElement, IntoElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, Window, div, point, px,
};

use crate::state::{StatusBadge, StatusTone};
use crate::theme::{ResolvedTheme, ThemePalette};

pub use gpui_component::Root;
pub use gpui_component::input::{Input as TextInput, InputEvent, InputState};

/// Monospace family for codes, IPs, CIDRs, SSIDs, paths (`code_mono`).
pub const MONO_FAMILY: &str = if cfg!(windows) {
    "Consolas"
} else {
    "DejaVu Sans Mono"
};
/// Editorial serif for onboarding / empty-state display headings only.
pub const DISPLAY_FAMILY: &str = if cfg!(windows) {
    "Georgia"
} else {
    "DejaVu Serif"
};

/// Spacing, radius and type-scale tokens from `design-tokens.toml`, as
/// constants so layout code never uses ad-hoc numbers (a unit test keeps them
/// in sync with the TOML).
pub mod tok {
    pub const SP_XXS: f32 = 2.0;
    pub const SP_XS: f32 = 4.0;
    pub const SP_SM: f32 = 8.0;
    pub const SP_MD: f32 = 12.0;
    pub const SP_LG: f32 = 16.0;
    pub const SP_XL: f32 = 24.0;
    pub const SP_XXL: f32 = 32.0;
    pub const SP_XXXL: f32 = 48.0;

    pub const R_XS: f32 = 4.0;
    pub const R_SM: f32 = 6.0;
    pub const R_MD: f32 = 10.0;
    pub const R_LG: f32 = 14.0;
    pub const R_XL: f32 = 20.0;
    pub const R_PILL: f32 = 9999.0;

    pub const SIDEBAR_W: f32 = 220.0;
    pub const TOPBAR_H: f32 = 48.0;
    pub const CARD_PAD: f32 = 16.0;
    pub const SECTION_GAP: f32 = 20.0;
    pub const ROW_GAP: f32 = 10.0;

    /// (size, line height) pairs of the type scale.
    pub const DISPLAY_XL: (f32, f32) = (36.0, 42.0);
    pub const HEADING_LG: (f32, f32) = (22.0, 28.0);
    pub const HEADING_MD: (f32, f32) = (16.0, 22.0);
    pub const BODY_MD: (f32, f32) = (14.0, 20.0);
    pub const BODY_SM: (f32, f32) = (12.0, 17.0);
    pub const LABEL_MONO: (f32, f32) = (11.0, 16.0);
    pub const CODE_MONO: (f32, f32) = (12.0, 18.0);

    /// Interactive control heights.
    pub const CONTROL_H: f32 = 32.0;
    pub const CONTROL_H_SM: f32 = 28.0;
}

use tok::*;

/// Initialise `gpui-component` once at start-up.
pub fn init(cx: &mut App) {
    gpui_component::init(cx);
}

/// Align `gpui-component`'s theme (used by text inputs) with our tokens.
pub fn sync_component_theme(palette: &ThemePalette, theme: ResolvedTheme, cx: &mut App) {
    let t = gpui_component::Theme::global_mut(cx);
    t.mode = match theme {
        ResolvedTheme::Dark => gpui_component::ThemeMode::Dark,
        ResolvedTheme::Light => gpui_component::ThemeMode::Light,
    };
    t.mono_font_family = MONO_FAMILY.into();
    t.colors.background = palette.bg_elevated.into();
    t.colors.foreground = palette.text_primary.into();
    t.colors.input = palette.border_default.into();
    t.colors.border = palette.border_default.into();
    t.colors.ring = palette.focus_ring.into();
    t.colors.caret = palette.text_primary.into();
    t.colors.muted_foreground = palette.text_muted.into();
    t.colors.popover = palette.bg_elevated.into();
    t.colors.primary = palette.accent_primary.into();
    t.colors.accent = palette.bg_subtle.into();
    t.colors.selection = palette.focus_ring.with_alpha(0.35).into();
}

thread_local! {
    static BACKGROUND_INERT: Cell<bool> = const { Cell::new(false) };
}

/// While a modal is open the window behind it is rendered inert: its buttons
/// are not tab stops, so `Tab` stays inside the modal (focus trap).
pub fn set_background_inert(inert: bool) {
    BACKGROUND_INERT.with(|c| c.set(inert));
}

fn background_inert() -> bool {
    BACKGROUND_INERT.with(Cell::get)
}

pub fn tone_colors(palette: &ThemePalette, tone: StatusTone) -> (Hsla, Hsla, Hsla) {
    let (bg, border, fg) = match tone {
        StatusTone::Protected => (
            palette.status_protected_bg,
            palette.status_protected_border,
            palette.status_protected_fg,
        ),
        StatusTone::Weaker => (
            palette.status_weaker_bg,
            palette.status_weaker_border,
            palette.status_weaker_fg,
        ),
        StatusTone::Lockdown => (
            palette.status_lockdown_bg,
            palette.status_lockdown_border,
            palette.status_lockdown_fg,
        ),
        StatusTone::Info => (
            palette.status_info_bg,
            palette.status_info_border,
            palette.status_info_fg,
        ),
        StatusTone::Neutral => (
            palette.status_neutral_bg,
            palette.status_neutral_border,
            palette.status_neutral_fg,
        ),
    };
    (bg.into(), border.into(), fg.into())
}

fn pill_base(palette: &ThemePalette, tone: StatusTone) -> Div {
    let (bg, border, fg) = tone_colors(palette, tone);
    div()
        .flex()
        .flex_row()
        .flex_none()
        .items_center()
        .gap(px(SP_XS + SP_XXS))
        .h(px(24.0))
        .px(px(SP_MD - SP_XXS))
        .rounded(px(R_PILL))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .text_size(px(LABEL_MONO.0))
        .line_height(px(LABEL_MONO.1))
        .font_family(MONO_FAMILY)
        .font_weight(FontWeight::MEDIUM)
        .whitespace_nowrap()
}

/// Status pill with full text (glyph + text + tone).
pub fn pill(palette: &ThemePalette, badge: &StatusBadge) -> Div {
    pill_base(palette, badge.tone).child(SharedString::from(badge.text()))
}

/// Status pill in its short form (the full text stays as the tooltip).
pub fn pill_short(
    id: impl Into<ElementId>,
    palette: &ThemePalette,
    badge: &StatusBadge,
) -> Stateful<Div> {
    let full = SharedString::from(badge.text());
    pill_base(palette, badge.tone)
        .id(id)
        .child(SharedString::from(badge.short_text()))
        .tooltip(move |window, cx| {
            gpui_component::tooltip::Tooltip::new(full.clone()).build(window, cx)
        })
}

/// Full-width alert/notice strip: editorial (no box), a tone-colored left
/// rule over a faint tone wash. Put long text in [`strip_text`] (or wrap it
/// in a `flex_1().min_w_0()` div) so it wraps instead of overflowing.
pub fn strip(palette: &ThemePalette, tone: StatusTone) -> Div {
    let (bg, border, fg) = tone_colors(palette, tone);
    div()
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .w_full()
        .min_w_0()
        .gap(px(SP_MD))
        .min_h(px(36.0))
        .pl(px(SP_LG))
        .pr(px(SP_MD))
        .py(px(SP_SM))
        .bg(bg.opacity(0.55))
        .border_l_2()
        .border_color(border)
        .text_color(fg)
        .text_size(px(BODY_SM.0 + 1.0))
        .line_height(px(BODY_MD.1 - 2.0))
}

/// [`strip`] holding one wrapping line of text.
pub fn strip_text(palette: &ThemePalette, tone: StatusTone, text: impl Into<SharedString>) -> Div {
    strip(palette, tone).child(div().flex_1().min_w_0().child(text.into()))
}

/// Editorial section block (formerly a boxed card): no fill, no border box,
/// just a hairline rule on top and generous vertical rhythm.
pub fn card(palette: &ThemePalette) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .pt(px(SP_XL))
        .pb(px(SP_SM))
        .gap(px(SP_MD))
        .border_t_1()
        .border_color(Hsla::from(palette.border_subtle))
}

/// Screen root shared by Home, Locations, Tailnet and Settings: one left
/// edge, cover-style header, wide section rhythm.
pub fn page(palette: &ThemePalette, section: &str) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .min_w_0()
        .gap(px(SP_XXL))
        .px(px(SP_XL))
        .child(editorial_header(palette, section))
}

/// Section title row: mono uppercase label left, optional action right.
pub fn section_head(
    palette: &ThemePalette,
    label: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    div()
        .flex()
        .flex_row()
        .justify_between()
        .items_center()
        .gap(px(SP_MD))
        .min_h(px(CONTROL_H_SM))
        .child(label_mono(palette, label))
        .children(action)
}

/// Large editorial serif value (section headline under a mono label).
pub fn value_serif(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .min_w_0()
        .text_size(px(34.0))
        .line_height(px(40.0))
        .font_family(DISPLAY_FAMILY)
        .font_weight(FontWeight::NORMAL)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

/// Definition-list row: fixed-width mono micro-label, then a mono value
/// that wraps inside the remaining width.
pub fn fact(
    palette: &ThemePalette,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
) -> Div {
    div()
        .flex()
        .flex_row()
        .items_baseline()
        .w_full()
        .min_w_0()
        .gap(px(SP_LG))
        .child(
            div()
                .w(px(136.0))
                .flex_none()
                .child(label_mono(palette, label)),
        )
        .child(div().flex_1().min_w_0().child(code(palette, value)))
}

/// Stack of [`fact`] rows.
pub fn facts() -> Div {
    div().flex().flex_col().w_full().min_w_0().gap(px(SP_SM))
}

/// Card header row: mono label left; callers append actions on the right.
pub fn card_header(palette: &ThemePalette, label: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_row()
        .justify_between()
        .items_center()
        .gap(px(SP_SM))
        .min_h(px(CONTROL_H_SM))
        .child(label_mono(palette, label))
}

/// Uppercase mono section label (`label_mono`).
pub fn label_mono(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(LABEL_MONO.0))
        .line_height(px(LABEL_MONO.1))
        .font_family(MONO_FAMILY)
        .font_weight(FontWeight::MEDIUM)
        .text_color(Hsla::from(palette.text_muted))
        .child(text.into())
}

/// `code_mono` value (never case-transformed).
pub fn code(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(CODE_MONO.0))
        .line_height(px(CODE_MONO.1))
        .font_family(MONO_FAMILY)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

pub fn heading(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(HEADING_MD.0))
        .line_height(px(HEADING_MD.1))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

pub fn heading_lg(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(HEADING_LG.0))
        .line_height(px(HEADING_LG.1))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

/// Editorial display heading (onboarding / empty states), `display_xl`.
pub fn display(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(DISPLAY_XL.0))
        .line_height(px(DISPLAY_XL.1))
        .font_family(DISPLAY_FAMILY)
        .font_weight(FontWeight::NORMAL)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

/// Large editorial serif headline for the Home state word only.
pub fn display_hero(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(56.0))
        .line_height(px(62.0))
        .font_family(DISPLAY_FAMILY)
        .font_weight(FontWeight::NORMAL)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

/// Editorial cover headline (Home): the one large word on the page.
pub fn display_cover(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(88.0))
        .line_height(px(92.0))
        .font_family(DISPLAY_FAMILY)
        .font_weight(FontWeight::NORMAL)
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

/// Cover-style mono uppercase micro-label header row:
/// `BURROW ● <SECTION>` left, `[ v0.1.0 ]` right.
pub fn editorial_header(palette: &ThemePalette, section: &str) -> Div {
    div()
        .flex()
        .flex_row()
        .w_full()
        .justify_between()
        .items_center()
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(SP_MD))
                .child(label_mono(palette, "BURROW").text_color(Hsla::from(palette.text_primary)))
                .child(
                    div()
                        .size(px(5.0))
                        .rounded(px(R_PILL))
                        .bg(Hsla::from(palette.accent_primary)),
                )
                .child(label_mono(palette, section.to_uppercase())),
        )
        .child(label_mono(
            palette,
            format!("[ v{} ]", env!("CARGO_PKG_VERSION")),
        ))
}

/// Cover-style footer micro-label row with hairline divider.
pub fn editorial_footer(
    palette: &ThemePalette,
    left: impl Into<SharedString>,
    right: impl Into<SharedString>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .w_full()
        .gap(px(ROW_GAP))
        .pt(px(SP_SM))
        .child(hairline(palette))
        .child(
            div()
                .flex()
                .flex_row()
                .w_full()
                .justify_between()
                .items_center()
                .child(label_mono(palette, left))
                .child(label_mono(palette, right)),
        )
}

/// Thin 1 px editorial hairline divider.
pub fn hairline(palette: &ThemePalette) -> Div {
    div()
        .w_full()
        .h(px(1.0))
        .flex_none()
        .bg(Hsla::from(palette.border_subtle))
}

pub fn body(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(BODY_MD.0))
        .line_height(px(BODY_MD.1))
        .text_color(Hsla::from(palette.text_primary))
        .child(text.into())
}

pub fn muted(palette: &ThemePalette, text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(BODY_SM.0))
        .line_height(px(BODY_SM.1))
        .text_color(Hsla::from(palette.text_secondary))
        .child(text.into())
}

/// Glyph that accompanies every tone (color is never the only signal).
pub const fn tone_glyph(tone: StatusTone) -> &'static str {
    match tone {
        StatusTone::Lockdown => "■",
        StatusTone::Weaker => "▲",
        StatusTone::Info => "ℹ",
        StatusTone::Protected => "●",
        StatusTone::Neutral => "○",
    }
}

/// Inline validation / reason text: glyph + message, tone-colored.
pub fn message(palette: &ThemePalette, tone: StatusTone, text: impl Into<String>) -> Div {
    let (_, _, fg) = tone_colors(palette, tone);
    div()
        .flex()
        .flex_row()
        .gap(px(SP_XS + SP_XXS))
        .text_size(px(BODY_SM.0))
        .line_height(px(BODY_SM.1))
        .text_color(fg)
        .child(div().flex_none().child(tone_glyph(tone)))
        .child(SharedString::from(text.into()))
}

/// Tone-colored text that already carries its own glyph.
pub fn line(palette: &ThemePalette, tone: StatusTone, text: impl Into<String>) -> Div {
    let (_, _, fg) = tone_colors(palette, tone);
    div()
        .text_size(px(BODY_SM.0))
        .line_height(px(BODY_SM.1))
        .text_color(fg)
        .child(SharedString::from(text.into()))
}

/// Button styles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    /// Low-emphasis action (card headers, inline actions): outline only until
    /// hovered, compact height.
    Ghost,
    /// Text-only mono action (top bar): no fill or border until hovered.
    Quiet,
    /// Selected item in a segmented control.
    Selected,
    /// Navigation rail item (`selected` adds the accent marker).
    Nav {
        selected: bool,
    },
    /// Confirms a weakening action.
    Weaker,
    Danger,
}

/// Focus handle for a keyed element (same key as [`button`]).
pub fn focus_handle_for(id: &ElementId, window: &mut Window, cx: &mut App) -> FocusHandle {
    window
        .use_keyed_state(id.clone(), cx, |_, cx| cx.focus_handle())
        .read(cx)
        .clone()
}

/// Resting and hover colours of a button kind (all from palette tokens).
struct ButtonColors {
    bg: Hsla,
    fg: Hsla,
    border: Hsla,
    hover_bg: Hsla,
    hover_border: Hsla,
}

fn button_colors(palette: &ThemePalette, kind: ButtonKind) -> ButtonColors {
    let h = Hsla::from;
    let clear = Hsla::transparent_black();
    match kind {
        ButtonKind::Primary => ButtonColors {
            bg: h(palette.accent_primary),
            fg: h(palette.accent_primary_fg),
            border: h(palette.accent_primary),
            hover_bg: h(palette.accent_primary_hover),
            hover_border: h(palette.accent_primary_hover),
        },
        ButtonKind::Secondary => ButtonColors {
            bg: h(palette.bg_elevated),
            fg: h(palette.text_primary),
            border: h(palette.border_default),
            hover_bg: h(palette.bg_subtle),
            hover_border: h(palette.border_strong),
        },
        ButtonKind::Ghost => ButtonColors {
            bg: clear,
            fg: h(palette.text_secondary),
            border: h(palette.border_default),
            hover_bg: h(palette.bg_subtle),
            hover_border: h(palette.border_strong),
        },
        ButtonKind::Quiet => ButtonColors {
            bg: clear,
            fg: h(palette.text_secondary),
            border: clear,
            hover_bg: h(palette.bg_subtle),
            hover_border: clear,
        },
        ButtonKind::Selected => ButtonColors {
            bg: h(palette.bg_subtle),
            fg: h(palette.text_primary),
            border: h(palette.border_strong),
            hover_bg: h(palette.bg_subtle),
            hover_border: h(palette.border_strong),
        },
        ButtonKind::Nav { selected } => ButtonColors {
            bg: if selected {
                h(palette.bg_subtle)
            } else {
                clear
            },
            fg: if selected {
                h(palette.text_primary)
            } else {
                h(palette.text_secondary)
            },
            border: clear,
            hover_bg: if selected {
                h(palette.bg_subtle)
            } else {
                h(palette.bg_elevated)
            },
            hover_border: clear,
        },
        ButtonKind::Weaker => ButtonColors {
            bg: h(palette.status_weaker_bg),
            fg: h(palette.status_weaker_fg),
            border: h(palette.status_weaker_border),
            hover_bg: h(palette.status_weaker_bg),
            hover_border: h(palette.status_weaker_fg),
        },
        ButtonKind::Danger => ButtonColors {
            bg: h(palette.status_lockdown_bg),
            fg: h(palette.status_lockdown_fg),
            border: h(palette.status_lockdown_border),
            hover_bg: h(palette.status_lockdown_bg),
            hover_border: h(palette.status_lockdown_fg),
        },
    }
}

/// Keyboard-focusable button. `on_click` is attached only when `enabled`;
/// disabled buttons stay visible with muted styling (their reason is shown
/// next to them by the caller).
///
/// States: hover (fill / border step), pressed (dims), keyboard focus (2 px
/// `focus_ring` drawn as a spread shadow, so focusing never shifts layout),
/// disabled (muted text, no fill, not-allowed cursor).
#[allow(clippy::too_many_arguments)]
pub fn button<V: 'static>(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    palette: &ThemePalette,
    kind: ButtonKind,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, V>,
    on_click: impl Fn(&mut V, &ClickEvent, &mut Window, &mut Context<'_, V>) + 'static,
) -> Stateful<Div> {
    let id: ElementId = id.into();
    let focus = focus_handle_for(&id, window, cx);
    let focused = focus.is_focused(window);
    let tab_stop = enabled && !background_inert();
    let c = button_colors(palette, kind);
    let quiet = matches!(kind, ButtonKind::Quiet);
    let compact = matches!(kind, ButtonKind::Ghost) || quiet;
    let nav = matches!(kind, ButtonKind::Nav { .. });
    let selected_nav = matches!(kind, ButtonKind::Nav { selected: true });
    let (bg, fg, border) = if enabled {
        (c.bg, c.fg, c.border)
    } else if nav {
        (c.bg, Hsla::from(palette.text_muted), c.border)
    } else {
        (
            Hsla::transparent_black(),
            Hsla::from(palette.text_muted),
            Hsla::from(palette.border_subtle),
        )
    };
    let ring = Hsla::from(palette.focus_ring);
    let (hover_bg, hover_border) = (c.hover_bg, c.hover_border);
    div()
        .id(id)
        .track_focus(&focus.tab_stop(tab_stop))
        .relative()
        .flex()
        .flex_row()
        .flex_none()
        .items_center()
        .justify_center()
        .gap(px(SP_SM - SP_XXS))
        .h(px(if compact { CONTROL_H_SM } else { CONTROL_H }))
        .min_w(px(CONTROL_H_SM))
        .px(px(if compact {
            SP_MD - SP_XXS
        } else {
            SP_MD + SP_XS
        }))
        .rounded(px(R_SM))
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_color(fg)
        .text_size(px(if quiet {
            LABEL_MONO.0
        } else if compact {
            BODY_SM.0
        } else {
            13.0
        }))
        .line_height(px(if quiet { LABEL_MONO.1 } else { BODY_MD.1 - 2.0 }))
        .when(quiet, |b| b.font_family(MONO_FAMILY).px(px(SP_SM)))
        .font_weight(
            if matches!(kind, ButtonKind::Primary | ButtonKind::Quiet) || selected_nav {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            },
        )
        .whitespace_nowrap()
        .when(focused, |b| {
            b.shadow(vec![BoxShadow {
                color: ring,
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(0.0),
                spread_radius: px(2.0),
            }])
        })
        .when(kind == ButtonKind::Selected, |b| {
            b.font_weight(FontWeight::SEMIBOLD)
        })
        .when(selected_nav, |b| {
            // Accent marker on the leading edge of the selected rail item.
            b.child(
                div()
                    .absolute()
                    .left(px(0.0))
                    .top(px(SP_SM))
                    .bottom(px(SP_SM))
                    .w(px(2.0))
                    .rounded(px(R_PILL))
                    .bg(Hsla::from(palette.accent_primary)),
            )
        })
        .map(|b| {
            if enabled {
                b.cursor_pointer()
                    .hover(move |s| s.bg(hover_bg).border_color(hover_border))
                    .active(|s| s.opacity(0.82))
                    .on_click(cx.listener(on_click))
            } else {
                b.cursor_not_allowed()
            }
        })
        .child(label.into())
}

// Checkbox: `☑`/`☐` + label (never pre-checked by the widget).
#[allow(clippy::too_many_arguments)]
pub fn checkbox<V: 'static>(
    id: impl Into<ElementId>,
    checked: bool,
    label: impl Into<String>,
    palette: &ThemePalette,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, V>,
    on_toggle: impl Fn(&mut V, &ClickEvent, &mut Window, &mut Context<'_, V>) + 'static,
) -> Stateful<Div> {
    let label = label.into();
    button(
        id,
        format!("{} {label}", if checked { "☑" } else { "☐" }),
        palette,
        if checked {
            ButtonKind::Selected
        } else {
            ButtonKind::Secondary
        },
        enabled,
        window,
        cx,
        on_toggle,
    )
    .justify_start()
}

/// Toggle with visible `ON` / `OFF` text.
#[allow(clippy::too_many_arguments)]
pub fn toggle<V: 'static>(
    id: impl Into<ElementId>,
    label: &str,
    on: bool,
    palette: &ThemePalette,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, V>,
    on_toggle: impl Fn(&mut V, &ClickEvent, &mut Window, &mut Context<'_, V>) + 'static,
) -> Stateful<Div> {
    button(
        id,
        format!("{label}: {}", if on { "● ON" } else { "○ OFF" }),
        palette,
        if on {
            ButtonKind::Selected
        } else {
            ButtonKind::Secondary
        },
        enabled,
        window,
        cx,
        on_toggle,
    )
}

/// Labelled form field wrapper.
pub fn field(
    palette: &ThemePalette,
    label: &str,
    input: impl IntoElement,
    helper: Option<String>,
    error: Option<String>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(label_mono(palette, label.to_uppercase()))
        .child(input)
        .when_some(helper, |d, h| d.child(muted(palette, h)))
        .when_some(error, |d, e| {
            d.child(message(palette, StatusTone::Lockdown, e))
        })
}

/// Modal overlay (scrim + centered sheet). The sheet occludes the window.
///
/// Editorial sheet: a 2 px tone rule on top, a mono header row (tone glyph
/// and title left, `ESC` hint right), a hairline, then the content. Callers
/// end `content` with [`modal_footer`] so the primary action sits bottom
/// right, after Cancel.
pub fn modal(
    palette: &ThemePalette,
    width: f32,
    header_tone: StatusTone,
    header: impl Into<String>,
    content: Vec<AnyElement>,
) -> Div {
    let (_, border, fg) = tone_colors(palette, header_tone);
    let header_fg = if header_tone == StatusTone::Neutral {
        Hsla::from(palette.text_primary)
    } else {
        fg
    };
    let rule = if header_tone == StatusTone::Neutral {
        Hsla::from(palette.border_strong)
    } else {
        border
    };
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .bg(Hsla::from(palette.bg_overlay))
        .child(
            div()
                .id("modal-panel")
                .occlude()
                .flex()
                .flex_col()
                .w(px(width))
                .max_h(px(640.0))
                .overflow_y_scroll()
                .rounded(px(R_SM))
                .bg(Hsla::from(palette.bg_surface))
                .border_1()
                .border_color(Hsla::from(palette.border_default))
                .shadow(vec![BoxShadow {
                    color: Hsla::from(palette.bg_canvas.with_alpha(0.5)),
                    offset: point(px(0.0), px(16.0)),
                    blur_radius: px(48.0),
                    spread_radius: px(0.0),
                }])
                .child(div().h(px(2.0)).w_full().flex_none().bg(rule))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(SP_MD))
                        .px(px(SP_XL))
                        .pt(px(SP_LG))
                        .pb(px(SP_MD))
                        .child(
                            label_mono(palette, SharedString::from(header.into()))
                                .text_color(header_fg),
                        )
                        .child(label_mono(palette, "ESC")),
                )
                .child(div().px(px(SP_XL)).child(hairline(palette)))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(SP_LG))
                        .px(px(SP_XL))
                        .pt(px(SP_LG))
                        .pb(px(SP_XL))
                        .children(content),
                ),
        )
}

/// Modal action row: hairline, then a hint on the left and the buttons on
/// the right (pass Cancel first, the primary action last).
pub fn modal_footer(
    palette: &ThemePalette,
    hint: Option<SharedString>,
    buttons: Vec<AnyElement>,
) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(px(SP_LG))
        .pt(px(SP_XS))
        .child(hairline(palette))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(SP_MD))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .children(hint.map(|h| muted(palette, h))),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_none()
                        .gap(px(SP_SM))
                        .children(buttons),
                ),
        )
        .into_any_element()
}
