//! Shared composite widgets: `ModeCard` (§5.2), `ProtocolSettingsGroup`
//! (§5.5), alert strips.

use std::rc::Rc;

use burrow_core::mode::RoutingMode;
use burrow_core::profile::{Obfuscation, ProtocolSettings};
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, Context, Hsla, InteractiveElement, IntoElement, ParentElement, SharedString,
    Styled, Window, div, px,
};

use crate::forms::Availability;
use crate::state::{AlertLine, StatusBadge, StatusTone, ui_mode_description, ui_mode_name};
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind};
use crate::views::BurrowApp;

type ModeHandler =
    Rc<dyn Fn(&mut BurrowApp, RoutingMode, &mut Window, &mut Context<'_, BurrowApp>)>;

/// Radio-card list of modes in canonical order with per-mode availability.
#[allow(clippy::too_many_arguments)]
pub fn mode_cards(
    id_prefix: &'static str,
    palette: &ThemePalette,
    selected: Option<RoutingMode>,
    availability: impl Fn(RoutingMode) -> Availability,
    extra: impl Fn(RoutingMode) -> Option<String>,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
    on_select: impl Fn(&mut BurrowApp, RoutingMode, &mut Window, &mut Context<'_, BurrowApp>) + 'static,
) -> AnyElement {
    let on_select: ModeHandler = Rc::new(on_select);
    let mut col = div().flex().flex_col().gap(px(space::SM));
    for mode in crate::state::MODE_ORDER {
        let avail = availability(mode);
        let is_sel = selected == Some(mode);
        let weaker = mode.is_weaker_than_default();
        // Hairline under each row, like every other list; a weaker mode
        // keeps the amber rule.
        let rule = if weaker {
            palette.status_weaker_border
        } else {
            palette.border_subtle
        };
        let mut title = format!(
            "{} MODE {} · {}",
            if is_sel { "◉" } else { "○" },
            mode.as_str(),
            ui_mode_name(mode)
        );
        if mode == RoutingMode::A {
            title.push_str(" · RECOMMENDED");
        }
        if weaker {
            title.push_str(" · ▲ WEAKER");
        }
        let handler = on_select.clone();
        let can_click = enabled && avail.is_available() && !is_sel;
        let btn = ui::button(
            SharedString::from(format!("{id_prefix}-mode-{}", mode.as_str())),
            title,
            palette,
            if is_sel {
                ButtonKind::Selected
            } else if weaker {
                ButtonKind::Weaker
            } else {
                ButtonKind::Secondary
            },
            can_click,
            window,
            cx,
            move |this, _, w, cx| handler(this, mode, w, cx),
        )
        // A text row, not a boxed control: no fill or outline (the focus
        // ring and the ◉ / ○ marker still show focus and selection).
        .justify_start()
        .px(px(0.0))
        .bg(Hsla::transparent_black())
        .border_color(Hsla::transparent_black())
        .hover(|s| s.bg(Hsla::transparent_black()).border_color(Hsla::transparent_black()));
        col = col.child(
            div()
                .flex()
                .flex_col()
                .gap(px(space::SM))
                // Editorial row separated by a hairline, as in the other
                // lists (profiles, peers); no boxed card or outlined title.
                .py(px(space::MD))
                .border_b_1()
                .border_color(Hsla::from(rule))
                .when(can_click, |d| {
                    let hover_border = palette.border_strong;
                    d.hover(move |s| s.border_color(Hsla::from(hover_border)))
                })
                .when(!avail.is_available() || !enabled, |d| {
                    d.opacity(crate::theme::DISABLED_OPACITY)
                })
                .child(btn)
                .child(ui::muted(palette, ui_mode_description(mode)))
                .when_some(extra(mode), |d, e| {
                    d.child(ui::message(palette, StatusTone::Info, e))
                })
                .when_some(avail.reason(), |d, r| {
                    d.child(ui::message(
                        palette,
                        StatusTone::Neutral,
                        format!("Unavailable: {r}"),
                    ))
                }),
        );
    }
    col.into_any_element()
}

type ProtocolHandler =
    Rc<dyn Fn(&mut BurrowApp, ProtocolSettings, &mut Window, &mut Context<'_, BurrowApp>)>;

/// Protocol / obfuscation / PQ / DAITA controls. `UNSPECIFIED` is never sent.
#[allow(clippy::too_many_arguments)]
pub fn protocol_group(
    id_prefix: &'static str,
    palette: &ThemePalette,
    current: ProtocolSettings,
    helper: &str,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
    on_change: impl Fn(&mut BurrowApp, ProtocolSettings, &mut Window, &mut Context<'_, BurrowApp>)
    + 'static,
) -> AnyElement {
    let on_change: ProtocolHandler = Rc::new(on_change);
    let mut obfs_row = div().flex().flex_row().flex_wrap().gap(px(space::SM));
    for (o, label) in [
        (Obfuscation::Auto, "Auto"),
        (Obfuscation::Off, "Off"),
        (Obfuscation::Udp2Tcp, "UDP2TCP"),
        (Obfuscation::Shadowsocks, "Shadowsocks"),
        (Obfuscation::Quic, "QUIC"),
    ] {
        let h = on_change.clone();
        let sel = current.obfuscation == o;
        obfs_row = obfs_row.child(ui::button(
            SharedString::from(format!("{id_prefix}-obfs-{label}")),
            if sel {
                format!("◉ {label}")
            } else {
                format!("○ {label}")
            },
            palette,
            if sel {
                ButtonKind::Selected
            } else {
                ButtonKind::Secondary
            },
            enabled && !sel,
            window,
            cx,
            move |this, _, w, cx| {
                h(
                    this,
                    ProtocolSettings {
                        obfuscation: o,
                        ..current
                    },
                    w,
                    cx,
                );
            },
        ));
    }
    let h_pq = on_change.clone();
    let pq = ui::toggle(
        SharedString::from(format!("{id_prefix}-pq")),
        "Quantum-resistant",
        current.quantum_resistant,
        palette,
        enabled,
        window,
        cx,
        move |this, _, w, cx| {
            h_pq(
                this,
                ProtocolSettings {
                    quantum_resistant: !current.quantum_resistant,
                    ..current
                },
                w,
                cx,
            );
        },
    );
    let h_daita = on_change;
    let daita = ui::toggle(
        SharedString::from(format!("{id_prefix}-daita")),
        "DAITA",
        current.daita,
        palette,
        enabled,
        window,
        cx,
        move |this, _, w, cx| {
            h_daita(
                this,
                ProtocolSettings {
                    daita: !current.daita,
                    ..current
                },
                w,
                cx,
            );
        },
    );
    div()
        .flex()
        .flex_col()
        .gap(px(space::SM))
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::SM))
                .items_center()
                .child(ui::label_mono(palette, "PROTOCOL"))
                .child(ui::code(palette, "WireGuard (only option)")),
        )
        .child(ui::label_mono(palette, "OBFUSCATION"))
        .child(obfs_row)
        .child(
            div()
                .flex()
                .flex_row()
                .gap(px(space::SM))
                .child(pq)
                .child(daita),
        )
        .when(current != ProtocolSettings::STRONGEST, |d| {
            d.child(ui::message(
                palette,
                StatusTone::Info,
                "Below default strength (not a weaker mode; no confirmation needed)",
            ))
        })
        .child(ui::muted(palette, helper.to_string()))
        .into_any_element()
}

/// Alert strip with its action buttons.
pub fn alert_strip(
    idx: usize,
    palette: &ThemePalette,
    line: &AlertLine,
    enabled: bool,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let mut actions = div().flex().flex_row().flex_none().gap(px(space::SM));
    for (j, action) in line.actions.iter().copied().enumerate() {
        actions = actions.child(ui::button(
            SharedString::from(format!("alert-{idx}-{j}")),
            action.label(),
            palette,
            ButtonKind::Secondary,
            enabled || matches!(action, crate::state::AlertAction::InspectMode),
            window,
            cx,
            move |this, _, w, cx| this.alert_action(action, w, cx),
        ));
    }
    ui::strip(palette, line.tone)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(SharedString::from(line.text.clone())),
        )
        .child(actions)
        .into_any_element()
}

/// Badge row helper.
pub fn badge(palette: &ThemePalette, b: &StatusBadge) -> AnyElement {
    ui::pill(palette, b).into_any_element()
}

/// The one inline service-status line of a non-Home screen, shown while
/// burrow-service is offline or not reporting (the top-bar protection pill
/// is hidden then, so status appears exactly once per screen; see
/// `docs/design/ui/screens.md`, "Service status: once per screen").
pub fn offline_notice(palette: &ThemePalette, enabled: bool) -> Option<AnyElement> {
    (!enabled).then(|| {
        ui::message(
            palette,
            StatusTone::Lockdown,
            crate::commands::REASON_OFFLINE,
        )
        .into_any_element()
    })
}
