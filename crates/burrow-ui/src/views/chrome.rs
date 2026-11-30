//! Window chrome around the screens: the top status bar and the navigation
//! rail (`screens.md` §2.1).
//!
//! The top bar is deliberately quiet: one mono label row
//! (emblem + `BURROW`; the page header names the section), plain status text for the normal states and a
//! boxed pill only for warnings (weaker setting, exit-node mismatch), so a
//! pill always means "look here". Every item sits on the same 28 px control
//! height so mono labels share one baseline.

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, Context, Div, Hsla, IntoElement, ParentElement, SharedString, Styled, Window, div,
    px, svg,
};

use crate::assets::BURROW_EMBLEM;
use crate::state::{AppAction, Screen, SettingsTab, StatusBadge, StatusTone, network_chip};
use crate::theme::{ThemeMode, ThemePalette};
use crate::ui::{self, ButtonKind, tok};
use crate::views::BurrowApp;

/// Glyph + mono label in the badge's tone, without a box: the calm form of
/// a status badge.
fn status_text(palette: &ThemePalette, badge: &StatusBadge, short: bool) -> Div {
    let (_, _, fg) = ui::tone_colors(palette, badge.tone);
    div()
        .flex()
        .flex_row()
        .flex_none()
        .items_center()
        .h(px(tok::CONTROL_H_SM))
        .text_size(px(tok::LABEL_MONO.0))
        .line_height(px(tok::LABEL_MONO.1))
        .font_family(ui::MONO_FAMILY)
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(fg)
        .whitespace_nowrap()
        .child(SharedString::from(if short {
            badge.short_text()
        } else {
            badge.text()
        }))
}

/// 1 × 14 px vertical hairline between top-bar groups.
fn divider(palette: &ThemePalette) -> Div {
    div()
        .w(px(1.0))
        .h(px(14.0))
        .flex_none()
        .bg(Hsla::from(palette.border_default))
}

/// Show the main window again (after "Open window" in the tray): restores
/// it from minimised / closed-to-tray and gives it focus.
pub(super) fn bring_to_front(cx: &mut gpui::App) {
    cx.activate(true);
    // Deferred: the caller is usually mid-update of the app entity.
    cx.defer(|cx| {
        for handle in cx.windows() {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
    });
}

impl BurrowApp {
    pub(super) fn render_top_bar(
        &mut self,
        palette: &ThemePalette,
        summary: &crate::state::SecuritySummary,
        narrow: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let warn_pill = |id: &'static str, b: &StatusBadge| -> AnyElement {
            if narrow {
                ui::pill_short(id, palette, b).into_any_element()
            } else {
                ui::pill(palette, b).into_any_element()
            }
        };
        let net = network_chip(&self.vm.service_state);
        let theme_label = match self.vm.theme_mode {
            ThemeMode::Dark => "◐ DARK",
            ThemeMode::Light => "◑ LIGHT",
            ThemeMode::FollowOs => "◒ SYSTEM",
        };
        let theme_btn = ui::button(
            "topbar-theme",
            theme_label,
            palette,
            ButtonKind::Quiet,
            true,
            window,
            cx,
            |this, _, _, cx| this.dispatch_action(AppAction::ToggleTheme, cx),
        );
        let help_btn = ui::button(
            "topbar-help",
            "? F1",
            palette,
            ButtonKind::Quiet,
            true,
            window,
            cx,
            |this, _, w, cx| {
                this.open_modal_focus("close-shortcuts", w, cx);
                this.dispatch_action(AppAction::ToggleShortcutsHelp, cx);
            },
        );
        let net_btn = ui::button(
            "topbar-network",
            if narrow { net.short_text() } else { net.text() },
            palette,
            ButtonKind::Quiet,
            true,
            window,
            cx,
            |this, _, w, cx| this.navigate(Screen::Settings(SettingsTab::NetworkProfiles), w, cx),
        );

        // Status appears once per screen: Home shows protection in its hero;
        // while the service is offline every other screen shows one inline
        // notice instead (`widgets::offline_notice`, screens.md).
        let show_protection =
            !matches!(self.vm.active_screen, Screen::Home) && summary.mutations_enabled();

        div()
            .flex()
            .flex_row()
            .flex_none()
            .h(px(tok::TOPBAR_H))
            .px(px(tok::SP_LG))
            .gap(px(tok::SP_LG))
            .justify_between()
            .items_center()
            .bg(Hsla::from(palette.bg_surface))
            .border_b_1()
            .border_color(Hsla::from(palette.border_subtle))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(tok::SP_MD))
                    .min_w_0()
                    .overflow_hidden()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_none()
                            .items_center()
                            .gap(px(tok::SP_SM))
                            .child(
                                svg()
                                    .path(BURROW_EMBLEM)
                                    .size(px(16.0))
                                    .text_color(Hsla::from(palette.text_primary)),
                            )
                            .child(
                                ui::label_mono(palette, "BURROW")
                                    .text_color(Hsla::from(palette.text_primary)),
                            ),
                    )
                    .child(divider(palette))
                    .when(show_protection, |row| {
                        row.child(status_text(palette, &summary.protection_badge, narrow))
                    })
                    .child(status_text(palette, &summary.lockdown_badge, narrow))
                    .when_some(summary.weaker_pill.as_ref(), |row, w| {
                        row.child(warn_pill("tb-weaker", w))
                    })
                    .when_some(summary.exit_node_mismatch.as_ref(), |row, _| {
                        row.child(warn_pill(
                            "tb-mismatch",
                            &StatusBadge::new(
                                "▲",
                                "EXIT NODE SET OUTSIDE MODE D",
                                StatusTone::Weaker,
                            )
                            .with_short("EXIT NODE MISMATCH"),
                        ))
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_none()
                    .items_center()
                    .gap(px(tok::SP_XS))
                    .child(net_btn)
                    .child(divider(palette))
                    .child(theme_btn)
                    .child(help_btn),
            )
            .into_any_element()
    }

    pub(super) fn render_rail(
        &mut self,
        palette: &ThemePalette,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let active = self.vm.active_screen;
        let suspended = self.vm.suspended_rule_count();
        let mut items: Vec<AnyElement> = vec![
            ui::label_mono(palette, "NAVIGATE")
                .px(px(tok::SP_MD))
                .pt(px(tok::SP_XS))
                .pb(px(tok::SP_SM))
                .into_any_element(),
        ];
        for (id, label, shortcut, screen) in [
            ("nav-home", "Home", "Ctrl 1", Screen::Home),
            ("nav-locations", "Locations", "Ctrl 2", Screen::Locations),
            ("nav-tailnet", "Tailnet", "Ctrl 3", Screen::Tailnet),
            (
                "nav-settings",
                "Settings",
                "Ctrl 4",
                Screen::Settings(SettingsTab::General),
            ),
        ] {
            let selected = match (screen, active) {
                (Screen::Settings(_), Screen::Settings(_)) => true,
                (a, b) => a == b,
            };
            items.push(
                ui::button(
                    id,
                    label,
                    palette,
                    ButtonKind::Nav { selected },
                    true,
                    window,
                    cx,
                    move |this, _, w, cx| this.navigate(screen, w, cx),
                )
                .justify_between()
                .w_full()
                .child(ui::label_mono(palette, shortcut))
                .into_any_element(),
            );
            if let (Screen::Settings(_), Screen::Settings(current)) = (screen, active) {
                let mut sub = div()
                    .flex()
                    .flex_col()
                    .gap(px(tok::SP_XXS))
                    .ml(px(tok::SP_MD))
                    .pl(px(tok::SP_XS))
                    .border_l_1()
                    .border_color(Hsla::from(palette.border_subtle));
                for tab in SettingsTab::ALL {
                    let label = if tab == SettingsTab::SplitTunnel && suspended > 0 {
                        format!("{} · ▲ {suspended}", tab.label())
                    } else {
                        tab.label().to_string()
                    };
                    sub = sub.child(
                        ui::button(
                            SharedString::from(format!("nav-sub-{}", tab.label())),
                            label,
                            palette,
                            ButtonKind::Nav {
                                selected: tab == current,
                            },
                            true,
                            window,
                            cx,
                            move |this, _, w, cx| {
                                this.navigate(Screen::Settings(tab), w, cx);
                            },
                        )
                        .h(px(tok::CONTROL_H_SM))
                        .text_size(px(tok::BODY_SM.0 + 1.0))
                        .justify_start()
                        .w_full(),
                    );
                }
                items.push(sub.into_any_element());
            } else if let (Screen::Settings(_), _) = (screen, active)
                && suspended > 0
            {
                items.push(
                    div()
                        .pl(px(tok::SP_MD))
                        .child(ui::pill(
                            palette,
                            &StatusBadge::new(
                                "▲",
                                format!("{suspended} SUSPENDED"),
                                StatusTone::Info,
                            ),
                        ))
                        .into_any_element(),
                );
            }
        }

        let leak = match &self.vm.leak_report {
            Some(r) if r.passed => StatusBadge::new(
                "●",
                "0 leaks · verified this session",
                StatusTone::Protected,
            ),
            Some(_) => StatusBadge::new("■", "Leak check FAILED", StatusTone::Lockdown),
            None => StatusBadge::new("○", "No leak check run yet", StatusTone::Neutral),
        };

        div()
            .flex()
            .flex_col()
            .flex_none()
            .w(px(tok::SIDEBAR_W))
            .p(px(tok::SP_MD))
            .gap(px(tok::SP_XXS))
            .bg(Hsla::from(palette.bg_surface))
            .border_r_1()
            .border_color(Hsla::from(palette.border_subtle))
            .children(items)
            .child(
                div()
                    .mt_auto()
                    .pt(px(tok::SP_MD))
                    .px(px(tok::SP_XS))
                    .border_t_1()
                    .border_color(Hsla::from(palette.border_subtle))
                    .flex()
                    .flex_col()
                    .gap(px(tok::SP_SM))
                    .child(ui::line(palette, leak.tone, leak.text()))
                    .child(ui::label_mono(
                        palette,
                        format!("[ v{} ]", env!("CARGO_PKG_VERSION")),
                    )),
            )
            .into_any_element()
    }
}
