//! Screen 1: first-run onboarding.

use burrow_core::mode::RoutingMode;
use burrow_proto::convert::optional_routing_mode_from_proto;
use burrow_proto::v1;
use gpui::prelude::FluentBuilder;
use gpui::{AnyElement, Context, Hsla, IntoElement, ParentElement, Styled, Window, div, px};

use crate::assets::BURROW_EMBLEM;
use crate::commands::{REASON_D_ONBOARDING, UiCommand};
use crate::forms::{Availability, ONBOARDING_STEPS};
use crate::state::{AppAction, ServiceHealth, StatusTone, default_settings};
use crate::text::{escape_untrusted_text, login_url_host};
use crate::theme::{ThemePalette, space};
use crate::ui::{self, ButtonKind};
use crate::views::{BurrowApp, widgets};

pub fn render(
    app: &mut BurrowApp,
    palette: &ThemePalette,
    window: &mut Window,
    cx: &mut Context<'_, BurrowApp>,
) -> AnyElement {
    let step = app.vm.onboarding.step;
    let summary = app.vm.security_summary();
    let enabled = summary.mutations_enabled();

    let body: AnyElement = match step {
        1 => rows(vec![
            row(
                palette,
                None,
                "01",
                "The mesh stays inside the VPN",
                "In the default mode, every connection your private network makes travels only through the encrypted VPN tunnel.",
            ),
            row(
                palette,
                None,
                "02",
                "Checked before anything starts",
                "Burrow sets up the firewall and checks it against the live system before the private network is allowed to start.",
            ),
            row(
                palette,
                None,
                "03",
                "If anything fails, traffic stops",
                "When setup or the check fails, traffic stays blocked and the private network is stopped. There is no unprotected fallback.",
            ),
        ]),
        2 => {
            let health = summary.health;
            let svc = match health {
                ServiceHealth::Live => (StatusTone::Protected, "●", "Running and reachable"),
                ServiceHealth::Stale => (
                    StatusTone::Lockdown,
                    "?",
                    "Connected, but not reporting status",
                ),
                ServiceHealth::Connecting => (
                    StatusTone::Neutral,
                    "◐",
                    "Looking for the background service…",
                ),
                ServiceHealth::Offline => {
                    (StatusTone::Lockdown, "■", "Not running or not reachable")
                }
            };
            let st = &app.vm.service_state;
            let vpn = match v1::BlockReason::try_from(st.block_reason) {
                Ok(v1::BlockReason::MullvadDaemonUnavailable) => (
                    StatusTone::Lockdown,
                    "■",
                    "The VPN is not available right now",
                ),
                Ok(v1::BlockReason::ExternalVpnActive) => (
                    StatusTone::Lockdown,
                    "■",
                    burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT,
                ),
                Ok(v1::BlockReason::DeviceShareBlocked) => (
                    StatusTone::Lockdown,
                    "■",
                    crate::state::DEVICE_SHARE_BLOCKED_FALLBACK,
                ),
                _ if health == ServiceHealth::Live => {
                    (StatusTone::Neutral, "○", "No problem reported")
                }
                _ => (
                    StatusTone::Neutral,
                    "○",
                    "Unknown until the service reports",
                ),
            };
            let mesh = match st.tailnet.as_ref() {
                Some(t) if t.tailscaled_running => (
                    StatusTone::Protected,
                    "●",
                    "Running, started after the firewall check passed",
                ),
                Some(_) => (
                    StatusTone::Neutral,
                    "○",
                    "Not running yet: it starts only after the firewall check passes",
                ),
                None => (
                    StatusTone::Neutral,
                    "○",
                    "Unknown until the service reports",
                ),
            };
            let retry = (health != ServiceHealth::Live).then(|| {
                div()
                    .flex()
                    .flex_row()
                    .pl(px(GLYPH_COL + space::LG))
                    .child(ui::button(
                        "onb-retry",
                        "Try again",
                        palette,
                        ButtonKind::Secondary,
                        true,
                        window,
                        cx,
                        |this, _, w, cx| this.send_command(UiCommand::RefreshAll, w, cx),
                    ))
                    .into_any_element()
            });
            let mut list = vec![
                row(palette, Some(svc.0), svc.1, "Background service", svc.2),
                row(palette, Some(vpn.0), vpn.1, "VPN connection", vpn.2),
                row(palette, Some(mesh.0), mesh.1, "Private network", mesh.2),
            ];
            list.extend(retry);
            list.push(
                ui::muted(
                    palette,
                    "This version of the service does not report whether its programs are signed, so Burrow does not claim they are.",
                )
                .into_any_element(),
            );
            rows(list)
        }
        3 => {
            let current = app.vm.settings.as_ref().and_then(|s| {
                optional_routing_mode_from_proto(s.default_mode)
                    .ok()
                    .flatten()
            });
            div()
                .flex()
                .flex_col()
                .gap(px(space::MD))
                .child(widgets::mode_cards(
                    "onb",
                    palette,
                    current,
                    |m| match m {
                        RoutingMode::D => Availability::Unavailable(REASON_D_ONBOARDING),
                        _ => Availability::Available,
                    },
                    |m| {
                        (m == RoutingMode::C).then(|| {
                            "Shielded underlay only (the direct option needs a service update)."
                                .to_string()
                        })
                    },
                    enabled,
                    window,
                    cx,
                    |this, mode, w, cx| {
                        let mut s = default_settings();
                        s.default_mode = v1::RoutingMode::from(mode) as i32;
                        this.send_command(
                            UiCommand::UpdateSettings {
                                settings: s,
                                update_mask: vec!["default_mode".into()],
                                confirm_weaker: false,
                            },
                            w,
                            cx,
                        );
                    },
                ))
                .when(!enabled, |d| {
                    d.child(ui::message(
                        palette,
                        StatusTone::Lockdown,
                        crate::commands::REASON_OFFLINE,
                    ))
                })
                .into_any_element()
        }
        _ => {
            let login = ui::button(
                "onb-tailscale-login",
                "Sign in to the private network",
                palette,
                ButtonKind::Secondary,
                enabled,
                window,
                cx,
                |this, _, w, cx| {
                    this.send_command(
                        UiCommand::TailnetUp {
                            accept_routes: false,
                            shields_up: false,
                        },
                        w,
                        cx,
                    );
                },
            );
            let auth = app
                .vm
                .tailnet_auth_url
                .clone()
                .filter(|u| login_url_host(u).is_some());
            let open = auth.clone().map(|u| {
                ui::button(
                    "onb-open-login",
                    "Open login page",
                    palette,
                    ButtonKind::Secondary,
                    true,
                    window,
                    cx,
                    move |_, _, _, cx| cx.open_url(&u),
                )
            });
            let indent = px(GLYPH_COL + space::LG);
            rows(vec![
                row(
                    palette,
                    None,
                    "01",
                    "VPN account",
                    "For now, sign in with the burrow command-line tool: the app cannot do it yet. Burrow never shows or logs your account number.",
                ),
                div()
                    .flex()
                    .flex_col()
                    .gap(px(space::MD))
                    .child(row(
                        palette,
                        None,
                        "02",
                        "Private network",
                        "Sign in from your browser. Burrow opens the login page and never sees your password.",
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(space::SM))
                            .pl(indent)
                            .child(login)
                            .children(open),
                    )
                    .when_some(auth, |d, u| {
                        let host = login_url_host(&u).unwrap_or_default();
                        d.child(div().pl(indent).child(ui::code(
                            palette,
                            format!("Opens {host}: {}", escape_untrusted_text(&u)),
                        )))
                    })
                    .when(!enabled, |d| {
                        d.child(div().pl(indent).child(ui::message(
                            palette,
                            StatusTone::Neutral,
                            "Available once the background service is running.",
                        )))
                    })
                    .into_any_element(),
                ui::muted(palette, "You can skip this and sign in later from the Tailnet screen.")
                    .into_any_element(),
            ])
        }
    };

    let next = ui::button(
        "onb-next",
        if app.vm.onboarding.is_last() {
            "Finish"
        } else {
            "Continue"
        },
        palette,
        ButtonKind::Primary,
        true,
        window,
        cx,
        |this, _, _, cx| {
            if this.vm.onboarding.is_last() {
                this.dispatch_action(AppAction::OnboardingComplete, cx);
            } else {
                this.dispatch_action(AppAction::OnboardingNext, cx);
            }
        },
    );
    let back = (step > 1).then(|| {
        ui::button(
            "onb-back",
            "Back",
            palette,
            ButtonKind::Ghost,
            true,
            window,
            cx,
            |this, _, _, cx| this.dispatch_action(AppAction::OnboardingBack, cx),
        )
        .h(px(ui::tok::CONTROL_H))
    });

    div()
        .relative()
        .flex()
        .flex_row()
        .flex_1()
        .size_full()
        .min_h(px(560.0))
        .child(
            // Left visual stage: a static centred medallion (no animation).
            div()
                .relative()
                .flex_none()
                .w(gpui::relative(0.42))
                .h_full()
                .flex()
                .items_center()
                .justify_center()
                .overflow_hidden()
                .child(medallion(MEDALLION_PX)),
        )
        .child(
            // Right editorial panel.
            // Every step shares one skeleton: kicker row, display title,
            // lead, hairline, body, hairline, progress + Back / Continue.
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .h_full()
                .justify_center()
                .px(px(space::XXXL))
                .py(px(space::XXL))
                .bg(Hsla::from(palette.bg_canvas))
                .border_l_1()
                .border_color(Hsla::from(palette.border_subtle))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w_full()
                        .max_w(px(620.0))
                        .gap(px(space::XL))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_between()
                                .items_center()
                                .child(ui::label_mono(
                                    palette,
                                    format!(
                                        "BURROW · STEP {step} OF {ONBOARDING_STEPS} · {}",
                                        kicker(step)
                                    ),
                                ))
                                .child(ui::label_mono(
                                    palette,
                                    format!("[ v{} ]", env!("CARGO_PKG_VERSION")),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(space::MD))
                                .child(ui::display(palette, app.vm.onboarding.title()))
                                .child(lead(palette, step)),
                        )
                        .child(ui::hairline(palette))
                        .child(body)
                        .child(ui::hairline(palette))
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .justify_between()
                                .items_center()
                                .gap(px(space::LG))
                                .child(progress_bars(palette, step))
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(space::SM))
                                        .children(back)
                                        .child(next),
                                ),
                        ),
                ),
        )
        .into_any_element()
}

/// Short mono name of each step for the kicker row.
const fn kicker(step: u8) -> &'static str {
    match step {
        1 => "HOW IT WORKS",
        2 => "SERVICE CHECK",
        3 => "DEFAULT MODE",
        _ => "ACCOUNTS",
    }
}

/// One plain-language sentence under the title of each step.
fn lead(palette: &ThemePalette, step: u8) -> AnyElement {
    let text = match step {
        1 => {
            "Burrow keeps your private network inside an always-on VPN, and blocks traffic instead of leaking it."
        }
        2 => {
            "Burrow runs a small background service that sets up the firewall. Here is what it reports right now."
        }
        3 => {
            "Burrow uses this mode every time you connect. You can change it later in Settings; weaker modes ask first."
        }
        _ => {
            "Connect the VPN account and your private network. Both are optional now and can be done later."
        }
    };
    div()
        .max_w(px(540.0))
        .text_size(px(ui::tok::BODY_MD.0 + 1.0))
        .line_height(px(ui::tok::BODY_MD.1 + 2.0))
        .text_color(Hsla::from(palette.text_secondary))
        .child(text)
        .into_any_element()
}

/// Step progress: one thin bar per step (current one longer) plus `n / 4`.
fn progress_bars(palette: &ThemePalette, step: u8) -> AnyElement {
    let mut row = div().flex().flex_row().gap(px(space::XS)).items_center();
    for i in 1..=ONBOARDING_STEPS {
        let on = i <= step;
        row = row.child(
            div()
                .w(px(if i == step { 32.0 } else { 16.0 }))
                .h(px(2.0))
                .rounded(px(1.0))
                .bg(Hsla::from(if on {
                    palette.text_primary
                } else {
                    palette.border_default
                })),
        );
    }
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(space::MD))
        .child(row)
        .child(ui::label_mono(
            palette,
            format!("{step} / {ONBOARDING_STEPS}"),
        ))
        .into_any_element()
}

/// Width of the index / status-glyph column of a [`row`].
const GLYPH_COL: f32 = 24.0;

/// Editorial list row: mono index or tone glyph, then a title and one
/// plain-language line. `tone` colours the glyph (status rows); `None`
/// draws a muted index (`01`, `02`, …).
fn row(
    palette: &ThemePalette,
    tone: Option<StatusTone>,
    glyph: &str,
    title: &str,
    desc: &str,
) -> AnyElement {
    let mark = match tone {
        Some(t) => {
            let (_, _, fg) = ui::tone_colors(palette, t);
            ui::label_mono(palette, glyph.to_string())
                .text_size(px(ui::tok::BODY_MD.0))
                .line_height(px(ui::tok::HEADING_MD.1))
                .text_color(fg)
        }
        None => ui::label_mono(palette, glyph.to_string()).line_height(px(ui::tok::HEADING_MD.1)),
    };
    // Problems read in their tone colour; everything else stays calm.
    let desc_fg = match tone {
        Some(t @ (StatusTone::Lockdown | StatusTone::Weaker)) => ui::tone_colors(palette, t).2,
        _ => Hsla::from(palette.text_secondary),
    };
    div()
        .flex()
        .flex_row()
        .items_start()
        .gap(px(space::LG))
        .child(div().w(px(GLYPH_COL)).flex_none().child(mark))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(px(space::XXS))
                .child(ui::heading(palette, title.to_string()))
                .child(
                    div()
                        .text_size(px(ui::tok::BODY_MD.0))
                        .line_height(px(ui::tok::BODY_MD.1))
                        .text_color(desc_fg)
                        .child(desc.to_string()),
                ),
        )
        .into_any_element()
}

/// Rows separated by hairlines.
fn rows(items: Vec<AnyElement>) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .gap(px(space::LG))
        .children(items)
        .into_any_element()
}

/// Diameter of the onboarding medallion (logical px).
const MEDALLION_PX: f32 = 144.0;

fn hex(hex: u32) -> Hsla {
    gpui::Rgba {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a: 1.0,
    }
    .into()
}

/// Flat emblem medallion: one rounded quad, a ring and the emblem SVG.
fn medallion(diameter: f32) -> AnyElement {
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(diameter))
        .rounded(px(9999.0))
        .bg(hex(0x22_22_22))
        .border(px(2.0))
        .border_color(hex(0x3A_3A_3A))
        .child(
            gpui::svg()
                .path(BURROW_EMBLEM)
                .size(px(diameter * 0.42))
                .text_color(hex(0x4A_4A_4A)),
        )
        .into_any_element()
}
