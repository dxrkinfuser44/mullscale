//! Window shell: splits the window into three sibling layers so animation
//! never re-renders the screen contents.
//!
//! ```text
//! Root (gpui-component)
//! └─ AppShell                     cheap; re-rendered whenever a layer notifies
//!    ├─ Backdrop                  canvas colour + dither texture (timer-driven, <= 20 Hz)
//!    ├─ BurrowApp   (cached view) screens, chrome, modals: re-rendered only on
//!    │                            state changes, input, resize, theme
//!    └─ AnimOverlay               onboarding traces + crossfaded metal objects;
//!                                 the only layer requesting per-display-frame
//!                                 redraws (60 / 120 Hz), and only while
//!                                 something on screen animates
//! ```
//!
//! GPUI marks a notifying view *and its ancestors* dirty, so animated layers
//! must be siblings of the main view, not children. `BurrowApp` is wrapped in
//! `AnyView::cached`, so while only the backdrop or overlay notify, its last
//! layout, prepaint and paint are replayed instead of rebuilt.
//!
//! The overlay is painted after the main view; the main view records where
//! animated elements go (bounds and clip mask) during its prepaint into
//! [`MetalRegistry`], and the overlay reads them in the same frame.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use gpui::{
    AnyElement, AnyView, AppContext, AvailableSpace, Bounds, Context, Entity, Hsla,
    InteractiveElement, IntoElement, MouseDownEvent, MouseMoveEvent, ParentElement, Pixels, Render,
    Rgba, ScrollWheelEvent, StyleRefinement, Styled, Window, canvas, div, fill, point, px, size,
};

use crate::dither_bg::{self, DITHER_SCALE, DitherBackground};
use crate::metal_player::{FrameSample, MetalContext, SampleState};
use crate::state::Screen;
use crate::theme::{ResolvedTheme, ThemePalette};
use crate::views::{BurrowApp, onboarding_traces};

/// Top-level window view.
pub struct AppShell {
    app: Entity<BurrowApp>,
    backdrop: Entity<Backdrop>,
    overlay: Entity<AnimOverlay>,
}

impl std::fmt::Debug for AppShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppShell").finish_non_exhaustive()
    }
}

impl AppShell {
    pub fn new(app: Entity<BurrowApp>, cx: &mut Context<'_, Self>) -> Self {
        let metal = app.read(cx).metal.clone();
        let period = trace_period_secs(app.read(cx));
        Self {
            app,
            backdrop: cx.new(|_| Backdrop::default()),
            overlay: cx.new(|_| AnimOverlay {
                metal,
                trace_period_secs: period,
                tick_scheduled: Rc::new(Cell::new(false)),
            }),
        }
    }
}

fn trace_period_secs(app: &BurrowApp) -> f64 {
    (f64::from(app.tokens.raw.motion.trace_pulse_ms) / 1000.0).max(0.5)
}

/// Resolve the theme the same way `BurrowApp` does.
pub fn resolve_theme(app: &BurrowApp, window: &Window) -> (ThemePalette, ResolvedTheme) {
    let os_dark = matches!(
        window.appearance(),
        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
    );
    let resolved = app.vm.theme_mode.resolve(os_dark);
    (*app.tokens.palette(resolved), resolved)
}

impl Render for AppShell {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        crate::perf::add(crate::perf::Counter::ShellRender, 1);
        let app = self.app.read(cx);
        let (palette, resolved) = resolve_theme(app, window);
        let texture = &app.tokens.raw.texture;
        let props = BackdropProps {
            theme: resolved,
            opacity: texture.dither_opacity(resolved),
            interactive: texture.dither_interactive(resolved, app.vm.reduced_motion),
            // The onboarding stage covers its own area with the trace field.
            visible: !matches!(app.vm.active_screen, Screen::Onboarding),
            canvas: Hsla::from(palette.bg_canvas),
        };
        self.backdrop.update(cx, |b, _| b.props = Some(props));

        div()
            .relative()
            .size_full()
            .bg(Hsla::from(palette.bg_canvas))
            // Input restarts the ambient animation that pauses when idle.
            .capture_key_down(|_, window, _| wake(window))
            .child(input_watcher())
            .child(self.backdrop.clone())
            .child(AnyView::from(self.app.clone()).cached(StyleRefinement::default().size_full()))
            .child(self.overlay.clone())
    }
}

fn wake(window: &mut Window) {
    if crate::anim_clock::note_input() {
        window.refresh();
    }
}

/// Window-wide mouse listeners (hit testing would miss occluded areas).
fn input_watcher() -> impl IntoElement {
    canvas(
        |_, _, _| {},
        |_, (), window: &mut Window, _| {
            window.on_mouse_event(|_: &MouseMoveEvent, _, window, _| wake(window));
            window.on_mouse_event(|_: &MouseDownEvent, _, window, _| wake(window));
            window.on_mouse_event(|_: &ScrollWheelEvent, _, window, _| wake(window));
        },
    )
    .absolute()
    .size_0()
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct BackdropProps {
    theme: ResolvedTheme,
    opacity: f32,
    interactive: bool,
    visible: bool,
    /// Window canvas colour (what a removed dot reveals).
    canvas: Hsla,
}

/// Ambient dither layer. Ticks on a timer on the shared 8 Hz grid (never per
/// display frame) and only while the window is active. Paints a base texture
/// (re-uploaded once per [`crate::dither_bg::DITHER_REBASE_TICKS`] ticks)
/// plus the cells that changed since, as quads.
#[derive(Debug, Default)]
pub struct Backdrop {
    props: Option<BackdropProps>,
    dither: DitherBackground,
    tick_scheduled: bool,
}

impl Render for Backdrop {
    fn render(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let mut frame = None;
        let scale = window.scale_factor();
        let props = self.props.filter(|p| p.visible);
        if let Some(p) = props {
            let vp = window.viewport_size();
            let block = ((DITHER_SCALE as f32) * scale).round().max(1.0) as u32;
            let f = self.dither.update(
                (f32::from(vp.width) * scale).round().max(0.0) as u32,
                (f32::from(vp.height) * scale).round().max(0.0) as u32,
                block,
                p.theme,
                p.opacity,
                p.interactive,
                window.is_window_active() && !crate::anim_clock::is_idle(),
            );
            if let Some(delay) = f.next_in
                && !self.tick_scheduled
            {
                self.tick_scheduled = true;
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(delay).await;
                    let _ = this.update(cx, |b, cx| {
                        b.tick_scheduled = false;
                        cx.notify();
                    });
                })
                .detach();
            }
            frame = Some((f, p));
        }
        let stale = self.dither.drain_stale();
        canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, (), window: &mut Window, _| {
                for old in stale {
                    let _ = window.drop_image(old);
                }
                let Some((frame, p)) = frame else {
                    return;
                };
                if let Some(img) = frame.image {
                    // The texture is in device pixels: paint it 1:1.
                    let sz = img.size(0);
                    let b = Bounds::new(
                        bounds.origin,
                        size(
                            px(sz.width.0 as f32 / scale),
                            px(sz.height.0 as f32 / scale),
                        ),
                    );
                    let _ = window.paint_image(b, Default::default(), img, 0, false);
                }
                let [r, g, b, a] = dither_bg::dot_rgba(p.theme, p.opacity);
                let dot = Hsla::from(Rgba { r, g, b, a });
                let dev = |v: u32| px(v as f32 / scale);
                for patch in frame.patches.iter() {
                    window.paint_quad(fill(
                        Bounds::new(
                            point(
                                bounds.origin.x + dev(patch.x),
                                bounds.origin.y + dev(patch.y),
                            ),
                            size(dev(patch.w), dev(patch.h)),
                        ),
                        if patch.on { dot } else { p.canvas },
                    ));
                }
            },
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full()
    }
}

/// Animated foreground layer: onboarding signal traces and metal objects.
///
/// Redraws are timer-driven on the shared [`crate::anim_clock`] grid: a
/// metal object at its sequence's frame rate (6-8 fps), the onboarding
/// pulses at [`onboarding_traces::PULSE_FPS`]. Only this entity is notified,
/// so a tick re-renders the cheap shell and overlay, never the cached main
/// view. Nothing is scheduled while the window is inactive (activation
/// refreshes the window, which restarts the timer), after
/// [`crate::anim_clock::IDLE_PAUSE_SECS`] without input, or while minimised
/// (GPUI stops drawing, so no render re-arms it).
#[derive(Debug)]
pub struct AnimOverlay {
    metal: MetalContext,
    trace_period_secs: f64,
    tick_scheduled: Rc<Cell<bool>>,
}

impl Render for AnimOverlay {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let metal = self.metal.clone();
        let period = self.trace_period_secs;
        let scheduled = self.tick_scheduled.clone();
        let this = cx.entity().downgrade();
        canvas(
            move |_, window, cx| {
                let registry = metal.registry.borrow();
                let active = window.is_window_active() && !crate::anim_clock::is_idle();
                let mut next: Option<Duration> = None;
                let mut want = |d: Duration| next = Some(next.map_or(d, |n| n.min(d)));
                let mut items: Vec<(gpui::ContentMask<Pixels>, AnyElement)> = Vec::new();

                if let Some(stage) = registry.stage() {
                    let fps = onboarding_traces::PULSE_FPS;
                    // Phase of the current pulse grid point, so frames step evenly.
                    let t = crate::anim_clock::frame_index(fps) as f64 / fps;
                    let phase = ((t / period).fract()) as f32;
                    let el = onboarding_traces::stage_element(stage.bounds, phase, !active);
                    if active {
                        want(crate::anim_clock::until_next(fps));
                    }
                    items.push((stage.mask.clone(), el));
                    place(items.last_mut(), stage.bounds, window, cx);
                }

                for p in registry.placements() {
                    let (sample, state) = metal.library.sample(p.kind, cx);
                    let Some(mut sample) = sample else {
                        continue;
                    };
                    // Stepped, not crossfaded: the frame changes only on the
                    // asset's own grid (see `metal_player`).
                    sample.next = None;
                    if state == SampleState::Animating && active {
                        want(crate::anim_clock::until_next(f64::from(
                            metal.library.frame_rate(p.kind),
                        )));
                    }
                    // `Loading`: the decode task refreshes the window when done.
                    items.push((
                        p.mask.clone(),
                        sample_element(sample, p.bounds.size, p.opacity),
                    ));
                    place(items.last_mut(), p.bounds, window, cx);
                }
                drop(registry);
                if let Some(delay) = next
                    && !scheduled.get()
                {
                    scheduled.set(true);
                    crate::perf::add(crate::perf::Counter::OverlayFrames, 1);
                    let scheduled = scheduled.clone();
                    let this = this.clone();
                    cx.spawn(async move |cx| {
                        cx.background_executor().timer(delay).await;
                        scheduled.set(false);
                        let _ = this.update(cx, |_, cx| cx.notify());
                    })
                    .detach();
                }
                items
            },
            |_, items, window, cx| {
                for (mask, mut el) in items {
                    window.with_content_mask(Some(mask), |window| el.paint(window, cx));
                }
            },
        )
        .absolute()
        .top_0()
        .left_0()
        .size_full()
    }
}

fn place(
    item: Option<&mut (gpui::ContentMask<Pixels>, AnyElement)>,
    bounds: Bounds<Pixels>,
    window: &mut Window,
    cx: &mut gpui::App,
) {
    let Some((mask, el)) = item else {
        return;
    };
    window.with_content_mask(Some(mask.clone()), |window| {
        el.prepaint_as_root(
            point(bounds.origin.x, bounds.origin.y),
            size(
                AvailableSpace::Definite(bounds.size.width),
                AvailableSpace::Definite(bounds.size.height),
            ),
            window,
            cx,
        );
    });
}

/// `base` fully, `next` on top at the crossfade weight.
fn sample_element(sample: FrameSample, sz: gpui::Size<Pixels>, opacity: f32) -> AnyElement {
    let FrameSample { base, next } = sample;
    div()
        .relative()
        .w(sz.width)
        .h(sz.height)
        .opacity(opacity)
        .child(crate::metal_player::image_canvas(Some(base)))
        .children(next.map(|(img, blend)| {
            div()
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .opacity(blend)
                .child(crate::metal_player::image_canvas(Some(img)))
        }))
        .into_any_element()
}
