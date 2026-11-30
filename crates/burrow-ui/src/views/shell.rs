//! Window shell: a flat canvas-coloured backdrop around the main view.
//!
//! The UI has no animation layers: nothing here schedules redraws. The
//! window repaints only when `BurrowApp` notifies (displayed state changed,
//! input, resize, theme). `BurrowApp` is wrapped in `AnyView::cached`, so a
//! re-render of the shell alone (e.g. on window activation) replays the main
//! view's last layout and paint instead of rebuilding it.

use gpui::{
    AnyView, Context, Entity, Hsla, IntoElement, ParentElement, Render, StyleRefinement, Styled,
    Window, div,
};

use crate::theme::{ResolvedTheme, ThemePalette};
use crate::views::BurrowApp;

/// Top-level window view.
pub struct AppShell {
    app: Entity<BurrowApp>,
}

impl std::fmt::Debug for AppShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppShell").finish_non_exhaustive()
    }
}

impl AppShell {
    pub fn new(app: Entity<BurrowApp>, _cx: &mut Context<'_, Self>) -> Self {
        Self { app }
    }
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
        let (palette, _) = resolve_theme(self.app.read(cx), window);
        div()
            .relative()
            .size_full()
            .bg(Hsla::from(palette.bg_canvas))
            .child(AnyView::from(self.app.clone()).cached(StyleRefinement::default().size_full()))
    }
}
