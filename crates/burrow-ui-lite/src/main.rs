//! `burrow-lite` entry point.

use std::time::Instant;

use gpui::{
    AppContext, Application, Bounds, IntoElement, Render, Size, WindowBounds, WindowKind,
    WindowOptions, div, point, px,
};

use burrow_ui::ipc::{IpcEndpoint, IpcServiceHandle};
use burrow_ui::tray::TrayController;
use burrow_ui_lite::app::{LiteApp, bind_keys, show_window};

fn main() {
    let t0 = Instant::now();
    // `BURROW_LITE_STARTUP=1` prints the time to the first presented frame;
    // `=exit` also quits right after it (scripted cold-start runs).
    let trace = std::env::var("BURROW_LITE_STARTUP")
        .ok()
        .map(|v| v.eq_ignore_ascii_case("exit"));

    // Connect before the window exists so the first `State` usually lands
    // before the first frame.
    let ipc = IpcServiceHandle::spawn(IpcEndpoint::default_for_platform());

    let mark = move |phase: &str| {
        if trace.is_some() {
            eprintln!(
                "startup: {phase:<11} {:>7.1} ms",
                t0.elapsed().as_secs_f64() * 1e3
            );
        }
    };
    let app = Application::new();
    mark("platform");
    app.run(move |cx| {
        bind_keys(cx);
        let tray = TrayController::try_new();
        mark("tray");
        let app = cx.new(|cx| LiteApp::new(ipc, tray, cx));
        show_window(&app, cx);
        mark("window");
        let tray_available = app.read(cx).tray_available();
        if let Some(quit) = trace {
            for handle in cx.windows() {
                let _ = handle.update(cx, |_, window, _| {
                    window.on_next_frame(move |_, cx| {
                        eprintln!(
                            "startup: first frame {:>7.1} ms",
                            t0.elapsed().as_secs_f64() * 1e3
                        );
                        if quit {
                            cx.quit();
                        }
                    });
                });
            }
        }
        // The anchor costs a window creation; open it after the first frame
        // so it never delays start-up.
        if tray_available {
            for handle in cx.windows() {
                let _ = handle.update(cx, |_, window, _| {
                    window.on_next_frame(|_, cx| cx.defer(open_anchor));
                });
            }
        }
    });
}

/// GPUI on Windows quits when its last window closes. With a tray, a never
/// shown 1×1 pop-up window keeps the app alive while the real window is
/// closed (and its GPU surfaces freed); it never renders after creation.
fn open_anchor(cx: &mut gpui::App) {
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
            point(px(0.), px(0.)),
            Size::new(px(1.), px(1.)),
        ))),
        titlebar: None,
        focus: false,
        show: false,
        kind: WindowKind::PopUp,
        is_movable: false,
        is_resizable: false,
        is_minimizable: false,
        ..Default::default()
    };
    if let Err(err) = cx.open_window(options, |_, cx| cx.new(|_| Anchor)) {
        eprintln!("tray anchor window unavailable: {err}");
    }
}

struct Anchor;

impl Render for Anchor {
    fn render(
        &mut self,
        _: &mut gpui::Window,
        _: &mut gpui::Context<'_, Self>,
    ) -> impl IntoElement {
        div()
    }
}
