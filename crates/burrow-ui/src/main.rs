//! Binary entry point for the unprivileged Burrow desktop app.

use std::time::Instant;

use gpui::{
    AppContext, Application, Bounds, Size, TitlebarOptions, WindowBounds, WindowOptions, px,
};

use burrow_ui::assets::BurrowAssets;
use burrow_ui::ipc::{IpcEndpoint, IpcServiceHandle};
use burrow_ui::theme::DesignTokens;
use burrow_ui::tray::TrayController;
use burrow_ui::ui;
use burrow_ui::views::shell::AppShell;
use burrow_ui::views::{BurrowApp, bind_keys};

/// `BURROW_UI_STARTUP=1` prints how long each start-up phase took and the
/// time to the first presented frame (`BURROW_UI_STARTUP=exit` also quits
/// right after that frame, for scripted cold-start measurements).
fn startup_trace() -> Option<bool> {
    std::env::var("BURROW_UI_STARTUP")
        .ok()
        .map(|v| v.eq_ignore_ascii_case("exit"))
}

fn main() {
    let t0 = Instant::now();
    let trace = startup_trace();
    let mark = move |phase: &str| {
        if trace.is_some() {
            eprintln!(
                "startup: {phase:<14} {:>7.1} ms",
                t0.elapsed().as_secs_f64() * 1e3
            );
        }
    };

    // The IPC client starts connecting on its own thread before GPUI and the
    // window exist, so the first `State` usually lands before the first frame.
    let ipc = IpcServiceHandle::spawn(IpcEndpoint::default_for_platform());

    let tokens = match DesignTokens::load_embedded() {
        Ok(t) => t,
        Err(err) => {
            eprintln!("fatal: failed to load design tokens: {err}");
            std::process::exit(1);
        }
    };
    mark("tokens");

    let min_w = tokens.raw.spacing.layout.window_min_width_px;
    let min_h = tokens.raw.spacing.layout.window_min_height_px;

    burrow_ui::perf::spawn_reporter();
    let app = Application::new().with_assets(BurrowAssets);
    mark("platform");
    app.run(move |cx| {
        ui::init(cx);
        bind_keys(cx);
        mark("init");

        // Created on the main thread, where GPUI runs the platform event loop.
        let tray = TrayController::try_new();
        mark("tray");

        let bounds = Bounds::centered(None, Size::new(px(min_w + 240.0), px(min_h + 120.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(Size::new(px(min_w), px(min_h))),
            // Without a title the window reads "Unnamed Window" in the
            // window list and taskbar; app_id names it for Linux docks.
            titlebar: Some(TitlebarOptions {
                title: Some("Burrow".into()),
                ..Default::default()
            }),
            app_id: Some("burrow".into()),
            ..Default::default()
        };

        // With a tray icon, closing the window keeps the app (and its
        // protection status) in the tray: the window is minimised, which
        // stops all rendering, and "Open window" brings it back. Without a
        // tray host, closing quits as usual.
        let close_to_tray = tray.is_available();
        let opened = cx.open_window(options, |window, cx| {
            if close_to_tray {
                window.on_window_should_close(cx, |window, _| {
                    window.minimize_window();
                    false
                });
            }
            let app = cx.new(|cx| BurrowApp::new(tokens.clone(), ipc, tray, window, cx));
            let shell = cx.new(|cx| AppShell::new(app, cx));
            if trace.is_some() {
                window.on_next_frame(move |_, cx| {
                    mark("first frame");
                    if trace == Some(true) {
                        cx.quit();
                    }
                });
            }
            cx.new(|cx| ui::Root::new(shell, window, cx))
        });
        mark("window");
        if let Err(err) = opened {
            eprintln!("fatal: failed to open window: {err}");
            cx.quit();
        }
    });
}
