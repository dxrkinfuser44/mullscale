//! Opt-in render counters (`BURROW_UI_PERF=1`): once per second, prints how
//! often each layer rendered and how long the main view's render took, so
//! the effect of view caching and animation pacing can be measured.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub enum Counter {
    /// `BurrowApp::render` (screens + chrome).
    AppRender,
    /// Total microseconds spent in `BurrowApp::render`.
    AppRenderMicros,
    /// `AppShell::render` (one per presented frame, roughly).
    ShellRender,
    /// Backdrop dither textures generated.
    DitherGenerated,
    /// Animation-overlay frames with something animating.
    OverlayFrames,
}

static COUNTERS: [AtomicU64; 5] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("BURROW_UI_PERF").is_some())
}

#[inline]
pub fn add(c: Counter, n: u64) {
    if enabled() {
        COUNTERS[c as usize].fetch_add(n, Ordering::Relaxed);
    }
}

/// Times a scope into [`Counter::AppRenderMicros`].
#[derive(Debug)]
pub struct RenderTimer(Option<Instant>);

impl RenderTimer {
    pub fn start() -> Self {
        add(Counter::AppRender, 1);
        Self(enabled().then(Instant::now))
    }
}

impl Drop for RenderTimer {
    fn drop(&mut self) {
        if let Some(t) = self.0 {
            add(Counter::AppRenderMicros, t.elapsed().as_micros() as u64);
        }
    }
}

/// Spawn the 1 Hz reporter thread (no-op unless enabled).
pub fn spawn_reporter() {
    if !enabled() {
        return;
    }
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let take = |c: Counter| COUNTERS[c as usize].swap(0, Ordering::Relaxed);
            let renders = take(Counter::AppRender);
            let micros = take(Counter::AppRenderMicros);
            eprintln!(
                "[perf] shell/s={} app_render/s={} app_render_avg_ms={:.2} dither_gen/s={} overlay_anim_frames/s={}",
                take(Counter::ShellRender),
                renders,
                if renders > 0 {
                    micros as f64 / renders as f64 / 1000.0
                } else {
                    0.0
                },
                take(Counter::DitherGenerated),
                take(Counter::OverlayFrames),
            );
        }
    });
}
