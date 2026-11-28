//! Shared animation clock and frame-grid pacing.
//!
//! Every animated layer (dither backdrop, metal objects, onboarding pulses)
//! reads time from one process-wide epoch and schedules its next redraw on a
//! fixed grid (`k / rate_hz` seconds after the epoch). Layers running at the
//! same rate (dither at 8 Hz, an 8 fps metal sequence) therefore wake on the
//! same instants and GPUI presents one frame for both instead of two.
//! Nothing requests per-display-refresh animation frames.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Timers fire a little late rather than early: the slack keeps a wakeup
/// from landing just before its grid point and redrawing the old frame.
const TIMER_SLACK: Duration = Duration::from_millis(2);

fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Seconds since the shared epoch.
pub fn secs() -> f64 {
    epoch().elapsed().as_secs_f64()
}

/// Index of the current frame of a `rate_hz` grid.
pub fn frame_index(rate_hz: f64) -> u64 {
    frame_index_at(secs(), rate_hz)
}

pub fn frame_index_at(t_secs: f64, rate_hz: f64) -> u64 {
    if rate_hz <= 0.0 {
        return 0;
    }
    (t_secs.max(0.0) * rate_hz).floor() as u64
}

/// Time from `t_secs` until the next grid point of a `rate_hz` grid (plus a
/// small slack so the wakeup lands just after it).
pub fn until_next_at(t_secs: f64, rate_hz: f64) -> Duration {
    if rate_hz <= 0.0 {
        return Duration::from_secs(3600);
    }
    let next = (frame_index_at(t_secs, rate_hz) + 1) as f64 / rate_hz;
    Duration::from_secs_f64((next - t_secs).max(0.0)) + TIMER_SLACK
}

/// [`until_next_at`] from now.
pub fn until_next(rate_hz: f64) -> Duration {
    until_next_at(secs(), rate_hz)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_points_are_shared_between_equal_rates() {
        let d = until_next_at(1.01, 8.0);
        // Next 8 Hz grid point after 1.01 s is 1.125 s.
        assert!((d.as_secs_f64() - (0.115 + 0.002)).abs() < 1e-6);
        assert_eq!(frame_index_at(1.124, 8.0), 8);
        assert_eq!(frame_index_at(1.126, 8.0), 9);
    }

    #[test]
    fn zero_rate_never_ticks() {
        assert_eq!(frame_index_at(10.0, 0.0), 0);
        assert!(until_next_at(10.0, 0.0) >= Duration::from_secs(60));
    }
}
