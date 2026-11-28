//! Child-process helpers shared by the daemon supervisors (Linux).
//!
//! * Children get a scrubbed environment (only what is passed explicitly
//!   plus a fixed `PATH`), `stdin` from `/dev/null`, and their output piped
//!   through the redactor into the service log, line-bounded.
//! * Termination is SIGTERM, a grace period, then SIGKILL.

use std::time::Duration;

#[cfg(unix)]
pub use unix::*;

#[cfg(unix)]
mod unix {
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;

    use burrow_core::redact::Redactor;
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
    use tokio::process::{Child, Command};

    /// Fixed PATH for children (never inherited).
    pub const CHILD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    /// Longest child log line forwarded.
    const MAX_LOG_LINE: usize = 1024;

    /// Spawns `bin args` with exactly `env` (+ PATH).
    pub fn spawn(
        tag: &'static str,
        bin: &Path,
        args: &[std::ffi::OsString],
        env: &[(&str, std::ffi::OsString)],
    ) -> std::io::Result<Child> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn()?;
        if let Some(out) = child.stdout.take() {
            tokio::spawn(forward_lines(tag, out));
        }
        if let Some(err) = child.stderr.take() {
            tokio::spawn(forward_lines(tag, err));
        }
        Ok(child)
    }

    async fn forward_lines<R: AsyncRead + Unpin>(tag: &'static str, r: R) {
        let redactor = Redactor::for_logs();
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let line = crate::mullvad::bounded(&line, MAX_LOG_LINE);
            tracing::debug!(target: "burrow_service::child", child = tag, "{}", redactor.redact(&line).text);
        }
    }

    /// SIGTERM, wait up to `grace`, then SIGKILL. Returns once the child has
    /// been reaped.
    pub async fn terminate(child: &mut Child, grace: Duration) {
        if let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
            if tokio::time::timeout(grace, child.wait()).await.is_ok() {
                return;
            }
        }
        let _ = child.kill().await;
    }
}

/// Exponential backoff state for restarts.
#[derive(Debug, Clone)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    stable_after: Duration,
    attempt: u32,
}

impl Backoff {
    /// New backoff.
    pub fn new(base: Duration, max: Duration, stable_after: Duration) -> Self {
        Self {
            base,
            max,
            stable_after,
            attempt: 0,
        }
    }

    /// Delay before the next start, given how long the previous run lasted
    /// (`None` = first start). A run longer than `stable_after` resets the
    /// backoff.
    pub fn next_delay(&mut self, last_run: Option<Duration>) -> Duration {
        match last_run {
            None => {
                self.attempt = 0;
                Duration::ZERO
            }
            Some(d) if d >= self.stable_after => {
                self.attempt = 1;
                self.base
            }
            Some(_) => {
                self.attempt = self.attempt.saturating_add(1);
                let exp = self.attempt.saturating_sub(1).min(16);
                self.base.saturating_mul(1 << exp).min(self.max)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_resets() {
        let mut b = Backoff::new(
            Duration::from_secs(1),
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        assert_eq!(b.next_delay(None), Duration::ZERO);
        let short = Some(Duration::from_secs(1));
        assert_eq!(b.next_delay(short), Duration::from_secs(1));
        assert_eq!(b.next_delay(short), Duration::from_secs(2));
        assert_eq!(b.next_delay(short), Duration::from_secs(4));
        for _ in 0..10 {
            b.next_delay(short);
        }
        assert_eq!(b.next_delay(short), Duration::from_secs(30));
        assert_eq!(
            b.next_delay(Some(Duration::from_secs(120))),
            Duration::from_secs(1)
        );
    }
}
