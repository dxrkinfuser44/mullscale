//! Child-process helpers shared by the daemon supervisors (Linux).
//!
//! * Children get a scrubbed environment (only what is passed explicitly
//!   plus a fixed `PATH`), `stdin` from `/dev/null`, and their output piped
//!   through the redactor into the service log, line-bounded.
//! * Termination is SIGTERM, a grace period, then SIGKILL.

use std::time::Duration;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

/// Windows: children of the owned backend.
#[cfg(windows)]
mod windows {
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;

    use burrow_core::redact::Redactor;
    use tokio::io::{AsyncRead, BufReader};
    use tokio::process::{Child, Command};

    use super::{LogLine, read_capped_line, render_line};

    /// `CREATE_NO_WINDOW`: no console for the child.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Spawns `bin args` with a scrubbed environment: only `SystemRoot`,
    /// `windir`, `ProgramData`, a fixed `PATH` and `env`.
    pub fn spawn(
        tag: &'static str,
        bin: &Path,
        args: &[std::ffi::OsString],
        env: &[(&str, std::ffi::OsString)],
    ) -> std::io::Result<Child> {
        let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut path = system_root.clone();
        path.push(r"\System32");
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env_clear()
            .env("SystemRoot", &system_root)
            .env("windir", &system_root)
            .env("PATH", path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .kill_on_drop(true);
        if let Some(pd) = std::env::var_os("ProgramData") {
            cmd.env("ProgramData", pd);
        }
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
        let mut reader = BufReader::new(r);
        let mut buf = Vec::new();
        while let Ok(Some(line)) = read_capped_line(&mut reader, &mut buf).await {
            let text = match line {
                LogLine::Complete => render_line(&redactor, &buf),
                LogLine::Oversized => "[oversized line dropped]".to_owned(),
            };
            tracing::debug!(target: "burrow_service::child", child = tag, "{text}");
        }
    }

    /// Terminates the child and waits up to `grace` for it to be reaped.
    /// Returns `true` only if it is confirmed gone. (Windows has no SIGTERM
    /// for a console-less child; tailscaled's state is crash-safe.)
    pub async fn terminate(child: &mut Child, grace: Duration) -> bool {
        matches!(tokio::time::timeout(grace, child.kill()).await, Ok(Ok(())))
            || matches!(child.try_wait(), Ok(Some(_)))
    }
}

#[cfg(unix)]
mod unix {
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;

    use burrow_core::redact::Redactor;
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use tokio::io::{AsyncRead, BufReader};
    use tokio::process::{Child, Command};

    use super::{LogLine, read_capped_line, render_line};

    /// Fixed PATH for children (never inherited).
    pub const CHILD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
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
        let mut reader = BufReader::new(r);
        let mut buf = Vec::new();
        while let Ok(Some(line)) = read_capped_line(&mut reader, &mut buf).await {
            let text = match line {
                LogLine::Complete => render_line(&redactor, &buf),
                LogLine::Oversized => "[oversized line dropped]".to_owned(),
            };
            tracing::debug!(target: "burrow_service::child", child = tag, "{text}");
        }
    }

    /// SIGTERM, wait up to `grace`, then SIGKILL. Returns `true` only if the
    /// child is confirmed reaped.
    pub async fn terminate(child: &mut Child, grace: Duration) -> bool {
        if let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) {
            let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
            if let Ok(status) = tokio::time::timeout(grace, child.wait()).await {
                return status.is_ok();
            }
        }
        // `kill` sends SIGKILL and waits; a process stuck in the kernel must
        // not hang the caller.
        matches!(tokio::time::timeout(grace, child.kill()).await, Ok(Ok(())))
            || matches!(child.try_wait(), Ok(Some(_)))
    }

    /// What is at a Unix socket path.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SocketState {
        /// Nothing there.
        Absent,
        /// A socket file nobody listens on: safe to remove.
        Stale,
        /// A server answers (or may answer): never remove.
        Live,
        /// Something that is not a socket.
        NotASocket,
    }

    /// Probes `path` by connecting to it. An error means the state could not
    /// be determined; callers must then leave the path alone.
    pub async fn probe_socket(path: &Path) -> std::io::Result<SocketState> {
        use std::io::ErrorKind;
        use std::os::unix::fs::FileTypeExt;
        match std::fs::symlink_metadata(path) {
            Ok(m) if !m.file_type().is_socket() => return Ok(SocketState::NotASocket),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(SocketState::Absent),
            Err(e) => return Err(e),
        }
        let connect = tokio::net::UnixStream::connect(path);
        match tokio::time::timeout(Duration::from_secs(2), connect).await {
            // A server that is too busy to accept still owns the socket.
            Ok(Ok(_)) | Err(_) => Ok(SocketState::Live),
            Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => Ok(SocketState::Live),
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Ok(SocketState::Stale),
            Ok(Err(e)) if e.kind() == ErrorKind::NotFound => Ok(SocketState::Absent),
            Ok(Err(e)) => Err(e),
        }
    }
}

/// Longest child log line forwarded (after redaction).
#[cfg(any(unix, windows, test))]
const MAX_LOG_LINE: usize = 1024;
/// Most bytes buffered for one child line; longer lines are dropped whole, so
/// a secret is never cut before the redactor sees it.
#[cfg(any(unix, windows, test))]
const MAX_LINE_READ: usize = 64 * 1024;

#[cfg(any(unix, windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLine {
    /// The buffer holds the whole line.
    Complete,
    /// The line exceeded [`MAX_LINE_READ`] and was discarded.
    Oversized,
}

/// Reads one line into `buf` (without the newline), never buffering more than
/// [`MAX_LINE_READ`] bytes. `None` at end of stream.
#[cfg(any(unix, windows, test))]
async fn read_capped_line<R: tokio::io::AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<LogLine>> {
    use tokio::io::AsyncBufReadExt;
    buf.clear();
    let mut oversized = false;
    let mut any = false;
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let newline = chunk.iter().position(|b| *b == b'\n');
        let part = &chunk[..newline.unwrap_or(chunk.len())];
        if !oversized && buf.len() + part.len() <= MAX_LINE_READ {
            buf.extend_from_slice(part);
        } else {
            oversized = true;
            buf.clear();
        }
        let used = newline.map_or(chunk.len(), |i| i + 1);
        r.consume(used);
        if newline.is_some() {
            break;
        }
    }
    Ok(match (any, oversized) {
        (false, _) => None,
        (true, true) => Some(LogLine::Oversized),
        (true, false) => Some(LogLine::Complete),
    })
}

/// Redacts the whole line, then truncates. The order matters: truncating
/// first would cut a secret so that the patterns no longer match it.
#[cfg(any(unix, windows, test))]
fn render_line(redactor: &burrow_core::redact::Redactor, line: &[u8]) -> String {
    let line = String::from_utf8_lossy(line);
    let redacted = redactor.redact(line.trim_end_matches('\r')).text;
    crate::mullvad::bounded(&redacted, MAX_LOG_LINE)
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
    use burrow_core::redact::Redactor;

    #[test]
    fn secret_straddling_the_limit_is_redacted_before_truncation() {
        let key = format!("{}=", "A".repeat(43));
        for lead in [MAX_LOG_LINE - 2, MAX_LOG_LINE - 20, MAX_LOG_LINE - 42] {
            let line = format!("{} {key} tail", "x".repeat(lead));
            let out = render_line(&Redactor::for_logs(), line.as_bytes());
            assert!(!out.contains("AAAA"), "leaked at {lead}: {out}");
            assert!(out.len() <= MAX_LOG_LINE + '…'.len_utf8());
        }
    }

    #[tokio::test]
    async fn reading_is_capped_per_line() {
        let mut input = vec![b'a'; MAX_LINE_READ + 1];
        input.extend_from_slice(b"\nshort\n");
        input.extend(vec![b'b'; MAX_LINE_READ]);
        input.extend_from_slice(b"\n\xff\nlast");
        let mut r = tokio::io::BufReader::with_capacity(512, input.as_slice());
        let mut buf = Vec::new();
        let mut seen = Vec::new();
        while let Some(line) = read_capped_line(&mut r, &mut buf).await.expect("read") {
            seen.push((line, buf.len()));
        }
        // Invalid UTF-8 does not end the stream.
        assert_eq!(
            seen,
            [
                (LogLine::Oversized, 0),
                (LogLine::Complete, 5),
                (LogLine::Complete, MAX_LINE_READ),
                (LogLine::Complete, 1),
                (LogLine::Complete, 4),
            ]
        );
    }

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
