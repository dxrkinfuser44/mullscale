//! Unix-socket listener with per-connection `SO_PEERCRED` authentication
//! (Linux).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Sleep;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

use super::acl::{AccessPolicy, Peer, Role, supplementary_groups};
use crate::process::{SocketState, probe_socket};

/// Maximum concurrent client connections.
pub const MAX_CONNECTIONS: usize = 64;
/// Maximum concurrent connections of one non-operator uid.
pub const MAX_NON_OPERATOR_PER_UID: usize = 8;
/// Maximum concurrent connections of all non-operators together; the rest of
/// [`MAX_CONNECTIONS`] is reserved for operators.
pub const MAX_NON_OPERATOR_TOTAL: usize = 32;
/// Time a non-operator has to send its first complete request headers.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// BEGIN portable logic
/// Connection counts of non-operator peers.
#[derive(Debug, Default, Clone)]
struct Quota(Arc<Mutex<HashMap<u32, usize>>>);

/// Releases one counted connection on drop.
#[derive(Debug)]
struct QuotaGuard {
    quota: Quota,
    uid: u32,
}

impl Quota {
    fn try_acquire(&self, uid: u32) -> Option<QuotaGuard> {
        let mut counts = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let total: usize = counts.values().sum();
        let own = counts.get(&uid).copied().unwrap_or(0);
        if total >= MAX_NON_OPERATOR_TOTAL || own >= MAX_NON_OPERATOR_PER_UID {
            return None;
        }
        counts.insert(uid, own + 1);
        Some(QuotaGuard {
            quota: self.clone(),
            uid,
        })
    }
}

impl Drop for QuotaGuard {
    fn drop(&mut self) {
        let mut counts = self.quota.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = counts.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.uid);
            }
        }
    }
}

/// Length of the HTTP/2 client connection preface.
const PREFACE_LEN: usize = 24;

/// Watches the bytes a client sends until its first header block is complete.
/// It only counts frames; the HTTP/2 stack does the validation.
#[derive(Debug)]
struct FirstRequest {
    preface_left: usize,
    header: [u8; 9],
    header_len: usize,
    payload_left: usize,
    ends_headers: bool,
}

impl FirstRequest {
    fn new() -> Self {
        Self {
            preface_left: PREFACE_LEN,
            header: [0; 9],
            header_len: 0,
            payload_left: 0,
            ends_headers: false,
        }
    }

    /// Consumes received bytes; `true` once the header block has arrived.
    fn feed(&mut self, mut data: &[u8]) -> bool {
        const HEADERS: u8 = 0x1;
        const CONTINUATION: u8 = 0x9;
        const END_HEADERS: u8 = 0x4;
        let skip = self.preface_left.min(data.len());
        self.preface_left -= skip;
        data = &data[skip..];
        while !data.is_empty() {
            if self.header_len < self.header.len() {
                let n = (self.header.len() - self.header_len).min(data.len());
                self.header[self.header_len..self.header_len + n].copy_from_slice(&data[..n]);
                self.header_len += n;
                data = &data[n..];
                if self.header_len < self.header.len() {
                    break;
                }
                let [a, b, c, kind, flags, ..] = self.header;
                self.payload_left = u32::from_be_bytes([0, a, b, c]) as usize;
                self.ends_headers =
                    matches!(kind, HEADERS | CONTINUATION) && flags & END_HEADERS != 0;
            }
            let n = self.payload_left.min(data.len());
            self.payload_left -= n;
            data = &data[n..];
            if self.payload_left == 0 {
                if self.ends_headers {
                    return true;
                }
                self.header_len = 0;
            }
        }
        false
    }
}
// END portable logic

/// Pending handshake deadline of a non-operator connection.
#[derive(Debug)]
struct Handshake {
    deadline: Pin<Box<Sleep>>,
    seen: FirstRequest,
}

/// An accepted, authenticated connection.
#[derive(Debug)]
pub struct AuthedStream {
    inner: UnixStream,
    peer: Peer,
    handshake: Option<Handshake>,
    _quota: Option<QuotaGuard>,
    _permit: OwnedSemaphorePermit,
}

impl Connected for AuthedStream {
    type ConnectInfo = Peer;
    fn connect_info(&self) -> Peer {
        self.peer
    }
}

impl AsyncRead for AuthedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(h) = &mut this.handshake
            && h.deadline.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "client sent no request before the handshake deadline",
            )));
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Some(h) = &mut this.handshake
            && matches!(polled, Poll::Ready(Ok(())))
            && h.seen.feed(&buf.filled()[before..])
        {
            this.handshake = None;
        }
        polled
    }
}

impl AsyncWrite for AuthedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Binds the API socket: removes a *stale* socket (refuses a live one or
/// anything else), binds (the process umask must already be 0o077), then sets
/// the group, if there is one, and mode 0660 (0666 with `public_read`).
///
/// Without an operator group no chown is made and the socket stays
/// `root:root`, so only root can mutate.
pub async fn bind(path: &Path, gid: Option<u32>, public_read: bool) -> io::Result<UnixListener> {
    match probe_socket(path).await? {
        SocketState::Absent => {}
        SocketState::Stale => std::fs::remove_file(path)?,
        SocketState::Live => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another server is listening on the socket",
            ));
        }
        SocketState::NotASocket => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path exists and is not a socket",
            ));
        }
    }
    let listener = UnixListener::bind(path)?;
    if let Some(gid) = gid {
        std::os::unix::fs::chown(path, None, Some(gid))?;
    }
    let mode = if public_read { 0o666 } else { 0o660 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Accept loop yielding only authenticated connections. Rejected peers are
/// dropped immediately; accept errors are logged and never end the stream.
pub fn incoming(
    listener: UnixListener,
    policy: AccessPolicy,
) -> ReceiverStream<io::Result<AuthedStream>> {
    let (tx, rx) = mpsc::channel(16);
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let quota = Quota::default();
    tokio::spawn(async move {
        loop {
            let permit = match Arc::clone(&limit).acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            let stream = match listener.accept().await {
                Ok((s, _)) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let cred = match stream.peer_cred() {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "no peer credentials; dropping connection");
                    continue;
                }
            };
            let pid = cred.pid();
            let groups = pid
                .map(|p| supplementary_groups(p, cred.uid()))
                .unwrap_or_default();
            let Some(role) = policy.role_for(cred.uid(), cred.gid(), &groups) else {
                tracing::warn!(
                    uid = cred.uid(),
                    gid = cred.gid(),
                    ?pid,
                    "unauthorized client rejected"
                );
                continue;
            };
            let (guard, handshake) = if role == Role::Operator {
                (None, None)
            } else {
                let Some(guard) = quota.try_acquire(cred.uid()) else {
                    tracing::debug!(uid = cred.uid(), "connection quota exceeded");
                    continue;
                };
                let handshake = Handshake {
                    deadline: Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT)),
                    seen: FirstRequest::new(),
                };
                (Some(guard), Some(handshake))
            };
            tracing::debug!(uid = cred.uid(), ?pid, ?role, "client connected");
            let peer = Peer {
                uid: cred.uid(),
                gid: cred.gid(),
                pid,
                role,
            };
            let authed = AuthedStream {
                inner: stream,
                peer,
                handshake,
                _quota: guard,
                _permit: permit,
            };
            if tx.send(Ok(authed)).await.is_err() {
                return;
            }
        }
    });
    ReceiverStream::new(rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_stream::StreamExt;

    fn tempdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("burrow-ln-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    // BEGIN portable tests
    fn frame(kind: u8, flags: u8, len: usize) -> Vec<u8> {
        let mut f = (len as u32).to_be_bytes()[1..].to_vec();
        f.extend_from_slice(&[kind, flags, 0, 0, 0, 1]);
        f.extend(vec![0; len]);
        f
    }

    #[test]
    fn first_request_needs_a_complete_header_block() {
        let mut opening = vec![b'P'; PREFACE_LEN];
        opening.extend(frame(0x4, 0, 6)); // SETTINGS
        opening.extend(frame(0x8, 0, 4)); // WINDOW_UPDATE
        let mut seen = FirstRequest::new();
        assert!(!seen.feed(&opening));
        // HEADERS without END_HEADERS, then the CONTINUATION ending it.
        assert!(!seen.feed(&frame(0x1, 0, 3)));
        let last = frame(0x9, 0x4, 5);
        for b in &last[..last.len() - 1] {
            assert!(!seen.feed(std::slice::from_ref(b)));
        }
        assert!(seen.feed(&last[last.len() - 1..]));

        let mut one_go = opening.clone();
        one_go.extend(frame(0x1, 0x4, 0));
        assert!(FirstRequest::new().feed(&one_go));
    }

    #[test]
    fn quota_is_per_uid_with_a_total_cap() {
        let q = Quota::default();
        let mut held: Vec<_> = (0..MAX_NON_OPERATOR_PER_UID)
            .map(|_| q.try_acquire(1000).unwrap())
            .collect();
        assert!(q.try_acquire(1000).is_none());
        let mut uid = 1001;
        while held.len() < MAX_NON_OPERATOR_TOTAL {
            match q.try_acquire(uid) {
                Some(g) => held.push(g),
                None => uid += 1,
            }
        }
        assert!(q.try_acquire(9999).is_none());
        held.pop();
        assert!(q.try_acquire(9999).is_some());
        held.clear();
        assert!(q.0.lock().unwrap().is_empty());
    }
    // END portable tests

    #[tokio::test]
    async fn live_socket_is_kept_and_stale_one_replaced() {
        let d = tempdir("live");
        let path = d.join("s.sock");
        let first = bind(&path, None, false).await.unwrap();
        let again = bind(&path, None, false).await.unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o660);
        drop(first);
        drop(bind(&path, None, false).await.unwrap());
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"x").unwrap();
        assert!(bind(&path, None, false).await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn silent_non_operator_is_cut_off_and_quota_enforced() {
        if nix::unistd::geteuid().is_root() {
            // Root is always an operator; there is no non-operator to test.
            return;
        }
        let d = tempdir("quota");
        let path = d.join("s.sock");
        let listener = bind(&path, None, true).await.unwrap();
        let mut accepted = incoming(
            listener,
            AccessPolicy {
                operator_gid: None,
                public_read: true,
                service_uid: u32::MAX - 1,
            },
        );
        let mut clients = Vec::new();
        let mut server = Vec::new();
        for _ in 0..MAX_NON_OPERATOR_PER_UID {
            clients.push(UnixStream::connect(&path).await.unwrap());
            server.push(accepted.next().await.unwrap().unwrap());
        }
        let mut extra = UnixStream::connect(&path).await.unwrap();
        let mut buf = [0u8; 1];
        assert!(matches!(extra.read(&mut buf).await, Ok(0) | Err(_)));

        let mut stream = server.pop().unwrap();
        let mut client = clients.pop().unwrap();
        client.write_all(b"PRI").await.unwrap();
        let mut got = [0u8; 3];
        stream.read_exact(&mut got).await.unwrap();
        tokio::time::pause();
        let err = stream.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let _ = std::fs::remove_dir_all(&d);
    }
}
