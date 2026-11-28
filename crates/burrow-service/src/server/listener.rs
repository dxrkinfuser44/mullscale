//! Unix-socket listener with per-connection `SO_PEERCRED` authentication
//! (Linux).

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

use super::acl::{AccessPolicy, Peer, supplementary_groups};

/// Maximum concurrent client connections.
pub const MAX_CONNECTIONS: usize = 64;

/// An accepted, authenticated connection.
#[derive(Debug)]
pub struct AuthedStream {
    inner: UnixStream,
    peer: Peer,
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
        Pin::new(&mut self.inner).poll_read(cx, buf)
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

/// Binds the API socket: removes a stale *socket* (refuses anything else),
/// binds (the process umask must already be 0o077), then sets
/// `root:<gid>` and mode 0660 (0666 with `public_read`).
pub fn bind(path: &Path, gid: Option<u32>, public_read: bool) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path exists and is not a socket",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::os::unix::fs::chown(path, None, gid)?;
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
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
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
                _permit: permit,
            };
            if tx.send(Ok(authed)).await.is_err() {
                return;
            }
        }
    });
    ReceiverStream::new(rx)
}
