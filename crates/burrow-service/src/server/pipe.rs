//! Named-pipe listener with an explicit DACL and per-connection client
//! identity (Windows). Counterpart of the Unix [`super::listener`].
//!
//! Layers (all must pass):
//!
//! 1. **DACL** ([`burrow_winsys::pipe_sddl`]): protected; LocalSystem and
//!    Administrators full control; interactive users only with
//!    `--allow-public-read`; network logons denied. The first instance is
//!    created with `FILE_FLAG_FIRST_PIPE_INSTANCE` so a squatted pipe name
//!    makes start-up fail instead of sharing a pipe with an impostor.
//! 2. **Remote clients** are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).
//! 3. **Connection**: the client's process token decides the role
//!    ([`AccessPolicy::role_for_windows`]); a client without a role is
//!    disconnected before any HTTP/2 byte is processed.
//! 4. **Per RPC**: unchanged ([`super::acl::authorize`]).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

use super::acl::{AccessPolicy, Peer};
/// Maximum concurrent client connections.
pub const MAX_CONNECTIONS: usize = 64;

/// An accepted, authenticated pipe connection.
#[derive(Debug)]
pub struct AuthedPipe {
    inner: NamedPipeServer,
    peer: Peer,
    _permit: OwnedSemaphorePermit,
}

impl Connected for AuthedPipe {
    type ConnectInfo = Peer;
    fn connect_info(&self) -> Peer {
        self.peer
    }
}

impl AsyncRead for AuthedPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AuthedPipe {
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

/// Creates the first pipe instance. Fails if the name already exists.
pub fn bind(name: &str, public_read: bool) -> io::Result<NamedPipeServer> {
    burrow_winsys::create_pipe(name, &burrow_winsys::pipe_sddl(public_read), true)
}

/// Accept loop yielding only authenticated connections.
pub fn incoming(
    name: String,
    first: NamedPipeServer,
    policy: AccessPolicy,
) -> ReceiverStream<io::Result<AuthedPipe>> {
    let (tx, rx) = mpsc::channel(16);
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let sddl = burrow_winsys::pipe_sddl(policy.public_read);
    tokio::spawn(async move {
        let mut server = first;
        loop {
            let permit = match Arc::clone(&limit).acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            if let Err(e) = server.connect().await {
                tracing::warn!(error = %e, "pipe connect failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                // The instance may be unusable; replace it.
                match burrow_winsys::create_pipe(&name, &sddl, false) {
                    Ok(s) => server = s,
                    Err(e) => tracing::error!(error = %e, "cannot recreate pipe instance"),
                }
                continue;
            }
            // Create the next instance before handing this one off so the
            // name never disappears (which would let another process
            // create it).
            let next = loop {
                match burrow_winsys::create_pipe(&name, &sddl, false) {
                    Ok(s) => break s,
                    Err(e) => {
                        tracing::error!(error = %e, "cannot create pipe instance; retrying");
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                }
            };
            let conn = std::mem::replace(&mut server, next);
            let ident = match burrow_winsys::client_identity(&conn) {
                Ok(i) => i,
                Err(e) => {
                    tracing::warn!(error = %e, "no client identity; dropping connection");
                    continue;
                }
            };
            let Some(role) = policy.role_for_windows(ident.privileged) else {
                tracing::warn!(pid = ident.pid, "unauthorized pipe client rejected");
                continue;
            };
            tracing::debug!(pid = ident.pid, ?role, "client connected");
            let peer = Peer::windows(ident.pid, ident.privileged, role);
            let authed = AuthedPipe {
                inner: conn,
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
