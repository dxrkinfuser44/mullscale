//! Named-pipe listener with an explicit owner and DACL and per-connection
//! client identity (Windows). Counterpart of the Unix `listener`.
//!
//! Layers (all must pass):
//!
//! 1. **Owner and DACL** ([`burrow_winsys::pipe_sddl`]): owned by
//!    LocalSystem, which clients check before sending anything; protected
//!    DACL; LocalSystem and Administrators full control; interactive users
//!    only with `--allow-public-read`, and never the right to create a pipe
//!    instance; network logons denied. The first instance is created with
//!    `FILE_FLAG_FIRST_PIPE_INSTANCE` so a squatted pipe name makes start-up
//!    fail instead of sharing a pipe with an impostor.
//! 2. **Remote clients** are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).
//! 3. **Connection**: the *connection's* token, obtained by impersonation
//!    after the first bytes arrive, decides the role
//!    ([`AccessPolicy::role_for_windows`]); a client that sends nothing in
//!    time, cannot be identified or has no role is disconnected before any
//!    byte reaches HTTP/2.
//! 4. **Per RPC**: unchanged ([`super::acl::authorize`]).

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;

use super::acl::{AccessPolicy, Peer, Role};

/// Maximum concurrent client connections.
pub const MAX_CONNECTIONS: usize = 64;
/// Maximum concurrent connections from one Windows user.
pub const MAX_CONNECTIONS_PER_USER: usize = 8;
/// Time a new connection has to send its first bytes.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
/// Most bytes read before identification; replayed to the server.
const PREFIX_LEN: usize = 64;

/// Pipe instances needed to serve `connections`: one per connection, one
/// left listening so the name never disappears and the accept loop never
/// wedges, and one spare.
const fn instances_for(connections: usize) -> usize {
    connections + 2
}

// Named pipes allow at most 254 instances through tokio.
const _: () = assert!(instances_for(MAX_CONNECTIONS) < 255);

/// An accepted, authenticated pipe connection.
#[derive(Debug)]
pub struct AuthedPipe {
    inner: NamedPipeServer,
    /// Bytes read for identification, not yet handed to the server.
    prefix: Vec<u8>,
    replayed: usize,
    peer: Peer,
    _permit: OwnedSemaphorePermit,
    _user_permit: UserPermit,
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
        let this = &mut *self;
        if this.replayed < this.prefix.len() {
            let rest = &this.prefix[this.replayed..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.replayed += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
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

/// A bound pipe: the first instance plus what is needed to create more.
#[derive(Debug)]
pub struct PipeListener {
    name: String,
    sddl: String,
    max_connections: usize,
    handshake_deadline: Duration,
    first: NamedPipeServer,
}

#[derive(Debug, Default)]
struct UserQuota {
    counts: Mutex<HashMap<String, usize>>,
}

impl UserQuota {
    fn acquire(self: &Arc<Self>, sid: &str) -> Option<UserPermit> {
        let mut counts = self.counts.lock().ok()?;
        let count = counts.entry(sid.to_owned()).or_default();
        if *count >= MAX_CONNECTIONS_PER_USER {
            return None;
        }
        *count += 1;
        Some(UserPermit {
            quota: Arc::clone(self),
            sid: sid.to_owned(),
        })
    }
}

#[derive(Debug)]
struct UserPermit {
    quota: Arc<UserQuota>,
    sid: String,
}

impl Drop for UserPermit {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.quota.counts.lock()
            && let Some(count) = counts.get_mut(&self.sid)
        {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.sid);
            }
        }
    }
}

impl PipeListener {
    fn with_sddl(name: &str, sddl: String, max_connections: usize) -> io::Result<Self> {
        let first = burrow_winsys::create_pipe(name, &sddl, true, instances_for(max_connections))?;
        Ok(Self {
            name: name.to_owned(),
            sddl,
            max_connections,
            handshake_deadline: HANDSHAKE_DEADLINE,
            first,
        })
    }
}

/// Creates the first pipe instance. Fails if the name already exists, or if
/// the caller is neither LocalSystem nor an elevated administrator (the
/// owner is SYSTEM or Administrators, see `pipe_owner_sddl_for`).
pub fn bind(name: &str, public_read: bool) -> io::Result<PipeListener> {
    let me = burrow_winsys::current_user_sid()?;
    PipeListener::with_sddl(
        name,
        burrow_winsys::pipe_sddl_for(&me, public_read),
        MAX_CONNECTIONS,
    )
}

/// Reads the first bytes, then identifies the connection. `None` drops it.
async fn authenticate(
    mut conn: NamedPipeServer,
    // `None`: an owner-only pipe, whose DACL already admits only this user.
    policy: Option<AccessPolicy>,
    permit: OwnedSemaphorePermit,
    user_quota: Arc<UserQuota>,
    deadline: Duration,
) -> Option<AuthedPipe> {
    let mut prefix = vec![0u8; PREFIX_LEN];
    match tokio::time::timeout(deadline, conn.read(&mut prefix)).await {
        Ok(Ok(n)) if n > 0 => prefix.truncate(n),
        _ => {
            tracing::debug!("pipe client sent nothing; dropping connection");
            return None;
        }
    }
    // Synchronous: impersonation never spans an await point.
    let ident = match burrow_winsys::client_identity(&conn) {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = %e, "no client identity; dropping connection");
            return None;
        }
    };
    let role = match &policy {
        Some(policy) => policy.role_for_windows(ident.privileged),
        None => Some(Role::Operator),
    };
    let Some(role) = role else {
        tracing::warn!(pid = ident.pid, "unauthorized pipe client rejected");
        return None;
    };
    let Some(user_permit) = user_quota.acquire(&ident.user_sid) else {
        tracing::warn!(pid = ident.pid, "per-user pipe connection limit reached");
        return None;
    };
    tracing::debug!(pid = ident.pid, ?role, "client connected");
    Some(AuthedPipe {
        inner: conn,
        prefix,
        replayed: 0,
        peer: Peer::windows(ident.pid, ident.privileged, role),
        _permit: permit,
        _user_permit: user_permit,
    })
}

/// Creates the first instance of a pipe that only the user `sid` (this
/// process's user) can open. Used by the unprivileged harness.
pub fn bind_user(name: &str, sid: &str) -> io::Result<PipeListener> {
    PipeListener::with_sddl(name, burrow_winsys::user_pipe_sddl(sid), MAX_CONNECTIONS)
}

/// Accept loop yielding only authenticated connections.
pub fn incoming(
    listener: PipeListener,
    policy: AccessPolicy,
) -> ReceiverStream<io::Result<AuthedPipe>> {
    accept(listener, Some(policy))
}

/// Accept loop for a [`bind_user`] pipe: the user is the operator. Never use
/// it on a pipe with a wider DACL.
pub fn incoming_owner(listener: PipeListener) -> ReceiverStream<io::Result<AuthedPipe>> {
    accept(listener, None)
}

fn accept(
    listener: PipeListener,
    policy: Option<AccessPolicy>,
) -> ReceiverStream<io::Result<AuthedPipe>> {
    let PipeListener {
        name,
        sddl,
        max_connections,
        handshake_deadline,
        first,
    } = listener;
    let (tx, rx) = mpsc::channel(16);
    let limit = Arc::new(Semaphore::new(max_connections));
    let user_quota = Arc::new(UserQuota::default());
    let instances = instances_for(max_connections);
    tokio::spawn(async move {
        let mut server = first;
        loop {
            let permit = tokio::select! {
                p = Arc::clone(&limit).acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => return,
                },
                () = tx.closed() => return,
            };
            let connected = tokio::select! {
                r = server.connect() => r,
                () = tx.closed() => return,
            };
            if let Err(e) = connected {
                tracing::warn!(error = %e, "pipe connect failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                // The instance may be unusable; replace it.
                match burrow_winsys::create_pipe(&name, &sddl, false, instances) {
                    Ok(s) => server = s,
                    Err(e) => tracing::error!(error = %e, "cannot recreate pipe instance"),
                }
                continue;
            }
            // Create the next instance before handing this one off so the
            // name never disappears (which would let another process
            // create it).
            let next = loop {
                match burrow_winsys::create_pipe(&name, &sddl, false, instances) {
                    Ok(s) => break s,
                    Err(e) => {
                        tracing::error!(error = %e, "cannot create pipe instance; retrying");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            };
            let conn = std::mem::replace(&mut server, next);
            // Off the accept loop: a silent client must not delay others.
            let policy = policy.clone();
            let tx = tx.clone();
            let user_quota = Arc::clone(&user_quota);
            tokio::spawn(async move {
                if let Some(authed) =
                    authenticate(conn, policy, permit, user_quota, handshake_deadline).await
                {
                    let _ = tx.send(Ok(authed)).await;
                }
            });
        }
    });
    ReceiverStream::new(rx)
}

/// Pipe for tests: owned by the (unprivileged) test user, under a unique
/// name, never the real service pipe.
#[cfg(test)]
pub(crate) fn test_listener(
    tag: &str,
    max_connections: usize,
) -> io::Result<(String, PipeListener)> {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let name = format!(
        r"\\.\pipe\burrow-service-test-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let listener = PipeListener::with_sddl(&name, "D:P(A;;GA;;;OW)".into(), max_connections)?;
    Ok((name, listener))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use tokio_stream::StreamExt;

    use super::*;

    #[test]
    fn user_quota_is_independent_and_released_on_drop() {
        let quota = Arc::new(UserQuota::default());
        let mut permits = (0..MAX_CONNECTIONS_PER_USER)
            .map(|_| quota.acquire("S-1-5-21-1"))
            .collect::<Option<Vec<_>>>()
            .unwrap();
        assert!(quota.acquire("S-1-5-21-1").is_none());
        assert!(quota.acquire("S-1-5-21-2").is_some());
        permits.pop();
        assert!(quota.acquire("S-1-5-21-1").is_some());
    }

    fn policy(public_read: bool) -> AccessPolicy {
        AccessPolicy {
            operator_gid: None,
            public_read,
            service_uid: 0,
        }
    }

    async fn client(name: &str, payload: &[u8]) -> NamedPipeClient {
        let mut c = burrow_winsys::open_pipe(name).unwrap();
        c.write_all(payload).await.unwrap();
        c
    }

    async fn next(stream: &mut ReceiverStream<io::Result<AuthedPipe>>) -> AuthedPipe {
        tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("no connection was accepted")
            .unwrap()
            .unwrap()
    }

    /// True when the server closed the connection.
    async fn closed(c: &mut NamedPipeClient) -> bool {
        let mut buf = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), c.read(&mut buf)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }

    #[tokio::test]
    async fn identified_from_the_connection_and_first_bytes_replayed() {
        let (name, listener) = test_listener("replay", 4).unwrap();
        let mut stream = incoming(listener, policy(true));
        let payload: Vec<u8> = (0..200u8).collect();
        let _c = client(&name, &payload).await;
        let mut conn = next(&mut stream).await;
        assert_eq!(conn.peer.pid, i32::try_from(std::process::id()).ok());
        // Unelevated test user: read-only. Elevated: operator.
        let expected = if conn.peer.uid == 0 {
            Role::Operator
        } else {
            Role::ReadOnly
        };
        assert_eq!(conn.peer.role, expected);
        let mut got = vec![0u8; payload.len()];
        conn.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn a_client_without_a_role_is_disconnected() {
        let (name, listener) = test_listener("norole", 4).unwrap();
        let mut stream = incoming(listener, policy(false));
        let mut c = client(&name, b"PRI").await;
        let yielded = tokio::time::timeout(Duration::from_millis(500), stream.next()).await;
        match yielded {
            // Only an elevated test run has a role here.
            Ok(Some(Ok(conn))) => assert_eq!(conn.peer.uid, 0),
            _ => assert!(closed(&mut c).await),
        }
    }

    #[tokio::test]
    async fn every_permitted_connection_is_served_up_to_the_cap() {
        let (name, listener) = test_listener("cap", 3).unwrap();
        let mut stream = incoming(listener, policy(true));
        let mut held = Vec::new();
        // With instances == cap the last of these was never served.
        for _ in 0..3 {
            let c = client(&name, b"PRI").await;
            held.push((c, next(&mut stream).await));
        }
        // Over the cap: not served until a connection closes.
        let _waiting = client(&name, b"PRI").await;
        let early = tokio::time::timeout(Duration::from_millis(300), stream.next()).await;
        assert!(early.is_err());
        held.pop();
        next(&mut stream).await;
    }

    #[tokio::test]
    async fn a_silent_client_is_dropped_and_does_not_block_others() {
        let (name, mut listener) = test_listener("silent", 2).unwrap();
        listener.handshake_deadline = Duration::from_millis(400);
        let mut stream = incoming(listener, policy(true));
        let mut silent = burrow_winsys::open_pipe(&name).unwrap();
        // The accept loop needs a moment to offer the next instance.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _speaking = client(&name, b"PRI").await;
        let _conn = next(&mut stream).await;
        assert!(closed(&mut silent).await);
    }

    #[tokio::test]
    async fn production_bind_needs_a_privileged_creator() {
        let name = format!(r"\\.\pipe\burrow-service-test-prod-{}", std::process::id());
        // The owner is SYSTEM or Administrators: an unprivileged process
        // cannot assign either, so it can never pass the clients' owner
        // check. An elevated one (CI runners, `burrow-service run`) may.
        if burrow_winsys::current_process_is_privileged().unwrap() {
            let _listener = bind(&name, false).expect("elevated bind");
            let client = burrow_winsys::open_pipe_verified(&name).expect("trusted owner");
            drop(client);
        } else {
            assert!(bind(&name, false).is_err());
        }
    }
}
