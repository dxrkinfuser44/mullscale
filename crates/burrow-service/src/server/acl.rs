//! IPC access control.
//!
//! Layers (all must pass):
//!
//! 1. **Filesystem**: the socket is `root:<group>` mode 0660 (0666 only with
//!    `--allow-public-read`), created under a restrictive umask so it is
//!    never connectable by others, even briefly.
//! 2. **Connection**: every accepted connection's `SO_PEERCRED` is read; a
//!    peer without a role is dropped before any HTTP/2 byte is processed.
//! 3. **Per RPC**: each handler declares an [`RpcClass`]; mutating and
//!    sensitive RPCs require [`Role::Operator`]. A request without peer
//!    information (which cannot happen through the listener) is denied.

use tonic::Status;

/// What a peer may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// Read-only RPCs only.
    ReadOnly,
    /// All RPCs.
    Operator,
}

/// RPC classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcClass {
    /// Reads state; no effect. Available to read-only peers, so it must not
    /// return inventory that identifies networks, devices or programs.
    Read,
    /// Reads that return such data: Wi-Fi names (network profiles), tailnet
    /// peers and executable paths (split-tunnel rules).
    Sensitive,
    /// Changes state, starts work, or returns secrets-adjacent data
    /// (diagnostics).
    Mutate,
}

impl RpcClass {
    /// Minimum role.
    pub const fn required_role(self) -> Role {
        match self {
            RpcClass::Read => Role::ReadOnly,
            RpcClass::Sensitive | RpcClass::Mutate => Role::Operator,
        }
    }
}

/// Authenticated peer, attached to every request by the listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Peer uid.
    pub uid: u32,
    /// Peer primary gid.
    pub gid: u32,
    /// Peer pid, if reported.
    pub pid: Option<i32>,
    /// Granted role.
    pub role: Role,
}

/// Access policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPolicy {
    /// Operator group gid (`None` if the group does not exist: root only).
    pub operator_gid: Option<u32>,
    /// Grant read-only access to every other local user.
    pub public_read: bool,
    /// The service's own effective uid (always operator).
    pub service_uid: u32,
}

impl AccessPolicy {
    /// Role for a peer, or `None` to reject the connection.
    pub fn role_for(&self, uid: u32, gid: u32, supplementary: &[u32]) -> Option<Role> {
        if uid == 0 || uid == self.service_uid {
            return Some(Role::Operator);
        }
        if let Some(g) = self.operator_gid
            && g != 0
            && (gid == g || supplementary.contains(&g))
        {
            return Some(Role::Operator);
        }
        self.public_read.then_some(Role::ReadOnly)
    }
}

impl Peer {
    /// Windows pipe peer. Windows identities are SIDs, not uids: `uid`/`gid`
    /// are `0` for a privileged token (LocalSystem or elevated
    /// Administrators) and `u32::MAX` otherwise. Authorization only ever
    /// uses `role`.
    pub fn windows(pid: u32, privileged: bool, role: Role) -> Self {
        let id = if privileged { 0 } else { u32::MAX };
        Self {
            uid: id,
            gid: id,
            pid: i32::try_from(pid).ok(),
            role,
        }
    }
}

impl AccessPolicy {
    /// Windows role: LocalSystem / elevated Administrators are operators;
    /// other local interactive users get read-only access only with
    /// `public_read` (they cannot even open the pipe otherwise, per DACL).
    /// There is no Windows operator group yet: an unelevated client is
    /// never an operator.
    pub fn role_for_windows(&self, privileged: bool) -> Option<Role> {
        if privileged {
            return Some(Role::Operator);
        }
        self.public_read.then_some(Role::ReadOnly)
    }
}

/// Checks the request's peer against `class`.
pub fn authorize<T>(req: &tonic::Request<T>, class: RpcClass) -> Result<Peer, Status> {
    let peer = req
        .extensions()
        .get::<Peer>()
        .copied()
        .ok_or_else(|| Status::permission_denied("unauthenticated connection"))?;
    if peer.role < class.required_role() {
        return Err(Status::permission_denied(
            "this operation requires membership in the Burrow operator group",
        ));
    }
    Ok(peer)
}

/// Parsed `/proc/<pid>/status` credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcCreds {
    /// Real, effective, saved, fs uid.
    pub uids: [u32; 4],
    /// Supplementary groups.
    pub groups: Vec<u32>,
}

/// Parses the `Uid:` and `Groups:` lines of `/proc/<pid>/status`.
pub fn parse_proc_status(text: &str) -> Option<ProcCreds> {
    let mut uids = None;
    let mut groups = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let v: Vec<u32> = rest
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            uids = Some(<[u32; 4]>::try_from(v).ok()?);
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            groups = Some(
                rest.split_whitespace()
                    .map(str::parse)
                    .collect::<Result<Vec<u32>, _>>()
                    .ok()?,
            );
        }
    }
    Some(ProcCreds {
        uids: uids?,
        groups: groups.unwrap_or_default(),
    })
}

/// Supplementary groups of `pid`, trusted only if the process's real and
/// effective uid equal the `SO_PEERCRED` uid (guards against pid reuse by a
/// different user between connect and lookup).
#[cfg(target_os = "linux")]
pub fn supplementary_groups(pid: i32, uid: u32) -> Vec<u32> {
    if pid <= 0 {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return Vec::new();
    };
    match parse_proc_status(&text) {
        Some(c) if c.uids[0] == uid && c.uids[1] == uid => c.groups,
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(public_read: bool) -> AccessPolicy {
        AccessPolicy {
            operator_gid: Some(990),
            public_read,
            service_uid: 0,
        }
    }

    #[test]
    fn roles() {
        let p = policy(false);
        assert_eq!(p.role_for(0, 0, &[]), Some(Role::Operator));
        assert_eq!(p.role_for(1000, 990, &[]), Some(Role::Operator));
        assert_eq!(p.role_for(1000, 1000, &[4, 990]), Some(Role::Operator));
        assert_eq!(p.role_for(1000, 1000, &[4]), None);
        assert_eq!(policy(true).role_for(1000, 1000, &[]), Some(Role::ReadOnly));
        // A missing group grants nothing; gid 0 is never an operator group
        // by accident.
        let none = AccessPolicy {
            operator_gid: None,
            public_read: false,
            service_uid: 0,
        };
        assert_eq!(none.role_for(1000, 990, &[990]), None);
        let zero = AccessPolicy {
            operator_gid: Some(0),
            public_read: false,
            service_uid: 0,
        };
        assert_eq!(zero.role_for(1000, 0, &[]), None);
    }

    #[test]
    fn windows_roles() {
        assert_eq!(policy(false).role_for_windows(true), Some(Role::Operator));
        assert_eq!(policy(false).role_for_windows(false), None);
        assert_eq!(policy(true).role_for_windows(false), Some(Role::ReadOnly));
        let p = Peer::windows(42, false, Role::ReadOnly);
        assert_eq!((p.uid, p.pid), (u32::MAX, Some(42)));
        assert_eq!(Peer::windows(7, true, Role::Operator).uid, 0);
    }

    #[test]
    fn authorize_by_class() {
        let mut req = tonic::Request::new(());
        assert_eq!(
            authorize(&req, RpcClass::Read).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        req.extensions_mut().insert(Peer {
            uid: 1000,
            gid: 1000,
            pid: Some(1),
            role: Role::ReadOnly,
        });
        assert!(authorize(&req, RpcClass::Read).is_ok());
        assert_eq!(
            authorize(&req, RpcClass::Mutate).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        let mut req = tonic::Request::new(());
        req.extensions_mut().insert(Peer {
            uid: 1000,
            gid: 990,
            pid: Some(1),
            role: Role::Operator,
        });
        assert!(authorize(&req, RpcClass::Mutate).is_ok());
    }

    #[test]
    fn proc_status_parsing() {
        let text = "Name:\tburrow\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t4 24 990 \n";
        let c = parse_proc_status(text).unwrap();
        assert_eq!(c.uids, [1000; 4]);
        assert_eq!(c.groups, vec![4, 24, 990]);
        assert!(parse_proc_status("Uid:\tx\n").is_none());
        assert!(parse_proc_status("Groups:\t1\n").is_none());
        let c = parse_proc_status("Uid:\t0\t0\t0\t0\nGroups:\n").unwrap();
        assert!(c.groups.is_empty());
    }
}
