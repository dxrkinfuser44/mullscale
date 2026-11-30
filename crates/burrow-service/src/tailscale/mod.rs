//! tailscaled supervision and LocalAPI.
//!
//! * [`TailscaledControl`]: start/stop of the *unmodified* tailscaled with
//!   dedicated socket/state directories. Starts are only ever requested by
//!   the orchestrator (after the policy for the current generation has been
//!   applied and verified); the supervisor never restarts tailscaled on its
//!   own. It reports unexpected exits and applies restart backoff.
//! * [`LocalApi`]: the HTTP LocalAPI over tailscaled's Unix socket.
//!
//! LocalAPI payloads are untrusted and may contain sensitive data (auth
//! URLs, node keys); they are parsed into bounded domain types here and
//! never logged raw.

pub mod installed;
pub mod localapi;
#[cfg(target_os = "linux")]
pub mod supervisor;
#[cfg(windows)]
pub mod supervisor_windows;

use burrow_core::redact::SecretString;
use serde::Deserialize;

use crate::mullvad::{BoxFut, bounded};

/// Supervisor errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TailscaledError {
    /// Could not spawn.
    #[error("failed to start tailscaled: {0}")]
    Spawn(String),
    /// Started but never became ready.
    #[error("tailscaled did not become ready: {0}")]
    NotReady(String),
    /// Could not stop.
    #[error("failed to stop tailscaled: {0}")]
    Stop(String),
    /// Unsupported platform.
    #[error("tailscaled supervision is not supported on this platform")]
    Unsupported,
}

/// Observations from the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorEvent {
    /// The tailscaled started by run `seq` exited without being asked to.
    Exited {
        /// Run sequence number.
        seq: u64,
    },
}

/// Start/stop control of tailscaled.
pub trait TailscaledControl: Send + Sync + 'static {
    /// Starts tailscaled and waits until its LocalAPI answers. Restarting
    /// after a recent crash is delayed by an exponential backoff.
    fn start(&self) -> BoxFut<'_, Result<(), TailscaledError>>;
    /// Stops tailscaled (idempotent; also stops a stale instance left by a
    /// previous service run).
    fn stop(&self) -> BoxFut<'_, Result<(), TailscaledError>>;
    /// Whether a supervised tailscaled is currently running.
    fn is_running(&self) -> bool;
}

/// LocalAPI errors (messages redacted, bounded).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocalApiError {
    /// Socket missing / connection failed / timeout.
    #[error("tailscaled LocalAPI unavailable: {0}")]
    Unavailable(String),
    /// Non-success HTTP status.
    #[error("tailscaled LocalAPI returned HTTP {status}: {message}")]
    Http {
        /// Status code.
        status: u16,
        /// Redacted body excerpt.
        message: String,
    },
    /// Malformed response.
    #[error("malformed tailscaled LocalAPI response: {0}")]
    Malformed(String),
}

/// tailscaled backend state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendState {
    /// Unknown / not reported.
    #[default]
    Unknown,
    /// Not running.
    Stopped,
    /// Needs login.
    NeedsLogin,
    /// Needs machine authorization.
    NeedsMachineAuth,
    /// Starting.
    Starting,
    /// Running.
    Running,
}

impl BackendState {
    fn parse(s: &str) -> Self {
        match s {
            "Stopped" | "NoState" => BackendState::Stopped,
            "NeedsLogin" => BackendState::NeedsLogin,
            "NeedsMachineAuth" => BackendState::NeedsMachineAuth,
            "Starting" => BackendState::Starting,
            "Running" => BackendState::Running,
            _ => BackendState::Unknown,
        }
    }
}

/// A tailnet peer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Peer {
    /// Stable node id.
    pub id: String,
    /// Host name.
    pub hostname: String,
    /// MagicDNS name.
    pub dns_name: String,
    /// Tailnet addresses.
    pub addresses: Vec<String>,
    /// Online.
    pub online: bool,
    /// Offers itself as an exit node.
    pub exit_node_option: bool,
    /// Is the current exit node.
    pub is_exit_node: bool,
    /// OS.
    pub os: String,
    /// Last seen (RFC 3339), if known.
    pub last_seen: Option<String>,
    /// ACL tags.
    pub tags: Vec<String>,
}

/// Parsed `GET /localapi/v0/status`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TailnetStatus {
    /// Backend state.
    pub backend_state: BackendState,
    /// Interactive login URL (not a secret, but never logged).
    pub auth_url: String,
    /// Tailnet name.
    pub tailnet_name: String,
    /// MagicDNS enabled for the tailnet.
    pub magic_dns: bool,
    /// This node.
    pub self_node: Option<Peer>,
    /// Peers.
    pub peers: Vec<Peer>,
    /// Current exit node id.
    pub exit_node_id: String,
}

/// Relevant prefs from `GET /localapi/v0/prefs`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Prefs {
    /// WantRunning.
    pub want_running: bool,
    /// ShieldsUp.
    pub shields_up: bool,
    /// RouteAll (accept routes).
    pub route_all: bool,
    /// CorpDNS (use tailnet DNS).
    pub corp_dns: bool,
    /// Advertised routes.
    pub advertise_routes: Vec<String>,
    /// Exit node id.
    pub exit_node_id: String,
}

/// `TailnetUp` options.
#[derive(Debug, Clone, Default)]
pub struct UpOptions {
    /// Pre-auth key. SENSITIVE.
    pub auth_key: Option<SecretString>,
    /// Control server URL (validated by the caller).
    pub control_url: Option<String>,
    /// RouteAll.
    pub accept_routes: bool,
    /// ShieldsUp.
    pub shields_up: bool,
}

/// LocalAPI operations used by the service.
pub trait LocalApi: Send + Sync + 'static {
    /// Node/peer status.
    fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>>;
    /// Current prefs.
    fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>>;
    /// Brings the node up (login with an auth key or interactive). Returns
    /// the interactive login URL when login is needed.
    fn up(&self, opts: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>>;
    /// Turns an already signed-in node on or off, changing nothing else.
    fn set_want_running(&self, _on: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        Box::pin(async {
            Err(LocalApiError::Unavailable(
                "changing the run state is not supported".into(),
            ))
        })
    }
    /// Sets WantRunning=false.
    fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>>;
    /// Sets or clears (`None`) the exit node.
    fn set_exit_node(
        &self,
        id: Option<String>,
        allow_lan: bool,
    ) -> BoxFut<'_, Result<(), LocalApiError>>;
}

// ---------------------------------------------------------------------------
// JSON parsing (portable, unit-tested)
// ---------------------------------------------------------------------------

/// Maximum peers accepted from a status payload.
pub const MAX_PEERS: usize = 10_000;
const MAX_STR: usize = 256;
const MAX_LIST: usize = 64;

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawPeer {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "HostName")]
    host_name: String,
    #[serde(rename = "DNSName")]
    dns_name: String,
    #[serde(rename = "OS")]
    os: String,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "Online")]
    online: bool,
    #[serde(rename = "ExitNode")]
    exit_node: bool,
    #[serde(rename = "ExitNodeOption")]
    exit_node_option: bool,
    #[serde(rename = "LastSeen")]
    last_seen: Option<String>,
    #[serde(rename = "Tags")]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawTailnet {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "MagicDNSEnabled")]
    magic_dns_enabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawExitNodeStatus {
    #[serde(rename = "ID")]
    id: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawStatus {
    #[serde(rename = "BackendState")]
    backend_state: String,
    #[serde(rename = "AuthURL")]
    auth_url: String,
    #[serde(rename = "Self")]
    self_node: Option<RawPeer>,
    #[serde(rename = "Peer")]
    peer: Option<std::collections::BTreeMap<String, RawPeer>>,
    #[serde(rename = "CurrentTailnet")]
    current_tailnet: Option<RawTailnet>,
    #[serde(rename = "ExitNodeStatus")]
    exit_node_status: Option<RawExitNodeStatus>,
}

fn list(v: Option<Vec<String>>) -> Vec<String> {
    v.unwrap_or_default()
        .into_iter()
        .take(MAX_LIST)
        .map(|s| bounded(&s, MAX_STR))
        .collect()
}

impl RawPeer {
    fn into_peer(self) -> Peer {
        Peer {
            id: bounded(&self.id, 64),
            hostname: bounded(&self.host_name, MAX_STR),
            dns_name: bounded(&self.dns_name, MAX_STR),
            addresses: list(self.tailscale_ips)
                .into_iter()
                .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
                .collect(),
            online: self.online,
            exit_node_option: self.exit_node_option,
            is_exit_node: self.exit_node,
            os: bounded(&self.os, 32),
            // Go's zero time means "never".
            last_seen: self
                .last_seen
                .filter(|s| !s.starts_with("0001-01-01"))
                .map(|s| bounded(&s, 40)),
            tags: list(self.tags),
        }
    }
}

/// Parses a status payload.
pub fn parse_status(body: &[u8]) -> Result<TailnetStatus, LocalApiError> {
    let raw: RawStatus = serde_json::from_slice(body)
        .map_err(|e| LocalApiError::Malformed(format!("status: {:?}", e.classify())))?;
    let peers = raw.peer.unwrap_or_default();
    if peers.len() > MAX_PEERS {
        return Err(LocalApiError::Malformed("too many peers".into()));
    }
    let tailnet = raw.current_tailnet.unwrap_or_default();
    Ok(TailnetStatus {
        backend_state: BackendState::parse(&raw.backend_state),
        auth_url: bounded(&raw.auth_url, 512),
        tailnet_name: bounded(&tailnet.name, MAX_STR),
        magic_dns: tailnet.magic_dns_enabled,
        self_node: raw.self_node.map(RawPeer::into_peer),
        peers: peers.into_values().map(RawPeer::into_peer).collect(),
        exit_node_id: raw
            .exit_node_status
            .map(|e| bounded(&e.id, 64))
            .unwrap_or_default(),
    })
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawPrefs {
    #[serde(rename = "WantRunning")]
    want_running: bool,
    #[serde(rename = "ShieldsUp")]
    shields_up: bool,
    #[serde(rename = "RouteAll")]
    route_all: bool,
    #[serde(rename = "CorpDNS")]
    corp_dns: bool,
    #[serde(rename = "AdvertiseRoutes")]
    advertise_routes: Option<Vec<String>>,
    #[serde(rename = "ExitNodeID")]
    exit_node_id: String,
}

/// Parses a prefs payload.
pub fn parse_prefs(body: &[u8]) -> Result<Prefs, LocalApiError> {
    let raw: RawPrefs = serde_json::from_slice(body)
        .map_err(|e| LocalApiError::Malformed(format!("prefs: {:?}", e.classify())))?;
    Ok(Prefs {
        want_running: raw.want_running,
        shields_up: raw.shields_up,
        route_all: raw.route_all,
        corp_dns: raw.corp_dns,
        advertise_routes: list(raw.advertise_routes),
        exit_node_id: bounded(&raw.exit_node_id, 64),
    })
}

/// Valid tailnet stable node id (`[A-Za-z0-9]{1,64}`).
pub fn valid_node_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Valid control URL: `https://host[:port][/path]` (or `http://` only for
/// loopback/private test servers), no userinfo, no whitespace, ≤ 256 bytes.
pub fn valid_control_url(s: &str) -> bool {
    if s.len() > 256 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let rest = if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        // Plain HTTP only for test coordination servers on local/private
        // addresses (netns harness).
        let host = r.split(['/', ':']).next().unwrap_or_default();
        match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) if a.is_loopback() || a.is_private() => r,
            Ok(std::net::IpAddr::V6(a)) if a.is_loopback() => r,
            _ => return false,
        }
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    !authority.is_empty()
        && !authority.contains('@')
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{
      "Version": "1.80.0",
      "BackendState": "Running",
      "AuthURL": "",
      "TailscaleIPs": ["100.64.0.1"],
      "Self": {"ID": "nSELF", "PublicKey": "nodekey:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
               "HostName": "laptop", "DNSName": "laptop.example.ts.net.", "OS": "linux",
               "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"], "Online": true,
               "LastSeen": "0001-01-01T00:00:00Z"},
      "Peer": {
        "nodekey:aa": {"ID": "nPEER1", "HostName": "exit", "DNSName": "exit.example.ts.net.",
                       "OS": "linux", "TailscaleIPs": ["100.64.0.2", "bogus"], "Online": true,
                       "ExitNodeOption": true, "ExitNode": true, "Tags": ["tag:exit"],
                       "LastSeen": "2026-11-20T10:00:00Z", "SomeNewField": {"x": 1}}
      },
      "CurrentTailnet": {"Name": "example.com", "MagicDNSSuffix": "example.ts.net", "MagicDNSEnabled": true},
      "ExitNodeStatus": {"ID": "nPEER1", "Online": true}
    }"#;

    #[test]
    fn parses_status() {
        let s = parse_status(STATUS.as_bytes()).unwrap();
        assert_eq!(s.backend_state, BackendState::Running);
        assert_eq!(s.tailnet_name, "example.com");
        assert!(s.magic_dns);
        let me = s.self_node.unwrap();
        assert_eq!(me.addresses.len(), 2);
        assert_eq!(me.last_seen, None);
        assert_eq!(s.peers.len(), 1);
        let p = &s.peers[0];
        assert_eq!(p.id, "nPEER1");
        assert_eq!(p.addresses, vec!["100.64.0.2".to_owned()]);
        assert!(p.is_exit_node && p.exit_node_option);
        assert_eq!(s.exit_node_id, "nPEER1");
    }

    #[test]
    fn tolerates_nulls_and_rejects_garbage() {
        let s = parse_status(br#"{"BackendState":"NeedsLogin","AuthURL":"https://login.example/a","Peer":null,"Self":null}"#).unwrap();
        assert_eq!(s.backend_state, BackendState::NeedsLogin);
        assert!(s.peers.is_empty());
        assert!(parse_status(b"not json").is_err());
        let s = parse_status(br#"{"BackendState":"WeirdNewState"}"#).unwrap();
        assert_eq!(s.backend_state, BackendState::Unknown);
    }

    #[test]
    fn parses_prefs() {
        let p = parse_prefs(br#"{"WantRunning":true,"RouteAll":true,"CorpDNS":true,"AdvertiseRoutes":null,"ExitNodeID":"","Persist":{"PrivateNodeKey":"privkey:00"}}"#).unwrap();
        assert!(p.want_running && p.route_all && p.corp_dns);
        assert!(p.advertise_routes.is_empty());
    }

    #[test]
    fn validators() {
        assert!(valid_node_id("nPEER1"));
        assert!(!valid_node_id(""));
        assert!(!valid_node_id("n/../x"));
        assert!(valid_control_url("https://controlplane.example.com"));
        assert!(valid_control_url("https://hs.example.com:8443/path"));
        assert!(valid_control_url("http://10.0.0.1:8080"));
        assert!(valid_control_url("http://127.0.0.1"));
        assert!(!valid_control_url("http://example.com"));
        assert!(!valid_control_url("https://user:pw@example.com"));
        assert!(!valid_control_url("ftp://example.com"));
        assert!(!valid_control_url("https://exa mple.com"));
        assert!(!valid_control_url("https://"));
    }
}
