//! HTTP/1.1 LocalAPI client over tailscaled's Unix socket.
//!
//! Only a socket owned by root/the service user whose peer runs as
//! root/the service user is accepted (tailscaled grants full LocalAPI
//! access based on the *client's* credentials, so talking to an impostor
//! would hand it e.g. an auth key).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

use super::{LocalApi, LocalApiError, Prefs, TailnetStatus, UpOptions, parse_prefs, parse_status};
use crate::mullvad::BoxFut;

/// Per-request timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Response body limit.
const MAX_BODY: usize = 8 * 1024 * 1024;
/// How long `up` waits for an interactive login URL.
const AUTH_URL_WAIT: Duration = Duration::from_secs(10);

/// LocalAPI client.
#[derive(Debug, Clone)]
pub struct LocalApiClient {
    socket: PathBuf,
    /// Burrow's own tailscaled: MagicDNS (`CorpDNS`) is always off.
    no_magic_dns: bool,
}

impl LocalApiClient {
    /// Client for the socket at `socket`.
    pub fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_owned(),
            no_magic_dns: false,
        }
    }

    /// Keeps MagicDNS off: every `up` sends `CorpDNS=false`
    /// (`docs/design/side-by-side.md` §2.2). Only for Burrow's own tailscaled,
    /// never for an installed one.
    pub fn without_magic_dns(mut self) -> Self {
        self.no_magic_dns = true;
        self
    }

    /// Sets `CorpDNS=false` through the prefs endpoint.
    pub async fn disable_magic_dns(&self) -> Result<(), LocalApiError> {
        self.request(
            http::Method::PATCH,
            "/localapi/v0/prefs",
            Some(json!({"CorpDNSSet": true, "CorpDNS": false})),
        )
        .await
        .map(|_| ())
    }

    /// Issues a request; returns the body of a 2xx response.
    pub async fn request(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<bytes::Bytes, LocalApiError> {
        match tokio::time::timeout(REQUEST_TIMEOUT, self.request_inner(method, path, body)).await {
            Ok(r) => r,
            Err(_) => Err(LocalApiError::Unavailable("request timed out".into())),
        }
    }

    #[cfg(unix)]
    async fn request_inner(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<bytes::Bytes, LocalApiError> {
        check_socket(&self.socket).map_err(|e| unavailable(&e))?;
        let stream = tokio::net::UnixStream::connect(&self.socket)
            .await
            .map_err(|e| unavailable(&e))?;
        let cred = stream.peer_cred().map_err(|e| unavailable(&e))?;
        let euid = nix::unistd::geteuid().as_raw();
        if cred.uid() != 0 && cred.uid() != euid {
            return Err(LocalApiError::Unavailable(
                "LocalAPI peer is not privileged; refusing".into(),
            ));
        }
        exchange(stream, method, path, body).await
    }

    /// Windows: the installed tailscaled's fixed pipe, or Burrow's own one;
    /// both live under `ProtectedPrefix\Administrators` and are verified
    /// (privileged owner) before use. Any other path is refused.
    #[cfg(windows)]
    async fn request_inner(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<bytes::Bytes, LocalApiError> {
        let name = self.socket.to_str().unwrap_or_default();
        let pipe = if name == burrow_winsys::TAILSCALED_PIPE {
            burrow_winsys::open_tailscaled_pipe()
        } else {
            burrow_winsys::open_admin_pipe(name)
        }
        .map_err(|e| unavailable(&e))?;
        exchange(pipe, method, path, body).await
    }

    #[cfg(not(any(unix, windows)))]
    async fn request_inner(
        &self,
        _method: http::Method,
        _path: &str,
        _body: Option<Value>,
    ) -> Result<bytes::Bytes, LocalApiError> {
        Err(LocalApiError::Unavailable(
            "LocalAPI is not supported on this platform".into(),
        ))
    }

    async fn raw_prefs(&self) -> Result<Value, LocalApiError> {
        let b = self
            .request(http::Method::GET, "/localapi/v0/prefs", None)
            .await?;
        serde_json::from_slice(&b).map_err(|_| LocalApiError::Malformed("prefs".into()))
    }
}

fn unavailable(e: &dyn std::fmt::Display) -> LocalApiError {
    LocalApiError::Unavailable(crate::mullvad::bounded(&e.to_string(), 200))
}

/// One HTTP/1.1 request over an already verified stream.
async fn exchange<S>(
    stream: S,
    method: http::Method,
    path: &str,
    body: Option<Value>,
) -> Result<bytes::Bytes, LocalApiError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use burrow_core::redact::Redactor;
    use http_body_util::{BodyExt, Full, Limited};
    use hyper_util::rt::TokioIo;

    use crate::mullvad::bounded;

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| unavailable(&e))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let payload = match &body {
        Some(v) => bytes::Bytes::from(
            serde_json::to_vec(v).map_err(|e| LocalApiError::Malformed(e.to_string()))?,
        ),
        None => bytes::Bytes::new(),
    };
    let req = http::Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, "local-tailscaled.sock")
        .header("Sec-Tailscale", "localapi")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(payload))
        .map_err(|e| LocalApiError::Malformed(e.to_string()))?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| unavailable(&e))?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|_| LocalApiError::Malformed("body too large or truncated".into()))?
        .to_bytes();
    if !status.is_success() {
        let text = String::from_utf8_lossy(&body);
        return Err(LocalApiError::Http {
            status: status.as_u16(),
            message: bounded(&Redactor::for_logs().redact(&text).text, 200),
        });
    }
    Ok(body)
}

#[cfg(unix)]
fn check_socket(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = std::fs::symlink_metadata(path)?;
    if !m.file_type().is_socket() {
        return Err(std::io::Error::other("LocalAPI endpoint is not a socket"));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if m.uid() != 0 && m.uid() != euid {
        return Err(std::io::Error::other("LocalAPI socket not owned by root"));
    }
    Ok(())
}

/// Builds the `Start` options from current prefs, changing only the fields
/// Burrow manages so tailscaled's other prefs (netfilter mode, DNS, ...)
/// keep their values.
pub fn start_body(mut prefs: Value, opts: &UpOptions) -> Result<Value, LocalApiError> {
    let obj = prefs
        .as_object_mut()
        .ok_or_else(|| LocalApiError::Malformed("prefs is not an object".into()))?;
    obj.insert("WantRunning".into(), Value::Bool(true));
    obj.insert("RouteAll".into(), Value::Bool(opts.accept_routes));
    obj.insert("ShieldsUp".into(), Value::Bool(opts.shields_up));
    if let Some(url) = &opts.control_url {
        obj.insert("ControlURL".into(), Value::String(url.clone()));
    }
    // Never echo persisted key material back to tailscaled.
    obj.remove("Persist");
    let mut body = json!({ "UpdatePrefs": prefs });
    if let Some(key) = &opts.auth_key {
        body["AuthKey"] = Value::String(key.expose_secret().clone());
    }
    Ok(body)
}

/// Turns MagicDNS off in a `Start` body built by [`start_body`].
pub fn force_no_magic_dns(body: &mut Value) {
    if let Some(prefs) = body.get_mut("UpdatePrefs").and_then(Value::as_object_mut) {
        prefs.insert("CorpDNS".into(), Value::Bool(false));
    }
}

impl LocalApi for LocalApiClient {
    fn status(&self) -> BoxFut<'_, Result<TailnetStatus, LocalApiError>> {
        Box::pin(async move {
            let b = self
                .request(http::Method::GET, "/localapi/v0/status", None)
                .await?;
            parse_status(&b)
        })
    }

    fn prefs(&self) -> BoxFut<'_, Result<Prefs, LocalApiError>> {
        Box::pin(async move {
            let b = self
                .request(http::Method::GET, "/localapi/v0/prefs", None)
                .await?;
            parse_prefs(&b)
        })
    }

    fn up(&self, opts: UpOptions) -> BoxFut<'_, Result<Option<String>, LocalApiError>> {
        Box::pin(async move {
            let prefs = self.raw_prefs().await?;
            let mut body = start_body(prefs, &opts)?;
            if self.no_magic_dns {
                force_no_magic_dns(&mut body);
            }
            self.request(http::Method::POST, "/localapi/v0/start", Some(body))
                .await?;
            let status = self.status().await?;
            if opts.auth_key.is_some() || status.backend_state != super::BackendState::NeedsLogin {
                return Ok((!status.auth_url.is_empty()).then_some(status.auth_url));
            }
            self.request(http::Method::POST, "/localapi/v0/login-interactive", None)
                .await?;
            let deadline = tokio::time::Instant::now() + AUTH_URL_WAIT;
            while tokio::time::Instant::now() < deadline {
                let s = self.status().await?;
                if !s.auth_url.is_empty() {
                    return Ok(Some(s.auth_url));
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Ok(None)
        })
    }

    fn set_want_running(&self, on: bool) -> BoxFut<'_, Result<(), LocalApiError>> {
        Box::pin(async move {
            self.request(
                http::Method::PATCH,
                "/localapi/v0/prefs",
                Some(json!({"WantRunningSet": true, "WantRunning": on})),
            )
            .await
            .map(|_| ())
        })
    }

    fn down(&self) -> BoxFut<'_, Result<(), LocalApiError>> {
        self.set_want_running(false)
    }

    fn set_exit_node(
        &self,
        id: Option<String>,
        allow_lan: bool,
    ) -> BoxFut<'_, Result<(), LocalApiError>> {
        Box::pin(async move {
            self.request(
                http::Method::PATCH,
                "/localapi/v0/prefs",
                Some(json!({
                    "ExitNodeIDSet": true,
                    "ExitNodeID": id.unwrap_or_default(),
                    "ExitNodeAllowLANAccessSet": true,
                    "ExitNodeAllowLANAccess": allow_lan,
                })),
            )
            .await
            .map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use burrow_core::redact::SecretString;

    #[test]
    fn magic_dns_can_be_forced_off() {
        let prefs = json!({"CorpDNS": true, "WantRunning": false});
        let mut b = start_body(prefs, &UpOptions::default()).unwrap();
        assert_eq!(b["UpdatePrefs"]["CorpDNS"], true, "kept by default");
        force_no_magic_dns(&mut b);
        assert_eq!(b["UpdatePrefs"]["CorpDNS"], false);
        assert_eq!(b["UpdatePrefs"]["WantRunning"], true);
    }

    #[test]
    fn start_body_preserves_unmanaged_prefs_and_drops_persist() {
        let prefs = json!({
            "ControlURL": "https://old.example",
            "NetfilterMode": 2,
            "CorpDNS": true,
            "WantRunning": false,
            "Persist": {"PrivateNodeKey": "privkey:abc"}
        });
        let opts = UpOptions {
            auth_key: Some(SecretString::new("tskey-auth-xyz".into())),
            control_url: Some("https://new.example".into()),
            accept_routes: true,
            shields_up: false,
        };
        let b = start_body(prefs, &opts).unwrap();
        let p = &b["UpdatePrefs"];
        assert_eq!(p["NetfilterMode"], 2);
        assert_eq!(p["CorpDNS"], true);
        assert_eq!(p["WantRunning"], true);
        assert_eq!(p["RouteAll"], true);
        assert_eq!(p["ControlURL"], "https://new.example");
        assert!(p.get("Persist").is_none());
        assert_eq!(b["AuthKey"], "tskey-auth-xyz");
        // The options struct itself never prints the key.
        assert!(!format!("{opts:?}").contains("tskey"));
    }

    #[test]
    fn start_body_rejects_non_object() {
        assert!(start_body(json!([]), &UpOptions::default()).is_err());
    }
}
