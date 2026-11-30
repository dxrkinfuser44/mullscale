//! Windows live verifier (owned backend).
//!
//! The daemon-side report (`GetMeshIntegrationStatus`, tunnel state,
//! lockdown) is checked by the driver through [`super::daemon_checks`] on
//! every platform. This adds the independent reads:
//!
//! * WFP: a read-only engine session enumerates the filters and requires
//!   filters of the fork's provider ([`super::VPND_WFP_PROVIDER`]), including
//!   blocking ones, to exist;
//! * the fork's tunnel adapter, when the mode needs the tunnel;
//! * interface indices through the IP helper API.
//!
//! Any error fails the check (fail closed).

use burrow_core::mode::RoutingMode;

use super::{CheckResult, LiveVerifier, STOCK_MULLVAD_WFP_PROVIDER, VPND_WFP_PROVIDER};
use crate::mullvad::{BoxFut, MeshConfig};

/// Adapter name of the fork's WireGuard tunnel (patch 0012).
pub const VPND_TUNNEL_ADAPTER: &str = "Burrow";

/// Production [`LiveVerifier`] on Windows.
#[derive(Debug, Clone)]
pub struct WindowsVerifier {
    /// WFP provider whose filters must exist.
    pub provider: u128,
    /// Tunnel adapter that must exist in tunnel modes.
    pub tunnel_adapter: String,
}

impl Default for WindowsVerifier {
    fn default() -> Self {
        Self {
            provider: VPND_WFP_PROVIDER,
            tunnel_adapter: VPND_TUNNEL_ADAPTER.to_owned(),
        }
    }
}

/// Evaluates a WFP enumeration: `(filters of the provider, blocking ones)`.
pub fn wfp_check(found: Result<(usize, usize), String>) -> CheckResult {
    match found {
        Err(e) => CheckResult::fail("wfp_filters", format!("cannot read WFP filters: {e}")),
        Ok((0, _)) => CheckResult::fail("wfp_filters", "no filters of the VPN daemon's provider"),
        Ok((_, 0)) => CheckResult::fail(
            "wfp_filters",
            "the VPN daemon's provider has no blocking filters",
        ),
        Ok((total, blocking)) => CheckResult::pass(
            "wfp_filters",
            format!("{total} daemon filters, {blocking} blocking"),
        ),
    }
}

/// Evaluates the tunnel adapter lookup.
pub fn adapter_check(name: &str, found: Result<Option<u32>, String>) -> CheckResult {
    match found {
        Ok(Some(index)) => CheckResult::pass("tunnel_adapter", format!("{name} (index {index})")),
        Ok(None) => CheckResult::fail("tunnel_adapter", format!("no adapter named {name}")),
        Err(e) => CheckResult::fail("tunnel_adapter", e),
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, String> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.to_string()),
        Err(e) => Err(format!("task failed: {e}")),
    }
}

async fn index_of(name: &str) -> Result<Option<u32>, String> {
    if name.is_empty() {
        // No interface is named "": the userspace flavour has none.
        return Ok(None);
    }
    let name = name.to_owned();
    blocking(move || burrow_winsys::interface_index_by_alias(&name)).await
}

async fn luid_of(name: &str) -> Result<Option<u64>, String> {
    if name.is_empty() {
        return Ok(None);
    }
    let name = name.to_owned();
    blocking(move || burrow_winsys::interface_by_alias(&name))
        .await
        .map(|f| f.map(|(_, luid)| luid))
}

impl LiveVerifier for WindowsVerifier {
    fn interface_index<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<Option<u32>, String>> {
        Box::pin(index_of(name))
    }

    fn interface_luid<'a>(&'a self, name: &'a str) -> BoxFut<'a, Result<Option<u64>, String>> {
        Box::pin(luid_of(name))
    }

    fn check(
        &self,
        mode: RoutingMode,
        _expected: Option<MeshConfig>,
    ) -> BoxFut<'_, Vec<CheckResult>> {
        Box::pin(async move {
            let provider = self.provider;
            let wfp = if provider == STOCK_MULLVAD_WFP_PROVIDER {
                // The installed app's filters would pass for ours.
                Err("the VPN daemon uses the stock app's WFP provider key".to_owned())
            } else {
                blocking(move || burrow_winsys::wfp_provider_filters(provider))
                    .await
                    .map(|s| (s.total, s.blocking))
            };
            let mut out = vec![wfp_check(wfp)];
            if mode.requires_mullvad_tunnel() {
                out.push(adapter_check(
                    &self.tunnel_adapter,
                    index_of(&self.tunnel_adapter).await,
                ));
            }
            out
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfp_results() {
        assert!(!wfp_check(Err("access denied".into())).passed);
        assert!(!wfp_check(Ok((0, 0))).passed);
        assert!(!wfp_check(Ok((12, 0))).passed);
        assert!(wfp_check(Ok((12, 3))).passed);
    }

    #[test]
    fn adapter_results() {
        assert!(adapter_check("Burrow", Ok(Some(7))).passed);
        assert!(!adapter_check("Burrow", Ok(None)).passed);
        assert!(!adapter_check("Burrow", Err("x".into())).passed);
    }

    #[tokio::test]
    async fn stock_provider_key_never_passes() {
        let v = WindowsVerifier {
            provider: STOCK_MULLVAD_WFP_PROVIDER,
            tunnel_adapter: String::new(),
        };
        let checks = v.check(RoutingMode::A, None).await;
        let wfp = checks
            .iter()
            .find(|c| c.name == "wfp_filters")
            .expect("wfp check");
        assert!(!wfp.passed, "{wfp:?}");
    }

    #[tokio::test]
    async fn empty_interface_name_is_absent() {
        assert_eq!(index_of("").await, Ok(None));
    }
}
