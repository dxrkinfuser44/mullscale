//! Uplink and Wi-Fi SSID observation (feeds `ProfileSet::resolve`).
//!
//! The active uplinks are the devices of the main table's default routes
//! (`ip -j route show default`, v4 and v6). Each is classified as Wi-Fi
//! (with its SSID from `iw dev`) or other. Works with NetworkManager, iwd,
//! wpa_supplicant and systemd-networkd alike since it reads kernel/nl80211
//! state rather than a particular manager's D-Bus API.
//!
//! The SSID only selects a *profile*; it never changes lockdown and unknown
//! or odd input resolves to the default (Mode A, strongest) in burrow-core.

use std::collections::BTreeMap;

use burrow_core::profile::ObservedLink;
use serde_json::Value;

/// Interfaces that are never uplinks (our own tunnels).
fn is_tunnel_interface(name: &str, tailnet_if: &str) -> bool {
    name == tailnet_if || name.starts_with("wg") || name.starts_with("tun") || name == "lo"
}

/// Default-route devices from `ip -j route show default` output.
pub fn parse_default_route_devs(json: &[u8]) -> Result<Vec<String>, String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| "unparsable `ip -j route` output")?;
    let arr = v.as_array().ok_or("`ip -j route` output is not an array")?;
    let mut devs = Vec::new();
    for r in arr {
        if let Some(d) = r.get("dev").and_then(Value::as_str)
            && crate::config::valid_ifname(d)
            && !devs.iter().any(|x| x == d)
        {
            devs.push(d.to_owned());
        }
    }
    Ok(devs)
}

/// Unescapes `iw`'s SSID printing (`\xNN` for non-printable bytes, `\\`).
pub fn unescape_iw_ssid(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            match b.get(i + 1) {
                Some(b'x') => {
                    let hex = s.get(i + 2..i + 4)?;
                    out.push(u8::from_str_radix(hex, 16).ok()?);
                    i += 4;
                }
                Some(b'\\') => {
                    out.push(b'\\');
                    i += 2;
                }
                _ => return None,
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Parses `iw dev` output into `interface → Some(ssid bytes) | None`
/// (`None` = wireless but not associated / SSID not shown). An SSID that
/// cannot be unescaped is reported as an empty byte string, which fails SSID
/// validation and therefore resolves to the default.
pub fn parse_iw_dev(text: &str) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(name) = t.strip_prefix("Interface ") {
            let name = name.trim().to_owned();
            out.insert(name.clone(), None);
            current = Some(name);
        } else if let Some(ssid) = t.strip_prefix("ssid ")
            && let Some(cur) = &current
        {
            out.insert(
                cur.clone(),
                Some(unescape_iw_ssid(ssid).unwrap_or_default()),
            );
        } else if t.starts_with("phy#") {
            current = None;
        }
    }
    out
}

/// Classifies uplinks.
pub fn classify(
    default_devs: &[String],
    wireless: &BTreeMap<String, Option<Vec<u8>>>,
    tailnet_if: &str,
) -> Vec<ObservedLink> {
    default_devs
        .iter()
        .filter(|d| !is_tunnel_interface(d, tailnet_if))
        .map(|d| match wireless.get(d) {
            Some(ssid) => ObservedLink::Wifi { ssid: ssid.clone() },
            None => ObservedLink::Other,
        })
        .collect()
}

/// Reads the current uplinks (Linux). Any failure yields an empty list,
/// which resolves to the default (Mode A, strongest).
#[cfg(target_os = "linux")]
pub async fn observe(tailnet_if: &str) -> Vec<ObservedLink> {
    async fn run(bin: &str, args: &[&str]) -> Option<Vec<u8>> {
        let fut = tokio::process::Command::new(bin)
            .args(args)
            .env_clear()
            .env("PATH", crate::process::CHILD_PATH)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(std::time::Duration::from_secs(5), fut).await {
            Ok(Ok(o)) if o.status.success() => Some(o.stdout),
            _ => None,
        }
    }
    let mut devs = Vec::new();
    for fam in ["-4", "-6"] {
        if let Some(o) = run("ip", &["-j", fam, "route", "show", "default"]).await {
            for d in parse_default_route_devs(&o).unwrap_or_default() {
                if !devs.contains(&d) {
                    devs.push(d);
                }
            }
        }
    }
    let wireless = match run("iw", &["dev"]).await {
        Some(o) => parse_iw_dev(&String::from_utf8_lossy(&o)),
        // Without `iw` we cannot tell Wi-Fi from wired: report "other",
        // which resolves to the default.
        None => BTreeMap::new(),
    };
    classify(&devs, &wireless, tailnet_if)
}

/// Polls uplinks and forwards changes to the driver (Linux).
#[cfg(target_os = "linux")]
pub async fn watch(handle: crate::driver::DriverHandle, tailnet_if: String) {
    let mut last: Option<Vec<ObservedLink>> = None;
    loop {
        let links = observe(&tailnet_if).await;
        if last.as_ref() != Some(&links) {
            last = Some(links.clone());
            if !handle.send(crate::driver::Input::Network(links)).await {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IW: &str = "phy#0
\tInterface wlp2s0
\t\tifindex 3
\t\twdev 0x1
\t\taddr 00:11:22:33:44:55
\t\tssid Caf\\xc3\\xa9 Wi\\\\Fi
\t\ttype managed
\t\tchannel 36 (5180 MHz), width: 80 MHz
phy#1
\tInterface wlan1
\t\tifindex 5
\t\ttype managed
";

    #[test]
    fn parses_iw() {
        let m = parse_iw_dev(IW);
        assert_eq!(
            m.get("wlp2s0"),
            Some(&Some("Café Wi\\Fi".as_bytes().to_vec()))
        );
        assert_eq!(m.get("wlan1"), Some(&None));
    }

    #[test]
    fn unescape_rejects_garbage() {
        assert_eq!(unescape_iw_ssid("a\\x4"), None);
        assert_eq!(unescape_iw_ssid("a\\q"), None);
        assert_eq!(unescape_iw_ssid("\\x00"), Some(vec![0]));
    }

    #[test]
    fn classifies_uplinks() {
        let devs = parse_default_route_devs(
            br#"[{"dst":"default","gateway":"192.0.2.1","dev":"wlp2s0","protocol":"dhcp"},
                 {"dst":"default","dev":"enp1s0"},
                 {"dst":"default","dev":"wg0-mullvad"},
                 {"dst":"default","dev":"bad/name"}]"#,
        )
        .unwrap();
        assert_eq!(devs, vec!["wlp2s0", "enp1s0", "wg0-mullvad"]);
        let links = classify(&devs, &parse_iw_dev(IW), "tailscale0");
        assert_eq!(
            links,
            vec![
                ObservedLink::Wifi {
                    ssid: Some("Café Wi\\Fi".as_bytes().to_vec())
                },
                ObservedLink::Other
            ]
        );
        assert!(parse_default_route_devs(b"nope").is_err());
    }
}
