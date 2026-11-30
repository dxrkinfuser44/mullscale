//! Uplink and Wi-Fi SSID observation (feeds `ProfileSet::resolve`).
//!
//! The active uplinks are the devices of the default routes, read straight
//! from `/proc/net/route` and `/proc/net/ipv6_route` (no process spawn). Each
//! is classified as Wi-Fi or other by sysfs (`/sys/class/net/<dev>/wireless`);
//! `iw dev` runs only when an uplink is wireless, to read its SSID. Works
//! with NetworkManager, iwd, wpa_supplicant and systemd-networkd alike since
//! it reads kernel/nl80211 state rather than a particular manager's D-Bus
//! API.
//!
//! The SSID only selects a *profile*; it never changes lockdown and unknown
//! or odd input resolves to the default (Mode A, strongest) in burrow-core.

use std::collections::BTreeMap;

use burrow_core::profile::ObservedLink;

/// Interfaces that are never uplinks (our own tunnels).
fn is_tunnel_interface(name: &str, tailnet_if: &str) -> bool {
    name == tailnet_if || name.starts_with("wg") || name.starts_with("tun") || name == "lo"
}

const RTF_UP: u32 = 0x0001;
const RTF_REJECT: u32 = 0x0200;

fn push_dev(devs: &mut Vec<String>, d: &str) {
    if crate::config::valid_ifname(d) && !devs.iter().any(|x| x == d) {
        devs.push(d.to_owned());
    }
}

/// Default-route devices from `/proc/net/route` (IPv4, main table).
/// Columns: `Iface Destination Gateway Flags RefCnt Use Metric Mask ...`
/// with hex fields. Unparsable lines are skipped.
pub fn parse_proc_net_route(text: &str) -> Vec<String> {
    let mut devs = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let flags = u32::from_str_radix(f[3], 16).unwrap_or(0);
        let is_default =
            u32::from_str_radix(f[1], 16) == Ok(0) && u32::from_str_radix(f[7], 16) == Ok(0);
        if is_default && flags & RTF_UP != 0 && flags & RTF_REJECT == 0 {
            push_dev(&mut devs, f[0]);
        }
    }
    devs
}

/// Default-route devices from `/proc/net/ipv6_route`. Columns: `dest plen
/// src splen nexthop metric refcnt use flags iface`, hex, no header.
pub fn parse_proc_ipv6_route(text: &str) -> Vec<String> {
    const ZERO: &str = "00000000000000000000000000000000";
    let mut devs = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let flags = u32::from_str_radix(f[8], 16).unwrap_or(0);
        let is_default = f[0] == ZERO
            && u32::from_str_radix(f[1], 16) == Ok(0)
            && u32::from_str_radix(f[3], 16) == Ok(0);
        if is_default && flags & RTF_UP != 0 && flags & RTF_REJECT == 0 {
            push_dev(&mut devs, f[9]);
        }
    }
    devs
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
/// which resolves to the default (Mode A, strongest). No process is spawned
/// unless an uplink is wireless.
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
    if let Ok(t) = tokio::fs::read_to_string("/proc/net/route").await {
        devs = parse_proc_net_route(&t);
    }
    if let Ok(t) = tokio::fs::read_to_string("/proc/net/ipv6_route").await {
        for d in parse_proc_ipv6_route(&t) {
            if !devs.contains(&d) {
                devs.push(d);
            }
        }
    }
    let mut any_wireless = false;
    for d in &devs {
        if !is_tunnel_interface(d, tailnet_if)
            && tokio::fs::try_exists(format!("/sys/class/net/{d}/wireless"))
                .await
                .unwrap_or(false)
        {
            any_wireless = true;
            break;
        }
    }
    let wireless = if any_wireless {
        match run("iw", &["dev"]).await {
            Some(o) => parse_iw_dev(&String::from_utf8_lossy(&o)),
            // Without `iw` we cannot read the SSID: report "other", which
            // resolves to the default.
            None => BTreeMap::new(),
        }
    } else {
        BTreeMap::new()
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
        let devs = vec![
            "wlp2s0".to_owned(),
            "enp1s0".to_owned(),
            "wg0-mullvad".to_owned(),
        ];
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
    }

    const ROUTE4: &str = "Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlp2s0	00000000	0102A8C0	0003	0	0	600	00000000	0	0	0
wlp2s0	0002A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
enp1s0	00000000	0100000A	0003	0	0	100	00000000	0	0	0
down0	00000000	0100000A	0002	0	0	100	00000000	0	0	0
rej0	00000000	00000000	0201	0	0	100	00000000	0	0	0
bad/n	00000000	0100000A	0003	0	0	100	00000000	0	0	0
short line
";

    const ROUTE6: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003 wlp2s0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 wlp2s0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000400 00000001 00000000 00450003 wlp2s0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000003 00000100 00000001 00000000 00450003 tailscale0
";

    #[test]
    fn parses_proc_routes() {
        assert_eq!(parse_proc_net_route(ROUTE4), vec!["wlp2s0", "enp1s0"]);
        assert_eq!(parse_proc_ipv6_route(ROUTE6), vec!["wlp2s0", "tailscale0"]);
        assert!(parse_proc_net_route("").is_empty());
        assert!(
            parse_proc_ipv6_route(
                "garbage
"
            )
            .is_empty()
        );
        // Tunnels are dropped by classification, not parsing.
        let devs = parse_proc_ipv6_route(ROUTE6);
        let links = classify(&devs, &BTreeMap::new(), "tailscale0");
        assert_eq!(links, vec![ObservedLink::Other]);
    }
}
