//! Harness phase P0: read-only detection of stock Mullvad VPN and Tailscale
//! installs (`burrow-service detect [--json]`).
//!
//! Reporting only. Detection never connects to either daemon's IPC endpoint,
//! never sends a command, never opens settings, device or state files, and
//! never changes anything. The only probes are service-manager metadata,
//! file/pipe/socket *existence*, package-manager version queries and the
//! `ProductVersion` of the daemon binary. See `docs/design/harness-detect.md`.
//!
//! The probes fill an [`Observations`] value; [`build_report`] is pure and is
//! what the unit tests exercise with fixtures.

use serde::Serialize;

/// Stock Mullvad VPN versions the harness has been checked against. Exact
/// string match: Mullvad renumbers protobuf fields in place between
/// releases, so anything else (including pre-release suffixes) is untested.
pub const SUPPORTED_MULLVAD_VERSIONS: &[&str] = &["2026.5"];

/// Stock Tailscale versions the harness has been checked against. Compared
/// on the numeric core (`1.104.5` of `1.104.5-t…-g…`).
pub const SUPPORTED_TAILSCALE_VERSIONS: &[&str] = &["1.104.5"];

/// Host platform class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Windows,
    Linux,
    Other,
}

impl Platform {
    /// The platform this binary was built for.
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else {
            Self::Other
        }
    }
}

/// Run state of a service/unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunState {
    Running,
    Stopped,
    /// Starting, stopping, paused, failed, or anything else.
    Other,
    /// The service manager could not be queried.
    Unknown,
}

/// How far a version is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionSupport {
    Supported,
    /// A version string was read but is not on the supported list.
    Untested,
    /// No version could be determined.
    Unknown,
}

/// Raw facts about one stock component, as observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComponentObs {
    /// Service or unit exists.
    pub installed: bool,
    pub service: String,
    pub state: RunState,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub endpoint: String,
    /// The endpoint file/pipe exists. Its server is NOT verified or opened.
    pub endpoint_present: bool,
}

impl ComponentObs {
    fn absent(service: &str, endpoint: &str) -> Self {
        Self {
            installed: false,
            service: service.to_owned(),
            state: RunState::Unknown,
            pid: None,
            version: None,
            endpoint: endpoint.to_owned(),
            endpoint_present: false,
        }
    }
}

/// Everything the probes found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observations {
    pub mullvad: ComponentObs,
    pub tailscale: ComponentObs,
}

/// What harness mode could do for one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Availability {
    /// Cannot be kept fail-closed; harness will not offer it.
    Refused,
    /// Prerequisite missing (component or platform).
    Unavailable,
    /// Status views only; no control.
    ReadOnly,
    Experimental,
    /// Experimental and requires an explicit user confirmation.
    ExperimentalConfirm,
    /// Control allowed (VPN-only on a supported version).
    Available,
}

impl Availability {
    fn label(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
            Self::ReadOnly => "read-only",
            Self::Experimental => "experimental",
            Self::ExperimentalConfirm => "experimental (needs confirmation)",
            Self::Available => "available",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capability {
    pub availability: Availability,
    pub reason: String,
}

fn cap(availability: Availability, reason: &str) -> Capability {
    Capability {
        availability,
        reason: reason.to_owned(),
    }
}

/// Per-row harness capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Matrix {
    pub vpn_only: Capability,
    pub mode_a: Capability,
    pub mode_b: Capability,
    pub mode_c: Capability,
    pub mode_d: Capability,
}

/// Classifies a Mullvad version string.
pub fn mullvad_support(version: Option<&str>) -> VersionSupport {
    match version {
        None => VersionSupport::Unknown,
        Some(v) if SUPPORTED_MULLVAD_VERSIONS.contains(&v) => VersionSupport::Supported,
        Some(_) => VersionSupport::Untested,
    }
}

/// Numeric core of a Tailscale version (`1.104.5-t1-gabc` -> `1.104.5`,
/// `1:1.104.5-1` -> `1.104.5`). `None` if it does not look like one.
pub fn tailscale_core_version(v: &str) -> Option<&str> {
    let v = v.split_once(':').map_or(v, |(_, rest)| rest);
    let core = v.split('-').next()?;
    let ok = !core.is_empty()
        && core.split('.').count() >= 2
        && core
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    ok.then_some(core)
}

/// Classifies a Tailscale version string.
pub fn tailscale_support(version: Option<&str>) -> VersionSupport {
    match version {
        None => VersionSupport::Unknown,
        Some(v) => match tailscale_core_version(v) {
            Some(c) if SUPPORTED_TAILSCALE_VERSIONS.contains(&c) => VersionSupport::Supported,
            _ => VersionSupport::Untested,
        },
    }
}

/// The capability matrix. Conservative: every doubt resolves to a weaker
/// row, never a stronger one.
pub fn capability_matrix(platform: Platform, obs: &Observations) -> Matrix {
    let mv = mullvad_support(obs.mullvad.version.as_deref());
    let ts = tailscale_support(obs.tailscale.version.as_deref());
    let mullvad_ok = obs.mullvad.installed;
    let tailscale_ok = obs.tailscale.installed;

    // Rows that depend on both stock components (mesh modes on Linux).
    let mesh = |experimental: Availability, why: &str| -> Capability {
        if !mullvad_ok {
            cap(Availability::Unavailable, "stock Mullvad not detected")
        } else if !tailscale_ok {
            cap(Availability::Unavailable, "stock Tailscale not detected")
        } else if mv != VersionSupport::Supported {
            cap(
                Availability::ReadOnly,
                "Mullvad version unknown or untested: status only",
            )
        } else if ts != VersionSupport::Supported {
            cap(
                Availability::ReadOnly,
                "Tailscale version unknown or untested: status only",
            )
        } else {
            cap(experimental, why)
        }
    };

    match platform {
        Platform::Other => {
            let c = cap(Availability::Unavailable, "unsupported platform");
            Matrix {
                vpn_only: c.clone(),
                mode_a: c.clone(),
                mode_b: c.clone(),
                mode_c: c.clone(),
                mode_d: c,
            }
        }
        Platform::Windows => {
            let why = "refused on Windows: WFP arbitration cannot keep mesh traffic fail-closed";
            let vpn_only = if !mullvad_ok {
                cap(Availability::Unavailable, "stock Mullvad not detected")
            } else if mv != VersionSupport::Supported {
                cap(
                    Availability::ReadOnly,
                    "Mullvad version unknown or untested: status only",
                )
            } else {
                cap(
                    Availability::Available,
                    "could connect Mullvad, assert lockdown and keep the mesh stopped (not yet implemented)",
                )
            };
            Matrix {
                vpn_only,
                mode_a: cap(Availability::Refused, why),
                mode_b: cap(Availability::Refused, why),
                mode_c: cap(Availability::Refused, why),
                mode_d: cap(Availability::Refused, why),
            }
        }
        Platform::Linux => {
            let vpn_only = if !mullvad_ok {
                cap(Availability::Unavailable, "stock Mullvad not detected")
            } else if mv != VersionSupport::Supported {
                cap(
                    Availability::ReadOnly,
                    "Mullvad version unknown or untested: status only",
                )
            } else {
                cap(
                    Availability::Available,
                    "could connect Mullvad, assert lockdown and keep the mesh stopped (not yet implemented)",
                )
            };
            Matrix {
                vpn_only,
                mode_a: mesh(
                    Availability::Experimental,
                    "nftables overlay, weaker guarantee than the owned daemon",
                ),
                mode_b: mesh(
                    Availability::Refused,
                    "not supported yet: the VPN daemon cannot route the Tailscale underlay directly",
                ),
                mode_c: mesh(
                    Availability::Experimental,
                    "shielded-underlay exit-node forwarding is unverified; direct underlay is not supported",
                ),
                mode_d: mesh(
                    Availability::Refused,
                    "not supported yet: entering Mode D requires an atomic exit-node and routing-mode operation",
                ),
            }
        }
    }
}

/// The full report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub platform: Platform,
    pub mullvad: ComponentReport,
    pub tailscale: ComponentReport,
    pub harness: Matrix,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComponentReport {
    #[serde(flatten)]
    pub obs: ComponentObs,
    pub version_support: VersionSupport,
}

/// Builds the report from observations (pure).
pub fn build_report(platform: Platform, obs: Observations) -> Report {
    let harness = capability_matrix(platform, &obs);
    let mullvad = ComponentReport {
        version_support: mullvad_support(obs.mullvad.version.as_deref()),
        obs: obs.mullvad,
    };
    let tailscale = ComponentReport {
        version_support: tailscale_support(obs.tailscale.version.as_deref()),
        obs: obs.tailscale,
    };
    Report {
        platform,
        mullvad,
        tailscale,
        harness,
        read_only: true,
    }
}

/// Keeps a version string printable and short: it comes from external
/// metadata and ends up on a terminal.
pub fn sanitize_version(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 64
        || !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+:_~".contains(&b))
    {
        return None;
    }
    Some(t.to_owned())
}

/// Parses `systemctl show -p LoadState -p ActiveState -p MainPID <unit>`
/// into `(installed, state, pid)`.
pub fn parse_systemctl_show(text: &str) -> (bool, RunState, Option<u32>) {
    let (mut load, mut active, mut pid) = (None, None, None);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("LoadState", v)) => load = Some(v.trim()),
            Some(("ActiveState", v)) => active = Some(v.trim()),
            Some(("MainPID", v)) => pid = v.trim().parse::<u32>().ok().filter(|p| *p != 0),
            _ => {}
        }
    }
    let installed = matches!(load, Some("loaded" | "masked" | "error" | "bad-setting"));
    let state = match active {
        Some("active") => RunState::Running,
        Some("inactive") => RunState::Stopped,
        Some(_) => RunState::Other,
        None => RunState::Unknown,
    };
    (installed, state, pid)
}

/// Cleans `dpkg-query -W -f='${Version}'` / `rpm -q --qf '%{VERSION}'`
/// output: strips an epoch and drops anything that is not a plain version.
pub fn parse_package_version(text: &str) -> Option<String> {
    let first = text.lines().next()?.trim();
    let v = first.split_once(':').map_or(first, |(_, r)| r);
    sanitize_version(v)
}

/// Parsed service facts from the Windows probe script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinService {
    pub installed: bool,
    pub state: RunState,
    pub pid: Option<u32>,
    pub version: Option<String>,
}

/// Parses the JSON emitted by the Windows probe script: an array of
/// `{name, present, state, pid, version}` objects.
pub fn parse_windows_probe(json: &str) -> Vec<(String, WinService)> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let items = match &v {
        serde_json::Value::Array(a) => a.clone(),
        o @ serde_json::Value::Object(_) => vec![o.clone()],
        _ => return Vec::new(),
    };
    items
        .iter()
        .filter_map(|o| {
            let name = o.get("name")?.as_str()?.to_owned();
            let present = o.get("present").and_then(|p| p.as_bool()).unwrap_or(false);
            let state = match o.get("state").and_then(|s| s.as_str()) {
                Some("Running") => RunState::Running,
                Some("Stopped") => RunState::Stopped,
                Some(_) => RunState::Other,
                None => RunState::Unknown,
            };
            let pid = o
                .get("pid")
                .and_then(serde_json::Value::as_u64)
                .and_then(|p| u32::try_from(p).ok())
                .filter(|p| *p != 0);
            let version = o
                .get("version")
                .and_then(|s| s.as_str())
                .and_then(sanitize_version);
            Some((
                name,
                WinService {
                    installed: present,
                    state,
                    pid,
                    version,
                },
            ))
        })
        .collect()
}

/// Runs a command with a hard timeout and an output cap. Returns stdout on
/// exit status 0.
fn run_capture(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout).take(64 * 1024).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().ok()?;
    status
        .filter(|s| s.success())
        .map(|_| String::from_utf8_lossy(&out).into_owned())
}

#[cfg(windows)]
const MULLVAD_PIPE: &str = r"\\.\pipe\Mullvad VPN";
#[cfg(windows)]
const TAILSCALE_PIPE_NAME: &str = r"ProtectedPrefix\Administrators\Tailscale\tailscaled";
#[cfg(windows)]
const TAILSCALE_PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\Tailscale\tailscaled";

/// Names currently present in the pipe namespace. Listing the directory does
/// not open or connect to any pipe.
#[cfg(windows)]
fn list_pipes() -> Vec<String> {
    std::fs::read_dir(r"\\.\pipe\")
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(windows)]
const WIN_PROBE_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$pf = $env:ProgramFiles
$exe = @{ MullvadVPN = "$pf\Mullvad VPN\resources\mullvad-daemon.exe"; Tailscale = "$pf\Tailscale\tailscaled.exe" }
$out = @()
foreach ($n in 'MullvadVPN', 'Tailscale') {
  $s = Get-CimInstance -ClassName Win32_Service -Filter "Name='$n'"
  $v = $null
  if (Test-Path -LiteralPath $exe[$n]) { $v = (Get-Item -LiteralPath $exe[$n]).VersionInfo.ProductVersion }
  $out += [pscustomobject]@{ name = $n; present = [bool]$s; state = [string]$s.State; pid = [int]$s.ProcessId; version = $v }
}
ConvertTo-Json -InputObject $out -Compress
"#;

#[cfg(windows)]
fn collect() -> Observations {
    let mut mullvad = ComponentObs::absent("MullvadVPN", MULLVAD_PIPE);
    let mut tailscale = ComponentObs::absent("Tailscale", TAILSCALE_PIPE);
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let ps = format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let parsed = run_capture(
        &ps,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            WIN_PROBE_SCRIPT,
        ],
        &[],
    )
    .map(|o| parse_windows_probe(&o))
    .unwrap_or_default();
    let apply = |obs: &mut ComponentObs, svc: &WinService| {
        obs.installed = svc.installed;
        obs.state = svc.state;
        obs.pid = svc.pid;
        obs.version = svc.version.clone();
    };
    for (name, svc) in &parsed {
        match name.as_str() {
            "MullvadVPN" => apply(&mut mullvad, svc),
            "Tailscale" => apply(&mut tailscale, svc),
            _ => {}
        }
    }
    let pipes = list_pipes();
    // Pipe names are case-insensitive. The flat listing shows prefixed
    // names whole (see `TAILSCALE_PIPE_NAME`).
    // Never open the pipe itself: that would be a connection.
    let has = |name: &str| pipes.iter().any(|p| p.eq_ignore_ascii_case(name));
    mullvad.endpoint_present = has("Mullvad VPN");
    tailscale.endpoint_present = has(TAILSCALE_PIPE_NAME);
    Observations { mullvad, tailscale }
}

#[cfg(target_os = "linux")]
fn collect() -> Observations {
    const SYSTEMCTL: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];
    let first_existing =
        |c: &[&'static str]| c.iter().copied().find(|p| std::path::Path::new(p).exists());
    let unit = |name: &str| -> (bool, RunState, Option<u32>) {
        let Some(bin) = first_existing(SYSTEMCTL) else {
            return (false, RunState::Unknown, None);
        };
        run_capture(
            bin,
            &[
                "show",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "-p",
                "MainPID",
                name,
            ],
            &[],
        )
        .map_or((false, RunState::Unknown, None), |o| {
            parse_systemctl_show(&o)
        })
    };
    let pkg_version = |pkg: &str| -> Option<String> {
        if let Some(dpkg) = first_existing(&["/usr/bin/dpkg-query"])
            && let Some(o) = run_capture(dpkg, &["-W", "-f=${Version}", pkg], &[])
            && let Some(v) = parse_package_version(&o)
        {
            return Some(v);
        }
        let rpm = first_existing(&["/usr/bin/rpm", "/bin/rpm"])?;
        run_capture(rpm, &["-q", "--qf", "%{VERSION}", pkg], &[])
            .and_then(|o| parse_package_version(&o))
    };
    let exists = |p: &str| std::fs::symlink_metadata(p).is_ok();

    let mut mullvad = ComponentObs::absent("mullvad-daemon.service", "/var/run/mullvad-vpn");
    let (i, s, p) = unit("mullvad-daemon.service");
    mullvad.installed = i;
    mullvad.state = s;
    mullvad.pid = p;
    mullvad.version = pkg_version("mullvad-vpn");
    mullvad.endpoint_present = exists("/var/run/mullvad-vpn");

    let mut tailscale =
        ComponentObs::absent("tailscaled.service", "/var/run/tailscale/tailscaled.sock");
    let (i, s, p) = unit("tailscaled.service");
    tailscale.installed = i;
    tailscale.state = s;
    tailscale.pid = p;
    tailscale.version = pkg_version("tailscale");
    tailscale.endpoint_present = exists("/var/run/tailscale/tailscaled.sock");
    Observations { mullvad, tailscale }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn collect() -> Observations {
    Observations {
        mullvad: ComponentObs::absent("", ""),
        tailscale: ComponentObs::absent("", ""),
    }
}

/// Probes this machine (read-only).
pub fn detect() -> Report {
    build_report(Platform::current(), collect())
}

fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn state_str(s: RunState) -> &'static str {
    match s {
        RunState::Running => "running",
        RunState::Stopped => "stopped",
        RunState::Other => "other",
        RunState::Unknown => "unknown",
    }
}

fn support_str(s: VersionSupport) -> &'static str {
    match s {
        VersionSupport::Supported => "supported",
        VersionSupport::Untested => "untested",
        VersionSupport::Unknown => "unknown",
    }
}

fn render_component(out: &mut String, label: &str, c: &ComponentReport) {
    use std::fmt::Write as _;
    let o = &c.obs;
    let _ = writeln!(
        out,
        "{label}: installed={} service={} state={} pid={} version={} ({}) endpoint={} present={}",
        yn(o.installed),
        o.service,
        state_str(o.state),
        o.pid.map_or_else(|| "-".to_owned(), |p| p.to_string()),
        o.version.as_deref().unwrap_or("unknown"),
        support_str(c.version_support),
        o.endpoint,
        yn(o.endpoint_present),
    );
}

/// Human-readable report.
pub fn render_text(r: &Report) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Burrow harness detection (read-only; nothing was contacted or changed)"
    );
    let _ = writeln!(out, "platform: {:?}", r.platform);
    render_component(&mut out, "vpn ", &r.mullvad);
    render_component(&mut out, "mesh", &r.tailscale);
    let _ = writeln!(out, "endpoint servers were not opened or verified");
    let _ = writeln!(out, "harness capability:");
    let rows = [
        ("VPN only", &r.harness.vpn_only),
        ("Mode A", &r.harness.mode_a),
        ("Mode B", &r.harness.mode_b),
        ("Mode C", &r.harness.mode_c),
        ("Mode D", &r.harness.mode_d),
    ];
    for (name, c) in rows {
        let _ = writeln!(
            out,
            "  {name:<9} {:<34} {}",
            c.availability.label(),
            c.reason
        );
    }
    out
}

/// Entry point for `burrow-service detect [--json]`. Returns the exit code.
pub fn run_cli(args: &[std::ffi::OsString]) -> u8 {
    let mut json = false;
    for a in args {
        match a.to_str() {
            Some("--json") => json = true,
            _ => {
                eprintln!(
                    "burrow-service detect: unexpected argument\nusage: burrow-service detect [--json]"
                );
                return 2;
            }
        }
    }
    let report = detect();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("burrow-service detect: {e}");
                return 1;
            }
        }
    } else {
        print!("{}", render_text(&report));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comp(installed: bool, version: Option<&str>) -> ComponentObs {
        ComponentObs {
            installed,
            service: "svc".into(),
            state: RunState::Running,
            pid: Some(7),
            version: version.map(str::to_owned),
            endpoint: "ep".into(),
            endpoint_present: installed,
        }
    }

    fn obs(mv: Option<&str>, ts: Option<&str>) -> Observations {
        Observations {
            mullvad: comp(mv.is_some(), mv),
            tailscale: comp(ts.is_some(), ts),
        }
    }

    fn avail(m: &Matrix) -> [Availability; 5] {
        [
            m.vpn_only.availability,
            m.mode_a.availability,
            m.mode_b.availability,
            m.mode_c.availability,
            m.mode_d.availability,
        ]
    }

    #[test]
    fn windows_refuses_all_modes() {
        use Availability::*;
        let m = capability_matrix(Platform::Windows, &obs(Some("2026.5"), Some("1.104.5")));
        assert_eq!(avail(&m), [Available, Refused, Refused, Refused, Refused]);
        // Unknown Mullvad: status only, modes still refused.
        let m = capability_matrix(Platform::Windows, &obs(Some("2030.1"), Some("1.104.5")));
        assert_eq!(avail(&m), [ReadOnly, Refused, Refused, Refused, Refused]);
        let m = capability_matrix(Platform::Windows, &obs(None, Some("1.104.5")));
        assert_eq!(avail(&m), [Unavailable, Refused, Refused, Refused, Refused]);
    }

    #[test]
    fn linux_matrix_supported() {
        use Availability::*;
        let m = capability_matrix(Platform::Linux, &obs(Some("2026.5"), Some("1.104.5")));
        assert_eq!(
            avail(&m),
            [Available, Experimental, Refused, Experimental, Refused]
        );
    }

    #[test]
    fn linux_untested_versions_are_read_only() {
        use Availability::*;
        let m = capability_matrix(Platform::Linux, &obs(Some("2026.5-beta1"), Some("1.104.5")));
        assert_eq!(
            avail(&m),
            [ReadOnly, ReadOnly, ReadOnly, ReadOnly, ReadOnly]
        );
        let m = capability_matrix(Platform::Linux, &obs(Some("2026.5"), Some("9.9.9")));
        assert_eq!(
            avail(&m),
            [Available, ReadOnly, ReadOnly, ReadOnly, ReadOnly]
        );
        // Installed but version could not be read: unknown is read-only.
        let m = capability_matrix(
            Platform::Linux,
            &Observations {
                mullvad: comp(true, None),
                tailscale: comp(true, Some("1.104.5")),
            },
        );
        assert_eq!(
            avail(&m),
            [ReadOnly, ReadOnly, ReadOnly, ReadOnly, ReadOnly]
        );
    }

    #[test]
    fn linux_missing_components() {
        use Availability::*;
        let m = capability_matrix(Platform::Linux, &obs(Some("2026.5"), None));
        assert_eq!(
            avail(&m),
            [
                Available,
                Unavailable,
                Unavailable,
                Unavailable,
                Unavailable
            ]
        );
        let m = capability_matrix(Platform::Linux, &obs(None, Some("1.104.5")));
        assert_eq!(
            avail(&m),
            [
                Unavailable,
                Unavailable,
                Unavailable,
                Unavailable,
                Unavailable
            ]
        );
        let m = capability_matrix(Platform::Other, &obs(Some("2026.5"), Some("1.104.5")));
        assert!(avail(&m).iter().all(|a| *a == Unavailable));
    }

    #[test]
    fn mode_c_is_experimental_only_on_linux_with_checked_daemons() {
        use Availability::*;
        let linux = capability_matrix(Platform::Linux, &obs(Some("2026.5"), Some("1.104.5")));
        assert_eq!(linux.mode_c.availability, Experimental);

        let windows = capability_matrix(Platform::Windows, &obs(Some("2026.5"), Some("1.104.5")));
        assert_eq!(windows.mode_c.availability, Refused);

        let other = capability_matrix(Platform::Other, &obs(Some("2026.5"), Some("1.104.5")));
        assert_eq!(other.mode_c.availability, Unavailable);
    }

    #[test]
    fn version_support() {
        assert_eq!(mullvad_support(Some("2026.5")), VersionSupport::Supported);
        assert_eq!(mullvad_support(Some("2026.5.1")), VersionSupport::Untested);
        assert_eq!(
            mullvad_support(Some("2026.5-dev-abc")),
            VersionSupport::Untested
        );
        assert_eq!(mullvad_support(None), VersionSupport::Unknown);
        assert_eq!(
            tailscale_support(Some("1.104.5-t1a2b3c-gdeadbeef")),
            VersionSupport::Supported
        );
        assert_eq!(
            tailscale_support(Some("1.104.5-1")),
            VersionSupport::Supported
        );
        assert_eq!(tailscale_support(Some("1.104.6")), VersionSupport::Untested);
        assert_eq!(tailscale_support(Some("garbage")), VersionSupport::Untested);
        assert_eq!(tailscale_core_version("1:1.104.5-1"), Some("1.104.5"));
        assert_eq!(tailscale_core_version("1..5"), None);
    }

    #[test]
    fn parses_systemctl() {
        let t = "LoadState=loaded\nActiveState=active\nMainPID=4242\n";
        assert_eq!(
            parse_systemctl_show(t),
            (true, RunState::Running, Some(4242))
        );
        let t = "LoadState=loaded\nActiveState=inactive\nMainPID=0\n";
        assert_eq!(parse_systemctl_show(t), (true, RunState::Stopped, None));
        let t = "LoadState=not-found\nActiveState=inactive\nMainPID=0\n";
        assert_eq!(parse_systemctl_show(t), (false, RunState::Stopped, None));
        let t = "LoadState=loaded\nActiveState=activating\nMainPID=9\n";
        assert_eq!(parse_systemctl_show(t), (true, RunState::Other, Some(9)));
        assert_eq!(parse_systemctl_show(""), (false, RunState::Unknown, None));
        assert_eq!(
            parse_systemctl_show("garbage"),
            (false, RunState::Unknown, None)
        );
    }

    #[test]
    fn parses_package_versions() {
        assert_eq!(parse_package_version("2026.5\n").as_deref(), Some("2026.5"));
        assert_eq!(
            parse_package_version("1:1.104.5-1").as_deref(),
            Some("1.104.5-1")
        );
        assert_eq!(parse_package_version(""), None);
        assert_eq!(parse_package_version("a b"), None);
        assert_eq!(parse_package_version("\x1b[31m1.0"), None);
        assert_eq!(parse_package_version(&"1".repeat(65)), None);
    }

    #[test]
    fn parses_windows_probe() {
        let j = r#"[{"name":"MullvadVPN","present":true,"state":"Running","pid":1234,"version":"2026.5"},
                    {"name":"Tailscale","present":false,"state":"","pid":0,"version":null}]"#;
        let p = parse_windows_probe(j);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].0, "MullvadVPN");
        assert_eq!(
            p[0].1,
            WinService {
                installed: true,
                state: RunState::Running,
                pid: Some(1234),
                version: Some("2026.5".into())
            }
        );
        assert!(!p[1].1.installed);
        assert_eq!(p[1].1.pid, None);
        assert_eq!(p[1].1.version, None);
        // Single object (PowerShell unwraps one-element arrays).
        let one = parse_windows_probe(
            r#"{"name":"Tailscale","present":true,"state":"Stopped","pid":0,"version":"1.104.5-t1-gabc"}"#,
        );
        assert_eq!(one[0].1.state, RunState::Stopped);
        assert!(parse_windows_probe("not json").is_empty());
        assert!(parse_windows_probe("42").is_empty());
        // Hostile version strings are dropped.
        let bad = parse_windows_probe(
            r#"[{"name":"MullvadVPN","present":true,"state":"Running","pid":1,"version":"1.0\u001b[2J"}]"#,
        );
        assert_eq!(bad[0].1.version, None);
    }

    #[test]
    fn report_serializes_without_secret_shaped_fields() {
        let r = build_report(Platform::Linux, obs(Some("2026.5"), Some("1.104.5")));
        assert!(r.read_only);
        let j = serde_json::to_string(&r).expect("serialize");
        for banned in ["account", "key", "peer", "token", "secret"] {
            assert!(!j.contains(banned), "unexpected field text: {banned}");
        }
        assert!(j.contains("\"mode_c\""));
        let text = render_text(&r);
        assert!(text.contains("Mode C"));
        assert!(text.contains("refused"));
    }
}
