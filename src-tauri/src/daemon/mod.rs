//! Daemon manager for MullScale
//!
//! Manages both tailscaled.exe and mullvad-daemon.exe as sidecar processes,
//! detects existing installs, starts/stops daemons, and polls their status.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};
use parking_lot::RwLock;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::types::{DaemonInfo, TailscaleStatus, MullvadStatus, ConnectionState, VPNProvider};

/// Manages both VPN daemon processes
pub struct DaemonManager {
    /// Path to tailscaled executable
    tailscale_path: Option<PathBuf>,

    /// Path to mullvad-daemon executable
    mullvad_daemon_path: Option<PathBuf>,

    /// Running tailscaled child process
    tailscale_process: Arc<Mutex<Option<Child>>>,

    /// Running mullvad-daemon child process
    mullvad_process: Arc<Mutex<Option<Child>>>,

    /// Current Tailscale status
    tailscale_status: Arc<RwLock<TailscaleStatus>>,

    /// Current Mullvad status
    mullvad_status: Arc<RwLock<MullvadStatus>>,

    /// Whether daemons have been initialized
    initialized: Arc<std::sync::atomic::AtomicBool>,
}

/// Detected daemon installation info
#[derive(Debug, Clone)]
pub struct DaemonInstall {
    pub name: String,
    pub path: PathBuf,
    pub version: Option<String>,
    pub install_method: InstallMethod,
}

#[derive(Debug, Clone, PartialEq)]
pub enum InstallMethod {
    /// Installed as a Windows service
    Service,
    /// Installed as a standalone binary
    Standalone,
    /// Installed via winget/chocolatey
    PackageManager,
    /// Not detected
    NotDetected,
}

impl DaemonManager {
    /// Create a new DaemonManager and detect existing installations
    pub fn new() -> Result<Self> {
        info!("Detecting VPN daemon installations...");

        let tailscale_path = Self::detect_tailscale()?;
        let mullvad_daemon_path = Self::detect_mullvad()?;

        info!(
            "Tailscale detected at: {:?}",
            tailscale_path.as_deref().and_then(|p| p.to_str())
        );
        info!(
            "Mullvad detected at: {:?}",
            mullvad_daemon_path.as_deref().and_then(|p| p.to_str())
        );

        Ok(Self {
            tailscale_path,
            mullvad_daemon_path,
            tailscale_process: Arc::new(Mutex::new(None)),
            mullvad_process: Arc::new(Mutex::new(None)),
            tailscale_status: Arc::new(RwLock::new(TailscaleStatus {
                provider: VPNProvider::Tailscale,
                state: ConnectionState::Disconnected,
                connected: false,
                last_update: chrono::Utc::now(),
                ..Default::default()
            })),
            mullvad_status: Arc::new(RwLock::new(MullvadStatus {
                provider: VPNProvider::Mullvad,
                state: ConnectionState::Disconnected,
                connected: false,
                last_update: chrono::Utc::now(),
                ..Default::default()
            })),
            initialized: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    // ── Detection ──────────────────────────────────────────────

    /// Detect tailscaled installation
    fn detect_tailscale() -> Result<Option<PathBuf>> {
        // Check common installation paths
        let candidates = [
            // Standard Tailscale install path
            PathBuf::from(r"C:\Program Files\Tailscale\tailscaled.exe"),
            // Local app data
            PathBuf::from(r"C:\Users\Public\AppData\Local\Tailscale\tailscaled.exe"),
            // Winget install location
            PathBuf::from(r"C:\Program Files\WindowsApps\Tailscale*\tailscaled.exe"),
        ];

        for path in &candidates {
            if path.exists() {
                info!("Found tailscaled at: {:?}", path);
                return Ok(Some(path.clone()));
            }
        }

        // Try to find via PATH
        if let Ok(path) = which::which("tailscaled") {
            info!("Found tailscaled in PATH: {:?}", path);
            return Ok(Some(path));
        }

        // Try Windows registry
        if let Ok(Some(reg_path)) = Self::read_registry_tailscale() {
            if reg_path.exists() {
                return Ok(Some(reg_path));
            }
        }

        warn!("tailscaled.exe not found on this system");
        Ok(None)
    }

    /// Detect mullvad-daemon installation
    fn detect_mullvad() -> Result<Option<PathBuf>> {
        let candidates = [
            PathBuf::from(r"C:\Program Files\Mullvad VPN\mullvad-daemon.exe"),
            PathBuf::from(r"C:\Program Files (x86)\Mullvad VPN\mullvad-daemon.exe"),
            PathBuf::from(r"C:\Users\Public\AppData\Local\Mullvad VPN\mullvad-daemon.exe"),
        ];

        for path in &candidates {
            if path.exists() {
                info!("Found mullvad-daemon at: {:?}", path);
                return Ok(Some(path.clone()));
            }
        }

        // Try PATH
        if let Ok(path) = which::which("mullvad-daemon") {
            info!("Found mullvad-daemon in PATH: {:?}", path);
            return Ok(Some(path));
        }

        // Try Windows registry
        if let Ok(Some(reg_path)) = Self::read_registry_mullvad() {
            if reg_path.exists() {
                return Ok(Some(reg_path));
            }
        }

        warn!("mullvad-daemon.exe not found on this system");
        Ok(None)
    }

    /// Read Tailscale install path from Windows registry
    fn read_registry_tailscale() -> Result<Option<PathBuf>> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::*;

        let subkey: Vec<u16> = r"SOFTWARE\Tailscale\Tailscale"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey = HKEY::default();
        let open_result = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };

        if open_result.is_err() {
            return Ok(None);
        }

        let mut buf = [0u16; 512];
        let mut buf_len = buf.len() as u32;

        let value_name: Vec<u16> = "InstallPath"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let query_result = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(value_name.as_ptr()),
                Some(std::ptr::null::<u32>()),
                Some(std::ptr::null_mut()),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut buf_len),
            )
        };

        unsafe { let _ = RegCloseKey(hkey); }

        if query_result.is_err() {
            return Ok(None);
        }

        let path = String::from_utf16_lossy(&buf[..buf_len as usize / 2]);
        let path = path.trim_matches('\0').to_string();
        if path.is_empty() {
            return Ok(None);
        }

        Ok(Some(PathBuf::from(path)))
    }

    /// Read Mullvad install path from Windows registry
    fn read_registry_mullvad() -> Result<Option<PathBuf>> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::*;

        let subkey: Vec<u16> = r"SOFTWARE\Mullvad VPN"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut hkey = HKEY::default();
        let open_result = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };

        if open_result.is_err() {
            return Ok(None);
        }

        let mut buf = [0u16; 512];
        let mut buf_len = buf.len() as u32;

        let value_name: Vec<u16> = "InstallPath"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let query_result = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(value_name.as_ptr()),
                Some(std::ptr::null::<u32>()),
                Some(std::ptr::null_mut()),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut buf_len),
            )
        };

        unsafe { let _ = RegCloseKey(hkey); }

        if query_result.is_err() {
            return Ok(None);
        }

        let path = String::from_utf16_lossy(&buf[..buf_len as usize / 2]);
        let path = path.trim_matches('\0').to_string();
        if path.is_empty() {
            return Ok(None);
        }

        Ok(Some(PathBuf::from(path)))
    }

    // ── Process Management ─────────────────────────────────────

    /// Start all detected daemons
    pub async fn start_all(&self) -> Result<()> {
        if let Some(ref path) = self.tailscale_path {
            self.start_tailscale(path).await?;
        } else {
            warn!("Tailscale not installed, skipping tailscaled start");
        }

        if let Some(ref path) = self.mullvad_daemon_path {
            self.start_mullvad(path).await?;
        } else {
            warn!("Mullvad not installed, skipping mullvad-daemon start");
        }

        self.initialized.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Start tailscaled as a sidecar process
    pub async fn start_tailscale(&self, path: &Path) -> Result<()> {
        info!("Starting tailscaled from: {:?}", path);

        // Check if already running as a service
        if self.is_tailscale_running()? {
            info!("tailscaled is already running (likely as a service)");
            return Ok(());
        }

        let mut cmd = Command::new(path);
        cmd.arg("--statedir")
            .arg(dirs::data_dir().unwrap_or_default().join("tailscale"))
            .arg("--socket")
            .arg(r"\\.\pipe\tailscaled.sock")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn()
            .with_context(|| format!("Failed to start tailscaled from {:?}", path))?;

        *self.tailscale_process.lock().await = Some(child);
        info!("tailscaled started successfully");
        Ok(())
    }

    /// Start mullvad-daemon as a sidecar process
    pub async fn start_mullvad(&self, path: &Path) -> Result<()> {
        info!("Starting mullvad-daemon from: {:?}", path);

        // Check if already running as a service
        if self.is_mullvad_running()? {
            info!("mullvad-daemon is already running (likely as a service)");
            return Ok(());
        }

        let mut cmd = Command::new(path);
        cmd.arg("--disable-killswitch")
            .arg("--no-warn")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn()
            .with_context(|| format!("Failed to start mullvad-daemon from {:?}", path))?;

        *self.mullvad_process.lock().await = Some(child);
        info!("mullvad-daemon started successfully");
        Ok(())
    }

    /// Stop tailscaled
    pub async fn stop_tailscale(&self) -> Result<()> {
        let mut proc = self.tailscale_process.lock().await;
        if let Some(mut child) = proc.take() {
            child.kill()?;
            let _ = child.wait()?;
            info!("tailscaled stopped");
        }
        Ok(())
    }

    /// Stop mullvad-daemon
    pub async fn stop_mullvad(&self) -> Result<()> {
        let mut proc = self.mullvad_process.lock().await;
        if let Some(mut child) = proc.take() {
            child.kill()?;
            let _ = child.wait()?;
            info!("mullvad-daemon stopped");
        }
        Ok(())
    }

    /// Stop all daemons
    pub async fn stop_all(&self) -> Result<()> {
        self.stop_tailscale().await?;
        self.stop_mullvad().await?;
        Ok(())
    }

    /// Check if tailscaled is running
    pub fn is_tailscale_running(&self) -> Result<bool> {
        // Check if the named pipe exists (indicates tailscaled is running)
        let pipe_path = r"\\.\pipe\tailscaled.sock";
        if Path::new(pipe_path).exists() {
            return Ok(true);
        }

        // Check via process list
        let output = Command::new("tasklist")
            .arg("/FI")
            .arg("IMAGENAME eq tailscaled.exe")
            .arg("/FO")
            .arg("CSV")
            .output()?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.lines().count() > 1) // header + at least one match
    }

    /// Check if mullvad-daemon is running
    pub fn is_mullvad_running(&self) -> Result<bool> {
        // Check if the named pipe exists
        let pipe_path = r"\\.\pipe\Mullvad VPN";
        if Path::new(pipe_path).exists() {
            return Ok(true);
        }

        // Check via process list
        let output = Command::new("tasklist")
            .arg("/FI")
            .arg("IMAGENAME eq mullvad-daemon.exe")
            .arg("/FO")
            .arg("CSV")
            .output()?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.lines().count() > 1)
    }

    // ── Status Polling ─────────────────────────────────────────

    /// Refresh status for both daemons
    pub async fn refresh_status(&self) -> Result<()> {
        self.refresh_tailscale_status().await?;
        self.refresh_mullvad_status().await?;
        Ok(())
    }

    /// Poll Tailscale status via `tailscale status --json`
    pub async fn refresh_tailscale_status(&self) -> Result<()> {
        let tailscale_path = match &self.tailscale_path {
            Some(p) => p,
            None => {
                warn!("tailscaled not found, cannot poll status");
                return Ok(());
            }
        };

        let output = Command::new(tailscale_path)
            .arg("status")
            .arg("--json")
            .output()
            .with_context(|| "Failed to run tailscale status")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!("tailscale status failed: {}", stderr);
            return Ok(());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let status_json: serde_json::Value = serde_json::from_str(&stdout)
            .with_context(|| "Failed to parse tailscale status JSON")?;

        // Parse the JSON into TailscaleStatus
        let mut status = self.tailscale_status.write();
        status.connected = status_json.get("BackendState")
            .and_then(|v| v.as_str())
            .map(|s| s == "Running")
            .unwrap_or(false);

        status.state = if status.connected {
            ConnectionState::Connected
        } else {
            ConnectionState::Disconnected
        };

        status.last_update = chrono::Utc::now();

        // Parse peers if available
        if let Some(peers) = status_json.get("Peer").and_then(|p| p.as_object()) {
            // Store peer info for later use
            debug!("Found {} tailscale peers", peers.len());
        }

        // Parse tailscale IP
        if let Some(ip) = status_json.get("TailscaleIPs").and_then(|ips| ips.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()) {
            status.tailscale_ip = Some(ip.to_string());
        }

        // Parse public IP
        if let Some(ip) = status_json.get("Self").and_then(|s| s.get("TailscaleIP")).and_then(|v| v.as_str()) {
            status.tailscale_ip = Some(ip.to_string());
        }

        // Parse rx/tx bytes
        if let Some(self_info) = status_json.get("Self") {
            if let Some(rx) = self_info.get("RxBytes").and_then(|v| v.as_u64()) {
                status.rx_bytes = rx;
            }
            if let Some(tx) = self_info.get("TxBytes").and_then(|v| v.as_u64()) {
                status.tx_bytes = tx;
            }
        }

        debug!("Tailscale status refreshed: connected={}", status.connected);
        Ok(())
    }

    /// Poll Mullvad status via named pipe RPC
    pub async fn refresh_mullvad_status(&self) -> Result<()> {
        let pipe_path = r"\\.\pipe\Mullvad VPN";

        if !Path::new(pipe_path).exists() {
            warn!("Mullvad named pipe not found, daemon may not be running");
            let mut status = self.mullvad_status.write();
            status.state = ConnectionState::Disconnected;
            status.connected = false;
            status.last_update = chrono::Utc::now();
            return Ok(());
        }

        // Connect to Mullvad's named pipe and send a status request
        // The Mullvad management interface uses a simple JSON-RPC protocol over named pipes
        let status_json = self.query_mullvad_rpc("status").await?;

        let mut status = self.mullvad_status.write();

        // Parse the Mullvad status response
        if let Some(state) = status_json.get("state").and_then(|s| s.as_str()) {
            status.state = match state {
                "Connected" => ConnectionState::Connected,
                "Connecting" => ConnectionState::Connecting,
                "Disconnecting" => ConnectionState::Disconnecting,
                "Error" => ConnectionState::Error,
                _ => ConnectionState::Disconnected,
            };
        }

        status.connected = status.state == ConnectionState::Connected;

        // Parse account info
        if let Some(account) = status_json.get("account").and_then(|a| a.as_str()) {
            status.account_number = Some(account.to_string());
        }

        // Parse location
        if let Some(country) = status_json.get("location").and_then(|l| l.get("country")).and_then(|c| c.as_str()) {
            status.country = Some(country.to_string());
        }
        if let Some(city) = status_json.get("location").and_then(|l| l.get("city")).and_then(|c| c.as_str()) {
            status.city = Some(city.to_string());
        }

        // Parse hostname
        if let Some(hostname) = status_json.get("hostname").and_then(|h| h.as_str()) {
            status.hostname = Some(hostname.to_string());
        }

        // Parse protocol
        if let Some(proto) = status_json.get("proto").and_then(|p| p.as_str()) {
            status.protocol = Some(proto.to_string());
        }

        // Parse endpoint
        if let Some(endpoint) = status_json.get("endpoint").and_then(|e| e.as_str()) {
            status.endpoint = Some(endpoint.to_string());
        }

        // Parse public IP
        if let Some(ip) = status_json.get("ip").and_then(|i| i.as_str()) {
            status.public_ip = Some(ip.to_string());
        }

        // Parse kill switch
        if let Some(ks) = status_json.get("killswitch").and_then(|k| k.as_bool()) {
            status.kill_switch = Some(ks);
        }

        // Parse obfuscation
        if let Some(obs) = status_json.get("obfuscation").and_then(|o| o.as_bool()) {
            status.obfuscation = Some(obs);
        }

        // Parse split tunneling
        if let Some(split) = status_json.get("split_tunnel") {
            status.split_tunneling = Some(crate::types::MullvadSplitTunnel {
                enabled: split.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                mode: split.get("mode").and_then(|v| v.as_str()).unwrap_or("exclude").to_string(),
                apps: split.get("apps").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()),
                ips: split.get("ips").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect()),
            });
        }

        status.last_update = chrono::Utc::now();

        debug!("Mullvad status refreshed: connected={}", status.connected);
        Ok(())
    }

    /// Query Mullvad's named pipe RPC
    async fn query_mullvad_rpc(&self, _method: &str) -> Result<serde_json::Value> {
        // Use Windows named pipe client to communicate with Mullvad daemon
        // The Mullvad management interface protocol is documented at:
        // https://github.com/mullvad/mullvadvpn-app/tree/main/mullvad-management-interface

        // For now, we use a simple approach: try to connect to the named pipe
        // and send a JSON-RPC request
        let mullvad_cli = which::which("mullvad").ok();

        if let Some(cli_path) = mullvad_cli {
            let output = Command::new(cli_path)
                .arg("status")
                .arg("--json")
                .output()
                .with_context(|| "Failed to run mullvad status")?;

            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return serde_json::from_str(&stdout)
                    .with_context(|| "Failed to parse mullvad status JSON");
            }
        }

        // Fallback: try direct named pipe connection using Windows API
        // This requires the windows crate's named pipe support
        warn!("Could not query Mullvad status via CLI, using cached status");
        let status = self.mullvad_status.read();
        Ok(serde_json::to_value(status.clone()).unwrap_or(serde_json::json!({})))
    }

    /// Repair routes if needed
    pub async fn repair_routes_if_needed(&self) -> Result<()> {
        // Check if routes are still valid
        // This is called periodically by the background task loop
        let tailscale_connected = self.tailscale_status.read().connected;
        let mullvad_connected = self.mullvad_status.read().connected;

        if tailscale_connected || mullvad_connected {
            debug!("Route repair check: tailscale={}, mullvad={}", tailscale_connected, mullvad_connected);
            // Route repair logic would go here
            // For now, just log that we checked
        }

        Ok(())
    }

    /// Get daemon info for both VPNs
    pub fn get_daemon_info(&self) -> Vec<DaemonInfo> {
        let mut info = Vec::new();

        info.push(DaemonInfo {
            name: "tailscaled".to_string(),
            running: self.is_tailscale_running().unwrap_or(false),
            pid: None,
            version: None,
            install_path: self.tailscale_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            config_path: dirs::config_dir().map(|d| d.join("tailscale").to_string_lossy().to_string()),
            log_path: dirs::data_dir().map(|d| d.join("tailscale").join("tailscaled.log").to_string_lossy().to_string()),
        });

        info.push(DaemonInfo {
            name: "mullvad-daemon".to_string(),
            running: self.is_mullvad_running().unwrap_or(false),
            pid: None,
            version: None,
            install_path: self.mullvad_daemon_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            config_path: dirs::config_dir().map(|d| d.join("Mullvad VPN").to_string_lossy().to_string()),
            log_path: dirs::data_dir().map(|d| d.join("Mullvad VPN").join("mullvad-daemon.log").to_string_lossy().to_string()),
        });

        info
    }

    /// Get the tailscaled path
    pub fn tailscale_path(&self) -> Option<&Path> {
        self.tailscale_path.as_deref()
    }

    /// Get the mullvad-daemon path
    pub fn mullvad_daemon_path(&self) -> Option<&Path> {
        self.mullvad_daemon_path.as_deref()
    }

    /// Get current Tailscale status (read-only)
    pub fn tailscale_status(&self) -> TailscaleStatus {
        self.tailscale_status.read().clone()
    }

    /// Get current Mullvad status (read-only)
    pub fn mullvad_status(&self) -> MullvadStatus {
        self.mullvad_status.read().clone()
    }

    /// Set the shared app state reference
    pub fn set_state(&self, _state: std::sync::Arc<crate::state::AppState>) {
        // State is stored in AppState itself; this is a placeholder
        // for future use where DaemonManager needs direct state access
    }

    /// Set the event bus reference
    pub fn set_event_bus(&self, _event_bus: std::sync::Arc<crate::events::EventBus>) {
        // Event bus is stored in AppState; this is a placeholder
        // for future use where DaemonManager needs direct event bus access
    }
}

impl Default for TailscaleStatus {
    fn default() -> Self {
        Self {
            provider: VPNProvider::Tailscale,
            state: ConnectionState::Disconnected,
            connected: false,
            tailscale_ip: None,
            public_ip: None,
            endpoint: None,
            latency_ms: None,
            rx_bytes: 0,
            tx_bytes: 0,
            uptime_seconds: None,
            error: None,
            last_update: chrono::Utc::now(),
            magic_dns: false,
            exit_node: None,
            exit_node_allow_lan: false,
            shields_up: false,
            subnet_routes: vec![],
            peers: vec![],
            dns: None,
        }
    }
}

impl Default for MullvadStatus {
    fn default() -> Self {
        Self {
            provider: VPNProvider::Mullvad,
            state: ConnectionState::Disconnected,
            connected: false,
            public_ip: None,
            endpoint: None,
            latency_ms: None,
            rx_bytes: 0,
            tx_bytes: 0,
            uptime_seconds: None,
            error: None,
            last_update: chrono::Utc::now(),
            account_number: None,
            account_expiry: None,
            country: None,
            city: None,
            hostname: None,
            protocol: None,
            port: None,
            mtu: None,
            dns: None,
            kill_switch: None,
            obfuscation: None,
            split_tunneling: None,
        }
    }
}
