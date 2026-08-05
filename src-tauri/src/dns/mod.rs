//! DNS module for MullScale
//!
//! Provides Windows DNS and NRPT (Name Resolution Policy Table) management
//! for split DNS between Tailscale MagicDNS and Mullvad DNS.

use anyhow::Result;
use tracing::{debug, error, info, warn};

use crate::types::{DNSServer, NRPTRule};

/// DNSManager handles Windows DNS and NRPT operations
pub struct DNSManager {
    /// Whether split DNS is enabled
    enabled: bool,

    /// Priority for Tailscale DNS
    tailscale_dns_priority: u32,

    /// Priority for Mullvad DNS
    mullvad_dns_priority: u32,

    /// Fallback DNS servers
    fallback_dns: Vec<String>,
}

impl DNSManager {
    /// Create a new DNSManager with default settings
    pub fn new() -> Self {
        Self {
            enabled: true,
            tailscale_dns_priority: 10,
            mullvad_dns_priority: 20,
            fallback_dns: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        }
    }

    /// Enable or disable split DNS
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Set DNS priorities
    pub fn set_priorities(&mut self, tailscale: u32, mullvad: u32) {
        self.tailscale_dns_priority = tailscale;
        self.mullvad_dns_priority = mullvad;
    }

    /// Set fallback DNS servers
    pub fn set_fallback_dns(&mut self, servers: Vec<String>) {
        self.fallback_dns = servers;
    }

    /// Get the current DNS configuration
    pub fn get_dns_status(&self) -> Result<serde_json::Value> {
        debug!("Getting DNS status...");

        let system_dns = self.get_system_dns_servers()?;
        let tailscale_dns = if self.enabled {
            vec![DNSServer {
                ip: "100.100.100.100".to_string(),
                interface: "tailscale".to_string(),
                priority: self.tailscale_dns_priority,
            }]
        } else {
            vec![]
        };

        let mullvad_dns = if self.enabled {
            vec![DNSServer {
                ip: "109.109.109.109".to_string(),
                interface: "mullvad".to_string(),
                priority: self.mullvad_dns_priority,
            }]
        } else {
            vec![]
        };

        let nrpt_rules = self.get_nrpt_rules()?;
        let conflicts = self.detect_conflicts(&tailscale_dns, &mullvad_dns, &system_dns);

        Ok(serde_json::json!({
            "tailscaleDNS": tailscale_dns,
            "mullvadDNS": mullvad_dns,
            "systemDNS": system_dns,
            "nrptRules": nrpt_rules,
            "conflicts": conflicts,
            "splitDNS": self.enabled,
        }))
    }

    /// Flush the DNS resolver cache
    pub fn flush_dns(&self) -> Result<()> {
        debug!("Flushing DNS cache...");

        let output = std::process::Command::new("ipconfig")
            .arg("/flushdns")
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow::anyhow!("DNS flush failed: {}", stderr));
        }

        info!("DNS cache flushed successfully");
        Ok(())
    }

    /// Add an NRPT rule for split DNS
    pub fn add_nrpt_rule(&self, namespace: &str, dns_servers: &[String], provider: &str) -> Result<()> {
        debug!("Adding NRPT rule: namespace={}, servers={:?}, provider={}", namespace, dns_servers, provider);

        // Validate provider
        if provider != "tailscale" && provider != "mullvad" && provider != "custom" {
            return Err(anyhow::anyhow!("Invalid provider: {}. Must be 'tailscale', 'mullvad', or 'custom'", provider));
        }

        // Validate DNS servers
        for server in dns_servers {
            if server.parse::<std::net::IpAddr>().is_err() {
                return Err(anyhow::anyhow!("Invalid DNS server: {}", server));
            }
        }

        // Apply NRPT rule using netsh
        let dns_server_args = dns_servers.join(" ");

        let output = std::process::Command::new("netsh")
            .args(["dns", "add", "nrpt"])
            .arg(namespace)
            .arg(dns_server_args)
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("already exists") {
                info!("NRPT rule already exists for {}", namespace);
                return Ok(());
            }
            return Err(anyhow::anyhow!("Failed to add NRPT rule: {}", stderr));
        }

        info!("NRPT rule added: {} -> {:?} (via {})", namespace, dns_servers, provider);
        Ok(())
    }

    /// Remove an NRPT rule
    pub fn remove_nrpt_rule(&self, namespace: &str) -> Result<()> {
        debug!("Removing NRPT rule: namespace={}", namespace);

        let output = std::process::Command::new("netsh")
            .args(["dns", "delete", "nrpt"])
            .arg(namespace)
            .output()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!("Failed to remove NRPT rule for {}: {}", namespace, stderr);
        }

        info!("NRPT rule removed: {}", namespace);
        Ok(())
    }

    /// Repair DNS configuration (re-apply split DNS rules)
    pub fn repair_dns(&self) -> Result<()> {
        debug!("Repairing DNS configuration...");

        // Re-apply all NRPT rules from config
        // This would read from the config file in a real implementation

        // Re-apply split DNS configuration
        if self.enabled {
            self.add_nrpt_rule("*.ts.net", &["100.100.100.100".to_string()], "tailscale")?;
        }

        info!("DNS configuration repaired");
        Ok(())
    }

    /// Test DNS resolution for a domain
    pub fn test_dns(&self, domain: &str) -> Result<serde_json::Value> {
        debug!("Testing DNS resolution for domain: {}", domain);

        // Determine which DNS server to use based on domain
        let dns_server = if domain.ends_with(".ts.net") || domain.ends_with(".tailscale.com") {
            "100.100.100.100".to_string()
        } else {
            self.fallback_dns.first().cloned().unwrap_or_else(|| "1.1.1.1".to_string())
        };

        // Test DNS resolution using nslookup
        let output = std::process::Command::new("nslookup")
            .arg(domain)
            .arg(&dns_server)
            .output()?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let success = output.status.success();

        // Parse the result
        let resolved_ip = if success {
            stdout.lines()
                .find(|l| l.contains("Address:"))
                .and_then(|l| l.split("Address:").nth(1))
                .map(|s| s.trim().to_string())
        } else {
            None
        };

        Ok(serde_json::json!({
            "domain": domain,
            "dnsServer": dns_server,
            "success": success,
            "resolvedIP": resolved_ip,
            "output": stdout,
            "error": if success { None } else { Some(stderr) },
        }))
    }

    // ── Helper Functions ──────────────────────────────────────

    /// Get system DNS servers from Windows
    fn get_system_dns_servers(&self) -> Result<Vec<DNSServer>> {
        let output = std::process::Command::new("powershell")
            .args(["-Command", "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json"])
            .output()
            .map_err(|e| anyhow::anyhow!("Failed to get DNS servers: {}", e))?;

        if !output.status.success() {
            return Err(anyhow::anyhow!("Failed to get DNS servers"));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let json: serde_json::Value = serde_json::from_str(&stdout)
            .map_err(|e| anyhow::anyhow!("Failed to parse DNS info: {}", e))?;

        let mut dns_servers = Vec::new();

        let items = match &json {
            serde_json::Value::Array(arr) => arr.clone(),
            serde_json::Value::Object(_) => vec![json.clone()],
            _ => vec![],
        };

        for item in &items {
            let interface = item.get("InterfaceAlias")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();

            if let Some(servers) = item.get("ServerAddresses").and_then(|v| v.as_array()) {
                for (idx, server) in servers.iter().enumerate() {
                    if let Some(ip) = server.as_str() {
                        dns_servers.push(DNSServer {
                            ip: ip.to_string(),
                            interface: interface.clone(),
                            priority: idx as u32 + 1,
                        });
                    }
                }
            }
        }

        Ok(dns_servers)
    }

    /// Get current NRPT rules from Windows
    fn get_nrpt_rules(&self) -> Result<Vec<NRPTRule>> {
        let output = std::process::Command::new("netsh")
            .args(["dns", "show", "nrpt"])
            .output()?;

        if !output.status.success() {
            return Ok(vec![]);
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut rules = Vec::new();

        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("Rule") || line.starts_with("---") {
                continue;
            }

            if let Some((namespace, servers)) = self.parse_nrpt_line(line) {
                rules.push(NRPTRule {
                    namespace,
                    dns_servers: servers,
                    direct_query: Some(false),
                });
            }
        }

        Ok(rules)
    }

    /// Parse a line from netsh NRPT output
    fn parse_nrpt_line(&self, line: &str) -> Option<(String, Vec<String>)> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            return None;
        }

        let namespace = parts[0].to_string();
        let servers = parts[1..].iter().map(|s| s.to_string()).collect();

        Some((namespace, servers))
    }

    /// Detect DNS conflicts
    fn detect_conflicts(
        &self,
        tailscale_dns: &[DNSServer],
        mullvad_dns: &[DNSServer],
        system_dns: &[DNSServer],
    ) -> Vec<crate::types::DNSConflict> {
        let mut conflicts = Vec::new();

        if !tailscale_dns.is_empty() && !mullvad_dns.is_empty() && !system_dns.is_empty() {
            for ts_dns in tailscale_dns {
                for mv_dns in mullvad_dns {
                    if ts_dns.ip == mv_dns.ip {
                        conflicts.push(crate::types::DNSConflict {
                            domain: "all".to_string(),
                            servers: vec![ts_dns.ip.clone()],
                            severity: "warning".to_string(),
                        });
                    }
                }
            }
        }

        conflicts
    }
}

impl Default for DNSManager {
    fn default() -> Self {
        Self::new()
    }
}
