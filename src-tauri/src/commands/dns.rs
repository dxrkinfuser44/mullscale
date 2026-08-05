//! DNS commands for MullScale
//!
//! Provides Windows DNS and NRPT (Name Resolution Policy Table) management
//! for split DNS between Tailscale MagicDNS and Mullvad DNS.

use tauri::State;
use tracing::{debug, error, info, warn};

use crate::state::AppState;
use crate::types::{DNSServer, NRPTRule};

/// Get current DNS and NRPT status
#[tauri::command]
pub async fn get_dns_status(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<serde_json::Value, String> {
    debug!("get_dns_status called");

    let config = state.get_config();

    // Get system DNS servers
    let system_dns = get_system_dns_servers()?;

    // Get Tailscale DNS (MagicDNS)
    let tailscale_dns = if config.dns.enable_split_dns {
        vec![DNSServer {
            ip: "100.100.100.100".to_string(),
            interface: "tailscale".to_string(),
            priority: config.dns.tailscale_dns_priority,
        }]
    } else {
        vec![]
    };

    // Get Mullvad DNS
    let mullvad_dns = if config.mullvad.dns.enabled {
        vec![DNSServer {
            ip: "109.109.109.109".to_string(), // Mullvad's default DNS
            interface: "mullvad".to_string(),
            priority: config.dns.mullvad_dns_priority,
        }]
    } else {
        vec![]
    };

    // Get NRPT rules
    let nrpt_rules = get_nrpt_rules()?;

    // Detect conflicts
    let conflicts = detect_dns_conflicts(&tailscale_dns, &mullvad_dns, &system_dns);

    Ok(serde_json::json!({
        "tailscaleDNS": tailscale_dns,
        "mullvadDNS": mullvad_dns,
        "systemDNS": system_dns,
        "nrptRules": nrpt_rules,
        "conflicts": conflicts,
        "splitDNS": config.dns.enable_split_dns,
    }))
}

/// Flush the DNS resolver cache
#[tauri::command]
pub async fn flush_dns(_state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("flush_dns called");

    let output = std::process::Command::new("ipconfig")
        .arg("/flushdns")
        .output()
        .map_err(|e| format!("Failed to flush DNS: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("DNS flush failed: {}", stderr));
    }

    info!("DNS cache flushed successfully");
    Ok("DNS cache flushed".to_string())
}

/// Add an NRPT rule for split DNS
#[tauri::command]
pub async fn add_nrpt_rule(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    namespace: String,
    dns_servers: Vec<String>,
    provider: String,
) -> Result<String, String> {
    debug!("add_nrpt_rule called: namespace={}, servers={:?}, provider={}", namespace, dns_servers, provider);

    // Validate provider
    if provider != "tailscale" && provider != "mullvad" && provider != "custom" {
        return Err(format!("Invalid provider: {}. Must be 'tailscale', 'mullvad', or 'custom'", provider));
    }

    // Validate DNS servers
    for server in &dns_servers {
        if server.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("Invalid DNS server: {}", server));
        }
    }

    // Apply NRPT rule using Windows API or netsh
    apply_nrpt_rule(&namespace, &dns_servers, &provider)?;

    // Update config
    let mut config = state.get_config();
    config.dns.nrpt_rules.push(crate::types::NRPTRuleConfig {
        namespace: namespace.clone(),
        dns_servers: dns_servers.clone(),
        provider: provider.clone(),
        enabled: true,
    });

    state.update_config(|c| c.dns.nrpt_rules = config.dns.nrpt_rules.clone());
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;

    info!("NRPT rule added: {} -> {:?} (via {})", namespace, dns_servers, provider);
    Ok(format!("NRPT rule added for {}", namespace))
}

/// Remove an NRPT rule
#[tauri::command]
pub async fn remove_nrpt_rule(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    namespace: String,
) -> Result<String, String> {
    debug!("remove_nrpt_rule called: namespace={}", namespace);

    // Remove from Windows NRPT
    remove_nrpt_rule_from_windows(&namespace)?;

    // Update config
    let mut config = state.get_config();
    config.dns.nrpt_rules.retain(|r| r.namespace != namespace);

    state.update_config(|c| c.dns.nrpt_rules = config.dns.nrpt_rules.clone());
    state.config_changed.store(true, std::sync::atomic::Ordering::Relaxed);

    state.save_config().await.map_err(|e| e.to_string())?;

    info!("NRPT rule removed: {}", namespace);
    Ok(format!("NRPT rule removed for {}", namespace))
}

/// Repair DNS configuration (re-apply split DNS rules)
#[tauri::command]
pub async fn repair_dns(state: State<'_, std::sync::Arc<crate::state::AppState>>) -> Result<String, String> {
    debug!("repair_dns called");

    let config = state.get_config();

    // Re-apply all NRPT rules
    for rule in &config.dns.nrpt_rules {
        if rule.enabled {
            if let Err(e) = apply_nrpt_rule(&rule.namespace, &rule.dns_servers, &rule.provider) {
                warn!("Failed to apply NRPT rule for {}: {}", rule.namespace, e);
            }
        }
    }

    // Re-apply split DNS configuration
    if config.dns.enable_split_dns {
        // Ensure Tailscale DNS is set for *.ts.net domains
        apply_nrpt_rule("*.ts.net", &["100.100.100.100".to_string()], "tailscale")?;
    }

    info!("DNS configuration repaired");
    Ok("DNS configuration repaired".to_string())
}

/// Test DNS resolution for a given domain
#[tauri::command]
pub async fn test_dns(
    state: State<'_, std::sync::Arc<crate::state::AppState>>,
    domain: String,
) -> Result<serde_json::Value, String> {
    debug!("test_dns called: domain={}", domain);

    let config = state.get_config();

    // Determine which DNS server to use based on domain
    let dns_server = if domain.ends_with(".ts.net") || domain.ends_with(".tailscale.com") {
        config.dns.nrpt_rules.iter()
            .find(|r| r.provider == "tailscale")
            .and_then(|r| r.dns_servers.first().cloned())
            .unwrap_or_else(|| "100.100.100.100".to_string())
    } else {
        config.dns.fallback_dns.first().cloned().unwrap_or_else(|| "1.1.1.1".to_string())
    };

    // Test DNS resolution using nslookup
    let output = std::process::Command::new("nslookup")
        .arg(&domain)
        .arg(&dns_server)
        .output()
        .map_err(|e| format!("Failed to test DNS: {}", e))?;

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

// ── Windows DNS/NRPT Implementation ───────────────────────────────

/// Get system DNS servers from Windows
fn get_system_dns_servers() -> Result<Vec<DNSServer>, String> {
    let output = std::process::Command::new("powershell")
        .args(["-Command", "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json"])
        .output()
        .map_err(|e| format!("Failed to get DNS servers: {}", e))?;

    if !output.status.success() {
        return Err("Failed to get DNS servers".to_string());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("Failed to parse DNS info: {}", e))?;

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

/// Get adapter name from a pointer
unsafe fn get_adapter_name(name_ptr: *const u16) -> String {
    if name_ptr.is_null() {
        return "unknown".to_string();
    }
    let len = (0..).take_while(|&i| *name_ptr.add(i) != 0).count();
    let slice = std::slice::from_raw_parts(name_ptr, len);
    String::from_utf16_lossy(slice)
}

/// Apply an NRPT rule using Windows DNS Client API
fn apply_nrpt_rule(namespace: &str, dns_servers: &[String], provider: &str) -> Result<(), String> {
    // Use the Windows DNS Client API (dnscmmc.dll) or fall back to netsh
    // The NRPT is managed via the Windows DNS Client service

    // Approach: use netsh for reliability
    let dns_server_args = dns_servers.join(" ");

    let output = std::process::Command::new("netsh")
        .args(["dns", "add", "nrpt"])
        .arg(namespace)
        .arg(dns_server_args)
        .output()
        .map_err(|e| format!("Failed to add NRPT rule: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // NRPT rules may already exist, which is fine
        if stderr.contains("already exists") || stderr.contains("ERROR_DS_OBJECT_ALREADY_EXISTS") {
            info!("NRPT rule already exists for {}", namespace);
            return Ok(());
        }
        return Err(format!("Failed to add NRPT rule: {}", stderr));
    }

    info!("NRPT rule applied: {} -> {:?} (via {})", namespace, dns_servers, provider);
    Ok(())
}

/// Remove an NRPT rule from Windows
fn remove_nrpt_rule_from_windows(namespace: &str) -> Result<(), String> {
    let output = std::process::Command::new("netsh")
        .args(["dns", "delete", "nrpt"])
        .arg(namespace)
        .output()
        .map_err(|e| format!("Failed to remove NRPT rule: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!("Failed to remove NRPT rule for {}: {}", namespace, stderr);
        // Rule may not exist, which is fine
    }

    Ok(())
}

/// Get current NRPT rules from Windows
fn get_nrpt_rules() -> Result<Vec<NRPTRule>, String> {
    // Query NRPT rules via netsh
    let output = std::process::Command::new("netsh")
        .args(["dns", "show", "nrpt"])
        .output()
        .map_err(|e| format!("Failed to query NRPT rules: {}", e))?;

    if !output.status.success() {
        return Ok(vec![]); // No rules configured
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut rules = Vec::new();

    // Parse netsh output (simplified)
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Rule") || line.starts_with("---") {
            continue;
        }

        // Try to parse namespace and DNS servers
        if let Some((namespace, servers)) = parse_nrpt_line(line) {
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
fn parse_nrpt_line(line: &str) -> Option<(String, Vec<String>)> {
    // Format is typically: "namespace  dns-servers"
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }

    let namespace = parts[0].to_string();
    let servers = parts[1..].iter().map(|s| s.to_string()).collect();

    Some((namespace, servers))
}

/// Detect DNS conflicts between Tailscale, Mullvad, and system DNS
fn detect_dns_conflicts(
    tailscale_dns: &[DNSServer],
    mullvad_dns: &[DNSServer],
    system_dns: &[DNSServer],
) -> Vec<crate::types::DNSConflict> {
    let mut conflicts = Vec::new();

    // Check if system DNS is being overridden by both VPNs
    if !tailscale_dns.is_empty() && !mullvad_dns.is_empty() && !system_dns.is_empty() {
        // Check for overlapping DNS servers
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
