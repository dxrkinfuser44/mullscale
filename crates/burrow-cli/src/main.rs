//! Unprivileged command-line client for `burrow-service`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use burrow_core::mode::{RoutingMode, check_mode_request};
use burrow_core::profile::{
    NetworkProfile, NetworkProfileDraft, Obfuscation, ProfileId, ProtocolSettings, TunnelProtocol,
};
use burrow_core::redact::{
    RedactionOptions, Redactor, escape_terminal, escape_terminal_field as field,
};
use burrow_core::split_tunnel::{
    PathFlavor, ProtectedComponents, RuleAction, RuleDraft, RuleId, Severity, SplitTunnelRule,
    analyze,
};
use burrow_proto::convert::{
    network_profile_draft_from_proto, routing_mode_from_proto, rule_draft_from_proto, rule_to_proto,
};
use burrow_proto::v1::{self, burrow_client::BurrowClient};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Status};

const DEFAULT_TIMEOUT: &str = "15";
#[cfg(unix)]
const DEFAULT_SOCKET: &str = "/run/burrow/burrow.sock";
#[cfg(windows)]
const DEFAULT_SOCKET: &str = r"\\.\pipe\burrow-service";

#[derive(Debug, Parser)]
#[command(name = "burrow", version, about = "Burrow VPN and tailnet client")]
struct Cli {
    #[arg(long, global = true, env = "BURROW_SOCKET", default_value = DEFAULT_SOCKET)]
    socket: PathBuf,
    #[arg(
        long,
        global = true,
        env = "BURROW_OUTPUT_JSON",
        default_value_t = false
    )]
    json: bool,
    #[arg(long, global = true, env = "BURROW_TIMEOUT_SECS", default_value = DEFAULT_TIMEOUT, value_parser = clap::value_parser!(u64).range(1..))]
    timeout: u64,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Status,
    Mode {
        #[command(subcommand)]
        command: ModeCommand,
    },
    Connect(ConnectArgs),
    Disconnect(WaitArgs),
    Tailnet {
        #[command(subcommand)]
        command: TailnetCommand,
    },
    Lockdown {
        action: LockdownAction,
        #[arg(long)]
        confirm_weaker: bool,
    },
    Profiles {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    SplitTunnel {
        #[command(subcommand)]
        command: SplitTunnelCommand,
    },
    InspectPath(InspectPathArgs),
    LeakCheck,
    Diagnostics {
        #[command(subcommand)]
        command: DiagnosticsCommand,
    },
    Events,
    Watch,
    Relay {
        #[command(subcommand)]
        command: RelayCommand,
    },
    Location {
        #[command(subcommand)]
        command: LocationCommand,
    },
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceCommand {
    /// Manage dual-boot device sharing on one physical computer.
    Share {
        #[command(subcommand)]
        command: DeviceShareCommand,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceShareCommand {
    /// Show device-share status.
    Status,
    /// Export an encrypted bundle and print a generated 12-word passphrase once.
    Export(DeviceShareExportArgs),
    /// Import an encrypted enrolment bundle (*.burrowshare).
    Import(DeviceShareImportArgs),
    /// Take over a stale shared device on the same device ID.
    Takeover(DeviceShareTakeoverArgs),
    /// Leave the device share on this OS.
    Leave(DeviceShareLeaveArgs),
    /// Adopt an existing device of the account as a lease (never creates one).
    /// The account number is prompted for with hidden input (or read from
    /// standard input), never taken from argv or the environment.
    Adopt(DeviceShareAdoptArgs),
}

#[derive(Debug, Args)]
struct DeviceShareAdoptArgs {
    /// Windows: adopt the device the installed Mullvad VPN app is logged in
    /// with (read-only; no account number prompt).
    #[arg(long, conflicts_with = "device_id")]
    from_installed_app: bool,
    /// Existing device ID to adopt (required without --from-installed-app).
    #[arg(long, required_unless_present = "from_installed_app")]
    device_id: Option<String>,
    /// Confirm deleting any existing device on this OS before adopting.
    #[arg(long)]
    confirm_remove_current_device: bool,
}

#[derive(Debug, Args)]
struct DeviceShareExportArgs {
    /// Output bundle path.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,
    /// Optional GPT PARTUUID of a shared ESP or FAT32/exFAT vault partition.
    #[arg(long, value_name = "PARTUUID")]
    vault: Option<String>,
    /// Relative path inside the vault volume (default: EFI/Burrow/share.vault).
    #[arg(
        long,
        value_name = "REL_PATH",
        default_value = "EFI/Burrow/share.vault"
    )]
    vault_path: String,
    /// Bundle lifetime in seconds (max 86400 = 24h).
    #[arg(long, default_value_t = 86_400)]
    ttl_seconds: u64,
}

#[derive(Debug, Args)]
struct DeviceShareImportArgs {
    /// Input bundle file (*.burrowshare).
    file: PathBuf,
    /// Read passphrase from file or `-` (stdin); if omitted, prompt on stdin.
    #[arg(long, value_name = "PATH|-")]
    passphrase_file: Option<PathBuf>,
    /// Optional account number file or `-` (stdin) if not already logged in.
    #[arg(long, value_name = "PATH|-")]
    account_file: Option<PathBuf>,
    /// Validate bundle and hardware factors without modifying daemon state.
    #[arg(long)]
    dry_run: bool,
    /// Confirm deleting any existing device on this OS before adopting the shared one.
    #[arg(long)]
    confirm_remove_current_device: bool,
}

#[derive(Debug, Args)]
struct DeviceShareTakeoverArgs {
    /// Expected device ID (defaults to current shared device ID if omitted).
    #[arg(long)]
    device_id: Option<String>,
}

#[derive(Debug, Args)]
struct DeviceShareLeaveArgs {
    /// Also delete the shared device from the Mullvad account (revokes all OSes).
    #[arg(long)]
    remove_device: bool,
    /// Expected device ID (defaults to current shared device ID if omitted).
    #[arg(long)]
    device_id: Option<String>,
}

#[derive(Debug, Subcommand)]
enum AccountCommand {
    /// Log in to a VPN account (account number is read from a file or stdin, never argv/env).
    Login(AccountLoginArgs),
    /// Log out of the current VPN account.
    Logout,
    /// Show the current account and device status.
    Status,
}

#[derive(Debug, Args)]
struct AccountLoginArgs {
    /// Read the account number from this file, or from standard input when `-`.
    #[arg(long, value_name = "PATH|-")]
    account_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum ModeCommand {
    Get,
    Set {
        mode: String,
        #[arg(long)]
        confirm_weaker: bool,
    },
}

#[derive(Debug, Args)]
struct WaitArgs {
    #[arg(long)]
    wait: bool,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    /// Exact relay hostname from `burrow relay list`.
    #[arg(long)]
    relay: Option<String>,
    #[arg(long)]
    location: Option<String>,
    #[arg(long)]
    wait: bool,
}

#[derive(Debug, Subcommand)]
enum TailnetCommand {
    Up(TailnetUpArgs),
    Down,
    Status,
}

#[derive(Args)]
struct TailnetUpArgs {
    #[arg(long)]
    login_server: Option<String>,
    /// Auth key on the command line. Visible to every local user in the
    /// process list: prefer `--auth-key-file`.
    #[arg(long, hide_env_values = true, conflicts_with = "auth_key_file")]
    auth_key: Option<String>,
    /// Read the auth key from this file, or from standard input when `-`.
    #[arg(long, value_name = "PATH|-")]
    auth_key_file: Option<PathBuf>,
    #[arg(long)]
    wait: bool,
}

/// Longest auth key accepted from a file or stdin.
const MAX_AUTH_KEY_BYTES: u64 = 4096;

/// Longest account-number file accepted from a file or stdin.
const MAX_ACCOUNT_FILE_BYTES: u64 = 256;

fn parse_account_number_text(text: &str) -> Result<String, CliError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CliError::invalid("account number is empty"));
    }
    let digits: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if !(10..=32).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::invalid(
            "account number must be 10 to 32 ASCII digits",
        ));
    }
    Ok(digits)
}

fn read_account_number(source: Option<&Path>) -> Result<String, CliError> {
    use std::io::{BufRead, IsTerminal, Read};
    let mut buf = Vec::new();
    match source {
        Some(path) if path != Path::new("-") => {
            std::fs::File::open(path)
                .and_then(|f| f.take(MAX_ACCOUNT_FILE_BYTES + 1).read_to_end(&mut buf))
                .map_err(|e| CliError::invalid(format!("cannot read account file: {e}")))?;
        }
        _ if std::io::stdin().is_terminal() => {
            buf = rpassword::prompt_password("Account number: ")
                .map_err(|e| CliError::invalid(format!("cannot read account number: {e}")))?
                .into_bytes();
        }
        _ => {
            let stdin = std::io::stdin();
            let mut line = String::new();
            stdin
                .lock()
                .take(MAX_ACCOUNT_FILE_BYTES + 1)
                .read_line(&mut line)
                .map_err(|e| CliError::invalid(format!("cannot read account number: {e}")))?;
            buf = line.into_bytes();
        }
    }
    if buf.len() as u64 > MAX_ACCOUNT_FILE_BYTES {
        return Err(CliError::invalid("account number input is too large"));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| CliError::invalid("account number input is not valid UTF-8"))?;
    parse_account_number_text(&text)
}

fn read_passphrase(source: Option<&Path>) -> Result<String, CliError> {
    use std::io::{BufRead, IsTerminal, Read};
    let mut buf = Vec::new();
    match source {
        Some(path) if path != Path::new("-") => {
            std::fs::File::open(path)
                .and_then(|f| f.take(1025).read_to_end(&mut buf))
                .map_err(|e| CliError::invalid(format!("cannot read passphrase file: {e}")))?;
        }
        _ if std::io::stdin().is_terminal() => {
            buf = rpassword::prompt_password("Passphrase: ")
                .map_err(|e| CliError::invalid(format!("cannot read passphrase: {e}")))?
                .into_bytes();
        }
        _ => {
            let stdin = std::io::stdin();
            let mut line = String::new();
            stdin
                .lock()
                .take(1025)
                .read_line(&mut line)
                .map_err(|e| CliError::invalid(format!("cannot read passphrase: {e}")))?;
            buf = line.into_bytes();
        }
    }
    if buf.len() > 1024 {
        return Err(CliError::invalid("passphrase exceeds 1024 bytes"));
    }
    let text =
        String::from_utf8(buf).map_err(|_| CliError::invalid("passphrase is not valid UTF-8"))?;
    let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Err(CliError::invalid("passphrase cannot be empty"));
    }
    Ok(trimmed.to_owned())
}

/// Writes the exported bundle, which holds the encrypted device key, to a new
/// file readable only by its owner. An existing file or link is never
/// followed or overwritten.
fn write_bundle(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// The key text from a file or stdin: surrounding whitespace removed, and
/// exactly one non-empty line.
fn parse_auth_key_text(text: &str) -> Result<String, CliError> {
    let key = text.trim();
    if key.is_empty() {
        return Err(CliError::new(2, "the auth key file is empty"));
    }
    if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CliError::new(
            2,
            "the auth key must be a single line without spaces",
        ));
    }
    Ok(key.to_owned())
}

fn read_auth_key(source: &Path) -> Result<String, CliError> {
    use std::io::Read;
    let mut buf = Vec::new();
    let read = if source == Path::new("-") {
        std::io::stdin()
            .take(MAX_AUTH_KEY_BYTES + 1)
            .read_to_end(&mut buf)
    } else {
        std::fs::File::open(source)
            .and_then(|f| f.take(MAX_AUTH_KEY_BYTES + 1).read_to_end(&mut buf))
    };
    read.map_err(|e| CliError::new(2, format!("cannot read the auth key: {e}")))?;
    if buf.len() as u64 > MAX_AUTH_KEY_BYTES {
        return Err(CliError::new(2, "the auth key file is too large"));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| CliError::new(2, "the auth key file is not valid UTF-8"))?;
    parse_auth_key_text(&text)
}

/// The auth key from `--auth-key-file`, else `--auth-key` (with a warning:
/// argv is readable by other local users).
fn resolve_auth_key(args: &TailnetUpArgs) -> Result<Option<String>, CliError> {
    if let Some(source) = &args.auth_key_file {
        return read_auth_key(source).map(Some);
    }
    if args.auth_key.is_some() {
        eprintln!(
            "warning: --auth-key is visible to other users in the process list; \
             use --auth-key-file <PATH> or --auth-key-file - (stdin) instead"
        );
    }
    Ok(args.auth_key.clone())
}

impl std::fmt::Debug for TailnetUpArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TailnetUpArgs")
            .field("login_server", &self.login_server)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "[REDACTED]"))
            .field("auth_key_file", &self.auth_key_file)
            .field("wait", &self.wait)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LockdownAction {
    On,
    Off,
    Status,
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    List,
    Create(ProfileArgs),
    Update(ProfileUpdateArgs),
    Delete { id: String },
}

#[derive(Debug, Args, Clone)]
struct ProfileArgs {
    #[arg(long)]
    name: String,
    #[arg(long)]
    ssid: String,
    #[arg(long, default_value = "A")]
    mode: String,
    #[arg(long)]
    auto_apply: bool,
    #[arg(long)]
    confirm_weaker: bool,
    #[arg(long, value_enum)]
    obfuscation: Option<CliObfuscation>,
    #[arg(long, value_parser = ["on", "off"])]
    quantum_resistant: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    daita: Option<String>,
}

#[derive(Debug, Args)]
struct ProfileUpdateArgs {
    id: String,
    #[command(flatten)]
    profile: ProfileArgs,
}

#[derive(Debug, Subcommand)]
enum SplitTunnelCommand {
    List,
    Create(RuleArgs),
    Update {
        id: String,
        #[command(flatten)]
        rule: RuleArgs,
    },
    Delete {
        id: String,
    },
}

#[derive(Debug, Args, Clone)]
struct RuleArgs {
    #[arg(long, value_enum)]
    action: CliRuleAction,
    #[arg(long)]
    path: Option<String>,
    #[arg(long)]
    cidr: Option<String>,
    #[arg(long, default_value = "")]
    label: String,
    #[arg(long, value_enum)]
    path_flavor: Option<CliPathFlavor>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRuleAction {
    Include,
    Exclude,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPathFlavor {
    Unix,
    Windows,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliObfuscation {
    Auto,
    Off,
    Udp2tcp,
    Shadowsocks,
    Quic,
}

#[derive(Debug, Args)]
struct InspectPathArgs {
    destination_ip: String,
    #[arg(long)]
    path: Option<String>,
    #[arg(long, value_enum)]
    path_flavor: Option<CliPathFlavor>,
}

#[derive(Debug, Subcommand)]
enum DiagnosticsCommand {
    Export {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        include_ip_addresses: bool,
        #[arg(long)]
        include_ssids: bool,
        #[arg(long)]
        include_hostnames: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RelayCommand {
    List,
    Set { code: String },
}

#[derive(Debug, Subcommand)]
enum LocationCommand {
    List,
    Set { code: String },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    Get,
    Set(Box<SettingsSetArgs>),
}

#[derive(Debug, Args)]
struct SettingsSetArgs {
    #[arg(long)]
    default_mode: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    lockdown: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    auto_connect: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    mesh_integration: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    auto_apply_profiles: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    allow_lan: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    notifications: Option<String>,
    #[arg(long, value_enum)]
    obfuscation: Option<CliObfuscation>,
    #[arg(long, value_parser = ["on", "off"])]
    quantum_resistant: Option<String>,
    #[arg(long, value_parser = ["on", "off"])]
    daita: Option<String>,
    /// Which tailscaled the mesh permits serve: Burrow's own, or the
    /// installed Tailscale app (Windows; Mode A only; applies after a
    /// service restart).
    #[arg(long, value_parser = ["burrow", "installed"])]
    mesh_target: Option<String>,
    #[arg(long)]
    confirm_weaker: bool,
}

#[derive(Debug)]
struct CliError {
    code: u8,
    message: String,
}

impl CliError {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(2, message)
    }

    fn from_status(status: Status) -> Self {
        let code = match status.code() {
            Code::InvalidArgument => 2,
            Code::FailedPrecondition | Code::Aborted | Code::OutOfRange => 4,
            Code::DeadlineExceeded => 5,
            Code::Unavailable | Code::Unauthenticated | Code::PermissionDenied => 3,
            _ => 1,
        };
        Self::new(code, status.message())
    }

    fn from_status_with_secret(status: Status, secret: Option<&str>) -> Self {
        let mut error = Self::from_status(status);
        if let Some(secret) = secret.filter(|value| !value.is_empty()) {
            error.message = error.message.replace(secret, "[REDACTED]");
        }
        error
    }
}

fn redactor() -> Redactor {
    Redactor::new(RedactionOptions {
        include_ip_addresses: true,
        include_ssids: true,
        include_hostnames: true,
        ..RedactionOptions::default()
    })
}

fn output_json(value: Value) -> Result<(), CliError> {
    println!("{}", render_json(value)?);
    Ok(())
}

fn render_json(value: Value) -> Result<String, CliError> {
    let encoded = serde_json::to_string(&value).map_err(|e| CliError::new(1, e.to_string()))?;
    Ok(redactor().redact(&encoded).text)
}

/// Text for a terminal: secrets removed, then control and look-alike
/// characters made visible so service- or tailnet-derived strings cannot
/// drive the terminal. JSON output is not affected.
fn printable(value: &str) -> String {
    escape_terminal(&redactor().redact(value).text)
}

fn output_human(value: impl AsRef<str>) {
    println!("{}", printable(value.as_ref()));
}

fn profiles_human(profiles: &[v1::NetworkProfile]) -> String {
    profiles
        .iter()
        .map(|p| {
            format!(
                "{} ({}) | Mode {}",
                field(&p.name),
                field(&p.ssid),
                grpc_mode(p.mode).map_or_else(|_| "?".into(), |m| m.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn countries_human(countries: &[v1::RelayCountry]) -> String {
    countries
        .iter()
        .map(|c| format!("{} ({})", field(&c.name), field(&c.code)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn json_account_status(s: &v1::AccountStatus) -> Value {
    let state = match v1::AccountDeviceState::try_from(s.state) {
        Ok(v1::AccountDeviceState::LoggedIn) => "logged_in",
        Ok(v1::AccountDeviceState::LoggedOut) => "logged_out",
        Ok(v1::AccountDeviceState::Revoked) => "revoked",
        _ => "unspecified",
    };
    json!({
        "state": state,
        "device_name": s.device_name,
        "device_id": s.device_id,
        "expiry_unix_secs": s.expiry.as_ref().map(|t| t.seconds),
    })
}

fn account_status_human(s: &v1::AccountStatus) -> String {
    match v1::AccountDeviceState::try_from(s.state) {
        Ok(v1::AccountDeviceState::LoggedIn) => {
            let mut line = format!("logged in; device: {}", field(&s.device_name));
            if !s.device_id.is_empty() {
                line.push_str(&format!(" ({})", field(&s.device_id)));
            }
            if let Some(exp) = &s.expiry {
                line.push_str(&format!("; expiry_unix={}", exp.seconds));
            }
            line
        }
        Ok(v1::AccountDeviceState::LoggedOut) => "logged out".into(),
        Ok(v1::AccountDeviceState::Revoked) => "revoked".into(),
        _ => "unknown".into(),
    }
}

fn json_device_share_status(s: &v1::DeviceShareStatus) -> Value {
    let state = match v1::DeviceShareState::try_from(s.state) {
        Ok(v1::DeviceShareState::NotShared) => "not_shared",
        Ok(v1::DeviceShareState::Healthy) => "healthy",
        Ok(v1::DeviceShareState::NoVault) => "no_vault",
        Ok(v1::DeviceShareState::VaultUnavailable) => "vault_unavailable",
        Ok(v1::DeviceShareState::Stale) => "stale",
        Ok(v1::DeviceShareState::WrongMachine) => "wrong_machine",
        Ok(v1::DeviceShareState::Revoked) => "revoked",
        Ok(v1::DeviceShareState::Corrupt) => "corrupt",
        _ => "unspecified",
    };
    json!({
        "state": state,
        "device_name": s.device_name,
        "device_id": s.device_id,
        "key_generation": s.key_generation,
        "bound_factors": s.bound_factors,
        "guidance": s.guidance,
        "mode": if s.lease { "lease" } else { "" },
        "recent_takeovers": s.recent_takeovers,
    })
}

fn device_share_status_human(s: &v1::DeviceShareStatus) -> String {
    let state_str = match v1::DeviceShareState::try_from(s.state) {
        Ok(v1::DeviceShareState::NotShared) => return "not shared".into(),
        Ok(v1::DeviceShareState::Healthy) => "healthy",
        Ok(v1::DeviceShareState::NoVault) => "no vault",
        Ok(v1::DeviceShareState::VaultUnavailable) => "vault unavailable",
        Ok(v1::DeviceShareState::Stale) => "stale (blocked)",
        Ok(v1::DeviceShareState::WrongMachine) => "wrong machine (blocked)",
        Ok(v1::DeviceShareState::Revoked) => "revoked (blocked)",
        _ => "corrupt (blocked)",
    };
    let mut out = format!(
        "shared device: {} ({state_str}, generation {})",
        field(&s.device_name),
        s.key_generation
    );
    if !s.bound_factors.is_empty() {
        let factors: Vec<String> = s.bound_factors.iter().map(|f| field(f)).collect();
        out.push_str(&format!("; bound to: {}", factors.join(", ")));
    }
    if s.lease {
        out.push_str(&format!(
            "\nmode: lease ({} takeover(s) while connected in the last 24 h)",
            s.recent_takeovers
        ));
    }
    if !s.guidance.is_empty() {
        out.push_str(&format!("\n{}", field(&s.guidance)));
    }
    out
}

fn output(json_mode: bool, value: Value, human: impl AsRef<str>) -> Result<(), CliError> {
    if json_mode {
        output_json(value)
    } else {
        output_human(human);
        Ok(())
    }
}

fn selected_mode(raw: &str) -> Result<RoutingMode, CliError> {
    raw.parse()
        .map_err(|e: burrow_core::mode::ParseModeError| CliError::invalid(e.to_string()))
}

fn grpc_mode(raw: i32) -> Result<RoutingMode, CliError> {
    routing_mode_from_proto(raw).map_err(|e| CliError::new(1, e.to_string()))
}

fn enum_name(raw: &str) -> String {
    raw.strip_prefix("PATH_FLAVOR_")
        .or_else(|| raw.strip_prefix("EGRESS_"))
        .or_else(|| raw.strip_prefix("TUNNEL_PROTOCOL_"))
        .or_else(|| raw.strip_prefix("OBFUSCATION_"))
        .unwrap_or(raw)
        .to_ascii_lowercase()
        .replace('_', "-")
}

fn tunnel_state(state: Option<&v1::TunnelState>) -> &'static str {
    match state.and_then(|s| v1::TunnelStateKind::try_from(s.kind).ok()) {
        Some(v1::TunnelStateKind::Connected) => "connected",
        Some(v1::TunnelStateKind::Connecting | v1::TunnelStateKind::Disconnecting) => "connecting",
        Some(v1::TunnelStateKind::Error) => "error",
        Some(v1::TunnelStateKind::Disconnected) => "disconnected",
        _ => "error",
    }
}

fn tailnet_state(summary: Option<&v1::TailnetSummary>) -> &'static str {
    match summary.and_then(|s| v1::TailnetBackendState::try_from(s.backend_state).ok()) {
        Some(v1::TailnetBackendState::Running) => "running",
        Some(v1::TailnetBackendState::Starting) => "starting",
        Some(v1::TailnetBackendState::NeedsLogin | v1::TailnetBackendState::NeedsMachineAuth) => {
            "needs-login"
        }
        Some(v1::TailnetBackendState::Stopped) => "stopped",
        _ => "error",
    }
}

fn tailnet_ip(summary: Option<&v1::TailnetSummary>) -> Option<String> {
    let addresses = &summary?.self_addresses;
    addresses
        .iter()
        .find(|address| matches!(address.parse::<IpAddr>(), Ok(IpAddr::V4(_))))
        .or_else(|| addresses.first())
        .cloned()
}

fn state_name(state: &v1::State) -> &'static str {
    match state.protection {
        x if x == v1::ProtectionStatus::Blocked as i32 => "blocked",
        x if x == v1::ProtectionStatus::Transitioning as i32 => "connecting",
        _ if state.phase == v1::OrchestratorPhase::Blocked as i32 => "blocked",
        _ => match tunnel_state(state.tunnel.as_ref()) {
            "connected" => "connected",
            "connecting" => "connecting",
            "error" => "error",
            _ => "disconnected",
        },
    }
}

fn status_json(state: &v1::State) -> Result<Value, CliError> {
    let mullvad = state.tunnel.as_ref();
    let tailnet = state.tailnet.as_ref();
    Ok(json!({
        "state": state_name(state),
        "mode": if unmanaged(state) {
            Value::Null
        } else {
            Value::from(grpc_mode(state.target_mode)?.to_string())
        },
        "lockdown": state.lockdown_enabled,
        "fail_closed": state.protection == v1::ProtectionStatus::Blocked as i32
            || state.phase == v1::OrchestratorPhase::Blocked as i32,
        "mullvad": {
            "state": tunnel_state(mullvad),
            "endpoint": Value::Null,
            "interface": Value::Null,
            "fwmark": Value::Null
        },
        "tailnet": {
            "state": tailnet_state(tailnet),
            "interface": Value::Null,
            "tailnet_ip": tailnet_ip(tailnet),
            "fwmark": Value::Null
        },
        "backend": state.backend.as_ref().map(backend_json)
    }))
}

fn backend_kind_name(info: &v1::BackendInfo) -> &'static str {
    match info.kind() {
        v1::BackendKind::Owned => "owned",
        v1::BackendKind::Harness => "harness",
        v1::BackendKind::Unspecified => "unknown",
    }
}

fn tailnet_flavor_name(info: &v1::BackendInfo) -> Option<&'static str> {
    match info.tailnet_flavor() {
        v1::TailnetFlavor::Kernel => Some("kernel"),
        v1::TailnetFlavor::Userspace => Some("userspace"),
        v1::TailnetFlavor::Unspecified => None,
    }
}

fn availability_name(e: &v1::ModeAvailabilityEntry) -> &'static str {
    match e.availability() {
        v1::ModeAvailabilityKind::Available => "available",
        v1::ModeAvailabilityKind::AvailableWithCaveat => "caveat",
        v1::ModeAvailabilityKind::Refused => "refused",
        v1::ModeAvailabilityKind::Unspecified => "unknown",
    }
}

fn backend_json(info: &v1::BackendInfo) -> Value {
    let non_empty = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    json!({
        "kind": backend_kind_name(info),
        "vpn_version": non_empty(&info.vpn_version),
        "mesh_version": non_empty(&info.mesh_version),
        "tailnet_flavor": tailnet_flavor_name(info),
        "modes": info.modes.iter().filter_map(|e| {
            let mode = grpc_mode(e.mode).ok()?;
            Some(json!({
                "mode": mode.to_string(),
                "availability": availability_name(e),
                "detail": non_empty(&e.detail),
            }))
        }).collect::<Vec<_>>()
    })
}

/// The backend line and one line per mode.
fn backend_human(info: &v1::BackendInfo) -> String {
    let mut line = match info.kind() {
        v1::BackendKind::Owned => "Backend: Burrow's own daemons".to_owned(),
        v1::BackendKind::Harness => "Backend: installed VPN and mesh apps (harness)".to_owned(),
        v1::BackendKind::Unspecified => "Backend: unknown".to_owned(),
    };
    if !info.vpn_version.is_empty() {
        line.push_str(&format!(" | VPN {}", info.vpn_version));
    }
    if !info.mesh_version.is_empty() {
        line.push_str(&format!(" | mesh {}", info.mesh_version));
    }
    if let Some(flavor) = tailnet_flavor_name(info) {
        line.push_str(&format!(" | tailnet {flavor}"));
    }
    for e in &info.modes {
        let Ok(mode) = grpc_mode(e.mode) else {
            continue;
        };
        line.push_str(&format!(
            "
  Mode {mode}: {}",
            availability_name(e)
        ));
        if !e.detail.is_empty() {
            line.push_str(&format!(" ({})", e.detail));
        }
    }
    line
}

/// Why the service's backend refuses `mode`, if it reported that it does.
fn mode_refusal(state: &v1::State, mode: RoutingMode) -> Option<String> {
    let want = v1::RoutingMode::from(mode) as i32;
    state
        .backend
        .as_ref()?
        .modes
        .iter()
        .find(|e| e.mode == want && e.availability() == v1::ModeAvailabilityKind::Refused)
        .map(|e| {
            if e.detail.is_empty() {
                "refused by the service".to_owned()
            } else {
                e.detail.clone()
            }
        })
}

fn tailnet_json(status: &v1::TailnetStatus) -> Value {
    let summary = status.summary.as_ref();
    json!({
        "state": tailnet_state(summary),
        "interface": Value::Null,
        "tailnet_ip": tailnet_ip(summary),
        "fwmark": Value::Null
    })
}

/// Installed apps report no routing mode: show the settings they do have.
fn settings_human(s: &v1::Settings) -> String {
    if let Ok(mode) = grpc_mode(s.default_mode) {
        return format!("default mode {mode}");
    }
    let on = |b: bool| if b { "on" } else { "off" };
    format!(
        "lockdown {} | LAN access {} | auto-connect {} | mesh target {}",
        on(s.lockdown_enabled),
        on(s.allow_lan),
        on(s.auto_connect),
        mesh_target_name(s.mesh_target)
    )
}

/// The service is driving separately installed apps (no Burrow guarantee).
fn unmanaged(state: &v1::State) -> bool {
    state.protection == v1::ProtectionStatus::Unmanaged as i32
}

fn state_human(state: &v1::State) -> String {
    let mut text = state_line(state);
    if let Some(info) = &state.backend {
        text.push('\n');
        text.push_str(&backend_human(info));
    }
    text
}

fn state_line(state: &v1::State) -> String {
    if unmanaged(state) {
        return format!(
            "{} | installed apps, not verified by Burrow | lockdown {}",
            state_name(state),
            if state.lockdown_enabled { "on" } else { "off" }
        );
    }
    let mode =
        grpc_mode(state.target_mode).map_or_else(|_| "unknown".to_owned(), |m| m.to_string());
    let mut text = format!(
        "{} | Mode {} | lockdown {}",
        state_name(state),
        mode,
        if state.lockdown_enabled { "on" } else { "off" }
    );
    if external_vpn_active(state) {
        text.push('\n');
        text.push_str(burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT);
    }
    text
}

/// Burrow is blocked because the installed VPN app is active.
fn external_vpn_active(state: &v1::State) -> bool {
    state.block_reason == v1::BlockReason::ExternalVpnActive as i32
}

fn json_settings(s: &v1::Settings) -> Value {
    json!({
        "default_mode": grpc_mode(s.default_mode).map_or_else(|_| "unknown".to_owned(), |m| m.to_string()),
        "lockdown_enabled": s.lockdown_enabled,
        "auto_connect": s.auto_connect,
        "mesh_integration_enabled": s.mesh_integration_enabled,
        "auto_apply_network_profiles": s.auto_apply_network_profiles,
        "protocol": s.protocol.as_ref().map(|p| json!({
            "protocol": v1::TunnelProtocol::try_from(p.protocol).map_or_else(|_| "unknown".to_owned(), |v| enum_name(v.as_str_name())),
            "obfuscation": v1::Obfuscation::try_from(p.obfuscation).map_or_else(|_| "unknown".to_owned(), |v| enum_name(v.as_str_name())),
            "quantum_resistant": p.quantum_resistant,
            "daita": p.daita
        })),
        "location": s.location.as_ref().map(|l| json!({
            "country_code": l.country_code,
            "city_code": l.city_code,
            "hostname": l.hostname
        })),
        "allow_lan": s.allow_lan,
        "notifications_enabled": s.notifications_enabled,
        "mesh_target": mesh_target_name(s.mesh_target)
    })
}

/// CLI name of a wire mesh target.
fn mesh_target_name(v: i32) -> &'static str {
    match v1::MeshTarget::try_from(v) {
        Ok(v1::MeshTarget::Unspecified | v1::MeshTarget::Burrow) => "burrow",
        Ok(v1::MeshTarget::Installed) => "installed",
        Err(_) => "unknown",
    }
}

fn json_profile(p: &v1::NetworkProfile) -> Value {
    json!({
        "id": p.id,
        "name": p.name,
        "ssid": p.ssid,
        "mode": grpc_mode(p.mode).map_or_else(|_| "unknown".to_owned(), |m| m.to_string()),
        "auto_apply": p.auto_apply,
        "weaker_confirmed": p.weaker_confirmed,
        "protocol": p.protocol.as_ref().map(|v| json!({
            "protocol": v1::TunnelProtocol::try_from(v.protocol).map_or_else(|_| "unknown".to_owned(), |v| enum_name(v.as_str_name())),
            "obfuscation": v1::Obfuscation::try_from(v.obfuscation).map_or_else(|_| "unknown".to_owned(), |v| enum_name(v.as_str_name())),
            "quantum_resistant": v.quantum_resistant,
            "daita": v.daita
        }))
    })
}

fn json_rule(rule: &v1::SplitTunnelRule) -> Value {
    let selector = rule.selector.as_ref();
    json!({
        "id": rule.id,
        "action": match v1::SplitTunnelAction::try_from(rule.action) {
            Ok(v1::SplitTunnelAction::Exclude) => "exclude",
            Ok(v1::SplitTunnelAction::Include) => "include",
            _ => "unknown",
        },
        "label": rule.label,
        "suspended": rule.suspended,
        "path": selector.and_then(|s| s.executable.as_ref()).map(|e| e.path.clone()),
        "path_flavor": selector.and_then(|s| s.executable.as_ref()).and_then(|e| v1::PathFlavor::try_from(e.flavor).ok()).map(|e| enum_name(e.as_str_name())),
        "cidr": selector.and_then(|s| s.cidr.as_ref()).map(|c| c.cidr.clone())
    })
}

fn state_reached(state: &v1::State, target: &str) -> bool {
    match target {
        "connected" => state_name(state) == "connected",
        "disconnected" => tunnel_state(state.tunnel.as_ref()) == "disconnected",
        "tailnet" => {
            tailnet_state(state.tailnet.as_ref()) == "running"
                && state
                    .tailnet
                    .as_ref()
                    .is_some_and(|t| !t.self_addresses.is_empty())
        }
        _ => false,
    }
}

fn event_json(event: &v1::Event) -> Result<Value, CliError> {
    let (kind, data) = match event.kind.as_ref() {
        Some(v1::event::Kind::StateChanged(change)) => (
            "state_changed",
            status_json(
                change
                    .state
                    .as_ref()
                    .ok_or_else(|| CliError::new(1, "state-change event omitted its state"))?,
            )?,
        ),
        Some(v1::event::Kind::ProtectionBlocked(blocked)) => (
            "protection_blocked",
            json!({
                "reason": v1::BlockReason::try_from(blocked.reason).map_or_else(
                    |_| "unknown".to_owned(),
                    |reason| reason.as_str_name().to_ascii_lowercase().replace("block_reason_", "").replace('_', "-")
                ),
                "detail": redactor().redact(&blocked.detail).text
            }),
        ),
        Some(v1::event::Kind::ProfileApplied(applied)) => (
            "profile_applied",
            json!({
                "mode": grpc_mode(applied.mode).map_or_else(|_| "unknown".to_owned(), |mode| mode.to_string()),
                "profile_id": applied.profile.as_ref().map(|profile| profile.profile_id.clone()),
                "profile_name": applied.profile.as_ref().map(|profile| profile.profile_name.clone())
            }),
        ),
        Some(v1::event::Kind::SplitTunnelRuleSuspended(suspended)) => (
            "split_tunnel_rule_suspended",
            json!({
                "rule_id": suspended.rule_id,
                "cause": suspended.cause
            }),
        ),
        Some(v1::event::Kind::Notice(notice)) => (
            "notice",
            json!({
                "severity": v1::Severity::try_from(notice.severity).map_or_else(
                    |_| "unknown".to_owned(),
                    |severity| enum_name(severity.as_str_name())
                ),
                "code": notice.code,
                "message": redactor().redact(&notice.message).text
            }),
        ),
        None => ("unknown", Value::Null),
    };
    Ok(json!({
        "sequence": event.sequence,
        "at": event.at.as_ref().map(|at| json!({"seconds": at.seconds, "nanos": at.nanos})),
        "kind": kind,
        "data": data
    }))
}

async fn wait_for_state(
    client: &mut BurrowClient<Channel>,
    timeout: Duration,
    target: &'static str,
) -> Result<v1::State, CliError> {
    let wait = async {
        let mut stream = client
            .subscribe_state(v1::SubscribeStateRequest {})
            .await
            .map_err(CliError::from_status)?
            .into_inner();
        while let Some(state) = stream.message().await.map_err(CliError::from_status)? {
            if state_name(&state) == "blocked" {
                if external_vpn_active(&state) {
                    return Err(CliError::new(4, burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT));
                }
                return Err(CliError::new(
                    4,
                    "operation entered fail-closed blocked state",
                ));
            }
            if state_reached(&state, target) {
                return Ok(state);
            }
        }
        Err(CliError::new(
            1,
            "state stream ended before the requested state",
        ))
    };
    tokio::time::timeout(timeout, wait)
        .await
        .map_err(|_| CliError::new(5, "operation timed out"))?
}

fn parse_profile(args: ProfileArgs) -> Result<NetworkProfileDraft, CliError> {
    let mode = selected_mode(&args.mode)?;
    if mode.is_weaker_than_default() && !args.confirm_weaker {
        return Err(CliError::invalid(format!(
            "mode {mode} is weaker than Mode A; pass --confirm-weaker"
        )));
    }
    let protocol = ProtocolSettings {
        protocol: TunnelProtocol::WireGuard,
        obfuscation: match args.obfuscation.unwrap_or(CliObfuscation::Auto) {
            CliObfuscation::Auto => Obfuscation::Auto,
            CliObfuscation::Off => Obfuscation::Off,
            CliObfuscation::Udp2tcp => Obfuscation::Udp2Tcp,
            CliObfuscation::Shadowsocks => Obfuscation::Shadowsocks,
            CliObfuscation::Quic => Obfuscation::Quic,
        },
        quantum_resistant: args.quantum_resistant.as_deref().is_none_or(parse_bool),
        daita: args.daita.as_deref().is_none_or(parse_bool),
    };
    let draft = NetworkProfileDraft {
        name: args.name,
        ssid: args.ssid,
        mode,
        protocol,
        auto_apply: args.auto_apply,
        confirmed_weaker: args.confirm_weaker,
    };
    let id = ProfileId::new("cli-validation").map_err(|e| CliError::invalid(e.to_string()))?;
    NetworkProfile::create(id, &draft).map_err(|e| CliError::invalid(e.to_string()))?;
    Ok(draft)
}

fn parse_rule(args: RuleArgs) -> Result<v1::SplitTunnelRule, CliError> {
    let action = match args.action {
        CliRuleAction::Include => RuleAction::Include,
        CliRuleAction::Exclude => RuleAction::Exclude,
    };
    let flavor = args
        .path_flavor
        .map_or_else(default_path_flavor, |f| match f {
            CliPathFlavor::Unix => PathFlavor::Unix,
            CliPathFlavor::Windows => PathFlavor::Windows,
        });
    let draft = RuleDraft {
        action,
        executable: args.path.map(|p| (p, flavor)),
        cidr: args.cidr,
        label: args.label,
    };
    let rule = SplitTunnelRule::validate(&draft, &ProtectedComponents::default())
        .map_err(|e| CliError::invalid(e.to_string()))?;
    Ok(rule_to_proto(&rule, false))
}

fn validate_rule_set(
    existing: &[v1::SplitTunnelRule],
    replacing_id: Option<&str>,
    candidate: &v1::SplitTunnelRule,
) -> Result<(), CliError> {
    let protected = ProtectedComponents::default();
    let mut rules = existing
        .iter()
        .filter(|rule| Some(rule.id.as_str()) != replacing_id)
        .map(|wire| {
            let draft = rule_draft_from_proto(wire)
                .map_err(|error| CliError::invalid(error.to_string()))?;
            SplitTunnelRule::validate(&draft, &protected)
                .map_err(|error| CliError::invalid(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let draft =
        rule_draft_from_proto(candidate).map_err(|error| CliError::invalid(error.to_string()))?;
    rules.push(
        SplitTunnelRule::validate(&draft, &protected)
            .map_err(|error| CliError::invalid(error.to_string()))?,
    );
    if let Some(finding) = analyze(&rules)
        .into_iter()
        .find(|finding| finding.severity() == Severity::Error)
    {
        return Err(CliError::invalid(format!(
            "split-tunnel rule set is invalid: {}",
            finding.kind.code()
        )));
    }
    Ok(())
}

fn validate_command(command: &Command) -> Result<(), CliError> {
    match command {
        Command::Mode {
            command:
                ModeCommand::Set {
                    mode,
                    confirm_weaker,
                },
        } => {
            let mode = selected_mode(mode)?;
            if mode.is_weaker_than_default() && !confirm_weaker {
                return Err(CliError::invalid(format!(
                    "mode {mode} is weaker than Mode A; pass --confirm-weaker"
                )));
            }
        }
        Command::Connect(args) => {
            if args.relay.is_some() && args.location.is_some() {
                return Err(CliError::invalid(
                    "--relay and --location cannot be combined",
                ));
            }
            if let Some(relay) = args.relay.as_deref() {
                validate_relay_hostname(relay)?;
            }
            if let Some(location) = args.location.as_deref() {
                location_from_code(location)?;
            }
        }
        Command::Profiles {
            command: ProfileCommand::Create(args),
        } => {
            parse_profile(args.clone())?;
        }
        Command::Profiles {
            command: ProfileCommand::Update(args),
        } => {
            ProfileId::new(&args.id).map_err(|e| CliError::invalid(e.to_string()))?;
            let profile = &args.profile;
            parse_profile(profile.clone())?;
        }
        Command::Profiles {
            command: ProfileCommand::Delete { id },
        } => {
            ProfileId::new(id).map_err(|e| CliError::invalid(e.to_string()))?;
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::Create(args),
        } => {
            parse_rule(args.clone())?;
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::Update { id, rule },
        } => {
            if RuleId::parse(id).is_none() {
                return Err(CliError::invalid("invalid split-tunnel rule id"));
            }
            parse_rule(rule.clone())?;
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::Delete { id },
        } => {
            if RuleId::parse(id).is_none() {
                return Err(CliError::invalid("invalid split-tunnel rule id"));
            }
        }
        Command::InspectPath(args) => {
            args.destination_ip
                .parse::<IpAddr>()
                .map_err(|_| CliError::invalid("destination must be an IP address"))?;
            if let Some(path) = args.path.as_deref() {
                let flavor = args
                    .path_flavor
                    .map_or_else(default_path_flavor, |f| match f {
                        CliPathFlavor::Unix => PathFlavor::Unix,
                        CliPathFlavor::Windows => PathFlavor::Windows,
                    });
                burrow_core::split_tunnel::ExecutablePath::parse(path, flavor)
                    .map_err(|e| CliError::invalid(e.to_string()))?;
            }
        }
        Command::Lockdown {
            action: LockdownAction::Off,
            confirm_weaker: false,
        } => {
            return Err(CliError::invalid(
                "disabling lockdown requires --confirm-weaker",
            ));
        }
        Command::Settings {
            command: SettingsCommand::Set(args),
        } => {
            if let Some(mode) = args.default_mode.as_deref() {
                let mode = selected_mode(mode)?;
                if mode.is_weaker_than_default() && !args.confirm_weaker {
                    return Err(CliError::invalid(format!(
                        "mode {mode} is weaker than Mode A; pass --confirm-weaker"
                    )));
                }
            }
            if args.lockdown.as_deref() == Some("off") && !args.confirm_weaker {
                return Err(CliError::invalid(
                    "disabling lockdown requires --confirm-weaker",
                ));
            }
            if args.default_mode.is_none()
                && args.lockdown.is_none()
                && args.auto_connect.is_none()
                && args.mesh_integration.is_none()
                && args.auto_apply_profiles.is_none()
                && args.allow_lan.is_none()
                && args.notifications.is_none()
                && args.obfuscation.is_none()
                && args.quantum_resistant.is_none()
                && args.daita.is_none()
                && args.mesh_target.is_none()
            {
                return Err(CliError::invalid(
                    "settings set requires at least one setting",
                ));
            }
        }
        Command::Location {
            command: LocationCommand::Set { code },
        } => {
            location_from_code(code)?;
        }
        Command::Relay {
            command: RelayCommand::Set { code },
        } => {
            location_from_code(code)?;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(windows)]
fn default_path_flavor() -> PathFlavor {
    PathFlavor::Windows
}
#[cfg(not(windows))]
fn default_path_flavor() -> PathFlavor {
    PathFlavor::Unix
}

fn location_from_code(code: &str) -> Result<v1::RelayLocation, CliError> {
    let mut parts = code.split('-');
    let country = parts.next().unwrap_or_default();
    let city = parts.next().unwrap_or_default();
    if country.len() != 2
        || !country.bytes().all(|b| b.is_ascii_alphabetic())
        || code.ends_with('-')
        || parts.next().is_some()
        || (!city.is_empty() && !city.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err(CliError::invalid(
            "location must be a country code or country-city code (for example se or se-got)",
        ));
    }
    Ok(v1::RelayLocation {
        country_code: country.to_ascii_lowercase(),
        city_code: city.to_ascii_lowercase(),
        hostname: String::new(),
    })
}

fn validate_relay_hostname(hostname: &str) -> Result<(), CliError> {
    if hostname.is_empty()
        || hostname.len() > 64
        || hostname.starts_with('-')
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CliError::invalid(
            "--relay must be a lowercase relay hostname from `burrow relay list`",
        ));
    }
    Ok(())
}

fn relay_location_from_list(
    countries: &[v1::RelayCountry],
    hostname: &str,
) -> Result<v1::RelayLocation, CliError> {
    let mut locations = countries.iter().flat_map(|country| {
        country.cities.iter().flat_map(move |city| {
            city.relays
                .iter()
                .filter(move |relay| relay.hostname == hostname)
                .map(move |_| v1::RelayLocation {
                    country_code: country.code.clone(),
                    city_code: city.code.clone(),
                    hostname: hostname.to_owned(),
                })
        })
    });
    let Some(location) = locations.next() else {
        return Err(CliError::invalid(format!(
            "relay hostname {hostname:?} was not found in the service relay list"
        )));
    };
    if locations.next().is_some() {
        return Err(CliError::invalid(format!(
            "relay hostname {hostname:?} is ambiguous in the service relay list"
        )));
    }
    Ok(location)
}

fn parse_bool(raw: &str) -> bool {
    raw == "on"
}

async fn execute(
    cli: Cli,
    mut client: BurrowClient<Channel>,
    timeout: Duration,
) -> Result<(), CliError> {
    let json_mode = cli.json;
    match cli.command {
        Command::Status => {
            let state = client
                .get_state(v1::GetStateRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(json_mode, status_json(&state)?, state_human(&state))
        }
        Command::Mode {
            command: ModeCommand::Get,
        } => {
            let state = client
                .get_state(v1::GetStateRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let mode = grpc_mode(state.target_mode)?;
            output(
                json_mode,
                json!({"mode": mode.to_string()}),
                mode.to_string(),
            )
        }
        Command::Mode {
            command:
                ModeCommand::Set {
                    mode,
                    confirm_weaker,
                },
        } => {
            let mode = selected_mode(&mode)?;
            let settings = client
                .get_settings(v1::GetSettingsRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            check_mode_request(mode, settings.lockdown_enabled, confirm_weaker).map_err(
                |e| match e {
                    burrow_core::mode::ModeRequestError::WeakerModeNotConfirmed(_) => {
                        CliError::invalid(e.to_string())
                    }
                    burrow_core::mode::ModeRequestError::LockdownConflict(_)
                    | burrow_core::mode::ModeRequestError::ExitNodeRequired(_) => {
                        CliError::new(4, e.to_string())
                    }
                },
            )?;
            let current = client
                .get_state(v1::GetStateRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            if let Some(why) = mode_refusal(&current, mode) {
                return Err(CliError::new(
                    4,
                    format!("Mode {mode} is not available: {why}"),
                ));
            }
            let state = client
                .set_routing_mode(v1::SetRoutingModeRequest {
                    mode: v1::RoutingMode::from(mode).into(),
                    confirm_weaker,
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner()
                .state
                .ok_or_else(|| CliError::new(1, "service omitted state from mode response"))?;
            output(json_mode, status_json(&state)?, state_human(&state))
        }
        Command::Connect(args) => {
            if let Some(relay) = args.relay {
                validate_relay_hostname(&relay)?;
                let relays = client
                    .list_relays(v1::ListRelaysRequest {})
                    .await
                    .map_err(CliError::from_status)?
                    .into_inner();
                let location = relay_location_from_list(&relays.countries, &relay)?;
                client
                    .set_location(v1::SetLocationRequest {
                        location: Some(location),
                    })
                    .await
                    .map_err(CliError::from_status)?;
            }
            if let Some(code) = args.location {
                client
                    .set_location(v1::SetLocationRequest {
                        location: Some(location_from_code(&code)?),
                    })
                    .await
                    .map_err(CliError::from_status)?;
            }
            // Installed apps have no mesh integration to switch on.
            let harness = client
                .get_state(v1::GetStateRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            if !unmanaged(&harness) {
                client
                    .set_mesh_integration(v1::SetMeshIntegrationRequest { enabled: true })
                    .await
                    .map_err(CliError::from_status)?;
            }
            let response = client
                .start_connection(v1::StartConnectionRequest {
                    mode: v1::RoutingMode::Unspecified.into(),
                    confirm_weaker: false,
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let state = if args.wait {
                wait_for_state(&mut client, timeout, "connected").await?
            } else {
                response.state.ok_or_else(|| {
                    CliError::new(1, "service omitted state from connect response")
                })?
            };
            output(json_mode, status_json(&state)?, state_human(&state))
        }
        Command::Disconnect(args) => {
            let response = client
                .stop_connection(v1::StopConnectionRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let state = if args.wait {
                wait_for_state(&mut client, timeout, "disconnected").await?
            } else {
                response.state.ok_or_else(|| {
                    CliError::new(1, "service omitted state from disconnect response")
                })?
            };
            output(json_mode, status_json(&state)?, state_human(&state))
        }
        Command::Tailnet {
            command: TailnetCommand::Status,
        } => {
            let result = client
                .get_tailnet_status(v1::GetTailnetStatusRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                tailnet_json(&result),
                format!("tailnet {}", tailnet_state(result.summary.as_ref())),
            )
        }
        Command::Tailnet {
            command: TailnetCommand::Down,
        } => {
            let result = client
                .tailnet_down(v1::TailnetDownRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner()
                .status
                .ok_or_else(|| CliError::new(1, "service omitted tailnet status"))?;
            output(
                json_mode,
                tailnet_json(&result),
                format!("tailnet {}", tailnet_state(result.summary.as_ref())),
            )
        }
        Command::Tailnet {
            command: TailnetCommand::Up(args),
        } => {
            let auth_key = resolve_auth_key(&args)?;
            let result = client
                .tailnet_up(v1::TailnetUpRequest {
                    auth_key: auth_key.clone().unwrap_or_default(),
                    control_url: args.login_server.unwrap_or_default(),
                    accept_routes: false,
                    shields_up: true,
                })
                .await
                .map_err(|status| CliError::from_status_with_secret(status, auth_key.as_deref()))?
                .into_inner()
                .status
                .ok_or_else(|| CliError::new(1, "service omitted tailnet status"))?;
            let state = if args.wait {
                wait_for_state(&mut client, timeout, "tailnet")
                    .await?
                    .tailnet
                    .map(|summary| v1::TailnetStatus {
                        summary: Some(summary),
                        auth_url: String::new(),
                        magic_dns: false,
                        shields_up: true,
                        accept_routes: false,
                        advertised_routes: Vec::new(),
                    })
                    .ok_or_else(|| CliError::new(1, "service omitted tailnet state"))?
            } else {
                result
            };
            output(
                json_mode,
                tailnet_json(&state),
                format!("tailnet {}", tailnet_state(state.summary.as_ref())),
            )
        }
        Command::Lockdown {
            action,
            confirm_weaker,
        } => {
            let current = client
                .get_settings(v1::GetSettingsRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            match action {
                LockdownAction::Status => output(
                    json_mode,
                    json!({"lockdown": current.lockdown_enabled}),
                    format!(
                        "lockdown {}",
                        if current.lockdown_enabled {
                            "on"
                        } else {
                            "off"
                        }
                    ),
                ),
                LockdownAction::On | LockdownAction::Off => {
                    let enabled = matches!(action, LockdownAction::On);
                    if !enabled {
                        let state = client
                            .get_state(v1::GetStateRequest {})
                            .await
                            .map_err(CliError::from_status)?
                            .into_inner();
                        if state.target_mode == v1::RoutingMode::A as i32 {
                            return Err(CliError::new(
                                4,
                                "lockdown cannot be disabled while Mode A is active",
                            ));
                        }
                    }
                    if !enabled && !confirm_weaker {
                        return Err(CliError::invalid(
                            "disabling lockdown requires --confirm-weaker",
                        ));
                    }
                    let result = client
                        .update_settings(v1::UpdateSettingsRequest {
                            settings: Some(v1::Settings {
                                lockdown_enabled: enabled,
                                ..current
                            }),
                            update_mask: vec!["lockdown_enabled".into()],
                            confirm_weaker,
                        })
                        .await
                        .map_err(CliError::from_status)?
                        .into_inner();
                    output(
                        json_mode,
                        json_settings(&result),
                        format!(
                            "lockdown {}",
                            if result.lockdown_enabled { "on" } else { "off" }
                        ),
                    )
                }
            }
        }
        Command::Profiles {
            command: ProfileCommand::List,
        } => {
            let response = client
                .list_network_profiles(v1::ListNetworkProfilesRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let profiles: Vec<_> = response.profiles.iter().map(json_profile).collect();
            let human = profiles_human(&response.profiles);
            output(json_mode, json!({"profiles": profiles}), human)
        }
        Command::Profiles {
            command: ProfileCommand::Create(args),
        } => {
            let draft = parse_profile(args)?;
            let profile = v1::NetworkProfile {
                id: String::new(),
                name: draft.name,
                ssid: draft.ssid,
                mode: v1::RoutingMode::from(draft.mode).into(),
                protocol: Some(draft.protocol.into()),
                auto_apply: draft.auto_apply,
                confirmed_weaker: draft.confirmed_weaker,
                weaker_confirmed: false,
            };
            let result = client
                .create_network_profile(v1::CreateNetworkProfileRequest {
                    profile: Some(profile),
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_profile(&result),
                format!(
                    "created profile {} ({})",
                    field(&result.name),
                    field(&result.id)
                ),
            )
        }
        Command::Profiles {
            command: ProfileCommand::Update(args),
        } => {
            let current = client
                .list_network_profiles(v1::ListNetworkProfilesRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let prior = current
                .profiles
                .iter()
                .find(|p| p.id == args.id)
                .ok_or_else(|| CliError::invalid(format!("profile {} not found", args.id)))?;
            let draft = parse_profile(args.profile)?;
            let old = network_profile_draft_from_proto(prior)
                .map_err(|e| CliError::invalid(e.to_string()))?;
            let mut old = old;
            old.confirmed_weaker = prior.weaker_confirmed;
            let id = ProfileId::new(&args.id).map_err(|e| CliError::invalid(e.to_string()))?;
            let existing =
                NetworkProfile::create(id, &old).map_err(|e| CliError::invalid(e.to_string()))?;
            existing
                .update(&draft)
                .map_err(|e| CliError::invalid(e.to_string()))?;
            let profile = v1::NetworkProfile {
                id: args.id,
                name: draft.name,
                ssid: draft.ssid,
                mode: v1::RoutingMode::from(draft.mode).into(),
                protocol: Some(draft.protocol.into()),
                auto_apply: draft.auto_apply,
                confirmed_weaker: draft.confirmed_weaker,
                weaker_confirmed: false,
            };
            let result = client
                .update_network_profile(v1::UpdateNetworkProfileRequest {
                    profile: Some(profile),
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_profile(&result),
                format!(
                    "updated profile {} ({})",
                    field(&result.name),
                    field(&result.id)
                ),
            )
        }
        Command::Profiles {
            command: ProfileCommand::Delete { id },
        } => {
            ProfileId::new(&id).map_err(|e| CliError::invalid(e.to_string()))?;
            client
                .delete_network_profile(v1::DeleteNetworkProfileRequest { id: id.clone() })
                .await
                .map_err(CliError::from_status)?;
            output(
                json_mode,
                json!({"deleted": id}),
                format!("deleted profile {}", field(&id)),
            )
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::List,
        } => {
            let response = client
                .list_split_tunnel_rules(v1::ListSplitTunnelRulesRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let rules: Vec<_> = response.rules.iter().map(json_rule).collect();
            output(
                json_mode,
                json!({"rules": rules}),
                format!("{} split-tunnel rules", rules.len()),
            )
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::Create(args),
        } => {
            let rule = parse_rule(args)?;
            let existing = client
                .list_split_tunnel_rules(v1::ListSplitTunnelRulesRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner()
                .rules;
            validate_rule_set(&existing, None, &rule)?;
            let result = client
                .create_split_tunnel_rule(v1::CreateSplitTunnelRuleRequest { rule: Some(rule) })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_rule(&result),
                format!("created split-tunnel rule {}", field(&result.id)),
            )
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::Update { id, rule },
        } => {
            if RuleId::parse(&id).is_none() {
                return Err(CliError::invalid("invalid split-tunnel rule id"));
            }
            let rule = parse_rule(rule)?;
            let existing = client
                .list_split_tunnel_rules(v1::ListSplitTunnelRulesRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner()
                .rules;
            validate_rule_set(&existing, Some(&id), &rule)?;
            let result = client
                .update_split_tunnel_rule(v1::UpdateSplitTunnelRuleRequest {
                    rule_id: id,
                    rule: Some(rule),
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_rule(&result),
                format!("updated split-tunnel rule {}", field(&result.id)),
            )
        }
        Command::SplitTunnel {
            command: SplitTunnelCommand::Delete { id },
        } => {
            if RuleId::parse(&id).is_none() {
                return Err(CliError::invalid("invalid split-tunnel rule id"));
            }
            client
                .delete_split_tunnel_rule(v1::DeleteSplitTunnelRuleRequest {
                    rule_id: id.clone(),
                })
                .await
                .map_err(CliError::from_status)?;
            output(
                json_mode,
                json!({"deleted": id}),
                format!("deleted split-tunnel rule {}", field(&id)),
            )
        }
        Command::InspectPath(args) => {
            let destination: IpAddr = args
                .destination_ip
                .parse()
                .map_err(|_| CliError::invalid("destination must be an IP address"))?;
            let executable = args
                .path
                .map(|path| {
                    let flavor = args
                        .path_flavor
                        .map_or_else(default_path_flavor, |f| match f {
                            CliPathFlavor::Unix => PathFlavor::Unix,
                            CliPathFlavor::Windows => PathFlavor::Windows,
                        });
                    burrow_core::split_tunnel::ExecutablePath::parse(&path, flavor)
                        .map_err(|e| CliError::invalid(e.to_string()))?;
                    Ok::<_, CliError>(v1::ExecutableSelector {
                        path,
                        flavor: v1::PathFlavor::from(flavor).into(),
                    })
                })
                .transpose()?;
            let response = client
                .inspect_path(v1::InspectPathRequest {
                    destination_ip: destination.to_string(),
                    executable,
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let value = json!({
                "egress": v1::Egress::try_from(response.egress).map_or_else(|_| "unknown".to_owned(), |e| enum_name(e.as_str_name())),
                "mode": grpc_mode(response.mode).map_or_else(|_| "unknown".into(), |m| m.to_string()),
                "matched_rule_id": response.matched_rule_id,
                "explanation": response.explanation
            });
            output(
                json_mode,
                value,
                format!(
                    "{} via Mode {}",
                    v1::Egress::try_from(response.egress)
                        .map_or_else(|_| "unknown".to_owned(), |e| enum_name(e.as_str_name())),
                    grpc_mode(response.mode).map_or_else(|_| "?".into(), |m| m.to_string())
                ),
            )
        }
        Command::LeakCheck => {
            let report = client
                .run_leak_check(v1::RunLeakCheckRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let results: Vec<_> = report
                .results
                .iter()
                .map(|r| {
                    json!({
                        "check": r.check,
                        "passed": r.passed,
                        "detail": redactor().redact(&r.detail).text
                    })
                })
                .collect();
            let value = json!({"passed": report.passed, "results": results});
            if !report.passed {
                output(json_mode, value, "leak check failed")?;
                return Err(CliError::new(4, "leak check failed"));
            }
            output(json_mode, value, "leak check passed")
        }
        Command::Diagnostics {
            command:
                DiagnosticsCommand::Export {
                    output: path,
                    include_ip_addresses,
                    include_ssids,
                    include_hostnames,
                },
        } => {
            let bundle = client
                .export_diagnostics(v1::ExportDiagnosticsRequest {
                    include_ip_addresses,
                    include_ssids,
                    include_hostnames,
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let raw = String::from_utf8_lossy(&bundle.content);
            let scrubbed = Redactor::for_logs().redact(&raw).text;
            let writing_to_file = path.is_some();
            if let Some(path) = path {
                std::fs::write(&path, scrubbed.as_bytes())
                    .map_err(|e| CliError::new(1, e.to_string()))?;
            }
            let value = json!({
                "content": scrubbed,
                "disclosed_categories": bundle.disclosed_categories,
                "redactions": bundle.redactions
            });
            output(
                json_mode,
                value,
                if writing_to_file {
                    "diagnostics exported"
                } else {
                    &scrubbed
                },
            )
        }
        Command::Relay {
            command: RelayCommand::List,
        }
        | Command::Location {
            command: LocationCommand::List,
        } => {
            let response = client
                .list_relays(v1::ListRelaysRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let countries: Vec<_> = response
                .countries
                .iter()
                .map(|c| {
                    json!({
                        "code": c.code,
                        "name": c.name,
                        "cities": c.cities.iter().map(|city| json!({
                            "code": city.code,
                            "name": city.name,
                            "latitude": city.latitude,
                            "longitude": city.longitude,
                            "relays": city.relays.iter().map(|relay| json!({
                                "hostname": relay.hostname,
                                "active": relay.active,
                                "owned": relay.owned,
                                "provider": relay.provider,
                                "daita": relay.daita,
                                "quic": relay.quic
                            })).collect::<Vec<_>>()
                        })).collect::<Vec<_>>()
                    })
                })
                .collect();
            let human = countries_human(&response.countries);
            output(json_mode, json!({"countries": countries}), human)
        }
        Command::Location {
            command: LocationCommand::Set { code },
        }
        | Command::Relay {
            command: RelayCommand::Set { code },
        } => {
            let location = location_from_code(&code)?;
            let state = client
                .set_location(v1::SetLocationRequest {
                    location: Some(location),
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner()
                .state
                .ok_or_else(|| CliError::new(1, "service omitted state from location response"))?;
            output(json_mode, status_json(&state)?, state_human(&state))
        }
        Command::Settings {
            command: SettingsCommand::Get,
        } => {
            let settings = client
                .get_settings(v1::GetSettingsRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_settings(&settings),
                settings_human(&settings),
            )
        }
        Command::Settings {
            command: SettingsCommand::Set(args),
        } => {
            let mut settings = client
                .get_settings(v1::GetSettingsRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            let mut mask = Vec::new();
            if let Some(raw) = args.default_mode {
                let mode = selected_mode(&raw)?;
                check_mode_request(mode, settings.lockdown_enabled, args.confirm_weaker).map_err(
                    |e| match e {
                        burrow_core::mode::ModeRequestError::WeakerModeNotConfirmed(_) => {
                            CliError::invalid(e.to_string())
                        }
                        burrow_core::mode::ModeRequestError::LockdownConflict(_)
                        | burrow_core::mode::ModeRequestError::ExitNodeRequired(_) => {
                            CliError::new(4, e.to_string())
                        }
                    },
                )?;
                settings.default_mode = v1::RoutingMode::from(mode).into();
                mask.push("default_mode".to_owned());
            }
            if let Some(raw) = args.lockdown {
                let enabled = parse_bool(&raw);
                if !enabled && !args.confirm_weaker {
                    return Err(CliError::invalid(
                        "disabling lockdown requires --confirm-weaker",
                    ));
                }
                if !enabled {
                    let state = client
                        .get_state(v1::GetStateRequest {})
                        .await
                        .map_err(CliError::from_status)?
                        .into_inner();
                    if state.target_mode == v1::RoutingMode::A as i32 {
                        return Err(CliError::new(
                            4,
                            "lockdown cannot be disabled while Mode A is active",
                        ));
                    }
                }
                settings.lockdown_enabled = enabled;
                mask.push("lockdown_enabled".to_owned());
            }
            macro_rules! apply_setting {
                ($field:ident, $arg:expr, $name:literal) => {
                    if let Some(raw) = $arg {
                        settings.$field = parse_bool(&raw);
                        mask.push($name.to_owned());
                    }
                };
            }
            apply_setting!(auto_connect, args.auto_connect, "auto_connect");
            apply_setting!(
                mesh_integration_enabled,
                args.mesh_integration,
                "mesh_integration_enabled"
            );
            apply_setting!(
                auto_apply_network_profiles,
                args.auto_apply_profiles,
                "auto_apply_network_profiles"
            );
            apply_setting!(allow_lan, args.allow_lan, "allow_lan");
            apply_setting!(
                notifications_enabled,
                args.notifications,
                "notifications_enabled"
            );
            if let Some(t) = args.mesh_target.as_deref() {
                settings.mesh_target = if t == "installed" {
                    v1::MeshTarget::Installed.into()
                } else {
                    v1::MeshTarget::Burrow.into()
                };
                mask.push("mesh_target".to_owned());
            }
            if args.obfuscation.is_some()
                || args.quantum_resistant.is_some()
                || args.daita.is_some()
            {
                let protocol = settings
                    .protocol
                    .get_or_insert_with(|| ProtocolSettings::STRONGEST.into());
                if let Some(obfuscation) = args.obfuscation {
                    protocol.obfuscation = match obfuscation {
                        CliObfuscation::Auto => v1::Obfuscation::Auto.into(),
                        CliObfuscation::Off => v1::Obfuscation::Off.into(),
                        CliObfuscation::Udp2tcp => v1::Obfuscation::Udp2tcp.into(),
                        CliObfuscation::Shadowsocks => v1::Obfuscation::Shadowsocks.into(),
                        CliObfuscation::Quic => v1::Obfuscation::Quic.into(),
                    };
                }
                if let Some(value) = args.quantum_resistant {
                    protocol.quantum_resistant = parse_bool(&value);
                }
                if let Some(value) = args.daita {
                    protocol.daita = parse_bool(&value);
                }
                mask.push("protocol".to_owned());
            }
            if mask.is_empty() {
                return Err(CliError::invalid(
                    "settings set requires at least one setting",
                ));
            }
            let result = client
                .update_settings(v1::UpdateSettingsRequest {
                    settings: Some(settings),
                    update_mask: mask,
                    confirm_weaker: args.confirm_weaker,
                })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(json_mode, json_settings(&result), "settings updated")
        }
        Command::Account {
            command: AccountCommand::Login(args),
        } => {
            let account_number = read_account_number(args.account_file.as_deref())?;
            let status = client
                .login_account(v1::LoginAccountRequest { account_number })
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_account_status(&status),
                account_status_human(&status),
            )
        }
        Command::Account {
            command: AccountCommand::Logout,
        } => {
            client
                .logout_account(v1::LogoutAccountRequest {})
                .await
                .map_err(CliError::from_status)?;
            output(json_mode, json!({ "logged_out": true }), "logged out")
        }
        Command::Account {
            command: AccountCommand::Status,
        } => {
            let status = client
                .get_account_status(v1::GetAccountStatusRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            output(
                json_mode,
                json_account_status(&status),
                account_status_human(&status),
            )
        }
        Command::Device {
            command: DeviceCommand::Share { command },
        } => match command {
            DeviceShareCommand::Status => {
                let status = client
                    .get_device_share_status(v1::GetDeviceShareStatusRequest {})
                    .await
                    .map_err(CliError::from_status)?
                    .into_inner();
                output(
                    json_mode,
                    json_device_share_status(&status),
                    device_share_status_human(&status),
                )
            }
            DeviceShareCommand::Export(args) => {
                let vault = args.vault.map(|gpt_partuuid| v1::DeviceShareVaultLocator {
                    gpt_partuuid,
                    rel_path: args.vault_path,
                });
                let resp = client
                    .export_device_share(v1::ExportDeviceShareRequest {
                        vault,
                        ttl_seconds: args.ttl_seconds,
                    })
                    .await
                    .map_err(CliError::from_status)?
                    .into_inner();
                write_bundle(&args.out, &resp.bundle)
                    .map_err(|e| CliError::new(1, format!("cannot write bundle file: {e}")))?;
                output(
                    json_mode,
                    json!({
                        "exported": true,
                        "bytes": resp.bundle.len(),
                        "path": args.out.display().to_string(),
                        "passphrase": &resp.passphrase,
                        "passphrase_warning": "store securely; shown only once",
                    }),
                    format!(
                        "exported device share bundle ({} bytes) to {}\nPassphrase (save securely; shown only once): {}",
                        resp.bundle.len(),
                        field(&args.out.display().to_string()),
                        field(&resp.passphrase)
                    ),
                )
            }
            DeviceShareCommand::Import(args) => {
                let bundle = std::fs::read(&args.file)
                    .map_err(|e| CliError::invalid(format!("cannot read bundle file: {e}")))?;
                let passphrase = read_passphrase(args.passphrase_file.as_deref())?;
                let account_number = match args.account_file.as_deref() {
                    Some(p) => read_account_number(Some(p))?,
                    None => String::new(),
                };
                let status = client
                    .import_device_share(v1::ImportDeviceShareRequest {
                        bundle,
                        passphrase,
                        account_number,
                        dry_run: args.dry_run,
                        confirm_remove_current_device: args.confirm_remove_current_device,
                    })
                    .await
                    .map_err(CliError::from_status)?
                    .into_inner();
                output(
                    json_mode,
                    json_device_share_status(&status),
                    device_share_status_human(&status),
                )
            }
            DeviceShareCommand::Takeover(args) => {
                let expected_device_id = match args.device_id {
                    Some(id) => id,
                    None => {
                        let cur = client
                            .get_device_share_status(v1::GetDeviceShareStatusRequest {})
                            .await
                            .map_err(CliError::from_status)?
                            .into_inner();
                        if cur.device_id.is_empty() {
                            return Err(CliError::invalid(
                                "no shared device id available; pass --device-id",
                            ));
                        }
                        cur.device_id
                    }
                };
                let status = client
                    .takeover_device_share(v1::TakeoverDeviceShareRequest { expected_device_id })
                    .await
                    .map_err(CliError::from_status)?
                    .into_inner();
                output(
                    json_mode,
                    json_device_share_status(&status),
                    device_share_status_human(&status),
                )
            }
            DeviceShareCommand::Adopt(args) => {
                let (account_number, device_id) = if args.from_installed_app {
                    (String::new(), String::new())
                } else {
                    let device_id = args
                        .device_id
                        .ok_or_else(|| CliError::invalid("pass --device-id"))?;
                    (read_account_number(None)?, device_id)
                };
                let status = client
                    .adopt_device(v1::AdoptDeviceRequest {
                        account_number,
                        device_id,
                        confirm_remove_current_device: args.confirm_remove_current_device,
                        from_installed_app: args.from_installed_app,
                    })
                    .await
                    .map_err(CliError::from_status)?
                    .into_inner();
                output(
                    json_mode,
                    json_device_share_status(&status),
                    device_share_status_human(&status),
                )
            }
            DeviceShareCommand::Leave(args) => {
                let expected_device_id = match args.device_id {
                    Some(id) => id,
                    None => {
                        let cur = client
                            .get_device_share_status(v1::GetDeviceShareStatusRequest {})
                            .await
                            .map_err(CliError::from_status)?
                            .into_inner();
                        if cur.device_id.is_empty() {
                            return Err(CliError::invalid(
                                "no shared device id available; pass --device-id",
                            ));
                        }
                        cur.device_id
                    }
                };
                client
                    .leave_device_share(v1::LeaveDeviceShareRequest {
                        remove_device_from_account: args.remove_device,
                        expected_device_id,
                    })
                    .await
                    .map_err(CliError::from_status)?;
                output(
                    json_mode,
                    json!({ "left": true, "removed_from_account": args.remove_device }),
                    if args.remove_device {
                        "left device share and removed device from account"
                    } else {
                        "left device share on this OS"
                    },
                )
            }
        },
        Command::Events => {
            let mut stream = client
                .subscribe_events(v1::SubscribeEventsRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            while let Some(event) = stream.message().await.map_err(CliError::from_status)? {
                let value = event_json(&event)?;
                output(
                    json_mode,
                    value.clone(),
                    format!(
                        "event {} | {}",
                        event.sequence,
                        value["kind"].as_str().unwrap_or("unknown")
                    ),
                )?;
            }
            Ok(())
        }
        Command::Watch => {
            let mut stream = client
                .subscribe_state(v1::SubscribeStateRequest {})
                .await
                .map_err(CliError::from_status)?
                .into_inner();
            while let Some(state) = stream.message().await.map_err(CliError::from_status)? {
                output(json_mode, status_json(&state)?, state_human(&state))?;
            }
            Ok(())
        }
    }
}

async fn connect(socket: PathBuf, timeout: Duration, streaming: bool) -> Result<Channel, CliError> {
    let mut endpoint = Endpoint::from_static("http://[::]:50051");
    if !streaming {
        endpoint = endpoint.timeout(timeout);
    }
    // The server is verified inside the connector, so nothing is sent to an
    // impostor and every reconnect is checked again.
    tokio::time::timeout(
        timeout,
        endpoint.connect_with_connector(tower::service_fn(move |_| {
            let path = socket.clone();
            async move {
                burrow_proto::endpoint::connect_local(&path)
                    .await
                    .map(hyper_util::rt::TokioIo::new)
            }
        })),
    )
    .await
    .map_err(|_| CliError::new(5, "IPC connection timed out"))?
    .map_err(|e| CliError::new(3, burrow_proto::endpoint::error_chain(&e)))
}

// One short request per process: a single-threaded runtime avoids spawning
// a worker per core.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let rendered = printable(&error.to_string());
            if error.use_stderr() {
                eprintln!("{rendered}");
            } else {
                print!("{rendered}");
            }
            return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(2));
        }
    };
    let timeout = Duration::from_secs(cli.timeout);
    if let Err(error) = validate_command(&cli.command) {
        eprintln!("{}", printable(&error.message));
        return ExitCode::from(error.code);
    }
    let streaming = matches!(&cli.command, Command::Events | Command::Watch);
    let channel = match connect(cli.socket.clone(), timeout, streaming).await {
        Ok(channel) => channel,
        Err(error) => {
            eprintln!("{}", printable(&error.message));
            return ExitCode::from(error.code);
        }
    };
    let client =
        BurrowClient::new(channel).max_decoding_message_size(burrow_proto::MAX_RESPONSE_BYTES);
    match execute(cli, client, timeout).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", printable(&error.message));
            ExitCode::from(error.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use tokio_stream::{Stream, iter, wrappers::TcpListenerStream};
    use tonic::transport::Server;

    use super::*;

    fn backend_state() -> v1::State {
        use burrow_core::backend::{BackendCapabilities, Os, TailnetFlavor};
        v1::State {
            backend: Some(burrow_proto::convert::backend_info_to_proto(
                &BackendCapabilities::owned(Os::Windows, TailnetFlavor::Userspace),
                "2026.6",
                "",
            )),
            target_mode: v1::RoutingMode::A.into(),
            ..Default::default()
        }
    }

    #[test]
    fn status_prints_backend_and_modes() {
        let text = backend_human(backend_state().backend.as_ref().unwrap());
        assert!(text.starts_with("Backend: Burrow's own daemons | VPN 2026.6 | tailnet userspace"));
        assert!(text.contains("Mode A: available"));
        assert!(text.contains("Mode B: refused ("));
        let json = status_json(&backend_state()).unwrap();
        assert_eq!(json["backend"]["kind"], "owned");
        assert_eq!(json["backend"]["modes"][1]["availability"], "refused");
    }

    #[test]
    fn refused_mode_has_a_reason() {
        let state = backend_state();
        assert!(mode_refusal(&state, RoutingMode::A).is_none());
        assert!(mode_refusal(&state, RoutingMode::B).is_some_and(|w| !w.is_empty()));
        assert!(mode_refusal(&v1::State::default(), RoutingMode::B).is_none());
    }

    /// A server run by an unprivileged user must not receive a single byte.
    #[cfg(windows)]
    #[tokio::test]
    async fn unprivileged_pipe_server_receives_nothing() {
        use tokio::io::AsyncReadExt;
        use tokio::net::windows::named_pipe::ServerOptions;
        // An elevated test process creates pipes owned by Administrators,
        // which the client rightly trusts (CI runners are elevated).
        // `net session` succeeds only in an elevated process.
        let elevated = std::process::Command::new("net")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if elevated {
            eprintln!(
                "skipped: needs an unelevated process (the pipe owner would be Administrators)"
            );
            return;
        }
        let name = format!(r"\\.\pipe\burrow-cli-test-squat-{}", std::process::id());
        let mut server = assert_ok(ServerOptions::new().first_pipe_instance(true).create(&name));
        let result = connect(PathBuf::from(&name), Duration::from_secs(5), false).await;
        let error = result.err().map(|e| (e.code, e.message));
        assert!(
            matches!(&error, Some((3, message)) if message.contains("refusing to talk to")),
            "{error:?}"
        );
        // The client may already have closed its end.
        let _ = server.connect().await;
        let mut received = Vec::new();
        let _ = server.read_to_end(&mut received).await;
        assert!(received.is_empty(), "{received:?}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unprivileged_unix_server_receives_nothing() {
        use tokio::io::AsyncReadExt;
        let path = std::env::temp_dir().join(format!("burrow-cli-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = assert_ok(tokio::net::UnixListener::bind(&path));
        let result = connect(path.clone(), Duration::from_secs(5), false).await;
        let (mut peer, _) = assert_ok(listener.accept().await);
        // A test run as root is a legitimate server.
        if assert_ok(peer.peer_cred()).uid() != 0 {
            assert_eq!(result.err().map(|e| e.code), Some(3));
            let mut received = Vec::new();
            let _ = peer.read_to_end(&mut received).await;
            assert!(received.is_empty(), "{received:?}");
        }
        let _ = std::fs::remove_file(&path);
    }

    fn test_state() -> v1::State {
        v1::State {
            target_mode: v1::RoutingMode::A.into(),
            phase: v1::OrchestratorPhase::Active.into(),
            protection: v1::ProtectionStatus::Protected.into(),
            tunnel: Some(v1::TunnelState {
                kind: v1::TunnelStateKind::Connected.into(),
                ..v1::TunnelState::default()
            }),
            tailnet: Some(v1::TailnetSummary {
                backend_state: v1::TailnetBackendState::Running.into(),
                tailscaled_running: true,
                self_addresses: vec!["100.64.0.1".into()],
                ..v1::TailnetSummary::default()
            }),
            lockdown_enabled: true,
            ..v1::State::default()
        }
    }

    #[derive(Clone, Default)]
    struct RecordingService {
        records: Arc<Mutex<Vec<String>>>,
        state: Arc<Mutex<v1::State>>,
        settings: v1::Settings,
        profiles: Vec<v1::NetworkProfile>,
        rules: Vec<v1::SplitTunnelRule>,
        leak_passed: bool,
        state_stream: Vec<v1::State>,
        hang_state_stream: bool,
    }

    impl RecordingService {
        fn record(&self, entry: String) {
            self.records
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(entry);
        }

        fn current_state(&self) -> v1::State {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    #[tonic::async_trait]
    impl v1::burrow_server::Burrow for RecordingService {
        type SubscribeStateStream =
            Pin<Box<dyn Stream<Item = Result<v1::State, Status>> + Send + 'static>>;
        type SubscribeEventsStream =
            Pin<Box<dyn Stream<Item = Result<v1::Event, Status>> + Send + 'static>>;

        async fn get_state(
            &self,
            _request: tonic::Request<v1::GetStateRequest>,
        ) -> Result<tonic::Response<v1::State>, Status> {
            Ok(tonic::Response::new(self.current_state()))
        }

        async fn subscribe_state(
            &self,
            _request: tonic::Request<v1::SubscribeStateRequest>,
        ) -> Result<tonic::Response<Self::SubscribeStateStream>, Status> {
            let items = if self.state_stream.is_empty() {
                vec![Ok(self.current_state())]
            } else {
                self.state_stream.iter().cloned().map(Ok).collect()
            };
            if self.hang_state_stream {
                use tokio_stream::StreamExt;
                Ok(tonic::Response::new(Box::pin(
                    iter(items).chain(tokio_stream::pending()),
                )))
            } else {
                Ok(tonic::Response::new(Box::pin(iter(items))))
            }
        }

        async fn subscribe_events(
            &self,
            _request: tonic::Request<v1::SubscribeEventsRequest>,
        ) -> Result<tonic::Response<Self::SubscribeEventsStream>, Status> {
            Ok(tonic::Response::new(Box::pin(iter([]))))
        }

        async fn get_settings(
            &self,
            _request: tonic::Request<v1::GetSettingsRequest>,
        ) -> Result<tonic::Response<v1::Settings>, Status> {
            Ok(tonic::Response::new(self.settings.clone()))
        }

        async fn set_routing_mode(
            &self,
            request: tonic::Request<v1::SetRoutingModeRequest>,
        ) -> Result<tonic::Response<v1::SetRoutingModeResponse>, Status> {
            let request = request.into_inner();
            self.record(format!("mode:{}:{}", request.mode, request.confirm_weaker));
            let mut state = self.current_state();
            state.target_mode = request.mode;
            Ok(tonic::Response::new(v1::SetRoutingModeResponse {
                state: Some(state),
            }))
        }

        async fn start_connection(
            &self,
            request: tonic::Request<v1::StartConnectionRequest>,
        ) -> Result<tonic::Response<v1::StartConnectionResponse>, Status> {
            let request = request.into_inner();
            self.record(format!("start:{}:{}", request.mode, request.confirm_weaker));
            Ok(tonic::Response::new(v1::StartConnectionResponse {
                state: Some(self.current_state()),
            }))
        }
        async fn stop_connection(
            &self,
            _: tonic::Request<v1::StopConnectionRequest>,
        ) -> Result<tonic::Response<v1::StopConnectionResponse>, Status> {
            self.record("stop".into());
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.protection = v1::ProtectionStatus::Disconnected as i32;
            state.phase = v1::OrchestratorPhase::Stopped as i32;
            if let Some(tunnel) = state.tunnel.as_mut() {
                tunnel.kind = v1::TunnelStateKind::Disconnected as i32;
            }
            Ok(tonic::Response::new(v1::StopConnectionResponse {
                state: Some(state.clone()),
            }))
        }
        async fn reconnect(
            &self,
            _: tonic::Request<v1::ReconnectRequest>,
        ) -> Result<tonic::Response<v1::ReconnectResponse>, Status> {
            Err(Status::unimplemented("reconnect"))
        }
        async fn list_relays(
            &self,
            _: tonic::Request<v1::ListRelaysRequest>,
        ) -> Result<tonic::Response<v1::ListRelaysResponse>, Status> {
            self.record("list_relays".into());
            Ok(tonic::Response::new(v1::ListRelaysResponse {
                countries: vec![v1::RelayCountry {
                    code: "se".into(),
                    name: "Sweden".into(),
                    cities: vec![v1::RelayCity {
                        code: "got".into(),
                        name: "Gothenburg".into(),
                        relays: vec![v1::Relay {
                            hostname: "se-got-wg-001".into(),
                            active: true,
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                }],
            }))
        }
        async fn set_location(
            &self,
            request: tonic::Request<v1::SetLocationRequest>,
        ) -> Result<tonic::Response<v1::SetLocationResponse>, Status> {
            let location = request.into_inner().location.unwrap_or_default();
            self.record(format!(
                "location:{}:{}:{}",
                location.country_code, location.city_code, location.hostname
            ));
            Ok(tonic::Response::new(v1::SetLocationResponse {
                state: Some(self.current_state()),
            }))
        }

        async fn set_mesh_integration(
            &self,
            request: tonic::Request<v1::SetMeshIntegrationRequest>,
        ) -> Result<tonic::Response<v1::SetMeshIntegrationResponse>, Status> {
            self.record(format!("mesh:{}", request.into_inner().enabled));
            Ok(tonic::Response::new(v1::SetMeshIntegrationResponse {
                state: Some(self.current_state()),
            }))
        }
        async fn get_tailnet_status(
            &self,
            _: tonic::Request<v1::GetTailnetStatusRequest>,
        ) -> Result<tonic::Response<v1::TailnetStatus>, Status> {
            Ok(tonic::Response::new(v1::TailnetStatus {
                summary: self.current_state().tailnet,
                ..v1::TailnetStatus::default()
            }))
        }
        async fn tailnet_up(
            &self,
            request: tonic::Request<v1::TailnetUpRequest>,
        ) -> Result<tonic::Response<v1::TailnetUpResponse>, Status> {
            let req = request.into_inner();
            self.record(format!(
                "tailnet_up:{}:{}:{}",
                req.control_url,
                !req.auth_key.is_empty(),
                req.shields_up
            ));
            Ok(tonic::Response::new(v1::TailnetUpResponse {
                status: Some(v1::TailnetStatus {
                    summary: self.current_state().tailnet,
                    ..v1::TailnetStatus::default()
                }),
                auth_url: String::new(),
            }))
        }
        async fn tailnet_down(
            &self,
            _: tonic::Request<v1::TailnetDownRequest>,
        ) -> Result<tonic::Response<v1::TailnetDownResponse>, Status> {
            self.record("tailnet_down".into());
            Ok(tonic::Response::new(v1::TailnetDownResponse {
                status: Some(v1::TailnetStatus {
                    summary: Some(v1::TailnetSummary {
                        backend_state: v1::TailnetBackendState::Stopped as i32,
                        ..v1::TailnetSummary::default()
                    }),
                    ..v1::TailnetStatus::default()
                }),
            }))
        }
        async fn list_tailnet_peers(
            &self,
            _: tonic::Request<v1::ListTailnetPeersRequest>,
        ) -> Result<tonic::Response<v1::ListTailnetPeersResponse>, Status> {
            Err(Status::unimplemented("list_tailnet_peers"))
        }
        async fn set_exit_node(
            &self,
            _: tonic::Request<v1::SetExitNodeRequest>,
        ) -> Result<tonic::Response<v1::SetExitNodeResponse>, Status> {
            Err(Status::unimplemented("set_exit_node"))
        }
        async fn update_settings(
            &self,
            request: tonic::Request<v1::UpdateSettingsRequest>,
        ) -> Result<tonic::Response<v1::Settings>, Status> {
            let req = request.into_inner();
            self.record(format!(
                "update_settings:{}:{}",
                req.update_mask.join(","),
                req.confirm_weaker
            ));
            Ok(tonic::Response::new(req.settings.unwrap_or_default()))
        }
        async fn list_network_profiles(
            &self,
            _: tonic::Request<v1::ListNetworkProfilesRequest>,
        ) -> Result<tonic::Response<v1::ListNetworkProfilesResponse>, Status> {
            Ok(tonic::Response::new(v1::ListNetworkProfilesResponse {
                profiles: self.profiles.clone(),
            }))
        }
        async fn create_network_profile(
            &self,
            request: tonic::Request<v1::CreateNetworkProfileRequest>,
        ) -> Result<tonic::Response<v1::NetworkProfile>, Status> {
            let mut profile = request.into_inner().profile.unwrap_or_default();
            self.record(format!(
                "create_profile:{}:{}:{}",
                profile.name, profile.mode, profile.confirmed_weaker
            ));
            profile.id = "prof-1".into();
            profile.weaker_confirmed = profile.confirmed_weaker;
            profile.confirmed_weaker = false;
            Ok(tonic::Response::new(profile))
        }
        async fn update_network_profile(
            &self,
            request: tonic::Request<v1::UpdateNetworkProfileRequest>,
        ) -> Result<tonic::Response<v1::NetworkProfile>, Status> {
            let mut profile = request.into_inner().profile.unwrap_or_default();
            self.record(format!(
                "update_profile:{}:{}:{}",
                profile.id, profile.mode, profile.confirmed_weaker
            ));
            profile.weaker_confirmed = profile.confirmed_weaker;
            profile.confirmed_weaker = false;
            Ok(tonic::Response::new(profile))
        }
        async fn delete_network_profile(
            &self,
            request: tonic::Request<v1::DeleteNetworkProfileRequest>,
        ) -> Result<tonic::Response<v1::DeleteNetworkProfileResponse>, Status> {
            self.record(format!("delete_profile:{}", request.into_inner().id));
            Ok(tonic::Response::new(v1::DeleteNetworkProfileResponse {}))
        }
        async fn list_split_tunnel_rules(
            &self,
            _: tonic::Request<v1::ListSplitTunnelRulesRequest>,
        ) -> Result<tonic::Response<v1::ListSplitTunnelRulesResponse>, Status> {
            Ok(tonic::Response::new(v1::ListSplitTunnelRulesResponse {
                rules: self.rules.clone(),
            }))
        }
        async fn create_split_tunnel_rule(
            &self,
            request: tonic::Request<v1::CreateSplitTunnelRuleRequest>,
        ) -> Result<tonic::Response<v1::SplitTunnelRule>, Status> {
            let rule = request.into_inner().rule.unwrap_or_default();
            self.record(format!("create_rule:{}:{}", rule.action, rule.id));
            Ok(tonic::Response::new(rule))
        }
        async fn update_split_tunnel_rule(
            &self,
            request: tonic::Request<v1::UpdateSplitTunnelRuleRequest>,
        ) -> Result<tonic::Response<v1::SplitTunnelRule>, Status> {
            let req = request.into_inner();
            self.record(format!("update_rule:{}", req.rule_id));
            Ok(tonic::Response::new(req.rule.unwrap_or_default()))
        }
        async fn delete_split_tunnel_rule(
            &self,
            request: tonic::Request<v1::DeleteSplitTunnelRuleRequest>,
        ) -> Result<tonic::Response<v1::DeleteSplitTunnelRuleResponse>, Status> {
            self.record(format!("delete_rule:{}", request.into_inner().rule_id));
            Ok(tonic::Response::new(v1::DeleteSplitTunnelRuleResponse {}))
        }
        async fn validate_split_tunnel_rules(
            &self,
            _: tonic::Request<v1::ValidateSplitTunnelRulesRequest>,
        ) -> Result<tonic::Response<v1::ValidateSplitTunnelRulesResponse>, Status> {
            Err(Status::unimplemented("validate_split_tunnel_rules"))
        }
        async fn inspect_path(
            &self,
            request: tonic::Request<v1::InspectPathRequest>,
        ) -> Result<tonic::Response<v1::PathInspection>, Status> {
            let req = request.into_inner();
            self.record(format!("inspect_path:{}", req.destination_ip));
            Ok(tonic::Response::new(v1::PathInspection {
                egress: v1::Egress::MullvadTunnel as i32,
                mode: v1::RoutingMode::A as i32,
                matched_rule_id: String::new(),
                explanation: vec!["default Mode A tunnel".into()],
            }))
        }
        async fn run_leak_check(
            &self,
            _: tonic::Request<v1::RunLeakCheckRequest>,
        ) -> Result<tonic::Response<v1::LeakCheckReport>, Status> {
            self.record("leak_check".into());
            Ok(tonic::Response::new(v1::LeakCheckReport {
                at: None,
                passed: self.leak_passed,
                results: vec![v1::LeakCheckResult {
                    check: "nftables".into(),
                    passed: self.leak_passed,
                    detail: "tskey-auth-secret123".into(),
                }],
            }))
        }
        async fn export_diagnostics(
            &self,
            request: tonic::Request<v1::ExportDiagnosticsRequest>,
        ) -> Result<tonic::Response<v1::DiagnosticsBundle>, Status> {
            let req = request.into_inner();
            self.record(format!(
                "diagnostics:{}:{}:{}",
                req.include_ip_addresses, req.include_ssids, req.include_hostnames
            ));
            Ok(tonic::Response::new(v1::DiagnosticsBundle {
                content: b"account=1234567890123456\ntskey-auth-abc".to_vec(),
                disclosed_categories: vec!["ip_addresses".into()],
                redactions: 2,
            }))
        }
        async fn login_account(
            &self,
            _: tonic::Request<v1::LoginAccountRequest>,
        ) -> Result<tonic::Response<v1::AccountStatus>, Status> {
            Err(Status::unimplemented("login_account"))
        }
        async fn logout_account(
            &self,
            _: tonic::Request<v1::LogoutAccountRequest>,
        ) -> Result<tonic::Response<v1::LogoutAccountResponse>, Status> {
            Err(Status::unimplemented("logout_account"))
        }
        async fn get_account_status(
            &self,
            _: tonic::Request<v1::GetAccountStatusRequest>,
        ) -> Result<tonic::Response<v1::AccountStatus>, Status> {
            Err(Status::unimplemented("get_account_status"))
        }
        async fn get_device_share_status(
            &self,
            _: tonic::Request<v1::GetDeviceShareStatusRequest>,
        ) -> Result<tonic::Response<v1::DeviceShareStatus>, Status> {
            Err(Status::unimplemented("get_device_share_status"))
        }
        async fn export_device_share(
            &self,
            _: tonic::Request<v1::ExportDeviceShareRequest>,
        ) -> Result<tonic::Response<v1::ExportDeviceShareResponse>, Status> {
            Err(Status::unimplemented("export_device_share"))
        }
        async fn import_device_share(
            &self,
            _: tonic::Request<v1::ImportDeviceShareRequest>,
        ) -> Result<tonic::Response<v1::DeviceShareStatus>, Status> {
            Err(Status::unimplemented("import_device_share"))
        }
        async fn takeover_device_share(
            &self,
            _: tonic::Request<v1::TakeoverDeviceShareRequest>,
        ) -> Result<tonic::Response<v1::DeviceShareStatus>, Status> {
            Err(Status::unimplemented("takeover_device_share"))
        }
        async fn leave_device_share(
            &self,
            _: tonic::Request<v1::LeaveDeviceShareRequest>,
        ) -> Result<tonic::Response<v1::LeaveDeviceShareResponse>, Status> {
            Err(Status::unimplemented("leave_device_share"))
        }
        async fn adopt_device(
            &self,
            request: tonic::Request<v1::AdoptDeviceRequest>,
        ) -> Result<tonic::Response<v1::DeviceShareStatus>, Status> {
            let req = request.into_inner();
            self.record(format!(
                "adopt:{}:{}:{}:{}",
                req.account_number,
                req.device_id,
                req.from_installed_app,
                req.confirm_remove_current_device
            ));
            Ok(tonic::Response::new(lease_status()))
        }
    }

    fn assert_ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error:?}"),
        }
    }

    #[tokio::test]
    async fn grpc_mode_request_maps_confirmation_and_outputs_contract_json() {
        assert_eq!(Redactor::for_logs().redact("safe").text, "safe");
        let records = Arc::new(Mutex::new(Vec::new()));
        let service = RecordingService {
            records: Arc::clone(&records),
            state: Arc::new(Mutex::new(test_state())),
            settings: v1::Settings {
                default_mode: v1::RoutingMode::A.into(),
                lockdown_enabled: true,
                ..v1::Settings::default()
            },
            ..RecordingService::default()
        };
        let listener = assert_ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let address = assert_ok(listener.local_addr());
        let server = Server::builder()
            .add_service(v1::burrow_server::BurrowServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener));
        tokio::spawn(server);
        let endpoint = assert_ok(
            Endpoint::from_shared(format!("http://{address}")).map_err(|error| error.to_string()),
        );
        let channel = assert_ok(endpoint.connect().await.map_err(|error| error.to_string()));
        let invalid_cli = assert_ok(
            Cli::try_parse_from(["burrow", "--json", "mode", "set", "B"])
                .map_err(|error| error.to_string()),
        );
        let invalid = execute(
            invalid_cli,
            BurrowClient::new(channel.clone()),
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(invalid.err().map(|error| error.code), Some(2));
        let cli = assert_ok(
            Cli::try_parse_from(["burrow", "--json", "mode", "set", "B", "--confirm-weaker"])
                .map_err(|error| error.to_string()),
        );

        assert_ok(execute(cli, BurrowClient::new(channel), Duration::from_secs(2)).await);
        let cli = assert_ok(Cli::try_parse_from([
            "burrow",
            "--json",
            "connect",
            "--location",
            "se-got",
        ]));
        let connect_channel = assert_ok(
            Endpoint::from_shared(format!("http://{address}")).map_err(|error| error.to_string()),
        );
        let connect_channel = assert_ok(
            connect_channel
                .connect()
                .await
                .map_err(|error| error.to_string()),
        );
        assert_ok(
            execute(
                cli,
                BurrowClient::new(connect_channel),
                Duration::from_secs(2),
            )
            .await,
        );
        let records = records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            records.as_slice(),
            [
                "mode:2:true",
                "location:se:got:",
                "mesh:true",
                "start:0:false"
            ]
        );

        let text = assert_ok(render_json(assert_ok(status_json(&test_state()))));
        assert!(text.contains(r#""mode":"A""#));
        assert!(text.contains(r#""fail_closed":false"#));
        assert!(text.contains(r#""endpoint":null"#));
    }

    #[test]
    fn human_output_neutralises_untrusted_strings_and_json_is_unchanged() {
        let hostile = "evil\u{1b}]0;x\u{7}\n\u{202E}name\r";
        let profiles = [v1::NetworkProfile {
            name: hostile.into(),
            ssid: "a\u{a0}b".into(),
            mode: v1::RoutingMode::A.into(),
            ..v1::NetworkProfile::default()
        }];
        let countries = [v1::RelayCountry {
            name: hostile.into(),
            code: "se".into(),
            ..v1::RelayCountry::default()
        }];
        let escaped = "evil⟨U+001B⟩]0;x⟨U+0007⟩⟨U+000A⟩⟨U+202E⟩name⟨U+000D⟩";
        assert_eq!(
            printable(&profiles_human(&profiles)),
            format!("{escaped} (a⟨U+00A0⟩b) | Mode A")
        );
        assert_eq!(
            printable(&countries_human(&countries)),
            format!("{escaped} (se)")
        );
        // Server error messages and multi-line reports keep their lines.
        assert_eq!(printable("one\n\ttwo\u{1b}[31m"), "one\n\ttwo⟨U+001B⟩[31m");
        let json = assert_ok(render_json(json!({ "name": "\u{202E}x" })));
        assert_eq!(json, "{\"name\":\"\u{202E}x\"}");
    }

    #[test]
    fn exit_codes_and_weaker_mode_validation_follow_the_contract() {
        assert_eq!(
            CliError::from_status(Status::invalid_argument("bad")).code,
            2
        );
        assert_eq!(
            CliError::from_status(Status::failed_precondition("blocked")).code,
            4
        );
        assert_eq!(
            CliError::from_status(Status::deadline_exceeded("late")).code,
            5
        );
        assert_eq!(
            CliError::from_status(Status::unavailable("offline")).code,
            3
        );
        let auth_key = "tskey-auth-privatevalue";
        let status_error = CliError::from_status_with_secret(
            Status::internal(format!("authentication failed for {auth_key}")),
            Some(auth_key),
        );
        assert!(!status_error.message.contains(auth_key));
        let args = TailnetUpArgs {
            login_server: None,
            auth_key: Some(auth_key.into()),
            auth_key_file: None,
            wait: false,
        };
        assert!(!format!("{args:?}").contains(auth_key));
        assert_eq!(
            resolve_auth_key(&args).ok().flatten().as_deref(),
            Some(auth_key)
        );
        assert_eq!(
            assert_ok(parse_auth_key_text("tskey-auth-x\r\n")),
            "tskey-auth-x"
        );
        for bad in ["", "  \n", "a b", "a\nb", "a\u{1b}b"] {
            assert_eq!(
                parse_auth_key_text(bad).err().map(|e| e.code),
                Some(2),
                "{bad:?}"
            );
        }

        let file = std::env::temp_dir().join(format!("burrow-key-{}", std::process::id()));
        assert_ok(std::fs::write(&file, "tskey-auth-file\n"));
        assert_eq!(assert_ok(read_auth_key(&file)), "tskey-auth-file");
        assert_ok(std::fs::write(&file, vec![b'a'; 5000]));
        assert!(read_auth_key(&file).is_err());
        let _ = std::fs::remove_file(&file);
        assert!(
            Cli::try_parse_from([
                "burrow",
                "tailnet",
                "up",
                "--auth-key",
                "k",
                "--auth-key-file",
                "f"
            ])
            .is_err()
        );
        assert!(selected_mode("not-a-mode").is_err());
        let invalid_mode = assert_ok(Cli::try_parse_from(["burrow", "mode", "set", "not-a-mode"]));
        assert_eq!(
            validate_command(&invalid_mode.command)
                .err()
                .map(|error| error.code),
            Some(2)
        );
        assert!(
            parse_profile(ProfileArgs {
                name: "Home".into(),
                ssid: "Home".into(),
                mode: "B".into(),
                auto_apply: true,
                confirm_weaker: false,
                obfuscation: None,
                quantum_resistant: None,
                daita: None,
            })
            .is_err()
        );
        assert!(
            parse_rule(RuleArgs {
                action: CliRuleAction::Exclude,
                path: None,
                cidr: Some("10.0.0.0/8".into()),
                label: String::new(),
                path_flavor: None,
            })
            .is_err()
        );
    }

    #[test]
    fn relay_hostname_resolves_only_to_a_unique_service_relay() {
        let country = v1::RelayCountry {
            code: "se".into(),
            cities: vec![v1::RelayCity {
                code: "got".into(),
                relays: vec![v1::Relay {
                    hostname: "se-got-wg-001".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            relay_location_from_list(std::slice::from_ref(&country), "se-got-wg-001").unwrap(),
            v1::RelayLocation {
                country_code: "se".into(),
                city_code: "got".into(),
                hostname: "se-got-wg-001".into(),
            }
        );
        assert!(relay_location_from_list(std::slice::from_ref(&country), "missing").is_err());

        let duplicate = v1::RelayCountry {
            code: "no".into(),
            cities: vec![v1::RelayCity {
                code: "osl".into(),
                relays: vec![v1::Relay {
                    hostname: "se-got-wg-001".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(relay_location_from_list(&[country, duplicate], "se-got-wg-001",).is_err());
    }

    async fn spawn_test_service(service: RecordingService) -> (Channel, Arc<Mutex<Vec<String>>>) {
        let records = Arc::clone(&service.records);
        let listener = assert_ok(tokio::net::TcpListener::bind("127.0.0.1:0").await);
        let address = assert_ok(listener.local_addr());
        let server = Server::builder()
            .add_service(v1::burrow_server::BurrowServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener));
        tokio::spawn(server);
        let endpoint = assert_ok(
            Endpoint::from_shared(format!("http://{address}")).map_err(|error| error.to_string()),
        );
        let channel = assert_ok(endpoint.connect().await.map_err(|error| error.to_string()));
        (channel, records)
    }

    #[tokio::test]
    async fn request_mapping_covers_relay_tailnet_lockdown_profiles_rules_and_settings() {
        let existing_profile = v1::NetworkProfile {
            id: "prof-1".into(),
            name: "Home".into(),
            ssid: "HomeWifi".into(),
            mode: v1::RoutingMode::A.into(),
            protocol: Some(ProtocolSettings::STRONGEST.into()),
            auto_apply: true,
            confirmed_weaker: false,
            weaker_confirmed: false,
        };
        let existing_rule = parse_rule(RuleArgs {
            action: CliRuleAction::Include,
            path: Some("/usr/bin/curl".into()),
            cidr: None,
            label: "curl".into(),
            path_flavor: Some(CliPathFlavor::Unix),
        });
        let existing_rule = assert_ok(existing_rule);

        let (channel, records) = spawn_test_service(RecordingService {
            state: Arc::new(Mutex::new(test_state())),
            settings: v1::Settings {
                default_mode: v1::RoutingMode::A.into(),
                lockdown_enabled: true,
                ..v1::Settings::default()
            },
            profiles: vec![existing_profile],
            rules: vec![existing_rule],
            leak_passed: true,
            ..RecordingService::default()
        })
        .await;

        let commands: &[&[&str]] = &[
            &[
                "burrow",
                "--json",
                "connect",
                "--relay",
                "se-got-wg-001",
                "--wait",
            ],
            &["burrow", "--json", "disconnect", "--wait"],
            &[
                "burrow",
                "--json",
                "tailnet",
                "up",
                "--login-server",
                "http://127.0.0.1:8080",
                "--auth-key",
                "tskey-auth-secret",
                "--wait",
            ],
            &["burrow", "--json", "tailnet", "down"],
            &["burrow", "--json", "lockdown", "on"],
            &[
                "burrow",
                "--json",
                "profiles",
                "create",
                "--name",
                "Work",
                "--ssid",
                "Corp",
                "--mode",
                "C",
                "--auto-apply",
            ],
            &[
                "burrow", "--json", "profiles", "update", "prof-1", "--name", "Home", "--ssid",
                "HomeWifi", "--mode", "D",
            ],
            &["burrow", "--json", "profiles", "delete", "prof-1"],
            &[
                "burrow",
                "--json",
                "split-tunnel",
                "create",
                "--action",
                "include",
                "--cidr",
                "10.0.0.0/8",
                "--label",
                "corp",
            ],
            &["burrow", "--json", "inspect-path", "1.1.1.1"],
            &["burrow", "--json", "leak-check"],
            &[
                "burrow",
                "--json",
                "diagnostics",
                "export",
                "--include-ip-addresses",
            ],
            &[
                "burrow",
                "--json",
                "settings",
                "set",
                "--default-mode",
                "D",
                "--allow-lan",
                "on",
            ],
        ];

        for argv in commands {
            let cli = assert_ok(Cli::try_parse_from(*argv));
            assert_ok(validate_command(&cli.command));
            assert_ok(
                execute(
                    cli,
                    BurrowClient::new(channel.clone()),
                    Duration::from_secs(2),
                )
                .await,
            );
        }

        let recorded = records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let expected_rule_id = assert_ok(parse_rule(RuleArgs {
            action: CliRuleAction::Include,
            path: None,
            cidr: Some("10.0.0.0/8".into()),
            label: "corp".into(),
            path_flavor: None,
        }))
        .id;
        assert_eq!(
            recorded,
            vec![
                "list_relays".to_owned(),
                "location:se:got:se-got-wg-001".to_owned(),
                "mesh:true".to_owned(),
                "start:0:false".to_owned(),
                "stop".to_owned(),
                "tailnet_up:http://127.0.0.1:8080:true:true".to_owned(),
                "tailnet_down".to_owned(),
                "update_settings:lockdown_enabled:false".to_owned(),
                "create_profile:Work:3:false".to_owned(),
                "update_profile:prof-1:4:false".to_owned(),
                "delete_profile:prof-1".to_owned(),
                format!("create_rule:2:{expected_rule_id}"),
                "inspect_path:1.1.1.1".to_owned(),
                "leak_check".to_owned(),
                "diagnostics:true:false:false".to_owned(),
                "update_settings:default_mode,allow_lan:false".to_owned(),
            ]
        );
    }

    #[test]
    fn external_vpn_block_is_explained() {
        let mut state = test_state();
        state.protection = v1::ProtectionStatus::Blocked as i32;
        assert!(!state_human(&state).contains("installed Mullvad VPN app"));
        state.block_reason = v1::BlockReason::ExternalVpnActive as i32;
        assert!(state_human(&state).ends_with(burrow_proto::EXTERNAL_VPN_ACTIVE_TEXT));
    }

    #[tokio::test]
    async fn exit_codes_cover_validation_policy_and_timeout_failures() {
        // Exit 2: invalid CLI arguments / client-side validation
        for argv in [
            &["burrow", "connect", "--relay", "not_a_relay"][..],
            &[
                "burrow",
                "connect",
                "--relay",
                "se-got-wg-001",
                "--location",
                "se",
            ][..],
            &["burrow", "lockdown", "off"][..],
            &["burrow", "settings", "set"][..],
            &["burrow", "inspect-path", "not-an-ip"][..],
        ] {
            let cli = assert_ok(Cli::try_parse_from(argv));
            assert_eq!(
                validate_command(&cli.command).err().map(|error| error.code),
                Some(2)
            );
        }

        // Exit 4: lockdown off in Mode A, blocked state during --wait, failed leak-check
        let mut blocked_state = test_state();
        blocked_state.protection = v1::ProtectionStatus::Blocked as i32;
        blocked_state.phase = v1::OrchestratorPhase::Blocked as i32;
        let (channel, _) = spawn_test_service(RecordingService {
            state: Arc::new(Mutex::new(test_state())),
            settings: v1::Settings {
                default_mode: v1::RoutingMode::A.into(),
                lockdown_enabled: true,
                ..v1::Settings::default()
            },
            leak_passed: false,
            state_stream: vec![blocked_state],
            ..RecordingService::default()
        })
        .await;

        let lockdown_off = assert_ok(Cli::try_parse_from([
            "burrow",
            "lockdown",
            "off",
            "--confirm-weaker",
        ]));
        assert_eq!(
            execute(
                lockdown_off,
                BurrowClient::new(channel.clone()),
                Duration::from_secs(2)
            )
            .await
            .err()
            .map(|e| e.code),
            Some(4)
        );

        let leak_check = assert_ok(Cli::try_parse_from(["burrow", "--json", "leak-check"]));
        assert_eq!(
            execute(
                leak_check,
                BurrowClient::new(channel.clone()),
                Duration::from_secs(2)
            )
            .await
            .err()
            .map(|e| e.code),
            Some(4)
        );

        let wait_blocked = assert_ok(Cli::try_parse_from(["burrow", "connect", "--wait"]));
        assert_eq!(
            execute(
                wait_blocked,
                BurrowClient::new(channel),
                Duration::from_secs(2)
            )
            .await
            .err()
            .map(|e| e.code),
            Some(4)
        );

        // Exit 5: --wait timeout when target state is never reached
        let mut connecting_state = test_state();
        connecting_state.protection = v1::ProtectionStatus::Transitioning as i32;
        if let Some(tunnel) = connecting_state.tunnel.as_mut() {
            tunnel.kind = v1::TunnelStateKind::Connecting as i32;
        }
        let (timeout_channel, _) = spawn_test_service(RecordingService {
            state: Arc::new(Mutex::new(connecting_state)),
            hang_state_stream: true,
            ..RecordingService::default()
        })
        .await;
        let mut client = BurrowClient::new(timeout_channel);
        let timed_out = wait_for_state(&mut client, Duration::from_millis(20), "connected").await;
        assert_eq!(timed_out.err().map(|e| e.code), Some(5));
    }

    #[test]
    fn json_shapes_match_contract_and_redact_secrets() {
        let mut state = test_state();
        if let Some(tailnet) = state.tailnet.as_mut() {
            tailnet.self_addresses = vec!["fd7a:115c:a1e0::1".into(), "100.64.0.9".into()];
        }
        let status = assert_ok(status_json(&state));
        assert_eq!(status["state"], "connected");
        assert_eq!(status["mode"], "A");
        assert_eq!(status["lockdown"], true);
        assert_eq!(status["fail_closed"], false);
        assert_eq!(status["mullvad"]["state"], "connected");
        assert_eq!(status["mullvad"]["endpoint"], Value::Null);
        assert_eq!(status["mullvad"]["interface"], Value::Null);
        assert_eq!(status["mullvad"]["fwmark"], Value::Null);
        assert_eq!(status["tailnet"]["state"], "running");
        assert_eq!(status["tailnet"]["interface"], Value::Null);
        assert_eq!(status["tailnet"]["tailnet_ip"], "100.64.0.9");
        assert_eq!(status["tailnet"]["fwmark"], Value::Null);

        let blocked_event = v1::Event {
            sequence: 7,
            at: None,
            kind: Some(v1::event::Kind::ProtectionBlocked(v1::ProtectionBlocked {
                reason: v1::BlockReason::PolicyVerifyFailed as i32,
                detail: "failed with tskey-auth-supersecret".into(),
            })),
        };
        let encoded_event = assert_ok(render_json(assert_ok(event_json(&blocked_event))));
        assert!(!encoded_event.contains("tskey-auth-supersecret"));
        assert!(encoded_event.contains("[REDACTED]"));
        assert!(encoded_event.contains(r#""kind":"protection_blocked""#));
    }

    #[test]
    fn account_number_parsing_and_file_reading() {
        assert_eq!(
            assert_ok(parse_account_number_text("1234 5678 9012 3456\n")),
            "1234567890123456"
        );
        assert_eq!(
            assert_ok(parse_account_number_text("1234-5678-9012-3456")),
            "1234567890123456"
        );
        for bad in ["", "  \n", "12345", "1234abcd90123456"] {
            assert!(parse_account_number_text(bad).is_err(), "{bad:?}");
        }
        let file = std::env::temp_dir().join(format!("burrow-acct-{}", std::process::id()));
        assert_ok(std::fs::write(&file, "1111 2222 3333 4444\n"));
        assert_eq!(
            assert_ok(read_account_number(Some(&file))),
            "1111222233334444"
        );
        let _ = std::fs::remove_file(&file);
    }

    fn lease_status() -> v1::DeviceShareStatus {
        v1::DeviceShareStatus {
            state: v1::DeviceShareState::Healthy.into(),
            device_name: "Happy Seagull".into(),
            device_id: "dev-adopt-1".into(),
            key_generation: 1,
            bound_factors: vec!["SMBIOS UUID".into()],
            guidance: String::new(),
            lease: true,
            recent_takeovers: 3,
        }
    }

    fn adopt_args(cli: Cli) -> DeviceShareAdoptArgs {
        match cli.command {
            Command::Device {
                command:
                    DeviceCommand::Share {
                        command: DeviceShareCommand::Adopt(args),
                    },
            } => args,
            other => panic!("adopt expected, got {other:?}"),
        }
    }

    #[test]
    fn device_share_adopt_argument_parsing() {
        let args = adopt_args(assert_ok(Cli::try_parse_from([
            "burrow",
            "device",
            "share",
            "adopt",
            "--device-id",
            "dev-adopt-1",
            "--confirm-remove-current-device",
        ])));
        assert_eq!(args.device_id.as_deref(), Some("dev-adopt-1"));
        assert!(!args.from_installed_app);
        assert!(args.confirm_remove_current_device);

        let args = adopt_args(assert_ok(Cli::try_parse_from([
            "burrow",
            "device",
            "share",
            "adopt",
            "--from-installed-app",
        ])));
        assert!(args.from_installed_app);
        assert!(args.device_id.is_none());
        assert!(!args.confirm_remove_current_device);

        // Rejected: neither source, both sources, and any way of passing the
        // account number on the command line.
        for argv in [
            &["burrow", "device", "share", "adopt"][..],
            &[
                "burrow",
                "device",
                "share",
                "adopt",
                "--from-installed-app",
                "--device-id",
                "dev-adopt-1",
            ][..],
            &[
                "burrow",
                "device",
                "share",
                "adopt",
                "--device-id",
                "dev-adopt-1",
                "--account",
                "1111222233334444",
            ][..],
            &[
                "burrow",
                "device",
                "share",
                "adopt",
                "--device-id",
                "dev-adopt-1",
                "--account-number",
                "1111222233334444",
            ][..],
            &[
                "burrow",
                "device",
                "share",
                "adopt",
                "--device-id",
                "dev-adopt-1",
                "--account-file",
                "acct.txt",
            ][..],
            &[
                "burrow",
                "device",
                "share",
                "adopt",
                "--device-id",
                "dev-adopt-1",
                "1111222233334444",
            ][..],
        ] {
            assert!(Cli::try_parse_from(argv).is_err(), "{argv:?}");
        }
    }

    #[tokio::test]
    async fn device_share_adopt_from_installed_app_sends_no_account() {
        let (channel, records) = spawn_test_service(RecordingService::default()).await;
        for argv in [
            &["burrow", "device", "share", "adopt", "--from-installed-app"][..],
            &[
                "burrow",
                "--json",
                "device",
                "share",
                "adopt",
                "--from-installed-app",
                "--confirm-remove-current-device",
            ][..],
        ] {
            let cli = assert_ok(Cli::try_parse_from(argv));
            assert_ok(validate_command(&cli.command));
            assert_ok(
                execute(
                    cli,
                    BurrowClient::new(channel.clone()),
                    Duration::from_secs(2),
                )
                .await,
            );
        }
        let recorded = records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            recorded,
            vec![
                "adopt:::true:false".to_owned(),
                "adopt:::true:true".to_owned(),
            ]
        );
    }

    #[test]
    fn device_share_status_shows_lease_mode_and_recent_takeovers() {
        let status = lease_status();
        let human = device_share_status_human(&status);
        assert!(human.contains("Happy Seagull"), "{human}");
        assert!(
            human.contains("mode: lease (3 takeover(s) while connected in the last 24 h)"),
            "{human}"
        );
        let json = json_device_share_status(&status);
        assert_eq!(json["mode"], "lease");
        assert_eq!(json["recent_takeovers"], 3);
        assert_eq!(json["state"], "healthy");

        let plain = v1::DeviceShareStatus {
            lease: false,
            recent_takeovers: 0,
            ..status
        };
        assert!(!device_share_status_human(&plain).contains("lease"));
        assert_eq!(json_device_share_status(&plain)["mode"], "");
    }
}

#[cfg(test)]
mod bundle_file_tests {
    use super::write_bundle;

    #[test]
    fn an_existing_file_is_never_overwritten() {
        let path = std::env::temp_dir().join(format!("burrow-bundle-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert!(write_bundle(&path, b"first").is_ok());
        assert!(write_bundle(&path, b"second").is_err());
        assert_eq!(std::fs::read(&path).ok().as_deref(), Some(&b"first"[..]));
        let _ = std::fs::remove_file(&path);
    }
}
