//! Command-line / environment configuration (`docs/testing/cli-contract.md`).
//!
//! Every path flag has an environment-variable equivalent; flags win over
//! the environment. All paths must be absolute: the service runs as root and
//! must never resolve a relative path against an attacker-influenced working
//! directory.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Default `burrow.v1` socket.
pub const DEFAULT_SOCKET: &str = "/run/burrow/burrow.sock";
/// Default persistent state directory.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/burrow";
/// Default runtime directory.
pub const DEFAULT_RUN_DIR: &str = "/run/burrow";
/// Default tailscaled binary shipped with Burrow.
pub const DEFAULT_TAILSCALED_BIN: &str = "/usr/lib/burrow/tailscaled";
/// Management socket of a system-managed (not supervised) patched daemon.
pub const DEFAULT_MULLVAD_SOCKET: &str = "/var/run/burrow-vpnd";
/// Group allowed to use the `burrow.v1` socket.
pub const DEFAULT_GROUP: &str = "burrow";
/// Default tailnet interface name.
pub const DEFAULT_TAILNET_INTERFACE: &str = "tailscale0";

/// Service configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `burrow.v1` listen socket.
    pub socket: PathBuf,
    /// Persistent state (intent, settings, profiles, rules, tailscaled state).
    pub state_dir: PathBuf,
    /// Runtime files (daemon sockets, pid files).
    pub run_dir: PathBuf,
    /// When set, burrow-service spawns and supervises this patched VPN
    /// daemon binary with isolated paths; otherwise it connects to the
    /// system daemon at `mullvad_socket`.
    pub mullvad_bin: Option<PathBuf>,
    /// Management socket of the VPN daemon.
    pub mullvad_socket: PathBuf,
    /// Unmodified tailscaled binary.
    pub tailscaled_bin: PathBuf,
    /// Group granted operator (mutating) access to the socket.
    pub group: String,
    /// Allow *read-only* RPCs from any local user (socket mode 0666).
    /// Mutating RPCs still require root or `group` membership.
    pub public_read: bool,
    /// Tailnet TUN interface name passed to tailscaled.
    pub tailnet_interface: String,
    /// Observe Wi-Fi SSIDs and default-route uplinks.
    pub watch_network: bool,
}

/// What the command line asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Run the service.
    Run(Box<Config>),
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

/// Configuration errors (exit code 2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Unknown flag.
    #[error("unknown argument {0:?}")]
    UnknownArgument(String),
    /// Flag needs a value.
    #[error("{0} requires a value")]
    MissingValue(&'static str),
    /// Non-UTF-8 argument.
    #[error("arguments must be valid UTF-8")]
    NotUtf8,
    /// Relative path.
    #[error("{0} must be an absolute path")]
    NotAbsolute(&'static str),
    /// Invalid value.
    #[error("invalid value for {0}: {1}")]
    Invalid(&'static str, &'static str),
}

/// Usage text.
pub const USAGE: &str = "\
Usage: burrow-service [OPTIONS]

Options (environment variable in brackets):
  --socket <PATH>            burrow.v1 socket [BURROW_SOCKET] (default /run/burrow/burrow.sock)
  --state-dir <PATH>         persistent state [BURROW_STATE_DIR] (default /var/lib/burrow)
  --run-dir <PATH>           runtime dir [BURROW_RUN_DIR] (default /run/burrow)
  --mullvad-bin <PATH>       spawn and supervise this patched VPN daemon [BURROW_MULLVAD_BIN]
  --mullvad-socket <PATH>    VPN daemon management socket [BURROW_MULLVAD_SOCKET]
  --tailscaled-bin <PATH>    tailscaled binary [BURROW_TAILSCALED_BIN] (default /usr/lib/burrow/tailscaled)
  --group <NAME>             operator group [BURROW_GROUP] (default burrow)
  --allow-public-read        allow read-only RPCs from any local user [BURROW_PUBLIC_READ=1]
  --tailnet-interface <NAME> tailnet TUN name [BURROW_TAILNET_INTERFACE] (default tailscale0)
  --no-network-watch         do not observe SSIDs/uplinks [BURROW_NO_NETWORK_WATCH=1]
  -h, --help                 print this help
  -V, --version              print the version
";

const VALUE_FLAGS: &[(&str, &str)] = &[
    ("--socket", "BURROW_SOCKET"),
    ("--state-dir", "BURROW_STATE_DIR"),
    ("--run-dir", "BURROW_RUN_DIR"),
    ("--mullvad-bin", "BURROW_MULLVAD_BIN"),
    ("--mullvad-socket", "BURROW_MULLVAD_SOCKET"),
    ("--tailscaled-bin", "BURROW_TAILSCALED_BIN"),
    ("--group", "BURROW_GROUP"),
    ("--tailnet-interface", "BURROW_TAILNET_INTERFACE"),
];

const BOOL_FLAGS: &[(&str, &str)] = &[
    ("--allow-public-read", "BURROW_PUBLIC_READ"),
    ("--no-network-watch", "BURROW_NO_NETWORK_WATCH"),
];

impl Config {
    /// Parses `args` (without the program name) with `env` as fallback.
    pub fn parse<I, E>(args: I, env: E) -> Result<Invocation, ConfigError>
    where
        I: IntoIterator<Item = OsString>,
        E: Fn(&str) -> Option<OsString>,
    {
        let mut values: Vec<(&'static str, String)> = Vec::new();
        let mut bools: Vec<&'static str> = Vec::new();
        let mut it = args.into_iter();
        while let Some(raw) = it.next() {
            let arg = raw.into_string().map_err(|_| ConfigError::NotUtf8)?;
            match arg.as_str() {
                "-h" | "--help" => return Ok(Invocation::Help),
                "-V" | "--version" => return Ok(Invocation::Version),
                _ => {}
            }
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) if n.starts_with("--") => (n.to_owned(), Some(v.to_owned())),
                _ => (arg.clone(), None),
            };
            if let Some((flag, _)) = VALUE_FLAGS.iter().find(|(f, _)| *f == name) {
                let v = match inline {
                    Some(v) => v,
                    None => it
                        .next()
                        .ok_or(ConfigError::MissingValue(flag))?
                        .into_string()
                        .map_err(|_| ConfigError::NotUtf8)?,
                };
                values.retain(|(f, _)| f != flag);
                values.push((flag, v));
            } else if let Some((flag, _)) = BOOL_FLAGS.iter().find(|(f, _)| *f == name) {
                if inline.is_some() {
                    return Err(ConfigError::UnknownArgument(arg));
                }
                bools.push(flag);
            } else {
                return Err(ConfigError::UnknownArgument(arg));
            }
        }

        let get = |flag: &'static str| -> Result<Option<String>, ConfigError> {
            if let Some((_, v)) = values.iter().find(|(f, _)| *f == flag) {
                return Ok(Some(v.clone()));
            }
            let var = VALUE_FLAGS
                .iter()
                .find(|(f, _)| *f == flag)
                .map(|(_, e)| *e)
                .unwrap_or_default();
            match env(var) {
                Some(v) => v
                    .into_string()
                    .map(|s| (!s.is_empty()).then_some(s))
                    .map_err(|_| ConfigError::NotUtf8),
                None => Ok(None),
            }
        };
        let get_bool = |flag: &'static str| -> bool {
            if bools.contains(&flag) {
                return true;
            }
            let var = BOOL_FLAGS
                .iter()
                .find(|(f, _)| *f == flag)
                .map(|(_, e)| *e)
                .unwrap_or_default();
            env(var).is_some_and(|v| v == "1" || v == "true")
        };
        let path = |flag: &'static str,
                    default: Option<&str>|
         -> Result<Option<PathBuf>, ConfigError> {
            let p = get(flag)?.or(default.map(str::to_owned)).map(PathBuf::from);
            match p {
                Some(p) if !is_absolute(&p) || !is_clean(&p) => Err(ConfigError::NotAbsolute(flag)),
                other => Ok(other),
            }
        };

        let run_dir = path("--run-dir", Some(DEFAULT_RUN_DIR))?.unwrap_or_default();
        let mullvad_bin = path("--mullvad-bin", None)?;
        // A supervised daemon gets an isolated socket in the run dir so a
        // test namespace never talks to the host daemon.
        let default_mullvad_socket = if mullvad_bin.is_some() {
            run_dir.join("vpnd.sock").to_string_lossy().into_owned()
        } else {
            DEFAULT_MULLVAD_SOCKET.to_owned()
        };
        let group = get("--group")?.unwrap_or_else(|| DEFAULT_GROUP.to_owned());
        if !valid_name(&group, 32) {
            return Err(ConfigError::Invalid("--group", "not a valid group name"));
        }
        let tailnet_interface =
            get("--tailnet-interface")?.unwrap_or_else(|| DEFAULT_TAILNET_INTERFACE.to_owned());
        if !valid_ifname(&tailnet_interface) {
            return Err(ConfigError::Invalid(
                "--tailnet-interface",
                "not a valid interface name (1-15 chars of [A-Za-z0-9_.-])",
            ));
        }
        let cfg = Config {
            socket: path("--socket", Some(DEFAULT_SOCKET))?.unwrap_or_default(),
            state_dir: path("--state-dir", Some(DEFAULT_STATE_DIR))?.unwrap_or_default(),
            run_dir,
            mullvad_socket: path("--mullvad-socket", Some(&default_mullvad_socket))?
                .unwrap_or_default(),
            mullvad_bin,
            tailscaled_bin: path("--tailscaled-bin", Some(DEFAULT_TAILSCALED_BIN))?
                .unwrap_or_default(),
            group,
            public_read: get_bool("--allow-public-read"),
            tailnet_interface,
            watch_network: !get_bool("--no-network-watch"),
        };
        Ok(Invocation::Run(Box::new(cfg)))
    }

    /// Private (0700) directory of the tailscaled socket. tailscaled makes the
    /// socket itself world-accessible, so the directory is what keeps other
    /// local users away from the LocalAPI.
    pub fn tailscaled_socket_dir(&self) -> PathBuf {
        self.run_dir.join("tailscaled")
    }

    /// tailscaled LocalAPI socket (dedicated; never the system one).
    pub fn tailscaled_socket(&self) -> PathBuf {
        self.tailscaled_socket_dir().join("tailscaled.sock")
    }

    /// tailscaled state directory.
    pub fn tailscaled_state_dir(&self) -> PathBuf {
        self.state_dir.join("tailscaled")
    }

    /// Supervised VPN daemon data directory.
    pub fn mullvad_state_dir(&self) -> PathBuf {
        self.state_dir.join("vpnd")
    }
}

/// Absolute on the target OS. (Windows builds only exist so the workspace
/// compiles there; Unix-style rooted paths are accepted for tests.)
fn is_absolute(p: &Path) -> bool {
    if cfg!(unix) {
        p.is_absolute()
    } else {
        p.has_root()
    }
}

/// Rejects `.`/`..` components so a path cannot escape its intended parent.
fn is_clean(p: &Path) -> bool {
    use std::path::Component;
    p.components()
        .all(|c| !matches!(c, Component::CurDir | Component::ParentDir))
}

fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Linux interface-name rules (IFNAMSIZ - 1, no '/' or whitespace).
pub fn valid_ifname(s: &str) -> bool {
    valid_name(s, 15) && s != "." && s != ".."
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str], env: &[(&str, &str)]) -> Result<Invocation, ConfigError> {
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::parse(args.iter().map(OsString::from), move |k| {
            env.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| OsString::from(v))
        })
    }

    fn cfg(args: &[&str], env: &[(&str, &str)]) -> Config {
        match parse(args, env) {
            Ok(Invocation::Run(c)) => *c,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn defaults() {
        let c = cfg(&[], &[]);
        assert_eq!(c.socket, PathBuf::from(DEFAULT_SOCKET));
        assert_eq!(c.mullvad_socket, PathBuf::from(DEFAULT_MULLVAD_SOCKET));
        assert!(c.mullvad_bin.is_none());
        assert_eq!(c.group, "burrow");
        assert!(!c.public_read);
        assert!(c.watch_network);
    }

    #[test]
    fn harness_flags_and_env() {
        let c = cfg(
            &[
                "--socket",
                "/tmp/t/burrow.sock",
                "--state-dir=/tmp/t/state",
                "--run-dir",
                "/tmp/t/run",
                "--mullvad-bin",
                "/opt/vpnd",
            ],
            &[
                ("BURROW_TAILSCALED_BIN", "/opt/tailscaled"),
                ("BURROW_SOCKET", "/x"),
            ],
        );
        assert_eq!(c.socket, PathBuf::from("/tmp/t/burrow.sock"));
        assert_eq!(c.state_dir, PathBuf::from("/tmp/t/state"));
        assert_eq!(c.tailscaled_bin, PathBuf::from("/opt/tailscaled"));
        assert_eq!(c.mullvad_bin, Some(PathBuf::from("/opt/vpnd")));
        // Supervised daemon gets an isolated socket.
        assert_eq!(
            c.mullvad_socket,
            PathBuf::from("/tmp/t/run").join("vpnd.sock")
        );
    }

    #[test]
    fn rejects_relative_and_unknown() {
        #[cfg(unix)]
        assert_eq!(
            parse(&["--socket", "burrow.sock"], &[]),
            Err(ConfigError::NotAbsolute("--socket"))
        );
        #[cfg(unix)]
        assert_eq!(
            parse(&["--state-dir", "/var/lib/../tmp"], &[]),
            Err(ConfigError::NotAbsolute("--state-dir"))
        );
        assert!(matches!(
            parse(&["--bogus"], &[]),
            Err(ConfigError::UnknownArgument(_))
        ));
        assert_eq!(
            parse(&["--socket"], &[]),
            Err(ConfigError::MissingValue("--socket"))
        );
        assert!(parse(&["--group", "-rf"], &[]).is_err());
        assert!(parse(&["--tailnet-interface", "a/b"], &[]).is_err());
        assert!(parse(&["--tailnet-interface", "waytoolonginterface"], &[]).is_err());
    }

    #[test]
    fn tailscaled_socket_has_its_own_directory() {
        let c = cfg(&["--run-dir", "/tmp/t/run"], &[]);
        let dir = PathBuf::from("/tmp/t/run").join("tailscaled");
        assert_eq!(c.tailscaled_socket_dir(), dir);
        assert_eq!(c.tailscaled_socket().parent(), Some(dir.as_path()));
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse(&["--help"], &[]), Ok(Invocation::Help));
        assert_eq!(parse(&["-V"], &[]), Ok(Invocation::Version));
    }

    #[test]
    fn bool_flags() {
        let c = cfg(
            &["--allow-public-read"],
            &[("BURROW_NO_NETWORK_WATCH", "1")],
        );
        assert!(c.public_read);
        assert!(!c.watch_network);
    }
}
