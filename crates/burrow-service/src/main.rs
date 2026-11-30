//! `burrow-service` binary.
//!
//! Exit codes: 0 success, 1 runtime failure, 2 invalid arguments.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use burrow_service::config::{Config, Invocation, USAGE};

fn main() -> ExitCode {
    // Read-only harness detection: no runtime, no logging, no config.
    if std::env::args_os().nth(1).is_some_and(|a| a == "detect") {
        let rest: Vec<_> = std::env::args_os().skip(2).collect();
        return ExitCode::from(burrow_service::detect::run_cli(&rest));
    }
    #[cfg(windows)]
    if let Some(code) = windows_subcommand() {
        return code;
    }
    let invocation = match Config::parse(std::env::args_os().skip(1), |k| std::env::var_os(k)) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("burrow-service: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let cfg = match invocation {
        Invocation::Help => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Invocation::Version => {
            println!("burrow-service {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Invocation::Run(cfg) => cfg,
    };
    init_logging();
    run(*cfg)
}

/// The service is mostly idle (a single driver task plus local IPC); the
/// default of one worker per core only adds idle threads and wakeups. Two
/// keeps IPC serving independent of a busy driver step.
#[cfg(any(target_os = "linux", windows))]
const SERVICE_WORKER_THREADS: usize = 2;

fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = std::env::var("BURROW_LOG")
        .ok()
        .and_then(|v| EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| EnvFilter::new("info"));
    // systemd/journald adds timestamps; keep lines plain and ANSI-free.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .without_time()
        .with_target(false)
        .init();
}

#[cfg(target_os = "linux")]
fn run(cfg: Config) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(SERVICE_WORKER_THREADS)
        .enable_all()
        .thread_name("burrow-service")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("burrow-service: cannot start runtime: {e}");
            return ExitCode::from(1);
        }
    };
    match rt.block_on(burrow_service::runtime::run(cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "burrow-service failed");
            ExitCode::from(1)
        }
    }
}

/// Platforms without a service runtime yet (macOS: see
/// `docs/design/macos.md`). The library builds there; the service does not run.
#[cfg(not(any(target_os = "linux", windows)))]
fn run(cfg: Config) -> ExitCode {
    let _ = cfg;
    eprintln!(
        "burrow-service: this platform has no service runtime yet (supported: Linux, Windows)"
    );
    ExitCode::from(1)
}

/// Windows: `install [OPTIONS]`, `uninstall`, `run [OPTIONS]` (the service
/// body in an elevated console), `harness`, `service-run [OPTIONS]` (what
/// the SCM launches).
#[cfg(windows)]
fn windows_subcommand() -> Option<ExitCode> {
    use burrow_service::{runtime_windows, winsvc};
    let mut args = std::env::args_os().skip(1);
    let first = args.next()?;
    let rest: Vec<std::ffi::OsString> = args.collect();
    let report = |r: Result<(), windows_service::Error>| match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("burrow-service: {e}");
            ExitCode::from(1)
        }
    };
    match first.to_str()? {
        "install" => {
            // Validate the options now so a bad install never registers.
            if let Err(e) = runtime_windows::parse_options(&rest) {
                eprintln!("burrow-service: {e}\n{}", runtime_windows::OPTIONS_USAGE);
                return Some(ExitCode::from(2));
            }
            Some(report(winsvc::install(rest)))
        }
        "harness" => Some(harness_foreground(&rest)),
        "run" => Some(service_foreground(&rest)),
        "uninstall" => Some(report(winsvc::uninstall())),
        winsvc::SERVICE_RUN_ARG => {
            init_logging();
            Some(report(winsvc::run(service_body)))
        }
        _ => None,
    }
}

/// `harness`: control the installed apps as the current user, no admin.
#[cfg(windows)]
fn harness_foreground(args: &[std::ffi::OsString]) -> ExitCode {
    use burrow_service::runtime_windows;
    let options = match runtime_windows::parse_options(args).and_then(|o| {
        if o.backend == Some(runtime_windows::Backend::Owned) || o.tailscaled.is_some() {
            Err("the per-user host only runs the harness backend".to_owned())
        } else {
            Ok(runtime_windows::Options {
                backend: Some(runtime_windows::Backend::Harness),
                ..o
            })
        }
    }) {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "burrow-service harness: {e}\n{}",
                runtime_windows::OPTIONS_USAGE
            );
            return ExitCode::from(2);
        }
    };
    init_logging();
    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(SERVICE_WORKER_THREADS)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
        .and_then(|rt| {
            rt.block_on(runtime_windows::run_user(options))
                .map_err(|e| e.to_string())
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("burrow-service harness: {e}");
            ExitCode::from(1)
        }
    }
}

/// `run`: the service body in the foreground (elevated console) until Ctrl+C.
#[cfg(windows)]
fn service_foreground(args: &[std::ffi::OsString]) -> ExitCode {
    use burrow_service::runtime_windows;
    let options = match runtime_windows::parse_options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!(
                "burrow-service run: {e}\n{}",
                runtime_windows::OPTIONS_USAGE
            );
            return ExitCode::from(2);
        }
    };
    init_logging();
    let result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(SERVICE_WORKER_THREADS)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
        .and_then(|rt| {
            rt.block_on(runtime_windows::run_foreground(options))
                .map_err(|e| e.to_string())
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("burrow-service run: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(windows)]
fn service_body(stop: tokio::sync::watch::Receiver<bool>) -> u32 {
    // Options were stored at install time after `service-run`.
    let args: Vec<_> = std::env::args_os().skip(2).collect();
    let Ok(options) = burrow_service::runtime_windows::parse_options(&args) else {
        return 2;
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(SERVICE_WORKER_THREADS)
        .enable_all()
        .build()
    else {
        return 1;
    };
    match rt.block_on(burrow_service::runtime_windows::run(options, stop)) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, "burrow-service failed");
            1
        }
    }
}

#[cfg(windows)]
fn run(_cfg: Config) -> ExitCode {
    eprintln!(
        "burrow-service: on Windows, run `burrow-service harness` (no admin), \
         `burrow-service run` (elevated), or `burrow-service install` and start the service"
    );
    ExitCode::from(1)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run(_cfg: Config) -> ExitCode {
    eprintln!("burrow-service: unsupported platform");
    ExitCode::from(1)
}
