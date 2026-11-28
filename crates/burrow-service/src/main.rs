//! `burrow-service` binary.
//!
//! Exit codes: 0 success, 1 runtime failure, 2 invalid arguments.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use burrow_service::config::{Config, Invocation, USAGE};

fn main() -> ExitCode {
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

/// Windows: `install [OPTIONS]`, `uninstall`, `service-run [OPTIONS]`
/// (the latter is what the SCM launches).
#[cfg(windows)]
fn windows_subcommand() -> Option<ExitCode> {
    use burrow_service::winsvc;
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
            if let Err(e) = Config::parse(rest.clone(), |_| None) {
                eprintln!("burrow-service: {e}");
                return Some(ExitCode::from(2));
            }
            Some(report(winsvc::install(rest)))
        }
        "uninstall" => Some(report(winsvc::uninstall())),
        winsvc::SERVICE_RUN_ARG => {
            init_logging();
            Some(report(winsvc::run(service_body)))
        }
        _ => None,
    }
}

#[cfg(windows)]
fn service_body(stop: tokio::sync::watch::Receiver<bool>) -> u32 {
    // Options were stored at install time after `service-run`.
    let args = std::env::args_os().skip(2);
    let cfg = match Config::parse(args, |k| std::env::var_os(k)) {
        Ok(Invocation::Run(c)) => *c,
        _ => return 2,
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return 1;
    };
    match rt.block_on(burrow_service::runtime_windows::run(cfg, stop)) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, "burrow-service failed");
            1
        }
    }
}

#[cfg(windows)]
fn run(_cfg: Config) -> ExitCode {
    eprintln!("burrow-service: on Windows, run `burrow-service install` and start it via the SCM");
    ExitCode::from(1)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run(_cfg: Config) -> ExitCode {
    eprintln!("burrow-service: unsupported platform");
    ExitCode::from(1)
}
