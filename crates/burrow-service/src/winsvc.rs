//! Windows service (SCM) integration: `install`, `uninstall` and the
//! `service-run` entry point used by the SCM.
//!
//! Fail-closed stop: on `Stop`/`Shutdown`/`Preshutdown` the service reports
//! `StopPending`, signals the runtime to shut down (driver asserts lockdown
//! on the VPN daemon and stops tailscaled; the VPN daemon itself is never
//! told to unblock), waits for it, and only then reports `Stopped`.

use std::ffi::OsString;
use std::time::Duration;

use tokio::sync::watch;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::SERVICE_NAME;

/// Display name shown in the Services console (no upstream trademarks).
pub const DISPLAY_NAME: &str = "Burrow Service";
/// Argument the SCM launches us with.
pub const SERVICE_RUN_ARG: &str = "service-run";

/// Registers the service (LocalSystem, auto-start) to run this executable
/// with `service-run` followed by `extra_args`.
pub fn install(extra_args: Vec<OsString>) -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let exe = std::env::current_exe().map_err(windows_service::Error::Winapi)?;
    let mut launch_arguments = vec![OsString::from(SERVICE_RUN_ARG)];
    launch_arguments.extend(extra_args);
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments,
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    service.set_description(
        "Coordinates the Burrow VPN daemon and the tailnet daemon; fail-closed.",
    )?;
    Ok(())
}

/// Stops (if running) and deletes the service.
pub fn uninstall() -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        for _ in 0..60 {
            std::thread::sleep(Duration::from_millis(500));
            if service.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
        }
    }
    service.delete()
}

/// The service body: receives a shutdown signal, returns the exit code.
pub type ServiceBody = fn(watch::Receiver<bool>) -> u32;

static BODY: std::sync::OnceLock<ServiceBody> = std::sync::OnceLock::new();

/// Runs under the SCM dispatcher. Blocks until the service has stopped.
pub fn run(body: ServiceBody) -> windows_service::Result<()> {
    let _ = BODY.set(body);
    burrow_winsys::run_dispatcher(SERVICE_NAME, service_main)
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: if code == 0 {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(code)
        },
        checkpoint: 0,
        wait_hint: Duration::from_secs(if state == ServiceState::Running {
            0
        } else {
            45
        }),
        process_id: None,
    }
}

fn service_main(_args: Vec<OsString>) {
    let (stop_tx, stop_rx) = watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = stop_tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(SERVICE_NAME, handler) else {
        return;
    };
    let _ = h.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
    ));
    let _ = h.set_service_status(status(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    ));
    let mut watcher = stop_rx.clone();
    let reporter = h;
    // Report StopPending as soon as a stop is requested; the body then
    // performs the fail-closed shutdown sequence.
    std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(async {
                let _ = watcher.wait_for(|s| *s).await;
            });
            let _ = reporter.set_service_status(status(
                ServiceState::StopPending,
                ServiceControlAccept::empty(),
                0,
            ));
        }
    });
    let code = BODY.get().map_or(1, |b| b(stop_rx));
    let _ = h.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        code,
    ));
}
