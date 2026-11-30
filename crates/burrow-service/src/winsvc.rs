//! Windows service (SCM) integration: `install`, `uninstall` and the
//! `service-run` entry point used by the SCM.
//!
//! Fail-closed stop: on `Stop`/`Shutdown`/`Preshutdown` the service reports
//! `StopPending`, signals the runtime to shut down (driver asserts lockdown
//! on the VPN daemon and stops tailscaled; the VPN daemon itself is never
//! told to unblock), waits for it, and only then reports `Stopped`.
//!
//! `Running` is reported only once the body calls [`mark_ready`]; until then
//! the service is `StartPending` with advancing checkpoints, and a body that
//! returns first is reported `Stopped` without ever having been `Running`.
//! `Preshutdown` is accepted (instead of `Shutdown`) so the fail-closed stop
//! gets the SCM's longer pre-shutdown timeout.

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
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

static READY: AtomicBool = AtomicBool::new(false);

/// Called by the service body once it is serving: only then does the SCM see
/// `Running`.
pub fn mark_ready() {
    READY.store(true, Ordering::SeqCst);
}

static BODY: std::sync::OnceLock<ServiceBody> = std::sync::OnceLock::new();

/// Runs under the SCM dispatcher. Blocks until the service has stopped.
pub fn run(body: ServiceBody) -> windows_service::Result<()> {
    let _ = BODY.set(body);
    burrow_winsys::run_dispatcher(SERVICE_NAME, service_main)
}

/// Controls accepted while running: `Preshutdown` replaces `Shutdown`.
fn running_controls() -> ServiceControlAccept {
    ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN
}

fn status(
    state: ServiceState,
    accept: ServiceControlAccept,
    code: u32,
    checkpoint: u32,
) -> ServiceStatus {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: if code == 0 {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(code)
        },
        // Checkpoints must advance while pending, and be 0 otherwise.
        checkpoint: if pending { checkpoint } else { 0 },
        wait_hint: Duration::from_secs(if pending { 30 } else { 0 }),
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
        1,
    ));
    // Reports progress while the body runs: StartPending until it is ready,
    // Running once it is, StopPending (still advancing) after a stop request.
    let finished = std::sync::Arc::new(AtomicBool::new(false));
    let reporter = {
        let finished = std::sync::Arc::clone(&finished);
        let stop = stop_rx.clone();
        std::thread::spawn(move || {
            let mut checkpoint = 1u32;
            let mut running = false;
            while !finished.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(250));
                let reported = if *stop.borrow() {
                    running = false;
                    checkpoint += 1;
                    Some(status(
                        ServiceState::StopPending,
                        ServiceControlAccept::empty(),
                        0,
                        checkpoint,
                    ))
                } else if READY.load(Ordering::SeqCst) {
                    if running {
                        None
                    } else {
                        running = true;
                        Some(status(ServiceState::Running, running_controls(), 0, 0))
                    }
                } else {
                    checkpoint += 1;
                    Some(status(
                        ServiceState::StartPending,
                        ServiceControlAccept::empty(),
                        0,
                        checkpoint,
                    ))
                };
                if let Some(s) = reported {
                    let _ = h.set_service_status(s);
                }
            }
        })
    };
    let code = BODY.get().map_or(1, |b| b(stop_rx));
    finished.store(true, Ordering::SeqCst);
    let _ = reporter.join();
    let _ = h.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        code,
        0,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_states_advance_and_running_accepts_preshutdown() {
        let a = status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            0,
            3,
        );
        assert_eq!((a.checkpoint, a.wait_hint.as_secs()), (3, 30));
        let b = status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            0,
            4,
        );
        assert_eq!(b.checkpoint, 4);
        let run = status(ServiceState::Running, running_controls(), 0, 9);
        assert_eq!((run.checkpoint, run.wait_hint.as_secs()), (0, 0));
        assert!(
            run.controls_accepted
                .contains(ServiceControlAccept::PRESHUTDOWN)
        );
        assert!(
            !run.controls_accepted
                .contains(ServiceControlAccept::SHUTDOWN)
        );
        let stopped = status(ServiceState::Stopped, ServiceControlAccept::empty(), 1, 5);
        assert_eq!(stopped.exit_code, ServiceExitCode::ServiceSpecific(1));
        assert_eq!(stopped.checkpoint, 0);
    }
}
