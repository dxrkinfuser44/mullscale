//! SCM dispatcher entry point. `define_windows_service!` expands to an
//! `extern "system"` function containing `unsafe`; it lives here so
//! `burrow-service` can keep `forbid(unsafe_code)`.

use std::ffi::OsString;
use std::sync::OnceLock;

static MAIN: OnceLock<fn(Vec<OsString>)> = OnceLock::new();

windows_service::define_windows_service!(ffi_service_main, dispatch);

fn dispatch(args: Vec<OsString>) {
    if let Some(main) = MAIN.get() {
        main(args);
    }
}

/// Connects to the SCM and runs `main` as the service `name` on the SCM's
/// thread. Blocks until the service stops. Fails when not started by the
/// SCM. May be called once per process.
pub fn run_dispatcher(name: &str, main: fn(Vec<OsString>)) -> windows_service::Result<()> {
    let _ = MAIN.set(main);
    windows_service::service_dispatcher::start(name, ffi_service_main)
}
