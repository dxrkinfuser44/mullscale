//! `burrow-proto`: generated types and gRPC stubs for the `burrow.v1` API.
//!
//! * Messages and enums: [`v1`] (e.g. [`v1::State`], [`v1::RoutingMode`]).
//! * Server trait: [`v1::burrow_server::Burrow`] / [`v1::burrow_server::BurrowServer`].
//! * Client: [`v1::burrow_client::BurrowClient`].
//!
//! * Conversions to/from `burrow-core` domain types: [`convert`]. Use them
//!   instead of hand-written matches so `*_UNSPECIFIED` and unknown values
//!   are rejected consistently.
//!
//! * Connecting a client to the local service, with server verification:
//!   [`endpoint`].
//!
//! The schema lives in `proto/burrow.proto`; contract rules are documented at
//! the top of that file and in `docs/design/architecture.md`.

pub mod convert;
pub mod endpoint;

/// Largest response the service encodes; clients must set it as their decode
/// limit (tonic's default of 4 MiB would reject large peer lists).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Fully-qualified protobuf package name of this API version.
pub const API_PACKAGE: &str = "burrow.v1";

/// User-facing explanation of [`v1::BlockReason::ExternalVpnActive`], shared
/// by the service notice, the CLI and the UI.
pub const EXTERNAL_VPN_ACTIVE_TEXT: &str = "The installed Mullvad VPN app is connected or blocking. Disconnect it (or turn off its lockdown) to use Burrow's tunnel.";

/// Fully-qualified gRPC service name.
pub const SERVICE_NAME: &str = "burrow.v1.Burrow";

/// Generated `burrow.v1` code.
#[allow(
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    rust_2018_idioms
)]
pub mod v1 {
    tonic::include_proto!("burrow.v1");
}

/// `Debug` for API messages that carry secrets: the type name only, so a
/// stray `{:?}` can never print one.
macro_rules! redacted_debug {
    ($($message:ident),+) => {$(
        impl std::fmt::Debug for v1::$message {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($message)).finish_non_exhaustive()
            }
        }
    )+};
}

redacted_debug!(
    LoginAccountRequest,
    TailnetUpRequest,
    ExportDeviceShareResponse,
    ImportDeviceShareRequest
);

#[cfg(test)]
mod tests {
    use super::v1;

    #[test]
    fn debug_output_of_secret_messages_is_redacted() {
        let secret = "9999888877776666";
        let login = v1::LoginAccountRequest {
            account_number: secret.into(),
        };
        let up = v1::TailnetUpRequest {
            auth_key: secret.into(),
            ..Default::default()
        };
        let export = v1::ExportDeviceShareResponse {
            passphrase: secret.into(),
            ..Default::default()
        };
        let import = v1::ImportDeviceShareRequest {
            passphrase: secret.into(),
            account_number: secret.into(),
            ..Default::default()
        };
        for text in [
            format!("{login:?}"),
            format!("{up:?}"),
            format!("{export:?}"),
            format!("{import:?}"),
        ] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
