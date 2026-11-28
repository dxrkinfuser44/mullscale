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
//! The schema lives in `proto/burrow.proto`; contract rules are documented at
//! the top of that file and in `docs/design/architecture.md`.

pub mod convert;

/// Fully-qualified protobuf package name of this API version.
pub const API_PACKAGE: &str = "burrow.v1";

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
