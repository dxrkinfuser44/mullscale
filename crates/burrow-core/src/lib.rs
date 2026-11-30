//! `burrow-core`: pure, I/O-free Burrow policy logic.
//!
//! Everything here is deterministic and side-effect free so it can be tested
//! exhaustively without network access. Platform enforcement lives in
//! `burrow-service`, which drives these types.
//!
//! * [`backend`] � backend capabilities and per-mode availability.
//! * [`mode`] — routing modes A–D and their semantics.
//! * [`orchestrator`] — fail-closed event-in/actions-out state machine.
//! * [`profile`] — per-SSID network profiles and resolution.
//! * [`split_tunnel`] — split-tunnel rule validation, conflicts, evaluation
//!   and executable identity events.
//! * [`redact`] — secret-redaction helpers for logs and diagnostics.

#![forbid(unsafe_code)]

pub mod backend;
pub mod device_share;
pub mod mode;
pub mod orchestrator;
pub mod profile;
pub mod redact;
pub mod split_tunnel;

mod text;

pub use mode::RoutingMode;
