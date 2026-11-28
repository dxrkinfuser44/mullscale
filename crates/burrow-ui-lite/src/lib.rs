//! `burrow-ui-lite`: a compact, tray-first Burrow window.
//!
//! A second front-end over the same unprivileged client stack as
//! `burrow-ui` (view-model, command gate, IPC worker, tray): only the
//! presentation differs. See `docs/design/ui-lite/design.md`.
//!
//! * [`model`], [`theme`], [`prefs`]: pure, unit-tested.
//! * [`app`]: the single GPUI view.

pub mod app;
pub mod mock;
pub mod model;
pub mod prefs;
pub mod theme;
