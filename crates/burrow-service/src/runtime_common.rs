//! Runtime pieces shared by the Linux service and the Windows owned backend.

use std::sync::Arc;
use std::time::Duration;

use burrow_core::orchestrator::PersistedIntent;
use tokio::sync::mpsc;

use crate::driver::{DriverHandle, Input};
use crate::persist::{INTENT_FILE, Loaded, Store};
use crate::tailscale::{LocalApi, SupervisorEvent, TailscaledControl};

/// Health-check period.
const HEALTH_TICK: Duration = Duration::from_secs(15);
/// Tailnet status poll period.
const TAILNET_POLL: Duration = Duration::from_secs(5);

/// The persisted intent, or fail-closed defaults.
pub fn load_intent(store: &Store) -> PersistedIntent {
    match store.load::<PersistedIntent>(INTENT_FILE) {
        Loaded::Ok(i) => i,
        Loaded::Missing => PersistedIntent::default(),
        Loaded::Rejected(why) => {
            tracing::error!(%why, "ignoring persisted intent; using fail-closed defaults");
            PersistedIntent::default()
        }
    }
}

/// Spawns the observers every owned runtime needs: tailscaled exits, the
/// periodic health check and the tailnet status poll.
pub fn spawn_observers(
    handle: &DriverHandle,
    mut sup_rx: mpsc::UnboundedReceiver<SupervisorEvent>,
    tailscaled: Arc<dyn TailscaledControl>,
    localapi: Arc<dyn LocalApi>,
) {
    {
        let h = handle.clone();
        tokio::spawn(async move {
            while let Some(SupervisorEvent::Exited { .. }) = sup_rx.recv().await {
                if !h.send(Input::TailscaledExited).await {
                    return;
                }
            }
        });
    }
    {
        let h = handle.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(HEALTH_TICK);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                t.tick().await;
                if !h.send(Input::HealthTick).await {
                    return;
                }
            }
        });
    }
    {
        let h = handle.clone();
        tokio::spawn(async move {
            loop {
                let status = if tailscaled.is_running() {
                    localapi.status().await.ok().map(Box::new)
                } else {
                    None
                };
                h.try_send(Input::TailnetStatus(status));
                tokio::time::sleep(TAILNET_POLL).await;
            }
        });
    }
}
