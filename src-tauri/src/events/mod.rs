//! Event bus for MullScale
//!
//! Provides typed event emission to the Tauri frontend via
//! window events and the broadcast channel.

use std::sync::Arc;

use parking_lot::RwLock;
use tauri::{AppHandle, Emitter};
use tokio::sync::broadcast;
use tracing::warn;

use crate::types::VPNEvent;

/// EventBus handles emitting typed events to the frontend
pub struct EventBus {
    app_handle: AppHandle,
    status_tx: broadcast::Sender<VPNEvent>,
    health_tx: broadcast::Sender<VPNEvent>,
    error_tx: broadcast::Sender<VPNEvent>,
    event_history: Arc<RwLock<Vec<VPNEvent>>>,
    max_history: usize,
}

impl EventBus {
    pub fn new(app_handle: AppHandle) -> Self {
        let (status_tx, _) = broadcast::channel(100);
        let (health_tx, _) = broadcast::channel(100);
        let (error_tx, _) = broadcast::channel(100);

        Self {
            app_handle,
            status_tx,
            health_tx,
            error_tx,
            event_history: Arc::new(RwLock::new(Vec::new())),
            max_history: 500,
        }
    }

    pub fn emit(&self, event: VPNEvent) {
        let event_name = match event.event_type.as_str() {
            "state_change" => "vpn_status_changed",
            "error" => "vpn_error",
            "peer_change" => "tailscale_peer_changed",
            "route_change" => "routing_changed",
            "dns_change" => "dns_changed",
            "stats_update" => "stats_updated",
            _ => "vpn_event",
        };

        if let Err(e) = self.app_handle.emit(event_name, &event) {
            warn!("Failed to emit event '{}' to frontend: {}", event_name, e);
        }

        match event.event_type.as_str() {
            "state_change" => { let _ = self.status_tx.send(event.clone()); }
            "error" => { let _ = self.error_tx.send(event.clone()); }
            _ => { let _ = self.health_tx.send(event.clone()); }
        }

        self.add_to_history(event);
    }

    pub fn emit_status_change(&self, provider: &str, state: &str) {
        let event = VPNEvent {
            event_type: "state_change".to_string(),
            provider: provider.to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "state": state }),
        };
        self.emit(event);
    }

    pub fn emit_status(&self, status: &crate::types::UnifiedVPNStatus) {
        let event = VPNEvent {
            event_type: "stats_update".to_string(),
            provider: "system".to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::to_value(status).unwrap_or(serde_json::Value::Null),
        };
        self.emit(event);
    }

    pub fn emit_error(&self, provider: &str, message: &str) {
        let event = VPNEvent {
            event_type: "error".to_string(),
            provider: provider.to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "message": message }),
        };
        self.emit(event);
    }

    pub fn emit_peer_change(&self, provider: &str, peer_name: &str, action: &str) {
        let event = VPNEvent {
            event_type: "peer_change".to_string(),
            provider: provider.to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "peer": peer_name, "action": action }),
        };
        self.emit(event);
    }

    pub fn emit_route_change(&self, route: &str, action: &str) {
        let event = VPNEvent {
            event_type: "route_change".to_string(),
            provider: "system".to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "route": route, "action": action }),
        };
        self.emit(event);
    }

    pub fn emit_dns_change(&self, server: &str, action: &str) {
        let event = VPNEvent {
            event_type: "dns_change".to_string(),
            provider: "system".to_string(),
            timestamp: chrono::Utc::now().timestamp_millis(),
            data: serde_json::json!({ "server": server, "action": action }),
        };
        self.emit(event);
    }

    fn add_to_history(&self, event: VPNEvent) {
        let mut history = self.event_history.write();
        history.push(event);
        if history.len() > self.max_history {
            let excess = history.len() - self.max_history;
            history.drain(..excess);
        }
    }

    pub fn get_history(&self) -> Vec<VPNEvent> {
        self.event_history.read().clone()
    }

    pub fn subscribe_status(&self) -> broadcast::Receiver<VPNEvent> {
        self.status_tx.subscribe()
    }

    pub fn subscribe_health(&self) -> broadcast::Receiver<VPNEvent> {
        self.health_tx.subscribe()
    }

    pub fn subscribe_errors(&self) -> broadcast::Receiver<VPNEvent> {
        self.error_tx.subscribe()
    }
}
