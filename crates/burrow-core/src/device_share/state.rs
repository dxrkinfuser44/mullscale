//! Fail-closed state machine and reconcile logic for a shared Mullvad device.
//!
//! Global invariants:
//! * Never registers a new device (`POST /devices`).
//! * Never rotates automatically on an unexplained pubkey mismatch (blocks as
//!   [`ShareState::Stale`] instead).
//! * Every unknown or error state blocks tunnel traffic.
//! * `takeover` and `leave` are explicit user-confirmed actions.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::hwid::{EnrolledFactor, HardwareFactor, verify_factors};
use super::vault::{PendingKey, VaultDeviceState, VaultRecord, VaultStore};
use super::{
    DeviceShareError, Key32, PublicKey32, ShareId, ShareMode, TunnelKeyRecord, VaultLocator,
};
use crate::redact::REDACTED;

/// High-level state of device sharing on this OS install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareState {
    NotShared,
    Healthy,
    NoVault,
    VaultUnavailable,
    Stale,
    WrongMachine,
    Revoked,
    Corrupt,
}

impl ShareState {
    /// Whether this state must block tunnel traffic.
    pub const fn is_blocked(self) -> bool {
        matches!(
            self,
            ShareState::Stale
                | ShareState::WrongMachine
                | ShareState::Revoked
                | ShareState::Corrupt
        )
    }

    /// Whether the tunnel may connect in this state.
    pub const fn allows_tunnel(self) -> bool {
        matches!(
            self,
            ShareState::NotShared
                | ShareState::Healthy
                | ShareState::NoVault
                | ShareState::VaultUnavailable
        )
    }

    /// Whether automatic timed key rotation is permitted.
    pub const fn allows_timed_rotation(self, mode: ShareMode) -> bool {
        matches!(self, ShareState::Healthy) && matches!(mode, ShareMode::DropInPair)
    }
}

/// Reason why the share state machine is blocking the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    Stale { stock_companion: bool },
    WrongMachine,
    Revoked,
    Corrupt,
    MissingLocalDevice,
}

impl BlockReason {
    /// User-facing guidance string (contains no secrets).
    pub const fn guidance(self) -> &'static str {
        match self {
            BlockReason::Stale {
                stock_companion: false,
            } => {
                "The device key changed outside this share. Traffic stays blocked. Check that no other copy is running, then run takeover."
            }
            BlockReason::Stale {
                stock_companion: true,
            } => {
                "The stock Mullvad app on the other OS rotated the device key. Traffic stays blocked. Run takeover to adopt control on this OS."
            }
            BlockReason::WrongMachine => {
                "This installation is enrolled for a different computer (or its board was replaced). Leave the share and log in."
            }
            BlockReason::Revoked => {
                "The shared device was removed from the account. Leave, then log in."
            }
            BlockReason::Corrupt | BlockReason::MissingLocalDevice => {
                "The device share state is corrupt or incomplete. Traffic stays blocked until repaired or left."
            }
        }
    }
}

/// Daemon-side persisted share record (`device-share.json`). Never contains an
/// account number.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRecord {
    pub share_id: ShareId,
    pub mode: ShareMode,
    pub device_id: String,
    pub device_name: String,
    pub k_share: Key32,
    pub enrolled_factors: Vec<EnrolledFactor>,
    pub vault_locator: Option<VaultLocator>,
    pub highest_generation: u64,
    pub writer_id: [u8; 16],
}

impl fmt::Debug for ShareRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareRecord")
            .field("share_id", &self.share_id)
            .field("mode", &self.mode)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("k_share", &REDACTED)
            .field("enrolled_factors", &self.enrolled_factors.len())
            .field("vault_locator", &self.vault_locator)
            .field("highest_generation", &self.highest_generation)
            .finish()
    }
}

/// View of the local `device.json` state supplied to the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDeviceView {
    pub device_id: String,
    pub pubkey: Option<PublicKey32>,
    pub generation: u64,
}

/// Result of querying `GET accounts/v1/devices/{id}` on the Mullvad API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerDeviceView {
    Found { pubkey: PublicKey32 },
    NotFound,
    Unreachable,
}

/// Inputs driving the [`ShareMachine`].
#[derive(Debug, Clone)]
pub enum ShareEvent {
    StartupOrResume {
        factors: Vec<HardwareFactor>,
        local: Option<LocalDeviceView>,
    },
    ValidateAgainstServer {
        local_pubkey: Option<PublicKey32>,
        server: ServerDeviceView,
    },
    RotateRequested {
        new_key: TunnelKeyRecord,
        now_unix_secs: i64,
        timed: bool,
    },
    RotationApiSucceeded,
    RotationApiFailed {
        device_not_found: bool,
    },
    TakeoverConfirmed {
        expected_device_id: String,
        factors: Vec<HardwareFactor>,
        new_key: TunnelKeyRecord,
        now_unix_secs: i64,
        server: ServerDeviceView,
    },
    LeaveRequested {
        expected_device_id: String,
        remove_device_from_account: bool,
    },
    LoginAttempted,
    SystemLogoutOrReset,
    SystemRemoveDevice,
}

/// Side-effect directives emitted by [`ShareMachine::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareAction {
    AllowConnect,
    Block {
        reason: BlockReason,
        guidance: &'static str,
    },
    AdoptKey {
        record: TunnelKeyRecord,
        generation: u64,
    },
    ExecuteServerRotation {
        device_id: String,
        public_key: PublicKey32,
    },
    MarkLocalRevoked,
    RefuseLogin,
    RefuseRotation {
        reason: &'static str,
    },
    RefuseLeave {
        reason: &'static str,
    },
    ClearShareRecord,
    LogoutLocalOnly,
    DeleteDeviceOnServer {
        device_id: String,
    },
    SkipServerDelete,
}

/// Deterministic state machine governing a shared Mullvad device installation.
#[derive(Clone)]
pub struct ShareMachine {
    state: ShareState,
    record: Option<ShareRecord>,
    record_corrupt: bool,
    pending_rotation: Option<(TunnelKeyRecord, u64)>,
}

impl fmt::Debug for ShareMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareMachine")
            .field("state", &self.state)
            .field("has_record", &self.record.is_some())
            .field("record_corrupt", &self.record_corrupt)
            .field("has_pending_rotation", &self.pending_rotation.is_some())
            .finish()
    }
}

impl ShareMachine {
    /// Creates an unshared state machine.
    pub const fn new_unshared() -> Self {
        Self {
            state: ShareState::NotShared,
            record: None,
            record_corrupt: false,
            pending_rotation: None,
        }
    }

    /// Creates a state machine from a valid local share record.
    ///
    /// Starts in `Corrupt` (fail-closed) until `StartupOrResume` verifies
    /// machine binding and vault state.
    pub fn from_record(record: ShareRecord) -> Self {
        Self {
            state: ShareState::Corrupt,
            record: Some(record),
            record_corrupt: false,
            pending_rotation: None,
        }
    }

    /// Creates a fail-closed state machine when `device-share.json` exists but
    /// could not be parsed.
    pub const fn corrupt() -> Self {
        Self {
            state: ShareState::Corrupt,
            record: None,
            record_corrupt: true,
            pending_rotation: None,
        }
    }

    pub const fn state(&self) -> ShareState {
        self.state
    }

    pub const fn record(&self) -> Option<&ShareRecord> {
        self.record.as_ref()
    }

    /// Processes an event and returns the resulting actions.
    pub fn handle(&mut self, event: ShareEvent, vault: &mut dyn VaultStore) -> Vec<ShareAction> {
        match event {
            ShareEvent::LoginAttempted => {
                if self.state == ShareState::NotShared && !self.record_corrupt {
                    vec![]
                } else {
                    vec![ShareAction::RefuseLogin]
                }
            }
            ShareEvent::SystemLogoutOrReset => {
                if self.state == ShareState::NotShared && !self.record_corrupt {
                    vec![ShareAction::LogoutLocalOnly]
                } else {
                    self.state = ShareState::NotShared;
                    self.record = None;
                    self.record_corrupt = false;
                    self.pending_rotation = None;
                    vec![
                        ShareAction::ClearShareRecord,
                        ShareAction::LogoutLocalOnly,
                        ShareAction::SkipServerDelete,
                    ]
                }
            }
            ShareEvent::SystemRemoveDevice => {
                if self.state == ShareState::NotShared && !self.record_corrupt {
                    vec![]
                } else {
                    vec![ShareAction::SkipServerDelete]
                }
            }
            ShareEvent::LeaveRequested {
                expected_device_id,
                remove_device_from_account,
            } => self.handle_leave(expected_device_id, remove_device_from_account),
            ShareEvent::StartupOrResume { factors, local } => {
                self.handle_startup(factors, local, vault)
            }
            ShareEvent::ValidateAgainstServer {
                local_pubkey,
                server,
            } => self.handle_validate(local_pubkey, server, vault),
            ShareEvent::RotateRequested {
                new_key,
                now_unix_secs,
                timed,
            } => self.handle_rotate_request(new_key, now_unix_secs, timed, vault),
            ShareEvent::RotationApiSucceeded => self.handle_rotation_succeeded(vault),
            ShareEvent::RotationApiFailed { device_not_found } => {
                self.handle_rotation_failed(device_not_found, vault)
            }
            ShareEvent::TakeoverConfirmed {
                expected_device_id,
                factors,
                new_key,
                now_unix_secs,
                server,
            } => self.handle_takeover(
                expected_device_id,
                factors,
                new_key,
                now_unix_secs,
                server,
                vault,
            ),
        }
    }

    fn handle_leave(
        &mut self,
        expected_device_id: String,
        remove_device_from_account: bool,
    ) -> Vec<ShareAction> {
        if self.state == ShareState::NotShared && !self.record_corrupt {
            return vec![ShareAction::LogoutLocalOnly];
        }
        if self.record_corrupt && self.record.is_none() {
            self.state = ShareState::NotShared;
            self.record_corrupt = false;
            self.pending_rotation = None;
            return vec![
                ShareAction::ClearShareRecord,
                ShareAction::LogoutLocalOnly,
                ShareAction::SkipServerDelete,
            ];
        }
        let Some(rec) = self.record.as_ref() else {
            return vec![ShareAction::LogoutLocalOnly];
        };
        if rec.device_id != expected_device_id {
            return vec![ShareAction::RefuseLeave {
                reason: "expected_device_id does not match shared device",
            }];
        }
        let device_id = rec.device_id.clone();
        self.state = ShareState::NotShared;
        self.record = None;
        self.record_corrupt = false;
        self.pending_rotation = None;
        let mut actions = vec![ShareAction::ClearShareRecord, ShareAction::LogoutLocalOnly];
        if remove_device_from_account {
            actions.push(ShareAction::DeleteDeviceOnServer { device_id });
        } else {
            actions.push(ShareAction::SkipServerDelete);
        }
        actions
    }

    fn handle_startup(
        &mut self,
        factors: Vec<HardwareFactor>,
        local: Option<LocalDeviceView>,
        vault: &dyn VaultStore,
    ) -> Vec<ShareAction> {
        if self.record_corrupt {
            return self.block(BlockReason::Corrupt, ShareState::Corrupt);
        }
        let Some(rec) = self.record.as_mut() else {
            self.state = ShareState::NotShared;
            return vec![ShareAction::AllowConnect];
        };

        if verify_factors(&rec.k_share, &rec.enrolled_factors, &factors).is_err() {
            return self.block(BlockReason::WrongMachine, ShareState::WrongMachine);
        }

        let has_local = local
            .as_ref()
            .is_some_and(|l| l.device_id == rec.device_id && l.pubkey.is_some());

        if rec.vault_locator.is_none() || rec.mode == ShareMode::StockCompanion {
            if has_local {
                self.state = ShareState::NoVault;
                return vec![ShareAction::AllowConnect];
            }
            return self.block(BlockReason::MissingLocalDevice, ShareState::Corrupt);
        }

        match vault.read_latest(
            rec.share_id,
            &rec.device_id,
            &rec.k_share,
            None,
            rec.highest_generation,
        ) {
            Ok((_seq, vrec)) => {
                if vrec.state == VaultDeviceState::Revoked {
                    self.state = ShareState::Revoked;
                    return vec![
                        ShareAction::MarkLocalRevoked,
                        ShareAction::Block {
                            reason: BlockReason::Revoked,
                            guidance: BlockReason::Revoked.guidance(),
                        },
                    ];
                }
                rec.highest_generation = rec.highest_generation.max(vrec.generation);
                let needs_adopt = vrec.pending.is_none()
                    && local.as_ref().is_none_or(|l| {
                        l.device_id != rec.device_id
                            || l.pubkey != Some(vrec.current.public_key)
                            || vrec.generation > l.generation
                    });
                self.state = ShareState::Healthy;
                if needs_adopt {
                    vec![
                        ShareAction::AdoptKey {
                            record: vrec.current,
                            generation: vrec.generation,
                        },
                        ShareAction::AllowConnect,
                    ]
                } else {
                    vec![ShareAction::AllowConnect]
                }
            }
            Err(
                DeviceShareError::VaultCorrupt
                | DeviceShareError::VaultRollbackDetected
                | DeviceShareError::VaultIdentityMismatch
                | DeviceShareError::SizeLimitExceeded
                | DeviceShareError::UnsafeVaultPath,
            ) => self.block(BlockReason::Corrupt, ShareState::Corrupt),
            Err(DeviceShareError::VaultNotFound | DeviceShareError::VaultIo(_)) => {
                if has_local {
                    self.state = ShareState::VaultUnavailable;
                    vec![ShareAction::AllowConnect]
                } else {
                    self.block(BlockReason::MissingLocalDevice, ShareState::Corrupt)
                }
            }
            Err(_) => self.block(BlockReason::Corrupt, ShareState::Corrupt),
        }
    }

    fn handle_validate(
        &mut self,
        local_pubkey: Option<PublicKey32>,
        server: ServerDeviceView,
        vault: &mut dyn VaultStore,
    ) -> Vec<ShareAction> {
        if self.record_corrupt {
            return self.block(BlockReason::Corrupt, ShareState::Corrupt);
        }
        let Some(rec) = self.record.as_mut() else {
            return vec![];
        };
        if self.state.is_blocked() {
            let reason = match self.state {
                ShareState::WrongMachine => BlockReason::WrongMachine,
                ShareState::Revoked => BlockReason::Revoked,
                ShareState::Stale => BlockReason::Stale {
                    stock_companion: rec.mode == ShareMode::StockCompanion,
                },
                _ => BlockReason::Corrupt,
            };
            return vec![ShareAction::Block {
                reason,
                guidance: reason.guidance(),
            }];
        }

        match server {
            ServerDeviceView::Unreachable => vec![],
            ServerDeviceView::NotFound => {
                if rec.mode == ShareMode::DropInPair
                    && rec.vault_locator.is_some()
                    && let Ok((_seq, mut vrec)) = vault.read_latest(
                        rec.share_id,
                        &rec.device_id,
                        &rec.k_share,
                        None,
                        rec.highest_generation,
                    )
                {
                    vrec.state = VaultDeviceState::Revoked;
                    vrec.pending = None;
                    vrec.writer = rec.writer_id;
                    let _ = vault.write_next(rec.share_id, &rec.k_share, None, &vrec);
                }
                self.state = ShareState::Revoked;
                vec![
                    ShareAction::MarkLocalRevoked,
                    ShareAction::Block {
                        reason: BlockReason::Revoked,
                        guidance: BlockReason::Revoked.guidance(),
                    },
                ]
            }
            ServerDeviceView::Found { pubkey: s } => {
                if rec.mode == ShareMode::StockCompanion || rec.vault_locator.is_none() {
                    if local_pubkey == Some(s) {
                        self.state = ShareState::NoVault;
                        vec![ShareAction::AllowConnect]
                    } else {
                        let reason = BlockReason::Stale {
                            stock_companion: rec.mode == ShareMode::StockCompanion,
                        };
                        self.block(reason, ShareState::Stale)
                    }
                } else {
                    match vault.read_latest(
                        rec.share_id,
                        &rec.device_id,
                        &rec.k_share,
                        None,
                        rec.highest_generation,
                    ) {
                        Ok((_seq, mut vrec)) => {
                            if vrec.state == VaultDeviceState::Revoked {
                                self.state = ShareState::Revoked;
                                return vec![
                                    ShareAction::MarkLocalRevoked,
                                    ShareAction::Block {
                                        reason: BlockReason::Revoked,
                                        guidance: BlockReason::Revoked.guidance(),
                                    },
                                ];
                            }
                            if let Some(pend) = vrec.pending.take() {
                                if s == pend.public_key {
                                    let next_gen = vrec.generation.saturating_add(1);
                                    let adopted = TunnelKeyRecord {
                                        private_key: pend.private_key,
                                        public_key: pend.public_key,
                                        addresses: vrec.current.addresses.clone(),
                                        created_at: pend.started_at,
                                    };
                                    vrec.current = adopted.clone();
                                    vrec.generation = next_gen;
                                    vrec.writer = rec.writer_id;
                                    rec.highest_generation = rec.highest_generation.max(next_gen);
                                    let write_ok = vault
                                        .write_next(rec.share_id, &rec.k_share, None, &vrec)
                                        .is_ok();
                                    self.state = if write_ok {
                                        ShareState::Healthy
                                    } else {
                                        ShareState::VaultUnavailable
                                    };
                                    return vec![
                                        ShareAction::AdoptKey {
                                            record: adopted,
                                            generation: next_gen,
                                        },
                                        ShareAction::AllowConnect,
                                    ];
                                } else if s == vrec.current.public_key {
                                    vrec.writer = rec.writer_id;
                                    let _ =
                                        vault.write_next(rec.share_id, &rec.k_share, None, &vrec);
                                    self.state = ShareState::Healthy;
                                    let mut actions = Vec::new();
                                    if local_pubkey != Some(vrec.current.public_key) {
                                        actions.push(ShareAction::AdoptKey {
                                            record: vrec.current,
                                            generation: vrec.generation,
                                        });
                                    }
                                    actions.push(ShareAction::AllowConnect);
                                    return actions;
                                } else {
                                    return self.block(
                                        BlockReason::Stale {
                                            stock_companion: false,
                                        },
                                        ShareState::Stale,
                                    );
                                }
                            }

                            if s == vrec.current.public_key {
                                rec.highest_generation =
                                    rec.highest_generation.max(vrec.generation);
                                self.state = ShareState::Healthy;
                                let mut actions = Vec::new();
                                if local_pubkey != Some(vrec.current.public_key) {
                                    actions.push(ShareAction::AdoptKey {
                                        record: vrec.current,
                                        generation: vrec.generation,
                                    });
                                }
                                actions.push(ShareAction::AllowConnect);
                                actions
                            } else {
                                self.block(
                                    BlockReason::Stale {
                                        stock_companion: false,
                                    },
                                    ShareState::Stale,
                                )
                            }
                        }
                        Err(
                            DeviceShareError::VaultCorrupt
                            | DeviceShareError::VaultRollbackDetected
                            | DeviceShareError::VaultIdentityMismatch
                            | DeviceShareError::SizeLimitExceeded
                            | DeviceShareError::UnsafeVaultPath,
                        ) => self.block(BlockReason::Corrupt, ShareState::Corrupt),
                        Err(DeviceShareError::VaultNotFound | DeviceShareError::VaultIo(_)) => {
                            if local_pubkey == Some(s) {
                                self.state = ShareState::VaultUnavailable;
                                vec![ShareAction::AllowConnect]
                            } else {
                                self.block(
                                    BlockReason::Stale {
                                        stock_companion: false,
                                    },
                                    ShareState::Stale,
                                )
                            }
                        }
                        Err(_) => self.block(BlockReason::Corrupt, ShareState::Corrupt),
                    }
                }
            }
        }
    }

    fn handle_rotate_request(
        &mut self,
        new_key: TunnelKeyRecord,
        now_unix_secs: i64,
        timed: bool,
        vault: &mut dyn VaultStore,
    ) -> Vec<ShareAction> {
        // No record because it is unreadable is not the same as not shared.
        if self.record_corrupt {
            return vec![ShareAction::RefuseRotation {
                reason: "share record is corrupt",
            }];
        }
        let Some(rec) = self.record.as_mut() else {
            return vec![];
        };
        if self.state.is_blocked() {
            return vec![ShareAction::RefuseRotation {
                reason: "device share is in a blocked state",
            }];
        }
        if timed && !self.state.allows_timed_rotation(rec.mode) {
            return vec![ShareAction::RefuseRotation {
                reason: "timed rotation is disabled without a writable drop-in vault",
            }];
        }
        if rec.mode == ShareMode::StockCompanion || rec.vault_locator.is_none() {
            return vec![ShareAction::RefuseRotation {
                reason: "rotation requires a writable vault",
            }];
        }

        let (_seq, mut vrec) = match vault.read_latest(
            rec.share_id,
            &rec.device_id,
            &rec.k_share,
            None,
            rec.highest_generation,
        ) {
            Ok(v) => v,
            Err(_) => {
                self.state = ShareState::VaultUnavailable;
                return vec![ShareAction::RefuseRotation {
                    reason: "vault unreadable before write-ahead rotation",
                }];
            }
        };

        if vrec.state == VaultDeviceState::Revoked {
            self.state = ShareState::Revoked;
            return vec![
                ShareAction::MarkLocalRevoked,
                ShareAction::Block {
                    reason: BlockReason::Revoked,
                    guidance: BlockReason::Revoked.guidance(),
                },
            ];
        }

        if vrec.generation > rec.highest_generation {
            rec.highest_generation = vrec.generation;
            return vec![ShareAction::AdoptKey {
                record: vrec.current,
                generation: vrec.generation,
            }];
        }

        if vrec.pending.is_some() {
            return vec![ShareAction::RefuseRotation {
                reason: "an unresolved rotation must be reconciled before another rotation",
            }];
        }

        vrec.pending = Some(PendingKey {
            private_key: new_key.private_key.clone(),
            public_key: new_key.public_key,
            started_at: now_unix_secs,
        });
        vrec.writer = rec.writer_id;

        if vault
            .write_next(rec.share_id, &rec.k_share, None, &vrec)
            .is_err()
        {
            return vec![ShareAction::RefuseRotation {
                reason: "failed to persist write-ahead pending key to vault",
            }];
        }

        let next_gen = vrec.generation.saturating_add(1);
        let pubkey = new_key.public_key;
        let device_id = rec.device_id.clone();
        self.pending_rotation = Some((new_key, next_gen));

        vec![ShareAction::ExecuteServerRotation {
            device_id,
            public_key: pubkey,
        }]
    }

    fn handle_rotation_succeeded(&mut self, vault: &mut dyn VaultStore) -> Vec<ShareAction> {
        let Some((new_key, next_gen)) = self.pending_rotation.take() else {
            return vec![];
        };
        let Some(rec) = self.record.as_mut() else {
            return vec![];
        };

        if rec.mode == ShareMode::DropInPair && rec.vault_locator.is_some() {
            let vrec = VaultRecord {
                state: VaultDeviceState::Active,
                generation: next_gen,
                current: new_key.clone(),
                pending: None,
                device_id: rec.device_id.clone(),
                writer: rec.writer_id,
            };
            if vault
                .write_next(rec.share_id, &rec.k_share, None, &vrec)
                .is_ok()
            {
                self.state = ShareState::Healthy;
            } else {
                self.state = ShareState::VaultUnavailable;
            }
        } else {
            self.state = ShareState::NoVault;
        }
        rec.highest_generation = rec.highest_generation.max(next_gen);

        vec![
            ShareAction::AdoptKey {
                record: new_key,
                generation: next_gen,
            },
            ShareAction::AllowConnect,
        ]
    }

    fn handle_rotation_failed(
        &mut self,
        device_not_found: bool,
        vault: &mut dyn VaultStore,
    ) -> Vec<ShareAction> {
        self.pending_rotation = None;
        let Some(rec) = self.record.as_ref() else {
            return vec![];
        };
        if device_not_found {
            if rec.mode == ShareMode::DropInPair
                && rec.vault_locator.is_some()
                && let Ok((_, mut vrec)) = vault.read_latest(
                    rec.share_id,
                    &rec.device_id,
                    &rec.k_share,
                    None,
                    rec.highest_generation,
                )
            {
                vrec.state = VaultDeviceState::Revoked;
                vrec.pending = None;
                vrec.writer = rec.writer_id;
                let _ = vault.write_next(rec.share_id, &rec.k_share, None, &vrec);
            }
            self.state = ShareState::Revoked;
            return vec![
                ShareAction::MarkLocalRevoked,
                ShareAction::Block {
                    reason: BlockReason::Revoked,
                    guidance: BlockReason::Revoked.guidance(),
                },
            ];
        }
        vec![]
    }

    fn handle_takeover(
        &mut self,
        expected_device_id: String,
        factors: Vec<HardwareFactor>,
        new_key: TunnelKeyRecord,
        now_unix_secs: i64,
        server: ServerDeviceView,
        vault: &mut dyn VaultStore,
    ) -> Vec<ShareAction> {
        if self.record_corrupt {
            return vec![ShareAction::RefuseRotation {
                reason: "share record is corrupt",
            }];
        }
        let Some(rec) = self.record.as_ref() else {
            return vec![ShareAction::RefuseRotation {
                reason: "not in a shared state",
            }];
        };
        if rec.device_id != expected_device_id {
            return vec![ShareAction::RefuseRotation {
                reason: "expected_device_id does not match shared device",
            }];
        }
        if matches!(self.state, ShareState::WrongMachine | ShareState::Revoked) {
            return vec![ShareAction::RefuseRotation {
                reason: "cannot takeover in WrongMachine or Revoked state",
            }];
        }
        if verify_factors(&rec.k_share, &rec.enrolled_factors, &factors).is_err() {
            return self.block(BlockReason::WrongMachine, ShareState::WrongMachine);
        }

        match server {
            ServerDeviceView::NotFound => {
                self.state = ShareState::Revoked;
                vec![
                    ShareAction::MarkLocalRevoked,
                    ShareAction::Block {
                        reason: BlockReason::Revoked,
                        guidance: BlockReason::Revoked.guidance(),
                    },
                ]
            }
            ServerDeviceView::Unreachable => vec![ShareAction::RefuseRotation {
                reason: "Mullvad API unreachable during takeover",
            }],
            ServerDeviceView::Found { .. } => {
                let mut next_gen = rec.highest_generation.saturating_add(1);
                if rec.mode == ShareMode::DropInPair && rec.vault_locator.is_some() {
                    let (_, mut vrec) = match vault.read_latest(
                        rec.share_id,
                        &rec.device_id,
                        &rec.k_share,
                        None,
                        rec.highest_generation,
                    ) {
                        Ok(v) => v,
                        Err(_) => {
                            self.state = ShareState::VaultUnavailable;
                            return vec![ShareAction::RefuseRotation {
                                reason: "vault unreadable before takeover rotation",
                            }];
                        }
                    };
                    if vrec.state == VaultDeviceState::Revoked {
                        self.state = ShareState::Revoked;
                        return vec![
                            ShareAction::MarkLocalRevoked,
                            ShareAction::Block {
                                reason: BlockReason::Revoked,
                                guidance: BlockReason::Revoked.guidance(),
                            },
                        ];
                    }
                    next_gen = vrec
                        .generation
                        .max(rec.highest_generation)
                        .saturating_add(1);
                    vrec.pending = Some(PendingKey {
                        private_key: new_key.private_key.clone(),
                        public_key: new_key.public_key,
                        started_at: now_unix_secs,
                    });
                    vrec.writer = rec.writer_id;
                    if vault
                        .write_next(rec.share_id, &rec.k_share, None, &vrec)
                        .is_err()
                    {
                        self.state = ShareState::VaultUnavailable;
                        return vec![ShareAction::RefuseRotation {
                            reason: "failed to persist write-ahead pending key before takeover",
                        }];
                    }
                }
                let pubkey = new_key.public_key;
                let device_id = rec.device_id.clone();
                self.pending_rotation = Some((new_key, next_gen));
                vec![ShareAction::ExecuteServerRotation {
                    device_id,
                    public_key: pubkey,
                }]
            }
        }
    }

    fn block(&mut self, reason: BlockReason, state: ShareState) -> Vec<ShareAction> {
        self.state = state;
        vec![ShareAction::Block {
            reason,
            guidance: reason.guidance(),
        }]
    }
}
