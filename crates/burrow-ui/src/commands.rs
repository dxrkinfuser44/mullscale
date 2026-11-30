//! Command layer: every RPC-backed UI action is a [`UiCommand`] and passes
//! through [`CommandGate::prepare`] before it reaches the IPC worker.
//!
//! The gate is the single place that enforces the security-clarity rules of
//! `docs/design/ui/screens.md` §2.3 / §5.3 and the fail-closed contract gaps of
//! `docs/design/ui/deviations.md` §C:
//!
//! * Weakening actions (Mode B, lockdown off, default mode B, auto-apply with
//!   weaker profiles) are converted into a [`ConfirmWeakerDialog`]; they are
//!   never one click.
//! * Actions the service cannot yet represent or apply safely (entering
//!   Mode D, Mode D as a default or profile mode, `SetExitNode` outside D,
//!   Mode C direct underlay) are refused with a stated reason. They are never
//!   emulated by chaining existing RPCs.
//! * While the service is offline or the state stream is stale, every
//!   mutating command is refused (fail-closed rendering rule 5).
//!
//! Pure code: no GPU, no I/O.

use burrow_core::mode::RoutingMode;
use burrow_proto::convert::optional_routing_mode_from_proto;
use burrow_proto::v1;

use crate::text::escape_untrusted_text;

/// Reason shown wherever entering Mode D is offered (`deviations.md` §C4).
pub const REASON_D_ENTRY: &str = "Needs a service update to switch to Mode D safely.";
/// Reason shown on the Mode D card in Settings → default mode (§C4).
pub const REASON_D_DEFAULT: &str =
    "A default of Mode D needs a saved exit node, and Burrow cannot store one yet.";
/// Reason shown on the Mode D card in the profile form (§C4).
pub const REASON_D_PROFILE: &str =
    "Profiles cannot save an exit node yet. Use Mode D from Home or Tailnet instead.";
/// Reason shown on the Mode D card during onboarding (§C4).
pub const REASON_D_ONBOARDING: &str =
    "Mode D needs a tailnet exit node. You can choose one after signing in to the mesh.";
/// Reason shown on Mode C's direct-underlay option (`deviations.md` §C1).
pub const REASON_C_DIRECT: &str = "Not supported by this service version";
/// Reason shown on every mutating control while status is unknown.
pub const REASON_OFFLINE: &str = "Status unknown: burrow-service is offline or not reporting. Controls stay disabled until live status returns.";
/// Reason shown when `SetExitNode` would change internet egress outside Mode D.
pub const REASON_EXIT_NODE_OUTSIDE_D: &str =
    "A tailnet exit node is only used in Mode D. Burrow never sets one outside Mode D.";
/// Reason shown when clearing the exit node while in Mode D.
pub const REASON_NO_CLEAR_IN_D: &str =
    "Mode D always uses an exit node. Leaving Mode D is a mode change.";

/// Every mutating or RPC-backed UI command.
///
/// `Debug` is written by hand so device ids never reach logs or panics.
#[derive(Clone, PartialEq)]
pub enum UiCommand {
    RefreshAll,
    StartConnection {
        mode: Option<RoutingMode>,
        confirm_weaker: bool,
    },
    StopConnection,
    Reconnect,
    SetRoutingMode {
        mode: RoutingMode,
        confirm_weaker: bool,
    },
    SetLocation {
        location: v1::RelayLocation,
    },
    TailnetUp {
        accept_routes: bool,
        shields_up: bool,
    },
    TailnetDown,
    SetExitNode {
        peer_id: String,
        allow_lan_access: bool,
    },
    UpdateSettings {
        settings: v1::Settings,
        update_mask: Vec<String>,
        confirm_weaker: bool,
    },
    CreateNetworkProfile {
        profile: v1::NetworkProfile,
    },
    UpdateNetworkProfile {
        profile: v1::NetworkProfile,
    },
    DeleteNetworkProfile {
        id: String,
    },
    /// Dry-run the full candidate set with `ValidateSplitTunnelRules`, and
    /// create/update only when no error finding exists.
    SaveSplitTunnelRule {
        /// `Some(id)` = replace that rule (`UpdateSplitTunnelRule`).
        replace_rule_id: Option<String>,
        rule: v1::SplitTunnelRule,
        /// Existing rules, minus the one being replaced, for the dry-run.
        existing: Vec<v1::SplitTunnelRule>,
    },
    DeleteSplitTunnelRule {
        rule_id: String,
    },
    InspectPath {
        destination_ip: String,
        executable: Option<v1::ExecutableSelector>,
    },
    RunLeakCheck,
    ExportDiagnostics {
        include_ip_addresses: bool,
        include_ssids: bool,
        include_hostnames: bool,
    },
    /// Re-read `GetDeviceShareStatus`.
    RefreshDeviceShare,
    /// `AdoptDevice` with `from_installed_app` (the UI never handles account
    /// numbers or device ids typed by the user; manual adopt is CLI-only).
    /// `acknowledged` is set only by the confirm dialog.
    AdoptInstalledDevice {
        acknowledged: bool,
    },
    /// `TakeoverDeviceShare`; `device_name` is for the confirm dialog only.
    /// `expected_device_id` is passed through from the status, never shown.
    TakeoverDeviceShare {
        expected_device_id: String,
        device_name: String,
        acknowledged: bool,
    },
    /// `LeaveDeviceShare` (keeps the device on the account).
    LeaveDeviceShare {
        expected_device_id: String,
        device_name: String,
        acknowledged: bool,
    },
}

/// Placeholder printed instead of a device id.
const REDACTED: &str = "<redacted>";

impl std::fmt::Debug for UiCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RefreshAll => f.write_str("RefreshAll"),
            Self::StartConnection {
                mode,
                confirm_weaker,
            } => f
                .debug_struct("StartConnection")
                .field("mode", mode)
                .field("confirm_weaker", confirm_weaker)
                .finish(),
            Self::StopConnection => f.write_str("StopConnection"),
            Self::Reconnect => f.write_str("Reconnect"),
            Self::SetRoutingMode {
                mode,
                confirm_weaker,
            } => f
                .debug_struct("SetRoutingMode")
                .field("mode", mode)
                .field("confirm_weaker", confirm_weaker)
                .finish(),
            Self::SetLocation { location } => f
                .debug_struct("SetLocation")
                .field("location", location)
                .finish(),
            Self::TailnetUp {
                accept_routes,
                shields_up,
            } => f
                .debug_struct("TailnetUp")
                .field("accept_routes", accept_routes)
                .field("shields_up", shields_up)
                .finish(),
            Self::TailnetDown => f.write_str("TailnetDown"),
            Self::SetExitNode {
                peer_id,
                allow_lan_access,
            } => f
                .debug_struct("SetExitNode")
                .field("peer_id", peer_id)
                .field("allow_lan_access", allow_lan_access)
                .finish(),
            Self::UpdateSettings {
                settings,
                update_mask,
                confirm_weaker,
            } => f
                .debug_struct("UpdateSettings")
                .field("settings", settings)
                .field("update_mask", update_mask)
                .field("confirm_weaker", confirm_weaker)
                .finish(),
            Self::CreateNetworkProfile { profile } => f
                .debug_struct("CreateNetworkProfile")
                .field("profile", profile)
                .finish(),
            Self::UpdateNetworkProfile { profile } => f
                .debug_struct("UpdateNetworkProfile")
                .field("profile", profile)
                .finish(),
            Self::DeleteNetworkProfile { id } => f
                .debug_struct("DeleteNetworkProfile")
                .field("id", id)
                .finish(),
            Self::SaveSplitTunnelRule {
                replace_rule_id,
                rule,
                existing,
            } => f
                .debug_struct("SaveSplitTunnelRule")
                .field("replace_rule_id", replace_rule_id)
                .field("rule", rule)
                .field("existing", existing)
                .finish(),
            Self::DeleteSplitTunnelRule { rule_id } => f
                .debug_struct("DeleteSplitTunnelRule")
                .field("rule_id", rule_id)
                .finish(),
            Self::InspectPath {
                destination_ip,
                executable,
            } => f
                .debug_struct("InspectPath")
                .field("destination_ip", destination_ip)
                .field("executable", executable)
                .finish(),
            Self::RunLeakCheck => f.write_str("RunLeakCheck"),
            Self::ExportDiagnostics {
                include_ip_addresses,
                include_ssids,
                include_hostnames,
            } => f
                .debug_struct("ExportDiagnostics")
                .field("include_ip_addresses", include_ip_addresses)
                .field("include_ssids", include_ssids)
                .field("include_hostnames", include_hostnames)
                .finish(),
            Self::RefreshDeviceShare => f.write_str("RefreshDeviceShare"),
            Self::AdoptInstalledDevice { acknowledged } => f
                .debug_struct("AdoptInstalledDevice")
                .field("acknowledged", acknowledged)
                .finish(),
            Self::TakeoverDeviceShare {
                expected_device_id: _,
                device_name,
                acknowledged,
            } => f
                .debug_struct("TakeoverDeviceShare")
                .field("expected_device_id", &format_args!("{REDACTED}"))
                .field("device_name", device_name)
                .field("acknowledged", acknowledged)
                .finish(),
            Self::LeaveDeviceShare {
                expected_device_id: _,
                device_name,
                acknowledged,
            } => f
                .debug_struct("LeaveDeviceShare")
                .field("expected_device_id", &format_args!("{REDACTED}"))
                .field("device_name", device_name)
                .field("acknowledged", acknowledged)
                .finish(),
        }
    }
}

impl UiCommand {
    /// Whether the command changes service state (and therefore must be
    /// refused while status is unknown).
    pub const fn is_mutating(&self) -> bool {
        !matches!(
            self,
            UiCommand::RefreshAll
                | UiCommand::InspectPath { .. }
                | UiCommand::RunLeakCheck
                | UiCommand::ExportDiagnostics { .. }
                | UiCommand::RefreshDeviceShare
        )
    }

    /// Short human label used in error messages.
    pub const fn label(&self) -> &'static str {
        match self {
            UiCommand::RefreshAll => "Refresh",
            UiCommand::StartConnection { .. } => "Connect",
            UiCommand::StopConnection => "Disconnect",
            UiCommand::Reconnect => "Reconnect",
            UiCommand::SetRoutingMode { .. } => "Change mode",
            UiCommand::SetLocation { .. } => "Change location",
            UiCommand::TailnetUp { .. } => "Tailnet up",
            UiCommand::TailnetDown => "Tailnet down",
            UiCommand::SetExitNode { .. } => "Set exit node",
            UiCommand::UpdateSettings { .. } => "Save settings",
            UiCommand::CreateNetworkProfile { .. } => "Save profile",
            UiCommand::UpdateNetworkProfile { .. } => "Save profile",
            UiCommand::DeleteNetworkProfile { .. } => "Delete profile",
            UiCommand::SaveSplitTunnelRule { .. } => "Save rule",
            UiCommand::DeleteSplitTunnelRule { .. } => "Delete rule",
            UiCommand::InspectPath { .. } => "Inspect path",
            UiCommand::RunLeakCheck => "Leak check",
            UiCommand::ExportDiagnostics { .. } => "Export diagnostics",
            UiCommand::RefreshDeviceShare => "Refresh shared device",
            UiCommand::AdoptInstalledDevice { .. } => "Use installed app's device",
            UiCommand::TakeoverDeviceShare { .. } => "Take over shared device",
            UiCommand::LeaveDeviceShare { .. } => "Leave shared device",
        }
    }
}

/// `ConfirmWeakerDialog` variants (`screens.md` §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmVariant {
    /// Switch to / connect in Mode B.
    ModeB,
    /// Default mode → B.
    DefaultMode,
    /// Lockdown off.
    LockdownOff,
    /// Global or per-profile auto-apply on while weaker profiles exist
    /// (client-side gate only).
    EnableAutoApply,
    /// Adopt the installed Mullvad app's device as a lease.
    AdoptDevice,
    /// Take over a stale shared device.
    TakeoverDevice,
    /// Leave the shared device.
    LeaveDevice,
}

/// Modal confirmation required before any weakening command is sent.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmWeakerDialog {
    pub variant: ConfirmVariant,
    pub title: String,
    pub body: String,
    pub checkbox_label: String,
    /// Never pre-checked; `Confirm` stays disabled until it is.
    pub acknowledged: bool,
    /// Command dispatched on confirm (already carries `confirm_weaker` where
    /// the wire contract needs it).
    pub pending_command: UiCommand,
}

const HEADER: &str = "CONFIRM WEAKER PROTECTION";

const MODE_B_CONSEQUENCE: &str = "The mesh daemon's own traffic will bypass the VPN tunnel and your ISP-facing IP address will be visible to tailnet peers, DERP relays and the mesh control plane. Other traffic stays in the VPN tunnel and is blocked if the tunnel drops.";
const MODE_B_CHECKBOX: &str =
    "I understand that Mode B exposes my ISP-facing IP address to the tailnet.";
const LOCKDOWN_OFF_BODY: &str = "With lockdown off, traffic is not blocked while Burrow is disconnected. Every mode (A–D) still blocks traffic whenever the tunnel is not verified. No mode needs lockdown off.";
const LOCKDOWN_OFF_CHECKBOX: &str =
    "I understand traffic is not blocked while Burrow is disconnected.";

impl ConfirmWeakerDialog {
    fn mode_b(pending: UiCommand) -> Self {
        Self {
            variant: ConfirmVariant::ModeB,
            title: HEADER.to_string(),
            body: format!("Switch to Mode B (Split mesh)? {MODE_B_CONSEQUENCE}"),
            checkbox_label: MODE_B_CHECKBOX.to_string(),
            acknowledged: false,
            pending_command: pending,
        }
    }

    fn default_mode(pending: UiCommand) -> Self {
        Self {
            variant: ConfirmVariant::DefaultMode,
            title: HEADER.to_string(),
            body: format!(
                "Make Mode B (Split mesh) the default for new connections? {MODE_B_CONSEQUENCE}"
            ),
            checkbox_label: MODE_B_CHECKBOX.to_string(),
            acknowledged: false,
            pending_command: pending,
        }
    }

    fn lockdown_off(pending: UiCommand) -> Self {
        Self {
            variant: ConfirmVariant::LockdownOff,
            title: HEADER.to_string(),
            body: LOCKDOWN_OFF_BODY.to_string(),
            checkbox_label: LOCKDOWN_OFF_CHECKBOX.to_string(),
            acknowledged: false,
            pending_command: pending,
        }
    }

    fn enable_auto_apply(weaker_profiles: &[String], pending: UiCommand) -> Self {
        let names = weaker_profiles
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            variant: ConfirmVariant::EnableAutoApply,
            title: HEADER.to_string(),
            body: format!(
                "These saved profiles select Mode B: {names}. With auto-apply on, anyone broadcasting their network names can switch this device to Mode B, where the mesh connects outside the VPN tunnel and your ISP-facing IP address is visible to the tailnet. SSIDs are not a security boundary."
            ),
            checkbox_label:
                "I understand that anyone broadcasting these network names can switch this device to Mode B."
                    .to_string(),
            acknowledged: false,
            pending_command: pending,
        }
    }
}

const DEVICE_HEADER: &str = "CONFIRM SHARED DEVICE";

/// Policy notice shown before adopting the installed app's device.
pub const ADOPT_POLICY_NOTICE: &str = "Burrow will use the device that the installed Mullvad VPN app is signed in with, as a lease. Sharing one device between two apps is not approved by Mullvad. The installed app takes the device back automatically when it reconnects, and Burrow takes it again before its next connect. Your account number is read by the service from the installed app and is never shown here."; // ui-names-provider: device-share policy wording

impl ConfirmWeakerDialog {
    fn adopt_device() -> Self {
        Self {
            variant: ConfirmVariant::AdoptDevice,
            title: DEVICE_HEADER.to_string(),
            body: ADOPT_POLICY_NOTICE.to_string(),
            checkbox_label: "I understand sharing is not approved by Mullvad and the installed app will take the device back when it reconnects.".to_string(), // ui-names-provider: device-share policy wording
            acknowledged: false,
            pending_command: UiCommand::AdoptInstalledDevice { acknowledged: true },
        }
    }

    fn takeover_device(expected_device_id: String, device_name: String) -> Self {
        let name = escape_untrusted_text(&device_name);
        Self {
            variant: ConfirmVariant::TakeoverDevice,
            title: DEVICE_HEADER.to_string(),
            body: format!(
                "Take over the shared device \"{name}\"? The other system using it will lose the device until it takes it back."
            ),
            checkbox_label: format!("Take over \"{name}\"."),
            acknowledged: false,
            pending_command: UiCommand::TakeoverDeviceShare {
                expected_device_id,
                device_name,
                acknowledged: true,
            },
        }
    }

    fn leave_device(expected_device_id: String, device_name: String) -> Self {
        let name = escape_untrusted_text(&device_name);
        Self {
            variant: ConfirmVariant::LeaveDevice,
            title: DEVICE_HEADER.to_string(),
            body: format!(
                "Stop using the shared device \"{name}\" on this system? The device stays on your account; Burrow will need a device again before it can connect."
            ),
            checkbox_label: format!("Leave \"{name}\"."),
            acknowledged: false,
            pending_command: UiCommand::LeaveDeviceShare {
                expected_device_id,
                device_name,
                acknowledged: true,
            },
        }
    }
}

/// Context the gate needs; built from the view-model.
#[derive(Debug, Clone, Copy)]
pub struct GateContext<'a> {
    /// `false` while the service is offline or the state stream is stale.
    pub mutations_enabled: bool,
    /// Current `State.target_mode` (None = unknown/unspecified).
    pub target_mode: Option<RoutingMode>,
    /// Saved profiles as last listed by the service.
    pub profiles: &'a [v1::NetworkProfile],
}

/// Why a command was not sent.
#[derive(Debug, Clone, PartialEq)]
pub enum GateRejection {
    /// Show this dialog; send its pending command only after the user
    /// checks the acknowledgement and confirms.
    NeedsConfirmation(Box<ConfirmWeakerDialog>),
    /// Refused outright; the string is shown to the user.
    Unavailable(String),
}

/// Single security gate for all UI commands.
#[derive(Debug, Clone, Copy, Default)]
pub struct CommandGate;

fn profile_mode(p: &v1::NetworkProfile) -> Option<RoutingMode> {
    optional_routing_mode_from_proto(p.mode).ok().flatten()
}

fn is_weaker_profile(p: &v1::NetworkProfile) -> bool {
    p.weaker_confirmed || profile_mode(p).is_some_and(RoutingMode::is_weaker_than_default)
}

/// Names (visible-escaped) of saved profiles that select a weaker mode.
pub fn weaker_profile_names(profiles: &[v1::NetworkProfile]) -> Vec<String> {
    profiles
        .iter()
        .filter(|p| is_weaker_profile(p))
        .map(|p| escape_untrusted_text(&p.name))
        .collect()
}

impl CommandGate {
    /// Gate a command the user just triggered. Weakening commands come back
    /// as [`GateRejection::NeedsConfirmation`].
    pub fn prepare(cmd: UiCommand, ctx: &GateContext<'_>) -> Result<UiCommand, GateRejection> {
        Self::check(cmd, ctx, false)
    }

    /// Gate the pending command of a dialog the user has acknowledged and
    /// confirmed. Hard refusals (unavailable modes, offline) still apply.
    pub fn prepare_confirmed(
        dialog: &ConfirmWeakerDialog,
        ctx: &GateContext<'_>,
    ) -> Result<UiCommand, GateRejection> {
        if !dialog.acknowledged {
            return Err(GateRejection::Unavailable(
                "Check the acknowledgement before confirming.".to_string(),
            ));
        }
        Self::check(dialog.pending_command.clone(), ctx, true)
    }

    fn check(
        cmd: UiCommand,
        ctx: &GateContext<'_>,
        acknowledged: bool,
    ) -> Result<UiCommand, GateRejection> {
        if cmd.is_mutating() && !ctx.mutations_enabled {
            return Err(GateRejection::Unavailable(REASON_OFFLINE.to_string()));
        }
        let unavailable = |s: &str| Err(GateRejection::Unavailable(s.to_string()));
        match cmd {
            UiCommand::SetRoutingMode {
                mode: RoutingMode::D,
                ..
            } => unavailable(REASON_D_ENTRY),
            UiCommand::SetRoutingMode {
                mode,
                confirm_weaker,
            } => {
                if mode.is_weaker_than_default() && !(confirm_weaker && acknowledged) {
                    let pending = UiCommand::SetRoutingMode {
                        mode,
                        confirm_weaker: true,
                    };
                    return Err(GateRejection::NeedsConfirmation(Box::new(
                        ConfirmWeakerDialog::mode_b(pending),
                    )));
                }
                // Never send confirm_weaker for A / C (shielded) / D.
                Ok(UiCommand::SetRoutingMode {
                    mode,
                    confirm_weaker: mode.is_weaker_than_default(),
                })
            }
            UiCommand::StartConnection {
                mode: Some(RoutingMode::D),
                ..
            } => unavailable(REASON_D_ENTRY),
            UiCommand::StartConnection {
                mode: Some(mode),
                confirm_weaker,
            } => {
                if mode.is_weaker_than_default() && !(confirm_weaker && acknowledged) {
                    let pending = UiCommand::StartConnection {
                        mode: Some(mode),
                        confirm_weaker: true,
                    };
                    return Err(GateRejection::NeedsConfirmation(Box::new(
                        ConfirmWeakerDialog::mode_b(pending),
                    )));
                }
                Ok(UiCommand::StartConnection {
                    mode: Some(mode),
                    confirm_weaker: mode.is_weaker_than_default(),
                })
            }
            // Connecting in the already-selected mode reuses the confirmation
            // given at selection (modes.md rule 1).
            UiCommand::StartConnection { mode: None, .. } => Ok(UiCommand::StartConnection {
                mode: None,
                confirm_weaker: false,
            }),
            UiCommand::SetExitNode {
                ref peer_id,
                allow_lan_access,
            } => {
                let in_d = ctx.target_mode == Some(RoutingMode::D);
                match (peer_id.trim().is_empty(), in_d) {
                    // Change the peer while already in D (screens.md §5.7).
                    (false, true) => Ok(cmd),
                    // Clear a mismatched exit node outside D (§2.2).
                    (true, false) => Ok(UiCommand::SetExitNode {
                        peer_id: String::new(),
                        allow_lan_access,
                    }),
                    (false, false) => unavailable(REASON_EXIT_NODE_OUTSIDE_D),
                    (true, true) => unavailable(REASON_NO_CLEAR_IN_D),
                }
            }
            UiCommand::UpdateSettings {
                settings,
                update_mask,
                confirm_weaker,
            } => Self::check_settings(settings, update_mask, confirm_weaker, ctx, acknowledged),
            UiCommand::CreateNetworkProfile { profile } => {
                let profile = Self::check_profile(profile, None)?;
                Ok(UiCommand::CreateNetworkProfile { profile })
            }
            UiCommand::UpdateNetworkProfile { profile } => {
                let stored = ctx.profiles.iter().find(|p| p.id == profile.id);
                let Some(stored) = stored else {
                    return unavailable("This profile no longer exists. Refresh and try again.");
                };
                let turning_on_auto_apply =
                    profile.auto_apply && !stored.auto_apply && is_weaker_profile(&profile);
                let profile = Self::check_profile(profile, Some(stored))?;
                if turning_on_auto_apply && !acknowledged {
                    let name = escape_untrusted_text(&profile.name);
                    return Err(GateRejection::NeedsConfirmation(Box::new(
                        ConfirmWeakerDialog::enable_auto_apply(
                            &[name],
                            UiCommand::UpdateNetworkProfile { profile },
                        ),
                    )));
                }
                Ok(UiCommand::UpdateNetworkProfile { profile })
            }
            UiCommand::SaveSplitTunnelRule { ref rule, .. } => {
                if v1::SplitTunnelAction::try_from(rule.action)
                    .is_ok_and(|a| a != v1::SplitTunnelAction::Unspecified)
                {
                    Ok(cmd)
                } else {
                    unavailable("Choose Exclude or Include first.")
                }
            }
            UiCommand::AdoptInstalledDevice { acknowledged: a } if !(a && acknowledged) => Err(
                GateRejection::NeedsConfirmation(Box::new(ConfirmWeakerDialog::adopt_device())),
            ),
            UiCommand::TakeoverDeviceShare {
                expected_device_id,
                device_name,
                acknowledged: a,
            } if !(a && acknowledged) => Err(GateRejection::NeedsConfirmation(Box::new(
                ConfirmWeakerDialog::takeover_device(expected_device_id, device_name),
            ))),
            UiCommand::LeaveDeviceShare {
                expected_device_id,
                device_name,
                acknowledged: a,
            } if !(a && acknowledged) => Err(GateRejection::NeedsConfirmation(Box::new(
                ConfirmWeakerDialog::leave_device(expected_device_id, device_name),
            ))),
            other => Ok(other),
        }
    }

    fn check_settings(
        settings: v1::Settings,
        update_mask: Vec<String>,
        confirm_weaker: bool,
        ctx: &GateContext<'_>,
        acknowledged: bool,
    ) -> Result<UiCommand, GateRejection> {
        let has = |f: &str| update_mask.iter().any(|m| m == f);
        let default_mode = if has("default_mode") {
            match optional_routing_mode_from_proto(settings.default_mode) {
                Ok(Some(m)) => Some(m),
                _ => {
                    return Err(GateRejection::Unavailable(
                        "Choose a default mode.".to_string(),
                    ));
                }
            }
        } else {
            None
        };
        if default_mode == Some(RoutingMode::D) {
            return Err(GateRejection::Unavailable(REASON_D_DEFAULT.to_string()));
        }
        let weakens_lockdown = has("lockdown_enabled") && !settings.lockdown_enabled;
        let weakens_default = default_mode.is_some_and(RoutingMode::is_weaker_than_default);
        let needs_wire_confirm = weakens_lockdown || weakens_default;
        let enables_auto_apply =
            has("auto_apply_network_profiles") && settings.auto_apply_network_profiles;
        let weaker_names = weaker_profile_names(ctx.profiles);

        if !acknowledged || (needs_wire_confirm && !confirm_weaker) {
            let pending = UiCommand::UpdateSettings {
                settings: settings.clone(),
                update_mask: update_mask.clone(),
                confirm_weaker: needs_wire_confirm,
            };
            if weakens_lockdown {
                return Err(GateRejection::NeedsConfirmation(Box::new(
                    ConfirmWeakerDialog::lockdown_off(pending),
                )));
            }
            if weakens_default {
                return Err(GateRejection::NeedsConfirmation(Box::new(
                    ConfirmWeakerDialog::default_mode(pending),
                )));
            }
            if enables_auto_apply && !weaker_names.is_empty() && !acknowledged {
                return Err(GateRejection::NeedsConfirmation(Box::new(
                    ConfirmWeakerDialog::enable_auto_apply(&weaker_names, pending),
                )));
            }
        }
        Ok(UiCommand::UpdateSettings {
            settings,
            update_mask,
            // Sent only for lockdown-off and default B (deviations.md §C7).
            confirm_weaker: needs_wire_confirm,
        })
    }

    /// Validate a profile save against §5B.5 / §C4 and normalise
    /// `confirmed_weaker` (true only when the server requires it).
    fn check_profile(
        mut profile: v1::NetworkProfile,
        stored: Option<&v1::NetworkProfile>,
    ) -> Result<v1::NetworkProfile, GateRejection> {
        let Some(mode) = profile_mode(&profile) else {
            return Err(GateRejection::Unavailable(
                "Choose a routing mode for this profile.".to_string(),
            ));
        };
        let stored_mode = stored.and_then(profile_mode);
        if mode == RoutingMode::D && stored_mode != Some(RoutingMode::D) {
            return Err(GateRejection::Unavailable(REASON_D_PROFILE.to_string()));
        }
        let requires_confirm = mode.is_weaker_than_default() && stored_mode != Some(mode);
        if requires_confirm && !profile.confirmed_weaker {
            return Err(GateRejection::Unavailable(
                "Check the weaker-mode acknowledgement in the form before saving.".to_string(),
            ));
        }
        profile.confirmed_weaker = requires_confirm;
        profile.weaker_confirmed = false;
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::default_settings;

    fn ctx(profiles: &[v1::NetworkProfile]) -> GateContext<'_> {
        GateContext {
            mutations_enabled: true,
            target_mode: Some(RoutingMode::A),
            profiles,
        }
    }

    fn profile(id: &str, mode: v1::RoutingMode, auto_apply: bool) -> v1::NetworkProfile {
        v1::NetworkProfile {
            id: id.to_string(),
            name: format!("P{id}"),
            ssid: format!("ssid-{id}"),
            mode: mode as i32,
            protocol: None,
            auto_apply,
            confirmed_weaker: false,
            weaker_confirmed: mode == v1::RoutingMode::B,
        }
    }

    fn needs_dialog(r: Result<UiCommand, GateRejection>) -> ConfirmWeakerDialog {
        match r {
            Err(GateRejection::NeedsConfirmation(d)) => *d,
            other => panic!("expected confirmation dialog, got {other:?}"),
        }
    }

    fn unavailable(r: Result<UiCommand, GateRejection>) -> String {
        match r {
            Err(GateRejection::Unavailable(s)) => s,
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[test]
    fn mode_b_needs_dialog_and_confirmed_dialog_sends_confirm_weaker() {
        let c = ctx(&[]);
        let mut d = needs_dialog(CommandGate::prepare(
            UiCommand::SetRoutingMode {
                mode: RoutingMode::B,
                confirm_weaker: false,
            },
            &c,
        ));
        assert_eq!(d.variant, ConfirmVariant::ModeB);
        assert!(!d.acknowledged, "never pre-checked");
        assert!(CommandGate::prepare_confirmed(&d, &c).is_err());
        d.acknowledged = true;
        assert_eq!(
            CommandGate::prepare_confirmed(&d, &c),
            Ok(UiCommand::SetRoutingMode {
                mode: RoutingMode::B,
                confirm_weaker: true
            })
        );
    }

    #[test]
    fn caller_supplied_confirm_flag_cannot_skip_the_dialog() {
        let c = ctx(&[]);
        needs_dialog(CommandGate::prepare(
            UiCommand::SetRoutingMode {
                mode: RoutingMode::B,
                confirm_weaker: true,
            },
            &c,
        ));
        needs_dialog(CommandGate::prepare(
            UiCommand::StartConnection {
                mode: Some(RoutingMode::B),
                confirm_weaker: true,
            },
            &c,
        ));
    }

    #[test]
    fn a_and_shielded_c_switch_immediately_without_confirm_weaker() {
        let c = ctx(&[]);
        for mode in [RoutingMode::A, RoutingMode::C] {
            assert_eq!(
                CommandGate::prepare(
                    UiCommand::SetRoutingMode {
                        mode,
                        confirm_weaker: true
                    },
                    &c
                ),
                Ok(UiCommand::SetRoutingMode {
                    mode,
                    confirm_weaker: false
                })
            );
        }
    }

    #[test]
    fn entering_mode_d_is_unavailable_everywhere() {
        let c = ctx(&[]);
        assert_eq!(
            unavailable(CommandGate::prepare(
                UiCommand::SetRoutingMode {
                    mode: RoutingMode::D,
                    confirm_weaker: false
                },
                &c
            )),
            REASON_D_ENTRY
        );
        unavailable(CommandGate::prepare(
            UiCommand::StartConnection {
                mode: Some(RoutingMode::D),
                confirm_weaker: false,
            },
            &c,
        ));
        let mut s = default_settings();
        s.default_mode = v1::RoutingMode::D as i32;
        assert_eq!(
            unavailable(CommandGate::prepare(
                UiCommand::UpdateSettings {
                    settings: s,
                    update_mask: vec!["default_mode".into()],
                    confirm_weaker: false
                },
                &c
            )),
            REASON_D_DEFAULT
        );
        let mut p = profile("", v1::RoutingMode::D, true);
        p.weaker_confirmed = false;
        assert_eq!(
            unavailable(CommandGate::prepare(
                UiCommand::CreateNetworkProfile { profile: p },
                &c
            )),
            REASON_D_PROFILE
        );
    }

    #[test]
    fn set_exit_node_is_only_a_peer_change_in_d_or_a_clear_outside_d() {
        let set = |peer: &str| UiCommand::SetExitNode {
            peer_id: peer.to_string(),
            allow_lan_access: false,
        };
        let outside = ctx(&[]);
        assert_eq!(
            unavailable(CommandGate::prepare(set("nPeer"), &outside)),
            REASON_EXIT_NODE_OUTSIDE_D
        );
        assert!(CommandGate::prepare(set(""), &outside).is_ok());

        let in_d = GateContext {
            target_mode: Some(RoutingMode::D),
            ..outside
        };
        assert!(CommandGate::prepare(set("nPeer"), &in_d).is_ok());
        assert_eq!(
            unavailable(CommandGate::prepare(set(""), &in_d)),
            REASON_NO_CLEAR_IN_D
        );
    }

    #[test]
    fn offline_refuses_every_mutation_but_allows_reads() {
        let c = GateContext {
            mutations_enabled: false,
            ..ctx(&[])
        };
        assert_eq!(
            unavailable(CommandGate::prepare(
                UiCommand::SetRoutingMode {
                    mode: RoutingMode::A,
                    confirm_weaker: false
                },
                &c
            )),
            REASON_OFFLINE
        );
        unavailable(CommandGate::prepare(UiCommand::StopConnection, &c));
        assert!(CommandGate::prepare(UiCommand::RunLeakCheck, &c).is_ok());
        assert!(CommandGate::prepare(UiCommand::RefreshAll, &c).is_ok());
    }

    #[test]
    fn lockdown_off_and_default_b_need_dialogs_lockdown_on_does_not() {
        let c = ctx(&[]);
        let mut s = default_settings();
        s.lockdown_enabled = false;
        let mut d = needs_dialog(CommandGate::prepare(
            UiCommand::UpdateSettings {
                settings: s.clone(),
                update_mask: vec!["lockdown_enabled".into()],
                confirm_weaker: false,
            },
            &c,
        ));
        assert_eq!(d.variant, ConfirmVariant::LockdownOff);
        d.acknowledged = true;
        assert!(matches!(
            CommandGate::prepare_confirmed(&d, &c),
            Ok(UiCommand::UpdateSettings {
                confirm_weaker: true,
                ..
            })
        ));

        s.lockdown_enabled = true;
        assert!(matches!(
            CommandGate::prepare(
                UiCommand::UpdateSettings {
                    settings: s.clone(),
                    update_mask: vec!["lockdown_enabled".into()],
                    confirm_weaker: false,
                },
                &c
            ),
            Ok(UiCommand::UpdateSettings {
                confirm_weaker: false,
                ..
            })
        ));

        s.default_mode = v1::RoutingMode::B as i32;
        let d = needs_dialog(CommandGate::prepare(
            UiCommand::UpdateSettings {
                settings: s.clone(),
                update_mask: vec!["default_mode".into()],
                confirm_weaker: false,
            },
            &c,
        ));
        assert_eq!(d.variant, ConfirmVariant::DefaultMode);

        s.default_mode = v1::RoutingMode::C as i32;
        assert!(matches!(
            CommandGate::prepare(
                UiCommand::UpdateSettings {
                    settings: s,
                    update_mask: vec!["default_mode".into()],
                    confirm_weaker: true,
                },
                &c
            ),
            Ok(UiCommand::UpdateSettings {
                confirm_weaker: false,
                ..
            })
        ));
    }

    #[test]
    fn auto_apply_on_with_weaker_profiles_is_a_client_side_gate() {
        let profiles = vec![profile("cafe", v1::RoutingMode::B, true)];
        let c = ctx(&profiles);
        let mut s = default_settings();
        s.auto_apply_network_profiles = true;
        let mut d = needs_dialog(CommandGate::prepare(
            UiCommand::UpdateSettings {
                settings: s.clone(),
                update_mask: vec!["auto_apply_network_profiles".into()],
                confirm_weaker: false,
            },
            &c,
        ));
        assert_eq!(d.variant, ConfirmVariant::EnableAutoApply);
        assert!(d.body.contains("\"Pcafe\""));
        d.acknowledged = true;
        assert!(matches!(
            CommandGate::prepare_confirmed(&d, &c),
            Ok(UiCommand::UpdateSettings {
                confirm_weaker: false,
                ..
            })
        ));

        let none = ctx(&[]);
        assert!(
            CommandGate::prepare(
                UiCommand::UpdateSettings {
                    settings: s,
                    update_mask: vec!["auto_apply_network_profiles".into()],
                    confirm_weaker: false,
                },
                &none
            )
            .is_ok()
        );
    }

    #[test]
    fn profile_confirmed_weaker_is_required_on_change_only_and_normalised() {
        let stored = vec![profile("home", v1::RoutingMode::B, false)];
        let c = ctx(&stored);

        // Create B without the in-form acknowledgement → refused.
        let mut p = profile("", v1::RoutingMode::B, true);
        unavailable(CommandGate::prepare(
            UiCommand::CreateNetworkProfile { profile: p.clone() },
            &c,
        ));
        p.confirmed_weaker = true;
        assert!(matches!(
            CommandGate::prepare(UiCommand::CreateNetworkProfile { profile: p }, &c),
            Ok(UiCommand::CreateNetworkProfile { profile }) if profile.confirmed_weaker
        ));

        // Editing a stored B profile without changing its mode needs no
        // checkbox and does not send confirmed_weaker.
        let mut edit = stored[0].clone();
        edit.name = "Home 2".into();
        edit.confirmed_weaker = true;
        assert!(matches!(
            CommandGate::prepare(UiCommand::UpdateNetworkProfile { profile: edit }, &c),
            Ok(UiCommand::UpdateNetworkProfile { profile }) if !profile.confirmed_weaker
        ));

        // A → A never sends confirmed_weaker.
        let mut a = profile("", v1::RoutingMode::A, true);
        a.confirmed_weaker = true;
        assert!(matches!(
            CommandGate::prepare(UiCommand::CreateNetworkProfile { profile: a }, &c),
            Ok(UiCommand::CreateNetworkProfile { profile }) if !profile.confirmed_weaker
        ));
    }

    #[test]
    fn turning_on_auto_apply_for_a_weaker_profile_needs_dialog() {
        let stored = vec![profile("cafe", v1::RoutingMode::B, false)];
        let c = ctx(&stored);
        let mut edit = stored[0].clone();
        edit.auto_apply = true;
        let d = needs_dialog(CommandGate::prepare(
            UiCommand::UpdateNetworkProfile { profile: edit },
            &c,
        ));
        assert_eq!(d.variant, ConfirmVariant::EnableAutoApply);
    }

    #[test]
    fn device_share_actions_always_need_a_confirm_dialog() {
        let c = ctx(&[]);
        let d = needs_dialog(CommandGate::prepare(
            UiCommand::AdoptInstalledDevice { acknowledged: true },
            &c,
        ));
        assert_eq!(d.variant, ConfirmVariant::AdoptDevice);
        assert!(d.body.contains("not approved by Mullvad")); // ui-names-provider: device-share policy wording
        assert!(d.body.contains("take"));
        let mut ok = d.clone();
        ok.acknowledged = true;
        assert_eq!(
            CommandGate::prepare_confirmed(&ok, &c),
            Ok(UiCommand::AdoptInstalledDevice { acknowledged: true })
        );

        let t = needs_dialog(CommandGate::prepare(
            UiCommand::TakeoverDeviceShare {
                expected_device_id: "secret-id".into(),
                device_name: "Tidy Owl".into(),
                acknowledged: true,
            },
            &c,
        ));
        assert_eq!(t.variant, ConfirmVariant::TakeoverDevice);
        assert!(t.checkbox_label.contains("Tidy Owl"));
        assert!(!t.body.contains("secret-id") && !t.checkbox_label.contains("secret-id"));

        let l = needs_dialog(CommandGate::prepare(
            UiCommand::LeaveDeviceShare {
                expected_device_id: String::new(),
                device_name: "Tidy Owl".into(),
                acknowledged: false,
            },
            &c,
        ));
        assert_eq!(l.variant, ConfirmVariant::LeaveDevice);
        assert!(CommandGate::prepare(UiCommand::RefreshDeviceShare, &c).is_ok());
    }

    #[test]
    fn stored_mode_d_profile_can_still_be_edited() {
        let mut stored = profile("dee", v1::RoutingMode::D, true);
        stored.weaker_confirmed = false;
        let profiles = vec![stored.clone()];
        let c = ctx(&profiles);
        stored.name = "Renamed".into();
        assert!(
            CommandGate::prepare(UiCommand::UpdateNetworkProfile { profile: stored }, &c).is_ok()
        );
    }

    #[test]
    fn debug_redacts_device_ids() {
        let id = "dev-1234-secret";
        for cmd in [
            UiCommand::TakeoverDeviceShare {
                expected_device_id: id.into(),
                device_name: "Quick Otter".into(),
                acknowledged: false,
            },
            UiCommand::LeaveDeviceShare {
                expected_device_id: id.into(),
                device_name: "Quick Otter".into(),
                acknowledged: true,
            },
        ] {
            let text = format!("{cmd:?}");
            assert!(!text.contains(id), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
            assert!(text.contains("Quick Otter"), "{text}");
            let pretty = format!("{cmd:#?}");
            assert!(!pretty.contains(id), "{pretty}");
            let dialog = format!(
                "{:?}",
                ConfirmWeakerDialog::takeover_device(id.into(), "Quick Otter".into())
            );
            assert!(!dialog.contains(id), "{dialog}");
        }
        assert_eq!(format!("{:?}", UiCommand::RefreshAll), "RefreshAll");
    }
}
