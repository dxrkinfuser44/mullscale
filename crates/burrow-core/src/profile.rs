//! Per-network (Wi-Fi SSID) profiles.
//!
//! An SSID is a **convenience trigger, never an identity or security
//! boundary**: anyone can broadcast any SSID. Consequently:
//!
//! * Unknown, absent, ambiguous or malformed networks resolve to
//!   [`RoutingMode::A`] with [`ProtocolSettings::STRONGEST`].
//! * A profile selecting a mode weaker than A must carry an explicit
//!   confirmation, and an *update* that changes the profile into a different
//!   weaker mode needs a fresh confirmation (`confirmed_weaker` is input-only
//!   and never echoed back, so a client cannot replay a stale confirmation).
//! * Profiles have no lockdown field at all, so an SSID match can never
//!   disable lockdown. Every mode remains compatible with lockdown.
//! * A profile only applies when *every* active uplink is Wi-Fi on the same
//!   SSID; mixed/multiple uplinks are ambiguous and use the default.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::mode::RoutingMode;
use crate::text::is_invisible_or_control;

/// Maximum SSID length in bytes (IEEE 802.11).
pub const SSID_MAX_BYTES: usize = 32;
/// Maximum number of stored profiles.
pub const MAX_PROFILES: usize = 256;
/// Maximum profile name length in characters.
pub const PROFILE_NAME_MAX_CHARS: usize = 64;
/// Maximum profile id length.
pub const PROFILE_ID_MAX_LEN: usize = 64;

/// Profile validation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// SSID is empty.
    #[error("SSID must not be empty")]
    EmptySsid,
    /// SSID exceeds 32 bytes.
    #[error("SSID exceeds {SSID_MAX_BYTES} bytes")]
    SsidTooLong,
    /// SSID contains control, format (zero-width/bidi) or other invisible
    /// characters, or leading/trailing whitespace.
    #[error("SSID contains control, invisible or leading/trailing whitespace characters")]
    SsidInvalidCharacters,
    /// SSID bytes are not valid UTF-8.
    #[error("SSID is not valid UTF-8")]
    SsidNotUtf8,
    /// Name empty or only whitespace.
    #[error("profile name must not be empty")]
    EmptyName,
    /// Name too long.
    #[error("profile name exceeds {PROFILE_NAME_MAX_CHARS} characters")]
    NameTooLong,
    /// Name has control/invisible characters.
    #[error("profile name contains control or invisible characters")]
    NameInvalidCharacters,
    /// Malformed id.
    #[error("profile id must be 1-{PROFILE_ID_MAX_LEN} characters of [a-z0-9-]")]
    InvalidId,
    /// Weaker mode without confirmation.
    #[error("mode {0} is weaker than Mode A and must be explicitly confirmed")]
    WeakerModeNotConfirmed(RoutingMode),
    /// Another profile already uses this SSID.
    #[error("another profile ({0}) already uses this SSID")]
    DuplicateSsid(ProfileId),
    /// Profile id already exists.
    #[error("profile id {0} already exists")]
    DuplicateId(ProfileId),
    /// Profile id does not exist.
    #[error("profile {0} not found")]
    NotFound(ProfileId),
    /// Too many profiles.
    #[error("at most {MAX_PROFILES} profiles are supported")]
    TooManyProfiles,
    /// Obfuscation/protocol combination not supported.
    #[error("unsupported protocol settings: {0}")]
    UnsupportedProtocol(&'static str),
}

/// A validated Wi-Fi SSID (exact, case-sensitive match).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ssid(String);

impl Ssid {
    /// Validates an SSID given as text.
    pub fn new(s: &str) -> Result<Self, ProfileError> {
        if s.is_empty() {
            return Err(ProfileError::EmptySsid);
        }
        if s.len() > SSID_MAX_BYTES {
            return Err(ProfileError::SsidTooLong);
        }
        if s.chars().any(is_invisible_or_control)
            || s.starts_with(char::is_whitespace)
            || s.ends_with(char::is_whitespace)
        {
            return Err(ProfileError::SsidInvalidCharacters);
        }
        Ok(Self(s.to_owned()))
    }

    /// Validates an SSID observed as raw bytes from the OS.
    pub fn from_bytes(b: &[u8]) -> Result<Self, ProfileError> {
        if b.len() > SSID_MAX_BYTES {
            return Err(ProfileError::SsidTooLong);
        }
        let s = std::str::from_utf8(b).map_err(|_| ProfileError::SsidNotUtf8)?;
        Self::new(s)
    }

    /// The SSID text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Ssid {
    type Error = ProfileError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<Ssid> for String {
    fn from(s: Ssid) -> Self {
        s.0
    }
}

/// Server-assigned profile id: 1–64 characters of `[a-z0-9-]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProfileId(String);

impl ProfileId {
    /// Validates a profile id.
    pub fn new(s: &str) -> Result<Self, ProfileError> {
        if s.is_empty()
            || s.len() > PROFILE_ID_MAX_LEN
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ProfileError::InvalidId);
        }
        Ok(Self(s.to_owned()))
    }

    /// The id text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ProfileId {
    type Error = ProfileError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<ProfileId> for String {
    fn from(s: ProfileId) -> Self {
        s.0
    }
}

/// Validated, user-visible profile name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProfileName(String);

impl ProfileName {
    /// Validates and trims a profile name.
    pub fn new(s: &str) -> Result<Self, ProfileError> {
        let t = s.trim();
        if t.is_empty() {
            return Err(ProfileError::EmptyName);
        }
        if t.chars().count() > PROFILE_NAME_MAX_CHARS {
            return Err(ProfileError::NameTooLong);
        }
        if t.chars().any(is_invisible_or_control) {
            return Err(ProfileError::NameInvalidCharacters);
        }
        Ok(Self(t.to_owned()))
    }

    /// The name text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProfileName {
    type Error = ProfileError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s)
    }
}

impl From<ProfileName> for String {
    fn from(s: ProfileName) -> Self {
        s.0
    }
}

/// Mullvad tunnel protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TunnelProtocol {
    /// WireGuard (the only supported protocol).
    WireGuard,
}

/// WireGuard obfuscation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Obfuscation {
    /// Daemon chooses automatically.
    Auto,
    /// No obfuscation.
    Off,
    /// UDP-over-TCP.
    Udp2Tcp,
    /// Shadowsocks.
    Shadowsocks,
    /// QUIC.
    Quic,
}

/// Tunnel protocol settings applied with a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtocolSettings {
    /// Tunnel protocol.
    pub protocol: TunnelProtocol,
    /// Obfuscation.
    pub obfuscation: Obfuscation,
    /// Post-quantum key exchange.
    pub quantum_resistant: bool,
    /// DAITA (defence against AI-guided traffic analysis).
    pub daita: bool,
}

impl ProtocolSettings {
    /// Strongest protection settings, used for unknown networks.
    pub const STRONGEST: ProtocolSettings = ProtocolSettings {
        protocol: TunnelProtocol::WireGuard,
        obfuscation: Obfuscation::Auto,
        quantum_resistant: true,
        daita: true,
    };

    /// Validates the combination.
    pub fn validate(&self) -> Result<(), ProfileError> {
        // Every combination of the current enum values is expressible with
        // WireGuard; the hook exists so new protocols cannot be added without
        // deciding their constraints here.
        match self.protocol {
            TunnelProtocol::WireGuard => Ok(()),
        }
    }
}

impl Default for ProtocolSettings {
    fn default() -> Self {
        Self::STRONGEST
    }
}

/// Unvalidated profile input (from IPC or a settings file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfileDraft {
    /// Display name.
    pub name: String,
    /// Wi-Fi SSID.
    pub ssid: String,
    /// Routing mode to use on this network.
    pub mode: RoutingMode,
    /// Tunnel protocol settings.
    pub protocol: ProtocolSettings,
    /// Apply automatically when this network is observed.
    pub auto_apply: bool,
    /// Explicit, fresh confirmation for a weaker-than-A mode. Input only.
    pub confirmed_weaker: bool,
}

/// A validated network profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfile {
    id: ProfileId,
    name: ProfileName,
    ssid: Ssid,
    mode: RoutingMode,
    protocol: ProtocolSettings,
    auto_apply: bool,
}

impl NetworkProfile {
    /// Validates a new profile.
    pub fn create(id: ProfileId, draft: &NetworkProfileDraft) -> Result<Self, ProfileError> {
        if draft.mode.is_weaker_than_default() && !draft.confirmed_weaker {
            return Err(ProfileError::WeakerModeNotConfirmed(draft.mode));
        }
        Self::build(id, draft)
    }

    /// Validates an update of `self`. A fresh confirmation is required when a
    /// weaker profile changes mode, SSID, or becomes auto-applied.
    pub fn update(&self, draft: &NetworkProfileDraft) -> Result<Self, ProfileError> {
        let retargets_weaker_profile = draft.mode.is_weaker_than_default()
            && (draft.mode != self.mode
                || draft.ssid != self.ssid.as_str()
                || (!self.auto_apply && draft.auto_apply));
        if retargets_weaker_profile && !draft.confirmed_weaker {
            return Err(ProfileError::WeakerModeNotConfirmed(draft.mode));
        }
        Self::build(self.id.clone(), draft)
    }

    fn build(id: ProfileId, draft: &NetworkProfileDraft) -> Result<Self, ProfileError> {
        draft.protocol.validate()?;
        Ok(Self {
            id,
            name: ProfileName::new(&draft.name)?,
            ssid: Ssid::new(&draft.ssid)?,
            mode: draft.mode,
            protocol: draft.protocol,
            auto_apply: draft.auto_apply,
        })
    }

    /// Profile id.
    pub fn id(&self) -> &ProfileId {
        &self.id
    }
    /// Display name.
    pub fn name(&self) -> &ProfileName {
        &self.name
    }
    /// SSID trigger.
    pub fn ssid(&self) -> &Ssid {
        &self.ssid
    }
    /// Routing mode.
    pub fn mode(&self) -> RoutingMode {
        self.mode
    }
    /// Protocol settings.
    pub fn protocol(&self) -> ProtocolSettings {
        self.protocol
    }
    /// Whether the profile is applied automatically.
    pub fn auto_apply(&self) -> bool {
        self.auto_apply
    }
    /// Whether this profile selects a weaker-than-A mode (and therefore was
    /// explicitly confirmed). Output only.
    pub fn weaker_confirmed(&self) -> bool {
        self.mode.is_weaker_than_default()
    }
}

/// One active network uplink as observed by the platform layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedLink {
    /// Wi-Fi link; `ssid` is `None` when hidden/unknown.
    Wifi {
        /// Raw SSID bytes.
        ssid: Option<Vec<u8>>,
    },
    /// Any non-Wi-Fi uplink (ethernet, cellular, unknown).
    Other,
}

/// Why the default (Mode A, strongest) was chosen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DefaultReason {
    /// No active uplink.
    NoNetwork,
    /// At least one uplink is not Wi-Fi.
    NonWifiUplink,
    /// Multiple Wi-Fi uplinks with different SSIDs.
    AmbiguousSsid,
    /// Hidden, non-UTF-8 or otherwise invalid SSID.
    InvalidSsid,
    /// No profile for this SSID.
    NoMatchingProfile,
    /// A profile matched but auto-apply is off for it.
    AutoApplyDisabled(ProfileId),
}

/// Where a resolution came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolutionSource {
    /// Default protection.
    Default(DefaultReason),
    /// A matching profile.
    Profile(ProfileId),
}

/// Result of resolving the active network against the profile set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    /// Mode to use.
    pub mode: RoutingMode,
    /// Protocol settings to use.
    pub protocol: ProtocolSettings,
    /// Origin of the decision.
    pub source: ResolutionSource,
}

impl Resolution {
    /// The default: Mode A with the strongest settings.
    pub fn default_for(reason: DefaultReason) -> Self {
        Self {
            mode: RoutingMode::DEFAULT,
            protocol: ProtocolSettings::STRONGEST,
            source: ResolutionSource::Default(reason),
        }
    }

    /// Whether a weaker-than-A mode results; clients must surface it.
    pub fn weaker_mode_active(&self) -> bool {
        self.mode.is_weaker_than_default()
    }

    /// Whether the weaker mode (if any) was explicitly confirmed. Always true
    /// for profile resolutions, which are validated on creation/update; the
    /// orchestrator receives this as `confirmed_weaker`.
    pub fn confirmed(&self) -> bool {
        matches!(self.source, ResolutionSource::Profile(_))
    }
}

/// The set of stored profiles. SSIDs are unique across the set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSet {
    profiles: BTreeMap<ProfileId, NetworkProfile>,
}

impl ProfileSet {
    /// Empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of profiles.
    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Profiles in id order.
    pub fn iter(&self) -> impl Iterator<Item = &NetworkProfile> {
        self.profiles.values()
    }

    /// Looks up a profile.
    pub fn get(&self, id: &ProfileId) -> Option<&NetworkProfile> {
        self.profiles.get(id)
    }

    fn ssid_owner(&self, ssid: &Ssid) -> Option<&ProfileId> {
        self.profiles
            .values()
            .find(|p| p.ssid == *ssid)
            .map(|p| &p.id)
    }

    /// Inserts a new profile.
    pub fn insert(&mut self, profile: NetworkProfile) -> Result<(), ProfileError> {
        if self.profiles.contains_key(&profile.id) {
            return Err(ProfileError::DuplicateId(profile.id.clone()));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(ProfileError::TooManyProfiles);
        }
        if let Some(owner) = self.ssid_owner(&profile.ssid) {
            return Err(ProfileError::DuplicateSsid(owner.clone()));
        }
        self.profiles.insert(profile.id.clone(), profile);
        Ok(())
    }

    /// Validates `draft` as an update of profile `id` and stores it.
    pub fn update(
        &mut self,
        id: &ProfileId,
        draft: &NetworkProfileDraft,
    ) -> Result<&NetworkProfile, ProfileError> {
        let current = self
            .profiles
            .get(id)
            .ok_or_else(|| ProfileError::NotFound(id.clone()))?;
        let updated = current.update(draft)?;
        if let Some(owner) = self.ssid_owner(&updated.ssid)
            && owner != id
        {
            return Err(ProfileError::DuplicateSsid(owner.clone()));
        }
        let slot = self
            .profiles
            .get_mut(id)
            .ok_or_else(|| ProfileError::NotFound(id.clone()))?;
        *slot = updated;
        Ok(slot)
    }

    /// Removes a profile.
    pub fn remove(&mut self, id: &ProfileId) -> Result<NetworkProfile, ProfileError> {
        self.profiles
            .remove(id)
            .ok_or_else(|| ProfileError::NotFound(id.clone()))
    }

    /// Resolves the active uplinks to a mode and protocol settings.
    ///
    /// Fails closed to the default whenever anything is unknown or ambiguous.
    pub fn resolve(&self, links: &[ObservedLink], _lockdown_enabled: bool) -> Resolution {
        let mut ssid: Option<Ssid> = None;
        if links.is_empty() {
            return Resolution::default_for(DefaultReason::NoNetwork);
        }
        for link in links {
            match link {
                ObservedLink::Other => {
                    return Resolution::default_for(DefaultReason::NonWifiUplink);
                }
                ObservedLink::Wifi { ssid: None } => {
                    return Resolution::default_for(DefaultReason::InvalidSsid);
                }
                ObservedLink::Wifi { ssid: Some(raw) } => {
                    let Ok(s) = Ssid::from_bytes(raw) else {
                        return Resolution::default_for(DefaultReason::InvalidSsid);
                    };
                    match &ssid {
                        Some(prev) if *prev != s => {
                            return Resolution::default_for(DefaultReason::AmbiguousSsid);
                        }
                        _ => ssid = Some(s),
                    }
                }
            }
        }
        let Some(ssid) = ssid else {
            return Resolution::default_for(DefaultReason::NoNetwork);
        };
        let Some(profile) = self.profiles.values().find(|p| p.ssid == ssid) else {
            return Resolution::default_for(DefaultReason::NoMatchingProfile);
        };
        if !profile.auto_apply {
            return Resolution::default_for(DefaultReason::AutoApplyDisabled(profile.id.clone()));
        }
        Resolution {
            mode: profile.mode,
            protocol: profile.protocol,
            source: ResolutionSource::Profile(profile.id.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::mode::RoutingMode::{A, B, C, D};

    fn draft(ssid: &str, mode: RoutingMode, confirmed: bool) -> NetworkProfileDraft {
        NetworkProfileDraft {
            name: format!("net {ssid}"),
            ssid: ssid.into(),
            mode,
            protocol: ProtocolSettings {
                obfuscation: Obfuscation::Off,
                ..ProtocolSettings::STRONGEST
            },
            auto_apply: true,
            confirmed_weaker: confirmed,
        }
    }

    fn id(s: &str) -> ProfileId {
        ProfileId::new(s).unwrap()
    }

    fn wifi(s: &str) -> ObservedLink {
        ObservedLink::Wifi {
            ssid: Some(s.as_bytes().to_vec()),
        }
    }

    #[test]
    fn ssid_validation() {
        assert!(Ssid::new("Home WiFi").is_ok());
        assert!(Ssid::new("Café ☕").is_ok());
        assert!(Ssid::new(&"x".repeat(32)).is_ok());
        assert_eq!(Ssid::new(""), Err(ProfileError::EmptySsid));
        assert_eq!(Ssid::new(&"x".repeat(33)), Err(ProfileError::SsidTooLong));
        // 11 three-byte chars = 33 bytes.
        assert_eq!(Ssid::new(&"☕".repeat(11)), Err(ProfileError::SsidTooLong));
        for bad in [
            "a\0b",
            "a\nb",
            "home\u{200B}",
            "\u{202E}emoh",
            " home",
            "home ",
            "a\u{7f}",
            "a\u{FEFF}",
            "a\u{E0041}",
        ] {
            assert_eq!(
                Ssid::new(bad),
                Err(ProfileError::SsidInvalidCharacters),
                "{bad:?}"
            );
        }
        assert_eq!(
            Ssid::from_bytes(&[0xff, 0xfe]),
            Err(ProfileError::SsidNotUtf8)
        );
    }

    #[test]
    fn id_and_name_validation() {
        assert!(ProfileId::new("home-1").is_ok());
        for bad in ["", "Home", "a b", "a/b", "..", &"a".repeat(65)] {
            assert_eq!(ProfileId::new(bad), Err(ProfileError::InvalidId), "{bad:?}");
        }
        assert_eq!(ProfileName::new("  x  ").unwrap().as_str(), "x");
        assert_eq!(ProfileName::new("   "), Err(ProfileError::EmptyName));
        assert_eq!(
            ProfileName::new(&"n".repeat(65)),
            Err(ProfileError::NameTooLong)
        );
        assert_eq!(
            ProfileName::new("a\u{200D}b"),
            Err(ProfileError::NameInvalidCharacters)
        );
    }

    #[test]
    fn weaker_mode_needs_confirmation() {
        {
            let m = B;
            assert_eq!(
                NetworkProfile::create(id("p"), &draft("x", m, false)),
                Err(ProfileError::WeakerModeNotConfirmed(m))
            );
            assert!(NetworkProfile::create(id("p"), &draft("x", m, true)).is_ok());
        }
        for m in [A, C] {
            assert!(NetworkProfile::create(id("p"), &draft("x", m, false)).is_ok());
        }
    }

    #[test]
    fn update_requires_fresh_confirmation_on_weaker_mode_change() {
        let p = NetworkProfile::create(id("p"), &draft("x", B, true)).unwrap();
        // Keeping B (e.g. rename) does not need re-confirmation.
        let mut d = draft("x", B, false);
        d.name = "renamed".into();
        assert!(p.update(&d).is_ok());
        // Retargeting a weaker profile to another SSID requires confirmation.
        assert_eq!(
            p.update(&draft("y", B, false)),
            Err(ProfileError::WeakerModeNotConfirmed(B))
        );
        assert!(p.update(&draft("y", B, true)).is_ok());
        // Enabling auto-apply on a previously manual weaker profile also
        // requires a fresh confirmation.
        let mut manual = draft("x", B, true);
        manual.auto_apply = false;
        let manual = p.update(&manual).unwrap();
        let mut automatic = draft("x", B, false);
        automatic.auto_apply = true;
        assert_eq!(
            manual.update(&automatic),
            Err(ProfileError::WeakerModeNotConfirmed(B))
        );
        automatic.confirmed_weaker = true;
        assert!(manual.update(&automatic).is_ok());
        // D changes the egress trust but keeps the underlay shielded and does
        // not require weaker-mode confirmation.
        assert!(p.update(&draft("x", D, false)).is_ok());
        // Strengthening never needs confirmation.
        assert!(p.update(&draft("x", A, false)).is_ok());
        // A -> B needs it.
        let a = NetworkProfile::create(id("q"), &draft("y", A, false)).unwrap();
        assert!(a.update(&draft("y", B, false)).is_err());
    }

    #[test]
    fn draft_rejects_unknown_fields() {
        let json = r#"{"name":"n","ssid":"s","mode":"A","protocol":{"protocol":"WireGuard","obfuscation":"Auto","quantum_resistant":true,"daita":true},"auto_apply":true,"confirmed_weaker":false,"lockdown":false}"#;
        assert!(serde_json::from_str::<NetworkProfileDraft>(json).is_err());
    }

    #[test]
    fn serde_rejects_invalid_ssid() {
        assert!(serde_json::from_str::<Ssid>("\"\"").is_err());
        assert!(serde_json::from_str::<Ssid>("\"ok\"").is_ok());
        assert!(serde_json::from_str::<ProfileId>("\"BAD\"").is_err());
    }

    #[test]
    fn set_rejects_duplicates() {
        let mut set = ProfileSet::new();
        set.insert(NetworkProfile::create(id("a"), &draft("x", A, false)).unwrap())
            .unwrap();
        assert_eq!(
            set.insert(NetworkProfile::create(id("b"), &draft("x", C, false)).unwrap()),
            Err(ProfileError::DuplicateSsid(id("a")))
        );
        assert_eq!(
            set.insert(NetworkProfile::create(id("a"), &draft("y", C, false)).unwrap()),
            Err(ProfileError::DuplicateId(id("a")))
        );
        set.insert(NetworkProfile::create(id("b"), &draft("y", C, false)).unwrap())
            .unwrap();
        assert_eq!(
            set.update(&id("b"), &draft("x", C, false)).map(|_| ()),
            Err(ProfileError::DuplicateSsid(id("a")))
        );
        assert!(set.update(&id("b"), &draft("y", A, false)).is_ok());
        assert!(set.remove(&id("b")).is_ok());
        assert_eq!(set.remove(&id("b")), Err(ProfileError::NotFound(id("b"))));
    }

    #[test]
    fn set_capacity_is_bounded() {
        let mut set = ProfileSet::new();
        for i in 0..MAX_PROFILES {
            set.insert(
                NetworkProfile::create(id(&format!("p{i}")), &draft(&format!("s{i}"), A, false))
                    .unwrap(),
            )
            .unwrap();
        }
        assert_eq!(
            set.insert(NetworkProfile::create(id("extra"), &draft("extra", A, false)).unwrap()),
            Err(ProfileError::TooManyProfiles)
        );
    }

    fn sample_set() -> ProfileSet {
        let mut set = ProfileSet::new();
        set.insert(NetworkProfile::create(id("home"), &draft("Home", B, true)).unwrap())
            .unwrap();
        set.insert(NetworkProfile::create(id("lab"), &draft("Lab", D, true)).unwrap())
            .unwrap();
        let mut manual = draft("Cafe", B, true);
        manual.auto_apply = false;
        set.insert(NetworkProfile::create(id("cafe"), &manual).unwrap())
            .unwrap();
        set
    }

    #[test]
    fn resolution_defaults_fail_closed() {
        let set = sample_set();
        let cases: Vec<(Vec<ObservedLink>, DefaultReason)> = vec![
            (vec![], DefaultReason::NoNetwork),
            (vec![ObservedLink::Other], DefaultReason::NonWifiUplink),
            (
                vec![wifi("Home"), ObservedLink::Other],
                DefaultReason::NonWifiUplink,
            ),
            (
                vec![wifi("Home"), wifi("Lab")],
                DefaultReason::AmbiguousSsid,
            ),
            (
                vec![ObservedLink::Wifi { ssid: None }],
                DefaultReason::InvalidSsid,
            ),
            (vec![wifi("home")], DefaultReason::NoMatchingProfile),
            (vec![wifi("Home ")], DefaultReason::InvalidSsid),
            (vec![wifi("Home\u{200B}")], DefaultReason::InvalidSsid),
            (
                vec![wifi("Cafe")],
                DefaultReason::AutoApplyDisabled(id("cafe")),
            ),
        ];
        for (links, reason) in cases {
            let r = set.resolve(&links, true);
            assert_eq!(r, Resolution::default_for(reason), "{links:?}");
            assert_eq!(r.mode, A);
            assert_eq!(r.protocol, ProtocolSettings::STRONGEST);
            assert!(!r.weaker_mode_active());
        }
    }

    #[test]
    fn resolution_applies_matching_profile() {
        let set = sample_set();
        let r = set.resolve(&[wifi("Home")], true);
        assert_eq!(r.mode, B);
        assert_eq!(r.source, ResolutionSource::Profile(id("home")));
        assert!(r.weaker_mode_active());
        assert!(r.confirmed());
        // Two radios on the same SSID are not ambiguous.
        assert_eq!(set.resolve(&[wifi("Home"), wifi("Home")], true).mode, B);
        // Mode D remains valid while lockdown is enabled.
        assert_eq!(set.resolve(&[wifi("Lab")], true).mode, D);
    }

    proptest! {
        /// Whatever the observed links, a resolution either comes from a
        /// stored, explicitly-confirmed profile whose SSID equals every
        /// observed SSID, or is Mode A with the strongest settings. It never
        /// is compatible with lockdown.
        #[test]
        fn resolution_is_default_or_exact_profile(
            links in proptest::collection::vec(
                prop_oneof![
                    Just(ObservedLink::Other),
                    proptest::option::of(prop_oneof![
                        Just(b"Home".to_vec()),
                        Just(b"Lab".to_vec()),
                        Just(b"Cafe".to_vec()),
                        proptest::collection::vec(any::<u8>(), 0..40),
                    ]).prop_map(|ssid| ObservedLink::Wifi { ssid }),
                ],
                0..4,
            ),
            lockdown in any::<bool>(),
        ) {
            let set = sample_set();
            let r = set.resolve(&links, lockdown);
            match &r.source {
                ResolutionSource::Default(_) => {
                    prop_assert_eq!(r.mode, A);
                    prop_assert_eq!(r.protocol, ProtocolSettings::STRONGEST);
                }
                ResolutionSource::Profile(pid) => {
                    let p = set.get(pid).unwrap();
                    prop_assert!(p.auto_apply());
                    prop_assert!(!links.is_empty());
                    for l in &links {
                        match l {
                            ObservedLink::Wifi { ssid: Some(raw) } => {
                                prop_assert_eq!(raw.as_slice(), p.ssid().as_str().as_bytes());
                            }
                            _ => prop_assert!(false, "profile applied with non-matching link"),
                        }
                    }
                    prop_assert_eq!(r.mode, p.mode());
                }
            }
        }

        /// SSID validation never panics and accepted SSIDs satisfy the
        /// documented constraints.
        #[test]
        fn ssid_validation_total(s in "\\PC{0,40}|.{0,40}") {
            if let Ok(ssid) = Ssid::new(&s) {
                prop_assert!(!ssid.as_str().is_empty());
                prop_assert!(ssid.as_str().len() <= SSID_MAX_BYTES);
                prop_assert!(!ssid.as_str().chars().any(is_invisible_or_control));
                prop_assert_eq!(ssid.as_str().trim(), ssid.as_str());
            }
        }

        /// A weaker mode can never be stored without confirmation, via create
        /// or any update chain.
        #[test]
        fn weaker_mode_never_unconfirmed(
            steps in proptest::collection::vec(
                (prop_oneof![Just(A), Just(B), Just(C), Just(D)], any::<bool>()),
                1..10,
            )
        ) {
            let (m0, c0) = steps[0];
            let Ok(mut p) = NetworkProfile::create(id("p"), &draft("s", m0, c0)) else {
                prop_assert!(m0.is_weaker_than_default() && !c0);
                return Ok(());
            };
            prop_assert!(!m0.is_weaker_than_default() || c0);
            for (m, c) in steps.into_iter().skip(1) {
                let prev = p.mode();
                match p.update(&draft("s", m, c)) {
                    Ok(next) => {
                        prop_assert!(!m.is_weaker_than_default() || c || m == prev);
                        p = next;
                    }
                    Err(e) => {
                        prop_assert_eq!(e, ProfileError::WeakerModeNotConfirmed(m));
                    }
                }
            }
        }
    }
}
