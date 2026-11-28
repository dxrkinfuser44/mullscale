//! Executable identity binding and identity-change policy events.
//!
//! A path alone is not a stable identity: the file can be replaced. When an
//! **exclusion** rule with an executable selector is created (or explicitly
//! re-bound by the user), the service records the executable's observed
//! [`ExecutableIdentity`]. Later observations are fed to
//! [`IdentityTracker::observe`], which returns [`PolicyEffect`]s:
//!
//! * same identity, new process → [`PolicyEffect::ReapplyProcess`] (the
//!   platform layer re-tags the new process; no policy change);
//! * different identity (binary replaced) or file missing →
//!   [`PolicyEffect::Suspend`]: the exclusion stops applying and the traffic
//!   is tunneled (fail closed) until the user re-binds the rule;
//! * the exact bound identity re-appears after being missing →
//!   [`PolicyEffect::Resume`].
//!
//! Include rules are never tracked or suspended: suspending an include could
//! let an overlapping exclusion apply, i.e. weaken policy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::RuleId;

/// Platform file identity (Linux: `st_dev`/`st_ino`; Windows: volume serial
/// number / 128-bit file id).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileId {
    /// Device / volume.
    pub volume: u64,
    /// Inode / file index.
    pub file: u128,
}

/// What the platform layer could establish about an executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExecutableIdentity {
    /// File system identity, if available.
    pub file_id: Option<FileId>,
    /// SHA-256 of the file contents, if computed.
    pub sha256: Option<[u8; 32]>,
}

impl ExecutableIdentity {
    /// Whether two observations denote the same executable. Conservative:
    /// every component known on *both* sides must match, and at least one
    /// component must be known on both sides; otherwise they are treated as
    /// different (fail closed).
    pub fn same_as(&self, other: &ExecutableIdentity) -> bool {
        let mut compared = false;
        if let (Some(a), Some(b)) = (self.file_id, other.file_id) {
            if a != b {
                return false;
            }
            compared = true;
        }
        if let (Some(a), Some(b)) = (self.sha256, other.sha256) {
            if a != b {
                return false;
            }
            compared = true;
        }
        compared
    }
}

/// An identity observation for a tracked rule's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityObservation {
    /// The file exists with this identity.
    Present(ExecutableIdentity),
    /// The file does not exist (or is not a regular file).
    Missing,
}

/// Inputs to the tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityEvent {
    /// The file at the rule's path changed (or was re-checked).
    FileObserved(IdentityObservation),
    /// A process was started from the rule's path.
    ProcessStarted {
        /// Process id.
        pid: u32,
        /// Identity of the image the process was started from.
        image: ExecutableIdentity,
    },
    /// A process from the rule's path exited.
    ProcessExited {
        /// Process id.
        pid: u32,
    },
}

/// Why a rule is suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SuspendCause {
    /// The executable was replaced by a different file.
    BinaryReplaced,
    /// The executable is missing.
    PathMissing,
    /// A process started from an image that does not match the bound
    /// identity (e.g. replaced between check and exec).
    ProcessImageMismatch,
}

impl SuspendCause {
    /// Whether only an explicit re-bind can clear this cause. Only
    /// [`SuspendCause::PathMissing`] resumes automatically, and only when the
    /// exact bound identity re-appears.
    pub const fn is_sticky(self) -> bool {
        !matches!(self, SuspendCause::PathMissing)
    }

    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            SuspendCause::BinaryReplaced => "binary_replaced",
            SuspendCause::PathMissing => "path_missing",
            SuspendCause::ProcessImageMismatch => "process_image_mismatch",
        }
    }
}

/// Output of the tracker; each is a policy event for the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyEffect {
    /// Re-tag process `pid` for the (unchanged) rule.
    ReapplyProcess {
        /// Rule.
        rule: RuleId,
        /// Process id.
        pid: u32,
    },
    /// Forget process `pid`.
    ForgetProcess {
        /// Rule.
        rule: RuleId,
        /// Process id.
        pid: u32,
    },
    /// Stop applying the rule (traffic is tunneled). The service must mark
    /// the rule suspended, recompile the policy snapshot and deliver
    /// `orchestrator::Event::PolicyInputsChanged`.
    Suspend {
        /// Rule.
        rule: RuleId,
        /// Cause.
        cause: SuspendCause,
    },
    /// The bound identity is back; the rule applies again (same recompile
    /// requirement as `Suspend`).
    Resume {
        /// Rule.
        rule: RuleId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Binding {
    bound: ExecutableIdentity,
    suspended: Option<SuspendCause>,
}

/// Tracks bound identities for executable exclusion rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityTracker {
    bindings: BTreeMap<RuleId, Binding>,
}

/// Error from [`IdentityTracker`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The rule is not tracked.
    #[error("rule {0} has no identity binding")]
    NotTracked(RuleId),
    /// The identity is too weak to bind to (nothing known).
    #[error("executable identity has neither a file id nor a content hash")]
    InsufficientIdentity,
}

impl IdentityTracker {
    /// Empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds (or re-binds, after explicit user confirmation) `rule` to the
    /// currently observed identity. A missing file cannot be bound; the
    /// returned effect suspends the rule instead.
    pub fn bind(
        &mut self,
        rule: RuleId,
        observed: IdentityObservation,
    ) -> Result<Option<PolicyEffect>, IdentityError> {
        match observed {
            IdentityObservation::Present(id) => {
                if id.file_id.is_none() && id.sha256.is_none() {
                    return Err(IdentityError::InsufficientIdentity);
                }
                let was_suspended = self
                    .bindings
                    .insert(
                        rule.clone(),
                        Binding {
                            bound: id,
                            suspended: None,
                        },
                    )
                    .is_some_and(|b| b.suspended.is_some());
                Ok(was_suspended.then_some(PolicyEffect::Resume { rule }))
            }
            IdentityObservation::Missing => {
                // Keep any previous binding; mark suspended. A rule that has
                // never been bound is tracked with an impossible identity so
                // it can only be activated by a later explicit `bind`.
                let entry = self.bindings.entry(rule.clone()).or_insert(Binding {
                    bound: ExecutableIdentity {
                        file_id: None,
                        sha256: None,
                    },
                    suspended: None,
                });
                if entry.suspended.is_some_and(SuspendCause::is_sticky) {
                    return Ok(None);
                }
                let newly = entry.suspended.is_none();
                if entry.suspended == Some(SuspendCause::PathMissing) {
                    return Ok(None);
                }
                entry.suspended = Some(SuspendCause::PathMissing);
                Ok(newly.then_some(PolicyEffect::Suspend {
                    rule,
                    cause: SuspendCause::PathMissing,
                }))
            }
        }
    }

    /// Stops tracking a deleted rule.
    pub fn unbind(&mut self, rule: &RuleId) {
        self.bindings.remove(rule);
    }

    /// Whether the rule is currently suspended. Untracked rules are reported
    /// as not suspended (include rules and CIDR-only rules are never tracked).
    pub fn is_suspended(&self, rule: &RuleId) -> bool {
        self.bindings
            .get(rule)
            .is_some_and(|b| b.suspended.is_some())
    }

    /// Suspension cause, if any.
    pub fn suspension(&self, rule: &RuleId) -> Option<SuspendCause> {
        self.bindings.get(rule).and_then(|b| b.suspended)
    }

    /// Processes one identity event for `rule`.
    pub fn observe(
        &mut self,
        rule: &RuleId,
        event: IdentityEvent,
    ) -> Result<Vec<PolicyEffect>, IdentityError> {
        let b = self
            .bindings
            .get_mut(rule)
            .ok_or_else(|| IdentityError::NotTracked(rule.clone()))?;
        let mut out = Vec::new();
        let suspend = |b: &mut Binding, cause: SuspendCause, out: &mut Vec<PolicyEffect>| {
            match b.suspended {
                None => {
                    out.push(PolicyEffect::Suspend {
                        rule: rule.clone(),
                        cause,
                    });
                    b.suspended = Some(cause);
                }
                // A sticky cause is never downgraded to a resumable one.
                Some(current) if current.is_sticky() => {}
                Some(current) => {
                    if current != cause {
                        if current == SuspendCause::PathMissing && cause.is_sticky() {
                            out.push(PolicyEffect::Suspend {
                                rule: rule.clone(),
                                cause,
                            });
                        }
                        b.suspended = Some(cause);
                    }
                }
            }
        };
        match event {
            IdentityEvent::FileObserved(IdentityObservation::Missing) => {
                suspend(b, SuspendCause::PathMissing, &mut out);
            }
            IdentityEvent::FileObserved(IdentityObservation::Present(id)) => {
                if id.same_as(&b.bound) {
                    if b.suspended == Some(SuspendCause::PathMissing) {
                        b.suspended = None;
                        out.push(PolicyEffect::Resume { rule: rule.clone() });
                    }
                    // A replaced binary or mismatched image stays suspended
                    // until an explicit re-bind, even if the original
                    // returns: the user must re-confirm.
                } else {
                    suspend(b, SuspendCause::BinaryReplaced, &mut out);
                }
            }
            IdentityEvent::ProcessStarted { pid, image } => {
                if !image.same_as(&b.bound) {
                    // Sticky, even if already suspended for another cause.
                    suspend(b, SuspendCause::ProcessImageMismatch, &mut out);
                } else if b.suspended.is_some() {
                    // Not tagged: its traffic is tunneled.
                } else {
                    out.push(PolicyEffect::ReapplyProcess {
                        rule: rule.clone(),
                        pid,
                    });
                }
            }
            IdentityEvent::ProcessExited { pid } => {
                out.push(PolicyEffect::ForgetProcess {
                    rule: rule.clone(),
                    pid,
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn rid() -> RuleId {
        RuleId::from_canonical_key("test")
    }

    fn ident(file: u128, hash: u8) -> ExecutableIdentity {
        ExecutableIdentity {
            file_id: Some(FileId { volume: 1, file }),
            sha256: Some([hash; 32]),
        }
    }

    #[test]
    fn same_as_is_conservative() {
        let a = ident(1, 1);
        assert!(a.same_as(&a));
        assert!(!a.same_as(&ident(2, 1)));
        assert!(!a.same_as(&ident(1, 2)));
        let none = ExecutableIdentity {
            file_id: None,
            sha256: None,
        };
        assert!(!none.same_as(&none));
        let only_hash = ExecutableIdentity {
            file_id: None,
            sha256: Some([1; 32]),
        };
        assert!(only_hash.same_as(&a));
        let only_file = ExecutableIdentity {
            file_id: Some(FileId { volume: 9, file: 1 }),
            sha256: None,
        };
        assert!(!only_file.same_as(&only_hash));
    }

    #[test]
    fn replaced_binary_suspends_until_rebind() {
        let mut t = IdentityTracker::new();
        assert_eq!(
            t.bind(rid(), IdentityObservation::Present(ident(1, 1))),
            Ok(None)
        );
        let e = t
            .observe(
                &rid(),
                IdentityEvent::FileObserved(IdentityObservation::Present(ident(2, 2))),
            )
            .unwrap();
        assert_eq!(
            e,
            vec![PolicyEffect::Suspend {
                rule: rid(),
                cause: SuspendCause::BinaryReplaced
            }]
        );
        assert!(t.is_suspended(&rid()));
        assert_eq!(t.bind(rid(), IdentityObservation::Missing), Ok(None));
        assert_eq!(t.suspension(&rid()), Some(SuspendCause::BinaryReplaced));
        // Original coming back does not auto-resume after replacement.
        let e = t
            .observe(
                &rid(),
                IdentityEvent::FileObserved(IdentityObservation::Present(ident(1, 1))),
            )
            .unwrap();
        assert!(e.is_empty());
        assert!(t.is_suspended(&rid()));
        // Processes are not tagged while suspended.
        let e = t
            .observe(
                &rid(),
                IdentityEvent::ProcessStarted {
                    pid: 5,
                    image: ident(1, 1),
                },
            )
            .unwrap();
        assert!(e.is_empty());
        // Explicit re-bind resumes.
        assert_eq!(
            t.bind(rid(), IdentityObservation::Present(ident(2, 2))),
            Ok(Some(PolicyEffect::Resume { rule: rid() }))
        );
        assert!(!t.is_suspended(&rid()));
    }

    #[test]
    fn missing_then_identical_resumes() {
        let mut t = IdentityTracker::new();
        t.bind(rid(), IdentityObservation::Present(ident(1, 1)))
            .unwrap();
        let e = t
            .observe(
                &rid(),
                IdentityEvent::FileObserved(IdentityObservation::Missing),
            )
            .unwrap();
        assert_eq!(t.suspension(&rid()), Some(SuspendCause::PathMissing));
        assert_eq!(e.len(), 1);
        // Repeated missing: no duplicate effect.
        assert!(
            t.observe(
                &rid(),
                IdentityEvent::FileObserved(IdentityObservation::Missing)
            )
            .unwrap()
            .is_empty()
        );
        let e = t
            .observe(
                &rid(),
                IdentityEvent::FileObserved(IdentityObservation::Present(ident(1, 1))),
            )
            .unwrap();
        assert_eq!(e, vec![PolicyEffect::Resume { rule: rid() }]);
    }

    #[test]
    fn missing_suspension_escalates_to_sticky_cause_with_effect() {
        let mut t = IdentityTracker::new();
        t.bind(rid(), IdentityObservation::Present(ident(1, 1)))
            .unwrap();
        t.observe(
            &rid(),
            IdentityEvent::FileObserved(IdentityObservation::Missing),
        )
        .unwrap();
        let effects = t
            .observe(
                &rid(),
                IdentityEvent::FileObserved(IdentityObservation::Present(ident(2, 2))),
            )
            .unwrap();
        assert_eq!(
            effects,
            vec![PolicyEffect::Suspend {
                rule: rid(),
                cause: SuspendCause::BinaryReplaced,
            }]
        );
        assert_eq!(t.suspension(&rid()), Some(SuspendCause::BinaryReplaced));
    }

    #[test]
    fn process_restart_reapplies_and_mismatch_suspends() {
        let mut t = IdentityTracker::new();
        t.bind(rid(), IdentityObservation::Present(ident(1, 1)))
            .unwrap();
        assert_eq!(
            t.observe(
                &rid(),
                IdentityEvent::ProcessStarted {
                    pid: 10,
                    image: ident(1, 1)
                }
            )
            .unwrap(),
            vec![PolicyEffect::ReapplyProcess {
                rule: rid(),
                pid: 10
            }]
        );
        assert_eq!(
            t.observe(&rid(), IdentityEvent::ProcessExited { pid: 10 })
                .unwrap(),
            vec![PolicyEffect::ForgetProcess {
                rule: rid(),
                pid: 10
            }]
        );
        assert_eq!(
            t.observe(
                &rid(),
                IdentityEvent::ProcessStarted {
                    pid: 11,
                    image: ident(1, 9)
                }
            )
            .unwrap(),
            vec![PolicyEffect::Suspend {
                rule: rid(),
                cause: SuspendCause::ProcessImageMismatch
            }]
        );
    }

    #[test]
    fn binding_requires_identity() {
        let mut t = IdentityTracker::new();
        assert_eq!(
            t.bind(
                rid(),
                IdentityObservation::Present(ExecutableIdentity {
                    file_id: None,
                    sha256: None
                })
            ),
            Err(IdentityError::InsufficientIdentity)
        );
        // Binding a missing file tracks it as suspended.
        assert!(matches!(
            t.bind(rid(), IdentityObservation::Missing),
            Ok(Some(PolicyEffect::Suspend { .. }))
        ));
        assert!(t.is_suspended(&rid()));
        // Appearing later does not activate it without a bind.
        t.observe(
            &rid(),
            IdentityEvent::FileObserved(IdentityObservation::Present(ident(1, 1))),
        )
        .unwrap();
        assert!(t.is_suspended(&rid()));
        assert!(matches!(
            t.observe(
                &RuleId::from_canonical_key("other"),
                IdentityEvent::ProcessExited { pid: 1 }
            ),
            Err(IdentityError::NotTracked(_))
        ));
    }

    proptest! {
        /// Once a non-bound identity has been observed (file or process), the
        /// rule stays suspended until an explicit bind, whatever follows.
        #[test]
        fn foreign_identity_is_sticky(
            events in proptest::collection::vec(
                prop_oneof![
                    (0u128..3, 0u8..3).prop_map(|(f, h)| IdentityEvent::FileObserved(IdentityObservation::Present(ident(f, h)))),
                    Just(IdentityEvent::FileObserved(IdentityObservation::Missing)),
                    (any::<u32>(), 0u128..3, 0u8..3).prop_map(|(pid, f, h)| IdentityEvent::ProcessStarted { pid, image: ident(f, h) }),
                    any::<u32>().prop_map(|pid| IdentityEvent::ProcessExited { pid }),
                ],
                0..40,
            )
        ) {
            let bound = ident(0, 0);
            let mut t = IdentityTracker::new();
            t.bind(rid(), IdentityObservation::Present(bound)).unwrap();
            let mut tainted = false;
            for e in events {
                let effects = t.observe(&rid(), e).unwrap();
                match e {
                    IdentityEvent::FileObserved(IdentityObservation::Present(id))
                    | IdentityEvent::ProcessStarted { image: id, .. } if !id.same_as(&bound) => {
                        tainted = true;
                    }
                    _ => {}
                }
                if tainted {
                    prop_assert!(t.is_suspended(&rid()));
                }
                for eff in &effects {
                    if matches!(eff, PolicyEffect::ReapplyProcess { .. }) {
                        prop_assert!(!t.is_suspended(&rid()));
                    }
                }
            }
        }
    }
}
