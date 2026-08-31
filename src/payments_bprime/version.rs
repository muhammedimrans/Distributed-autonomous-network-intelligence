//! P9 — versioned domain separation for signed B′ payment material.
//!
//! Version is carried by a versioned domain-separation tag embedded
//! directly in the signed bytes (see `guard_binding::binding_message`),
//! not by a value a verifier trusts out-of-band. Because the tag is part
//! of what both signatures cover, a message signed under one version is
//! cryptographically meaningless under another version's verification —
//! cross-version replay and downgrade are prevented by construction, not
//! by a runtime check that could be skipped.
//!
//! `VersionPolicy` is the separate, policy-level question this module
//! answers: which version(s) are currently *eligible* — for new
//! acceptance, or for redemption-only during a bounded grace window.

use std::collections::BTreeSet;

/// A protocol format version. Not a monetary parameter — Finance/F-4 has
/// no stake in this number; it is a Protocol/Security concern.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// Starting version for the prototype. Not a production activation
    /// schedule — just the initial value a `VersionPolicy` is constructed
    /// with.
    pub const DEV_TEST_V1: ProtocolVersion = ProtocolVersion(1);

    /// The domain-separation tag for this version, scoped by `kind`
    /// (`"increment"`, `"receipt"`, ...). Deterministic and stable — the
    /// same version always produces the same tag.
    pub fn tag(&self, kind: &str) -> Vec<u8> {
        format!("zero-bprime-{kind}-v{}", self.0).into_bytes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionError {
    /// Rejected because the candidate version is not strictly newer than
    /// every version ever activated. This is what makes "rollback
    /// reactivates the old tag" structurally impossible: a rollback must
    /// mint a new, higher version number even when its rule content
    /// matches a prior one exactly.
    NotMonotonicallyNewer,
}

#[derive(Debug, Clone, Copy)]
struct GraceEntry {
    version: ProtocolVersion,
    since_epoch: u64,
}

/// Network-wide version-activation state. Exactly one version is ever
/// eligible for **new** increment acceptance; at most one immediately
/// prior version may remain eligible for **redemption only** during a
/// bounded grace window, so already-accepted old-version increments
/// (tracked by P8) can still be redeemed after cutover.
#[derive(Debug, Clone)]
pub struct VersionPolicy {
    active: ProtocolVersion,
    grace: Option<GraceEntry>,
    /// Every version number ever activated, monotonically increasing —
    /// enforces that `activate` can never reintroduce a version at or
    /// below one already used, including the currently-active one.
    highest_ever: u16,
}

impl VersionPolicy {
    pub fn new(initial: ProtocolVersion) -> Self {
        Self {
            active: initial,
            grace: None,
            highest_ever: initial.0,
        }
    }

    pub fn active_version(&self) -> ProtocolVersion {
        self.active
    }

    pub fn grace_version(&self) -> Option<ProtocolVersion> {
        self.grace.map(|g| g.version)
    }

    /// Whether `v` may originate a brand-new increment right now. Exactly
    /// one version ever satisfies this at a time.
    pub fn accepts_new(&self, v: ProtocolVersion) -> bool {
        v == self.active
    }

    /// Whether `v` may be redeemed right now — the active version, or the
    /// grace version if the grace window hasn't expired.
    pub fn accepts_redemption(&self, v: ProtocolVersion) -> bool {
        v == self.active || self.grace_version() == Some(v)
    }

    /// Network-wide, epoch-bound flag-day cutover (never per-Guard, never
    /// mid-epoch — `at_epoch` is the coordinated activation epoch,
    /// supplied by the caller, e.g. from PG-5's administrative/consensus
    /// mechanism). The previously active version becomes the grace
    /// version; `new_version` becomes active.
    ///
    /// Rejects any `new_version` that is not strictly greater than every
    /// version ever activated — a rollback must therefore always be
    /// expressed as a new, higher version number, never a reactivation of
    /// an old tag.
    pub fn activate(
        &mut self,
        new_version: ProtocolVersion,
        at_epoch: u64,
    ) -> Result<(), VersionError> {
        if new_version.0 <= self.highest_ever {
            return Err(VersionError::NotMonotonicallyNewer);
        }
        self.grace = Some(GraceEntry {
            version: self.active,
            since_epoch: at_epoch,
        });
        self.active = new_version;
        self.highest_ever = new_version.0;
        Ok(())
    }

    /// Ends the grace window once `n_grace` epochs have elapsed since
    /// activation — a DEV_TEST_ONLY-configurable bound, shared in
    /// structural class with P8's own retention `n_grace`. After this,
    /// the prior version is no longer valid for redemption either, and
    /// any material still signed under it becomes permanently
    /// unredeemable (which is why P8's own retention sweep must complete,
    /// or escalate to `QUARANTINED`, before this is called for the
    /// corresponding epoch in a real deployment — not enforced here,
    /// since that ordering is an operational concern, not a type-level
    /// one).
    pub fn expire_grace(&mut self, current_epoch: u64, n_grace: u64) {
        if let Some(g) = self.grace {
            if current_epoch >= g.since_epoch + n_grace {
                self.grace = None;
            }
        }
    }

    /// Full-fidelity snapshot for durable persistence (see
    /// `super::recovery`). All three fields are load-bearing for
    /// restart-safety and must round-trip exactly: `highest_ever` is what
    /// makes a post-restart `activate` call still reject a version at or
    /// below anything ever activated before the crash — forgetting it
    /// would let a restart reopen the exact downgrade path `activate`
    /// exists to close. `active`/`grace` (with `grace`'s own
    /// `since_epoch`) must round-trip too, or a restart could either
    /// silently lose the still-valid grace-redemption window or forget
    /// which version is actually active for new increments.
    pub fn snapshot(&self) -> VersionPolicySnapshot {
        VersionPolicySnapshot {
            active: self.active,
            grace: self.grace.map(|g| (g.version, g.since_epoch)),
            highest_ever: self.highest_ever,
        }
    }

    pub fn restore(snapshot: VersionPolicySnapshot) -> Self {
        Self {
            active: snapshot.active,
            grace: snapshot.grace.map(|(version, since_epoch)| GraceEntry {
                version,
                since_epoch,
            }),
            highest_ever: snapshot.highest_ever,
        }
    }
}

/// Durable snapshot of network-wide [`VersionPolicy`] state. See
/// [`VersionPolicy::snapshot`] for why every field here is required, not
/// optional, for restart-safety.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VersionPolicySnapshot {
    pub active: ProtocolVersion,
    /// `(version, since_epoch)` — the flattened form of the private
    /// `GraceEntry`, since that type has no reason to be `pub` beyond this
    /// one round trip.
    pub grace: Option<(ProtocolVersion, u64)>,
    pub highest_ever: u16,
}

/// Convenience set for validators that need to answer "is this version
/// known at all" without caring about new-vs-redemption eligibility
/// (e.g. rejecting a completely unrecognized future version outright).
pub fn known_versions(policy: &VersionPolicy) -> BTreeSet<ProtocolVersion> {
    let mut s = BTreeSet::new();
    s.insert(policy.active_version());
    if let Some(g) = policy.grace_version() {
        s.insert(g);
    }
    s
}
