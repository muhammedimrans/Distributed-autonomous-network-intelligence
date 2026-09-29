//! Directory Authority modules — Phase 2 Part 2.
//!
//! Aggregation rules: ADR 0005. Vote / consensus schemas: architecture §2.3.

pub mod consensus;
pub mod intake;
pub mod observation;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod relay_admission;
pub mod sr;
pub mod trust;
pub mod verify;
pub mod vote;

/// PG-5 administrative-DA and trust-anchor process stack — see each
/// module's own doc comment. Reachable under two features: `dev-fixtures`
/// (dev/test harness, also unlocks fixture-seeded keys/rosters) and
/// `authority-live` (production-capable build — real key material only,
/// no fixture shortcuts outside `cfg(test)`) — see ADR 0034
/// (`document/decisions/0034-authenticated-relay-descriptor-publication.md`).
/// Production headcounts, key custody, and rate-limit *numeric defaults*
/// remain governance-gated (see `document/V3_MASTER.md`'s PG-5
/// governance-decision-package entries); the *mechanism* itself is what
/// ADR 0034 promotes out of dev-fixtures-only.
pub mod attribution;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod dev_admin_da;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod dev_measure;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod dev_pg5_config;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod dev_pg5_process;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod dev_pg5_service;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod dev_trust_anchor;
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub mod enrollment_review;

pub use consensus::{
    aggregate, AggregateContext, AggregateError, ConsensusDocument, PARAM_DEFAULTS,
};
pub use intake::{ingest_relay_descriptor, IntakeError};
pub use observation::{
    fresh_consensus_hash, fresh_consensus_tip, live_consensus_freshness, live_consensus_tip,
    new_consensus_freshness, new_consensus_tip, ConsensusFreshness, ConsensusTip,
    EquivocationDetected, ObservationSource, ObservedConsensusHashes,
};
pub use sr::{
    aggregate_shared_random, commit_reveal_from_rn, SrCommit, SrReveal,
    SHARED_RANDOM_PLACEHOLDER as SR_PLACEHOLDER,
};
pub use trust::{
    TrustRootsError, TrustedAuthority, TrustedAuthoritySet, DEV_DIRAUTH_ENV, MAX_CLOCK_SKEW_SECS,
    MAX_CONSENSUS_BYTES, MAX_PERIOD_JUMP,
};
pub use verify::{verify_consensus, verify_consensus_raw, ConsensusVerifyError};
pub use vote::{ConsensusVote, ConsensusVoteContent, RelayNetworkInfo};
