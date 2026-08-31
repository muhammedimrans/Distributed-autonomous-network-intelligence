//! Directory Authority modules — Phase 2 Part 2.
//!
//! Aggregation rules: ADR 0005. Vote / consensus schemas: architecture §2.3.

pub mod consensus;
pub mod intake;
pub mod observation;
pub mod sr;
pub mod trust;
pub mod verify;
pub mod vote;

/// PG-5 dev/test administrative-DA and trust-anchor harness — see each
/// module's own doc comment. NOT production PG-5; production headcounts,
/// key custody, and rate-limit policy remain governance-gated (see
/// `document/V3_MASTER.md`'s PG-5 governance-decision-package entries).
#[cfg(feature = "dev-fixtures")]
pub mod dev_admin_da;
#[cfg(feature = "dev-fixtures")]
pub mod dev_measure;
#[cfg(feature = "dev-fixtures")]
pub mod dev_pg5_config;
#[cfg(feature = "dev-fixtures")]
pub mod dev_pg5_process;
#[cfg(feature = "dev-fixtures")]
pub mod dev_pg5_service;
#[cfg(feature = "dev-fixtures")]
pub mod dev_trust_anchor;

pub use consensus::{
    aggregate, AggregateContext, AggregateError, ConsensusDocument, PARAM_DEFAULTS,
};
pub use intake::{ingest_relay_descriptor, IntakeError};
pub use observation::{
    fresh_consensus_hash, live_consensus_freshness, live_consensus_tip, new_consensus_freshness,
    new_consensus_tip, ConsensusFreshness, ConsensusTip, EquivocationDetected, ObservationSource,
    ObservedConsensusHashes,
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
