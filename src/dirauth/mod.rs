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

pub use consensus::{
    aggregate, AggregateContext, AggregateError, ConsensusDocument, PARAM_DEFAULTS,
};
pub use intake::{ingest_relay_descriptor, IntakeError};
pub use observation::{
    fresh_consensus_hash, live_consensus_freshness, live_consensus_tip, new_consensus_freshness,
    new_consensus_tip, ConsensusFreshness, EquivocationDetected, ObservationSource,
    ObservedConsensusHashes, ConsensusTip,
};
pub use sr::{
    aggregate_shared_random, commit_reveal_from_rn, SrCommit, SrReveal,
    SHARED_RANDOM_PLACEHOLDER as SR_PLACEHOLDER,
};
pub use trust::{
    TrustedAuthority, TrustedAuthoritySet, TrustRootsError, DEV_DIRAUTH_ENV,
    MAX_CLOCK_SKEW_SECS, MAX_CONSENSUS_BYTES, MAX_PERIOD_JUMP,
};
pub use verify::{verify_consensus, verify_consensus_raw, ConsensusVerifyError};
pub use vote::{ConsensusVote, ConsensusVoteContent, RelayNetworkInfo};
