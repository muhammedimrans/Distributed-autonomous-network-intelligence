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

pub use consensus::{ConsensusDocument, PARAM_DEFAULTS};
pub use observation::{
    fresh_consensus_hash, fresh_consensus_tip, live_consensus_freshness, live_consensus_tip,
    previous_period_fallback, ConsensusTip, EquivocationDetected, ObservationSource,
    ObservedConsensusHashes,
};
#[cfg(any(test, feature = "dev-fixtures", feature = "internals"))]
pub use trust::DEV_DIRAUTH_ENV;
pub use trust::{TrustedAuthoritySet, MAX_CLOCK_SKEW_SECS};
pub use verify::{verify_consensus_raw, ConsensusVerifyError};
pub use vote::RelayNetworkInfo;

/// Accept loop shared by the authority services. Each connection gets its own
/// task and at most [`CONN_TIMEOUT`], so an idle peer cannot hold a file
/// handle forever, and a failed `accept` (typically: out of handles) is
/// retried instead of ending the service.
#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
pub(crate) fn serve<H, Fut>(
    listener: tokio::net::TcpListener,
    handler: H,
) -> tokio::task::JoinHandle<()>
where
    H: Fn(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((conn, _)) => {
                    tokio::spawn(tokio::time::timeout(CONN_TIMEOUT, handler(conn)));
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
    })
}

#[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
const CONN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
