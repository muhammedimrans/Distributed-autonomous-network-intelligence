//! R10A-5 — Rendezvous circuit framework for hidden-service anonymity.
#![allow(dead_code)]
//!
//! A rendezvous circuit is a 3-hop Sphinx circuit that the CLIENT builds to
//! the rendezvous point (RP) relay before sending INTRODUCE1 to the service.
//! The RP relay holds the circuit open and, when the service's rendezvous
//! circuit arrives at the same cookie, splices the two circuits together.
//!
//! **Current status (R10A):** Types and interface contracts only.
//! Full Sphinx circuit construction to the RP relay is deferred to Release 11.
//!
//! ## Protocol sketch (Release 11 target)
//!
//! ```text
//! Client                   RP relay                  Hidden service
//!   │                         │                           │
//!   │──── Sphinx(guard→mix→RP) ────►RENDEZVOUS_ESTABLISH  │
//!   │◄─────────────────────── RENDEZVOUS_JOINED ──────────│
//!   │                         │                           │
//!   │  [send cookie in INTRODUCE1 to IP relay]            │
//!   │                         │◄── Sphinx(guard→mix→RP) ──│
//!   │                         │    RENDEZVOUS1(cookie)    │
//!   │                         │                           │
//!   │◄──────── RENDEZVOUS2(session_key) ─────────────────►│
//!   │                 RP splices circuits                  │
//! ```
//!
//! ## Design invariants
//!
//! 1. A rendezvous circuit is per-connection: one new circuit per `.zero`
//!    connection attempt.
//! 2. The cookie (`RendezvousCookie`) is 20 bytes of CSPRNG output — never
//!    reused across connections.
//! 3. The RP relay is chosen randomly from the relay pool; not the same relay
//!    as the introduction point.
//! 4. A `RendezvousCircuit` in `State::Spliced` carries live application data;
//!    the session key has been derived from RENDEZVOUS2.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::zero_dns::RendezvousCookie;

// ── Constants ─────────────────────────────────────────────────────────────────

/// Maximum time to wait for a rendezvous circuit to reach `State::Established`.
pub const RENDEZVOUS_CIRCUIT_BUILD_TIMEOUT: Duration = Duration::from_secs(30);

/// Time the RP relay holds a circuit open waiting for the service to connect,
/// before tearing it down as abandoned.
pub const RENDEZVOUS_CIRCUIT_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum time an established (spliced) rendezvous circuit can be idle before
/// the client tears it down.
pub const RENDEZVOUS_CIRCUIT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Number of hops in a client-side rendezvous circuit (guard + mix + RP).
pub const RENDEZVOUS_CIRCUIT_HOPS: usize = 3;

// ── RendezvousCircuitState ────────────────────────────────────────────────────

/// Lifecycle state of a client-side rendezvous circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RendezvousCircuitState {
    /// RENDEZVOUS_ESTABLISH sent; waiting for RENDEZVOUS_JOINED from RP.
    Building,
    /// RP has sent RENDEZVOUS_JOINED; cookie is live at the RP.
    Established,
    /// RENDEZVOUS2 received; session key derived; application data can flow.
    Spliced,
    /// Circuit torn down or build failed.
    Failed(String),
}

// ── RendezvousCircuitRequest ──────────────────────────────────────────────────

/// Parameters required to build a rendezvous circuit to a specific RP relay.
#[derive(Clone, Debug)]
pub struct RendezvousCircuitRequest {
    /// Ed25519 public key of the chosen RP relay.
    pub rp_signing_pk: [u8; 32],
    /// X25519 public key of the RP relay (Sphinx header construction).
    pub rp_x25519_pk: [u8; 32],
    /// Routable address of the RP relay ("ip:port").
    pub rp_address: String,
    /// CSPRNG-generated rendezvous cookie (never reused).
    pub cookie: RendezvousCookie,
    /// Guard hop spec (R10C: real Sphinx circuit). None → `InsufficientNodes`.
    pub guard_spec: Option<crate::hs_circuit::HsHopSpec>,
    /// Mix hop spec (3-hop circuit). None → `InsufficientNodes` unless vanguard specs are set.
    pub mix_spec: Option<crate::hs_circuit::HsHopSpec>,
    /// R12: L2 vanguard hop spec. When both l2 and l3 are Some, a 4-hop circuit is
    /// built (guard → L2 → L3 → RP) and mix_spec is ignored.
    pub l2_vanguard_spec: Option<crate::hs_circuit::HsHopSpec>,
    /// R12: L3 vanguard hop spec. See `l2_vanguard_spec`.
    pub l3_vanguard_spec: Option<crate::hs_circuit::HsHopSpec>,
}

// ── RendezvousCircuit ─────────────────────────────────────────────────────────

/// A single client-side rendezvous circuit to one RP relay.
#[derive(Debug)]
pub struct RendezvousCircuit {
    /// Local circuit identifier (unique per daemon process, not shared on wire).
    pub circuit_id: u32,
    /// Parameters used to build this circuit.
    pub request: RendezvousCircuitRequest,
    /// Current lifecycle state.
    pub state: RendezvousCircuitState,
    /// Wall-clock time when this circuit was created.
    pub created_at: Instant,
    /// Shared session key derived from RENDEZVOUS2 (zeroed until `Spliced`).
    pub session_key: [u8; 32],
    /// The live Sphinx circuit to the RP relay (None until build_circuit succeeds).
    pub hs_circuit: Option<std::sync::Arc<crate::hs_circuit::HsSphinxCircuit>>,
}

impl RendezvousCircuit {
    pub fn new(circuit_id: u32, request: RendezvousCircuitRequest) -> Self {
        Self {
            circuit_id,
            request,
            state: RendezvousCircuitState::Building,
            created_at: Instant::now(),
            session_key: [0u8; 32],
            hs_circuit: None,
        }
    }

    /// Create a circuit already in the `Established` state.
    ///
    /// Called after `build_hs_circuit()` + `RENDEZVOUS_ESTABLISH` / `RENDEZVOUS_JOINED`
    /// exchange, so the pool can skip the `Building` phase.
    pub fn new_established(circuit_id: u32, request: RendezvousCircuitRequest) -> Self {
        Self {
            circuit_id,
            request,
            state: RendezvousCircuitState::Established,
            created_at: Instant::now(),
            session_key: [0u8; 32],
            hs_circuit: None,
        }
    }

    /// Create an `Established` circuit that holds the live `HsSphinxCircuit`.
    pub fn new_established_with_circuit(
        circuit_id: u32,
        request: RendezvousCircuitRequest,
        hsc: crate::hs_circuit::HsSphinxCircuit,
    ) -> Self {
        Self {
            circuit_id,
            request,
            state: RendezvousCircuitState::Established,
            created_at: Instant::now(),
            session_key: [0u8; 32],
            hs_circuit: Some(std::sync::Arc::new(hsc)),
        }
    }

    /// Return a snapshot of the inner `HsSphinxCircuit` for async use.
    pub fn snapshot_hs_circuit(&self) -> Option<crate::hs_circuit::HsSphinxCircuit> {
        self.hs_circuit.as_ref().map(|hsc| hsc.snapshot())
    }

    /// Returns true if RENDEZVOUS_JOINED has been received and the cookie is
    /// live at the RP.
    pub fn is_established(&self) -> bool {
        matches!(
            self.state,
            RendezvousCircuitState::Established | RendezvousCircuitState::Spliced
        )
    }

    /// Returns true if the circuit is fully spliced and carrying application data.
    pub fn is_spliced(&self) -> bool {
        self.state == RendezvousCircuitState::Spliced
    }

    /// Returns true if the build has timed out while in `Building` state.
    pub fn build_timed_out(&self) -> bool {
        matches!(self.state, RendezvousCircuitState::Building)
            && self.created_at.elapsed() > RENDEZVOUS_CIRCUIT_BUILD_TIMEOUT
    }

    /// Returns true if the circuit has been established but the service has not
    /// joined before `RENDEZVOUS_CIRCUIT_WAIT_TIMEOUT`.
    pub fn wait_timed_out(&self) -> bool {
        matches!(self.state, RendezvousCircuitState::Established)
            && self.created_at.elapsed() > RENDEZVOUS_CIRCUIT_WAIT_TIMEOUT
    }

    /// Transition to `Spliced` and install the session key from RENDEZVOUS2.
    pub fn splice(&mut self, session_key: [u8; 32]) {
        self.state = RendezvousCircuitState::Spliced;
        self.session_key = session_key;
    }
}

// ── RendezvousCircuitRef ──────────────────────────────────────────────────────

/// Non-owning reference to a `RendezvousCircuit` inside the manager.
pub type RendezvousCircuitRef = Arc<Mutex<RendezvousCircuit>>;

// ── RendezvousCircuitBuildError ───────────────────────────────────────────────

/// Reason a rendezvous circuit could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RendezvousCircuitBuildError {
    /// No suitable guard/mix nodes available for Sphinx path.
    InsufficientNodes,
    /// UDP connection to the RP relay's Sphinx port failed.
    ConnectionFailed(String),
    /// Sphinx key exchange with a hop failed.
    HandshakeFailed,
    /// The RP relay rejected the RENDEZVOUS_ESTABLISH message.
    EstablishRejected(String),
    /// Circuit build timed out before reaching `State::Established`.
    Timeout,
    /// The service's RENDEZVOUS1 did not arrive within `RENDEZVOUS_CIRCUIT_WAIT_TIMEOUT`.
    WaitTimeout,
}

impl std::fmt::Display for RendezvousCircuitBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientNodes => write!(f, "insufficient relay nodes for rendezvous circuit"),
            Self::ConnectionFailed(s) => write!(f, "connection failed: {}", s),
            Self::HandshakeFailed => write!(f, "Sphinx handshake failed"),
            Self::EstablishRejected(s) => write!(f, "RENDEZVOUS_ESTABLISH rejected: {}", s),
            Self::Timeout => write!(f, "rendezvous circuit build timed out"),
            Self::WaitTimeout => write!(f, "service did not join within wait timeout"),
        }
    }
}

// ── RendezvousCircuitPool ─────────────────────────────────────────────────────

/// Manages a pool of in-flight rendezvous circuits for one client session.
///
/// A fresh `RendezvousCircuit` is created for each `.zero` connection attempt.
/// Once the circuit reaches `Spliced`, application data flows; when the
/// connection closes, the circuit is removed from the pool.
pub struct RendezvousCircuitPool {
    circuits: Mutex<Vec<RendezvousCircuitRef>>,
    next_id: Mutex<u32>,
}

impl RendezvousCircuitPool {
    pub fn new() -> Self {
        Self {
            circuits: Mutex::new(Vec::new()),
            next_id: Mutex::new(1),
        }
    }

    fn allocate_id(&self) -> u32 {
        let mut id = self.next_id.lock().unwrap();
        let v = *id;
        *id = id.wrapping_add(1);
        v
    }

    /// Attempt to build a rendezvous circuit to the given RP relay.
    ///
    /// Performs a real 3-hop PQ hybrid handshake using `build_hs_circuit()`.
    /// `request.guard_spec` and `request.mix_spec` must be `Some(_)`; if either
    /// is `None` the call fails with `InsufficientNodes`.
    pub async fn build_circuit(
        &self,
        request: RendezvousCircuitRequest,
    ) -> Result<RendezvousCircuitRef, RendezvousCircuitBuildError> {
        let guard = request
            .guard_spec
            .clone()
            .ok_or(RendezvousCircuitBuildError::InsufficientNodes)?;
        let rp_spec = crate::hs_circuit::HsHopSpec::unauthenticated(
            &request.rp_address,
            request.rp_x25519_pk,
        );
        // R12: 4-hop vanguard circuit when both L2 and L3 specs are present.
        let hops = if let (Some(l2), Some(l3)) = (
            request.l2_vanguard_spec.clone(),
            request.l3_vanguard_spec.clone(),
        ) {
            vec![guard, l2, l3, rp_spec]
        } else {
            let mix = request
                .mix_spec
                .clone()
                .ok_or(RendezvousCircuitBuildError::InsufficientNodes)?;
            vec![guard, mix, rp_spec]
        };
        let params = crate::hs_circuit::HsCircuitBuildParams { hops };
        let id = self.allocate_id();
        crate::hs_circuit::build_hs_circuit(params, id)
            .await
            .map(|hsc| {
                let circuit = RendezvousCircuit::new_established_with_circuit(id, request, hsc);
                self.register(circuit)
            })
            .map_err(|e| match e {
                crate::hs_circuit::HsCircuitBuildError::Timeout => {
                    RendezvousCircuitBuildError::Timeout
                }
                crate::hs_circuit::HsCircuitBuildError::ConnectionFailed(s) => {
                    RendezvousCircuitBuildError::ConnectionFailed(s)
                }
                crate::hs_circuit::HsCircuitBuildError::HandshakeFailed(_s) => {
                    RendezvousCircuitBuildError::HandshakeFailed
                }
                crate::hs_circuit::HsCircuitBuildError::InvalidParams(s) => {
                    RendezvousCircuitBuildError::ConnectionFailed(s)
                }
            })
    }

    /// Register a pre-built rendezvous circuit as immediately `Established`.
    ///
    /// Called by the client after `build_hs_circuit()` + `RENDEZVOUS_ESTABLISH` /
    /// `RENDEZVOUS_JOINED` handshake with the RP relay. Returns a shared reference.
    pub fn register_established(&self, circuit: RendezvousCircuit) -> RendezvousCircuitRef {
        self.register(circuit)
    }

    /// Insert any `RendezvousCircuit` (any state) into the pool.
    ///
    /// Lower-level than `register_established`; used by tests and daemon code
    /// that need to inject circuits in states other than `Established`.
    pub fn register(&self, circuit: RendezvousCircuit) -> RendezvousCircuitRef {
        let cref = Arc::new(Mutex::new(circuit));
        self.circuits.lock().unwrap().push(cref.clone());
        cref
    }

    /// Return the total number of circuits in the pool (any state).
    pub fn len(&self) -> usize {
        self.circuits.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Find a circuit by its rendezvous cookie. Returns `None` if no match.
    pub fn find_by_cookie(&self, cookie: &RendezvousCookie) -> Option<RendezvousCircuitRef> {
        self.circuits
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.lock().unwrap().request.cookie == *cookie)
            .cloned()
    }

    /// Remove circuits that have failed or timed out.
    pub fn sweep_failed(&self) {
        let mut circuits = self.circuits.lock().unwrap();
        circuits.retain(|c| {
            let guard = c.lock().unwrap();
            !matches!(guard.state, RendezvousCircuitState::Failed(_))
                && !guard.build_timed_out()
                && !guard.wait_timed_out()
        });
    }
}

impl Default for RendezvousCircuitPool {
    fn default() -> Self {
        Self::new()
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cookie() -> RendezvousCookie {
        let mut c = [0u8; 32];
        for (i, b) in c.iter_mut().enumerate() {
            *b = i as u8;
        }
        RendezvousCookie(c)
    }

    fn make_request() -> RendezvousCircuitRequest {
        RendezvousCircuitRequest {
            rp_signing_pk: [0x10u8; 32],
            rp_x25519_pk: [0x20u8; 32],
            rp_address: "10.0.0.2:9001".to_string(),
            cookie: make_cookie(),
            guard_spec: None,
            mix_spec: None,
            l2_vanguard_spec: None,
            l3_vanguard_spec: None,
        }
    }

    #[test]
    fn rendezvous_circuit_starts_in_building_state() {
        let c = RendezvousCircuit::new(1, make_request());
        assert_eq!(c.state, RendezvousCircuitState::Building);
        assert!(!c.is_established());
        assert!(!c.is_spliced());
    }

    #[test]
    fn rendezvous_circuit_is_established_after_transition() {
        let mut c = RendezvousCircuit::new(2, make_request());
        c.state = RendezvousCircuitState::Established;
        assert!(c.is_established());
        assert!(!c.is_spliced());
    }

    #[test]
    fn rendezvous_circuit_splice_sets_key_and_state() {
        let mut c = RendezvousCircuit::new(3, make_request());
        c.state = RendezvousCircuitState::Established;
        let key = [0xABu8; 32];
        c.splice(key);
        assert!(c.is_spliced());
        assert_eq!(c.session_key, key);
    }

    #[test]
    fn rendezvous_circuit_build_timeout_not_triggered_immediately() {
        let c = RendezvousCircuit::new(4, make_request());
        assert!(!c.build_timed_out());
    }

    #[test]
    fn rendezvous_circuit_wait_timeout_not_triggered_immediately() {
        let mut c = RendezvousCircuit::new(5, make_request());
        c.state = RendezvousCircuitState::Established;
        assert!(!c.wait_timed_out());
    }

    #[tokio::test]
    async fn build_circuit_with_no_specs_returns_insufficient_nodes() {
        let pool = RendezvousCircuitPool::new();
        // guard_spec and mix_spec are both None → InsufficientNodes
        let err = pool.build_circuit(make_request()).await.unwrap_err();
        assert_eq!(err, RendezvousCircuitBuildError::InsufficientNodes);
    }

    #[test]
    fn pool_starts_empty() {
        let pool = RendezvousCircuitPool::new();
        assert!(pool.is_empty());
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn find_by_cookie_returns_none_when_empty() {
        let pool = RendezvousCircuitPool::new();
        let cookie = make_cookie();
        assert!(pool.find_by_cookie(&cookie).is_none());
    }

    #[test]
    fn sweep_failed_removes_failed_circuit() {
        let pool = RendezvousCircuitPool::new();
        let mut c = RendezvousCircuit::new(pool.allocate_id(), make_request());
        c.state = RendezvousCircuitState::Failed("test".to_string());
        pool.circuits.lock().unwrap().push(Arc::new(Mutex::new(c)));
        assert_eq!(pool.len(), 1);
        pool.sweep_failed();
        assert_eq!(pool.len(), 0, "failed circuit must be evicted");
    }

    #[test]
    fn sweep_failed_keeps_established_circuit() {
        let pool = RendezvousCircuitPool::new();
        let mut c = RendezvousCircuit::new(pool.allocate_id(), make_request());
        c.state = RendezvousCircuitState::Established;
        pool.circuits.lock().unwrap().push(Arc::new(Mutex::new(c)));
        pool.sweep_failed();
        assert_eq!(
            pool.len(),
            1,
            "established circuit must survive sweep_failed"
        );
    }

    #[test]
    fn error_display_insufficient_nodes() {
        let e = RendezvousCircuitBuildError::InsufficientNodes;
        assert!(e.to_string().contains("insufficient"));
    }

    #[test]
    fn rendezvous_circuit_hops_constant() {
        assert_eq!(RENDEZVOUS_CIRCUIT_HOPS, 3);
    }

    #[test]
    fn pool_default_is_empty() {
        let pool = RendezvousCircuitPool::default();
        assert!(pool.is_empty());
    }
}
