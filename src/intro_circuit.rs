//! R10A-4 — Introduction circuit framework for hidden-service anonymity.
#![allow(dead_code)]
//!
//! An introduction circuit is a 3-hop Sphinx circuit that the hidden service
//! maintains to the introduction point (IP) relay. When a client wants to
//! contact the service, it sends an INTRODUCE1 cell inbound on the IP relay's
//! reverse circuit.
//!
//! **Current status (R10A):** Types and interface contracts only.
//! Full Sphinx circuit construction is deferred to Release 11 (requires
//! per-HS circuit allocation in the multipath pool).
//!
//! ## Design invariants
//!
//! 1. Each introduction point has exactly one `IntroCircuit`.
//! 2. An `IntroCircuit` is never shared between services.
//! 3. Circuit IDs are locally unique per daemon instance (wrapping u32).
//! 4. An intro circuit in `State::Failed` must be rebuilt before use.
//! 5. The `IntroCircuitManager` is the sole owner of all `IntroCircuit` instances;
//!    callers receive a non-owning `IntroCircuitRef`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ── Constants ─────────────────────────────────────────────────────────────────

/// Maximum time to wait for an intro circuit to reach `State::Ready`.
pub const INTRO_CIRCUIT_BUILD_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a `State::Ready` intro circuit is kept alive without any INTRODUCE1
/// cells arriving before it is refreshed.
pub const INTRO_CIRCUIT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum number of simultaneous intro circuits per hidden service.
/// Matches the Tor specification minimum of 3, maximum of 10.
pub const MAX_INTRO_CIRCUITS_PER_SERVICE: usize = 3;

/// Number of hops in an introduction circuit (guard + mix + intro-point relay).
pub const INTRO_CIRCUIT_HOPS: usize = 3;

// ── State ─────────────────────────────────────────────────────────────────────

/// Lifecycle state of an introduction circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntroCircuitState {
    /// Circuit cells have been sent; waiting for acknowledgement from the IP relay.
    Building,
    /// IP relay has acknowledged the INTRODUCE_REGISTER; circuit is live.
    Ready,
    /// Circuit build failed or was torn down; the manager should replace it.
    Failed(String),
}

// ── IntroCircuitRequest ───────────────────────────────────────────────────────

/// Parameters required to build an introduction circuit to a specific relay.
#[derive(Clone, Debug)]
pub struct IntroCircuitRequest {
    /// Ed25519 public key of the target introduction point relay.
    pub relay_signing_pk: [u8; 32],
    /// X25519 public key of the target relay (for Sphinx header construction).
    pub relay_x25519_pk: [u8; 32],
    /// Routable address of the target relay ("ip:port").
    pub relay_address: String,
    /// Ed25519 service signing key used to authenticate INTRODUCE_REGISTER.
    pub service_signing_pk: [u8; 32],
    /// Intro auth public key (per-circuit, used in INTRODUCE2 tag computation).
    pub intro_auth_pk: [u8; 32],
    /// Guard hop spec (R10C: real Sphinx circuit). None → `InsufficientNodes`.
    pub guard_spec: Option<crate::hs_circuit::HsHopSpec>,
    /// Mix hop spec (3-hop circuit). None → `InsufficientNodes` unless vanguard specs are set.
    pub mix_spec: Option<crate::hs_circuit::HsHopSpec>,
    /// R12: L2 vanguard hop spec. When both l2 and l3 are Some, a 4-hop circuit is
    /// built (guard → L2 → L3 → intro-point) and mix_spec is ignored.
    pub l2_vanguard_spec: Option<crate::hs_circuit::HsHopSpec>,
    /// R12: L3 vanguard hop spec. See `l2_vanguard_spec`.
    pub l3_vanguard_spec: Option<crate::hs_circuit::HsHopSpec>,
}

// ── IntroCircuit ──────────────────────────────────────────────────────────────

/// A single introduction circuit to one introduction point relay.
#[derive(Debug)]
pub struct IntroCircuit {
    /// Local circuit identifier (unique per daemon process, not shared on wire).
    pub circuit_id: u32,
    /// Parameters used to build this circuit.
    pub request: IntroCircuitRequest,
    /// Current lifecycle state.
    pub state: IntroCircuitState,
    /// Wall-clock time when this circuit was created.
    pub created_at: Instant,
    /// Wall-clock time of the last INTRODUCE1 cell forwarded on this circuit.
    pub last_used: Instant,
    /// Number of INTRODUCE1 cells successfully forwarded on this circuit.
    pub introduce1_count: u64,
    /// The live Sphinx circuit to the intro relay (None until build_circuit succeeds).
    pub hs_circuit: Option<std::sync::Arc<crate::hs_circuit::HsSphinxCircuit>>,
}

impl IntroCircuit {
    pub fn new(circuit_id: u32, request: IntroCircuitRequest) -> Self {
        let now = Instant::now();
        Self {
            circuit_id,
            request,
            state: IntroCircuitState::Building,
            created_at: now,
            last_used: now,
            introduce1_count: 0,
            hs_circuit: None,
        }
    }

    /// Create a circuit that is already in the `Ready` state.
    ///
    /// Used by the daemon after `build_hs_circuit()` + INTRODUCE_REGISTER
    /// acknowledgement, so the manager can skip the `Building` phase.
    pub fn new_ready(circuit_id: u32, request: IntroCircuitRequest) -> Self {
        let now = Instant::now();
        Self {
            circuit_id,
            request,
            state: IntroCircuitState::Ready,
            created_at: now,
            last_used: now,
            introduce1_count: 0,
            hs_circuit: None,
        }
    }

    /// Create a `Ready` circuit that holds the live `HsSphinxCircuit`.
    ///
    /// Called by `IntroCircuitManager::build_circuit()` after a successful
    /// 3-hop PQ handshake so the circuit is retained for `send_hs_message()`.
    pub fn new_ready_with_circuit(
        circuit_id: u32,
        request: IntroCircuitRequest,
        hsc: crate::hs_circuit::HsSphinxCircuit,
    ) -> Self {
        let now = Instant::now();
        Self {
            circuit_id,
            request,
            state: IntroCircuitState::Ready,
            created_at: now,
            last_used: now,
            introduce1_count: 0,
            hs_circuit: Some(std::sync::Arc::new(hsc)),
        }
    }

    /// Return a snapshot of the inner `HsSphinxCircuit` for async use.
    /// Returns `None` if the circuit was not built with a live Sphinx circuit.
    pub fn snapshot_hs_circuit(&self) -> Option<crate::hs_circuit::HsSphinxCircuit> {
        self.hs_circuit.as_ref().map(|hsc| hsc.snapshot())
    }

    /// Record a forwarded INTRODUCE1 cell and update `last_used`.
    pub fn record_introduce1(&mut self) {
        self.introduce1_count += 1;
        self.last_used = Instant::now();
    }

    /// Returns true if this circuit is ready to forward INTRODUCE1 cells.
    pub fn is_ready(&self) -> bool {
        self.state == IntroCircuitState::Ready
    }

    /// Returns true if this circuit has been idle for longer than
    /// `INTRO_CIRCUIT_IDLE_TIMEOUT` and should be refreshed.
    pub fn is_idle(&self) -> bool {
        self.last_used.elapsed() > INTRO_CIRCUIT_IDLE_TIMEOUT
    }

    /// Returns true if this circuit has exceeded the build timeout while still
    /// in the `Building` state and should be considered failed.
    pub fn build_timed_out(&self) -> bool {
        matches!(self.state, IntroCircuitState::Building)
            && self.created_at.elapsed() > INTRO_CIRCUIT_BUILD_TIMEOUT
    }
}

// ── IntroCircuitRef ───────────────────────────────────────────────────────────

/// Non-owning reference to an `IntroCircuit` inside the manager.
pub type IntroCircuitRef = Arc<Mutex<IntroCircuit>>;

// ── IntroCircuitBuildError ────────────────────────────────────────────────────

/// Reason an intro circuit could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntroCircuitBuildError {
    /// No suitable guard/mix nodes available for Sphinx path.
    InsufficientNodes,
    /// UDP connection to the relay's Sphinx port failed.
    ConnectionFailed(String),
    /// Sphinx key exchange with a hop failed.
    HandshakeFailed,
    /// The relay rejected the INTRODUCE_REGISTER message.
    RegisterRejected(String),
    /// Circuit build timed out before reaching `State::Ready`.
    Timeout,
}

impl std::fmt::Display for IntroCircuitBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientNodes => write!(f, "insufficient relay nodes for intro circuit"),
            Self::ConnectionFailed(s) => write!(f, "connection failed: {}", s),
            Self::HandshakeFailed => write!(f, "Sphinx handshake failed"),
            Self::RegisterRejected(s) => write!(f, "INTRODUCE_REGISTER rejected: {}", s),
            Self::Timeout => write!(f, "intro circuit build timed out"),
        }
    }
}

// ── IntroCircuitManager ───────────────────────────────────────────────────────

/// Manages the set of introduction circuits for a single hidden service.
///
/// Callers interact with the manager through `IntroCircuitRef` handles.
/// The manager owns all circuits and is responsible for:
/// - Building new circuits when the pool is below `MAX_INTRO_CIRCUITS_PER_SERVICE`.
/// - Detecting and replacing failed or timed-out circuits.
/// - Evicting idle circuits that have been superseded.
pub struct IntroCircuitManager {
    /// Service pubkey these circuits belong to.
    pub service_pubkey: [u8; 32],
    /// Live and building circuits.
    circuits: Mutex<Vec<IntroCircuitRef>>,
    /// Monotonically increasing circuit ID counter.
    next_id: Mutex<u32>,
}

impl IntroCircuitManager {
    pub fn new(service_pubkey: [u8; 32]) -> Self {
        Self {
            service_pubkey,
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

    /// Attempt to build a new intro circuit to the given relay.
    ///
    /// Performs a real 3-hop PQ hybrid handshake using `build_hs_circuit()`.
    /// `request.guard_spec` and `request.mix_spec` must be `Some(_)`; if either
    /// is `None` the call fails with `InsufficientNodes`.
    pub async fn build_circuit(
        &self,
        request: IntroCircuitRequest,
    ) -> Result<IntroCircuitRef, IntroCircuitBuildError> {
        let guard = request
            .guard_spec
            .clone()
            .ok_or(IntroCircuitBuildError::InsufficientNodes)?;
        let ip_spec = crate::hs_circuit::HsHopSpec::unauthenticated(
            &request.relay_address,
            request.relay_x25519_pk,
        );
        // R12: 4-hop vanguard circuit when both L2 and L3 specs are present.
        let hops = if let (Some(l2), Some(l3)) = (
            request.l2_vanguard_spec.clone(),
            request.l3_vanguard_spec.clone(),
        ) {
            vec![guard, l2, l3, ip_spec]
        } else {
            let mix = request
                .mix_spec
                .clone()
                .ok_or(IntroCircuitBuildError::InsufficientNodes)?;
            vec![guard, mix, ip_spec]
        };
        let params = crate::hs_circuit::HsCircuitBuildParams { hops };
        let id = self.allocate_id();
        crate::hs_circuit::build_hs_circuit(params, id)
            .await
            .map(|hsc| {
                let circuit = IntroCircuit::new_ready_with_circuit(id, request, hsc);
                self.register(circuit)
            })
            .map_err(|e| match e {
                crate::hs_circuit::HsCircuitBuildError::Timeout => IntroCircuitBuildError::Timeout,
                crate::hs_circuit::HsCircuitBuildError::ConnectionFailed(s) => {
                    IntroCircuitBuildError::ConnectionFailed(s)
                }
                crate::hs_circuit::HsCircuitBuildError::HandshakeFailed(_s) => {
                    IntroCircuitBuildError::HandshakeFailed
                }
                crate::hs_circuit::HsCircuitBuildError::InvalidParams(s) => {
                    IntroCircuitBuildError::ConnectionFailed(s)
                }
            })
    }

    /// Register a pre-built intro circuit as immediately `Ready`.
    ///
    /// Called by the daemon after `build_hs_circuit()` completes and the
    /// INTRODUCE_REGISTER acknowledgement has been received from the relay.
    /// Returns a shared reference to the inserted circuit.
    pub fn register_ready(&self, circuit: IntroCircuit) -> IntroCircuitRef {
        self.register(circuit)
    }

    /// Insert any `IntroCircuit` (any state) into the pool.
    ///
    /// Lower-level than `register_ready`; used by tests and daemon code that
    /// needs to inject circuits in states other than `Ready`.
    pub fn register(&self, circuit: IntroCircuit) -> IntroCircuitRef {
        let cref = Arc::new(Mutex::new(circuit));
        self.circuits.lock().unwrap().push(cref.clone());
        cref
    }

    /// Return the number of circuits currently tracked (any state).
    pub fn circuit_count(&self) -> usize {
        self.circuits.lock().unwrap().len()
    }

    /// Alias for `circuit_count()`.
    pub fn len(&self) -> usize {
        self.circuit_count()
    }

    /// Returns true if the manager tracks no circuits.
    pub fn is_empty(&self) -> bool {
        self.circuit_count() == 0
    }

    /// Return all circuits currently in `State::Ready`.
    pub fn ready_circuits(&self) -> Vec<IntroCircuitRef> {
        self.circuits
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.lock().unwrap().is_ready())
            .cloned()
            .collect()
    }

    /// Evict circuits that have failed or build-timed-out.
    pub fn sweep_failed(&self) {
        let mut circuits = self.circuits.lock().unwrap();
        circuits.retain(|c| {
            let guard = c.lock().unwrap();
            !matches!(guard.state, IntroCircuitState::Failed(_)) && !guard.build_timed_out()
        });
    }

    /// Evict circuits that are ready but idle beyond `INTRO_CIRCUIT_IDLE_TIMEOUT`.
    pub fn sweep_idle(&self) {
        let mut circuits = self.circuits.lock().unwrap();
        circuits.retain(|c| {
            let guard = c.lock().unwrap();
            !guard.is_idle()
        });
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_request() -> IntroCircuitRequest {
        IntroCircuitRequest {
            relay_signing_pk: [0x01u8; 32],
            relay_x25519_pk: [0x02u8; 32],
            relay_address: "10.0.0.1:9001".to_string(),
            service_signing_pk: [0x03u8; 32],
            intro_auth_pk: [0x04u8; 32],
            guard_spec: None,
            mix_spec: None,
            l2_vanguard_spec: None,
            l3_vanguard_spec: None,
        }
    }

    #[test]
    fn intro_circuit_starts_in_building_state() {
        let c = IntroCircuit::new(1, make_request());
        assert_eq!(c.state, IntroCircuitState::Building);
        assert!(!c.is_ready());
    }

    #[test]
    fn intro_circuit_is_ready_when_state_ready() {
        let mut c = IntroCircuit::new(2, make_request());
        c.state = IntroCircuitState::Ready;
        assert!(c.is_ready());
    }

    #[test]
    fn intro_circuit_build_timeout_not_triggered_immediately() {
        let c = IntroCircuit::new(3, make_request());
        // A freshly-created circuit has not yet timed out.
        assert!(!c.build_timed_out());
    }

    #[test]
    fn intro_circuit_not_idle_immediately() {
        let c = IntroCircuit::new(4, make_request());
        assert!(!c.is_idle());
    }

    #[tokio::test]
    async fn build_circuit_with_no_specs_returns_insufficient_nodes() {
        let mgr = IntroCircuitManager::new([0u8; 32]);
        // guard_spec and mix_spec are both None → InsufficientNodes
        let err = mgr.build_circuit(make_request()).await.unwrap_err();
        assert_eq!(err, IntroCircuitBuildError::InsufficientNodes);
    }

    #[test]
    fn manager_starts_with_zero_circuits() {
        let mgr = IntroCircuitManager::new([0u8; 32]);
        assert_eq!(mgr.circuit_count(), 0);
        assert!(mgr.ready_circuits().is_empty());
    }

    #[test]
    fn sweep_failed_removes_failed_circuit() {
        let mgr = IntroCircuitManager::new([0u8; 32]);
        // Directly insert a failed circuit.
        let mut c = IntroCircuit::new(mgr.allocate_id(), make_request());
        c.state = IntroCircuitState::Failed("test error".to_string());
        let cref = Arc::new(Mutex::new(c));
        mgr.circuits.lock().unwrap().push(cref);
        assert_eq!(mgr.circuit_count(), 1);

        mgr.sweep_failed();
        assert_eq!(
            mgr.circuit_count(),
            0,
            "failed circuit must be evicted by sweep_failed"
        );
    }

    #[test]
    fn sweep_failed_keeps_ready_circuit() {
        let mgr = IntroCircuitManager::new([0u8; 32]);
        let mut c = IntroCircuit::new(mgr.allocate_id(), make_request());
        c.state = IntroCircuitState::Ready;
        mgr.circuits.lock().unwrap().push(Arc::new(Mutex::new(c)));
        mgr.sweep_failed();
        assert_eq!(
            mgr.circuit_count(),
            1,
            "ready circuit must survive sweep_failed"
        );
    }

    #[test]
    fn error_display_insufficient_nodes() {
        let e = IntroCircuitBuildError::InsufficientNodes;
        assert!(e.to_string().contains("insufficient"));
    }

    #[test]
    fn max_intro_circuits_constant() {
        assert_eq!(MAX_INTRO_CIRCUITS_PER_SERVICE, 3);
    }

    #[test]
    fn intro_circuit_hops_constant() {
        assert_eq!(INTRO_CIRCUIT_HOPS, 3);
    }

    #[test]
    fn allocate_id_increments() {
        let mgr = IntroCircuitManager::new([0u8; 32]);
        let id1 = mgr.allocate_id();
        let id2 = mgr.allocate_id();
        let id3 = mgr.allocate_id();
        assert!(id2 > id1);
        assert!(id3 > id2);
    }
}
