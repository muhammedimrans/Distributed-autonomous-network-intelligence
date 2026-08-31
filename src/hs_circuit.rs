//! R10B-1/2 — HS-dedicated 3-hop Sphinx circuit builder.
//!
//! Provides `build_hs_circuit()` for building intro and rendezvous circuits.
//! The handshake protocol mirrors `daemon::build_one_circuit()` but:
//!   * is `pub` so intro/rendezvous managers can call it
#![allow(dead_code)]
#![allow(clippy::unnecessary_map_or)]
//!   * skips STUN (HS circuits don't embed a client return address)
//!   * uses circuit IDs with `HS_CIRCUIT_ID_FLAG` set to avoid VPN collisions
//!   * enforces exactly `HS_CIRCUIT_HOPS = 3` (guard + mix + exit relay)
//!
//! ## Protocol (R10B)
//!
//! R10B uses the existing 0x30 PQ hybrid handshake for each hop.
//! The 0x31 authenticated handshake (cert verification against directory key)
//! is deferred to Release 11 when the HS circuit manager integrates with the
//! directory consensus.
//!
//! ## Circuit rotation
//!
//! Introduction circuits are rotated every `HS_CIRCUIT_ROTATION_SECS` (24 h).
//! Rendezvous circuits are per-connection and torn down after `splice()`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

// ── Constants ─────────────────────────────────────────────────────────────────

/// Bit 31 is set in all HS circuit IDs so they can never collide with VPN
/// circuit IDs, which are random u32 values with bit 31 clear.
pub const HS_CIRCUIT_ID_FLAG: u32 = 0x8000_0000;

/// Introduction circuits are rebuilt after 24 hours of continuous use.
pub const HS_CIRCUIT_ROTATION_SECS: u64 = 86_400;

/// Both intro and rendezvous circuits must be exactly 3 hops:
/// guard → mix → exit (intro point or rendezvous point relay).
pub const HS_CIRCUIT_HOPS: usize = 3;

/// Timeout for the PQ handshake with each hop.
pub const HS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

// ── HsHopSpec ─────────────────────────────────────────────────────────────────

/// Specification for one hop in an HS circuit.
#[derive(Clone, Debug)]
pub struct HsHopSpec {
    /// "ip:port" routable address of the relay.
    pub address: String,
    /// X25519 public key (for session key derivation).
    pub x25519_pk: [u8; 32],
    /// Ed25519 public key (hex-encoded, for 0x31 authenticated handshake).
    /// Empty string to use the 0x30 unauthenticated path.
    pub ed25519_pk_hex: String,
    /// R13: whether this relay advertises V2 PQ Sphinx routing support.
    /// When all hops in a circuit have `pq_routing = true`, the circuit
    /// is built as PQ-capable and can carry V2 Sphinx headers.
    pub pq_routing: bool,
}

impl HsHopSpec {
    /// Construct a hop using the unauthenticated (0x30) handshake.
    pub fn unauthenticated(address: impl Into<String>, x25519_pk: [u8; 32]) -> Self {
        Self {
            address: address.into(),
            x25519_pk,
            ed25519_pk_hex: String::new(),
            pq_routing: false,
        }
    }

    /// Construct a hop using the authenticated (0x31) handshake.
    pub fn authenticated(
        address: impl Into<String>,
        x25519_pk: [u8; 32],
        ed25519_pk_hex: impl Into<String>,
    ) -> Self {
        Self {
            address: address.into(),
            x25519_pk,
            ed25519_pk_hex: ed25519_pk_hex.into(),
            pq_routing: false,
        }
    }
}

// ── HsCircuitBuildParams ──────────────────────────────────────────────────────

/// Parameters for building a 3-hop HS Sphinx circuit.
///
/// The first hop is the guard, the middle hop is a mix relay, and the last
/// hop is the exit: either the introduction point or the rendezvous point.
#[derive(Clone, Debug)]
pub struct HsCircuitBuildParams {
    pub hops: Vec<HsHopSpec>,
}

impl HsCircuitBuildParams {
    /// Returns true if the params specify at least `HS_CIRCUIT_HOPS` non-empty hops.
    /// R12 4-hop circuits (with L2/L3 vanguards) are accepted as well as the
    /// standard 3-hop circuit.
    pub fn is_valid(&self) -> bool {
        self.hops.len() >= HS_CIRCUIT_HOPS && self.hops.iter().all(|h| !h.address.is_empty())
    }
}

// ── HsCircuitBuildError ───────────────────────────────────────────────────────

/// Why an HS circuit could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HsCircuitBuildError {
    /// `params.is_valid()` returned false.
    InvalidParams(String),
    /// UDP socket bind or send failed.
    ConnectionFailed(String),
    /// The PQ handshake confirmation MAC failed.
    HandshakeFailed(String),
    /// Handshake timed out before a valid response arrived.
    Timeout,
}

impl std::fmt::Display for HsCircuitBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidParams(s) => write!(f, "invalid params: {}", s),
            Self::ConnectionFailed(s) => write!(f, "connection failed: {}", s),
            Self::HandshakeFailed(s) => write!(f, "handshake failed: {}", s),
            Self::Timeout => write!(f, "circuit build timed out"),
        }
    }
}

// ── PqCircuitData ─────────────────────────────────────────────────────────────

/// R13: PQ-specific data for an HS circuit built with all PQ-capable hops.
///
/// Stored when every hop in `build_hs_circuit` had `pq_routing = true`.
/// `pq_hop_secrets` holds the per-hop ML-KEM shared secrets from the PQ
/// handshake; these can be used by future releases to derive PQ Sphinx
/// routing keys for V2 header construction.
#[derive(Clone, Debug)]
pub struct PqCircuitData {
    pub pq_capable: bool,
    pub pq_hop_secrets: Vec<[u8; 32]>,
}

// ── HsSphinxCircuit ───────────────────────────────────────────────────────────

/// A 3-hop Sphinx circuit dedicated to hidden-service use.
///
/// The `circuit_id` always has `HS_CIRCUIT_ID_FLAG` (bit 31) set, making HS
/// circuits distinguishable from VPN circuits at a glance.
pub struct HsSphinxCircuit {
    /// Local circuit identifier with bit 31 set.
    pub circuit_id: u32,
    /// Ordered session keys, one per hop. `sessions[0]` is the guard session.
    pub sessions: Vec<crate::crypto::SessionKeys>,
    /// UDP socket bound for this circuit (shared with no other circuit).
    pub socket: Arc<tokio::net::UdpSocket>,
    /// Resolved addresses of each hop in hop order.
    pub hop_addrs: Vec<SocketAddr>,
    /// Instant the circuit was successfully built.
    pub created_at: Instant,
    /// R13: present when all hops support PQ Sphinx routing (V2 headers).
    pub pq: Option<PqCircuitData>,
}

impl HsSphinxCircuit {
    /// Send an HS message payload through the 3-hop circuit to the exit node.
    pub async fn send_hs_message(&self, payload: &[u8]) -> Result<(), String> {
        use crate::packet::RelayPayload;
        let n = self.sessions.len();
        let hop_strs: Vec<String> = self.hop_addrs.iter().map(|a| a.to_string()).collect();
        // Innermost: Data payload
        let exit_layer = RelayPayload::Data(payload.to_vec()).serialize();
        let mut blob =
            crate::crypto::onion_encrypt(&self.sessions[n - 1].circuit_key, &exit_layer, None);
        // Wrap intermediate hops from exit inward
        for i in (0..n - 1).rev() {
            let hop_layer = RelayPayload::Hop {
                next_hop: hop_strs[i + 1].clone(),
                inner_onion: blob,
            }
            .serialize();
            blob = crate::crypto::onion_encrypt(&self.sessions[i].circuit_key, &hop_layer, None);
        }
        // Outermost: transport cell to guard
        let nonce: [u8; 24] = rand::random();
        let cell = crate::crypto::encrypt_cell_with_nonce(
            &self.sessions[0].transport_send,
            self.circuit_id,
            0,
            &blob,
            nonce,
        );
        self.socket
            .send_to(&cell.serialize(), self.hop_addrs[0])
            .await
            .map_err(|e| format!("send_hs_message: {}", e))?;
        Ok(())
    }

    /// Receive an HS message sent back through the circuit by the exit node.
    ///
    /// The exit/IP relay sends `MSG_RELAY RelayCell{cid, blob=onion_encrypt(circuit_key, msg)}`.
    /// Intermediate hops blindly forward it backward via the circuit's reverse path.
    /// We decrypt with sessions[last].circuit_key to recover the message.
    pub async fn recv_hs_message(&self, timeout_secs: u64) -> Result<Vec<u8>, String> {
        use crate::packet::{RelayCell, MSG_RELAY};
        let mut buf = vec![0u8; 65536];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("recv_hs_message: timed out".to_string());
            }
            let (n, _) = tokio::time::timeout(remaining, self.socket.recv_from(&mut buf))
                .await
                .map_err(|_| "recv_hs_message: timed out".to_string())?
                .map_err(|e| format!("recv_hs_message: recv error: {}", e))?;
            if n < 1 {
                continue;
            }
            if buf[0] != MSG_RELAY {
                continue;
            }
            let cell = match RelayCell::deserialize(&buf[..n]) {
                Some(c) if c.circuit_id == self.circuit_id => c,
                _ => continue,
            };
            // Decrypt the blob with the last hop's circuit_key
            let last_key = &self.sessions.last().unwrap().circuit_key;
            let plaintext = crate::crypto::onion_decrypt(last_key, &cell.blob)
                .ok_or_else(|| "recv_hs_message: decrypt failed".to_string())?;
            return Ok(crate::packet::unpad_cell(&plaintext).unwrap_or(plaintext));
        }
    }

    /// Send an HS message backward through a circuit to the service/client.
    ///
    /// Called by the IP relay or RP relay to deliver INTRODUCE2 / RENDEZVOUS2
    /// back to the registrant without TCP.  Uses the blind-forward mechanism:
    /// `MSG_RELAY RelayCell{cid, blob=onion_encrypt(circuit_key, payload)}` sent
    /// to `upstream`; intermediate relays forward it backward via circuit state.
    pub async fn send_hs_reply_to(
        socket: &tokio::net::UdpSocket,
        circuit_key: &[u8; 32],
        circuit_id: u32,
        upstream: std::net::SocketAddr,
        payload: &[u8],
    ) -> Result<(), String> {
        use crate::packet::RelayCell;
        let blob = crate::crypto::onion_encrypt(circuit_key, payload, None);
        let out = RelayCell { circuit_id, blob }.serialize();
        socket
            .send_to(&out, upstream)
            .await
            .map_err(|e| format!("send_hs_reply_to: {}", e))?;
        Ok(())
    }

    /// Returns true if this circuit has exceeded `HS_CIRCUIT_ROTATION_SECS`.
    pub fn needs_rotation(&self) -> bool {
        self.created_at.elapsed().as_secs() >= HS_CIRCUIT_ROTATION_SECS
    }

    /// Returns the address of the final hop (intro point or rendezvous point).
    pub fn exit_addr(&self) -> Option<&SocketAddr> {
        self.hop_addrs.last()
    }

    /// Returns the number of hops. Must be `HS_CIRCUIT_HOPS` for a valid circuit.
    pub fn hop_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns true if all hops in this circuit support PQ Sphinx V2 routing.
    pub fn use_pq_routing(&self) -> bool {
        self.pq.as_ref().map_or(false, |p| p.pq_capable)
    }

    /// Clone this circuit so a second async task can share the same `Arc<UdpSocket>`.
    /// All fields are cheaply cloneable: `Arc` clone for socket, value copy for sessions.
    pub fn snapshot(&self) -> Self {
        Self {
            circuit_id: self.circuit_id,
            sessions: self.sessions.clone(),
            socket: self.socket.clone(),
            hop_addrs: self.hop_addrs.clone(),
            created_at: self.created_at,
            pq: self.pq.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) async fn new_for_test(circuit_id: u32) -> Self {
        let socket = Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("loopback bind must succeed in tests"),
        );
        let dummy_session = crate::crypto::SessionKeys {
            transport_send: [0u8; 32],
            transport_recv: [0u8; 32],
            circuit_key: [0u8; 32],
        };
        let hop_addr: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        HsSphinxCircuit {
            circuit_id: circuit_id | HS_CIRCUIT_ID_FLAG,
            sessions: vec![dummy_session.clone(), dummy_session.clone(), dummy_session],
            socket,
            hop_addrs: vec![hop_addr, hop_addr, hop_addr],
            created_at: Instant::now(),
            pq: None,
        }
    }
}

impl std::fmt::Debug for HsSphinxCircuit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HsSphinxCircuit")
            .field("circuit_id", &format!("{:#010x}", self.circuit_id))
            .field("hops", &self.hop_addrs)
            .finish()
    }
}

// ── build_hs_circuit ──────────────────────────────────────────────────────────

/// Build a 3-hop Sphinx circuit for hidden-service use.
///
/// Performs a PQ hybrid (X25519 + ML-KEM-768) handshake with each hop in
/// order. On success returns an `HsSphinxCircuit` ready to carry HS cells.
///
/// # Errors
///
/// Returns `HsCircuitBuildError` if params are invalid, a hop is unreachable,
/// the handshake confirmation MAC fails, or any hop times out.
pub async fn build_hs_circuit(
    params: HsCircuitBuildParams,
    circuit_id: u32,
) -> Result<HsSphinxCircuit, HsCircuitBuildError> {
    if !params.is_valid() {
        return Err(HsCircuitBuildError::InvalidParams(format!(
            "expected at least {} hops, got {}",
            HS_CIRCUIT_HOPS,
            params.hops.len()
        )));
    }

    let socket = Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| HsCircuitBuildError::ConnectionFailed(format!("bind: {}", e)))?,
    );

    let mut sessions: Vec<crate::crypto::SessionKeys> = Vec::with_capacity(HS_CIRCUIT_HOPS);
    let mut hop_addrs: Vec<SocketAddr> = Vec::with_capacity(HS_CIRCUIT_HOPS);
    let mut pq_hop_secrets: Vec<[u8; 32]> = Vec::with_capacity(HS_CIRCUIT_HOPS);
    let mut buf = [0u8; 65536];

    for (i, hop_spec) in params.hops.iter().enumerate() {
        let hop_addr: SocketAddr = hop_spec.address.parse().map_err(|e| {
            HsCircuitBuildError::InvalidParams(format!(
                "hop {} bad address '{}': {}",
                i + 1,
                hop_spec.address,
                e
            ))
        })?;

        let (pk, sk) = crate::crypto::generate_keypair();
        let pq_kp = crate::crypto::pq_generate_keypair();

        // Send 0x30 unauthenticated PQ handshake.
        // 0x31 (cert-verified) is deferred to R11.
        let mut hs = Vec::with_capacity(1 + 32 + crate::crypto::MLKEM768_EK_SIZE);
        hs.push(crate::packet::MSG_HANDSHAKE_PQ);
        hs.extend_from_slice(&pk);
        hs.extend_from_slice(&pq_kp.ek);
        socket.send_to(&hs, hop_addr).await.map_err(|e| {
            HsCircuitBuildError::ConnectionFailed(format!("hop {} send failed: {}", i + 1, e))
        })?;

        // Wait for the PQ response.
        let timeout = std::time::Duration::from_secs(HS_HANDSHAKE_TIMEOUT_SECS);
        let deadline = tokio::time::Instant::now() + timeout;
        let resp_len = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(HsCircuitBuildError::Timeout);
            }
            let (n, _from) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
                .await
                .map_err(|_| HsCircuitBuildError::Timeout)?
                .map_err(|e| {
                    HsCircuitBuildError::ConnectionFailed(format!("hop {} recv: {}", i + 1, e))
                })?;
            if buf[0] == crate::packet::MSG_HANDSHAKE_PQ {
                break n;
            }
            // Skip non-handshake packets (punch / gossip / cover).
        };

        // Parse 0x30 response: [0x30][server_eph_pk:32][pq_ct:1088][confirm_mac:32]
        let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
        let full = ct_end + 32;
        if resp_len < full {
            return Err(HsCircuitBuildError::HandshakeFailed(format!(
                "hop {} response too short: {} < {}",
                i + 1,
                resp_len,
                full
            )));
        }

        let server_pk_bytes: [u8; 32] = buf[1..33].try_into().map_err(|_| {
            HsCircuitBuildError::HandshakeFailed(format!("hop {} server pk slice", i + 1))
        })?;
        let pq_ct = &buf[33..ct_end];
        let confirm = &buf[ct_end..full];

        let pq_ss = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or_else(|| {
            HsCircuitBuildError::HandshakeFailed(format!("hop {} PQ decap failed", i + 1))
        })?;
        pq_hop_secrets.push(pq_ss);

        let classical =
            crate::crypto::client_session(&pk, &sk, &server_pk_bytes).ok_or_else(|| {
                HsCircuitBuildError::HandshakeFailed(format!(
                    "hop {} low-order X25519 DH result",
                    i + 1
                ))
            })?;
        let sess = crate::crypto::hybrid_derive_keys(
            classical.transport_send,
            classical.transport_recv,
            pq_ss,
        );

        // Verify confirmation MAC (transcript = client_pk || pq_ek || server_pk || pq_ct).
        let mut tr =
            Vec::with_capacity(pk.len() + pq_kp.ek.len() + server_pk_bytes.len() + pq_ct.len());
        tr.extend_from_slice(&pk);
        tr.extend_from_slice(&pq_kp.ek);
        tr.extend_from_slice(&server_pk_bytes);
        tr.extend_from_slice(pq_ct);
        if !crate::crypto::verify_confirmation_mac(
            &sess.circuit_key,
            "server-confirm",
            &tr,
            confirm,
        ) {
            return Err(HsCircuitBuildError::HandshakeFailed(format!(
                "hop {} confirmation MAC failed",
                i + 1
            )));
        }

        sessions.push(sess);
        hop_addrs.push(hop_addr);
    }

    // R13: if all hops advertised PQ routing support, build PQ-capable circuit data
    let all_pq = params.hops.iter().all(|h| h.pq_routing);
    let pq = if all_pq {
        Some(PqCircuitData {
            pq_capable: true,
            pq_hop_secrets,
        })
    } else {
        None
    };

    Ok(HsSphinxCircuit {
        circuit_id: circuit_id | HS_CIRCUIT_ID_FLAG,
        sessions,
        socket,
        hop_addrs,
        created_at: Instant::now(),
        pq,
    })
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn three_hop_params() -> HsCircuitBuildParams {
        HsCircuitBuildParams {
            hops: vec![
                HsHopSpec::unauthenticated("10.0.0.1:9001", [0x01u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.2:9001", [0x02u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.3:9001", [0x03u8; 32]),
            ],
        }
    }

    #[test]
    fn hs_circuit_id_flag_value() {
        assert_eq!(HS_CIRCUIT_ID_FLAG, 0x8000_0000);
        assert_eq!(
            HS_CIRCUIT_ID_FLAG & 0x7fff_ffff,
            0,
            "only bit 31 must be set"
        );
    }

    #[test]
    fn hs_circuit_hops_constant_is_three() {
        assert_eq!(HS_CIRCUIT_HOPS, 3);
    }

    #[test]
    fn hs_circuit_rotation_secs_is_24h() {
        assert_eq!(HS_CIRCUIT_ROTATION_SECS, 86_400);
    }

    #[test]
    fn build_params_valid_with_3_hops() {
        assert!(three_hop_params().is_valid());
    }

    #[test]
    fn build_params_invalid_with_2_hops() {
        let p = HsCircuitBuildParams {
            hops: vec![
                HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
            ],
        };
        assert!(!p.is_valid());
    }

    #[test]
    fn build_params_invalid_with_empty_address() {
        let p = HsCircuitBuildParams {
            hops: vec![
                HsHopSpec::unauthenticated("", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.3:9001", [0u8; 32]),
            ],
        };
        assert!(!p.is_valid());
    }

    #[test]
    fn build_params_valid_with_4_hops() {
        // R12: 4-hop circuits (guard → L2 vanguard → L3 vanguard → exit) are valid.
        let p = HsCircuitBuildParams {
            hops: vec![
                HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.3:9001", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.4:9001", [0u8; 32]),
            ],
        };
        assert!(p.is_valid());
    }

    #[test]
    fn hop_spec_unauthenticated_has_empty_ed25519() {
        let h = HsHopSpec::unauthenticated("1.2.3.4:9001", [0u8; 32]);
        assert!(h.ed25519_pk_hex.is_empty());
    }

    #[test]
    fn hop_spec_authenticated_stores_key() {
        let h = HsHopSpec::authenticated("1.2.3.4:9001", [0u8; 32], "deadbeef");
        assert_eq!(h.ed25519_pk_hex, "deadbeef");
    }

    #[test]
    fn hs_circuit_build_error_display_timeout() {
        let e = HsCircuitBuildError::Timeout;
        assert!(e.to_string().contains("timed out"));
    }

    #[test]
    fn hs_circuit_build_error_display_invalid_params() {
        let e = HsCircuitBuildError::InvalidParams("bad".into());
        assert!(e.to_string().contains("invalid params"));
    }

    #[test]
    fn hs_circuit_build_error_display_connection_failed() {
        let e = HsCircuitBuildError::ConnectionFailed("refused".into());
        assert!(e.to_string().contains("connection failed"));
    }

    #[test]
    fn hs_circuit_build_error_display_handshake_failed() {
        let e = HsCircuitBuildError::HandshakeFailed("mac".into());
        assert!(e.to_string().contains("handshake failed"));
    }

    #[tokio::test]
    async fn build_hs_circuit_fails_gracefully_on_unreachable_hop() {
        // Use an address that will refuse / time out instantly (port 1 on loopback).
        // This test validates that `build_hs_circuit` returns an error rather than panicking.
        // We override the timeout by using a non-routable addr that fails immediately.
        let params = HsCircuitBuildParams {
            hops: vec![
                HsHopSpec::unauthenticated("127.0.0.1:1", [0u8; 32]),
                HsHopSpec::unauthenticated("127.0.0.1:2", [0u8; 32]),
                HsHopSpec::unauthenticated("127.0.0.1:3", [0u8; 32]),
            ],
        };
        // We expect either Timeout or ConnectionFailed — not a panic.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            build_hs_circuit(params, 1),
        )
        .await;
        match result {
            Ok(Err(HsCircuitBuildError::Timeout))
            | Ok(Err(HsCircuitBuildError::ConnectionFailed(_))) => {}
            Ok(Err(e)) => panic!("unexpected error variant: {}", e),
            Ok(Ok(_)) => panic!("should not succeed with unreachable relay"),
            Err(_elapsed) => {} // outer timeout: also acceptable
        }
    }

    #[tokio::test]
    async fn hs_sphinx_circuit_new_for_test_fields() {
        let c = HsSphinxCircuit::new_for_test(42).await;
        assert_eq!(
            c.circuit_id & HS_CIRCUIT_ID_FLAG,
            HS_CIRCUIT_ID_FLAG,
            "bit 31 must be set"
        );
        assert_eq!(c.hop_count(), HS_CIRCUIT_HOPS);
        assert!(
            !c.needs_rotation(),
            "freshly built circuit should not need rotation"
        );
        assert!(c.exit_addr().is_some());
    }

    #[tokio::test]
    async fn hs_sphinx_circuit_debug_shows_circuit_id() {
        let c = HsSphinxCircuit::new_for_test(7).await;
        let dbg = format!("{:?}", c);
        assert!(
            dbg.contains("HsSphinxCircuit"),
            "Debug must include type name"
        );
    }

    #[test]
    fn build_hs_circuit_fails_with_bad_address() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let params = HsCircuitBuildParams {
            hops: vec![
                HsHopSpec::unauthenticated("not-an-address", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
                HsHopSpec::unauthenticated("10.0.0.3:9001", [0u8; 32]),
            ],
        };
        let result = rt.block_on(build_hs_circuit(params, 99));
        assert!(matches!(result, Err(HsCircuitBuildError::InvalidParams(_))));
    }
}
