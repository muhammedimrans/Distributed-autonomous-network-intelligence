//! Client-side CONSENSUS_REQ/RESP accept rules — ADR 0008 §4.
//!
//! Protocol encode/serve primitives live in [`crate::wire_cell`]. This module
//! is the client accept path only: verify on `FULL_DOCUMENT`, refuse to trust
//! `UNCHANGED` without a locally held verified `(period, hash)` pair.
//!
//! Also holds the two pieces of runtime state the wiring needs: the
//! relay's per-peer serve limiter and the client's inbound RESP collector.

use crate::dirauth::{
    verify_consensus_raw, ConsensusDocument, ConsensusVerifyError, TrustedAuthoritySet,
};
use crate::wire_cell::ConsensusRespBody;
use subtle::ConstantTimeEq;

/// A consensus the client has already successfully verified and retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldVerifiedConsensus {
    pub period: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusFetchAcceptError {
    /// No RESP cells / timeout — silence is non-answer, never UNCHANGED.
    Silence,
    /// `UNCHANGED` but client holds no verified document for that pair.
    UnchangedWithoutHeldDocument,
    /// `UNCHANGED` but held tip does not match the REQ's (period, hash).
    UnchangedHeldMismatch,
    /// Status byte missing / unknown.
    BadStatus,
    /// `FULL_DOCUMENT` failed `verify_consensus_raw`.
    Verify(ConsensusVerifyError),
}

impl std::fmt::Display for ConsensusFetchAcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Silence => write!(f, "consensus fetch: silence (non-answer)"),
            Self::UnchangedWithoutHeldDocument => {
                write!(f, "UNCHANGED rejected: no held verified document")
            }
            Self::UnchangedHeldMismatch => {
                write!(f, "UNCHANGED rejected: held (period,hash) mismatch")
            }
            Self::BadStatus => write!(f, "consensus RESP: bad status"),
            Self::Verify(e) => write!(f, "FULL_DOCUMENT verify failed: {e}"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ConsensusFetchOutcome {
    /// Responder confirmed the client's already-verified tip.
    Unchanged,
    /// New document passed `verify_consensus_raw`.
    Accepted(Box<ConsensusDocument>),
}

/// Apply a parsed RESP under ADR 0008 §4.
///
/// - `None` body (caller saw silence) → [`ConsensusFetchAcceptError::Silence`].
/// - `UNCHANGED` → accept only if `held` is `Some` and equals `req_held_*`.
/// - `FULL_DOCUMENT` → always [`verify_consensus_raw`] before accept.
#[allow(clippy::too_many_arguments)] // each param is a distinct consensus-verification input; a param struct would obscure the spec-mandated argument order without reducing risk
pub fn accept_consensus_resp(
    body: Option<&ConsensusRespBody>,
    held: Option<&HeldVerifiedConsensus>,
    req_held_period: u64,
    req_held_hash: &[u8; 32],
    trusted: &TrustedAuthoritySet,
    current_period: u64,
    prev_hash: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<ConsensusFetchOutcome, ConsensusFetchAcceptError> {
    let body = body.ok_or(ConsensusFetchAcceptError::Silence)?;
    match body {
        ConsensusRespBody::Unchanged => {
            let held = held.ok_or(ConsensusFetchAcceptError::UnchangedWithoutHeldDocument)?;
            let period_ok = held.period == req_held_period;
            let hash_ok: bool = held.hash.ct_eq(req_held_hash).into();
            if !period_ok || !hash_ok {
                return Err(ConsensusFetchAcceptError::UnchangedHeldMismatch);
            }
            Ok(ConsensusFetchOutcome::Unchanged)
        }
        ConsensusRespBody::FullDocument(raw) => {
            let doc = verify_consensus_raw(raw, trusted, current_period, prev_hash, now_unix)
                .map_err(ConsensusFetchAcceptError::Verify)?;
            Ok(ConsensusFetchOutcome::Accepted(Box::new(doc)))
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime state (relay serving, client collecting)
// ---------------------------------------------------------------------------

/// A relay answers one peer at most this often: a `FULL_DOCUMENT` is many
/// cells for one request cell.
pub const SERVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// Peers remembered by the limiter (bounded; oldest forgotten first).
pub const SERVE_LIMITER_CAPACITY: usize = 4096;
/// Most RESP cells a client will buffer for one fetch (~300 KB document).
pub const MAX_RESP_CELLS: usize = 256;
/// How long a client waits for a RESP before treating it as silence.
pub const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Relay side: at most one answer per peer per [`SERVE_INTERVAL`].
#[derive(Debug, Default)]
pub struct ServeRateLimiter {
    last: std::collections::HashMap<std::net::SocketAddr, std::time::Instant>,
}

impl ServeRateLimiter {
    /// `true` (and record the answer) if `peer` may be answered now.
    pub fn allow(&mut self, peer: std::net::SocketAddr, now: std::time::Instant) -> bool {
        if let Some(t) = self.last.get(&peer) {
            if now.saturating_duration_since(*t) < SERVE_INTERVAL {
                return false;
            }
        }
        if self.last.len() >= SERVE_LIMITER_CAPACITY {
            self.last
                .retain(|_, t| now.saturating_duration_since(*t) < SERVE_INTERVAL);
            if self.last.len() >= SERVE_LIMITER_CAPACITY {
                return false;
            }
        }
        self.last.insert(peer, now);
        true
    }
}

/// Client side: CONSENSUS_RESP cells arrive on a circuit's socket, which
/// the daemon's inbound task owns; it hands them here while a fetch waits.
/// Reassembly is the shared §6 [`crate::wire_cell::FragmentReassembler`],
/// with the cell bound widened to [`MAX_RESP_CELLS`] because a consensus
/// document is larger than §6's 16-cell recommendation (ADR 0008).
pub struct RespCollector {
    waiting: bool,
    reassembler: crate::wire_cell::FragmentReassembler<()>,
    body: Option<ConsensusRespBody>,
}

impl Default for RespCollector {
    fn default() -> Self {
        Self {
            waiting: false,
            reassembler: crate::wire_cell::FragmentReassembler::new(MAX_RESP_CELLS),
            body: None,
        }
    }
}

impl std::fmt::Debug for RespCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RespCollector")
            .field("waiting", &self.waiting)
            .field("complete", &self.body.is_some())
            .finish()
    }
}

impl RespCollector {
    /// Start collecting (drops anything left from an earlier fetch).
    pub fn begin(&mut self) {
        *self = Self {
            waiting: true,
            ..Self::default()
        };
    }

    /// Offer one cell. `false` when no fetch is waiting, a body is already
    /// complete, or the cell is not an acceptable CONSENSUS_RESP fragment.
    pub fn push(&mut self, cell: &[u8]) -> bool {
        if !self.waiting || self.body.is_some() {
            return false;
        }
        let Ok(raw) = <[u8; crate::wire_cell::CELL_TOTAL_LEN]>::try_from(cell) else {
            return false;
        };
        if crate::wire_cell::WirePacketType::from_u8(raw[1])
            != Some(crate::wire_cell::WirePacketType::ConsensusResp)
        {
            return false;
        }
        match self.reassembler.feed((), &raw, std::time::Instant::now()) {
            crate::wire_cell::FragFeed::Complete(cells) => {
                self.body = crate::wire_cell::reassemble_consensus_resp(&cells);
                true
            }
            crate::wire_cell::FragFeed::Pending => true,
            crate::wire_cell::FragFeed::Discarded => false,
        }
    }

    /// The body, once the collected cells reassemble to one.
    pub fn body(&self) -> Option<ConsensusRespBody> {
        self.body.clone()
    }

    /// Stop collecting.
    pub fn end(&mut self) {
        *self = Self::default();
    }
}

/// The process-wide collector the daemon's inbound task feeds.
pub fn resp_collector() -> &'static std::sync::Mutex<RespCollector> {
    static C: std::sync::OnceLock<std::sync::Mutex<RespCollector>> = std::sync::OnceLock::new();
    C.get_or_init(|| std::sync::Mutex::new(RespCollector::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_cell::{
        encode_consensus_resp_unchanged_cell, reassemble_consensus_resp, serve_consensus_req,
        ConsensusServeCache,
    };
    use serde_json::Value;

    fn load_verify() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_verify.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn load_fetch() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_fetch.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn trust(v: &Value) -> TrustedAuthoritySet {
        serde_json::from_value(v["trusted_authorities"].clone()).unwrap()
    }

    fn hex_to_arr(s: &str) -> [u8; 32] {
        let b = hex::decode(s).unwrap();
        b.as_slice().try_into().unwrap()
    }

    /// Negative: client with NO prior verified document receives UNCHANGED
    /// and MUST reject — not silently accept as valid.
    #[test]
    fn unchanged_rejected_without_held_verified_document() {
        let cell = encode_consensus_resp_unchanged_cell();
        let body = reassemble_consensus_resp(&[cell]).unwrap();
        assert!(matches!(body, ConsensusRespBody::Unchanged));

        let v = load_verify();
        let trusted = trust(&v);
        let req_period = 918342u64;
        let req_hash = [0x22u8; 32];

        let err = accept_consensus_resp(
            Some(&body),
            None, // ← no held document
            req_period,
            &req_hash,
            &trusted,
            0,
            None,
            0,
        )
        .unwrap_err();
        assert_eq!(err, ConsensusFetchAcceptError::UnchangedWithoutHeldDocument);
    }

    #[test]
    fn unchanged_accepted_when_held_matches_req_pair() {
        let cell = encode_consensus_resp_unchanged_cell();
        let body = reassemble_consensus_resp(&[cell]).unwrap();
        let v = load_verify();
        let trusted = trust(&v);
        let period = 918342u64;
        let hash = [0x22u8; 32];
        let held = HeldVerifiedConsensus { period, hash };
        let out = accept_consensus_resp(
            Some(&body),
            Some(&held),
            period,
            &hash,
            &trusted,
            0,
            None,
            0,
        )
        .unwrap();
        assert!(matches!(out, ConsensusFetchOutcome::Unchanged));
    }

    #[test]
    fn silence_is_not_unchanged() {
        let v = load_verify();
        let trusted = trust(&v);
        let err = accept_consensus_resp(
            None,
            Some(&HeldVerifiedConsensus {
                period: 1,
                hash: [0u8; 32],
            }),
            1,
            &[0u8; 32],
            &trusted,
            0,
            None,
            0,
        )
        .unwrap_err();
        assert_eq!(err, ConsensusFetchAcceptError::Silence);
    }

    #[test]
    fn full_document_calls_verify_consensus_raw() {
        let fetch = load_fetch();
        let case = fetch["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str() == Some("resp_full_document_stale_hash"))
            .unwrap();
        let verify = load_verify();
        let trusted = trust(&verify);
        let baseline = verify["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str() == Some("baseline_pass"))
            .unwrap();

        let tip_period = case["server_cache"]["period"].as_u64().unwrap();
        let tip_hash = hex_to_arr(case["server_cache"]["hash_hex"].as_str().unwrap());
        let doc = hex::decode(case["server_cache"]["document_hex"].as_str().unwrap()).unwrap();
        let held_hash = hex_to_arr(case["req"]["held_hash_hex"].as_str().unwrap());
        let frag_id = case["frag_id"].as_u64().unwrap() as u32;

        let cache = ConsensusServeCache {
            period: tip_period,
            hash: tip_hash,
            document: doc,
        };
        let cells =
            serve_consensus_req(Some(&cache), tip_period, &held_hash, frag_id).expect("RESP");
        let body = reassemble_consensus_resp(&cells.to_vec()).unwrap();

        let current = baseline["current_period"].as_u64().unwrap();
        let now = baseline["now_unix"].as_u64().unwrap();
        let prev = hex_to_arr(baseline["prev_hash_hex"].as_str().unwrap());

        let out = accept_consensus_resp(
            Some(&body),
            None,
            tip_period,
            &held_hash,
            &trusted,
            current,
            Some(&prev),
            now,
        )
        .expect("FULL_DOCUMENT must verify");
        match out {
            ConsensusFetchOutcome::Accepted(doc) => {
                assert_eq!(doc.period, tip_period);
            }
            ConsensusFetchOutcome::Unchanged => panic!("expected Accepted"),
        }
    }

    #[test]
    fn full_document_tampered_body_rejected_by_verify() {
        let verify = load_verify();
        let trusted = trust(&verify);
        let baseline = verify["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str() == Some("baseline_pass"))
            .unwrap();
        let mut raw = serde_json::to_vec(&baseline["document"]).unwrap();
        // Flip a byte inside the JSON so signatures fail dual_verify.
        if let Some(b) = raw.last_mut() {
            *b ^= 0xff;
        }
        let body = ConsensusRespBody::FullDocument(raw);
        let err = accept_consensus_resp(
            Some(&body),
            None,
            0,
            &[0u8; 32],
            &trusted,
            baseline["current_period"].as_u64().unwrap(),
            Some(&hex_to_arr(baseline["prev_hash_hex"].as_str().unwrap())),
            baseline["now_unix"].as_u64().unwrap(),
        )
        .unwrap_err();
        assert!(matches!(err, ConsensusFetchAcceptError::Verify(_)));
    }

    #[test]
    fn serve_limiter_answers_each_peer_once_per_interval() {
        let mut l = ServeRateLimiter::default();
        let t = std::time::Instant::now();
        let a: std::net::SocketAddr = "192.0.2.1:1".parse().unwrap();
        let b: std::net::SocketAddr = "192.0.2.2:1".parse().unwrap();
        assert!(l.allow(a, t));
        assert!(!l.allow(a, t + std::time::Duration::from_secs(9)));
        assert!(l.allow(b, t), "other peers are independent");
        assert!(l.allow(a, t + SERVE_INTERVAL));
    }

    #[test]
    fn serve_limiter_is_bounded() {
        let mut l = ServeRateLimiter::default();
        let t = std::time::Instant::now();
        for i in 0..SERVE_LIMITER_CAPACITY as u32 {
            let peer =
                std::net::SocketAddr::from(([10, (i >> 16) as u8, (i >> 8) as u8, i as u8], 1));
            assert!(l.allow(peer, t));
        }
        let extra: std::net::SocketAddr = "203.0.113.9:1".parse().unwrap();
        assert!(
            !l.allow(extra, t),
            "full of fresh entries: refuse, never grow"
        );
        assert!(
            l.allow(extra, t + SERVE_INTERVAL),
            "stale entries are swept"
        );
        assert!(l.last.len() <= SERVE_LIMITER_CAPACITY);
    }

    #[test]
    fn collector_reassembles_full_document_and_unchanged() {
        let doc = vec![7u8; 5000];
        let cells = crate::wire_cell::encode_consensus_resp_full_document(&doc, 42).unwrap();
        let mut c = RespCollector::default();
        assert!(
            !c.push(&cells[0]),
            "nothing collected without a waiting fetch"
        );
        c.begin();
        for (i, cell) in cells.iter().enumerate() {
            assert!(
                c.body().is_none() || i == cells.len(),
                "incomplete until the last fragment"
            );
            assert!(c.push(cell));
        }
        assert_eq!(c.body(), Some(ConsensusRespBody::FullDocument(doc)));
        c.begin();
        assert!(c.push(&encode_consensus_resp_unchanged_cell()));
        assert_eq!(c.body(), Some(ConsensusRespBody::Unchanged));
        c.end();
        assert!(c.body().is_none());
    }

    #[test]
    fn collector_is_bounded_and_rejects_wrong_sizes() {
        let mut c = RespCollector::default();
        c.begin();
        assert!(!c.push(&[0u8; 10]));
        let too_big = vec![1u8; MAX_RESP_CELLS * crate::wire_cell::FRAG_CONTENT_LEN + 1];
        let cells = crate::wire_cell::encode_consensus_resp_full_document(&too_big, 1).unwrap();
        assert!(cells.len() > MAX_RESP_CELLS);
        assert!(
            !c.push(&cells[0]),
            "a document over the bound is refused outright"
        );
        assert!(c.body().is_none());
        let other = crate::wire_cell::encode_consensus_req_cell(0, &[0u8; 32]);
        assert!(!c.push(&other), "only CONSENSUS_RESP cells are collected");
    }
}
