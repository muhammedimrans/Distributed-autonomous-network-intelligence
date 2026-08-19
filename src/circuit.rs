//! Per-circuit state types shared between node_loop and hs_relay.
use crate::{crypto::SessionKeys, replay::ReplayWindow};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

// ---------------------------------------------------------------------------
// Per-circuit state
// ---------------------------------------------------------------------------

pub(crate) struct CircuitState {
    pub(crate) session: SessionKeys,
    pub(crate) replay: ReplayWindow,
    pub(crate) upstream: SocketAddr,
    pub(crate) downstream: Option<SocketAddr>,
}

/// V3 per-circuit relay session state.
#[derive(Clone)]
pub(crate) struct V3RelaySession {
    pub(crate) keys: Arc<crate::handshake_engine::V3SessionKeys>,
    pub(crate) hop_index: u8,
    pub(crate) cid: [u8; 8],
    pub(crate) upstream: SocketAddr,
    pub(crate) downstream: Option<SocketAddr>,
    pub(crate) downstream_cid: Option<[u8; 8]>,
    pub(crate) downstream_k_hdr: Option<[u8; 32]>,
    pub(crate) replay: crate::replay::SlidingReplayWindow,
    pub(crate) created_at: Instant,
    pub(crate) last_active: Instant,
    /// Runtime-4: independent, monotonically increasing backward-direction
    /// sequence counter shared by every V3 TCP/UDP flow on this circuit —
    /// see `forwarder::V3ReplyCtx::bwd_sequence` for why this must never
    /// reuse a forward cell's sequence number for more than one backward
    /// cell (nonce-reuse hazard in `onion_bwd::apply_layer`'s keystream).
    pub(crate) bwd_sequence: Arc<std::sync::atomic::AtomicU64>,
}

/// Reverse-route entry for MSG_SPHINX_REPLY.
/// k_reply is the per-hop Sphinx reply authentication key derived from the
/// ECDH shared secret when the forward Sphinx packet was processed here.
#[derive(Clone)]
pub(crate) struct ReplyRoute {
    pub(crate) upstream: SocketAddr,
    #[allow(dead_code)]
    pub(crate) k_reply: [u8; 32],
}
