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
