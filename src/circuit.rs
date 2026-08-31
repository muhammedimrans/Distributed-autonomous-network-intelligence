//! Per-circuit state types shared between node_loop and hs_relay.
use crate::{crypto::SessionKeys, replay::ReplayWindow};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

// ---------------------------------------------------------------------------
// Per-circuit state
// ---------------------------------------------------------------------------

/// Capacity for `V3RelaySession::extended_bwd_replay`. A circuit builds at
/// most `path.hops.len() - 1` EXTEND/EXTENDED exchanges (this protocol's
/// realistic maximum is a handful), so this is generous headroom, not a
/// tuned limit — bounded per CLAUDE.md's "no unbounded allocation" rule.
pub(crate) const EXTENDED_REPLAY_CAPACITY: usize = 64;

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
    /// ADR 0028: Data-cell (TCP/UDP/ICMP) return traffic arriving from
    /// *downstream* — always originates solely at the true Exit, whose
    /// TCP/UDP and ICMP replies alike now draw from that ONE session's own
    /// `bwd_sequence` counter, so this window sees one coherent
    /// monotonically-increasing space over the session's lifetime. A
    /// completely different number space from `replay`'s upstream-facing
    /// one (never shared — see nonce-reuse note on `bwd_sequence` below).
    pub(crate) bwd_replay: crate::replay::SlidingReplayWindow,
    /// ADR 0028: EXTENDED replies transiting this hop toward the client are
    /// a SEPARATE traffic category from Data, kept in their own window —
    /// each originates at whichever relay was terminal for that specific
    /// EXTEND, an independent randomized `bwd_sequence` unrelated to the
    /// Exit's. Worse, in a circuit deeper than 3 hops a SINGLE link can see
    /// EXTENDED cells from more than one true origin (this hop's own, plus
    /// a deeper hop's relayed through it) with no ordering relation between
    /// them — a `SlidingReplayWindow`'s anchor-based windowing would reject
    /// the second origin's first-ever value as if it were an old replay the
    /// moment the two origins' independent random starting points land far
    /// apart. `BoundedSequenceReplaySet` has no anchor: it remembers the
    /// last `EXTENDED_REPLAY_CAPACITY` raw values seen and rejects only an
    /// exact repeat, which is what actually needs preventing for this
    /// low-volume, circuit-build-only exchange.
    pub(crate) extended_bwd_replay: crate::replay::BoundedSequenceReplaySet,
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
