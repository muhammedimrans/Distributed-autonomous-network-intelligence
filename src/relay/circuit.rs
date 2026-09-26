//! Per-circuit state types shared between node_loop and hs_relay.
use crate::{crypto::SessionKeys, replay::ReplayWindow};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

use crate::handshake_engine::V3SessionKeys;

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
    /// ADR 0038 §2: the epoch-`e` keys and forward replay window, kept for
    /// `PREVIOUS_EPOCH_GRACE` after the session commits epoch `e+1` so
    /// cells already in flight still decrypt. `MS` is zeroized on commit.
    pub(crate) prev_epoch: Option<PreviousEpoch>,
    /// Current keys, shared with every `forwarder::V3ReplyCtx` spawned for
    /// this circuit so long-lived exit flows seal backward cells under the
    /// epoch in force at send time, not the one of the flow's first packet.
    pub(crate) key_cell: V3KeyCell,
}

/// ADR 0038 §2 `PREVIOUS_EPOCH_GRACE_SECS`.
pub(crate) const PREVIOUS_EPOCH_GRACE: Duration = Duration::from_secs(10);

/// Shared, swappable handle to a session's current-epoch keys.
pub type V3KeyCell = Arc<std::sync::RwLock<Arc<V3SessionKeys>>>;

/// New key cell holding `keys`.
pub fn new_key_cell(keys: Arc<V3SessionKeys>) -> V3KeyCell {
    Arc::new(std::sync::RwLock::new(keys))
}

/// Snapshot of the keys currently in `cell`. A poisoned lock still holds a
/// fully written `Arc` (the only write is a pointer swap), so recover it.
pub fn current_keys(cell: &V3KeyCell) -> Arc<V3SessionKeys> {
    match cell.read() {
        Ok(g) => g.clone(),
        Err(e) => e.into_inner().clone(),
    }
}

/// Retired epoch state (ADR 0038 §2).
#[derive(Clone)]
pub(crate) struct PreviousEpoch {
    pub(crate) keys: Arc<V3SessionKeys>,
    pub(crate) replay: crate::replay::SlidingReplayWindow,
    pub(crate) expires: Instant,
}

/// Which key set a received cell's routing-header `epoch` selects.
pub(crate) enum EpochChoice {
    /// The session's current epoch.
    Current,
    /// The previous epoch, still inside its grace window.
    Previous,
    /// Current + 1 (forward direction only): candidate keys, not yet
    /// committed — the caller commits only after the header MAC verifies.
    Next(Box<V3SessionKeys>),
}

impl V3RelaySession {
    /// Classify `epoch` (ADR 0038 §2). `None` means silent discard.
    pub(crate) fn choose_epoch(
        &mut self,
        epoch: u16,
        forward: bool,
        now: Instant,
    ) -> Option<EpochChoice> {
        if self.prev_epoch.as_ref().is_some_and(|p| now >= p.expires) {
            self.prev_epoch = None;
        }
        if epoch == self.keys.epoch {
            return Some(EpochChoice::Current);
        }
        if self
            .prev_epoch
            .as_ref()
            .is_some_and(|p| p.keys.epoch == epoch)
        {
            return Some(EpochChoice::Previous);
        }
        if forward && self.keys.epoch.checked_add(1) == Some(epoch) {
            return self
                .keys
                .next_epoch()
                .map(|k| EpochChoice::Next(Box::new(k)));
        }
        None
    }

    /// Keys for an `Current`/`Previous` choice (`Next` carries its own).
    pub(crate) fn keys_for(&self, choice: &EpochChoice) -> Arc<V3SessionKeys> {
        match choice {
            EpochChoice::Previous => match &self.prev_epoch {
                Some(p) => p.keys.clone(),
                None => self.keys.clone(),
            },
            _ => self.keys.clone(),
        }
    }

    /// Forward replay window for `choice`.
    pub(crate) fn forward_replay_for(
        &mut self,
        choice: &EpochChoice,
    ) -> &mut crate::replay::SlidingReplayWindow {
        match (choice, &mut self.prev_epoch) {
            (EpochChoice::Previous, Some(p)) => &mut p.replay,
            _ => &mut self.replay,
        }
    }

    /// Commit epoch `e+1` (ADR 0038 §2): retire the current keys and
    /// forward replay window into `prev_epoch` for the grace period (with
    /// `MS` zeroized — it is never needed again), install `next`, start a
    /// fresh forward window (the client restarts its sequence at 1) and
    /// publish the new keys to every reply context. The backward window is
    /// kept: the exit's backward counter is monotonic across epochs.
    pub(crate) fn commit_next_epoch(&mut self, next: Arc<V3SessionKeys>, now: Instant) {
        let old = std::mem::replace(&mut self.keys, next.clone());
        let mut old = Arc::try_unwrap(old).unwrap_or_else(|a| (*a).clone());
        old.ms.zeroize();
        self.prev_epoch = Some(PreviousEpoch {
            keys: Arc::new(old),
            replay: std::mem::take(&mut self.replay),
            expires: now + PREVIOUS_EPOCH_GRACE,
        });
        match self.key_cell.write() {
            Ok(mut g) => *g = next,
            Err(e) => *e.into_inner() = next,
        }
    }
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

#[cfg(test)]
mod epoch_rollover_tests {
    use super::*;
    use crate::replay::{BoundedSequenceReplaySet, SlidingReplayWindow};

    fn session_at(epoch: u16) -> V3RelaySession {
        let keys = Arc::new(V3SessionKeys::derive(&[0x11; 64], &[0x22; 32], 0, epoch));
        V3RelaySession {
            key_cell: new_key_cell(keys.clone()),
            prev_epoch: None,
            keys,
            hop_index: 0,
            cid: [7; 8],
            upstream: "127.0.0.1:1".parse().unwrap(),
            downstream: None,
            downstream_cid: None,
            downstream_k_hdr: None,
            replay: SlidingReplayWindow::new(),
            bwd_replay: SlidingReplayWindow::new(),
            extended_bwd_replay: BoundedSequenceReplaySet::new(EXTENDED_REPLAY_CAPACITY),
            created_at: Instant::now(),
            last_active: Instant::now(),
            bwd_sequence: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    fn commit(s: &mut V3RelaySession, now: Instant) {
        let Some(EpochChoice::Next(k)) = s.choose_epoch(s.keys.epoch + 1, true, now) else {
            panic!("next epoch not offered");
        };
        s.commit_next_epoch(Arc::new(*k), now);
    }

    #[test]
    fn current_epoch_selects_current_keys() {
        let mut s = session_at(0);
        let c = s.choose_epoch(0, true, Instant::now()).unwrap();
        assert!(matches!(c, EpochChoice::Current));
        assert_eq!(s.keys_for(&c).epoch, 0);
    }

    #[test]
    fn next_epoch_offered_forward_only_and_matches_ratchet() {
        let mut s = session_at(0);
        let now = Instant::now();
        let Some(EpochChoice::Next(k)) = s.choose_epoch(1, true, now) else {
            panic!("forward e+1 must offer next keys");
        };
        assert_eq!(*k, s.keys.next_epoch().unwrap());
        assert!(
            s.choose_epoch(1, false, now).is_none(),
            "backward e+1 is a discard"
        );
        assert!(s.choose_epoch(2, true, now).is_none(), "e+2 is a discard");
    }

    #[test]
    fn choosing_next_does_not_commit() {
        let mut s = session_at(0);
        let _ = s.choose_epoch(1, true, Instant::now());
        assert_eq!(s.keys.epoch, 0);
        assert!(s.prev_epoch.is_none());
        assert_eq!(current_keys(&s.key_cell).epoch, 0);
    }

    #[test]
    fn commit_installs_next_and_publishes_to_key_cell() {
        let mut s = session_at(0);
        let expected = s.keys.next_epoch().unwrap();
        commit(&mut s, Instant::now());
        assert_eq!(*s.keys, expected);
        assert_eq!(*current_keys(&s.key_cell), expected);
        let prev = s.prev_epoch.as_ref().unwrap();
        assert_eq!(prev.keys.epoch, 0);
        assert_eq!(prev.keys.ms, [0u8; 64], "retired MS must be zeroized");
        assert_eq!(
            prev.keys.fwd,
            V3SessionKeys::derive(&[0x11; 64], &[0x22; 32], 0, 0).fwd
        );
    }

    #[test]
    fn forward_replay_restarts_per_epoch_but_old_window_is_kept() {
        let mut s = session_at(0);
        let now = Instant::now();
        assert!(s.replay.check_and_insert(1));
        assert!(s.replay.check_and_insert(2));
        commit(&mut s, now);
        let cur = EpochChoice::Current;
        assert!(
            s.forward_replay_for(&cur).check_and_insert(1),
            "sequence restarts at 1"
        );
        assert!(!s.forward_replay_for(&cur).check_and_insert(1));
        let prev = s.choose_epoch(0, true, now).unwrap();
        assert!(matches!(prev, EpochChoice::Previous));
        assert!(
            !s.forward_replay_for(&prev).check_and_insert(2),
            "old epoch replay still caught"
        );
        assert!(s.forward_replay_for(&prev).check_and_insert(3));
    }

    #[test]
    fn previous_epoch_accepted_in_grace_then_discarded() {
        let mut s = session_at(0);
        let now = Instant::now();
        commit(&mut s, now);
        let c = s
            .choose_epoch(0, false, now + Duration::from_secs(9))
            .unwrap();
        assert!(matches!(c, EpochChoice::Previous));
        assert_eq!(s.keys_for(&c).epoch, 0);
        assert!(s
            .choose_epoch(0, false, now + PREVIOUS_EPOCH_GRACE)
            .is_none());
        assert!(s.prev_epoch.is_none(), "expired epoch state is dropped");
    }

    #[test]
    fn two_rollovers_keep_only_one_previous_epoch() {
        let mut s = session_at(0);
        let now = Instant::now();
        commit(&mut s, now);
        commit(&mut s, now);
        assert_eq!(s.keys.epoch, 2);
        assert!(s.choose_epoch(1, true, now).is_some());
        assert!(s.choose_epoch(0, true, now).is_none());
    }

    // ── End-to-end: a 4-hop circuit across an epoch rollover ────────────

    const HOPS: u8 = 4;

    fn hop_keys(h: u8) -> V3SessionKeys {
        V3SessionKeys::derive(&[0x60 + h; 64], &[0x70 + h; 32], h, 0)
    }

    fn relays() -> Vec<V3RelaySession> {
        (0..HOPS)
            .map(|h| {
                let mut s = session_at(0);
                let k = Arc::new(hop_keys(h));
                s.keys = k.clone();
                s.key_cell = new_key_cell(k);
                s.hop_index = h;
                s
            })
            .collect()
    }

    /// The node_loop Data-handler steps, per hop: epoch choice, guard MAC,
    /// commit, replay, peel; the exit recovers the IP packet.
    fn forward(
        relays: &mut [V3RelaySession],
        mut cell: crate::wire_cell::WireCell,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let last = relays.len() - 1;
        for (h, sess) in relays.iter_mut().enumerate() {
            let choice = sess.choose_epoch(cell.routing.epoch, true, now)?;
            let (keys, commit, choice) = match choice {
                EpochChoice::Next(k) => {
                    let k = Arc::new(*k);
                    (k.clone(), Some(k), EpochChoice::Current)
                }
                c => (sess.keys_for(&c), None, c),
            };
            if h == 0
                && !crate::wire_cell::verify_header_mac(&keys.hdr, &cell.transport, &cell.routing)
            {
                return None;
            }
            if let Some(k) = commit {
                sess.commit_next_epoch(k, now);
            }
            if !sess
                .forward_replay_for(&choice)
                .check_and_insert(cell.routing.sequence)
            {
                return None;
            }
            crate::onion_fwd::peel_forward_layer(&keys, h as u8, &mut cell).ok()?;
            if h == last {
                return crate::onion_fwd::recover_exit_payload(&keys, h as u8, &cell)
                    .ok()
                    .map(|(_, p)| p);
            }
        }
        None
    }

    /// Exit seals under its key cell (as `forwarder::send_v3_segment`), each
    /// hop applies its backward layer under the cell's epoch, the client
    /// opens with `ClientEpochs::keys_for_epoch`.
    fn backward(
        relays: &mut [V3RelaySession],
        client: &crate::v3_epoch::ClientEpochs,
        seq: u64,
        pkt: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let last = relays.len() - 1;
        let exit_keys = current_keys(&relays[last].key_cell);
        let mut cell = crate::onion_bwd::build_exit_return_cell(
            &exit_keys,
            &exit_keys.hdr,
            last as u8,
            [7; 8],
            exit_keys.epoch,
            seq,
            pkt,
        )
        .ok()?;
        for h in (0..last).rev() {
            let sess = &mut relays[h];
            let choice = sess.choose_epoch(cell.routing.epoch, false, now)?;
            let keys = sess.keys_for(&choice);
            crate::onion_bwd::apply_relay_backward_layer(&keys, h as u8, &mut cell).ok()?;
            if h == 0 {
                cell.transport.header_mac =
                    crate::wire_cell::compute_header_mac(&keys.hdr, &cell.transport, &cell.routing);
            }
        }
        let ks = client.keys_for_epoch(cell.routing.epoch, now)?;
        if !crate::wire_cell::verify_header_mac(&ks[0].hdr, &cell.transport, &cell.routing) {
            return None;
        }
        crate::onion_bwd::client_peel_and_open_return_cell(&ks, &cell)
            .ok()
            .map(|(_, p)| p)
    }

    fn send(
        client: &crate::v3_epoch::ClientEpochs,
        now: Instant,
        pkt: &[u8],
    ) -> crate::wire_cell::WireCell {
        let slot = client.next_send(now).unwrap();
        crate::onion_fwd::build_client_forward_cell(
            &slot.keys,
            [7; 8],
            slot.epoch,
            slot.sequence,
            pkt,
        )
        .unwrap()
    }

    #[test]
    fn four_hop_circuit_carries_traffic_across_rekey() {
        let t = Instant::now();
        let policy = crate::v3_epoch::RekeyPolicy {
            interval: Duration::from_secs(600),
            cells: crate::v3_epoch::REKEY_CELLS,
        };
        let client =
            crate::v3_epoch::ClientEpochs::new((0..HOPS).map(hop_keys).collect(), 1, policy, t);
        let mut relays = relays();
        let pkt = crate::ip_pkt::build_icmp_echo_request(1, 1);

        // Epoch 0 both ways.
        assert_eq!(
            forward(&mut relays, send(&client, t, &pkt), t).as_deref(),
            Some(&pkt[..])
        );
        assert_eq!(
            backward(&mut relays, &client, 100, &pkt, t).as_deref(),
            Some(&pkt[..])
        );

        // A cell built under epoch 0 but still in flight when the client rekeys.
        let in_flight = send(&client, t, &pkt);
        assert!(client.rekey_now(t));

        // First epoch-1 cell: every hop commits epoch 1.
        let c1 = send(&client, t, &pkt);
        assert_eq!((c1.routing.epoch, c1.routing.sequence), (1, 1));
        assert_eq!(forward(&mut relays, c1, t).as_deref(), Some(&pkt[..]));
        assert!(relays.iter().all(|r| r.keys.epoch == 1));
        assert!(relays.iter().all(|r| current_keys(&r.key_cell).epoch == 1));

        // The late epoch-0 cell is still delivered inside the grace window.
        assert_eq!(
            forward(&mut relays, in_flight.clone(), t).as_deref(),
            Some(&pkt[..])
        );
        // ...but only once.
        assert!(forward(&mut relays, in_flight, t).is_none());

        // Return traffic is now sealed under epoch 1 and opens at the client.
        assert_eq!(
            backward(&mut relays, &client, 101, &pkt, t).as_deref(),
            Some(&pkt[..])
        );

        // After the grace window an epoch-0 cell is a silent discard.
        let t2 = t + PREVIOUS_EPOCH_GRACE + Duration::from_secs(1);
        let stale = crate::onion_fwd::build_client_forward_cell(
            &(0..HOPS).map(hop_keys).collect::<Vec<_>>(),
            [7; 8],
            0,
            50,
            &pkt,
        )
        .unwrap();
        assert!(forward(&mut relays, stale, t2).is_none());
    }

    #[test]
    fn guard_does_not_commit_epoch_on_bad_header_mac() {
        let t = Instant::now();
        let policy = crate::v3_epoch::RekeyPolicy {
            interval: Duration::from_secs(600),
            cells: crate::v3_epoch::REKEY_CELLS,
        };
        let client =
            crate::v3_epoch::ClientEpochs::new((0..HOPS).map(hop_keys).collect(), 1, policy, t);
        let mut relays = relays();
        let pkt = crate::ip_pkt::build_icmp_echo_request(1, 1);
        assert!(client.rekey_now(t));
        let mut forged = send(&client, t, &pkt);
        forged.transport.header_mac[0] ^= 1;
        assert!(forward(&mut relays, forged, t).is_none());
        assert_eq!(relays[0].keys.epoch, 0, "no commit without a valid MAC");
        assert!(relays[0].prev_epoch.is_none());
    }

    #[test]
    fn exit_flow_context_follows_the_key_cell() {
        let mut s = session_at(0);
        let ctx_cell = s.key_cell.clone();
        commit(&mut s, Instant::now());
        assert_eq!(current_keys(&ctx_cell).epoch, 1);
    }

    #[test]
    fn last_epoch_never_wraps() {
        let mut s = session_at(u16::MAX);
        assert!(s.choose_epoch(0, true, Instant::now()).is_none());
    }
}
