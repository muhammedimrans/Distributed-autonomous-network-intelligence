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
    /// Guard only (ADR 0038 §4): when a real backward cell last went to the
    /// client, so link padding tops the return direction up only when the
    /// link would otherwise be idle.
    pub(crate) last_backward_sent: Option<Instant>,
}

/// One link-padding slot at rate ladder step 0 (50 cells/s).
pub(crate) const LINK_PADDING_SLOT: Duration = Duration::from_millis(20);

/// ADR 0038 §2 `PREVIOUS_EPOCH_GRACE_SECS`.
pub(crate) const PREVIOUS_EPOCH_GRACE: Duration = Duration::from_secs(10);

/// Shared, swappable handle to a session's current-epoch keys; `None`
/// once the session is torn down (ADR 0038 §1), which stops every exit
/// flow from sealing further backward cells and releases their key refs.
pub type V3KeyCell = Arc<std::sync::RwLock<Option<Arc<V3SessionKeys>>>>;

/// New key cell holding `keys`.
pub fn new_key_cell(keys: Arc<V3SessionKeys>) -> V3KeyCell {
    Arc::new(std::sync::RwLock::new(Some(keys)))
}

/// Snapshot of the keys currently in `cell`, `None` after teardown. A
/// poisoned lock still holds a fully written value (the only writes are
/// pointer swaps), so recover it.
pub fn current_keys(cell: &V3KeyCell) -> Option<Arc<V3SessionKeys>> {
    match cell.read() {
        Ok(g) => g.clone(),
        Err(e) => e.into_inner().clone(),
    }
}

fn set_key_cell(cell: &V3KeyCell, value: Option<Arc<V3SessionKeys>>) {
    match cell.write() {
        Ok(mut g) => *g = value,
        Err(e) => *e.into_inner() = value,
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
        set_key_cell(&self.key_cell, Some(next));
    }

    /// Keys a `DESTROY` carrying `epoch` is verified with (current,
    /// previous-in-grace, or — forward only — the not-yet-committed next
    /// epoch, since the client may rekey and tear down before this hop saw
    /// a data cell of the new epoch). Never commits.
    pub(crate) fn destroy_keys(
        &mut self,
        epoch: u16,
        forward: bool,
        now: Instant,
    ) -> Option<(Arc<V3SessionKeys>, Option<EpochChoice>)> {
        match self.choose_epoch(epoch, forward, now)? {
            EpochChoice::Next(k) => Some((Arc::new(*k), None)),
            c => Some((self.keys_for(&c), Some(c))),
        }
    }

    /// §5.7 step 5 for a received `DESTROY`: replay check in the window of
    /// its direction and epoch. `None` = next epoch, which has no window
    /// yet (and the session ends here, so there is nothing to replay into).
    pub(crate) fn accept_destroy_sequence(
        &mut self,
        choice: Option<&EpochChoice>,
        from_downstream: bool,
        sequence: u64,
    ) -> bool {
        if from_downstream {
            return self.bwd_replay.check_and_insert(sequence);
        }
        match choice {
            Some(c) => self.forward_replay_for(c).check_and_insert(sequence),
            None => true,
        }
    }

    /// Sequence for a relay-originated forward-direction cell: one past the
    /// highest client sequence this hop forwarded, which is exactly what the
    /// downstream hop's forward window has seen.
    fn next_forward_sequence(&self) -> u64 {
        self.replay.highest().map_or(1, |h| h.saturating_add(1))
    }

    /// Sequence for a relay-originated backward-direction cell. The exit
    /// draws from its own counter (as for every backward cell it sends);
    /// other hops continue the exit's space the upstream windows already
    /// track, falling back to their own counter before any return traffic.
    fn next_backward_sequence(&self) -> u64 {
        let own = || {
            self.bwd_sequence
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        };
        match (self.downstream, self.bwd_replay.highest()) {
            (Some(_), Some(h)) => h.saturating_add(1),
            _ => own(),
        }
    }

    /// `DESTROY` toward the downstream hop (§5.7), if this hop has one.
    pub(crate) fn destroy_toward_downstream(
        &self,
    ) -> Option<(crate::wire_cell::WireCell, SocketAddr)> {
        let addr = self.downstream?;
        let cid = self.downstream_cid?;
        let k = self.downstream_k_hdr?;
        Some((
            crate::circuit_control::build_destroy_cell(
                &k,
                cid,
                self.keys.epoch,
                self.next_forward_sequence(),
            ),
            addr,
        ))
    }

    /// `DESTROY` toward the upstream peer, MAC'd with `k_hdr` — the link key
    /// for a relay peer, this session's `hdr` for the client.
    pub(crate) fn destroy_toward_upstream(&self, k_hdr: &[u8; 32]) -> crate::wire_cell::WireCell {
        crate::circuit_control::build_destroy_cell(
            k_hdr,
            self.cid,
            self.keys.epoch,
            self.next_backward_sequence(),
        )
    }

    /// Guard: answer a forward padding cell with backward padding unless a
    /// real backward cell already went to the client in the current slot.
    pub(crate) fn backward_padding_due(&self, now: Instant) -> bool {
        self.hop_index == 0
            && self
                .last_backward_sent
                .is_none_or(|t| now.saturating_duration_since(t) >= LINK_PADDING_SLOT)
    }

    /// Tear down: stop every exit flow for this circuit and drop the
    /// retired epoch. Key material zeroizes as the last `Arc` drops.
    pub(crate) fn close(&mut self) {
        set_key_cell(&self.key_cell, None);
        self.prev_epoch = None;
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
mod v3_session_lifecycle_tests {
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
            last_backward_sent: None,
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
        assert_eq!(current_keys(&s.key_cell).unwrap().epoch, 0);
    }

    #[test]
    fn commit_installs_next_and_publishes_to_key_cell() {
        let mut s = session_at(0);
        let expected = s.keys.next_epoch().unwrap();
        commit(&mut s, Instant::now());
        assert_eq!(*s.keys, expected);
        assert_eq!(*current_keys(&s.key_cell).unwrap(), expected);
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
        let exit_keys = current_keys(&relays[last].key_cell)?;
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
        assert!(relays
            .iter()
            .all(|r| current_keys(&r.key_cell).unwrap().epoch == 1));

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
        assert_eq!(current_keys(&ctx_cell).unwrap().epoch, 1);
    }

    // ── DESTROY (ADR 0038 §1, spec/wire.md §5.7) ───────────────────────

    /// A linked chain as node_loop builds it: hop h's downstream leg uses
    /// `link(h)` as its header key and `dcid(h)` as the next hop's CID.
    fn link(h: u8) -> [u8; 32] {
        [0xA0 + h; 32]
    }
    fn dcid(h: u8) -> [u8; 8] {
        [0xC0 + h; 8]
    }
    fn addr(h: u8) -> SocketAddr {
        format!("127.0.0.{}:9000", h + 2).parse().unwrap()
    }
    const CLIENT: &str = "127.0.0.1:5555";

    fn chain() -> Vec<V3RelaySession> {
        let mut rs = relays();
        let n = rs.len() as u8;
        for h in 0..n {
            let r = &mut rs[h as usize];
            r.cid = if h == 0 { [7; 8] } else { dcid(h - 1) };
            r.upstream = if h == 0 {
                CLIENT.parse().unwrap()
            } else {
                addr(h - 1)
            };
            if h + 1 < n {
                r.downstream = Some(addr(h + 1));
                r.downstream_cid = Some(dcid(h));
                r.downstream_k_hdr = Some(link(h));
            }
        }
        rs
    }

    /// The node_loop DESTROY handler's checks for hop `h`, with the link
    /// key `resolve_hop_hdr_key` would return for `from` (None = client).
    fn receive_destroy(
        s: &mut V3RelaySession,
        cell: &crate::wire_cell::WireCell,
        from: SocketAddr,
        link_key: Option<[u8; 32]>,
        now: Instant,
    ) -> bool {
        let from_downstream = s.downstream == Some(from);
        if !from_downstream && from != s.upstream {
            return false;
        }
        let Some((keys, choice)) = s.destroy_keys(cell.routing.epoch, !from_downstream, now) else {
            return false;
        };
        let k = link_key.unwrap_or(keys.hdr);
        crate::wire_cell::verify_header_mac(&k, &cell.transport, &cell.routing)
            && s.accept_destroy_sequence(choice.as_ref(), from_downstream, cell.routing.sequence)
    }

    fn client_epochs(t: Instant) -> crate::v3_epoch::ClientEpochs {
        crate::v3_epoch::ClientEpochs::new(
            (0..HOPS).map(hop_keys).collect(),
            1,
            crate::v3_epoch::RekeyPolicy {
                interval: Duration::from_secs(600),
                cells: crate::v3_epoch::REKEY_CELLS,
            },
            t,
        )
    }

    #[test]
    fn client_destroy_propagates_hop_by_hop_to_the_exit() {
        let t = Instant::now();
        let client = client_epochs(t);
        let mut rs = chain();
        let pkt = crate::ip_pkt::build_icmp_echo_request(1, 1);
        for _ in 0..3 {
            assert!(forward(&mut rs, send(&client, t, &pkt), t).is_some());
        }
        let slot = client.take_destroy_slot().unwrap();
        let mut cell = crate::circuit_control::build_destroy_cell(
            &slot.keys[0].hdr,
            [7; 8],
            slot.epoch,
            slot.sequence,
        );
        let mut from: SocketAddr = CLIENT.parse().unwrap();
        for h in 0..HOPS {
            let key = if h == 0 { None } else { Some(link(h - 1)) };
            let r = &mut rs[h as usize];
            assert_eq!(cell.routing.cid, r.cid, "hop {h} sees its own CID");
            assert!(receive_destroy(r, &cell, from, key, t), "hop {h} accepts");
            match r.destroy_toward_downstream() {
                Some((next, a)) => {
                    assert_eq!(a, addr(h + 1));
                    assert!(cell.payload.iter().all(|b| *b == 0));
                    cell = next;
                    from = addr(h);
                }
                None => assert_eq!(h, HOPS - 1, "only the exit has no downstream"),
            }
            r.close();
            assert!(current_keys(&r.key_cell).is_none());
        }
    }

    #[test]
    fn exit_destroy_propagates_upstream_to_the_client() {
        let t = Instant::now();
        let client = client_epochs(t);
        let mut rs = chain();
        let pkt = crate::ip_pkt::build_icmp_echo_request(1, 1);
        assert!(forward(&mut rs, send(&client, t, &pkt), t).is_some());
        // Return traffic first, so the upstream windows are anchored on the
        // exit's backward counter.
        rs[3]
            .bwd_sequence
            .store(1_000_000, std::sync::atomic::Ordering::Relaxed);
        for seq in [1_000_000u64, 1_000_001] {
            rs[3]
                .bwd_sequence
                .store(seq + 1, std::sync::atomic::Ordering::Relaxed);
            assert!(backward(&mut rs, &client, seq, &pkt, t).is_some());
        }
        // backward() does not touch the relays' bwd_replay; record what the
        // real handler would have.
        for r in rs.iter_mut().take(3) {
            assert!(r.bwd_replay.check_and_insert(1_000_000));
            assert!(r.bwd_replay.check_and_insert(1_000_001));
        }
        // Exit evicts its session: DESTROY upstream only.
        let exit = &rs[3];
        assert!(exit.destroy_toward_downstream().is_none());
        let mut cell = exit.destroy_toward_upstream(&link(2));
        assert_eq!(
            cell.routing.sequence, 1_000_002,
            "exit continues its own counter"
        );
        let mut from = addr(3);
        for h in (0..3u8).rev() {
            let r = &mut rs[h as usize];
            assert!(
                receive_destroy(r, &cell, from, Some(link(h)), t),
                "hop {h} accepts"
            );
            let up_key = if h == 0 { r.keys.hdr } else { link(h - 1) };
            cell = r.destroy_toward_upstream(&up_key);
            assert_eq!(cell.routing.cid, r.cid);
            assert!(
                cell.routing.sequence > 1_000_001,
                "continues the exit's space, past what upstream has seen"
            );
            from = addr(h);
            r.close();
        }
        // Client side (daemon receive branch).
        let ks = client.keys_for_epoch(cell.routing.epoch, t).unwrap();
        assert!(crate::wire_cell::verify_header_mac(
            &ks[0].hdr,
            &cell.transport,
            &cell.routing
        ));
        client.close();
        assert!(client.needs_replacement());
    }

    #[test]
    fn destroy_from_a_third_party_or_with_a_bad_mac_is_discarded() {
        let t = Instant::now();
        let mut rs = chain();
        let good = crate::circuit_control::build_destroy_cell(&link(0), dcid(0), 0, 1);
        let stranger: SocketAddr = "127.0.0.9:1".parse().unwrap();
        assert!(!receive_destroy(
            &mut rs[1],
            &good,
            stranger,
            Some(link(0)),
            t
        ));
        assert!(!receive_destroy(
            &mut rs[1],
            &good,
            addr(0),
            Some(link(9)),
            t
        ));
        let mut wrong_epoch = good.clone();
        wrong_epoch.routing.epoch = 5;
        assert!(!receive_destroy(
            &mut rs[1],
            &wrong_epoch,
            addr(0),
            Some(link(0)),
            t
        ));
        assert!(receive_destroy(
            &mut rs[1],
            &good,
            addr(0),
            Some(link(0)),
            t
        ));
        assert!(
            !receive_destroy(&mut rs[1], &good, addr(0), Some(link(0)), t),
            "replay"
        );
    }

    #[test]
    fn guard_accepts_destroy_from_a_client_that_already_rekeyed() {
        let t = Instant::now();
        let client = client_epochs(t);
        let mut rs = chain();
        assert!(client.rekey_now(t));
        let slot = client.take_destroy_slot().unwrap();
        assert_eq!(slot.epoch, 1);
        let cell =
            crate::circuit_control::build_destroy_cell(&slot.keys[0].hdr, [7; 8], 1, slot.sequence);
        assert!(receive_destroy(
            &mut rs[0],
            &cell,
            CLIENT.parse().unwrap(),
            None,
            t
        ));
        assert_eq!(rs[0].keys.epoch, 0, "DESTROY never commits an epoch");
    }

    #[test]
    fn closed_session_stops_exit_flows() {
        let mut s = session_at(0);
        let flow_ctx_keys = s.key_cell.clone();
        s.close();
        assert!(current_keys(&flow_ctx_keys).is_none());
    }

    // ── Link padding (ADR 0038 §4, spec/wire.md §5.9) ─────────────────

    /// Guard steps for a forward cell: epoch, MAC, replay, peel, then the
    /// padding check the node_loop handler makes before exit recovery.
    fn guard_sees_padding(
        g: &mut V3RelaySession,
        mut cell: crate::wire_cell::WireCell,
        now: Instant,
    ) -> Option<bool> {
        let choice = g.choose_epoch(cell.routing.epoch, true, now)?;
        let keys = g.keys_for(&choice);
        if !crate::wire_cell::verify_header_mac(&keys.hdr, &cell.transport, &cell.routing) {
            return None;
        }
        if !g
            .forward_replay_for(&choice)
            .check_and_insert(cell.routing.sequence)
        {
            return None;
        }
        crate::onion_fwd::peel_forward_layer(&keys, 0, &mut cell).ok()?;
        Some(crate::circuit_control::is_forward_padding(&keys, &cell))
    }

    #[test]
    fn client_padding_ends_at_the_guard_and_data_does_not() {
        let t = Instant::now();
        let client = client_epochs(t);
        let mut rs = chain();
        let slot = client.next_send(t).unwrap();
        let pad = crate::circuit_control::build_forward_padding_cell(
            &slot.keys[0],
            [7; 8],
            slot.epoch,
            slot.sequence,
        )
        .unwrap();
        assert_eq!(guard_sees_padding(&mut rs[0], pad.clone(), t), Some(true));
        assert_eq!(
            guard_sees_padding(&mut rs[0], pad, t),
            None,
            "a replayed padding cell is rejected"
        );
        let pkt = crate::ip_pkt::build_icmp_echo_request(1, 1);
        assert_eq!(
            guard_sees_padding(&mut rs[0], send(&client, t, &pkt), t),
            Some(false)
        );
    }

    #[test]
    fn padding_follows_the_epoch_after_rekey() {
        let t = Instant::now();
        let client = client_epochs(t);
        let mut rs = chain();
        assert!(client.rekey_now(t));
        let slot = client.next_send(t).unwrap();
        let pad = crate::circuit_control::build_forward_padding_cell(
            &slot.keys[0],
            [7; 8],
            slot.epoch,
            slot.sequence,
        )
        .unwrap();
        // First cell of epoch 1 is padding: the guard commits and recognises it.
        let choice = rs[0].choose_epoch(1, true, t).unwrap();
        let EpochChoice::Next(k) = choice else {
            panic!("next epoch expected")
        };
        rs[0].commit_next_epoch(Arc::new(*k), t);
        assert_eq!(guard_sees_padding(&mut rs[0], pad, t), Some(true));
    }

    #[test]
    fn guard_tops_up_the_return_direction_only_when_idle() {
        let t = Instant::now();
        let mut rs = chain();
        let g = &mut rs[0];
        assert!(g.backward_padding_due(t), "nothing sent yet");
        g.last_backward_sent = Some(t);
        assert!(!g.backward_padding_due(t + Duration::from_millis(5)));
        assert!(g.backward_padding_due(t + LINK_PADDING_SLOT));
        let mid = &rs[1];
        assert!(
            !mid.backward_padding_due(t),
            "only the guard pads the client link"
        );
    }

    #[test]
    fn guard_padding_does_not_disturb_the_exit_data_window_at_the_client() {
        let t = Instant::now();
        let client = client_epochs(t);
        let mut rs = chain();
        let pkt = crate::ip_pkt::build_icmp_echo_request(1, 1);
        assert!(forward(&mut rs, send(&client, t, &pkt), t).is_some());
        // Exit return traffic in its own sequence range.
        let mut data_window = crate::replay::SlidingReplayWindow::new();
        assert!(backward(&mut rs, &client, 10, &pkt, t).is_some());
        assert!(data_window.check_and_insert(10));
        // Guard padding from the guard's own counter, far away.
        let g = &rs[0];
        let gseq = u64::MAX / 3;
        let pad = crate::circuit_control::build_backward_padding_cell(
            &g.keys,
            &g.keys.hdr,
            g.cid,
            0,
            gseq,
        )
        .unwrap();
        let ks = client.keys_for_epoch(pad.routing.epoch, t).unwrap();
        assert!(crate::wire_cell::verify_header_mac(
            &ks[0].hdr,
            &pad.transport,
            &pad.routing
        ));
        assert!(crate::circuit_control::is_backward_padding(&ks[0], &pad));
        assert!(client.check_padding_replay(gseq));
        // The exit's next cell is still accepted by the data window.
        assert!(backward(&mut rs, &client, 11, &pkt, t).is_some());
        assert!(data_window.check_and_insert(11));
        // And a real return cell is never taken for padding.
        let exit_keys = current_keys(&rs[3].key_cell).unwrap();
        let mut real = crate::onion_bwd::build_exit_return_cell(
            &exit_keys,
            &exit_keys.hdr,
            3,
            [7; 8],
            0,
            12,
            &pkt,
        )
        .unwrap();
        for h in (0..3).rev() {
            crate::onion_bwd::apply_relay_backward_layer(&rs[h].keys, h as u8, &mut real).unwrap();
        }
        assert!(!crate::circuit_control::is_backward_padding(&ks[0], &real));
    }

    #[test]
    fn last_epoch_never_wraps() {
        let mut s = session_at(u16::MAX);
        assert!(s.choose_epoch(0, true, Instant::now()).is_none());
    }
}
