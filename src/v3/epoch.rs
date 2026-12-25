//! Client-side V3 epoch state (ADR 0038 §2–§3, `spec/wire.md` §5.8).
//!
//! Owns a circuit's per-hop session keys, its current epoch and its forward
//! sequence counter behind one lock, so that `(keys, epoch, sequence)` are
//! always allocated together: a rekey can never interleave with a send and
//! hand out a sequence number that was already used under the same key
//! (CLAUDE.md invariant 2). Rekeying is lazy — it happens on the send that
//! finds a trigger due — so there is no background task to race with.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::handshake_engine::V3SessionKeys;

/// SHOULD rekey after this many cells in one epoch (architecture §9.6).
pub const REKEY_CELLS: u64 = 1 << 20;
/// MUST rekey before the sequence reaches this value (architecture §9.3).
pub const SEQUENCE_LIMIT: u64 = 1 << 32;
/// ADR 0038 §2 `PREVIOUS_EPOCH_GRACE_SECS`.
pub const PREVIOUS_EPOCH_GRACE: Duration = Duration::from_secs(10);

/// When a circuit rekeys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyPolicy {
    /// Rekey once this much time has passed in the current epoch.
    pub interval: Duration,
    /// Rekey once this many cells were sent in the current epoch.
    pub cells: u64,
}

impl RekeyPolicy {
    /// Env override for testing: shortens (never lengthens) the rekey
    /// interval, in seconds, so a rollover can be observed quickly.
    pub const TEST_INTERVAL_ENV: &'static str = "ZERO_V3_REKEY_INTERVAL_S";
    /// Shortest interval the override accepts.
    pub const MIN_TEST_INTERVAL_S: u64 = 10;

    /// Consensus `rekey_interval_s` and the §9.6 cell budget, optionally
    /// shortened by `ZERO_V3_REKEY_INTERVAL_S`.
    pub fn from_consensus() -> Self {
        Self::with_override(
            crate::consensus_params::rekey_interval_s(),
            std::env::var(Self::TEST_INTERVAL_ENV).ok().as_deref(),
        )
    }

    /// `consensus_s` bounded by an optional override: accepted only when it
    /// parses, is at least `MIN_TEST_INTERVAL_S` and is shorter than the
    /// consensus value — a longer interval would weaken forward secrecy.
    pub fn with_override(consensus_s: u64, override_s: Option<&str>) -> Self {
        let secs = match override_s.and_then(|v| v.trim().parse::<u64>().ok()) {
            Some(v) if v >= Self::MIN_TEST_INTERVAL_S && v < consensus_s => v,
            _ => consensus_s,
        };
        Self {
            interval: Duration::from_secs(secs),
            cells: REKEY_CELLS,
        }
    }
}

/// Circuit rotation (ADR 0038 §3): build a fresh circuit, with a fresh
/// hybrid handshake, once the old one reaches `circuit_max_lifetime_s` —
/// the ratchet is forward-secret but never re-runs the KEM.
pub struct RotationPolicy;

impl RotationPolicy {
    /// Env override for testing: shortens (never lengthens) the lifetime.
    pub const TEST_LIFETIME_ENV: &'static str = "ZERO_V3_CIRCUIT_LIFETIME_S";
    /// Shortest lifetime the override accepts.
    pub const MIN_TEST_LIFETIME_S: u64 = 20;

    /// Consensus `circuit_max_lifetime_s`, optionally shortened.
    pub fn lifetime_from_consensus() -> Duration {
        Self::lifetime_with_override(
            crate::consensus_params::circuit_max_lifetime_s(),
            std::env::var(Self::TEST_LIFETIME_ENV).ok().as_deref(),
        )
    }

    /// `consensus_s`, or a shorter override ≥ `MIN_TEST_LIFETIME_S`.
    pub fn lifetime_with_override(consensus_s: u64, override_s: Option<&str>) -> Duration {
        let secs = match override_s.and_then(|v| v.trim().parse::<u64>().ok()) {
            Some(v) if v >= Self::MIN_TEST_LIFETIME_S && v < consensus_s => v,
            _ => consensus_s,
        };
        Duration::from_secs(secs)
    }

    /// Rotate somewhere in the last tenth of `lifetime` (`jitter_unit` is
    /// uniform in [0, 1)), so a client's circuits — and different clients'
    /// circuits — do not all rotate on the same tick.
    pub fn jittered(lifetime: Duration, jitter_unit: f64) -> Duration {
        let j = jitter_unit.clamp(0.0, 1.0);
        lifetime.saturating_sub(lifetime.mul_f64(0.1 * j))
    }
}

/// What one forward cell must be built with.
pub struct SendSlot {
    pub keys: Arc<Vec<V3SessionKeys>>,
    pub epoch: u16,
    pub sequence: u64,
}

struct State {
    current: Arc<Vec<V3SessionKeys>>,
    epoch: u16,
    next_sequence: u64,
    cells_in_epoch: u64,
    epoch_started: Instant,
    previous: Option<(Arc<Vec<V3SessionKeys>>, Instant)>,
    policy: RekeyPolicy,
    /// Hit the mandatory limit without being able to rekey.
    exhausted: bool,
    /// Torn down (DESTROY sent or received): keys are gone.
    closed: bool,
    /// When to rotate the circuit (`None` = never; see `with_rotation`).
    rotate_at: Option<Instant>,
    /// Forward slots handed out over the circuit's life (all epochs).
    sends_total: u64,
    /// Replay window for the guard's own backward padding (§5.9). The guard
    /// draws those sequences from its own counter, a different space from
    /// the exit's return traffic, so they must not share a window.
    pad_replay: crate::replay::SlidingReplayWindow,
    /// L3 loop cells in flight on this circuit (ADR 0038 §4).
    loops: crate::circuit_control::LoopTracker,
}

impl State {
    fn rekey_due(&self, now: Instant) -> bool {
        self.cells_in_epoch >= self.policy.cells
            || now.saturating_duration_since(self.epoch_started) >= self.policy.interval
            || self.next_sequence >= SEQUENCE_LIMIT
    }

    /// Ratchet every hop to `epoch + 1`. `false` if any hop cannot (epoch
    /// counter exhausted) — nothing is changed in that case.
    fn ratchet(&mut self, now: Instant) -> bool {
        let Some(next) = self
            .current
            .iter()
            .map(V3SessionKeys::next_epoch)
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let Some(next_epoch) = self.epoch.checked_add(1) else {
            return false;
        };
        let old = std::mem::replace(&mut self.current, Arc::new(next));
        let mut old = Arc::try_unwrap(old).unwrap_or_else(|a| (*a).clone());
        for k in old.iter_mut() {
            k.ms.zeroize();
        }
        self.previous = Some((Arc::new(old), now + PREVIOUS_EPOCH_GRACE));
        self.epoch = next_epoch;
        self.next_sequence = 1;
        self.cells_in_epoch = 0;
        self.epoch_started = now;
        true
    }

    /// Drop every key so the last `Arc` zeroizes them.
    fn close(&mut self) {
        self.closed = true;
        self.current = Arc::new(Vec::new());
        self.previous = None;
    }

    fn expire_previous(&mut self, now: Instant) {
        if self.previous.as_ref().is_some_and(|(_, exp)| now >= *exp) {
            self.previous = None;
        }
    }
}

/// A circuit's V3 key/epoch/sequence state.
pub struct ClientEpochs {
    state: Mutex<State>,
}

impl std::fmt::Debug for ClientEpochs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientEpochs")
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

impl ClientEpochs {
    /// Epoch-0 state for freshly handshaken `keys`. `next_sequence` carries
    /// on from the sequence numbers the circuit build already used.
    pub fn new(
        keys: Vec<V3SessionKeys>,
        next_sequence: u64,
        policy: RekeyPolicy,
        now: Instant,
    ) -> Self {
        let epoch = keys.first().map(|k| k.epoch).unwrap_or(0);
        Self {
            state: Mutex::new(State {
                current: Arc::new(keys),
                epoch,
                next_sequence: next_sequence.max(1),
                cells_in_epoch: 0,
                epoch_started: now,
                previous: None,
                policy,
                exhausted: false,
                closed: false,
                rotate_at: None,
                sends_total: 0,
                pad_replay: crate::replay::SlidingReplayWindow::new(),
                loops: crate::circuit_control::LoopTracker::default(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Allocate the keys, epoch and sequence for the next forward cell,
    /// rekeying first if a trigger is due. `None` means the circuit is torn
    /// down, or reached the mandatory limit and could not rekey — then it
    /// must be destroyed (`needs_replacement`).
    pub fn next_send(&self, now: Instant) -> Option<SendSlot> {
        let mut s = self.lock();
        if s.closed || s.exhausted {
            return None;
        }
        s.expire_previous(now);
        if s.rekey_due(now) {
            if s.ratchet(now) {
                // Epoch number only — no circuit identifier, no timestamp.
                eprintln!("[v3] rekey: epoch {}", s.epoch);
            } else {
                // A rekey is DUE and the ratchet could not perform it, so
                // this circuit can never send another cell legitimately.
                //
                // The previous code only gave up when the sequence counter
                // was also exhausted, and otherwise fell through and kept
                // sending on the un-ratcheted keys — past the very limit
                // the rekey exists to enforce, indefinitely, with nothing
                // logged. That is a silent downgrade (CLAUDE.md invariant
                // 6: any failure is teardown plus zeroize) and it defeats
                // the bound on how much traffic one epoch's keys carry.
                //
                // Marking the circuit exhausted is what makes it visible:
                // `needs_replacement()` becomes true, so the health monitor
                // tears this circuit down and builds a replacement, which
                // is the only correct response to "cannot rekey".
                s.exhausted = true;
                eprintln!(
                    "[v3] rekey failed — circuit exhausted and must be replaced (epoch {})",
                    s.epoch
                );
                return None;
            }
        }
        let sequence = s.next_sequence;
        s.next_sequence += 1;
        s.cells_in_epoch += 1;
        s.sends_total += 1;
        Some(SendSlot {
            keys: s.current.clone(),
            epoch: s.epoch,
            sequence,
        })
    }

    /// Current epoch.
    pub fn epoch(&self) -> u16 {
        self.lock().epoch
    }

    /// Keys a backward cell carrying `epoch` must be opened with: current,
    /// or previous inside its grace window. Anything else is a discard.
    pub fn keys_for_epoch(&self, epoch: u16, now: Instant) -> Option<Arc<Vec<V3SessionKeys>>> {
        let mut s = self.lock();
        if s.closed {
            return None;
        }
        s.expire_previous(now);
        if epoch == s.epoch {
            return Some(s.current.clone());
        }
        match &s.previous {
            Some((keys, _)) if keys.first().map(|k| k.epoch) == Some(epoch) => Some(keys.clone()),
            _ => None,
        }
    }

    /// The one slot a `DESTROY` is built with (current epoch, a fresh
    /// sequence, no rekey), then close: every key is dropped. `None` if
    /// already closed — a circuit is destroyed at most once.
    pub fn take_destroy_slot(&self) -> Option<SendSlot> {
        let mut s = self.lock();
        if s.closed || s.current.is_empty() {
            return None;
        }
        let slot = SendSlot {
            keys: s.current.clone(),
            epoch: s.epoch,
            sequence: s.next_sequence,
        };
        s.next_sequence = s.next_sequence.saturating_add(1);
        s.close();
        Some(slot)
    }

    /// The guard tore the circuit down (verified `DESTROY` received).
    pub fn close(&self) {
        self.lock().close();
    }

    /// Forward cells allocated so far; link padding compares this across a
    /// slot to see whether the link carried anything.
    pub fn sends_total(&self) -> u64 {
        self.lock().sends_total
    }

    /// Replay check for a recognised backward padding cell.
    pub fn check_padding_replay(&self, sequence: u64) -> bool {
        self.lock().pad_replay.check_and_insert(sequence)
    }

    /// Rotate `lifetime` after `built` (ADR 0038 §3).
    pub fn with_rotation(self, built: Instant, lifetime: Duration) -> Self {
        self.lock().rotate_at = built.checked_add(lifetime);
        self
    }

    /// The circuit reached its lifetime: build a replacement, then DESTROY
    /// this one (soft handover — keep using it until the new one exists).
    pub fn rotation_due(&self, now: Instant) -> bool {
        let s = self.lock();
        !s.closed && s.rotate_at.is_some_and(|at| now >= at)
    }

    /// Torn down, or unable to continue: the caller must build a new
    /// circuit (and `DESTROY` this one if it is not closed yet).
    pub fn needs_replacement(&self) -> bool {
        let s = self.lock();
        s.closed || s.exhausted || s.loops.should_rebuild()
    }

    /// Allocate a slot and a fresh `loop_id` (keyed with the exit's current
    /// `loop` key) for one L3 loop cell. `None` when the circuit can't send.
    pub fn next_loop(&self, now: Instant) -> Option<(SendSlot, [u8; 16])> {
        let slot = self.next_send(now)?;
        let k = slot.keys.last()?.r#loop;
        let id = self.lock().loops.next(&k, now);
        Some((slot, id))
    }

    /// A loop body came back from the exit: `true` if it was one of ours.
    pub fn loop_returned(&self, body: &[u8]) -> bool {
        self.lock().loops.on_return(body)
    }

    /// Expire overdue loops; returns `(newly lost, sent, returned, lost)`.
    pub fn expire_loops(&self, now: Instant) -> (u32, u64, u64, u64) {
        let mut s = self.lock();
        let n = s.loops.expire(now);
        (n, s.loops.sent, s.loops.returned, s.loops.lost)
    }
}

#[cfg(any(test, feature = "internals"))]
impl ClientEpochs {
    /// Force a rekey now (tests and operator tooling). `false` if the
    /// epoch counter is exhausted or the circuit is closed.
    pub fn rekey_now(&self, now: Instant) -> bool {
        let mut s = self.lock();
        !s.closed && s.ratchet(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hops(n: u8, epoch: u16) -> Vec<V3SessionKeys> {
        (0..n)
            .map(|h| V3SessionKeys::derive(&[0x40 + h; 64], &[0x50 + h; 32], h, epoch))
            .collect()
    }

    fn policy(secs: u64, cells: u64) -> RekeyPolicy {
        RekeyPolicy {
            interval: Duration::from_secs(secs),
            cells,
        }
    }

    #[test]
    fn rekey_override_only_shortens() {
        let secs = |o| RekeyPolicy::with_override(600, o).interval.as_secs();
        assert_eq!(secs(None), 600);
        assert_eq!(secs(Some("30")), 30);
        assert_eq!(secs(Some("10")), 10);
        assert_eq!(secs(Some("9")), 600, "below the floor is ignored");
        assert_eq!(secs(Some("900")), 600, "never lengthens");
        assert_eq!(secs(Some("abc")), 600);
        assert_eq!(RekeyPolicy::with_override(600, None).cells, REKEY_CELLS);
    }

    #[test]
    fn sequence_continues_from_build_and_is_unique() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(4, 0), 5, policy(600, REKEY_CELLS), t);
        let a = e.next_send(t).unwrap();
        let b = e.next_send(t).unwrap();
        assert_eq!((a.epoch, a.sequence), (0, 5));
        assert_eq!((b.epoch, b.sequence), (0, 6));
    }

    #[test]
    fn interval_trigger_ratchets_every_hop_and_restarts_sequence() {
        let t = Instant::now();
        let k0 = hops(4, 0);
        let expected: Vec<_> = k0.iter().map(|k| k.next_epoch().unwrap()).collect();
        let e = ClientEpochs::new(k0, 9, policy(600, REKEY_CELLS), t);
        let _ = e.next_send(t).unwrap();
        let s = e.next_send(t + Duration::from_secs(600)).unwrap();
        assert_eq!((s.epoch, s.sequence), (1, 1));
        assert_eq!(*s.keys, expected);
        assert_eq!(e.epoch(), 1);
    }

    #[test]
    fn cell_budget_trigger_ratchets() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(3, 0), 1, policy(600, 3), t);
        for seq in 1..=3 {
            let s = e.next_send(t).unwrap();
            assert_eq!((s.epoch, s.sequence), (0, seq));
        }
        let s = e.next_send(t).unwrap();
        assert_eq!((s.epoch, s.sequence), (1, 1));
    }

    #[test]
    fn previous_epoch_keys_open_backward_cells_during_grace_only() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(4, 0), 1, policy(600, REKEY_CELLS), t);
        assert!(e.rekey_now(t));
        let prev = e.keys_for_epoch(0, t + Duration::from_secs(9)).unwrap();
        assert_eq!(prev[0].epoch, 0);
        assert!(
            prev.iter().all(|k| k.ms == [0u8; 64]),
            "retired MS zeroized"
        );
        assert_eq!(prev[2].bwd, hops(4, 0)[2].bwd, "other keys still usable");
        assert_eq!(e.keys_for_epoch(1, t).unwrap()[0].epoch, 1);
        assert!(e.keys_for_epoch(0, t + PREVIOUS_EPOCH_GRACE).is_none());
        assert!(
            e.keys_for_epoch(2, t).is_none(),
            "future epoch is a discard"
        );
    }

    #[test]
    fn exhausted_epoch_counter_destroys_at_sequence_limit() {
        let t = Instant::now();
        let e = ClientEpochs::new(
            hops(2, u16::MAX),
            SEQUENCE_LIMIT - 1,
            policy(600, u64::MAX),
            t,
        );
        let last = e.next_send(t).unwrap();
        assert_eq!(last.sequence, SEQUENCE_LIMIT - 1);
        assert!(
            e.next_send(t).is_none(),
            "cannot rekey at the limit: destroy"
        );
    }

    #[test]
    fn a_due_rekey_that_cannot_ratchet_stops_sending_and_asks_to_be_replaced() {
        // This assertion is the reverse of the one it replaces
        // (`exhausted_epoch_counter_below_limit_keeps_sending`), which
        // pinned the old behaviour: when a rekey was due and the ratchet
        // could not perform it, `next_send` fell through and kept sending
        // on the un-ratcheted keys as long as sequence space remained.
        //
        // That was wrong on three counts. It carried unbounded traffic
        // under one epoch's keys, which is the exact bound the rekey
        // policy exists to impose. It did it silently, against CLAUDE.md
        // invariant 6 ("any failure is teardown plus zeroize"). And it
        // contradicted `CircuitCore::v3_next_send`'s own documented
        // contract — "None for ... one that hit the mandatory rekey limit
        // and must be torn down" — so the doc and the code disagreed and
        // the doc was right.
        //
        // The old test asserted what the code did, not what was required.
        let t = Instant::now();
        // A circuit whose hops are already at the last epoch (so the
        // ratchet cannot advance) with a rekey immediately due.
        let e = ClientEpochs::new(hops(2, u16::MAX), 1, policy(0, REKEY_CELLS), t);

        assert!(
            e.next_send(t).is_none(),
            "a rekey is due and cannot be performed, so no further cell may be sent"
        );
        assert!(
            e.needs_replacement(),
            "and the circuit must ask to be replaced, or it becomes a zombie the \
             health monitor never rebuilds"
        );
    }

    /// Liveness check on the change above: a circuit that CAN still ratchet
    /// is unaffected — the fail-closed path must not fire on an ordinary
    /// rekey.
    #[test]
    fn a_due_rekey_that_can_ratchet_still_advances_the_epoch_and_keeps_sending() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(2, 0), 1, policy(0, REKEY_CELLS), t);
        let s = e
            .next_send(t)
            .expect("an ordinary rekey must not tear the circuit down");
        assert_eq!(s.epoch, 1, "the epoch advanced rather than being reused");
        assert!(!e.needs_replacement());
    }

    #[test]
    fn sequence_limit_forces_rekey() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(2, 0), SEQUENCE_LIMIT, policy(600, u64::MAX), t);
        let s = e.next_send(t).unwrap();
        assert_eq!((s.epoch, s.sequence), (1, 1));
    }

    #[test]
    fn destroy_slot_is_taken_once_then_everything_stops() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(4, 0), 1, policy(600, REKEY_CELLS), t);
        let _ = e.next_send(t).unwrap();
        assert!(!e.needs_replacement());
        let d = e.take_destroy_slot().unwrap();
        assert_eq!((d.epoch, d.sequence), (0, 2));
        assert_eq!(d.keys.len(), 4);
        assert!(e.needs_replacement());
        assert!(e.take_destroy_slot().is_none(), "destroyed at most once");
        assert!(e.next_send(t).is_none(), "no traffic after DESTROY");
        assert!(e.keys_for_epoch(0, t).is_none(), "no return traffic either");
        assert!(!e.rekey_now(t));
    }

    #[test]
    fn received_destroy_closes_and_drops_keys() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(3, 0), 1, policy(600, REKEY_CELLS), t);
        let held = e.keys_for_epoch(0, t).unwrap();
        e.close();
        assert!(e.needs_replacement());
        assert!(e.take_destroy_slot().is_none(), "no DESTROY echoed back");
        assert_eq!(
            Arc::strong_count(&held),
            1,
            "state no longer holds the keys"
        );
    }

    #[test]
    fn exhaustion_requires_replacement() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(2, u16::MAX), SEQUENCE_LIMIT, policy(600, u64::MAX), t);
        assert!(e.next_send(t).is_none());
        assert!(e.needs_replacement());
        assert!(
            e.take_destroy_slot().is_some(),
            "exhausted circuit can still be destroyed"
        );
    }

    #[test]
    fn rotation_due_at_lifetime_and_never_without_policy() {
        let t = Instant::now();
        let plain = ClientEpochs::new(hops(2, 0), 1, policy(600, REKEY_CELLS), t);
        assert!(!plain.rotation_due(t + Duration::from_secs(1 << 30)));
        let e = ClientEpochs::new(hops(2, 0), 1, policy(600, REKEY_CELLS), t)
            .with_rotation(t, Duration::from_secs(3600));
        assert!(!e.rotation_due(t + Duration::from_secs(3599)));
        assert!(e.rotation_due(t + Duration::from_secs(3600)));
        e.close();
        assert!(
            !e.rotation_due(t + Duration::from_secs(4000)),
            "closed circuits are rebuilt, not rotated"
        );
    }

    #[test]
    fn rotation_keeps_the_circuit_usable_until_replaced() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(2, 0), 1, policy(600, REKEY_CELLS), t)
            .with_rotation(t, Duration::from_secs(60));
        let later = t + Duration::from_secs(61);
        assert!(e.rotation_due(later));
        assert!(!e.needs_replacement());
        assert!(e.next_send(later).is_some(), "soft handover: still sends");
    }

    #[test]
    fn lifetime_override_only_shortens() {
        let s = |o| RotationPolicy::lifetime_with_override(3600, o).as_secs();
        assert_eq!(s(None), 3600);
        assert_eq!(s(Some("30")), 30);
        assert_eq!(s(Some("20")), 20);
        assert_eq!(s(Some("19")), 3600);
        assert_eq!(s(Some("7200")), 3600);
        assert_eq!(s(Some("x")), 3600);
    }

    #[test]
    fn jitter_stays_in_the_last_tenth() {
        let l = Duration::from_secs(3600);
        assert_eq!(RotationPolicy::jittered(l, 0.0), l);
        assert_eq!(RotationPolicy::jittered(l, 0.5), Duration::from_secs(3420));
        assert_eq!(RotationPolicy::jittered(l, 1.0), Duration::from_secs(3240));
        assert_eq!(RotationPolicy::jittered(l, 7.0), Duration::from_secs(3240));
    }

    #[test]
    fn sends_total_counts_every_slot_across_epochs() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(2, 0), 1, policy(600, 2), t);
        for _ in 0..5 {
            e.next_send(t).unwrap();
        }
        assert_eq!(e.sends_total(), 5);
        assert!(e.epoch() >= 2, "rekeys do not reset the total");
    }

    #[test]
    fn padding_replay_window_is_separate_from_data() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(2, 0), 1, policy(600, REKEY_CELLS), t);
        assert!(e.check_padding_replay(u64::MAX / 2));
        assert!(!e.check_padding_replay(u64::MAX / 2));
        assert!(e.check_padding_replay(u64::MAX / 2 + 1));
    }

    #[test]
    fn loops_use_the_exit_loop_key_and_lost_streak_forces_replacement() {
        let t = Instant::now();
        let e = ClientEpochs::new(hops(3, 0), 1, policy(600, REKEY_CELLS), t);
        let (slot, id) = e.next_loop(t).unwrap();
        assert_eq!(id, crate::circuit_control::loop_id(&slot.keys[2].r#loop, 0));
        assert!(e.loop_returned(&id));
        assert!(!e.needs_replacement());
        for _ in 0..3 {
            e.next_loop(t).unwrap();
        }
        let (n, sent, returned, lost) = e.expire_loops(t + crate::circuit_control::LOOP_TIMEOUT);
        assert_eq!((n, sent, returned, lost), (3, 4, 1, 3));
        assert!(e.needs_replacement(), "three lost loops in a row: rebuild");
    }

    #[test]
    fn concurrent_senders_never_share_a_key_sequence_pair() {
        let t = Instant::now();
        let e = Arc::new(ClientEpochs::new(hops(2, 0), 1, policy(600, 7), t));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let e = e.clone();
                std::thread::spawn(move || {
                    (0..50)
                        .map(|_| {
                            let s = e.next_send(t).unwrap();
                            (s.epoch, s.sequence)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut all: Vec<_> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n, "every (epoch, sequence) is unique");
    }
}
