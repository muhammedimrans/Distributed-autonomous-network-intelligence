#![allow(dead_code)]
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

/// Number of nonces retained in the sliding replay window.
///
/// At L3 cover-traffic cadence (40 ms, 25 pkt/s) the oldest nonce is
/// evicted after 65 536 / 25 ≈ 43.7 minutes — well beyond the ratchet key
/// lifetime (~4 s at full L3 rate), so a replayed cell will always land in
/// a different ratchet epoch and fail AEAD decryption before the nonce is
/// recycled.
///
/// Memory per window: ~4 MB (HashSet ~2.4 MB + VecDeque ~1.6 MB).
pub const WINDOW_SIZE: usize = 65_536;

#[derive(Clone, Debug)]
pub struct ReplayWindow {
    seen: HashSet<[u8; 24]>,
    order: VecDeque<[u8; 24]>,
    /// Per-instance cap, defaulting to `WINDOW_SIZE`. Lets a caller with a
    /// narrower, more numerous set of concurrent windows (e.g. one per
    /// active hidden-service rendezvous splice, bounded by
    /// `RENDEZVOUS_TABLE_MAX`) request a smaller instance than the
    /// node-wide classical replay window uses, without changing `new()`'s
    /// existing behavior for any current caller.
    window_size: usize,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::with_capacity(WINDOW_SIZE)
    }

    /// Same algorithm as `new()`, with a caller-chosen capacity instead of
    /// the default `WINDOW_SIZE`. See the `window_size` field doc comment.
    pub fn with_capacity(window_size: usize) -> Self {
        Self {
            seen: HashSet::with_capacity(window_size + window_size / 8),
            order: VecDeque::with_capacity(window_size + 1),
            window_size,
        }
    }

    /// Load a previously-saved window for a specific node port.
    pub fn load_for_port(port: u16) -> Self {
        let mut rw = Self::new();
        let path = match replay_path_for_port(port) {
            Some(p) => p,
            None => return rw,
        };
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(_) => return rw,
        };
        for chunk in data.chunks_exact(24) {
            let mut arr = [0u8; 24];
            arr.copy_from_slice(chunk);
            if rw.seen.insert(arr) {
                rw.order.push_back(arr);
            }
        }
        // Respect the window cap even if the file was larger
        while rw.order.len() > rw.window_size {
            if let Some(old) = rw.order.pop_front() {
                rw.seen.remove(&old);
            }
        }
        eprintln!(
            "[replay] loaded {} nonces from {}",
            rw.order.len(),
            path.display()
        );
        rw
    }

    /// Persist the window for a specific node port.
    pub fn save_for_port(&self, port: u16) {
        let path = match replay_path_for_port(port) {
            Some(p) => p,
            None => return,
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let bytes: Vec<u8> = self.order.iter().flat_map(|n| n.iter().copied()).collect();
        match std::fs::write(&path, &bytes) {
            Ok(_) => eprintln!(
                "[replay] saved {} nonces to {}",
                self.order.len(),
                path.display()
            ),
            Err(e) => eprintln!("[replay] save failed: {}", e),
        }
    }

    pub fn check_and_insert(&mut self, nonce: &[u8; 24]) -> bool {
        if self.seen.contains(nonce) {
            return false;
        }

        self.seen.insert(*nonce);
        self.order.push_back(*nonce);

        if self.order.len() > self.window_size {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }

        true
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

pub fn replay_path_for_port(port: u16) -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let name = if port == 0 {
        "replay_window.bin".to_string()
    } else {
        format!("replay_window_{}.bin", port)
    };
    Some(PathBuf::from(home).join(".zero_protocol").join(name))
}

// ---------------------------------------------------------------------------
// SlidingReplayWindow — architecture §9.5 (sequence bitmap)
// ---------------------------------------------------------------------------
//
// Isolated from the legacy `ReplayWindow` (nonce HashSet) above. Do not wire
// this into the daemon yet; live callers still use `ReplayWindow`.
//
// Memory: 1024 B bitmap + Option<u64> for H. No generation counters —
// clear-on-advance is sufficient because slot(seq) = seq % W has period W
// and the window width is exactly W, so each slot maps to exactly one
// currently-in-window sequence. Clearing newly-exposed high slots and
// clearing vacated low slots are the same ring operation.

/// Consensus default `replay_window` (architecture §2.6 / §9.5).
pub const SLIDING_WINDOW_BITS: usize = 8192;
/// Bitmap byte length: 8192 / 8 = 1024.
pub const SLIDING_BITMAP_BYTES: usize = SLIDING_WINDOW_BITS / 8;

/// Per-direction, per-hop sliding replay window over `sequence` (§9.5).
///
/// Algorithm:
/// - `seq > H` → accept, advance `H`, clear-on-advance, mark `seq`.
/// - `H − W < seq ≤ H` and unseen at `seq % W` → accept, mark seen.
/// - otherwise → reject.
#[derive(Clone)]
pub struct SlidingReplayWindow {
    /// Highest accepted sequence. `None` before the first packet.
    h: Option<u64>,
    /// 8192-bit ring; bit `seq % W` records whether that in-window seq was seen.
    bitmap: [u8; SLIDING_BITMAP_BYTES],
}

impl Default for SlidingReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingReplayWindow {
    pub fn new() -> Self {
        Self {
            h: None,
            bitmap: [0u8; SLIDING_BITMAP_BYTES],
        }
    }

    /// Highest accepted sequence, if any packet has been accepted.
    pub fn highest(&self) -> Option<u64> {
        self.h
    }

    /// Accept or reject `seq`. Returns `true` if accepted (and recorded).
    pub fn check_and_insert(&mut self, seq: u64) -> bool {
        let w = SLIDING_WINDOW_BITS as u64;

        match self.h {
            None => {
                // First packet: establish H, mark seq. Bitmap starts clear.
                self.bitmap = [0u8; SLIDING_BITMAP_BYTES];
                self.h = Some(seq);
                self.set_bit(seq);
                true
            }
            Some(h) if seq > h => {
                let jump = seq - h;
                if jump >= w {
                    // All prior slots are outside the new window — full wipe.
                    self.bitmap = [0u8; SLIDING_BITMAP_BYTES];
                } else {
                    // Clear newly-exposed slots in (h_old, h_new].
                    // Identical to clearing vacated low slots: same ring indices.
                    let mut s = h + 1;
                    loop {
                        self.clear_bit(s);
                        if s == seq {
                            break;
                        }
                        s += 1;
                    }
                }
                self.h = Some(seq);
                self.set_bit(seq);
                true
            }
            Some(h) if seq <= h && Self::above_lower_bound(h, seq, w) => {
                if self.test_bit(seq) {
                    false
                } else {
                    self.set_bit(seq);
                    true
                }
            }
            Some(_) => false,
        }
    }

    /// Exclusive lower bound: `H − W < seq` (with no wrap within an epoch).
    ///
    /// When `H < W`, `H − W` is negative — every `seq ≤ H` satisfies the
    /// lower bound in unsigned sequence space.
    fn above_lower_bound(h: u64, seq: u64, w: u64) -> bool {
        if h < w {
            true
        } else {
            seq > h - w
        }
    }

    fn slot(seq: u64) -> usize {
        (seq % SLIDING_WINDOW_BITS as u64) as usize
    }

    fn test_bit(&self, seq: u64) -> bool {
        let i = Self::slot(seq);
        (self.bitmap[i / 8] & (1u8 << (i % 8))) != 0
    }

    fn set_bit(&mut self, seq: u64) {
        let i = Self::slot(seq);
        self.bitmap[i / 8] |= 1u8 << (i % 8);
    }

    fn clear_bit(&mut self, seq: u64) {
        let i = Self::slot(seq);
        self.bitmap[i / 8] &= !(1u8 << (i % 8));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce_from(bytes: [u8; 24]) -> [u8; 24] {
        bytes
    }

    #[test]
    fn fresh_nonce_accepted() {
        let mut rw = ReplayWindow::new();
        let n = nonce_from([0x01u8; 24]);
        assert!(rw.check_and_insert(&n), "fresh nonce must be accepted");
    }

    #[test]
    fn duplicate_nonce_rejected() {
        let mut rw = ReplayWindow::new();
        let n = nonce_from([0x02u8; 24]);
        assert!(rw.check_and_insert(&n), "first insert must succeed");
        assert!(!rw.check_and_insert(&n), "duplicate nonce must be rejected");
    }

    #[test]
    fn distinct_nonces_all_accepted() {
        let mut rw = ReplayWindow::new();
        for i in 0u8..=200 {
            let mut bytes = [0u8; 24];
            bytes[23] = i;
            let n = nonce_from(bytes);
            assert!(rw.check_and_insert(&n), "nonce {} must be accepted", i);
        }
        assert_eq!(rw.len(), 201);
    }

    #[test]
    fn window_evicts_oldest_when_full() {
        let mut rw = ReplayWindow::new();

        // Fill the window exactly
        let mut first_nonce = [0u8; 24];
        for i in 0..WINDOW_SIZE {
            let mut bytes = [0u8; 24];
            let i_bytes = (i as u32).to_be_bytes();
            bytes[20..24].copy_from_slice(&i_bytes);
            if i == 0 {
                first_nonce = bytes;
            }
            let n = nonce_from(bytes);
            rw.check_and_insert(&n);
        }
        assert_eq!(rw.len(), WINDOW_SIZE);

        // Insert one more — should evict nonce[0]
        let mut overflow_bytes = [0xFFu8; 24];
        overflow_bytes[0] = 0xAB;
        rw.check_and_insert(&nonce_from(overflow_bytes));
        assert_eq!(rw.len(), WINDOW_SIZE, "window must not exceed WINDOW_SIZE");

        // The evicted nonce[0] should now be accepted again
        assert!(
            rw.check_and_insert(&nonce_from(first_nonce)),
            "evicted nonce must be re-accepted after eviction"
        );
    }

    #[test]
    fn len_increments_correctly() {
        let mut rw = ReplayWindow::new();
        assert_eq!(rw.len(), 0);
        rw.check_and_insert(&nonce_from([0x10u8; 24]));
        assert_eq!(rw.len(), 1);
        rw.check_and_insert(&nonce_from([0x10u8; 24])); // duplicate, no increment
        assert_eq!(rw.len(), 1);
        rw.check_and_insert(&nonce_from([0x20u8; 24]));
        assert_eq!(rw.len(), 2);
    }

    // ── SlidingReplayWindow (§9.5) ──────────────────────────────────────────

    #[test]
    fn sliding_accept_in_order_sequence() {
        let mut w = SlidingReplayWindow::new();
        for seq in 0u64..64 {
            assert!(
                w.check_and_insert(seq),
                "in-order seq {seq} must be accepted"
            );
            assert_eq!(w.highest(), Some(seq));
        }
    }

    #[test]
    fn sliding_reject_exact_duplicate() {
        let mut w = SlidingReplayWindow::new();
        assert!(w.check_and_insert(7));
        assert!(
            !w.check_and_insert(7),
            "exact duplicate of H must be rejected"
        );
        assert_eq!(w.highest(), Some(7));
    }

    #[test]
    fn sliding_accept_out_of_order_in_window() {
        let mut w = SlidingReplayWindow::new();
        assert!(w.check_and_insert(10));
        // 8 and 9 are in (10-W, 10] and unseen
        assert!(w.check_and_insert(8), "out-of-order 8 must be accepted");
        assert!(w.check_and_insert(9), "out-of-order 9 must be accepted");
        assert_eq!(w.highest(), Some(10), "H must not move on in-window fill");
    }

    #[test]
    fn sliding_reject_at_exactly_h_minus_w() {
        let mut w = SlidingReplayWindow::new();
        let h = 100u64 + SLIDING_WINDOW_BITS as u64; // 8292
        assert!(w.check_and_insert(h));
        let boundary = h - SLIDING_WINDOW_BITS as u64; // 100 == H-W
        assert!(
            !w.check_and_insert(boundary),
            "seq == H-W is the exclusive lower bound and must be rejected"
        );
    }

    #[test]
    fn sliding_accept_at_exactly_h_minus_w_plus_one() {
        let mut w = SlidingReplayWindow::new();
        let h = 100u64 + SLIDING_WINDOW_BITS as u64;
        assert!(w.check_and_insert(h));
        let edge = h - SLIDING_WINDOW_BITS as u64 + 1; // 101 == H-W+1
        assert!(
            w.check_and_insert(edge),
            "seq == H-W+1 is the inclusive lower edge and must be accepted"
        );
    }

    #[test]
    fn sliding_reject_replay_of_in_window_accepted() {
        let mut w = SlidingReplayWindow::new();
        assert!(w.check_and_insert(50));
        assert!(w.check_and_insert(40)); // in-window out-of-order
        assert!(
            !w.check_and_insert(40),
            "replay of an in-window-accepted seq must be rejected"
        );
        assert!(!w.check_and_insert(50), "replay of H must still be rejected");
    }

    #[test]
    fn sliding_large_jump_wipes_stale_slots() {
        // Proof that clear-on-advance works. Without a wipe on jump ≥ W,
        // slot 50 would still be set from seq=50 after the jump, and the
        // later in-window seq that collides on slot 50 would be falsely
        // rejected.
        let mut w = SlidingReplayWindow::new();
        let wbits = SLIDING_WINDOW_BITS as u64;

        assert!(w.check_and_insert(50)); // marks slot 50
        // Also accept a few neighbours so H is established away from 50.
        assert!(w.check_and_insert(100));

        // Jump ≥ W to 100 + W + 10 = 8302. New window: (1110, 8302].
        let new_h = 100 + wbits + 10;
        assert!(new_h - 100 >= wbits);
        assert!(w.check_and_insert(new_h));
        assert_eq!(w.highest(), Some(new_h));

        // seq = W+50 = 8242 shares slot 50 with the pre-jump seq=50, and
        // lies inside the new window: 1110 < 8242 ≤ 8302.
        let collider = wbits + 50;
        assert!(
            collider > new_h - wbits && collider <= new_h,
            "collider must be in-window for this to be a meaningful probe"
        );
        assert_eq!(
            collider % wbits,
            50,
            "collider must share the stale ring slot"
        );
        assert!(
            w.check_and_insert(collider),
            "after jump ≥ W, stale slot must be clear — collider must be accepted"
        );
    }

    #[test]
    fn sliding_wraparound_across_multiple_w_multiples() {
        let mut w = SlidingReplayWindow::new();
        let wb = SLIDING_WINDOW_BITS as u64;

        // Cross 0, W, 2W, 3W with in-order advances and in-window fills.
        for k in 0u64..4 {
            let base = k * wb;
            assert!(
                w.check_and_insert(base),
                "advance to {base} (= {k}*W) must be accepted"
            );
            // Fill a mid-window hole from the previous window's perspective
            // only when k ≥ 1: base-1 is in (base-W, base].
            if k >= 1 {
                let hole = base - 1;
                assert!(
                    w.check_and_insert(hole),
                    "in-window seq {hole} after landing on {base} must be accepted"
                );
                assert!(
                    !w.check_and_insert(hole),
                    "replay of {hole} must be rejected"
                );
            }
            // Too old: base - W (exclusive bound) when base ≥ W.
            if base >= wb {
                let too_old = base - wb;
                assert!(
                    !w.check_and_insert(too_old),
                    "seq {too_old} (== H-W) must be rejected"
                );
            }
        }

        // A fresh seq just inside the window after 3W must still accept.
        let h = 3 * wb;
        assert_eq!(w.highest(), Some(h));
        let fresh = h - 10;
        assert!(w.check_and_insert(fresh));
        assert!(!w.check_and_insert(fresh));
    }
}
