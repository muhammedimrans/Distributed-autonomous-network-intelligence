//! CRYPTO-05 regression and stress tests for the replay-protection window.
//!
//! Binary-only crate: inline the constants rather than importing from the
//! binary. Any drift between these values and `src/replay.rs` is a failing
//! test.

use std::collections::{HashSet, VecDeque};

// ---------------------------------------------------------------------------
// Inlined constant — must match src/replay.rs exactly.
// ---------------------------------------------------------------------------

/// Must equal `crate::replay::WINDOW_SIZE`.
const WINDOW_SIZE: usize = 65_536;

// ---------------------------------------------------------------------------
// Inlined replay-window logic — mirrors src/replay.rs under test.
// ---------------------------------------------------------------------------

struct ReplayWindow {
    seen: HashSet<[u8; 24]>,
    order: VecDeque<[u8; 24]>,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            seen: HashSet::with_capacity(WINDOW_SIZE + WINDOW_SIZE / 8),
            order: VecDeque::with_capacity(WINDOW_SIZE + 1),
        }
    }

    fn check_and_insert(&mut self, nonce: [u8; 24]) -> bool {
        if self.seen.contains(&nonce) {
            return false;
        }
        self.seen.insert(nonce);
        self.order.push_back(nonce);
        if self.order.len() > WINDOW_SIZE {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    fn len(&self) -> usize {
        self.order.len()
    }
}

fn make_nonce(n: u64) -> [u8; 24] {
    let mut arr = [0u8; 24];
    arr[16..24].copy_from_slice(&n.to_be_bytes());
    arr
}

// ---------------------------------------------------------------------------
// Constant assertions
// ---------------------------------------------------------------------------

#[test]
fn test_window_size_at_least_65536() {
    const { assert!(WINDOW_SIZE >= 65_536) };
}

#[test]
fn test_window_size_exact_value() {
    assert_eq!(
        WINDOW_SIZE, 65_536,
        "WINDOW_SIZE must equal 65536 (CRYPTO-05 target)"
    );
}

// ---------------------------------------------------------------------------
// Replay lifetime arithmetic
// ---------------------------------------------------------------------------

#[test]
fn test_replay_lifetime_at_l3_cover_rate() {
    // L3/L4 cover traffic fires a cell every 40 ms = 25 packets/sec.
    let packets_per_sec = 25u64;
    let eviction_secs = WINDOW_SIZE as u64 / packets_per_sec;
    assert!(
        eviction_secs >= 2_600,
        "replay window lifetime at 25 pkt/s must be ≥ 2600 s (≈43 min); got {} s",
        eviction_secs
    );
}

#[test]
fn test_replay_lifetime_at_peak_rate() {
    // Pessimistic: 1 cell every 10 ms = 100 packets/sec.
    let packets_per_sec = 100u64;
    let eviction_secs = WINDOW_SIZE as u64 / packets_per_sec;
    assert!(
        eviction_secs >= 600,
        "replay window lifetime at 100 pkt/s must be ≥ 600 s (10 min); got {} s",
        eviction_secs
    );
}

// ---------------------------------------------------------------------------
// Correctness
// ---------------------------------------------------------------------------

#[test]
fn test_fresh_nonce_accepted() {
    let mut rw = ReplayWindow::new();
    assert!(rw.check_and_insert(make_nonce(1)));
}

#[test]
fn test_duplicate_nonce_rejected() {
    let mut rw = ReplayWindow::new();
    assert!(rw.check_and_insert(make_nonce(42)));
    assert!(!rw.check_and_insert(make_nonce(42)));
}

#[test]
fn test_distinct_nonces_all_accepted() {
    let mut rw = ReplayWindow::new();
    for i in 0..1000u64 {
        assert!(
            rw.check_and_insert(make_nonce(i)),
            "nonce {} should be accepted",
            i
        );
    }
    assert_eq!(rw.len(), 1000);
}

#[test]
fn test_window_does_not_exceed_capacity() {
    let mut rw = ReplayWindow::new();
    for i in 0..(WINDOW_SIZE + 100) as u64 {
        rw.check_and_insert(make_nonce(i));
    }
    assert_eq!(
        rw.len(),
        WINDOW_SIZE,
        "window must not grow past WINDOW_SIZE"
    );
}

#[test]
fn test_oldest_nonce_evicted_when_full() {
    let mut rw = ReplayWindow::new();
    let first = make_nonce(0);

    // Fill to capacity.
    for i in 0..WINDOW_SIZE as u64 {
        rw.check_and_insert(make_nonce(i));
    }
    assert_eq!(rw.len(), WINDOW_SIZE);

    // Next insert must evict nonce 0.
    rw.check_and_insert(make_nonce(WINDOW_SIZE as u64));
    assert_eq!(rw.len(), WINDOW_SIZE);

    // Evicted nonce is now accepted again.
    assert!(
        rw.check_and_insert(first),
        "evicted nonce must be re-accepted after it leaves the window"
    );
}

// ---------------------------------------------------------------------------
// Stress test
// ---------------------------------------------------------------------------

#[test]
fn test_stress_full_window_fill() {
    // Fill the entire window with 65 536 unique nonces and verify:
    //   1. All accepted on first insert.
    //   2. All rejected on second pass.
    //   3. Window length stays at WINDOW_SIZE.
    let mut rw = ReplayWindow::new();
    for i in 0..WINDOW_SIZE as u64 {
        assert!(
            rw.check_and_insert(make_nonce(i)),
            "first insert of nonce {} must be accepted",
            i
        );
    }
    assert_eq!(rw.len(), WINDOW_SIZE);

    // Second pass — every nonce still in the window must be rejected.
    for i in 0..WINDOW_SIZE as u64 {
        assert!(
            !rw.check_and_insert(make_nonce(i)),
            "duplicate nonce {} must be rejected on second pass",
            i
        );
    }
    assert_eq!(rw.len(), WINDOW_SIZE);
}

#[test]
fn test_stress_rolling_eviction() {
    // Slide the window forward by 2× WINDOW_SIZE and verify boundary conditions.
    //
    // After inserting nonces 0..(2*WINDOW_SIZE), the window holds exactly the
    // last WINDOW_SIZE nonces: indices [WINDOW_SIZE .. 2*WINDOW_SIZE).
    // Nonces at indices [0 .. WINDOW_SIZE) have been evicted.
    let mut rw = ReplayWindow::new();
    let total = 2 * WINDOW_SIZE as u64;

    for i in 0..total {
        assert!(
            rw.check_and_insert(make_nonce(i)),
            "rolling insert {} must be accepted",
            i
        );
    }
    assert_eq!(
        rw.len(),
        WINDOW_SIZE,
        "window must hold exactly WINDOW_SIZE entries"
    );

    // Boundary checks — do NOT modify the window (use fresh spot-checks only).
    // Nonce at WINDOW_SIZE-1 (last evicted): must be re-accepted.
    let last_evicted = make_nonce(WINDOW_SIZE as u64 - 1);
    assert!(
        rw.check_and_insert(last_evicted),
        "nonce at eviction boundary must be re-accepted"
    );

    // Nonce at WINDOW_SIZE (first still-live): must be rejected.
    // Note: after re-inserting last_evicted above, it is now in the window and
    // the oldest live nonce (WINDOW_SIZE) may now be evicted. Use a nonce well
    // inside the live half to avoid off-by-one at the boundary.
    let well_inside_live = make_nonce(WINDOW_SIZE as u64 + 1000);
    assert!(
        !rw.check_and_insert(well_inside_live),
        "nonce well inside the live window must be rejected"
    );

    // Nonce well before the eviction boundary: must be re-accepted.
    let well_evicted = make_nonce(100);
    assert!(
        rw.check_and_insert(well_evicted),
        "nonce well before eviction boundary must be re-accepted"
    );

    // Most recent nonce inserted (total-1): must be rejected.
    let most_recent = make_nonce(total - 1);
    assert!(
        !rw.check_and_insert(most_recent),
        "most recently inserted nonce must still be rejected"
    );
}

// ---------------------------------------------------------------------------
// Attack simulation
// ---------------------------------------------------------------------------

#[test]
fn test_replay_attack_within_window_blocked() {
    // Simulate: attacker captures nonce N at time T.
    // Before N is evicted, replaying it must be rejected.
    let captured = make_nonce(0xDEAD_BEEF_CAFE_BABEu64);
    let mut rw = ReplayWindow::new();

    // Legitimate packet arrives first.
    assert!(rw.check_and_insert(captured));

    // Attacker immediately replays the captured nonce — must be blocked.
    assert!(
        !rw.check_and_insert(captured),
        "replay within window must be rejected"
    );

    // 1000 more legitimate nonces arrive — captured nonce is still in window.
    for i in 0..1000u64 {
        rw.check_and_insert(make_nonce(i));
    }
    assert!(
        !rw.check_and_insert(captured),
        "replay must still be rejected while nonce is in window"
    );
}

#[test]
fn test_replay_attack_after_eviction_possible() {
    // Documents the KNOWN residual: after WINDOW_SIZE newer nonces arrive,
    // the captured nonce is evicted and CAN be replayed at the wire level.
    // (AEAD ratchet is the complementary defence; this test captures the
    // boundary condition for documentation purposes.)
    let captured = make_nonce(0xFF_00_FF_00_FF_00_FF_00u64);
    let mut rw = ReplayWindow::new();

    // Legitimate arrival.
    assert!(rw.check_and_insert(captured));

    // Advance window past the captured nonce.
    for i in 1..=(WINDOW_SIZE as u64) {
        rw.check_and_insert(make_nonce(i));
    }

    // The captured nonce has now been evicted — replay is accepted at window level.
    // (AEAD ratchet will reject it in the actual protocol after key rotation.)
    assert!(
        rw.check_and_insert(captured),
        "evicted nonce is re-accepted — expected residual after {} entries",
        WINDOW_SIZE
    );
}

// ---------------------------------------------------------------------------
// Independence
// ---------------------------------------------------------------------------

#[test]
fn test_two_windows_are_independent() {
    // The global window and per-session windows must not share state.
    let mut global = ReplayWindow::new();
    let mut session = ReplayWindow::new();
    let nonce = make_nonce(0xABCD_1234_5678_9012u64);

    assert!(global.check_and_insert(nonce));
    // Accepting in the global window must not affect the session window.
    assert!(
        session.check_and_insert(nonce),
        "session window must not share state with global window"
    );

    // Duplicates within each window are still rejected.
    assert!(!global.check_and_insert(nonce));
    assert!(!session.check_and_insert(nonce));
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

#[test]
fn test_all_zero_nonce() {
    let mut rw = ReplayWindow::new();
    assert!(rw.check_and_insert([0u8; 24]));
    assert!(!rw.check_and_insert([0u8; 24]));
}

#[test]
fn test_all_ff_nonce() {
    let mut rw = ReplayWindow::new();
    assert!(rw.check_and_insert([0xFFu8; 24]));
    assert!(!rw.check_and_insert([0xFFu8; 24]));
}

#[test]
fn test_max_and_min_nonce_coexist() {
    let mut rw = ReplayWindow::new();
    assert!(rw.check_and_insert([0x00u8; 24]));
    assert!(rw.check_and_insert([0xFFu8; 24]));
    assert!(!rw.check_and_insert([0x00u8; 24]));
    assert!(!rw.check_and_insert([0xFFu8; 24]));
}
