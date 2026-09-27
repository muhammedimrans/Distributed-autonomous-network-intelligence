//! Runtime-4 — client-side reassembly of segmented V3 backward return
//! packets, per architecture §10.3 ("Internet → client... Still oversized...
//! apply inner segmentation using `segment_id` and `flags` in the
//! redundancy header. Client reassembles, bounded at 8 segments / 5 s,
//! incomplete sets discarded silently").
//!
//! Uses only the already-frozen `RedundancyHeader.segment_id`/`flags`
//! fields (`onion_fwd::FLAG_SEGMENT_CONTINUES`) that `onion_bwd`'s own
//! exit-seal already serializes onto the wire — no new wire format.
//! `mtu.rs`'s `InnerSegmenter`/`InnerReassembler` were evaluated for reuse
//! and rejected: they define their own separate 6-byte in-payload header,
//! which is not what architecture §9.4/§10.3 specifies lives in the
//! already-existing 16-byte redundancy header, and are unused by any other
//! caller in the codebase (see the Runtime-4 completion report §2 for the
//! full evaluation).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::onion_fwd::{RedundancyHeader, FLAG_SEGMENT_CONTINUES};

/// §10.3: bounded at 8 segments.
pub const MAX_SEGMENTS: u32 = 8;
/// §10.3: incomplete sets discarded after 5 seconds.
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

struct InProgress {
    chunks: Vec<Vec<u8>>,
    next_expected: u32,
    started_at: Instant,
}

/// One reassembly slot per circuit (keyed by whatever the caller uses to
/// identify a circuit — e.g. circuit index). A circuit can have at most one
/// in-progress multi-segment set at a time: a new segment_id=0/CONTINUES
/// packet for a circuit that already has an in-progress set silently
/// discards the stale set (fail-closed, no partial-data confusion) and
/// starts fresh — mirroring §10.3's "incomplete sets discarded silently".
#[derive(Default)]
pub struct BackwardReassembler {
    slots: HashMap<u64, InProgress>,
}

/// Outcome of feeding one backward cell's recovered `(header, chunk)` into
/// the reassembler.
#[derive(Debug, PartialEq, Eq)]
pub enum Fed {
    /// Not segmented (or reassembly completed) — here is the full packet.
    Complete(Vec<u8>),
    /// Part of a multi-segment set; still waiting for more.
    Pending,
    /// Malformed segment sequence (out-of-order, too many segments, or a
    /// continuation packet with no matching in-progress set) — discarded
    /// silently, per §10.3 and CLAUDE.md's no-observable-response-on-failure
    /// invariant. Never returns an error type the caller could turn into an
    /// observable signal back toward the network.
    Discarded,
}

impl BackwardReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one recovered backward chunk for circuit `slot_key`. `now` is
    /// threaded through (rather than read internally) so tests can drive
    /// the 5-second timeout deterministically.
    pub fn feed(
        &mut self,
        slot_key: u64,
        hdr: &RedundancyHeader,
        chunk: Vec<u8>,
        now: Instant,
    ) -> Fed {
        self.prune_expired(now);

        let continues = hdr.flags & FLAG_SEGMENT_CONTINUES != 0;

        if hdr.segment_id == 0 && !continues {
            // The common case, unchanged from before Runtime-4: a single,
            // complete, unsegmented packet. Also implicitly discards any
            // stale in-progress set for this circuit (a fresh segment_id=0
            // start always wins).
            self.slots.remove(&slot_key);
            return Fed::Complete(chunk);
        }

        if hdr.segment_id == 0 && continues {
            // Start of a new set. Replaces any stale in-progress set.
            self.slots.insert(
                slot_key,
                InProgress {
                    chunks: vec![chunk],
                    next_expected: 1,
                    started_at: now,
                },
            );
            return Fed::Pending;
        }

        // segment_id > 0: must match an in-progress set at the expected index.
        let Some(slot) = self.slots.get_mut(&slot_key) else {
            return Fed::Discarded;
        };
        if hdr.segment_id != slot.next_expected {
            self.slots.remove(&slot_key);
            return Fed::Discarded;
        }
        if slot.next_expected >= MAX_SEGMENTS {
            self.slots.remove(&slot_key);
            return Fed::Discarded;
        }

        slot.chunks.push(chunk);
        slot.next_expected += 1;

        if continues {
            return Fed::Pending;
        }

        // Last segment — finalize.
        let slot = self.slots.remove(&slot_key).expect("just matched above");
        let mut assembled = Vec::new();
        for c in slot.chunks {
            assembled.extend_from_slice(&c);
        }
        Fed::Complete(assembled)
    }

    fn prune_expired(&mut self, now: Instant) {
        self.slots
            .retain(|_, slot| now.duration_since(slot.started_at) < REASSEMBLY_TIMEOUT);
    }

    #[cfg(test)]
    pub fn active_slots(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(flags: u16, segment_id: u32) -> RedundancyHeader {
        RedundancyHeader {
            inner_len: 0,
            flags,
            segment_id,
            check: [0u8; 8],
        }
    }

    #[test]
    fn unsegmented_packet_completes_immediately() {
        let mut r = BackwardReassembler::new();
        let now = Instant::now();
        let out = r.feed(1, &hdr(0, 0), b"hello".to_vec(), now);
        assert_eq!(out, Fed::Complete(b"hello".to_vec()));
        assert_eq!(r.active_slots(), 0);
    }

    #[test]
    fn three_segment_set_reassembles_in_order() {
        let mut r = BackwardReassembler::new();
        let now = Instant::now();
        assert_eq!(
            r.feed(1, &hdr(FLAG_SEGMENT_CONTINUES, 0), b"AAA".to_vec(), now),
            Fed::Pending
        );
        assert_eq!(r.active_slots(), 1);
        assert_eq!(
            r.feed(1, &hdr(FLAG_SEGMENT_CONTINUES, 1), b"BBB".to_vec(), now),
            Fed::Pending
        );
        assert_eq!(
            r.feed(1, &hdr(0, 2), b"CCC".to_vec(), now),
            Fed::Complete(b"AAABBBCCC".to_vec())
        );
        assert_eq!(r.active_slots(), 0);
    }

    #[test]
    fn out_of_order_segment_is_discarded_not_reordered() {
        let mut r = BackwardReassembler::new();
        let now = Instant::now();
        r.feed(1, &hdr(FLAG_SEGMENT_CONTINUES, 0), b"AAA".to_vec(), now);
        // segment 2 arrives before segment 1 — must be discarded, never
        // silently reordered or accepted out of sequence.
        let out = r.feed(1, &hdr(0, 2), b"CCC".to_vec(), now);
        assert_eq!(out, Fed::Discarded);
        assert_eq!(r.active_slots(), 0);
    }

    #[test]
    fn continuation_with_no_matching_start_is_discarded() {
        let mut r = BackwardReassembler::new();
        let now = Instant::now();
        let out = r.feed(1, &hdr(0, 3), b"orphan".to_vec(), now);
        assert_eq!(out, Fed::Discarded);
    }

    #[test]
    fn more_than_max_segments_is_discarded() {
        let mut r = BackwardReassembler::new();
        let now = Instant::now();
        r.feed(1, &hdr(FLAG_SEGMENT_CONTINUES, 0), b"0".to_vec(), now);
        for i in 1..MAX_SEGMENTS {
            let out = r.feed(1, &hdr(FLAG_SEGMENT_CONTINUES, i), b"x".to_vec(), now);
            assert_eq!(out, Fed::Pending, "segment {i} should still be pending");
        }
        // The (MAX_SEGMENTS)'th segment (index == MAX_SEGMENTS) exceeds the
        // 8-segment bound and must be discarded, not accepted.
        let out = r.feed(1, &hdr(0, MAX_SEGMENTS), b"overflow".to_vec(), now);
        assert_eq!(out, Fed::Discarded);
        assert_eq!(r.active_slots(), 0);
    }

    #[test]
    fn expired_incomplete_set_is_discarded_silently() {
        let mut r = BackwardReassembler::new();
        let t0 = Instant::now();
        r.feed(1, &hdr(FLAG_SEGMENT_CONTINUES, 0), b"AAA".to_vec(), t0);
        assert_eq!(r.active_slots(), 1);

        let t1 = t0 + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
        // A feed for an unrelated circuit at t1 must still prune the
        // expired slot for circuit 1 (prune runs on every feed()).
        let out = r.feed(2, &hdr(0, 0), b"unrelated".to_vec(), t1);
        assert_eq!(out, Fed::Complete(b"unrelated".to_vec()));
        assert_eq!(
            r.active_slots(),
            0,
            "the stale circuit-1 slot must have been pruned"
        );
    }

    #[test]
    fn distinct_circuits_do_not_cross_contaminate() {
        let mut r = BackwardReassembler::new();
        let now = Instant::now();
        r.feed(
            1,
            &hdr(FLAG_SEGMENT_CONTINUES, 0),
            b"circuit1-".to_vec(),
            now,
        );
        r.feed(
            2,
            &hdr(FLAG_SEGMENT_CONTINUES, 0),
            b"circuit2-".to_vec(),
            now,
        );
        assert_eq!(r.active_slots(), 2);
        let out1 = r.feed(1, &hdr(0, 1), b"end1".to_vec(), now);
        assert_eq!(out1, Fed::Complete(b"circuit1-end1".to_vec()));
        // circuit 2's set must be untouched by circuit 1 completing.
        assert_eq!(r.active_slots(), 1);
        let out2 = r.feed(2, &hdr(0, 1), b"end2".to_vec(), now);
        assert_eq!(out2, Fed::Complete(b"circuit2-end2".to_vec()));
    }
}
