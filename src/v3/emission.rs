//! Slot-scheduled emission (P2-14, architecture §12.3 rule 2).
//!
//! §12.3 rule 1 fixes the client↔guard link to a constant cell rate taken
//! from the rate ladder; rule 2 says what each of those slots carries:
//!
//! > Every slot MUST carry a real cell if queued, otherwise PADDING.
//!
//! The consequence for the data plane is that a packet arriving from the
//! TUN device must **not** reach the wire on arrival. If it did, the
//! inter-cell gaps would carry the arrival process — the shape of the
//! user's traffic — even though every cell is indistinguishable. Arrival
//! must only ever move a packet into a queue; the slot scheduler is the
//! sole thing that transmits.
//!
//! This module is that queue. It holds *IP packets*, not built cells, on
//! purpose: the epoch and sequence number of a V3 cell are drawn when the
//! cell is built, so building at enqueue time and transmitting later would
//! put sequence numbers on the wire out of order whenever a padding cell
//! overtook a queued one. Building at emission time keeps the forward
//! sequence strictly monotonic, which is what the relay's replay window
//! expects.
//!
//! The queue is bounded (CLAUDE.md: no unbounded allocation from network
//! input) and drops from the tail when full: refusing the newest packet
//! keeps the queue in arrival order, where dropping from the head would
//! reorder a TCP flow and cost more than the drop itself.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Packets a circuit may hold waiting for a slot. At rate-ladder step 0
/// (50 cells/s) this is ~1.3 s of backlog, which is long enough to ride
/// out a burst and short enough that a queued packet is still worth
/// sending when its slot comes.
pub const MAX_EMISSION_QUEUE_CELLS: usize = 64;

/// Bounded FIFO of IP packets awaiting their emission slot.
#[derive(Debug)]
pub struct EmissionQueue {
    inner: Mutex<VecDeque<Vec<u8>>>,
    capacity: usize,
    enqueued: AtomicU64,
    dropped: AtomicU64,
}

impl EmissionQueue {
    /// Queue holding [`MAX_EMISSION_QUEUE_CELLS`] packets.
    pub fn new() -> Self {
        Self::with_capacity(MAX_EMISSION_QUEUE_CELLS)
    }

    /// Queue holding `capacity` packets (at least one).
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            inner: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            enqueued: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Offer one packet. `false` means the queue was full and the packet
    /// was dropped — the caller must not fall back to sending it directly,
    /// which is exactly the arrival-to-emission edge §12.3 forbids.
    pub fn try_enqueue(&self, packet: Vec<u8>) -> bool {
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        q.push_back(packet);
        self.enqueued.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Take the oldest queued packet, or `None` if this slot has nothing
    /// real to carry and must therefore carry PADDING.
    pub fn pop(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
    }

    /// Link-aggregate counters `(enqueued, dropped)`. Deliberately totals,
    /// never per-packet or per-destination records.
    pub fn counters(&self) -> (u64, u64) {
        (
            self.enqueued.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        )
    }
}

impl Default for EmissionQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "internals"))]
impl EmissionQueue {
    /// Packets currently waiting.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// No packet is waiting, so the next slot carries PADDING.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Most packets the queue will hold.
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_queue_yields_nothing_so_the_slot_must_pad() {
        let q = EmissionQueue::new();
        assert!(q.is_empty());
        assert!(q.pop().is_none());
    }

    #[test]
    fn packets_leave_in_arrival_order() {
        let q = EmissionQueue::new();
        for i in 0u8..5 {
            assert!(q.try_enqueue(vec![i; 4]));
        }
        for i in 0u8..5 {
            assert_eq!(q.pop(), Some(vec![i; 4]));
        }
        assert!(q.pop().is_none());
    }

    #[test]
    fn the_queue_is_bounded_and_drops_the_newest_rather_than_growing() {
        let q = EmissionQueue::with_capacity(3);
        assert!(q.try_enqueue(vec![1]));
        assert!(q.try_enqueue(vec![2]));
        assert!(q.try_enqueue(vec![3]));
        // Full: the fourth is refused, and the three already queued keep
        // their order — a head drop would reorder the flow.
        assert!(!q.try_enqueue(vec![4]));
        assert_eq!(q.len(), 3);
        assert_eq!(q.pop(), Some(vec![1]));
        assert_eq!(q.pop(), Some(vec![2]));
        assert_eq!(q.pop(), Some(vec![3]));
        let (enqueued, dropped) = q.counters();
        assert_eq!((enqueued, dropped), (3, 1));
    }

    #[test]
    fn a_full_queue_accepts_again_once_slots_have_drained_it() {
        let q = EmissionQueue::with_capacity(2);
        assert!(q.try_enqueue(vec![1]));
        assert!(q.try_enqueue(vec![2]));
        assert!(!q.try_enqueue(vec![3]));
        assert_eq!(q.pop(), Some(vec![1]));
        assert!(q.try_enqueue(vec![3]));
        assert_eq!(q.pop(), Some(vec![2]));
        assert_eq!(q.pop(), Some(vec![3]));
    }

    #[test]
    fn a_zero_capacity_queue_is_clamped_so_the_data_plane_cannot_be_wedged() {
        let q = EmissionQueue::with_capacity(0);
        assert_eq!(q.capacity(), 1);
        assert!(q.try_enqueue(vec![7]));
        assert!(!q.try_enqueue(vec![8]));
    }
}
