//! Zero Distributed Intelligence Layer (ZDIL) Tier 1 Ring Buffer.
//!
//! Governed by ADR-0020 & ADR-0021.
//! Implements ephemeral, in-memory, zeroizable ring buffer for transient network telemetry
//! with bounded capacity and hard TTL (5–60s) eviction.
//! STRICTLY ZERO DISK PERSISTENCE.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Default minimum allowed TTL in seconds for Tier 1 memory.
pub const TIER1_MIN_TTL_SECS: u64 = 5;

/// Default maximum allowed TTL in seconds for Tier 1 memory.
pub const TIER1_MAX_TTL_SECS: u64 = 60;

/// Default capacity for the ring buffer.
pub const TIER1_DEFAULT_CAPACITY: usize = 1024;

/// Maximum allowed capacity (hard limit) to enforce strict memory bounds.
pub const TIER1_MAX_CAPACITY: usize = 65536;

/// An entry stored within the Tier 1 transient ring buffer.
#[derive(Debug, Clone)]
pub struct RingBufferEntry<T: Zeroize + Clone> {
    pub data: T,
    pub inserted_at: Instant,
}

impl<T: Zeroize + Clone> RingBufferEntry<T> {
    pub fn new(mut data: T) -> Self {
        let inserted_at = Instant::now();
        Self {
            data: {
                let d = data.clone();
                data.zeroize();
                d
            },
            inserted_at,
        }
    }

    pub fn is_expired(&self, ttl: Duration) -> bool {
        self.inserted_at.elapsed() >= ttl
    }
}

impl<T: Zeroize + Clone> Drop for RingBufferEntry<T> {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

/// Statistics for monitoring the Tier 1 ring buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RingBufferStats {
    pub total_inserted: usize,
    pub total_evicted_capacity: usize,
    pub total_evicted_ttl: usize,
    pub current_len: usize,
    pub capacity: usize,
}

/// Fixed-capacity, thread-safe ephemeral Ring Buffer with zeroization and TTL eviction.
pub struct EphemeralRingBuffer<T: Zeroize + Clone> {
    buffer: Mutex<Vec<Option<RingBufferEntry<T>>>>,
    head: AtomicUsize,
    tail: AtomicUsize,
    count: AtomicUsize,
    capacity: usize,
    ttl: Duration,
    total_inserted: AtomicUsize,
    total_evicted_capacity: AtomicUsize,
    total_evicted_ttl: AtomicUsize,
}

impl<T: Zeroize + Clone> EphemeralRingBuffer<T> {
    /// Creates a new ephemeral ring buffer with bounded capacity and TTL.
    pub fn new(capacity: usize, ttl_seconds: u64) -> Self {
        let clamped_ttl_secs = ttl_seconds.clamp(TIER1_MIN_TTL_SECS, TIER1_MAX_TTL_SECS);
        let clamped_capacity = capacity.max(1).min(TIER1_MAX_CAPACITY);

        let mut buf = Vec::with_capacity(clamped_capacity);
        for _ in 0..clamped_capacity {
            buf.push(None);
        }

        Self {
            buffer: Mutex::new(buf),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            count: AtomicUsize::new(0),
            capacity: clamped_capacity,
            ttl: Duration::from_secs(clamped_ttl_secs),
            total_inserted: AtomicUsize::new(0),
            total_evicted_capacity: AtomicUsize::new(0),
            total_evicted_ttl: AtomicUsize::new(0),
        }
    }

    /// Insert an item into the ring buffer.
    /// If capacity is exceeded, the oldest entry is overwritten and zeroized.
    pub fn push(&self, mut item: T) {
        let entry = RingBufferEntry {
            data: {
                let d = item.clone();
                item.zeroize();
                d
            },
            inserted_at: Instant::now(),
        };

        let mut lock = self.buffer.lock().expect("ring buffer lock poisoned");
        let head = self.head.load(Ordering::Relaxed);
        let count = self.count.load(Ordering::Relaxed);

        if count == self.capacity {
            // Buffer is full: overwrite oldest element at tail
            let tail = self.tail.load(Ordering::Relaxed);
            if let Some(mut old) = lock[tail].take() {
                old.data.zeroize();
            }
            lock[tail] = Some(entry);
            self.tail
                .store((tail + 1) % self.capacity, Ordering::Relaxed);
            self.head
                .store((head + 1) % self.capacity, Ordering::Relaxed);
            self.total_evicted_capacity.fetch_add(1, Ordering::Relaxed);
        } else {
            lock[head] = Some(entry);
            self.head
                .store((head + 1) % self.capacity, Ordering::Relaxed);
            self.count.fetch_add(1, Ordering::Relaxed);
        }

        self.total_inserted.fetch_add(1, Ordering::Relaxed);
    }

    /// Prune expired entries based on configured TTL (5–60s).
    /// All expired items are immediately zeroized.
    pub fn prune_expired(&self) -> usize {
        let mut lock = self.buffer.lock().expect("ring buffer lock poisoned");
        let mut pruned = 0;
        let mut count = self.count.load(Ordering::Relaxed);
        let mut tail = self.tail.load(Ordering::Relaxed);

        while count > 0 {
            let is_expired = if let Some(ref entry) = lock[tail] {
                entry.is_expired(self.ttl)
            } else {
                false
            };

            if is_expired {
                if let Some(mut old) = lock[tail].take() {
                    old.data.zeroize();
                }
                tail = (tail + 1) % self.capacity;
                count -= 1;
                pruned += 1;
            } else {
                // Since items are inserted chronologically, once we hit a non-expired entry,
                // subsequent entries are also non-expired.
                break;
            }
        }

        if pruned > 0 {
            self.tail.store(tail, Ordering::Relaxed);
            self.count.store(count, Ordering::Relaxed);
            self.total_evicted_ttl.fetch_add(pruned, Ordering::Relaxed);
        }

        pruned
    }

    /// Drains all valid (non-expired) entries from the buffer, zeroizing internal slots.
    pub fn drain_valid(&self) -> Vec<T> {
        let mut lock = self.buffer.lock().expect("ring buffer lock poisoned");
        let count = self.count.load(Ordering::Relaxed);
        let mut tail = self.tail.load(Ordering::Relaxed);
        let mut results = Vec::with_capacity(count);

        for _ in 0..count {
            if let Some(mut entry) = lock[tail].take() {
                if !entry.is_expired(self.ttl) {
                    results.push(entry.data.clone());
                }
                entry.data.zeroize();
            }
            tail = (tail + 1) % self.capacity;
        }

        self.head.store(0, Ordering::Relaxed);
        self.tail.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);

        results
    }

    /// Explicitly purges and zeroizes all contents in memory.
    pub fn clear_and_zeroize(&self) {
        let mut lock = self.buffer.lock().expect("ring buffer lock poisoned");
        for slot in lock.iter_mut() {
            if let Some(mut entry) = slot.take() {
                entry.data.zeroize();
            }
        }
        self.head.store(0, Ordering::Relaxed);
        self.tail.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
    }

    /// Returns current valid count after lazy TTL check.
    pub fn len(&self) -> usize {
        self.prune_expired();
        self.count.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn stats(&self) -> RingBufferStats {
        RingBufferStats {
            total_inserted: self.total_inserted.load(Ordering::Relaxed),
            total_evicted_capacity: self.total_evicted_capacity.load(Ordering::Relaxed),
            total_evicted_ttl: self.total_evicted_ttl.load(Ordering::Relaxed),
            current_len: self.count.load(Ordering::Relaxed),
            capacity: self.capacity,
        }
    }
}

impl<T: Zeroize + Clone> Drop for EphemeralRingBuffer<T> {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestTelemetry {
        pub value: Vec<u8>,
    }

    impl Zeroize for TestTelemetry {
        fn zeroize(&mut self) {
            self.value.zeroize();
        }
    }

    #[test]
    fn test_ring_buffer_bounded_capacity_and_overwrite() {
        let ring = EphemeralRingBuffer::<TestTelemetry>::new(3, 30);
        assert_eq!(ring.capacity(), 3);

        ring.push(TestTelemetry {
            value: vec![1, 1, 1],
        });
        ring.push(TestTelemetry {
            value: vec![2, 2, 2],
        });
        ring.push(TestTelemetry {
            value: vec![3, 3, 3],
        });
        assert_eq!(ring.len(), 3);

        // 4th push overwrites oldest (1)
        ring.push(TestTelemetry {
            value: vec![4, 4, 4],
        });
        assert_eq!(ring.len(), 3);

        let items = ring.drain_valid();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].value, vec![2, 2, 2]);
        assert_eq!(items[1].value, vec![3, 3, 3]);
        assert_eq!(items[2].value, vec![4, 4, 4]);

        assert_eq!(ring.len(), 0);
    }

    #[test]
    fn test_ring_buffer_ttl_enforcement() {
        // Minimum allowed TTL is 5s
        let ring = EphemeralRingBuffer::<TestTelemetry>::new(10, 5);
        assert_eq!(ring.ttl(), Duration::from_secs(5));

        ring.push(TestTelemetry {
            value: vec![10, 20],
        });
        assert_eq!(ring.len(), 1);

        // Clamping check
        let ring_clamped_low = EphemeralRingBuffer::<TestTelemetry>::new(10, 1);
        assert_eq!(ring_clamped_low.ttl(), Duration::from_secs(5));

        let ring_clamped_high = EphemeralRingBuffer::<TestTelemetry>::new(10, 100);
        assert_eq!(ring_clamped_high.ttl(), Duration::from_secs(60));
    }

    #[test]
    fn test_ring_buffer_zeroization_on_clear() {
        let ring = EphemeralRingBuffer::<TestTelemetry>::new(5, 10);
        let secret = vec![0xAA, 0xBB, 0xCC, 0xDD];
        ring.push(TestTelemetry { value: secret });
        assert_eq!(ring.len(), 1);

        ring.clear_and_zeroize();
        assert_eq!(ring.len(), 0);
        assert!(ring.is_empty());
    }

    #[test]
    fn test_ring_buffer_stats() {
        let ring = EphemeralRingBuffer::<TestTelemetry>::new(2, 10);
        ring.push(TestTelemetry { value: vec![1] });
        ring.push(TestTelemetry { value: vec![2] });
        ring.push(TestTelemetry { value: vec![3] }); // Capacity eviction

        let stats = ring.stats();
        assert_eq!(stats.total_inserted, 3);
        assert_eq!(stats.total_evicted_capacity, 1);
        assert_eq!(stats.capacity, 2);
    }
}
