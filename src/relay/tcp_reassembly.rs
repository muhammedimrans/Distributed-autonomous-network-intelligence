//! Puts the client's TCP segments back in order at the exit.
//!
//! The exit ends the client's TCP connection and writes the bytes into its own
//! connection to the destination. Segments reach it out of order (mixes reorder
//! cells on purpose), more than once (the client retransmits) or not at all.
//! Only bytes that are next in the stream may be written and acknowledged.

use std::collections::BTreeMap;

/// Bytes held while an earlier segment is missing. The exit never advertises
/// more than a 64 KiB window, so a client that respects it stays below this.
const MAX_PARKED: usize = 256 * 1024;

pub struct Reassembler {
    /// Stream position of the next byte; the low 32 bits are its sequence number.
    next: u64,
    parked: BTreeMap<u64, Vec<u8>>,
    parked_bytes: usize,
    /// Position of the client's FIN, once seen.
    fin_at: Option<u64>,
    finished: bool,
}

impl Reassembler {
    /// `first` is the sequence number of the first data byte (ISN + 1).
    pub fn new(first: u32) -> Self {
        Self {
            // One full cycle up, so that an old segment never underflows.
            next: (1 << 32) + u64::from(first),
            parked: BTreeMap::new(),
            parked_bytes: 0,
            fin_at: None,
            finished: false,
        }
    }

    /// The acknowledgement number: everything before it has been delivered.
    pub fn ack(&self) -> u32 {
        self.next as u32
    }

    /// The client's FIN has been reached: no more bytes will come.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// Take a segment; returns the bytes that are now next in the stream.
    pub fn push(&mut self, seq: u32, payload: &[u8], fin: bool) -> Vec<u8> {
        if self.finished {
            return Vec::new();
        }
        let distance = seq.wrapping_sub(self.next as u32) as i32;
        let start = self.next.wrapping_add_signed(i64::from(distance));
        let end = start + payload.len() as u64;
        if fin {
            self.fin_at.get_or_insert(end);
        }
        // Skip what was already delivered; ignore anything beyond the window.
        let skip = self.next.saturating_sub(start).min(payload.len() as u64) as usize;
        let (start, fresh) = (start + skip as u64, &payload[skip..]);
        if !fresh.is_empty() && end - self.next <= MAX_PARKED as u64 {
            let known = self.parked.get(&start).map_or(0, Vec::len);
            if fresh.len() > known && self.parked_bytes + fresh.len() <= 2 * MAX_PARKED {
                self.parked_bytes += fresh.len() - known;
                self.parked.insert(start, fresh.to_vec());
            }
        }
        let mut ready = Vec::new();
        while let Some(entry) = self.parked.first_entry() {
            if *entry.key() > self.next {
                break;
            }
            let (at, bytes) = entry.remove_entry();
            self.parked_bytes -= bytes.len();
            let skip = (self.next - at) as usize;
            if let Some(fresh) = bytes.get(skip..) {
                ready.extend_from_slice(fresh);
                self.next += fresh.len() as u64;
            }
        }
        if self.fin_at == Some(self.next) {
            self.next += 1; // the FIN itself takes one number
            self.finished = true;
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{seq::SliceRandom, Rng, SeedableRng};

    #[test]
    fn in_order_segments_pass_straight_through() {
        let mut r = Reassembler::new(100);
        assert_eq!(r.push(100, b"abc", false), b"abc");
        assert_eq!(r.push(103, b"de", false), b"de");
        assert_eq!(r.ack(), 105);
    }

    #[test]
    fn a_swapped_pair_comes_out_in_order_and_the_gap_is_not_acknowledged() {
        let mut r = Reassembler::new(100);
        assert!(r.push(103, b"de", false).is_empty());
        assert_eq!(r.ack(), 100);
        assert_eq!(r.push(100, b"abc", false), b"abcde");
        assert_eq!(r.ack(), 105);
    }

    #[test]
    fn a_retransmission_is_never_delivered_twice() {
        let mut r = Reassembler::new(100);
        assert_eq!(r.push(100, b"abc", false), b"abc");
        assert!(r.push(100, b"abc", false).is_empty());
        assert_eq!(r.push(101, b"bcXY", false), b"XY", "overlap is trimmed");
        assert_eq!(r.ack(), 105);
    }

    #[test]
    fn a_fin_that_overtakes_data_waits_for_it() {
        let mut r = Reassembler::new(100);
        assert!(r.push(103, b"", true).is_empty());
        assert!(!r.finished());
        assert_eq!(r.push(100, b"abc", false), b"abc");
        assert!(r.finished());
        assert_eq!(r.ack(), 104);
    }

    #[test]
    fn segments_outside_the_window_are_not_stored() {
        let mut r = Reassembler::new(100);
        assert!(r
            .push(100 + MAX_PARKED as u32 + 1, b"far", false)
            .is_empty());
        assert!(r.push(99_u32.wrapping_sub(5000), b"old", false).is_empty());
        assert_eq!((r.parked_bytes, r.ack()), (0, 100));
    }

    /// Shuffled, duplicated and re-cut segments across the 32-bit wrap always
    /// give back exactly the stream that was sent.
    #[test]
    fn any_order_gives_the_original_stream() {
        for seed in 0..300u64 {
            let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
            let first = u32::MAX - rng.gen_range(0..20_000);
            let data: Vec<u8> = (0..30_000).map(|_| rng.gen()).collect();
            let mut segments = Vec::new();
            for _ in 0..2 {
                let mut at = 0;
                while at < data.len() {
                    let n = rng.gen_range(1..1200).min(data.len() - at);
                    segments.push((at, n, at + n == data.len()));
                    at += n;
                }
            }
            segments.shuffle(&mut rng);
            let mut r = Reassembler::new(first);
            let mut out = Vec::new();
            for (at, n, fin) in segments {
                out.extend(r.push(first.wrapping_add(at as u32), &data[at..at + n], fin));
            }
            assert!(out == data, "seed {seed}");
            assert!(r.finished());
            assert_eq!(r.parked_bytes, 0);
        }
    }
}
