//! Steady circuits: the same cells whether the user is busy or away
//! (`spec/wire.md` §5.9a, ADR 0055).
//!
//! The client sends one cell per tick of its clock, all the way to the exit, and
//! the exit answers every one with the same number of cells. What a cell carries
//! is data if some is waiting, and cover if not. Only the two ends can tell.
//!
//! Arrival of a packet must never lead to a cell. It leads into a [`Slots`]
//! queue, and the clock takes it out.

use crate::onion_fwd::{FLAG_COVER, FLAG_PACKED};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Most cells an exit sends for one it receives.
pub const MOST_REPLIES: u8 = 32;

/// How fast a client's steady circuits run, all together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Cells per second to the exits.
    pub up: u32,
    /// Cells back for each of them.
    pub replies: u8,
}

impl Rate {
    /// The rate for `ZeroConfig::steady_rate`; `None` for 0 and what does not
    /// exist.
    pub fn from_setting(setting: u8) -> Option<Self> {
        let (up, replies) = match setting {
            1 => (60, 2),
            2 => (240, 2),
            3 => (480, 3),
            4 => (960, 4),
            _ => return None,
        };
        Some(Self { up, replies })
    }

    /// Time between two cells on one of `circuits`.
    pub fn tick(&self, circuits: usize) -> Duration {
        Duration::from_secs(1) * circuits.max(1) as u32 / self.up
    }

    /// What this costs, used or not, in bytes per second: up and down.
    pub fn cost(&self) -> (u64, u64) {
        // An IPv4 and a UDP header around every cell.
        let up = u64::from(self.up) * (crate::wire_cell::CELL_TOTAL_LEN as u64 + 28);
        (up, up * u64::from(self.replies))
    }

    pub fn mb_per_hour(&self) -> u64 {
        let (up, down) = self.cost();
        (up + down) * 3600 / 1_000_000
    }
}

/// The time from one cell with room for data to the next, on a steady circuit. TCP
/// goes by it. The client sets it; the exit measures it.
#[derive(Debug, Clone, Default)]
pub struct Clock(Arc<AtomicU64>);

impl Clock {
    pub fn new(tick: Duration) -> Self {
        let clock = Self::default();
        clock.set(tick);
        clock
    }

    fn set(&self, tick: Duration) {
        let sane = tick.clamp(Duration::from_micros(50), Duration::from_secs(1));
        self.0.store(sane.as_nanos() as u64, Ordering::Relaxed);
    }

    /// `None`: the circuit is not steady, or not yet measured.
    pub fn tick(&self) -> Option<Duration> {
        Some(self.0.load(Ordering::Relaxed))
            .filter(|ns| *ns > 0)
            .map(Duration::from_nanos)
    }
}

/// Something that waits for its cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub body: Vec<u8>,
    /// Redundancy header flags and segment number.
    pub flags: u16,
    pub segment: u32,
}

/// Up to this size a packet is mostly an acknowledgement or a question. Those
/// share cells, and do not wait behind bulk data.
const SMALL: usize = 300;
const MOST_SMALL: usize = 512;
const MOST_LARGE: usize = 64;

#[derive(Default)]
struct Waiting {
    small: VecDeque<Vec<u8>>,
    large: VecDeque<Item>,
    /// The small ones go first next time.
    small_first: bool,
    closed: bool,
}

/// What waits at one end of a circuit. Bounded; what does not fit is dropped, as
/// on any full link, and never sent some other way.
#[derive(Default)]
pub struct Slots {
    waiting: Mutex<Waiting>,
    room: Notify,
    dropped: AtomicU64,
    /// Exit: cells to send for each one received; 0 while the circuit is an
    /// ordinary one. Client: what the exit was asked for, once it has agreed.
    replies: AtomicU8,
    /// Exit: how fast the client's cells let its own leave.
    clock: Clock,
    /// Since when they are counted, the latest of them, and how many.
    counted: Mutex<Option<(Instant, Instant, u32)>>,
}

impl Slots {
    fn waiting(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 0 for a circuit that is not steady.
    pub fn replies(&self) -> u8 {
        self.replies.load(Ordering::Acquire)
    }

    pub fn is_steady(&self) -> bool {
        self.replies() > 0
    }

    /// Make the circuit steady. Only the first valid number counts.
    pub fn make_steady(&self, replies: u8) {
        if (1..=MOST_REPLIES).contains(&replies) {
            let _ = self
                .replies
                .compare_exchange(0, replies, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    pub fn clock(&self) -> Clock {
        self.clock.clone()
    }

    /// Exit: a cell of the client has come. Once a second this tells how fast
    /// they come. After a pause, such as a laptop's sleep, it starts again.
    pub fn cell_came(&self, now: Instant) {
        const LONG_ENOUGH: Duration = Duration::from_secs(1);
        let mut counted = self.counted.lock().unwrap_or_else(|e| e.into_inner());
        let Some((since, latest, cells)) = counted.as_mut() else {
            *counted = Some((now, now, 0));
            return;
        };
        if now.saturating_duration_since(*latest) > LONG_ENOUGH {
            *counted = Some((now, now, 0));
            return;
        }
        (*latest, *cells) = (now, *cells + 1);
        let took = now.saturating_duration_since(*since);
        if took >= LONG_ENOUGH {
            self.clock
                .set(took / (*cells * u32::from(self.replies().max(1))));
            *counted = Some((now, now, 0));
        }
    }

    /// Add an item if there is room; gives it back if not.
    fn try_add(&self, item: Item) -> Result<(), Item> {
        let mut waiting = self.waiting();
        if waiting.closed {
            return Ok(());
        }
        if item.flags == 0 && item.body.len() <= SMALL {
            if waiting.small.len() >= MOST_SMALL {
                return Err(item);
            }
            waiting.small.push_back(item.body);
        } else {
            if waiting.large.len() >= MOST_LARGE {
                return Err(item);
            }
            waiting.large.push_back(item);
        }
        Ok(())
    }

    /// Add an item, or drop it if the queue is full.
    pub fn offer(&self, item: Item) {
        if self.try_add(item).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Add an item and wait for room if it is a large one, so that its sender
    /// slows down. Small ones never wait.
    pub async fn put(&self, item: Item) {
        if item.flags == 0 && item.body.len() <= SMALL {
            return self.offer(item);
        }
        let mut item = item;
        loop {
            // Listen before looking, or the word could come in between.
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            match self.try_add(item) {
                Ok(()) => return,
                Err(back) => item = back,
            }
            room.await;
        }
    }

    /// The content of the next cell, which takes `most` bytes; `None` if it has
    /// to be cover.
    pub fn next(&self, most: usize) -> Option<Item> {
        let mut waiting = self.waiting();
        let take_large = !waiting.large.is_empty()
            && (waiting.small.is_empty() || !std::mem::take(&mut waiting.small_first));
        let mut item = if take_large {
            waiting.small_first = true;
            self.room.notify_one();
            waiting.large.pop_front()?
        } else {
            Item::packet(waiting.small.pop_front()?)
        };
        // Whatever else fits travels along.
        while item.flags & !FLAG_PACKED == 0
            && (waiting.small.front()).is_some_and(|p| item.body.len() + p.len() <= most)
        {
            item.body.extend(waiting.small.pop_front()?);
            item.flags = FLAG_PACKED;
        }
        Some(item)
    }

    /// The circuit is gone: nobody has to wait any more, and nothing is kept.
    pub fn close(&self) {
        *self.waiting() = Waiting {
            closed: true,
            ..Default::default()
        };
        self.room.notify_waiters();
    }

    #[cfg(test)]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl std::fmt::Debug for Slots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slots").finish_non_exhaustive()
    }
}

impl Item {
    pub fn packet(body: Vec<u8>) -> Self {
        Self {
            body,
            flags: 0,
            segment: 0,
        }
    }

    /// Cover for the exit, which also asks for `replies`.
    pub fn cover(replies: u8) -> Self {
        Self {
            body: vec![replies],
            flags: FLAG_COVER,
            segment: 0,
        }
    }

    /// Cover for the client.
    pub fn cover_back() -> Self {
        Self {
            body: Vec::new(),
            flags: FLAG_COVER,
            segment: 0,
        }
    }
}

/// The IP packets in a cell's body.
pub fn packets(flags: u16, body: &[u8]) -> impl Iterator<Item = &[u8]> {
    let packed = flags & FLAG_PACKED != 0;
    let mut rest = body;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let length = if packed {
            packet_length(rest).filter(|length| *length <= rest.len())
        } else {
            Some(rest.len())
        };
        let (packet, behind) = rest.split_at(length.unwrap_or(0));
        // Behind one that is not whole nothing can be found any more.
        rest = if length.is_some() { behind } else { &[] };
        (!packet.is_empty()).then_some(packet)
    })
}

/// The length an IP packet gives itself.
fn packet_length(packet: &[u8]) -> Option<usize> {
    let word = |at: usize| Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]));
    match packet.first()? >> 4 {
        4 => Some(word(2)? as usize).filter(|length| *length >= 20),
        6 => Some(word(4)? as usize + 40),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../spec/vectors/steady_circuit.json")).unwrap()
    }

    fn bytes(v: &serde_json::Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    #[test]
    fn the_cover_cell_matches_the_vector() {
        let v = &vector()["cover"];
        let number = |name: &str| v[name].as_u64().unwrap();
        let cover = Item::cover(number("replies") as u8);
        let key = <[u8; 32]>::try_from(bytes(&v["exit_fwd_key"])).unwrap();
        let tweak = crate::onion_fwd::build_tweak(
            crate::onion_fwd::DIRECTION_FORWARD,
            number("hop_index") as u8,
            number("epoch") as u16,
            number("sequence"),
        );
        let header = crate::onion_fwd::RedundancyHeader {
            inner_len: cover.body.len() as u16,
            flags: cover.flags,
            segment_id: cover.segment,
            check: crate::onion_fwd::compute_check(&key, &tweak, 1, &cover.body),
        };
        let header = crate::onion_fwd::serialize_header(&header);
        assert_eq!(header.to_vec(), bytes(&v["header"]));
        let start = [&header[..], &cover.body, &[0; 3]].concat();
        assert_eq!(start, bytes(&v["plaintext_starts"]));
    }

    #[test]
    fn packed_bodies_come_apart_as_in_the_vector() {
        for case in vector()["packed"].as_array().unwrap() {
            let body = bytes(&case["body"]);
            let expected: Vec<_> = case["packets"]
                .as_array()
                .unwrap()
                .iter()
                .map(bytes)
                .collect();
            let found: Vec<_> = packets(FLAG_PACKED, &body).collect();
            assert_eq!(found, expected, "{}", case["name"]);
        }
        // Without the flag a body is one packet, whatever it says.
        assert_eq!(packets(0, &[1, 2, 3]).collect::<Vec<_>>(), [[1, 2, 3]]);
    }

    fn packet(length: usize, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; length];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        p
    }

    #[test]
    fn small_packets_share_a_cell_and_do_not_wait_behind_large_ones() {
        let slots = Slots::default();
        for n in 0..3 {
            slots.offer(Item::packet(packet(1200, n)));
        }
        for n in 0..40 {
            slots.offer(Item::packet(packet(52, 100 + n)));
        }
        let first = slots.next(1220).unwrap();
        assert_eq!((first.body.len(), first.flags), (1200, 0));
        let second = slots.next(1220).unwrap();
        assert_eq!((second.body.len(), second.flags), (23 * 52, FLAG_PACKED));
        assert_eq!(packets(second.flags, &second.body).count(), 23);
        assert_eq!(slots.next(1220).unwrap().body, packet(1200, 1));
        assert_eq!(slots.next(1220).unwrap().body.len(), 17 * 52);
        assert_eq!(slots.next(1220).unwrap().body, packet(1200, 2));
        assert_eq!(slots.next(1220), None, "now it is cover's turn");
    }

    #[test]
    fn room_behind_a_large_packet_is_used() {
        let slots = Slots::default();
        slots.offer(Item::packet(packet(1000, 1)));
        slots.offer(Item::packet(packet(100, 2)));
        slots.offer(Item::packet(packet(200, 3)));
        let cell = slots.next(1220).unwrap();
        let found: Vec<_> = packets(cell.flags, &cell.body).map(<[u8]>::len).collect();
        assert_eq!(found, [1000, 100]);
        assert_eq!(slots.next(1220).unwrap().flags, 0);
    }

    #[test]
    fn loops_and_segments_travel_alone() {
        let slots = Slots::default();
        let segment = Item {
            body: vec![7; 16],
            flags: crate::onion_fwd::FLAG_LOOP,
            segment: 3,
        };
        slots.offer(segment.clone());
        slots.offer(Item::packet(packet(40, 1)));
        assert_eq!(slots.next(1220), Some(segment));
    }

    #[test]
    fn the_exit_measures_the_clock_and_forgets_pauses() {
        let (slots, mut t) = (Slots::default(), Instant::now());
        slots.make_steady(2);
        let mut cells = |count: u32, t: &mut Instant| {
            for _ in 0..count {
                slots.cell_came(*t);
                *t += Duration::from_millis(10);
            }
            slots.clock().tick()
        };
        assert_eq!(cells(50, &mut t), None, "not yet");
        let expected = Some(Duration::from_millis(5));
        assert_eq!(cells(60, &mut t), expected);
        t += Duration::from_secs(3600);
        assert_eq!(cells(250, &mut t), expected);
    }

    #[test]
    fn the_queue_is_bounded() {
        let slots = Slots::default();
        for _ in 0..2 * MOST_SMALL {
            slots.offer(Item::packet(packet(40, 1)));
            slots.offer(Item::packet(packet(1000, 1)));
        }
        let kept = MOST_SMALL + MOST_LARGE;
        assert_eq!(slots.dropped() as usize, 4 * MOST_SMALL - kept);
    }

    #[tokio::test]
    async fn a_sender_waits_for_room_and_not_for_a_dead_circuit() {
        let slots = Arc::new(Slots::default());
        for _ in 0..MOST_LARGE {
            slots.put(Item::packet(packet(1000, 1))).await;
        }
        let put = |fill| {
            let slots = slots.clone();
            tokio::spawn(async move { slots.put(Item::packet(packet(1000, fill))).await })
        };
        let waiting = put(2);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        slots.next(1220).unwrap();
        waiting.await.unwrap();
        let waiting = put(3);
        tokio::time::sleep(Duration::from_millis(50)).await;
        slots.close();
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("still waiting for a circuit that is gone")
            .unwrap();
        assert_eq!(slots.next(1220), None);
    }

    #[test]
    fn only_the_first_valid_number_of_replies_counts() {
        let slots = Slots::default();
        for (asked, stands) in [(0, 0), (33, 0), (8, 8), (4, 8), (0, 8)] {
            slots.make_steady(asked);
            assert_eq!(slots.replies(), stands);
        }
    }

    #[test]
    fn rates_divide_among_circuits() {
        for setting in 1..=4 {
            let rate = Rate::from_setting(setting).unwrap();
            assert!(rate.replies <= MOST_REPLIES);
            let cells = Duration::from_secs(3).as_nanos() / rate.tick(3).as_nanos();
            assert_eq!(cells as u32, rate.up, "three circuits together");
        }
        assert_eq!(Rate::from_setting(0), None);
        assert_eq!(Rate::from_setting(5), None);
    }
}
