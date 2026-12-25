//! How the client and the exit send TCP data to each other, on top of smoltcp
//! (ADR 0053): how much may be under way, how fast it leaves, and what is sent
//! again.
//!
//! smoltcp repairs one lost packet per round trip and ignores the other side's
//! selective acknowledgements. On a path of most of a second that means long
//! silences, so lost packets are found here, from those acknowledgements and
//! the times of sending (the idea of RACK, RFC 8985). smoltcp's own timer stays
//! as the last resort.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A new connection may send this much before the first answer: about a web
/// page. smoltcp's own controllers begin with 2 KB, which costs a page several
/// round trips of three quarters of a second.
const FIRST_WINDOW: usize = 64 * 1024;
const SMALLEST_WINDOW: usize = 16 * 1024;
/// What a remembered path may start with at most.
const LARGEST_FIRST_WINDOW: usize = 768 * 1024;
/// Until the round trip has been measured.
const ASSUMED_ROUND_TRIP: Duration = Duration::from_millis(500);
/// Variation that the mixes cause by themselves, in the round trip and in the
/// order of arrival.
const QUEUEING: Duration = Duration::from_millis(60);
/// How far the sender may catch up after a late timer.
const CATCH_UP: Duration = Duration::from_millis(4);

/// What the connections over one circuit have learned about it (RFC 9040). A new
/// one starts with that instead of finding out again, which takes several round
/// trips.
#[derive(Default)]
pub struct Path(Mutex<Learned>);

#[derive(Default, Clone, Copy)]
struct Learned {
    round_trip: Option<Duration>,
    /// The window of the connection that last filled its own, and whether the
    /// path has shown its limit.
    window: Option<(usize, bool)>,
    /// Connections that are sending now.
    senders: usize,
}

impl Path {
    fn with<T>(&self, change: impl FnOnce(&mut Learned) -> T) -> T {
        change(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// The shortest round trip seen on this path.
    pub fn round_trip(&self) -> Option<Duration> {
        self.with(|l| l.round_trip)
    }
}

/// A data packet on its way.
struct Sent {
    sequence: u32,
    length: u32,
    packet: Vec<u8>,
    at: Instant,
    /// The other side has it, though something before it is missing.
    arrived: bool,
    /// Found lost and waiting to be sent again.
    lost: bool,
    /// Sent more than once, so its acknowledgement says nothing about time.
    repeated: bool,
}

/// The window grows with every acknowledgement, doubling each round trip until
/// the first loss and by an eighth after that, and shrinks by three tenths on
/// a loss, at most once per round trip. Packets leave evenly spread over the
/// round trip: a relay's socket holds only so many, and a whole window at once
/// would overflow it.
pub struct Sender {
    largest: usize,
    window: usize,
    /// Doubling ends here.
    calm_above: usize,
    /// Bytes given to the socket and not yet acknowledged in order.
    unacknowledged: usize,
    path: Arc<Path>,
    /// Whether this connection has added itself to the path's senders.
    counted: bool,
    /// The shortest round trip seen.
    round_trip: Option<Duration>,
    /// The next measurement counts once this is acknowledged: one per round trip.
    measure_from: Option<u32>,
    /// When the next data packet may leave.
    next_departure: Instant,
    /// Ordered by sequence number.
    sent: VecDeque<Sent>,
    /// One past the last byte sent so far.
    sent_to: Option<u32>,
    /// Losses below this belong to one that was already answered.
    answered_to: Option<u32>,
}

/// The received ranges a client can report in one packet: first byte, end.
type Ranges = [Option<(u32, u32)>; 4];

/// `a` comes before `b`, across the 32-bit wrap.
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl Sender {
    /// `largest` is the size of the socket's send buffer.
    pub fn new(largest: usize, path: Arc<Path>) -> Self {
        Self {
            largest,
            window: FIRST_WINDOW,
            calm_above: usize::MAX,
            unacknowledged: 0,
            path,
            counted: false,
            round_trip: None,
            measure_from: None,
            next_departure: Instant::now(),
            sent: VecDeque::new(),
            sent_to: None,
            answered_to: None,
        }
    }

    /// Begin with what the path is known to carry, shared with the connections
    /// that are using it now.
    fn begin(&mut self) {
        self.counted = true;
        let learned = self.path.with(|l| {
            l.senders += 1;
            *l
        });
        self.round_trip = learned.round_trip;
        if let Some((window, limited)) = learned.window {
            let share = window / learned.senders.max(1);
            self.window = share.clamp(FIRST_WINDOW, LARGEST_FIRST_WINDOW.min(self.largest));
            if limited {
                self.calm_above = share.max(FIRST_WINDOW);
            }
        }
    }

    /// Tell the path what this connection found out.
    fn learned(&self) {
        let (window, limited) = (self.window, self.calm_above != usize::MAX);
        self.path.with(|l| l.window = Some((window, limited)));
    }

    /// Bytes that may be handed to the socket now.
    pub fn room(&self) -> usize {
        let arrived: usize = self
            .sent
            .iter()
            .filter(|s| s.arrived)
            .map(|s| s.length as usize)
            .sum();
        (self.window + arrived).saturating_sub(self.unacknowledged)
    }

    /// `bytes` were handed to the socket.
    pub fn given(&mut self, bytes: usize) {
        if !self.counted {
            self.begin();
        }
        self.unacknowledged += bytes;
    }

    /// The socket still holds `waiting` bytes.
    pub fn acknowledged(&mut self, waiting: usize) {
        let bytes = self.unacknowledged.saturating_sub(waiting);
        // An unused window says nothing about what the path can take.
        if self.unacknowledged > self.window / 2 {
            let doubling = self.window < self.calm_above;
            self.window += if doubling { bytes } else { bytes / 8 };
            self.window = self.window.min(self.largest);
            self.learned();
        }
        self.unacknowledged = waiting;
    }

    /// A round trip that takes clearly longer than the shortest one means that
    /// packets are queueing at some relay. Go down to what the path carried,
    /// plus a quarter, before that queue overflows.
    fn round_trip_took(&mut self, took: Duration) {
        let shortest = self.round_trip.map_or(took, |r| r.min(took));
        self.round_trip = Some(shortest);
        self.path
            .with(|l| l.round_trip = Some(l.round_trip.map_or(shortest, |r| r.min(shortest))));
        if took > shortest.mul_f64(1.25) + QUEUEING {
            let carried = self.window as f64 * shortest.as_secs_f64() / took.as_secs_f64();
            self.window = ((carried * 1.25) as usize)
                .clamp(SMALLEST_WINDOW, self.window.max(SMALLEST_WINDOW));
            self.calm_above = self.window;
            self.learned();
        }
    }

    /// When the next data packet may leave.
    pub fn next_departure(&self) -> Instant {
        self.next_departure
    }

    /// Whether a packet waits to be sent again.
    pub fn has_repairs(&self) -> bool {
        self.sent.iter().any(|s| s.lost)
    }

    /// The next packet to send again. Call it only when a data packet may leave.
    pub fn repair(&mut self, now: Instant) -> Option<Vec<u8>> {
        let s = self.sent.iter_mut().find(|s| s.lost)?;
        (s.lost, s.repeated, s.at) = (false, true, now);
        let (packet, length) = (s.packet.clone(), s.length);
        self.pace(length, now);
        Some(packet)
    }

    /// The socket wants to send `packet`, which carries data. Returns whether to
    /// let it go: smoltcp's timer sends everything again, including what the
    /// client has and what was repaired a moment ago.
    pub fn sending(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some((sequence, length)) = data_range(packet) else {
            return true;
        };
        let end = sequence.wrapping_add(length);
        if self.sent_to.is_none_or(|high| !before(sequence, high)) {
            self.sent_to = Some(end);
            self.sent.push_back(Sent {
                sequence,
                length,
                packet: packet.to_vec(),
                at: now,
                arrived: false,
                lost: false,
                repeated: false,
            });
        } else {
            let round_trip = self.round_trip.unwrap_or(ASSUMED_ROUND_TRIP);
            if let Some(s) = self.sent.iter_mut().find(|s| s.sequence == sequence) {
                if s.arrived || now.duration_since(s.at) < round_trip {
                    return false;
                }
                (s.lost, s.repeated, s.at) = (false, true, now);
            }
            self.answer_loss(sequence);
        }
        self.pace(length, now);
        true
    }

    /// Count `bytes` against the rate.
    fn pace(&mut self, bytes: u32, now: Instant) {
        let round_trip = self.round_trip.unwrap_or(ASSUMED_ROUND_TRIP);
        // Somewhat faster than one window per round trip, or the window would
        // never fill; twice as fast while it doubles.
        let speed = if self.window < self.calm_above {
            2.0
        } else {
            1.25
        };
        let share = f64::from(bytes) / (self.window as f64 * speed);
        let earliest = now.checked_sub(CATCH_UP).unwrap_or(now);
        self.next_departure = self.next_departure.max(earliest) + round_trip.mul_f64(share);
    }

    fn answer_loss(&mut self, sequence: u32) {
        if self.answered_to.is_none_or(|a| !before(sequence, a)) {
            self.window = (self.window / 10 * 7).max(SMALLEST_WINDOW);
            self.calm_above = self.window;
            self.answered_to = self.sent_to;
            self.learned();
        }
    }

    /// A packet came from the other side: learn what arrived and what did not.
    pub fn heard(&mut self, packet: &[u8], now: Instant) {
        let Some((acknowledged, ranges)) = acknowledgements(packet) else {
            return;
        };
        let mut latest: Option<Instant> = None;
        let mut measured = None;
        while let Some(s) = self.sent.front() {
            if before(acknowledged, s.sequence.wrapping_add(s.length)) {
                break;
            }
            latest = latest.max(Some(s.at));
            if !s.repeated && self.measure_from.is_none_or(|m| !before(s.sequence, m)) {
                measured = Some(now.saturating_duration_since(s.at));
            }
            self.sent.pop_front();
        }
        if let Some(took) = measured {
            self.measure_from = self.sent_to;
            self.round_trip_took(took);
        }
        for s in self.sent.iter_mut().filter(|s| !s.arrived) {
            let end = s.sequence.wrapping_add(s.length);
            let covered = |(from, to): &(u32, u32)| !before(s.sequence, *from) && !before(*to, end);
            if ranges.iter().flatten().any(covered) {
                (s.arrived, s.lost) = (true, false);
                latest = latest.max(Some(s.at));
            }
        }
        // Whatever left clearly earlier than a packet that has arrived, and
        // has not arrived itself, is lost.
        let Some(latest) = latest else { return };
        let mut first_lost = None;
        for s in self.sent.iter_mut() {
            if !s.arrived && !s.lost && s.at + QUEUEING < latest {
                s.lost = true;
                first_lost.get_or_insert(s.sequence);
            }
        }
        if let Some(sequence) = first_lost {
            self.answer_loss(sequence);
        }
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        if self.counted {
            self.path.with(|l| l.senders = l.senders.saturating_sub(1));
        }
    }
}

/// Sequence number and data length of a TCP packet that carries data.
pub fn data_range(packet: &[u8]) -> Option<(u32, u32)> {
    let tcp = packet.get(crate::ip_pkt::l4_offset(packet)?..)?;
    let sequence = u32::from_be_bytes(tcp.get(4..8)?.try_into().ok()?);
    let data = tcp.len().checked_sub((tcp.get(12)? >> 4) as usize * 4)?;
    (data > 0).then_some((sequence, data as u32))
}

/// Acknowledgement number and selective acknowledgements (RFC 2018) of a TCP
/// packet.
fn acknowledgements(packet: &[u8]) -> Option<(u32, Ranges)> {
    const ACK: u8 = 0x10;
    let tcp = packet.get(crate::ip_pkt::l4_offset(packet)?..)?;
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(tcp.get(at..at + 4)?.try_into().ok()?))
    };
    if tcp.get(13)? & ACK == 0 {
        return None;
    }
    let end = ((tcp.get(12)? >> 4) as usize * 4).min(tcp.len());
    let mut ranges: Ranges = [None; 4];
    let mut at = 20;
    while at < end {
        match tcp.get(at)? {
            0 => break,
            1 => at += 1,
            kind => {
                let length = *tcp.get(at + 1)? as usize;
                if length < 2 || at + length > end {
                    break;
                }
                if *kind == 5 {
                    for (i, slot) in ranges.iter_mut().enumerate() {
                        let from = at + 2 + i * 8;
                        if from + 8 <= at + length {
                            *slot = Some((word(from)?, word(from + 4)?));
                        }
                    }
                }
                at += length;
            }
        }
    }
    Some((word(8)?, ranges))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: usize = 1000;

    fn data(sequence: u32) -> Vec<u8> {
        let (a, b) = ("192.0.2.1".parse().unwrap(), "10.7.0.2".parse().unwrap());
        crate::ip_pkt::build_tcp_segment(a, 443, b, 5000, sequence, 0, 0x18, &[7; MSS]).unwrap()
    }

    fn ack(to: u32, ranges: &[(u32, u32)]) -> Vec<u8> {
        let (a, b) = ("10.7.0.2".parse().unwrap(), "192.0.2.1".parse().unwrap());
        let mut p = crate::ip_pkt::build_tcp_segment(a, 5000, b, 443, 0, to, 0x10, &[]).unwrap();
        // Two NOPs, then the option.
        p.extend_from_slice(&[1, 1, 5, 2 + 8 * ranges.len() as u8]);
        for (from, to) in ranges {
            p.extend_from_slice(&from.to_be_bytes());
            p.extend_from_slice(&to.to_be_bytes());
        }
        p[32] = (((20 + 4 + 8 * ranges.len()) / 4) as u8) << 4;
        p
    }

    /// Ten packets, 20 ms apart, across the wrap of the sequence numbers.
    fn ten_sent() -> (Sender, Instant, impl Fn(u32) -> u32) {
        let start = u32::MAX - 3500;
        let at = move |n: u32| start.wrapping_add(n * MSS as u32);
        let mut s = Sender::new(1 << 20, Arc::default());
        let t = Instant::now();
        s.given(10 * MSS);
        for n in 0..10 {
            assert!(s.sending(&data(at(n)), t + Duration::from_millis(20 * u64::from(n))));
        }
        (s, t, at)
    }

    #[test]
    fn every_hole_is_repaired_at_once_and_nothing_else() {
        let (mut s, t, at) = ten_sent();
        s.heard(
            &ack(at(1), &[(at(2), at(4)), (at(5), at(10))]),
            t + Duration::from_secs(1),
        );
        let now = t + Duration::from_secs(1);
        assert_eq!(s.repair(now), Some(data(at(1))));
        assert_eq!(s.repair(now), Some(data(at(4))));
        assert_eq!(s.repair(now), None);
    }

    #[test]
    fn recent_packets_are_given_time() {
        let (mut s, t, at) = ten_sent();
        // 8 arrived; 7 left only 20 ms before it and may still be on its way.
        s.heard(&ack(at(7), &[(at(8), at(9))]), t + Duration::from_secs(1));
        assert!(!s.has_repairs());
    }

    #[test]
    fn a_lost_repair_is_repaired_again() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(1), &[(at(2), at(10))]), t + Duration::from_secs(1));
        assert!(s.repair(t + Duration::from_millis(500)).is_some());
        s.given(MSS);
        s.sending(&data(at(10)), t + Duration::from_millis(700));
        s.heard(&ack(at(1), &[(at(2), at(11))]), t + Duration::from_secs(1));
        assert_eq!(s.repair(t + Duration::from_secs(1)), Some(data(at(1))));
    }

    #[test]
    fn the_window_shrinks_once_per_loss_event() {
        let (mut s, t, at) = ten_sent();
        s.heard(
            &ack(at(1), &[(at(2), at(4)), (at(5), at(10))]),
            t + Duration::from_secs(1),
        );
        let once = s.window;
        assert_eq!(once, FIRST_WINDOW / 10 * 7);
        s.repair(t + Duration::from_secs(1));
        s.heard(&ack(at(4), &[(at(5), at(10))]), t + Duration::from_secs(1));
        assert_eq!(s.window, once);
    }

    #[test]
    fn the_sockets_own_repeats_pass_only_where_needed() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(9), &[]), t + Duration::from_secs(1));
        let later = t + Duration::from_secs(2);
        assert!(s.sending(&data(at(9)), later), "the last one is lost");
        assert!(!s.sending(&data(at(9)), later), "but once is enough");
    }

    #[test]
    fn a_new_connection_starts_with_what_the_last_one_learned() {
        let path: Arc<Path> = Arc::default();
        let t = Instant::now();
        {
            let mut first = Sender::new(1 << 20, path.clone());
            first.given(1);
            assert_eq!(first.window, FIRST_WINDOW);
            first.window = 400_000;
            first.learned();
            first.round_trip_took(Duration::from_millis(700));
            // A second one at the same time gets half.
            let mut second = Sender::new(1 << 20, path.clone());
            second.given(1);
            assert_eq!(second.window, 200_000);
            assert_eq!(second.round_trip, Some(Duration::from_millis(700)));
        }
        let mut later = Sender::new(1 << 20, path);
        later.given(1);
        assert_eq!(later.window, 400_000);
        later.pace(1000, t);
    }

    #[test]
    fn damaged_options_are_harmless() {
        let good = ack(1, &[(5, 9)]);
        for cut in 0..good.len() {
            let _ = acknowledgements(&good[..cut]);
        }
        for at in 20..good.len() {
            for value in [0, 1, 2, 5, 255] {
                let mut bad = good.clone();
                bad[at] = value;
                let _ = acknowledgements(&bad);
            }
        }
    }
}
