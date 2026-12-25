//! How the client and the exit send TCP data to each other, on top of smoltcp
//! (ADRs 0053, 0054): how much may be under way, how fast it leaves, and what is
//! sent again.
//!
//! All connections over one circuit share one [`Path`], and with it one window
//! and one rate. A new connection uses at once what the others have found out,
//! and the circuit answers congestion as a whole.
//!
//! smoltcp repairs one lost packet per round trip and ignores the other side's
//! selective acknowledgements. On a path of most of a second that means long
//! silences, so lost packets are found here, from those acknowledgements and
//! the times of sending (the idea of RACK, RFC 8985). smoltcp's own timer stays
//! as the last resort.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

use crate::steady::Clock;

/// A circuit may send this much before the first answer: about a web page.
/// smoltcp's own controllers begin with 2 KB, which costs a page several round
/// trips of three quarters of a second.
const FIRST_WINDOW: usize = 64 * 1024;
const SMALLEST_WINDOW: usize = 32 * 1024;
const LARGEST_WINDOW: usize = 4 << 20;
/// Every connection may have this much under way, however busy the others are.
const RESERVED: usize = 16 * 1024;
/// Losing this much within a round trip is not yet congestion: a share of the
/// window (as in BBR), and at least a few packets. Radio links and long routes
/// always lose some, and a queue that is really full drops many at once or has
/// made the round trip longer before.
const TOLERATED_SHARE: usize = 50;
const TOLERATED: usize = 3 * 1220;
/// Until the round trip has been measured.
const ASSUMED_ROUND_TRIP: Duration = Duration::from_millis(500);
/// How long the shortest round trip counts without being reached again.
const REMEMBERED: Duration = Duration::from_secs(30);
/// Variation that the mixes cause by themselves, in the round trip and in the
/// order of arrival.
const QUEUEING: Duration = Duration::from_millis(60);
/// So much may be under way on a steady circuit: more than any round trip.
const STEADY_WINDOW: Duration = Duration::from_secs(2);
/// The other side may hold back an acknowledgement for some time.
const ANSWER_DELAY: Duration = Duration::from_millis(25);
/// How far the sender may catch up after a late timer.
const CATCH_UP: Duration = Duration::from_millis(4);

/// One direction of a circuit, as the end that sends into it sees it.
///
/// The window grows with every acknowledgement, doubling each round trip until
/// the first loss and by an eighth after that, and shrinks by three tenths on a
/// loss, at most once per round trip. Packets leave evenly spread over the round
/// trip: a relay's socket holds only so many, and a whole window at once would
/// overflow it.
pub struct Path {
    state: Mutex<State>,
    /// Told when something was acknowledged, for connections without room.
    room: Notify,
}

struct State {
    /// Ticks on a steady circuit (ADR 0055).
    clock: Clock,
    window: usize,
    /// Doubling ends here.
    calm_above: usize,
    /// Bytes of all connections that are not known to have arrived.
    under_way: usize,
    /// The shortest round trip seen lately, and when.
    round_trip: Option<(Duration, Instant)>,
    /// When the window last shrank.
    shrunk: Option<Instant>,
    /// Since when losses are counted, how many bytes they are, and packets.
    losses: (Instant, usize, usize),
    /// What to return to if that was a mistake.
    mistake: Option<Mistake>,
    /// How much later than the shortest round trip a packet may arrive.
    lateness: Duration,
    /// When the next data packet may leave.
    next_departure: Instant,
}

/// A loss that may turn out to be none: the packets were only late.
struct Mistake {
    window: usize,
    calm_above: usize,
    /// Packets that were taken for lost and have not turned up yet.
    missing: usize,
}

impl Default for Path {
    fn default() -> Self {
        Self::new(Clock::default())
    }
}

impl Path {
    /// `clock`: on a steady circuit cells leave at their own time (ADR 0055). While
    /// it ticks there is nothing to find out: packets leave as fast as cells do,
    /// and no delay or loss changes that. Any more would only wait in the queue
    /// for the cells, look lost, and be sent again.
    pub fn new(clock: Clock) -> Self {
        Self {
            state: Mutex::new(State {
                clock,
                window: FIRST_WINDOW,
                calm_above: usize::MAX,
                under_way: 0,
                round_trip: None,
                shrunk: None,
                losses: (Instant::now(), 0, 0),
                mistake: None,
                lateness: QUEUEING,
                next_departure: Instant::now(),
            }),
            room: Notify::new(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    pub fn measured(&self, round_trip: Duration, now: Instant) {
        self.state().round_trip_took(round_trip, now);
    }

    /// Ends when another connection may have made room.
    pub async fn more_room(&self) {
        self.room.notified().await;
    }
}

impl State {
    fn window(&self) -> usize {
        self.clock.tick().map_or(self.window, |tick| {
            let cells = STEADY_WINDOW.as_secs_f64() / tick.as_secs_f64();
            ((cells * 1220.0) as usize).clamp(SMALLEST_WINDOW, LARGEST_WINDOW)
        })
    }

    fn round_trip(&self) -> Duration {
        self.round_trip.map_or(ASSUMED_ROUND_TRIP, |(r, _)| r)
    }

    /// `bytes` have arrived.
    fn arrived(&mut self, bytes: usize) {
        // An unused window says nothing about what the path can take.
        if self.clock.tick().is_none() && self.under_way > self.window / 2 {
            let doubling = self.window < self.calm_above;
            self.window += if doubling { bytes } else { bytes / 8 };
            self.window = self.window.min(LARGEST_WINDOW);
        }
        self.under_way = self.under_way.saturating_sub(bytes);
    }

    /// One packet and its answer took `took`. Clearly longer than the shortest
    /// means that packets are queueing at some relay. Go down to what the path
    /// carried, plus a quarter, before that queue overflows.
    fn round_trip_took(&mut self, took: Duration, now: Instant) {
        // The internet may have found another way, and it may be longer.
        let known = self
            .round_trip
            .filter(|(r, at)| *r < took && now.saturating_duration_since(*at) < REMEMBERED);
        let (shortest, _) = *self.round_trip.insert(known.unwrap_or((took, now)));
        if took > shortest.mul_f64(1.25) + QUEUEING {
            let carried = self.window as f64 * shortest.as_secs_f64() / took.as_secs_f64();
            self.shrink_to((carried * 1.25) as usize, now);
        }
    }

    /// A packet with `length` bytes seems to be lost.
    fn lost(&mut self, length: u32, now: Instant) {
        if now.saturating_duration_since(self.losses.0) > self.round_trip() {
            self.losses = (now, 0, 0);
        }
        self.losses.1 += length as usize;
        self.losses.2 += 1;
        if self.losses.1 <= TOLERATED.max(self.window / TOLERATED_SHARE) {
            return;
        }
        let before = (self.window, self.calm_above);
        if self.shrink_to(self.window / 10 * 7, now) {
            self.mistake = Some(Mistake {
                window: before.0,
                calm_above: before.1,
                missing: self.losses.2,
            });
        } else if let Some(m) = &mut self.mistake {
            m.missing += 1;
        }
    }

    /// A packet that was taken for lost has turned up `took` after it left. The
    /// delays of the mixes have no upper limit, so whatever is allowed for them,
    /// this will happen. Once all of them have turned up nothing was lost, and
    /// the window is what it was (the idea of RFC 4015).
    fn found(&mut self, length: u32, took: Duration) {
        self.losses.1 = self.losses.1.saturating_sub(length as usize);
        self.losses.2 = self.losses.2.saturating_sub(1);
        let late = took.saturating_sub(self.round_trip());
        self.lateness = self.lateness.max(late.mul_f64(1.25));
        let Some(m) = &mut self.mistake else { return };
        m.missing = m.missing.saturating_sub(1);
        if m.missing == 0 {
            self.window = self.window.max(m.window);
            self.calm_above = m.calm_above;
            self.mistake = None;
        }
    }

    /// How much earlier than one that has arrived a packet must have left to be
    /// taken for lost: at first a quarter of the round trip, as in RFC 8985.
    fn overtaking(&self) -> Duration {
        let round_trip = self.round_trip();
        self.lateness.clamp(round_trip / 4, round_trip / 2)
    }

    fn shrink_to(&mut self, window: usize, now: Instant) -> bool {
        if self.clock.tick().is_some() {
            return false;
        }
        let settled = self
            .shrunk
            .is_none_or(|at| now.saturating_duration_since(at) > self.round_trip());
        let shrinks = settled && window < self.window;
        if shrinks {
            self.window = window.max(SMALLEST_WINDOW);
            self.calm_above = self.window;
            self.shrunk = Some(now);
            self.mistake = None;
        }
        shrinks
    }

    /// Count `bytes` that leave now against the rate.
    fn pace(&mut self, bytes: u32, now: Instant) {
        let earliest = now.checked_sub(CATCH_UP).unwrap_or(now);
        if let Some(tick) = self.clock.tick() {
            // One cell for each packet, and a few in a hundred for the rest. Small
            // packets share theirs.
            let cells = if bytes < 256 { 0.25 } else { 1.05 };
            self.next_departure = self.next_departure.max(earliest) + tick.mul_f64(cells);
            return;
        }
        // Somewhat faster than one window per round trip, or the window would
        // never fill; twice as fast while it doubles.
        let speed = if self.window < self.calm_above {
            2.0
        } else {
            1.25
        };
        let share = f64::from(bytes) / (self.window as f64 * speed);
        self.next_departure = self.next_departure.max(earliest) + self.round_trip().mul_f64(share);
    }
}

/// A data packet on its way.
struct Sent {
    sequence: u32,
    length: u32,
    packet: Vec<u8>,
    at: Instant,
    /// When it left the first time.
    first: Instant,
    /// The other side has it, though something before it is missing.
    arrived: bool,
    /// Found lost and waiting to be sent again.
    lost: bool,
    /// Counted as a loss, and not yet known to be a mistake.
    counted: bool,
    /// Sent more than once, so its acknowledgement says nothing about time.
    repeated: bool,
}

/// One connection's part in a [`Path`].
pub struct Sender {
    path: Arc<Path>,
    /// Bytes given to the socket and not yet acknowledged in order.
    unacknowledged: usize,
    /// The part of them that the path counts as under way.
    under_way: usize,
    /// The next measurement counts once this is acknowledged: one per round trip.
    measure_from: Option<u32>,
    /// Ordered by sequence number.
    sent: VecDeque<Sent>,
    /// One past the last byte sent so far.
    sent_to: Option<u32>,
    /// The latest bare acknowledgement: number, window, how often it came again.
    bare: Option<(u32, u16, u32)>,
    /// Since when nothing new was sent or acknowledged, and how often the other
    /// side was asked since.
    quiet: (Instant, u32),
}

/// The received ranges a client can report in one packet: first byte, end.
type Ranges = [Option<(u32, u32)>; 4];

/// `a` comes before `b`, across the 32-bit wrap.
pub fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl Sender {
    pub fn new(path: Arc<Path>) -> Self {
        Self {
            path,
            unacknowledged: 0,
            under_way: 0,
            measure_from: None,
            sent: VecDeque::new(),
            sent_to: None,
            bare: None,
            quiet: (Instant::now(), 0),
        }
    }

    pub fn path(&self) -> &Arc<Path> {
        &self.path
    }

    /// Bytes that may be handed to the socket now.
    pub fn room(&self) -> usize {
        let shared = {
            let path = self.path.state();
            path.window().saturating_sub(path.under_way)
        };
        shared.max(RESERVED.saturating_sub(self.under_way))
    }

    /// `bytes` were handed to the socket.
    pub fn given(&mut self, bytes: usize) {
        self.unacknowledged += bytes;
        self.count();
    }

    /// The socket still holds `waiting` bytes.
    pub fn acknowledged(&mut self, waiting: usize) {
        self.unacknowledged = waiting;
        self.count();
    }

    /// Tell the path how much of ours is under way now.
    fn count(&mut self) {
        let arrived: usize = self
            .sent
            .iter()
            .filter(|s| s.arrived)
            .map(|s| s.length as usize)
            .sum();
        let now = self.unacknowledged.saturating_sub(arrived);
        if now > self.under_way {
            self.path.state().under_way += now - self.under_way;
        } else if now < self.under_way {
            self.path.state().arrived(self.under_way - now);
            self.path.room.notify_waiters();
        }
        self.under_way = now;
    }

    /// When the next data packet may leave.
    pub fn next_departure(&self) -> Instant {
        self.path.state().next_departure
    }

    /// Whether a packet waits to be sent again.
    pub fn has_repairs(&self) -> bool {
        self.sent.iter().any(|s| s.lost)
    }

    /// When to ask the other side what it has, if it stays quiet. The loss of the
    /// last packets shows in no acknowledgement, and smoltcp's timer takes a
    /// second or more.
    pub fn ask_at(&self) -> Option<Instant> {
        if !self.sent.iter().any(|s| !s.arrived) || self.has_repairs() {
            return None;
        }
        let path = self.path.state();
        let patience = path.round_trip() + path.overtaking() + ANSWER_DELAY;
        Some(self.quiet.0 + patience * (1 << self.quiet.1.min(6)))
    }

    /// Ask by sending the last packet again (RFC 8985, tail loss probe). The
    /// answer tells what else is missing.
    pub fn ask(&mut self, now: Instant) {
        if let Some(s) = self.sent.iter_mut().rev().find(|s| !s.arrived) {
            s.lost = true;
            self.quiet = (now, self.quiet.1 + 1);
        }
    }

    /// The next packet to send again. Call it only when a data packet may leave.
    pub fn repair(&mut self, now: Instant) -> Option<Vec<u8>> {
        let s = self.sent.iter_mut().find(|s| s.lost)?;
        (s.lost, s.repeated, s.at) = (false, true, now);
        self.path.state().pace(s.length, now);
        Some(s.packet.clone())
    }

    /// The socket wants to send `packet`. Returns whether to let it go: smoltcp's
    /// timer sends everything again, including what the other side has and what
    /// was repaired a moment ago.
    pub fn sending(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some((sequence, length)) = data_range(packet) else {
            return true;
        };
        let end = sequence.wrapping_add(length);
        let mut path = self.path.state();
        if self.sent_to.is_none_or(|high| !before(sequence, high)) {
            self.sent_to = Some(end);
            self.quiet = (now, 0);
            self.sent.push_back(Sent {
                sequence,
                length,
                packet: packet.to_vec(),
                at: now,
                first: now,
                arrived: false,
                lost: false,
                counted: false,
                repeated: false,
            });
        } else {
            // The other side has reported it but does not acknowledge it, though
            // nothing before it is missing: it must have dropped it after all.
            if let Some(first) = self.sent.front_mut().filter(|s| s.sequence == sequence) {
                first.arrived = false;
            }
            if let Some(s) = self.sent.iter_mut().find(|s| s.sequence == sequence) {
                if s.arrived || now.duration_since(s.at) < path.round_trip() {
                    return false;
                }
                (s.lost, s.repeated, s.counted, s.at) = (false, true, true, now);
                path.lost(length, now);
            }
            // Anything else was acknowledged long ago: a sign of life.
        }
        path.pace(length, now);
        true
    }

    /// A packet came from the other side: learn what arrived and what did not.
    /// Returns whether smoltcp may see it. It takes three equal acknowledgements
    /// for a loss, but mixes change the order of packets all the time.
    pub fn heard(&mut self, packet: &[u8], now: Instant) -> bool {
        let Some((acknowledged, ranges)) = acknowledgements(packet) else {
            return true;
        };
        self.learn(acknowledged, ranges, now);
        // Flags and window.
        let (flags, window) = crate::ip_pkt::l4_offset(packet)
            .and_then(|tcp| packet.get(tcp + 13..tcp + 16))
            .map_or((0, 0), |b| (b[0], u16::from_be_bytes([b[1], b[2]])));
        const ACK: u8 = 0x10;
        let bare = flags == ACK && data_range(packet).is_none() && !self.sent.is_empty();
        match &mut self.bare {
            // Overtaken on the way. smoltcp ignores it too.
            Some((latest, ..)) if before(acknowledged, *latest) => true,
            Some((latest, same, again)) if bare && (*latest, *same) == (acknowledged, window) => {
                *again += 1;
                *again < 3
            }
            _ => {
                self.bare = Some((acknowledged, window, 0));
                true
            }
        }
    }

    fn learn(&mut self, acknowledged: u32, ranges: Ranges, now: Instant) {
        let mut path = self.path.state();
        // When the latest packet that has arrived was sent. If one was sent twice
        // and the answer came sooner than a round trip after the second time, it
        // was the first that arrived, and nobody knows any more when that left.
        let soonest = path.round_trip().mul_f64(0.9);
        let left_at = |s: &Sent| {
            (!s.repeated || now.saturating_duration_since(s.at) >= soonest).then_some(s.at)
        };
        // Taken for lost, but the first copy has arrived.
        let was_late = |s: &Sent| s.counted && (s.lost || left_at(s).is_none());
        let mut latest: Option<Instant> = None;
        let before_this = self.sent.iter().filter(|s| !s.arrived).count();
        let mut measured = None;
        while let Some(s) = self.sent.front() {
            if before(acknowledged, s.sequence.wrapping_add(s.length)) {
                break;
            }
            latest = latest.max(left_at(s));
            if !s.arrived && was_late(s) {
                path.found(s.length, now.saturating_duration_since(s.first));
            }
            // Reported before: then it was not on its way until now, but waited
            // behind a gap.
            if !s.repeated && !s.arrived && self.measure_from.is_none_or(|m| !before(s.sequence, m))
            {
                measured = Some(now.saturating_duration_since(s.at));
            }
            self.sent.pop_front();
        }
        if let Some(took) = measured {
            self.measure_from = self.sent_to;
            path.round_trip_took(took, now);
        }
        for s in self.sent.iter_mut().filter(|s| !s.arrived) {
            let end = s.sequence.wrapping_add(s.length);
            let covered = |(from, to): &(u32, u32)| !before(s.sequence, *from) && !before(*to, end);
            if ranges.iter().flatten().any(covered) {
                if was_late(s) {
                    path.found(s.length, now.saturating_duration_since(s.first));
                }
                (s.arrived, s.lost) = (true, false);
                latest = latest.max(left_at(s));
            }
        }
        let overtaking = path.overtaking();
        if self.sent.iter().filter(|s| !s.arrived).count() < before_this {
            self.quiet = (now, 0);
        }
        // Whatever left clearly earlier than a packet that has arrived, and
        // has not arrived itself, is lost.
        let Some(latest) = latest else { return };
        for s in self.sent.iter_mut() {
            if !s.arrived && !s.lost && s.at + overtaking < latest {
                (s.lost, s.counted) = (true, true);
                path.lost(s.length, now);
            }
        }
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        let mut path = self.path.state();
        path.under_way = path.under_way.saturating_sub(self.under_way);
        drop(path);
        self.path.room.notify_waiters();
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

    #[test]
    fn on_a_steady_circuit_packets_leave_with_the_clock_whatever_happens() {
        let tick = Duration::from_millis(50);
        let (path, t) = (Path::new(Clock::new(tick)), Instant::now());
        let mut state = path.state();
        let window = state.window();
        assert!(window >= 40 * 1220, "two seconds of cells: {window}");
        for i in 0..100u32 {
            state.pace(1200, t);
            state.under_way = window;
            state.lost(1200, t + tick * i);
            state.round_trip_took(tick * (1 + i), t + tick * i);
            state.arrived(1200);
        }
        assert_eq!(state.window(), window);
        let took = state.next_departure.duration_since(t);
        assert!(took >= tick * 100 && took <= tick * 110, "{took:?}");
    }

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

    /// Ten packets, 80 ms apart, across the wrap of the sequence numbers.
    fn ten_sent() -> (Sender, Instant, impl Fn(u32) -> u32) {
        let start = u32::MAX - 3500;
        let at = move |n: u32| start.wrapping_add(n * MSS as u32);
        let mut s = Sender::new(Arc::default());
        let t = Instant::now();
        s.given(10 * MSS);
        for n in 0..10 {
            assert!(s.sending(&data(at(n)), t + Duration::from_millis(80 * u64::from(n))));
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
        // 8 arrived; 7 left only 80 ms before it and may still be on its way.
        s.heard(&ack(at(7), &[(at(8), at(9))]), t + Duration::from_secs(1));
        assert!(!s.has_repairs());
    }

    #[test]
    fn a_lost_repair_is_repaired_again() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(1), &[(at(2), at(10))]), t + Duration::from_secs(1));
        assert!(s.repair(t + Duration::from_secs(1)).is_some());
        s.given(MSS);
        s.sending(&data(at(10)), t + Duration::from_millis(1700));
        s.heard(&ack(at(1), &[(at(2), at(11))]), t + Duration::from_secs(2));
        assert_eq!(s.repair(t + Duration::from_secs(2)), Some(data(at(1))));
    }

    #[test]
    fn a_needless_repair_does_not_condemn_everything_behind_it() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(1), &[(at(8), at(10))]), t + Duration::from_secs(1));
        assert!(s.repair(t + Duration::from_millis(1010)).is_some());
        while s.repair(t + Duration::from_millis(1010)).is_some() {}
        for n in 10..13 {
            s.sending(&data(at(n)), t + Duration::from_millis(1000 + u64::from(n)));
        }
        // The first copies arrive after all, long before the second ones could.
        s.heard(&ack(at(8), &[]), t + Duration::from_millis(1020));
        assert!(!s.has_repairs());
    }

    #[test]
    fn a_way_that_has_become_longer_is_accepted() {
        let (path, t) = (Path::default(), Instant::now());
        let after = |s| t + Duration::from_secs(s);
        path.measured(Duration::from_millis(300), t);
        path.measured(Duration::from_millis(900), after(1));
        let shrunk = path.state().window;
        assert!(shrunk < FIRST_WINDOW, "it looked like a queue");
        path.measured(Duration::from_millis(900), after(31));
        path.measured(Duration::from_millis(900), after(33));
        assert_eq!(path.state().window, shrunk);
    }

    #[test]
    fn late_packets_are_not_lost_ones() {
        let (mut s, t, at) = ten_sent();
        let start = s.path.state().window;
        // 1 to 4 seem lost. One was repeated, the others not yet.
        s.heard(&ack(at(1), &[(at(5), at(10))]), t + Duration::from_secs(1));
        assert!(s.path.state().window < start);
        assert!(s.repair(t + Duration::from_secs(1)).is_some());
        let soon = t + Duration::from_millis(1100);
        s.heard(&ack(at(4), &[(at(5), at(10))]), soon);
        assert!(s.path.state().window < start, "4 is still missing");
        s.heard(&ack(at(10), &[]), soon);
        assert!(s.path.state().window >= start);
    }

    #[test]
    fn the_allowance_for_late_packets_grows() {
        let path = Path::default();
        path.measured(Duration::from_millis(400), Instant::now());
        let mut state = path.state();
        assert_eq!(state.overtaking(), Duration::from_millis(100));
        state.found(1000, Duration::from_millis(520));
        assert_eq!(state.overtaking(), Duration::from_millis(150));
        state.found(1000, Duration::from_millis(900));
        assert_eq!(state.overtaking(), Duration::from_millis(200), "half of it");
    }

    #[test]
    fn a_real_loss_stays_one() {
        let (mut s, t, at) = ten_sent();
        let start = s.path.state().window;
        s.heard(&ack(at(1), &[(at(5), at(10))]), t + Duration::from_secs(1));
        while s.repair(t + Duration::from_secs(1)).is_some() {}
        // 1 to 3 were only late, 4 comes a round trip after it was repeated.
        s.heard(
            &ack(at(4), &[(at(5), at(10))]),
            t + Duration::from_millis(1100),
        );
        s.heard(&ack(at(10), &[]), t + Duration::from_secs(2));
        assert!(s.path.state().window < start);
    }

    #[test]
    fn smoltcp_does_not_see_three_equal_acknowledgements() {
        let (mut s, t, at) = ten_sent();
        let later = t + Duration::from_secs(1);
        let seen = [(); 5].map(|()| s.heard(&ack(at(1), &[]), later));
        assert_eq!(seen, [true, true, true, false, false]);
        // One that was overtaken does not start the count again.
        assert!(s.heard(&ack(at(0), &[]), later));
        assert!(!s.heard(&ack(at(1), &[]), later));
        assert!(s.heard(&ack(at(2), &[]), later));
        // The end of the other side's data always gets through.
        for _ in 0..4 {
            s.heard(&ack(at(2), &[]), later);
        }
        let mut end = ack(at(2), &[]);
        end[33] |= 1;
        assert!(s.heard(&end, later));
    }

    #[test]
    fn the_window_shrinks_once_per_loss_event() {
        let (path, t) = (Path::default(), Instant::now());
        let mut state = path.state();
        for ms in 0..10 {
            state.lost(MSS as u32, t + Duration::from_millis(ms));
        }
        assert_eq!(state.window, FIRST_WINDOW / 10 * 7);
        for ms in 0..10 {
            state.lost(MSS as u32, t + Duration::from_millis(1100 + ms));
        }
        assert!(state.window < FIRST_WINDOW / 10 * 7);
    }

    #[test]
    fn waiting_behind_a_gap_is_not_a_queue() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(1), &[]), t + Duration::from_millis(400));
        s.heard(&ack(at(1), &[(at(2), at(10))]), t + Duration::from_secs(1));
        assert!(s.repair(t + Duration::from_secs(1)).is_some());
        s.heard(&ack(at(10), &[]), t + Duration::from_secs(3));
        assert_eq!(s.path.state().window, FIRST_WINDOW);
    }

    #[test]
    fn a_few_losses_are_not_congestion() {
        let (path, t) = (Path::default(), Instant::now());
        let mut state = path.state();
        for round in 0..20 {
            for _ in 0..3 {
                state.lost(MSS as u32, t + Duration::from_secs(round));
            }
        }
        assert_eq!(state.window, FIRST_WINDOW);
        state.lost(MSS as u32, t + Duration::from_secs(19));
        assert!(state.window < FIRST_WINDOW);
    }

    #[test]
    fn a_lost_tail_is_asked_for() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(8), &[]), t + Duration::from_secs(1));
        let ask = s.ask_at().unwrap();
        // One round trip, a quarter for late packets, and the held back answer.
        assert!(ask < t + Duration::from_millis(1700), "{:?}", ask - t);
        s.ask(ask);
        assert_eq!(s.repair(ask), Some(data(at(9))));
        assert_eq!(s.repair(ask), None);
        assert!(s.ask_at().unwrap() - ask > ask - t - Duration::from_secs(1));
        // The answer to that shows the other loss.
        s.heard(
            &ack(at(8), &[(at(9), at(10))]),
            ask + Duration::from_secs(1),
        );
        assert_eq!(s.repair(ask + Duration::from_secs(1)), Some(data(at(8))));
        assert_eq!(s.path.state().window, FIRST_WINDOW, "two are no congestion");
        s.heard(&ack(at(10), &[]), ask + Duration::from_secs(2));
        assert_eq!(s.ask_at(), None);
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
    fn a_report_is_not_trusted_for_ever() {
        let (mut s, t, at) = ten_sent();
        s.heard(&ack(at(1), &[(at(1), at(10))]), t + Duration::from_secs(1));
        let later = t + Duration::from_secs(3);
        assert!(s.sending(&data(at(1)), later), "still not acknowledged");
        assert!(!s.sending(&data(at(2)), later));
    }

    #[test]
    fn connections_share_the_window_and_what_it_has_learned() {
        let path: Arc<Path> = Arc::default();
        let mut busy = Sender::new(path.clone());
        busy.given(busy.room());
        assert_eq!(busy.room(), 0);
        let mut small = Sender::new(path.clone());
        assert_eq!(small.room(), RESERVED, "never shut out");
        small.given(RESERVED);
        assert_eq!(small.room(), 0);
        // Everything arrives: the window has doubled, for everybody.
        busy.acknowledged(0);
        small.acknowledged(0);
        assert!(path.state().window >= 2 * FIRST_WINDOW);
        let next = Sender::new(path.clone());
        assert_eq!(next.room(), path.state().window);
        // A connection that breaks off gives its part back.
        busy.given(50_000);
        drop(busy);
        assert_eq!(path.state().under_way, 0);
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
