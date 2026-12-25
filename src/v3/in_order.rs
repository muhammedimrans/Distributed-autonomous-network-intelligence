//! Puts a circuit's returning packets back in the order the exit sent them.
//!
//! The mixes delay every cell by a random time, so packets change places on
//! the way. To TCP that looks like loss: three packets out of place and the
//! sender halves its speed. The exit numbers its cells, so the client can wait
//! briefly for a missing number before handing on what came after it (ADR 0053).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// How long a packet waits for the ones before it. The delay of two mixes with
/// a mean of 20 ms each exceeds this once in 20,000 cells; at half the time it
/// would be once in 60, and each of those looks like a loss to TCP.
pub const HOLD: Duration = Duration::from_millis(250);
const TCP: u8 = 6;
/// Most packets one circuit may have waiting.
const MAX_WAITING: usize = 2048;

#[derive(Default)]
pub struct InOrder {
    /// The number that may be handed on next; unknown until the first cell.
    next: Option<u64>,
    waiting: BTreeMap<u64, (Instant, Vec<u8>)>,
}

impl InOrder {
    /// Cell `number` arrived with `packet`, which is empty if the cell carried
    /// nothing to hand on. Returns the packets that are due now, in order.
    /// Only TCP waits: a call or a DNS answer gains nothing from it.
    pub fn push(&mut self, number: u64, mut packet: Vec<u8>, now: Instant) -> Vec<Vec<u8>> {
        let next = *self.next.get_or_insert(number);
        let mut ready = Vec::new();
        // Late is still better than never.
        let missed_its_turn = number < next;
        if !packet.is_empty() && (missed_its_turn || crate::ip_pkt::ip_protocol(&packet) != TCP) {
            ready.push(std::mem::take(&mut packet));
        }
        if !missed_its_turn {
            self.waiting.insert(number, (now, packet));
            ready.extend(self.due(now));
        }
        ready
    }

    /// The packets that are due at `now` because nothing is missing before
    /// them or because they have waited long enough.
    pub fn due(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut ready = Vec::new();
        while let Some(first) = self.waiting.first_entry() {
            let number = *first.key();
            let in_turn = self.next == Some(number);
            // The longest wait may be further back than the first number.
            if !in_turn && self.waiting.len() <= MAX_WAITING && !self.overdue(now) {
                break;
            }
            if let Some((_, (_, packet))) = self.waiting.pop_first() {
                self.next = Some(number.wrapping_add(1));
                if !packet.is_empty() {
                    ready.push(packet);
                }
            }
        }
        ready
    }

    fn overdue(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|d| d <= now)
    }

    /// When [`Self::due`] must be called again if nothing arrives.
    pub fn deadline(&self) -> Option<Instant> {
        self.waiting.values().map(|(at, _)| *at + HOLD).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 packet of the given protocol, marked with `n`.
    fn packet(protocol: u8, n: u8) -> Vec<u8> {
        let mut ip = vec![0; 21];
        (ip[0], ip[9], ip[20]) = (0x45, protocol, n);
        ip
    }

    fn p(n: u8) -> Vec<u8> {
        packet(TCP, n)
    }

    #[test]
    fn only_tcp_waits() {
        let mut q = InOrder::default();
        let t = Instant::now();
        q.push(1, p(1), t);
        let udp = packet(17, 9);
        assert_eq!(q.push(3, udp.clone(), t), [udp]);
        assert!(q.push(4, p(4), t).is_empty());
        assert_eq!(q.push(2, p(2), t), [p(2), p(4)]);
    }

    #[test]
    fn packets_come_out_in_the_order_they_were_sent() {
        let mut q = InOrder::default();
        let t = Instant::now();
        assert_eq!(q.push(10, p(0), t), [p(0)]);
        assert!(q.push(12, p(2), t).is_empty());
        assert!(q.push(13, p(3), t).is_empty());
        assert_eq!(q.push(11, p(1), t), [p(1), p(2), p(3)]);
        assert_eq!(q.deadline(), None);
    }

    #[test]
    fn a_lost_cell_holds_the_rest_only_for_a_moment() {
        let mut q = InOrder::default();
        let t = Instant::now();
        q.push(1, p(1), t);
        assert!(q.push(3, p(3), t).is_empty());
        assert!(q.push(5, p(5), t + HOLD / 2).is_empty());
        assert_eq!(q.deadline(), Some(t + HOLD));
        assert_eq!(q.due(t + HOLD), [p(3)], "5 still waits for 4");
        assert_eq!(q.deadline(), Some(t + HOLD / 2 + HOLD));
        assert_eq!(q.push(2, p(2), t + HOLD), [p(2)], "late, but delivered");
        assert_eq!(q.push(4, p(4), t + HOLD), [p(4), p(5)]);
    }

    #[test]
    fn a_cell_without_a_packet_leaves_no_gap() {
        let mut q = InOrder::default();
        let t = Instant::now();
        q.push(1, p(1), t);
        assert!(q.push(2, vec![], t).is_empty());
        assert_eq!(q.push(3, p(3), t), [p(3)]);
    }

    #[test]
    fn the_queue_is_bounded() {
        let mut q = InOrder::default();
        let t = Instant::now();
        q.push(0, p(0), t);
        let handed_on: usize = (2..5000u64).map(|n| q.push(n, p(1), t).len()).sum();
        assert!(handed_on >= 5000 - 2 - MAX_WAITING);
        assert!(q.waiting.len() <= MAX_WAITING);
    }
}
