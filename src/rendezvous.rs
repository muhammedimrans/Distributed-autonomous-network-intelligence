//! Rendezvous Point logic for Release 4 hidden services.
#![allow(dead_code)]

use crate::zero_dns::RendezvousCookie;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

pub const RENDEZVOUS_ESTABLISH_RATE: u32 = 3;
pub const RENDEZVOUS_ESTABLISH_WINDOW_SECS: u64 = 60;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CircuitRef {
    pub addr: std::net::SocketAddr,
    pub circuit_id: u32,
    pub circuit_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RendezvousState {
    Waiting,
    Joined { service_circuit: CircuitRef },
    TimedOut,
}

#[derive(Clone, Debug)]
pub struct RendezvousEntry {
    pub client_circuit: CircuitRef,
    pub state: RendezvousState,
    pub arrived_at: Instant,
}

struct RendezvousTableInner {
    entries: HashMap<RendezvousCookie, RendezvousEntry>,
    rate_buckets: HashMap<CircuitRef, (u32, Instant)>,
}

pub struct RendezvousTable {
    inner: Mutex<RendezvousTableInner>,
}

impl RendezvousTable {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RendezvousTableInner {
                entries: HashMap::new(),
                rate_buckets: HashMap::new(),
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn establish(
        &self,
        cookie: RendezvousCookie,
        client_circuit: CircuitRef,
    ) -> Result<(), &'static str> {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let bucket = g
            .rate_buckets
            .entry(client_circuit.clone())
            .or_insert((0, now));
        if now.duration_since(bucket.1).as_secs() >= RENDEZVOUS_ESTABLISH_WINDOW_SECS {
            *bucket = (0, now);
        }
        if bucket.0 >= RENDEZVOUS_ESTABLISH_RATE {
            return Err("rate limit");
        }
        bucket.0 += 1;
        if g.entries.len() >= crate::zero_dns::RENDEZVOUS_TABLE_MAX {
            return Err("table full");
        }
        g.entries.insert(
            cookie,
            RendezvousEntry {
                client_circuit,
                state: RendezvousState::Waiting,
                arrived_at: now,
            },
        );
        Ok(())
    }

    pub fn join(
        &self,
        cookie: &RendezvousCookie,
        service_circuit: CircuitRef,
    ) -> Result<CircuitRef, &'static str> {
        let mut g = self.inner.lock().unwrap();
        let entry = g.entries.get_mut(cookie).ok_or("not found")?;
        match &entry.state {
            RendezvousState::Waiting => {
                let c = entry.client_circuit.clone();
                entry.state = RendezvousState::Joined { service_circuit };
                Ok(c)
            }
            RendezvousState::Joined { .. } => Err("already consumed"),
            RendezvousState::TimedOut => Err("expired"),
        }
    }

    pub fn get_service_circuit(&self, cookie: &RendezvousCookie) -> Option<CircuitRef> {
        let g = self.inner.lock().unwrap();
        match &g.entries.get(cookie)?.state {
            RendezvousState::Joined { service_circuit } => Some(service_circuit.clone()),
            _ => None,
        }
    }

    pub fn get_client_circuit(&self, cookie: &RendezvousCookie) -> Option<CircuitRef> {
        let g = self.inner.lock().unwrap();
        Some(g.entries.get(cookie)?.client_circuit.clone())
    }

    pub fn sweep_expired(&self) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        g.entries.retain(|_, e| {
            now.duration_since(e.arrived_at).as_secs() <= crate::zero_dns::RENDEZVOUS_WAIT_SECS
        });
        g.rate_buckets.retain(|_, (_, start)| {
            now.duration_since(*start).as_secs() < RENDEZVOUS_ESTABLISH_WINDOW_SECS * 2
        });
    }

    /// For spliced rendezvous pairs: given one `circuit_id`, return the `CircuitRef`
    /// for the OTHER side of the splice. Used by the RP relay to forward data cells
    /// between the client circuit and the service circuit after join().
    pub fn get_other_circuit(&self, circuit_id: u32) -> Option<CircuitRef> {
        let g = self.inner.lock().unwrap();
        for entry in g.entries.values() {
            if let RendezvousState::Joined { service_circuit } = &entry.state {
                if entry.client_circuit.circuit_id == circuit_id {
                    return Some(service_circuit.clone());
                }
                if service_circuit.circuit_id == circuit_id {
                    return Some(entry.client_circuit.clone());
                }
            }
        }
        None
    }

    pub fn remove(&self, cookie: &RendezvousCookie) {
        self.inner.lock().unwrap().entries.remove(cookie);
    }

    #[cfg(test)]
    fn fill_for_test(&self, n: usize) {
        let mut g = self.inner.lock().unwrap();
        for i in 0..n {
            let mut b = [0u8; 32];
            b[0] = (i & 0xFF) as u8;
            b[1] = ((i >> 8) & 0xFF) as u8;
            b[2] = ((i >> 16) & 0xFF) as u8;
            b[3] = ((i >> 24) & 0xFF) as u8;
            let cookie = RendezvousCookie(b);
            let cr = CircuitRef {
                addr: "127.0.0.1:1".parse().unwrap(),
                circuit_id: i as u32,
                circuit_key: [0u8; 32],
            };
            g.entries.insert(
                cookie,
                RendezvousEntry {
                    client_circuit: cr,
                    state: RendezvousState::Waiting,
                    arrived_at: Instant::now(),
                },
            );
        }
    }
}

impl Default for RendezvousTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cr(id: u32) -> CircuitRef {
        CircuitRef {
            addr: format!("127.0.0.{}:1", id % 250 + 1).parse().unwrap(),
            circuit_id: id,
            circuit_key: [0u8; 32],
        }
    }
    fn cookie() -> RendezvousCookie {
        RendezvousCookie::generate()
    }

    #[test]
    fn establish_stores_entry() {
        let t = RendezvousTable::new();
        assert!(t.establish(cookie(), cr(1)).is_ok());
        assert_eq!(t.len(), 1);
    }
    #[test]
    fn join_returns_client_circuit() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(1)).unwrap();
        assert_eq!(t.join(&c, cr(2)).unwrap(), cr(1));
    }
    #[test]
    fn cookie_single_use() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(1)).unwrap();
        t.join(&c, cr(2)).unwrap();
        assert!(t.join(&c, cr(3)).is_err());
    }
    #[test]
    fn unknown_cookie_fails() {
        let t = RendezvousTable::new();
        assert!(t.join(&cookie(), cr(1)).is_err());
    }
    #[test]
    fn sweep_keeps_fresh_entries() {
        let t = RendezvousTable::new();
        t.establish(cookie(), cr(1)).unwrap();
        t.sweep_expired();
        assert_eq!(t.len(), 1);
    }
    #[test]
    fn table_full_rejects() {
        let t = RendezvousTable::new();
        t.fill_for_test(crate::zero_dns::RENDEZVOUS_TABLE_MAX);
        assert!(t.establish(cookie(), cr(9999)).is_err());
    }
    #[test]
    fn rate_limit_rejects_excess() {
        let t = RendezvousTable::new();
        let c1 = cr(1);
        for _ in 0..RENDEZVOUS_ESTABLISH_RATE {
            t.establish(cookie(), c1.clone()).unwrap();
        }
        assert!(t.establish(cookie(), c1).is_err());
    }
    #[test]
    fn remove_cleans_entry() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(1)).unwrap();
        t.remove(&c);
        assert_eq!(t.len(), 0);
    }
    #[test]
    fn get_circuits_after_join() {
        let t = RendezvousTable::new();
        let c = cookie();
        t.establish(c, cr(10)).unwrap();
        t.join(&c, cr(20)).unwrap();
        assert_eq!(t.get_client_circuit(&c), Some(cr(10)));
        assert_eq!(t.get_service_circuit(&c), Some(cr(20)));
    }
}
