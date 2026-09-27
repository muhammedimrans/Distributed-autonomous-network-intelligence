//! `RETRY` stateless DoS cookie — `spec/handshake.md` §8.
//!
//! ```text
//! cookie = BLAKE2b-128(K_cookie ‖ src_ip ‖ src_port ‖ u32(time_slot))
//! ```
//!
//! * `K_cookie` is 32 CSPRNG bytes, relay-local, and rotated every time
//!   slot (`TIME_SLOT_SECS` = 300 s, the spec's "at least every 5 minutes").
//! * A cookie is accepted for the current slot and the immediately preceding
//!   one; each slot has its own key, so the previous key is retained for one
//!   slot and zeroized after.
//! * The relay keeps no per-client state: the cookie is recomputed on
//!   verification and compared in constant time before any asymmetric work.
//! * IPv4 only — IPv6 source serialisation is not yet specified (§8), so the
//!   relay never issues a RETRY to an IPv6 source and never accepts a
//!   non-zero cookie from one.
//!
//! Vectors: `spec/vectors/cookie.json`.

use std::net::{IpAddr, SocketAddr};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Length of one cookie time slot / `K_cookie` lifetime.
pub const TIME_SLOT_SECS: u64 = 300;

/// `BLAKE2b-128(K_cookie ‖ src_ip ‖ src_port ‖ u32(time_slot))`, IPv4 only.
pub fn compute_cookie(
    k_cookie: &[u8; 32],
    src_ip: std::net::Ipv4Addr,
    src_port: u16,
    time_slot: u32,
) -> [u8; 16] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut h = match Blake2bVar::new(16) {
        Ok(h) => h,
        // 16 is always a valid BLAKE2b output size; an all-zero cookie can
        // never verify (zero means "no cookie"), so this fails closed.
        Err(_) => return [0u8; 16],
    };
    h.update(k_cookie);
    h.update(&src_ip.octets());
    h.update(&src_port.to_be_bytes());
    h.update(&time_slot.to_be_bytes());
    let mut out = [0u8; 16];
    if h.finalize_variable(&mut out).is_err() {
        return [0u8; 16];
    }
    out
}

/// Time slot for a unix time.
pub fn time_slot(now_unix: u64) -> u32 {
    (now_unix / TIME_SLOT_SECS) as u32
}

/// Relay-side cookie keys: one CSPRNG key per time slot, current and
/// previous retained.
pub struct RetryCookieKeys {
    current: (u32, Zeroizing<[u8; 32]>),
    previous: Option<(u32, Zeroizing<[u8; 32]>)>,
}

impl RetryCookieKeys {
    pub fn new(now_unix: u64) -> Self {
        Self {
            current: (time_slot(now_unix), fresh_key()),
            previous: None,
        }
    }

    /// Advance to `now_unix`'s slot. On a jump of more than one slot both
    /// keys are replaced (a key older than the previous slot is never kept).
    pub fn rotate(&mut self, now_unix: u64) {
        let slot = time_slot(now_unix);
        if slot == self.current.0 {
            return;
        }
        if slot == self.current.0.wrapping_add(1) {
            let old = std::mem::replace(&mut self.current, (slot, fresh_key()));
            self.previous = Some(old);
        } else {
            self.current = (slot, fresh_key());
            self.previous = None;
        }
    }

    /// Cookie to put in a RETRY sent to `src`. `None` for IPv6 sources.
    pub fn issue(&mut self, src: SocketAddr, now_unix: u64) -> Option<[u8; 16]> {
        self.rotate(now_unix);
        let IpAddr::V4(ip) = src.ip() else {
            return None;
        };
        Some(compute_cookie(
            &self.current.1,
            ip,
            src.port(),
            self.current.0,
        ))
    }

    /// Constant-time check of an echoed cookie against the current and the
    /// immediately preceding slot. Always `false` for IPv6 or an all-zero
    /// cookie.
    pub fn verify(&mut self, src: SocketAddr, cookie: &[u8; 16], now_unix: u64) -> bool {
        self.rotate(now_unix);
        let IpAddr::V4(ip) = src.ip() else {
            return false;
        };
        if bool::from(cookie.ct_eq(&[0u8; 16])) {
            return false;
        }
        let cur = compute_cookie(&self.current.1, ip, src.port(), self.current.0);
        let mut ok = cur.ct_eq(cookie);
        if let Some((slot, key)) = &self.previous {
            let prev = compute_cookie(key, ip, src.port(), *slot);
            ok |= prev.ct_eq(cookie);
        }
        bool::from(ok)
    }
}

fn fresh_key() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, k.as_mut());
    k
}

/// Relay load gate: a token bucket over first-attempt CREATEs. While
/// tokens remain, CREATEs are processed immediately; once exhausted the
/// relay answers with RETRY (§8: "the decision to issue a RETRY ... is a
/// load-management choice left to the implementation").
pub struct CreateLoadGate {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    last: std::time::Instant,
}

impl CreateLoadGate {
    /// Default: 200 CREATE/s sustained, burst 400.
    pub const DEFAULT_RATE_PER_SEC: f64 = 200.0;
    pub const DEFAULT_BURST: f64 = 400.0;

    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            rate_per_sec,
            burst,
            tokens: burst,
            last: std::time::Instant::now(),
        }
    }

    /// `true` if this first-attempt CREATE may be processed now; `false`
    /// means answer with RETRY instead.
    pub fn admit(&mut self, now: std::time::Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl Default for CreateLoadGate {
    fn default() -> Self {
        Self::new(Self::DEFAULT_RATE_PER_SEC, Self::DEFAULT_BURST)
    }
}

/// The RETRY WireCell for `cid`: `packet_type = 0x08`, payload per §8
/// (`msg_type 0x08 ‖ cookie ‖ zero padding`). Sent before any key exists,
/// so `header_mac` is all-zero (like the unauthenticated link KEEPALIVE,
/// ADR 0006); a forged RETRY can only make a client retry once.
pub fn build_retry_cell(cid: [u8; 8], cookie: [u8; 16]) -> crate::wire_cell::WireCell {
    use crate::handshake_codec::{serialize, HandshakeMessage, RetryPayload};
    use crate::wire_cell::{
        RoutingHeader, TransportHeader, WireCell, WirePacketType, PROTOCOL_VERSION,
    };
    WireCell {
        transport: TransportHeader {
            version: PROTOCOL_VERSION,
            packet_type: WirePacketType::Retry,
            flags: 0,
            reserved: 0,
            header_mac: [0u8; 8],
        },
        routing: RoutingHeader {
            cid,
            sequence: 0,
            epoch: 0,
            reserved: [0u8; 6],
        },
        payload: serialize(&HandshakeMessage::Retry(RetryPayload { cookie })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn vec_hex(v: &serde_json::Value, k: &str) -> Vec<u8> {
        hex::decode(v[k].as_str().unwrap()).unwrap()
    }

    #[test]
    fn matches_spec_vectors_cookie_json() {
        let raw = include_str!("../../spec/vectors/cookie.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let k: [u8; 32] = vec_hex(&v, "K_cookie").try_into().unwrap();
        let ip: Ipv4Addr = v["src_ip"].as_str().unwrap().parse().unwrap();
        let port = v["src_port"].as_u64().unwrap() as u16;
        let slot = v["time_slot"].as_u64().unwrap() as u32;
        let c1 = compute_cookie(&k, ip, port, slot);
        assert_eq!(hex::encode(c1), v["cookie_1"]["cookie"].as_str().unwrap());
        let s2 = v["cookie_2"]["time_slot"].as_u64().unwrap() as u32;
        assert_eq!(
            hex::encode(compute_cookie(&k, ip, port, s2)),
            v["cookie_2"]["cookie"].as_str().unwrap()
        );
        let p3 = v["cookie_3"]["src_port"].as_u64().unwrap() as u16;
        assert_eq!(
            hex::encode(compute_cookie(&k, ip, p3, slot)),
            v["cookie_3"]["cookie"].as_str().unwrap()
        );
    }

    fn src(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 7], port))
    }

    #[test]
    fn issued_cookie_verifies_in_current_and_next_slot_only() {
        let t0 = 1_800_000_000u64;
        let mut keys = RetryCookieKeys::new(t0);
        let c = keys.issue(src(5000), t0).unwrap();
        assert!(keys.verify(src(5000), &c, t0));
        assert!(
            keys.verify(src(5000), &c, t0 + TIME_SLOT_SECS),
            "previous slot accepted"
        );
        assert!(
            !keys.verify(src(5000), &c, t0 + 2 * TIME_SLOT_SECS),
            "two slots old is rejected"
        );
    }

    #[test]
    fn cookie_is_bound_to_source_address_and_port() {
        let t0 = 1_800_000_000u64;
        let mut keys = RetryCookieKeys::new(t0);
        let c = keys.issue(src(5000), t0).unwrap();
        assert!(!keys.verify(src(5001), &c, t0));
        assert!(!keys.verify(SocketAddr::from(([203, 0, 113, 8], 5000)), &c, t0));
    }

    #[test]
    fn zero_or_ipv6_cookies_never_verify_and_ipv6_gets_no_retry() {
        let t0 = 1_800_000_000u64;
        let mut keys = RetryCookieKeys::new(t0);
        assert!(!keys.verify(src(1), &[0u8; 16], t0));
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert!(keys.issue(v6, t0).is_none());
        assert!(!keys.verify(v6, &[1u8; 16], t0));
    }

    #[test]
    fn keys_differ_per_relay_instance() {
        let t0 = 1_800_000_000u64;
        let mut a = RetryCookieKeys::new(t0);
        let mut b = RetryCookieKeys::new(t0);
        let c = a.issue(src(1), t0).unwrap();
        assert!(!b.verify(src(1), &c, t0), "K_cookie is relay-local");
    }

    #[test]
    fn load_gate_admits_burst_then_requires_retry_then_refills() {
        let start = std::time::Instant::now();
        let mut g = CreateLoadGate::new(10.0, 3.0);
        assert!(g.admit(start));
        assert!(g.admit(start));
        assert!(g.admit(start));
        assert!(!g.admit(start), "bucket exhausted -> RETRY");
        assert!(
            g.admit(start + std::time::Duration::from_millis(150)),
            "refilled"
        );
    }

    #[test]
    fn retry_cell_round_trips_through_the_codec() {
        let cell = build_retry_cell([7u8; 8], [9u8; 16]);
        let bytes = cell.serialize();
        let parsed = crate::wire_cell::WireCell::parse(&bytes).unwrap();
        assert_eq!(
            parsed.transport.packet_type,
            crate::wire_cell::WirePacketType::Retry
        );
        assert_eq!(parsed.routing.cid, [7u8; 8]);
        match crate::handshake_codec::parse(&parsed.payload) {
            Ok(crate::handshake_codec::HandshakeMessage::Retry(p)) => {
                assert_eq!(p.cookie, [9u8; 16])
            }
            other => panic!("expected RETRY payload, got {other:?}"),
        }
    }
}
