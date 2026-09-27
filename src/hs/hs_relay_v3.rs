//! V3-native hidden-service relay logic (ADR 0039 §3-5): the state a relay
//! keeps when it is a terminal hop acting as an introduction point or a
//! rendezvous point, and the rendezvous splice.
//!
//! Pure logic + bounded state, no I/O and no async: the terminal-hop branch
//! in `node_loop` peels the forward layer, recovers the exit-layer
//! `(flags, body)`, and hands it here; this returns the backward cells to
//! send (each naming the circuit CID to send it on). `node_loop` resolves
//! each target session's upstream header key, builds the cell with
//! [`build_backward`], and sends it. Kept sync/pure so the whole
//! introduce/rendezvous/splice flow is unit-testable with real onion crypto.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::hs_control::{IntroControl, RendezvousControl};
use crate::onion_fwd::{FLAG_INTRO, FLAG_RENDEZVOUS};

/// Services one intro point will register at once (bounded — CLAUDE.md).
pub const MAX_SERVICES: usize = 4096;
/// Cookies one rendezvous point will hold at once.
pub const MAX_COOKIES: usize = 8192;
/// A deposited cookie is forgotten if no `RV_JOIN` matches it in time.
pub const COOKIE_TTL: Duration = Duration::from_secs(120);
/// INTRODUCE cells one registered service circuit accepts per minute
/// (architecture §13.5; frozen).
pub const INTRODUCE_RATE_PER_MIN: u32 = 5;

/// One backward cell the relay must send, on the circuit named by `cid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackwardSend {
    pub cid: [u8; 8],
    pub flags: u16,
    pub body: Vec<u8>,
}

struct ServiceReg {
    cid: [u8; 8],
    #[allow(dead_code)] // held for the optional per-service credential check (§13.5)
    intro_auth_pubkey: [u8; 32],
    /// Rolling INTRODUCE timestamps for the per-circuit rate limit.
    recent_introduce: std::collections::VecDeque<Instant>,
}

struct CookieEntry {
    client_cid: [u8; 8],
    deposited: Instant,
}

/// A relay's hidden-service terminal-hop state.
#[derive(Default)]
pub struct HsRelayState {
    services: HashMap<[u8; 32], ServiceReg>,
    cookies: HashMap<[u8; 32], CookieEntry>,
    /// Spliced pairs, stored both ways: `cid → peer cid`.
    splice: HashMap<[u8; 8], [u8; 8]>,
}

impl HsRelayState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Is `cid` half of a spliced rendezvous pair?
    pub fn spliced_peer(&self, cid: &[u8; 8]) -> Option<[u8; 8]> {
        self.splice.get(cid).copied()
    }

    /// A spliced circuit's application cell (no HS/cover/loop flag): the
    /// recovered exit inner `body` (still e2e ciphertext) is re-emitted as a
    /// backward cell on the peer circuit. `None` if `cid` is not spliced.
    pub fn splice_forward(&self, cid: &[u8; 8], body: &[u8]) -> Option<BackwardSend> {
        let peer = self.splice.get(cid)?;
        Some(BackwardSend {
            cid: *peer,
            flags: 0,
            body: body.to_vec(),
        })
    }

    /// Handle an `FLAG_INTRO` control body arriving on circuit `cid` (the
    /// terminal hop is this introduction point). Returns backward cells.
    pub fn on_intro(&mut self, cid: [u8; 8], body: &[u8], now: Instant) -> Vec<BackwardSend> {
        let Some(msg) = IntroControl::decode(body) else {
            return Vec::new();
        };
        match msg {
            IntroControl::Register {
                service_pubkey,
                intro_auth_pubkey,
            } => {
                if !self.services.contains_key(&service_pubkey)
                    && self.services.len() >= MAX_SERVICES
                {
                    return Vec::new();
                }
                self.services.insert(
                    service_pubkey,
                    ServiceReg {
                        cid,
                        intro_auth_pubkey,
                        recent_introduce: std::collections::VecDeque::new(),
                    },
                );
                vec![BackwardSend {
                    cid,
                    flags: FLAG_INTRO,
                    body: IntroControl::RegisterAck { service_pubkey }.encode(),
                }]
            }
            IntroControl::Introduce {
                service_pubkey,
                payload,
            } => {
                let Some(reg) = self.services.get_mut(&service_pubkey) else {
                    return Vec::new(); // no such service — silent discard (§0)
                };
                // Per-circuit rate limit (§13.5).
                let window = Duration::from_secs(60);
                while reg
                    .recent_introduce
                    .front()
                    .is_some_and(|t| now.saturating_duration_since(*t) >= window)
                {
                    reg.recent_introduce.pop_front();
                }
                if reg.recent_introduce.len() as u32 >= INTRODUCE_RATE_PER_MIN {
                    return Vec::new(); // over the limit — silent discard
                }
                reg.recent_introduce.push_back(now);
                let service_cid = reg.cid;
                vec![BackwardSend {
                    cid: service_cid,
                    flags: FLAG_INTRO,
                    body: IntroControl::Introduce {
                        service_pubkey,
                        payload,
                    }
                    .encode(),
                }]
            }
            // A relay never receives its own ack.
            IntroControl::RegisterAck { .. } => Vec::new(),
        }
    }

    /// Handle an `FLAG_RENDEZVOUS` control body arriving on circuit `cid`
    /// (the terminal hop is this rendezvous point). Returns backward cells.
    pub fn on_rendezvous(&mut self, cid: [u8; 8], body: &[u8], now: Instant) -> Vec<BackwardSend> {
        let Some(msg) = RendezvousControl::decode(body) else {
            return Vec::new();
        };
        match msg {
            RendezvousControl::Establish { cookie } => {
                self.expire_cookies(now);
                if !self.cookies.contains_key(&cookie) && self.cookies.len() >= MAX_COOKIES {
                    return Vec::new();
                }
                self.cookies.insert(
                    cookie,
                    CookieEntry {
                        client_cid: cid,
                        deposited: now,
                    },
                );
                vec![BackwardSend {
                    cid,
                    flags: FLAG_RENDEZVOUS,
                    body: RendezvousControl::Established { cookie }.encode(),
                }]
            }
            RendezvousControl::Join {
                cookie,
                service_eph_pk,
                auth_tag,
            } => {
                self.expire_cookies(now);
                let Some(entry) = self.cookies.remove(&cookie) else {
                    return Vec::new(); // no match / already used — silent discard
                };
                let client_cid = entry.client_cid;
                let service_cid = cid;
                // Splice both directions.
                self.splice.insert(client_cid, service_cid);
                self.splice.insert(service_cid, client_cid);
                vec![
                    BackwardSend {
                        cid: client_cid,
                        flags: FLAG_RENDEZVOUS,
                        body: RendezvousControl::Deliver {
                            service_eph_pk,
                            auth_tag,
                        }
                        .encode(),
                    },
                    BackwardSend {
                        cid: service_cid,
                        flags: FLAG_RENDEZVOUS,
                        body: RendezvousControl::Joined { cookie }.encode(),
                    },
                ]
            }
            // Relays never receive these (client/service inbound only).
            RendezvousControl::Established { .. }
            | RendezvousControl::Joined { .. }
            | RendezvousControl::Deliver { .. } => Vec::new(),
        }
    }

    /// Drop a circuit's HS state on teardown (DESTROY / eviction): forget any
    /// registration it hosted, any cookie it deposited, and unsplice its
    /// peer. Returns the peer cid if it was spliced, so the caller can
    /// DESTROY that half too (ADR 0039 §5).
    pub fn on_teardown(&mut self, cid: &[u8; 8]) -> Option<[u8; 8]> {
        self.services.retain(|_, r| &r.cid != cid);
        self.cookies.retain(|_, e| &e.client_cid != cid);
        let peer = self.splice.remove(cid);
        if let Some(p) = peer {
            self.splice.remove(&p);
        }
        peer
    }

    fn expire_cookies(&mut self, now: Instant) {
        self.cookies
            .retain(|_, e| now.saturating_duration_since(e.deposited) < COOKIE_TTL);
    }

    #[cfg(test)]
    fn counts(&self) -> (usize, usize, usize) {
        (self.services.len(), self.cookies.len(), self.splice.len())
    }
}

/// Build one backward control/application cell for `send`, on the target
/// circuit whose current session `keys`, `hop_index` and upstream-facing
/// `cid` are given. `hdr_key` is that circuit's upstream-peer link key (the
/// guard's session `hdr` for the real client); `seq` is drawn from that
/// session's own backward counter. Mirrors the exit's return path (ADR 0038
/// §5). Kept to primitives so this module compiles in both the lib and the
/// bin (the `circuit` module is bin-only).
pub fn build_backward(
    keys: &crate::handshake_engine::V3SessionKeys,
    hdr_key: &[u8; 32],
    hop_index: u8,
    cid: [u8; 8],
    seq: u64,
    send: &BackwardSend,
) -> Option<crate::wire_cell::WireCell> {
    crate::onion_bwd::build_exit_return_cell_segment(
        keys, hdr_key, hop_index, cid, keys.epoch, seq, &send.body, send.flags, 0,
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(n: u8) -> [u8; 8] {
        [n; 8]
    }

    #[test]
    fn register_records_service_and_acks_on_same_circuit() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        let body = IntroControl::Register {
            service_pubkey: [0xAA; 32],
            intro_auth_pubkey: [0xBB; 32],
        }
        .encode();
        let acts = hs.on_intro(cid(1), &body, t);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0].cid, cid(1));
        assert_eq!(acts[0].flags, FLAG_INTRO);
        assert_eq!(
            IntroControl::decode(&acts[0].body),
            Some(IntroControl::RegisterAck {
                service_pubkey: [0xAA; 32]
            })
        );
        assert_eq!(hs.counts().0, 1);
    }

    #[test]
    fn introduce_is_forwarded_to_the_registered_service_circuit() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        hs.on_intro(
            cid(9), // service circuit
            &IntroControl::Register {
                service_pubkey: [0xAA; 32],
                intro_auth_pubkey: [0xBB; 32],
            }
            .encode(),
            t,
        );
        let intro = IntroControl::Introduce {
            service_pubkey: [0xAA; 32],
            payload: vec![7u8; 200],
        };
        let acts = hs.on_intro(cid(1) /* client circuit */, &intro.encode(), t);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0].cid, cid(9), "forwarded to the service's circuit");
        assert_eq!(acts[0].flags, FLAG_INTRO);
        assert_eq!(IntroControl::decode(&acts[0].body), Some(intro));
    }

    #[test]
    fn introduce_to_unknown_service_is_silently_dropped() {
        let mut hs = HsRelayState::new();
        let acts = hs.on_intro(
            cid(1),
            &IntroControl::Introduce {
                service_pubkey: [0xCC; 32],
                payload: vec![1, 2, 3],
            }
            .encode(),
            Instant::now(),
        );
        assert!(acts.is_empty());
    }

    #[test]
    fn introduce_rate_limit_is_per_service_and_recovers() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        hs.on_intro(
            cid(9),
            &IntroControl::Register {
                service_pubkey: [0xAA; 32],
                intro_auth_pubkey: [0xBB; 32],
            }
            .encode(),
            t,
        );
        let intro = IntroControl::Introduce {
            service_pubkey: [0xAA; 32],
            payload: vec![0u8; 10],
        }
        .encode();
        for _ in 0..INTRODUCE_RATE_PER_MIN {
            assert_eq!(hs.on_intro(cid(1), &intro, t).len(), 1);
        }
        assert!(
            hs.on_intro(cid(1), &intro, t).is_empty(),
            "6th within a minute is dropped"
        );
        // A minute later the window has slid.
        let later = t + Duration::from_secs(61);
        assert_eq!(hs.on_intro(cid(1), &intro, later).len(), 1);
    }

    #[test]
    fn establish_then_join_splices_and_notifies_both_sides() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        let cookie = [0x5A; 32];
        let est = hs.on_rendezvous(cid(1), &RendezvousControl::Establish { cookie }.encode(), t);
        assert_eq!(est.len(), 1);
        assert_eq!(est[0].cid, cid(1));
        assert_eq!(
            RendezvousControl::decode(&est[0].body),
            Some(RendezvousControl::Established { cookie })
        );

        let join = RendezvousControl::Join {
            cookie,
            service_eph_pk: [0xB1; 32],
            auth_tag: [0xB2; 32],
        }
        .encode();
        let acts = hs.on_rendezvous(cid(2) /* service circuit */, &join, t);
        assert_eq!(acts.len(), 2);
        // Deliver → client, Joined → service.
        let deliver = acts.iter().find(|a| a.cid == cid(1)).unwrap();
        assert_eq!(
            RendezvousControl::decode(&deliver.body),
            Some(RendezvousControl::Deliver {
                service_eph_pk: [0xB1; 32],
                auth_tag: [0xB2; 32]
            })
        );
        let joined = acts.iter().find(|a| a.cid == cid(2)).unwrap();
        assert_eq!(
            RendezvousControl::decode(&joined.body),
            Some(RendezvousControl::Joined { cookie })
        );
        // Spliced both ways; cookie consumed.
        assert_eq!(hs.spliced_peer(&cid(1)), Some(cid(2)));
        assert_eq!(hs.spliced_peer(&cid(2)), Some(cid(1)));
        assert_eq!(hs.counts().1, 0, "cookie consumed");

        // A replayed join for the same cookie does nothing.
        assert!(hs.on_rendezvous(cid(3), &join, t).is_empty());
    }

    #[test]
    fn splice_forward_crosses_to_the_peer_circuit() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        let cookie = [1; 32];
        hs.on_rendezvous(cid(1), &RendezvousControl::Establish { cookie }.encode(), t);
        hs.on_rendezvous(
            cid(2),
            &RendezvousControl::Join {
                cookie,
                service_eph_pk: [2; 32],
                auth_tag: [3; 32],
            }
            .encode(),
            t,
        );
        let e2e = vec![0xE2u8; 300];
        let fwd = hs.splice_forward(&cid(1), &e2e).unwrap();
        assert_eq!(fwd.cid, cid(2), "client→service");
        assert_eq!(fwd.flags, 0);
        assert_eq!(fwd.body, e2e, "ciphertext crossed unchanged, never opened");
        assert_eq!(
            hs.splice_forward(&cid(2), &e2e).unwrap().cid,
            cid(1),
            "service→client"
        );
        assert!(hs.splice_forward(&cid(9), &e2e).is_none(), "unspliced");
    }

    #[test]
    fn teardown_forgets_state_and_reports_the_spliced_peer() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        hs.on_intro(
            cid(9),
            &IntroControl::Register {
                service_pubkey: [0xAA; 32],
                intro_auth_pubkey: [0xBB; 32],
            }
            .encode(),
            t,
        );
        let cookie = [1; 32];
        hs.on_rendezvous(cid(1), &RendezvousControl::Establish { cookie }.encode(), t);
        hs.on_rendezvous(
            cid(2),
            &RendezvousControl::Join {
                cookie,
                service_eph_pk: [2; 32],
                auth_tag: [3; 32],
            }
            .encode(),
            t,
        );
        assert_eq!(
            hs.on_teardown(&cid(1)),
            Some(cid(2)),
            "reports peer to destroy"
        );
        assert!(hs.spliced_peer(&cid(2)).is_none(), "peer unspliced too");
        assert_eq!(hs.on_teardown(&cid(9)), None);
        assert_eq!(hs.counts(), (0, 0, 0));
    }

    // ── Real onion crypto: the splice round-trips and the RP never sees
    //    the plaintext (ADR 0039 §5). One hop each side (RP is the exit of
    //    both circuits), real forward peel + real backward open.

    use crate::handshake_engine::V3SessionKeys;

    fn keys(seed: u8) -> V3SessionKeys {
        V3SessionKeys::derive(&[seed; 64], &[seed ^ 0x55; 32], 0, 0)
    }

    fn e2e_seal(key: &[u8; 32], nonce: &[u8; 24], pt: &[u8]) -> Vec<u8> {
        use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
        XChaCha20Poly1305::new(Key::from_slice(key))
            .encrypt(XNonce::from_slice(nonce), pt)
            .unwrap()
    }

    fn e2e_open(key: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Option<Vec<u8>> {
        use chacha20poly1305::{aead::Aead, Key, KeyInit, XChaCha20Poly1305, XNonce};
        XChaCha20Poly1305::new(Key::from_slice(key))
            .decrypt(XNonce::from_slice(nonce), ct)
            .ok()
    }

    #[test]
    fn spliced_app_data_round_trips_and_rp_never_sees_plaintext() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        let client_cid = cid(1);
        let service_cid = cid(2);
        // RP's per-circuit sessions (== each side's exit-layer keys).
        let k_client = keys(0x11);
        let k_service = keys(0x22);
        let cookie = [7u8; 32];
        hs.on_rendezvous(
            client_cid,
            &RendezvousControl::Establish { cookie }.encode(),
            t,
        );
        hs.on_rendezvous(
            service_cid,
            &RendezvousControl::Join {
                cookie,
                service_eph_pk: [9; 32],
                auth_tag: [8; 32],
            }
            .encode(),
            t,
        );

        // Client → service: seal app data e2e, onion-wrap for its circuit.
        let e2e_key = [0x42u8; 32];
        let nonce = [0x24u8; 24];
        let app = b"GET / HTTP/1.1\r\nHost: secret.zero\r\n\r\n".to_vec();
        let sealed = e2e_seal(&e2e_key, &nonce, &app);
        // Carry nonce ‖ ciphertext as the inner (the real e2e framing is P4-4;
        // here we only prove the relay splice + onion path).
        let mut inner = nonce.to_vec();
        inner.extend_from_slice(&sealed);
        let fwd = crate::onion_fwd::build_client_forward_cell(
            std::slice::from_ref(&k_client),
            client_cid,
            0,
            1,
            &inner,
        )
        .unwrap();

        // RP: peel its forward layer, recover the exit inner.
        let mut cell = fwd;
        crate::onion_fwd::peel_forward_layer(&k_client, 0, &mut cell).unwrap();
        let (hdr, body) = crate::onion_fwd::recover_exit_payload(&k_client, 0, &cell).unwrap();
        assert_eq!(hdr.flags, 0, "application data carries no HS flag");
        assert_ne!(
            body, app,
            "RP sees only e2e ciphertext, never the plaintext"
        );

        // Splice: re-emit on the service circuit as a backward cell.
        let send = hs.splice_forward(&client_cid, &body).unwrap();
        assert_eq!(send.cid, service_cid);
        let back = build_backward(&k_service, &k_service.hdr, 0, service_cid, 1, &send).unwrap();

        // Service (client of its circuit) opens the backward cell.
        let (bhdr, recovered) = crate::onion_bwd::client_peel_and_open_return_cell(
            std::slice::from_ref(&k_service),
            &back,
        )
        .unwrap();
        assert_eq!(bhdr.flags, 0);
        // Split nonce ‖ ct back out and open e2e.
        let (rn, rct) = recovered.split_at(24);
        let opened = e2e_open(&e2e_key, rn.try_into().unwrap(), rct).unwrap();
        assert_eq!(
            opened, app,
            "service recovers the exact plaintext end to end"
        );
    }

    #[test]
    fn cookies_expire() {
        let mut hs = HsRelayState::new();
        let t = Instant::now();
        hs.on_rendezvous(
            cid(1),
            &RendezvousControl::Establish { cookie: [1; 32] }.encode(),
            t,
        );
        // A later establish sweeps the expired one.
        hs.on_rendezvous(
            cid(2),
            &RendezvousControl::Establish { cookie: [2; 32] }.encode(),
            t + COOKIE_TTL,
        );
        assert_eq!(hs.counts().1, 1, "the expired cookie was swept");
    }
}
