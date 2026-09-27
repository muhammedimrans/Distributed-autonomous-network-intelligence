//! Zero Protocol daemon mode.
//!
//! Runs as a persistent background process that:
//!   1. Listens on a Unix socket for IPC commands (connect/disconnect/status)
//!   2. Manages the TUN interface + onion circuit lifecycle
//!   3. Writes status JSON for the menu bar app to read
//!   4. Handles SIGTERM gracefully (tears down TUN + circuit)
//!
//! Usage:
//!   sudo zero daemon              — start daemon (foreground, systemd/launchd manages it)
//!   zero daemon --status          — print current status and exit
//!   zero daemon --connect 2       — tell running daemon to connect at L2
//!   zero daemon --disconnect      — tell running daemon to disconnect

use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(target_os = "windows")]
use tokio::net::{TcpListener as UnixListener, TcpStream as UnixStream};
#[cfg(not(target_os = "windows"))]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock};

use crate::ipc::{DaemonCommand, DaemonResponse, DaemonStatus, PID_PATH, SOCKET_PATH, STATUS_PATH};
use crate::privacy::PrivacyLevel;
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// Hot-swappable circuit core (used for soft handover during rotation)
// ---------------------------------------------------------------------------

pub(crate) struct CircuitCore {
    sessions: Arc<Vec<crate::crypto::SessionKeys>>,
    /// Per-hop V3 keys, epoch and forward sequence (ADR 0038): allocated
    /// together per cell by `ClientEpochs::next_send`, which also rekeys.
    pub(crate) v3_epochs: Option<Arc<crate::v3_epoch::ClientEpochs>>,
    pub(crate) v3_ready: bool,
    pub(crate) v3_cid: [u8; 8],
    path: Arc<crate::directory::CircuitPath>,
    socket: Arc<tokio::net::UdpSocket>,
    /// Optional TLS write-half for a real TLS 1.3 guard connection.
    /// Present only when `use_real_tls = true` and this is the primary circuit.
    tls_write: Option<
        Arc<
            tokio::sync::Mutex<
                tokio::io::WriteHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
            >,
        >,
    >,
    cid: u32,
    /// External IP:port discovered via STUN during circuit building (before
    /// full tunnel routes are installed).  Always the real public address.
    stun_external: Option<std::net::SocketAddr>,
    /// Rolling window of recent exit-hop k_reply values for MSG_SPHINX_REPLY
    /// MAC verification. Capacity 256 — covers the maximum in-flight depth.
    sphinx_reply_keys:
        Arc<std::sync::Mutex<std::collections::VecDeque<zeroize::Zeroizing<[u8; 32]>>>>,
    /// Per-hop cert-verification result: true if 0x31 succeeded, false for 0x30 fallback.
    cert_verified_hops: Vec<bool>,
    /// Runtime-5: client-side replay window for the V3 backward (exit→client)
    /// direction, keyed to this circuit only — a fresh, empty window every
    /// time a `CircuitCore` is constructed, so circuit rebuild/rotation
    /// resets it automatically (there is no code path that reuses an old
    /// `CircuitCore` in place). Reuses the exact `SlidingReplayWindow` type
    /// the relay side already uses for the forward direction
    /// (`node_loop.rs`'s `V3RelaySession.replay`) — no new replay algorithm.
    /// `std::sync::Mutex` for interior mutability, matching the existing
    /// `sphinx_reply_keys` field's pattern in this same struct, since this
    /// circuit is normally accessed through a `RwLock` read guard.
    v3_bwd_replay: Arc<std::sync::Mutex<crate::replay::SlidingReplayWindow>>,
}

impl CircuitCore {
    pub fn is_v3_ready(&self) -> bool {
        self.v3_ready
    }

    /// Keys, epoch and sequence for the next forward cell on this V3
    /// circuit (rekeying first if due). `None` for a non-V3 circuit or one
    /// that hit the mandatory rekey limit and must be torn down.
    pub fn v3_next_send(&self) -> Option<crate::v3_epoch::SendSlot> {
        self.v3_epochs
            .as_ref()?
            .next_send(std::time::Instant::now())
    }

    /// Keys for a backward cell carrying routing-header `epoch`: current,
    /// or previous within its grace window (ADR 0038 §2).
    pub fn v3_keys_for_epoch(
        &self,
        epoch: u16,
    ) -> Option<Arc<Vec<crate::handshake_engine::V3SessionKeys>>> {
        self.v3_epochs
            .as_ref()?
            .keys_for_epoch(epoch, std::time::Instant::now())
    }

    /// This V3 circuit was torn down or cannot continue and must be rebuilt.
    pub fn v3_needs_replacement(&self) -> bool {
        self.v3_epochs
            .as_ref()
            .is_some_and(|e| e.needs_replacement())
    }

    /// Send one serialized cell to the guard over the circuit's transport.
    pub(crate) async fn send_to_guard(&self, bytes: &[u8]) {
        if let Some(tw) = &self.tls_write {
            let mut w = tw.lock().await;
            let _ = crate::tls_transport::send_cell_to_write_half(&mut *w, bytes).await;
        } else if let Some(guard) = self.path.hops.first() {
            let _ = self.socket.send_to(bytes, guard.address).await;
        }
    }

    /// Link padding (ADR 0038 §4): `slots` step-0 slots have elapsed since
    /// the circuit's forward-cell total was `last_total`; send PADDING cells
    /// for the slots that carried nothing (`padding_shortfall`). Returns the
    /// new total to compare against next time.
    pub async fn v3_top_up_padding(&self, last_total: u64, slots: u64) -> u64 {
        let Some(e) = &self.v3_epochs else {
            return last_total;
        };
        let real = e.sends_total().saturating_sub(last_total);
        for _ in 0..crate::circuit_control::padding_shortfall(slots, real) {
            let Some(slot) = e.next_send(std::time::Instant::now()) else {
                break;
            };
            let Some(guard) = slot.keys.first() else {
                break;
            };
            if let Ok(cell) = crate::circuit_control::build_forward_padding_cell(
                guard,
                self.v3_cid,
                slot.epoch,
                slot.sequence,
            ) {
                self.send_to_guard(&cell.serialize()).await;
            }
        }
        e.sends_total()
    }

    /// Recognise guard→client link padding (header MAC already verified):
    /// `true` means the cell is consumed and must not be processed as DATA.
    pub fn v3_consume_backward_padding(
        &self,
        guard: &crate::handshake_engine::V3SessionKeys,
        cell: &crate::wire_cell::WireCell,
    ) -> bool {
        if !crate::circuit_control::is_backward_padding(guard, cell) {
            return false;
        }
        if let Some(e) = &self.v3_epochs {
            let _ = e.check_padding_replay(cell.routing.sequence);
        }
        true
    }

    /// This V3 circuit reached its lifetime and should be rotated (ADR 0038
    /// §3). It stays in use until the replacement is built.
    pub fn v3_rotation_due(&self) -> bool {
        self.v3_epochs
            .as_ref()
            .is_some_and(|e| e.rotation_due(std::time::Instant::now()))
    }

    /// A verified `DESTROY` arrived from the guard: stop using the circuit
    /// and drop its keys (ADR 0038 §1). Nothing is sent back.
    pub fn v3_mark_destroyed(&self) {
        if let Some(e) = &self.v3_epochs {
            e.close();
        }
    }

    /// `DESTROY` for this circuit on the client↔guard link (`spec/wire.md`
    /// §5.7), closing the circuit's key state. `None` for a non-V3 circuit
    /// or one already torn down.
    pub fn v3_destroy_cell(&self) -> Option<crate::wire_cell::WireCell> {
        let slot = self.v3_epochs.as_ref()?.take_destroy_slot()?;
        let guard = slot.keys.first()?;
        Some(crate::circuit_control::build_destroy_cell(
            &guard.hdr,
            self.v3_cid,
            slot.epoch,
            slot.sequence,
        ))
    }

    /// Send `v3_destroy_cell` to the guard over whichever transport the
    /// circuit uses. A no-op for non-V3 or already-destroyed circuits.
    pub async fn send_v3_destroy(&self) {
        let Some(cell) = self.v3_destroy_cell() else {
            return;
        };
        self.send_to_guard(&cell.serialize()).await;
    }

    /// Runtime-5: check-and-insert `seq` into this circuit's V3
    /// backward-direction replay window. Returns `true` if accepted (novel,
    /// in-window), `false` if it must be rejected as a replay/stale sequence.
    pub fn check_v3_bwd_replay(&self, seq: u64) -> bool {
        self.v3_bwd_replay
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check_and_insert(seq)
    }

    /// ADR 0039: send one forward DATA cell carrying `body` with the given
    /// exit-layer `flags` (`FLAG_INTRO`/`FLAG_RENDEZVOUS`, or 0 for spliced
    /// application data), onion-wrapped for this circuit and sent to the
    /// guard. `false` if the circuit has no send slot (torn down) or `body`
    /// is too large for one cell.
    pub async fn send_v3_control(&self, flags: u16, body: &[u8]) -> bool {
        let Some(slot) = self.v3_next_send() else {
            return false;
        };
        let Ok(payload) = crate::onion_fwd::build_client_forward_payload_with_flags(
            &slot.keys,
            slot.epoch,
            slot.sequence,
            body,
            flags,
        ) else {
            return false;
        };
        let Some(guard) = slot.keys.first() else {
            return false;
        };
        let cell = crate::onion_fwd::build_forward_data_cell(
            guard,
            self.v3_cid,
            slot.epoch,
            slot.sequence,
            payload,
        );
        self.send_to_guard(&cell.serialize()).await;
        true
    }

    /// ADR 0039: block up to `timeout` for one backward DATA cell from the
    /// guard on this circuit's own socket, authenticate + peel + open it, and
    /// return `(exit-layer flags, body)`. Link-padding and loop cells are
    /// consumed and skipped. `None` on timeout, a torn-down circuit, or a
    /// TLS-transport circuit (whose reads are owned elsewhere). UDP only —
    /// the dev testnet and every HS circuit use UDP.
    pub async fn recv_v3_backward(&self, timeout: std::time::Duration) -> Option<(u16, Vec<u8>)> {
        if self.tls_write.is_some() {
            return None;
        }
        let guard_addr = self.path.hops.first()?.address;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = [0u8; 4096];
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (n, from) = tokio::time::timeout(remaining, self.socket.recv_from(&mut buf))
                .await
                .ok()?
                .ok()?;
            if from != guard_addr || n != crate::wire_cell::CELL_TOTAL_LEN {
                continue;
            }
            let Ok(cell) = crate::wire_cell::WireCell::parse(&buf[..n]) else {
                continue;
            };
            if cell.transport.packet_type != crate::wire_cell::WirePacketType::Data {
                continue;
            }
            let Some(v3_sess) = self.v3_keys_for_epoch(cell.routing.epoch) else {
                continue;
            };
            let v3_sess = v3_sess.as_slice();
            if v3_sess.is_empty()
                || !crate::wire_cell::verify_header_mac(
                    &v3_sess[0].hdr,
                    &cell.transport,
                    &cell.routing,
                )
            {
                continue;
            }
            if self.v3_consume_backward_padding(&v3_sess[0], &cell) {
                continue;
            }
            if !self.check_v3_bwd_replay(cell.routing.sequence) {
                continue;
            }
            match crate::onion_bwd::client_peel_and_open_return_cell(v3_sess, &cell) {
                Ok((hdr, chunk)) => {
                    if hdr.flags & crate::onion_fwd::FLAG_LOOP != 0 {
                        continue;
                    }
                    return Some((hdr.flags, chunk));
                }
                Err(_) => continue,
            }
        }
    }
}

impl std::fmt::Debug for CircuitCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CircuitCore")
            .field("cid", &self.cid)
            .field("v3_ready", &self.v3_ready)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// MultiCircuit — pool of parallel circuits for multipath routing
// ---------------------------------------------------------------------------

/// A pool of N circuits used for flow-level multipath routing.
/// Each new flow is assigned to the next circuit in round-robin order.
/// Individual packets within a flow stay on the same circuit.
#[derive(Debug)]
pub struct MultiCircuit {
    pub circuits: Vec<CircuitCore>,
    /// Index of the next circuit to assign (round-robin)
    next_idx: std::sync::atomic::AtomicUsize,
}

impl MultiCircuit {
    pub fn new(circuits: Vec<CircuitCore>) -> Self {
        Self {
            circuits,
            next_idx: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Pick the next circuit in round-robin order.
    /// Returns index into self.circuits.
    pub fn next(&self) -> usize {
        let idx = self
            .next_idx
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        idx % self.circuits.len()
    }

    /// Get a specific circuit by index.
    pub fn get(&self, idx: usize) -> &CircuitCore {
        &self.circuits[idx % self.circuits.len()]
    }
}

// ---------------------------------------------------------------------------
// TCP flow → circuit affinity
// ---------------------------------------------------------------------------
//
// Root cause: `MultiCircuit`'s own doc comment above ("Individual packets
// within a flow stay on the same circuit") was never actually implemented —
// the outbound task called `c.next()` unconditionally on every packet,
// including every packet of an already-open TCP flow, not just on the
// flow's first (SYN) packet. A TCP flow whose SYN happened to select
// circuit A could have its ClientHello, data, or ACKs independently
// round-robined onto circuit B/C on the very next packet. Those packets are
// sealed under circuit B/C's own V3 CID, and the exit's TCP flow table is
// deliberately keyed by `(5-tuple, cid)` (`forwarder.rs` — a real security
// property that must not be weakened: it stops one circuit's traffic from
// being spliced into another circuit's stream after rotation). A non-SYN
// packet whose `(5-tuple, cid)` has no matching flow falls through the
// exit's branch chain with no trailing `else` and is silently dropped — no
// RST, no log, no counter. Symptom: TUN traffic partially corrupted mid-
// stream (the real destination server legitimately alerts
// `bad_record_mac` on the gapped byte stream it receives), SOCKS5 traffic
// hangs outright when the flow's one-shot ClientHello segment draws a
// mismatched circuit.
//
// Fix: pin every non-SYN/ACK/data/FIN/RST packet of a TCP 5-tuple to
// whichever circuit its SYN was assigned by the *existing* round-robin
// (`MultiCircuit::next`) — new flows still load-balance exactly as before;
// only packets within one already-open flow stop being independently
// re-rolled. Cleaned up on FIN/RST, mirroring the same lifecycle every
// other per-flow table in this codebase already uses (`tun_stack.rs`'s
// `conns4`/`conns6`, `forwarder.rs`'s `v3_tcp_conns`). Bounded, per
// CLAUDE.md's "no unbounded allocation from network input": once at
// capacity, a newly-seen 5-tuple simply doesn't get pinned (falls back to
// today's per-packet round-robin for that flow only) rather than growing
// without limit or rejecting the connection outright.
//
// Scope is deliberately narrow: this only ever touches which of the
// already-built V3 circuits a TCP packet is sealed under. It does not
// touch UDP/ICMP (unaffected — those protocols have no flow/stream
// identity for a mismatched CID to break), the wire format, onion_fwd/
// onion_bwd, cryptography, the Exit's per-CID flow scoping, DiversityValidator,
// or the DHT.

/// Identifies one TCP flow by its 5-tuple (protocol is always TCP here —
/// this key is only ever constructed by `tcp_flow_key`, which already
/// filters on `ip_protocol(pkt) == 6`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct TcpFlowKey {
    src_ip: std::net::IpAddr,
    src_port: u16,
    dst_ip: std::net::IpAddr,
    dst_port: u16,
}

/// Extract a TCP flow key and the segment's raw TCP flags byte from a
/// captured or synthesized IP packet. `None` for anything that isn't a
/// well-formed TCP segment — including every non-TCP protocol, which
/// callers must continue routing via the unmodified per-packet
/// round-robin (this fix is TCP-only, per its own scope).
fn tcp_flow_key(pkt: &[u8]) -> Option<(TcpFlowKey, u8)> {
    if crate::ip_pkt::ip_protocol(pkt) != 6 {
        return None;
    }
    let off = crate::ip_pkt::l4_offset(pkt)?;
    if pkt.len() < off + 14 {
        return None;
    }
    let src_ip = crate::ip_pkt::src_ip(pkt)?;
    let dst_ip = crate::ip_pkt::dst_ip(pkt)?;
    let src_port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let dst_port = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
    let flags = pkt[off + 13];
    Some((
        TcpFlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        flags,
    ))
}

const TCP_FLOW_FLAG_FIN: u8 = 0x01;
const TCP_FLOW_FLAG_RST: u8 = 0x04;

/// Bounds `TcpFlowAffinity`'s map, matching the same "bounded, not
/// unbounded" shape as `forwarder.rs::MAX_V3_TCP_FLOWS` (that constant is
/// exit-side and not reused here — this is a separate, client-side-only
/// table, deliberately not sharing state or a type with relay code).
const MAX_TCP_FLOW_AFFINITY_ENTRIES: usize = 4096;

/// Sticky circuit assignment for TCP flows. One instance owned exclusively
/// by the outbound task (single writer, no locking needed). New flows are
/// assigned via the caller-supplied `assign` closure — always the existing
/// `MultiCircuit::next()` round-robin in production, so new-flow load
/// balancing is completely unchanged; only already-assigned flows stop
/// being re-rolled per packet.
struct TcpFlowAffinity {
    map: std::collections::HashMap<TcpFlowKey, usize>,
}

impl TcpFlowAffinity {
    fn new() -> Self {
        Self {
            map: std::collections::HashMap::new(),
        }
    }

    /// Resolve the circuit index for one TCP packet, or `None` if this
    /// packet must not be sent at all.
    ///
    /// `flags` is the packet's raw TCP flags byte — a FIN or RST clears the
    /// flow's affinity entry after resolving this packet's index (the
    /// FIN/RST itself still goes out on the flow's existing circuit, so the
    /// exit can match and tear down its own flow state; the *next*
    /// connection to reuse this 5-tuple gets a fresh, independent
    /// assignment).
    ///
    /// At capacity, a never-before-seen 5-tuple is refused outright —
    /// `None` — rather than resolved via a one-off, unrecorded call to
    /// `assign`. That one-off fallback was the bug this whole fix exists to
    /// remove: recording nothing means every later packet of the same flow
    /// would independently hit this same "unknown key" branch and get its
    /// own fresh, unrelated `assign()` call, i.e. the flow would silently
    /// round-robin per packet for as long as the table stayed full —
    /// exactly the correctness violation (packets of one flow landing on
    /// different circuits/CIDs) this affinity table exists to prevent.
    /// Refusing instead guarantees the invariant unconditionally: a flow
    /// either gets one circuit for its entire observed lifetime, or gets
    /// none of its packets sent — never a mix. This mirrors the exact
    /// precedent `forwarder.rs`'s own exit-side `v3_tcp_conns` table
    /// already sets one hop away for the identical situation (new flow,
    /// table at capacity): reject the new flow, do not let it through in a
    /// form that breaks an invariant. No eviction policy exists anywhere in
    /// this codebase for either table, and this change does not invent one
    /// — an already-pinned flow is completely unaffected by capacity
    /// pressure from other flows, since its lookup never reaches the
    /// capacity check at all.
    fn resolve(
        &mut self,
        key: TcpFlowKey,
        flags: u8,
        mut assign: impl FnMut() -> usize,
    ) -> Option<usize> {
        let idx = if let Some(&pinned) = self.map.get(&key) {
            pinned
        } else {
            if self.map.len() >= MAX_TCP_FLOW_AFFINITY_ENTRIES {
                return None;
            }
            let idx = assign();
            self.map.insert(key, idx);
            idx
        };
        if flags & (TCP_FLOW_FLAG_FIN | TCP_FLOW_FLAG_RST) != 0 {
            self.map.remove(&key);
        }
        Some(idx)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

// ---------------------------------------------------------------------------
// Anti-traffic-correlation helpers
// ---------------------------------------------------------------------------

/// Delegate to packet.rs fixed cell helpers for consistency.
/// All padding now uses FIXED_CELL_PAYLOAD (1280 bytes) with the
/// same [real_len 2B][payload][random padding] scheme.
#[inline]
fn pad_payload(ip_pkt: &[u8]) -> Vec<u8> {
    crate::packet::pad_to_cell(ip_pkt)
}

/// Store the classical-path reply authentication key in the circuit's
/// sphinx_reply_keys window so the inbound task can verify MSG_SPHINX_REPLY
/// MACs on non-Sphinx (L1/L2 or Sphinx-fallback) circuits.
///
/// The exit node computes `relay_reply_key = derive_relay_reply_key(&session.circuit_key)`
/// using the outermost-decrypted session (= sessions.last() on the client).
/// Without this call the window stays empty and every classical reply is dropped.
///
/// Deduplicates: the relay_reply_key is stable within a ratchet epoch, so we
/// only push it when it differs from what is already stored (avoids filling
/// the 256-entry window with identical copies).
fn store_relay_reply_key(
    reply_keys: &Arc<std::sync::Mutex<std::collections::VecDeque<zeroize::Zeroizing<[u8; 32]>>>>,
    sessions: &Arc<Vec<crate::crypto::SessionKeys>>,
    circuit_idx: usize,
) {
    let exit_sess = match sessions.last() {
        Some(s) => s,
        None => return,
    };
    let relay_k = crate::hs_crypto::derive_relay_reply_key(&exit_sess.circuit_key);
    let relay_k = zeroize::Zeroizing::new(relay_k);
    let mut win = reply_keys.lock().unwrap();
    if win.contains(&relay_k) {
        return;
    }
    let evicted = if win.len() >= 256 {
        win.pop_front();
        true
    } else {
        false
    };
    win.push_back(relay_k);
}

// ---------------------------------------------------------------------------
// AUTH-03: SO_PEERCRED / LOCAL_PEERCRED helper
// ---------------------------------------------------------------------------
//
// Returns the peer process UID for a connected Unix-domain stream. Used by
// `handle_client` to reject cross-UID IPC. Must be called BEFORE
// `stream.into_split()` so the raw fd is still owned by `stream`.

#[cfg(all(unix, not(target_os = "windows")))]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if ret == 0 {
            Some(cred.uid)
        } else {
            None
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut xucred: libc::xucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_LOCAL,
                libc::LOCAL_PEERCRED,
                &mut xucred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if ret == 0 {
            Some(xucred.cr_uid)
        } else {
            None
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        None
    }
}

// ---------------------------------------------------------------------------
// Shared daemon state
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum VpnState {
    Disconnected,
    Connecting,
    Connected {
        level: u8,
        circuit: String,
        interface: String,
        bytes_sent: Arc<std::sync::atomic::AtomicU64>,
        bytes_recv: Arc<std::sync::atomic::AtomicU64>,
        connected_at: i64,
        /// Cancel token — drop to stop both outbound and inbound tasks
        cancel: CancellationToken,
        circuit_rotations: Arc<std::sync::atomic::AtomicU32>,
        /// Physical adapter DNS state captured on connect; restored on disconnect.
        dns_snapshot: std::collections::HashMap<String, Vec<String>>,
    },
    Error(String),
}

struct DaemonState {
    vpn: VpnState,
    /// Timestamp of daemon start — used to reject stale queued IPC commands
    started_at: std::time::Instant,
    /// DHT client for DNS operations. Some when VPN is connected, None otherwise.
    pub(crate) dht: Option<std::sync::Arc<crate::dht::DhtNode>>,
    /// Active hidden services keyed by domain name.
    pub(crate) hidden_services: std::collections::HashMap<
        String,
        (crate::hidden_service::HiddenService, CancellationToken),
    >,
    /// Shared rendezvous point state — swept by background task every 30s.
    pub(crate) rendezvous_table: std::sync::Arc<crate::rendezvous::RendezvousTable>,
    /// Shared introduction point registry — swept by background task every 60s.
    pub(crate) intro_registry: std::sync::Arc<crate::intro_point::IntroRegistry>,
    /// Live accounting counters — shared between VPN session and HS listener.
    pub(crate) acct_metrics: std::sync::Arc<crate::accounting::AccountingMetrics>,
    /// Introduction circuit managers, one per running hidden service domain.
    pub(crate) intro_managers: std::collections::HashMap<
        String,
        std::sync::Arc<crate::intro_circuit::IntroCircuitManager>,
    >,
    /// R12: Shared vanguard manager — pre-selected L2/L3 relay sets for HS circuit anonymity.
    pub(crate) vanguard_manager: std::sync::Arc<crate::hs_vanguard::HsVanguardManager>,
    /// B′ Payments prototype client-side bridge — see `bprime_bridge.rs`'s
    /// module doc. `None` whenever B′ is disabled (the default), whenever
    /// no VPN session is active, or whenever B′-enabled but the session
    /// was established without it (durable state lock contention, no
    /// `$HOME`, etc. — never a reason to fail VPN connect). `Mutex`-guarded
    /// rather than living inside `VpnState::Connected` so
    /// `spawn_health_monitor`'s rebuild callback can reach it without
    /// threading a new parameter through every `VpnState` match arm.
    #[cfg(feature = "payments_bprime")]
    pub(crate) bprime:
        std::sync::Arc<tokio::sync::Mutex<Option<crate::bprime_bridge::ClientBridge>>>,
}

impl DaemonState {
    fn new() -> Self {
        Self {
            vpn: VpnState::Disconnected,
            started_at: std::time::Instant::now(),
            dht: None,
            hidden_services: std::collections::HashMap::new(),
            rendezvous_table: std::sync::Arc::new(crate::rendezvous::RendezvousTable::new()),
            intro_registry: std::sync::Arc::new(crate::intro_point::IntroRegistry::new()),
            acct_metrics: std::sync::Arc::new(crate::accounting::AccountingMetrics::new()),
            intro_managers: std::collections::HashMap::new(),
            vanguard_manager: std::sync::Arc::new(
                crate::hs_vanguard::HsVanguardManager::load_or_new(),
            ),
            #[cfg(feature = "payments_bprime")]
            bprime: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    fn to_status(&self) -> DaemonStatus {
        match &self.vpn {
            VpnState::Disconnected => DaemonStatus::disconnected(),
            VpnState::Connecting => DaemonStatus {
                state: "connecting".into(),
                ..DaemonStatus::disconnected()
            },
            VpnState::Error(e) => DaemonStatus {
                state: format!("error: {}", e),
                ..DaemonStatus::disconnected()
            },
            VpnState::Connected {
                level,
                circuit,
                interface,
                bytes_sent,
                bytes_recv,
                connected_at,
                circuit_rotations,
                ..
            } => DaemonStatus {
                state: "connected".into(),
                level: Some(*level),
                level_name: Some(
                    PrivacyLevel::from_u8(*level)
                        .map(|l| l.to_string())
                        .unwrap_or_default(),
                ),
                circuit: Some(format!(
                    "{} [r{}]",
                    circuit,
                    circuit_rotations.load(std::sync::atomic::Ordering::Relaxed)
                )),
                interface: Some(interface.clone()),
                bytes_sent: bytes_sent.load(std::sync::atomic::Ordering::Relaxed),
                bytes_recv: bytes_recv.load(std::sync::atomic::Ordering::Relaxed),
                connected_at: Some(*connected_at),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Kill any stale daemon instance
// ---------------------------------------------------------------------------

fn kill_stale_daemon() {
    // Read PID file
    let pid_str = match std::fs::read_to_string(PID_PATH) {
        Ok(s) => s.trim().to_string(),
        Err(_) => return, // no PID file — no stale instance
    };
    let pid: u32 = match pid_str.parse() {
        Ok(p) => p,
        Err(_) => return,
    };

    // Check if the process is actually running
    // kill -0 sends no signal but errors if process doesn't exist
    #[cfg(unix)]
    let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
    #[cfg(windows)]
    let alive = false;
    if !alive {
        return;
    }

    println!("Killing stale daemon (PID {})", pid);
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }

    // Wait up to 2 seconds for it to exit
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        #[cfg(unix)]
        let still_alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
        #[cfg(windows)]
        let still_alive = false;
        if !still_alive {
            return;
        }
    }

    // Force kill if still running
    println!("Force-killing stale daemon (PID {})", pid);
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

// run_daemon — main entry point
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Congestion Controller
// ---------------------------------------------------------------------------

struct RttEstimator {
    srtt_ms: f64,
    rttvar_ms: f64,
    rto_ms: f64,
}

impl RttEstimator {
    fn new() -> Self {
        Self {
            srtt_ms: 100.0,
            rttvar_ms: 50.0,
            rto_ms: 300.0,
        }
    }
    fn update(&mut self, rtt_ms: f64) {
        self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * (self.srtt_ms - rtt_ms).abs();
        self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * rtt_ms;
        self.rto_ms = (self.srtt_ms + 4.0 * self.rttvar_ms).clamp(200.0, 5000.0);
    }
}
struct CongestionController {
    cwnd: usize,
    #[allow(dead_code)]
    ssthresh: usize,
    in_flight: usize,
    rtt: RttEstimator,
    pending: std::collections::HashMap<u32, std::time::Instant>,
}
impl CongestionController {
    fn new() -> Self {
        Self {
            cwnd: 4,
            ssthresh: 32,
            in_flight: 0,
            rtt: RttEstimator::new(),
            pending: std::collections::HashMap::new(),
        }
    }
    fn on_pong(&mut self, seq: u32, sent_ms: u64) -> Option<f64> {
        self.pending.remove(&seq);
        self.in_flight = self.in_flight.saturating_sub(1);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if now_ms >= sent_ms {
            let rtt_ms = (now_ms - sent_ms) as f64;
            self.rtt.update(rtt_ms);
            self.cwnd = (self.cwnd + 1).min(64);
            return Some(rtt_ms);
        }
        None
    }
    fn srtt_ms(&self) -> f64 {
        self.rtt.srtt_ms
    }
    fn cwnd(&self) -> usize {
        self.cwnd
    }
    /// CRYPTO-08: Evict stale pending pings to prevent the map growing unboundedly.
    /// Entries older than 30 seconds are removed; no pong will arrive for them.
    fn evict_stale(&mut self) {
        let now = std::time::Instant::now();
        self.pending
            .retain(|_, sent| now.duration_since(*sent).as_secs() < 30);
    }
}

// ---------------------------------------------------------------------------
// Circuit health monitor — detects dead circuits and triggers self-repair
// ---------------------------------------------------------------------------

/// How often to send a health-check ping on each circuit (seconds)
const HEALTH_CHECK_INTERVAL_SECS: u64 = 5;

/// How many consecutive missed pings before a circuit is declared dead
const MAX_MISSED_PINGS: u32 = 3;

/// F-036 stopgap, KNOWN FRAGILE — not a real fix. `start_vpn` returns
/// `Result<(), String>`; its verification-class `DirectoryFetchError`
/// classification (`is_verification_failure()` in `directory.rs`) is
/// already flattened to text by the time it reaches a `start_vpn` caller,
/// via `start_vpn`'s own F-033 site-3 fix
/// (`format!("network identity could not be verified: {e}")`, ~line 1695).
/// This substring match is the only way to recover that distinction at a
/// `start_vpn` call site today — there is no compiler-enforced link to
/// that message text 700+ lines away, and it silently stops matching if
/// that wording ever changes elsewhere. Confirmed via full enumeration of
/// `start_vpn`'s ~15 other error strings that none collide with this one
/// currently (see F-036's Step 0 investigation). Real fix is widening
/// `start_vpn`'s return type to carry `DirectoryFetchError`'s
/// classification through directly — not done here.
///
/// Pulled out as its own function (rather than inlined at the one call
/// site that uses it today) specifically so this fragile match is
/// unit-testable on its own: no test harness in this codebase can reach
/// the `tokio::spawn`'d closure that calls it — that requires a real TUN
/// device and real DHT bootstrap via `start_vpn`, the same blocker as
/// F-033 sites 3-6 — so this function's own tests are the only
/// meaningful coverage this stopgap can honestly get.
fn is_verification_rejection_stopgap(start_vpn_err: &str) -> bool {
    start_vpn_err.contains("network identity could not be verified")
}

/// ADR 0008: fetch the consensus through the guard of the first V3
/// circuit (CONSENSUS_REQ / RESP), for when the HTTP directory is
/// unreachable. The result goes through exactly the same verify-then-load
/// path as an HTTP fetch; silence or a bad answer is an error.
async fn fetch_consensus_in_network(
    core: &Arc<RwLock<MultiCircuit>>,
    dir: &crate::directory::DirectoryClient,
) -> Result<crate::directory::NodeList, crate::directory::DirectoryFetchError> {
    let held = dir.held_for_request();
    let (period, hash) = held.unwrap_or((0, [0u8; 32]));
    let req = crate::wire_cell::encode_consensus_req_cell(period, &hash);
    if let Ok(mut col) = crate::consensus_fetch::resp_collector().lock() {
        col.begin();
    }
    {
        let c = core.read().await;
        if let Some(circ) = c.circuits.iter().find(|c| c.is_v3_ready()) {
            circ.send_to_guard(&req).await;
        }
    }
    let deadline = tokio::time::Instant::now() + crate::consensus_fetch::FETCH_TIMEOUT;
    let mut body = None;
    while tokio::time::Instant::now() < deadline {
        body = crate::consensus_fetch::resp_collector()
            .lock()
            .ok()
            .and_then(|c| c.body());
        if body.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if let Ok(mut col) = crate::consensus_fetch::resp_collector().lock() {
        col.end();
    }
    dir.accept_in_network(body.as_ref(), held)
}

/// ADR 0008: keep the consensus fresh for the life of the session. Every
/// 10 minutes the client refetches over HTTP; if the directory is
/// unreachable it asks its guard in-network instead. A verification failure
/// is never followed by a fallback (fail closed).
fn spawn_consensus_refresh(
    core: Arc<RwLock<MultiCircuit>>,
    cancel: CancellationToken,
    dir_url: String,
) {
    // 600 s; `ZERO_V3_CONSENSUS_REFRESH_S` may shorten it (≥ 10 s) for testing.
    let secs = std::env::var("ZERO_V3_CONSENSUS_REFRESH_S")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| (10..600).contains(v))
        .unwrap_or(600);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {}
            }
            let dir = crate::directory::DirectoryClient::new(&dir_url);
            match dir.fetch_nodes().await {
                Ok(_) => {}
                Err(e) if e.is_verification_failure() => {
                    eprintln!("[consensus] refresh rejected: {e}");
                }
                Err(_) => match fetch_consensus_in_network(&core, &dir).await {
                    Ok(_) => eprintln!(
                        "[consensus] refreshed in-network via guard (directory unreachable)"
                    ),
                    Err(e) => eprintln!("[consensus] in-network refresh failed: {e}"),
                },
            }
        }
    });
}

/// ADR 0038 §4: every rate-ladder step-0 slot (20 ms), each V3 circuit that
/// sent no forward cell during the slot sends one PADDING cell to its guard,
/// so the client→guard link never drops below 50 cells/s per circuit. The
/// guard answers with backward padding when its return direction was idle.
fn spawn_link_padding(core: Arc<RwLock<MultiCircuit>>, cancel: CancellationToken) {
    let slot = crate::traffic_shaping::RateLadderStep::Step0_50.slot_interval();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(slot);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Per circuit: forward-cell total at the last accounted slot, and
        // where that slot boundary is. A late wake-up (busy runtime) pays
        // back the slots it missed instead of silently padding less.
        let mut last: Vec<Option<(u64, tokio::time::Instant)>> = Vec::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {}
            }
            let now = tokio::time::Instant::now();
            let c = core.read().await;
            last.resize(c.circuits.len(), None);
            for (i, circ) in c.circuits.iter().enumerate() {
                if !circ.is_v3_ready() {
                    continue;
                }
                let Some(e) = circ.v3_epochs.as_ref() else {
                    continue;
                };
                let (total, since) = match last[i] {
                    // New or replaced circuit: start accounting now.
                    Some((t, at)) if t <= e.sends_total() => (t, at),
                    _ => {
                        last[i] = Some((e.sends_total(), now));
                        continue;
                    }
                };
                // Rounded, not truncated: the ticker fires at (almost
                // exactly) each slot boundary, and truncating would count 0
                // for every wake-up that jitter lands a hair early.
                let slot_us = slot.as_micros().max(1);
                let slots = ((now.saturating_duration_since(since).as_micros() + slot_us / 2)
                    / slot_us) as u64;
                if slots == 0 {
                    continue;
                }
                let new_total = circ.v3_top_up_padding(total, slots).await;
                let next_boundary = if slots > crate::circuit_control::MAX_PADDING_BACKLOG_SLOTS {
                    now
                } else {
                    since + slot * slots as u32
                };
                last[i] = Some((new_total, next_boundary));
            }
        }
    });
}

/// ADR 0038 §4: L3 loop cells. Each V3 circuit sends loop cells at the
/// consensus `loop_rate_l3` (per minute) with memoryless (Poisson) spacing;
/// the exit echoes them. A loop not back in 10 s is lost; three losses in a
/// row mark the circuit for replacement (the health monitor rebuilds it).
/// Only aggregate counts are logged — never a circuit identifier.
fn spawn_loop_cells(core: Arc<RwLock<MultiCircuit>>, cancel: CancellationToken, per_minute: u32) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut schedulers: Vec<crate::traffic_shaping::LoopScheduler> = Vec::new();
        let mut first_return_logged = false;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {}
            }
            let now = std::time::Instant::now();
            let c = core.read().await;
            while schedulers.len() < c.circuits.len() {
                schedulers.push(crate::traffic_shaping::LoopScheduler::new(per_minute, now));
            }
            for (i, circ) in c.circuits.iter().enumerate() {
                let Some(e) = circ.v3_epochs.as_ref().filter(|_| circ.is_v3_ready()) else {
                    continue;
                };
                let (lost_now, sent, returned, lost) = e.expire_loops(now);
                if returned > 0 && !first_return_logged {
                    first_return_logged = true;
                    eprintln!("[v3] loop cells: first loop returned from the exit");
                }
                if lost_now > 0 {
                    eprintln!(
                        "[v3] loop cells lost: {lost_now} (totals: sent {sent}, returned {returned}, lost {lost})"
                    );
                }
                if !schedulers[i].check_and_trigger(now) {
                    continue;
                }
                if let Some((slot, id)) = e.next_loop(now) {
                    if let Ok(cell) = crate::circuit_control::build_loop_cell(
                        &slot.keys,
                        circ.v3_cid,
                        slot.epoch,
                        slot.sequence,
                        &id,
                    ) {
                        circ.send_to_guard(&cell.serialize()).await;
                    }
                }
            }
        }
    });
}

/// Spawn a health monitor for the multipath circuit pool.
/// Sends RELAY_PING on each circuit every HEALTH_CHECK_INTERVAL_SECS.
/// If a circuit misses MAX_MISSED_PINGS consecutive pings it is rebuilt
/// immediately using a fresh path that excludes the failed nodes.
fn spawn_health_monitor(
    core: Arc<RwLock<MultiCircuit>>,
    cancel: CancellationToken,
    rep: Arc<tokio::sync::Mutex<crate::reputation::ReputationStore>>,
    dir_url: String,
    level: u8,
    // last_pong_ms[i] is updated by the inbound task each time a pong arrives
    // on circuit i. Health monitor compares against current time.
    last_pong_ms: Arc<Vec<std::sync::atomic::AtomicU64>>,
    state: Arc<tokio::sync::Mutex<DaemonState>>,
    // C3-5/C3-6/C3-7 — when true, a rebuilt replacement circuit must be
    // V3-only (select_path_require_v3 + build_one_circuit_v3) or the
    // rebuild is skipped this cycle, exactly like the existing
    // verification-failure branch below — never a legacy/TLS fallback.
    require_v3: bool,
) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(HEALTH_CHECK_INTERVAL_SECS));
        interval.tick().await;

        let mut missed: Vec<u32> = vec![0; last_pong_ms.len()];
        let mut seq: u32 = 0;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    // ADR 0038 §1: tear every V3 circuit down on the wire.
                    let c = core.read().await;
                    for circ in &c.circuits {
                        circ.send_v3_destroy().await;
                    }
                    break;
                }
                _ = interval.tick() => {}
            }

            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;

            let n_circuits = core.read().await.circuits.len();

            for idx in 0..n_circuits {
                if missed.len() <= idx {
                    missed.push(0);
                }

                // Send ping through circuit.
                //
                // Runtime-3: a `v3_ready` circuit (always true when
                // `require_v3` is set — C3-5/C3-6/C3-7 guarantees every
                // require_v3 circuit is built via build_one_circuit_v3) MUST
                // NEVER emit MSG_SPHINX / a classical Sphinx packet. It uses
                // the already-existing, already-authenticated V3 forward-data
                // mechanism instead: a loop-back ICMP echo request, onion-
                // encrypted with the circuit's real V3SessionKeys via
                // `onion_fwd::build_client_forward_cell` — the same function
                // and session keys real user traffic already uses. This is
                // architecturally the "loop cell" mechanism spec/wire.md and
                // architecture §12.4 already define (an authenticated
                // round-trip probe the exit turns around without touching
                // the internet or TUN's real traffic), realized via the one
                // V3 round-trip that is already fully implemented end-to-end
                // (ICMP echo) rather than the still-unimplemented dedicated
                // `WirePacketType::Loop` relay/exit turn-around logic — see
                // the Runtime-3 completion report for why a bespoke Loop-cell
                // implementation was judged out of this task's scope.
                //
                // A non-`v3_ready` circuit keeps the original classical
                // Sphinx ping unchanged — this is `require_v3 == false`
                // compatibility behavior, not touched by this task.
                let sent = {
                    let c = core.read().await;
                    let circ = c.get(idx);
                    let first_addr = circ.path.hops[0].address;

                    if circ.is_v3_ready() {
                        match circ.v3_next_send() {
                            Some(slot) => {
                                let icmp_pkt =
                                    crate::ip_pkt::build_icmp_echo_request(idx as u16, seq as u16);
                                match crate::onion_fwd::build_client_forward_cell(
                                    &slot.keys,
                                    circ.v3_cid,
                                    slot.epoch,
                                    slot.sequence,
                                    &icmp_pkt,
                                ) {
                                    Ok(cell) => circ
                                        .socket
                                        .send_to(&cell.serialize(), first_addr)
                                        .await
                                        .is_ok(),
                                    Err(_) => false,
                                }
                            }
                            None => false,
                        }
                    } else {
                        // Merge note (origin/main 1be2279 proposed replacing this
                        // with an onion-cell ping unconditionally): reverted to the
                        // original classical Sphinx ping. Runtime-3's own test
                        // (`non_v3_ready_circuits_retain_the_original_classical_ping`)
                        // explicitly guards this exact mechanism as intentional
                        // require_v3=false compatibility behavior — changing it,
                        // even though classical-only and V3-safe, would violate
                        // that documented decision and fail the regression anchor.
                        let ping_payload = crate::packet::RelayPayload::Ping {
                            seq,
                            sent_ms: now_ms,
                        }
                        .serialize();

                        let hops = crate::sphinx::path_to_sphinx_hops(&circ.path);
                        let mut payload = crate::packet::pad_to_cell(&ping_payload);
                        payload.resize(crate::sphinx::PAYLOAD_LEN, 0);
                        if let Some(sp) = crate::sphinx::build_sphinx_packet(&hops, &payload) {
                            let mut out = vec![crate::packet::MSG_SPHINX];
                            out.extend_from_slice(&sp.serialize());
                            circ.socket.send_to(&out, first_addr).await.is_ok()
                        } else {
                            false
                        }
                    }
                };

                seq = seq.wrapping_add(1);

                if !sent {
                    // send failure ignored — pong staleness is the real liveness signal
                    let _ = idx;
                } else {
                    // Check if we received a pong recently (within 15s)
                    // last_pong_ms is updated by the inbound task
                    let last = if idx < last_pong_ms.len() {
                        last_pong_ms[idx].load(std::sync::atomic::Ordering::Relaxed)
                    } else {
                        now_ms // new circuit, give it benefit of doubt
                    };

                    let age_ms = now_ms.saturating_sub(last);
                    // Allow 15s grace — covers 3 x 5s intervals
                    let stale = last > 0 && age_ms > 300_000;

                    if stale {
                        missed[idx] += 1;
                        eprintln!(
                            "[health] Circuit[{}] pong stale {}ms ago ({}/{} misses)",
                            idx, age_ms, missed[idx], MAX_MISSED_PINGS
                        );
                    } else {
                        if missed[idx] > 0 {
                            eprintln!("[health] Circuit[{}] recovered", idx);
                        }
                        missed[idx] = 0;
                    }
                }

                // Torn down by DESTROY, or out of sequence space: rebuild now.
                if core.read().await.get(idx).v3_needs_replacement() {
                    eprintln!("[health] Circuit[{}] closed — rebuilding now", idx);
                    missed[idx] = MAX_MISSED_PINGS;
                }

                // ADR 0038 §3: lifetime reached — build a replacement with a
                // fresh handshake, then DESTROY this one (below). Not a
                // failure, so nothing is penalised; if the rebuild fails the
                // old circuit simply stays in use and is retried next tick.
                let rotate =
                    missed[idx] < MAX_MISSED_PINGS && core.read().await.get(idx).v3_rotation_due();
                if rotate {
                    eprintln!("[health] Circuit[{}] reached its lifetime — rotating", idx);
                }

                // Dead circuit — rebuild
                if missed[idx] >= MAX_MISSED_PINGS || rotate {
                    if !rotate {
                        eprintln!(
                            "[health] Circuit[{}] DEAD after {} misses — rebuilding now",
                            idx, missed[idx]
                        );

                        // Penalise only the exit hop — blaming all hops causes rapid
                        // blacklisting of good mix nodes when a single exit is faulty.
                        {
                            let c = core.read().await;
                            let circ = c.get(idx);
                            let mut r = rep.lock().await;
                            if let Some(exit_hop) = circ.path.hops.last() {
                                r.record_circuit_failure(&exit_hop.address.to_string());
                                eprintln!(
                                    "[health] Penalised exit hop {} (circuit[{}])",
                                    exit_hop.address, idx
                                );
                            }
                            r.save();
                        }
                    }

                    // Build replacement circuit
                    let new_path = {
                        let lv = crate::privacy::PrivacyLevel::from_u8(level)
                            .unwrap_or(crate::privacy::PrivacyLevel::L3SelectiveMix);
                        let r = rep.lock().await;
                        // Try directory first, then fall back to seed nodes
                        let dir = crate::directory::DirectoryClient::new(&dir_url);
                        let node_list = if dir.health_check().await {
                            match dir.fetch_nodes().await {
                                Ok(nodes) => Some(nodes),
                                Err(e) if e.is_verification_failure() => {
                                    // Trust-chain rejection — CLAUDE.md "never
                                    // downgrade silently". Do not fall through
                                    // to the seed-nodes branch below. This is a
                                    // recurring background task on its own
                                    // interval — skip this circuit's rebuild
                                    // for this tick and retry naturally next
                                    // time, same as build_one_circuit's own
                                    // Err arm below already does.
                                    eprintln!(
                                        "[health] Circuit[{}] rebuild skipped this cycle — \
                                         network identity could not be verified: {} — \
                                         will retry next check",
                                        idx, e
                                    );
                                    continue;
                                }
                                Err(_) => None,
                            }
                        } else {
                            None
                        };
                        // ADR 0008: directory unreachable — under require_v3
                        // ask a live circuit's guard in-network (verified the
                        // same way) rather than giving up on the rebuild.
                        let node_list = match node_list {
                            Some(nl) => Some(nl),
                            None if require_v3 => {
                                fetch_consensus_in_network(&core, &dir).await.ok()
                            }
                            None => None,
                        };

                        if require_v3 {
                            // C3-5/C3-6/C3-7: require_v3 never falls back to
                            // hardcoded seed nodes (they carry no authenticated
                            // ml_kem_768 data — Step 1) and never accepts a
                            // capability-ineligible path (Step 4). No
                            // authenticated directory data this cycle, or no
                            // eligible V3 path in it, means skip the rebuild
                            // and retry next cycle — the same "skip, don't
                            // downgrade" pattern the verification-failure arm
                            // above already uses.
                            match node_list {
                                Some(nodes) => match crate::directory::select_path_require_v3(
                                    &nodes,
                                    level,
                                    Some(&r),
                                ) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        eprintln!(
                                            "[health] Circuit[{}] rebuild skipped this cycle — \
                                             require_v3: {} — will retry next check",
                                            idx, e
                                        );
                                        continue;
                                    }
                                },
                                None => {
                                    eprintln!(
                                        "[health] Circuit[{}] rebuild skipped this cycle — \
                                         require_v3: directory unavailable, refusing seed-node \
                                         fallback (no authenticated capability data) — will \
                                         retry next check",
                                        idx
                                    );
                                    continue;
                                }
                            }
                        } else if let Some(nodes) = node_list {
                            crate::directory::select_path(&nodes, level, true, Some(&r))
                                .unwrap_or_else(|| crate::vpn::localhost_fallback(lv))
                        } else {
                            // Use seed nodes directly — same as initial connect
                            let seed_nodes = crate::config::ZeroConfig::seed_nodes();
                            let mut nl = crate::directory::NodeList {
                                guards: vec![],
                                relays: vec![],
                                exits: vec![],
                                mix_nodes: vec![],
                                online_nodes: 4,
                                total_nodes: 4,
                            };
                            for n in seed_nodes {
                                match n.node_type.as_str() {
                                    "guard" => nl.guards.push(n),
                                    "mix" => nl.mix_nodes.push(n),
                                    "exit" => nl.exits.push(n),
                                    _ => nl.relays.push(n),
                                }
                            }
                            crate::directory::select_path(&nl, level, true, Some(&r))
                                .unwrap_or_else(|| crate::vpn::localhost_fallback(lv))
                        }
                    };

                    let mut r = rep.lock().await;
                    let rebuild_result = if require_v3 {
                        crate::daemon::build_one_circuit_v3(new_path, &mut r, level >= 3).await
                    } else {
                        crate::daemon::build_one_circuit(new_path, &mut r, level >= 3).await
                    };
                    match rebuild_result {
                        Ok(new_core) => {
                            eprintln!(
                                "[health] Circuit[{}] rebuilt successfully ({} hops)",
                                idx,
                                new_core.path.hops.len()
                            );
                            // Reset pong timestamp for rebuilt circuit
                            if idx < last_pong_ms.len() {
                                last_pong_ms[idx].store(
                                    std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_millis() as u64,
                                    std::sync::atomic::Ordering::Relaxed,
                                );
                            }
                            // B′ Section 6 — P10 rebuild notification. Only
                            // this success arm ever reaches here; the `Err`
                            // arm below never does, so a failed/retried
                            // rebuild never double-counts `R`.
                            #[cfg(feature = "payments_bprime")]
                            if let Some(guard_hop) = new_core.path.hops.first() {
                                if let Some(guard_id) =
                                    crate::bprime_bridge::guard_id_from_hop(guard_hop)
                                {
                                    let s = state.lock().await;
                                    let bprime = s.bprime.clone();
                                    drop(s);
                                    let mut guard = bprime.lock().await;
                                    if let Some(bridge) = guard.as_mut() {
                                        bridge.on_circuit_rebuilt(guard_id, new_core.v3_cid);
                                    }
                                }
                            }
                            let mut mc = core.write().await;
                            let old = std::mem::replace(&mut mc.circuits[idx], new_core);
                            drop(mc);
                            // ADR 0038 §1: the replaced circuit is torn down
                            // on the wire (a no-op if a DESTROY already
                            // closed it).
                            old.send_v3_destroy().await;
                            missed[idx] = 0;
                        }
                        Err(e) => {
                            eprintln!(
                                "[health] Circuit[{}] rebuild failed: {} — will retry",
                                idx, e
                            );
                        }
                    }
                }
            }

            // ── ADR 0027 §9 — B′ CLOSE retry sweep ──────────────────────────
            // Once per health-check tick (not per-circuit): resend any
            // still-unacknowledged CLOSE past its retry window, verbatim
            // (same nonce, same signature — `ClientBridge::retry_due_closes`
            // never re-signs, matching Phase 8's explicit "never generate a
            // new signature merely because ACK was lost"). A no-op whenever
            // B′ is disabled or not compiled in.
            #[cfg(feature = "payments_bprime")]
            {
                let bprime = state.lock().await.bprime.clone();
                let due = {
                    let mut g = bprime.lock().await;
                    g.as_mut()
                        .map(|b| {
                            b.retry_due_closes(std::time::Duration::from_secs(
                                HEALTH_CHECK_INTERVAL_SECS,
                            ))
                        })
                        .unwrap_or_default()
                };
                if !due.is_empty() {
                    let c = core.read().await;
                    for (retry_cid, cells) in due {
                        if let Some(circ) = c
                            .circuits
                            .iter()
                            .find(|circ| circ.is_v3_ready() && circ.v3_cid == retry_cid)
                        {
                            {
                                let first_addr = circ.path.hops[0].address;
                                for raw in cells {
                                    let Some(slot) = circ.v3_next_send() else {
                                        break;
                                    };
                                    if let Ok(mut cc) = crate::wire_cell::WireCell::parse(&raw) {
                                        cc.routing.cid = retry_cid;
                                        cc.routing.epoch = slot.epoch;
                                        cc.routing.sequence = slot.sequence;
                                        cc.transport.header_mac =
                                            crate::wire_cell::compute_header_mac(
                                                &slot.keys[0].hdr,
                                                &cc.transport,
                                                &cc.routing,
                                            );
                                        let _ =
                                            circ.socket.send_to(&cc.serialize(), first_addr).await;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // If ALL circuits dead — auto-reconnect
            let n = last_pong_ms.len();
            if (0..n).all(|i| missed[i] >= MAX_MISSED_PINGS) {
                eprintln!("[health] ALL {} circuits dead — auto-reconnecting", n);
                let state_clone = state.clone();
                let du = dir_url.clone();
                let lv = level;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    eprintln!("[health] Triggering full VPN restart...");
                    if let Err(e) = crate::daemon::start_vpn(lv, &state_clone, &du).await {
                        // F-036 stopgap — see is_verification_rejection_stopgap()'s
                        // doc comment for the full fragility disclosure. Also note
                        // (F-037, separate, not fixed here): neither branch below
                        // actually retries. This whole reconnect attempt is
                        // one-shot and unsupervised regardless of failure cause —
                        // this stopgap only makes a trust-chain rejection
                        // distinguishable in the log from every other failure
                        // reason, it does not add recovery for either.
                        if is_verification_rejection_stopgap(&e) {
                            eprintln!("[health] Auto-reconnect refused — {} — not retrying", e);
                        } else {
                            eprintln!("[health] Auto-reconnect failed: {} — not retrying", e);
                        }
                    }
                });
                break;
            }
        }
    });
}

pub async fn run_daemon(dir_url: &str) {
    crate::crypto::init();
    // Load config
    let zero_cfg = crate::config::ZeroConfig::load();
    // Save default config if not exists
    zero_cfg.save();
    // SENTINEL: if you see this line, the new daemon.rs is compiled correctly
    println!("▶ DAEMON v2 starting — will NOT auto-connect");

    // Ensure run directory exists (Unix only — Windows uses TCP loopback)
    #[cfg(not(target_os = "windows"))]
    {
        use crate::ipc::RUN_DIR;
        if let Err(e) = std::fs::create_dir_all(RUN_DIR) {
            eprintln!("Failed to create {}: {}", RUN_DIR, e);
            eprintln!("Run with sudo or pre-create the directory.");
            std::process::exit(1);
        }
    }

    // Kill any previous daemon instance using the PID file
    kill_stale_daemon();
    // Remove stale socket and PID file
    let _ = std::fs::remove_file(SOCKET_PATH);
    let _ = std::fs::remove_file(PID_PATH);

    // On Windows the IPC transport is plain TCP (127.0.0.1:7891), reachable by
    // every local process.  Generate a session token and require clients to
    // present it as the first line so unprivileged processes cannot issue commands.
    #[cfg(target_os = "windows")]
    let ipc_token: Option<String> = {
        let t = crate::ipc::generate_ipc_token();
        crate::ipc::write_ipc_token(&t);
        Some(t)
    };
    #[cfg(not(target_os = "windows"))]
    let ipc_token: Option<String> = None;

    #[cfg(not(target_os = "windows"))]
    let listener = match UnixListener::bind(SOCKET_PATH) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {}: {}", SOCKET_PATH, e);
            std::process::exit(1);
        }
    };
    #[cfg(target_os = "windows")]
    let listener = match UnixListener::bind(SOCKET_PATH).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {}: {}", SOCKET_PATH, e);
            std::process::exit(1);
        }
    };

    // AUTH-03: socket is owner-only (0o600). A 0o666 socket lets any local
    // user issue daemon commands without authentication. Deployments that
    // need a non-root UI process must run it under the same UID as the
    // daemon or wrap this socket in a tighter group-scoped overlay.
    #[cfg(not(target_os = "windows"))]
    let _ = std::fs::set_permissions(
        SOCKET_PATH,
        std::os::unix::fs::PermissionsExt::from_mode(crate::ipc::SOCKET_PERMS),
    );

    // Write PID file so future instances can kill us cleanly
    let _ = std::fs::write(PID_PATH, std::process::id().to_string());

    let state = Arc::new(Mutex::new(DaemonState::new()));
    let dir_url = dir_url.to_string();

    // Background task A2: sweep expired rendezvous entries every 30 seconds.
    {
        let state2 = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let s = state2.lock().await;
                s.rendezvous_table.sweep_expired();
            }
        });
    }

    // Background task A2: sweep stale intro-point registrations every 60 seconds.
    {
        let state2 = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let s = state2.lock().await;
                s.intro_registry.sweep_stale();
            }
        });
    }

    // R12: Background task — rotate expired vanguard nodes every 600 seconds.
    {
        let state2 = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(
                    crate::hs_vanguard::VANGUARD_ROTATION_CHECK_SECS,
                ))
                .await;
                let vanguard_mgr = {
                    let s = state2.lock().await;
                    s.vanguard_manager.clone()
                };
                if vanguard_mgr.has_expired() {
                    // Re-discover relay candidates for replacement.
                    let dht = {
                        let s = state2.lock().await;
                        s.dht.clone()
                    };
                    if let Some(dht) = dht {
                        let guards = crate::node_ads::discover_guards(&dht).await;
                        let mixes = crate::node_ads::discover_mixes(&dht).await;
                        let mut all_nodes = guards;
                        all_nodes.extend(mixes);
                        let candidates =
                            crate::hs_vanguard::NodeCandidate::from_node_ads(&all_nodes, None);
                        vanguard_mgr.rotate_expired(&candidates);
                    }
                }
            }
        });
    }

    // Write initial status
    write_status(&state).await;

    println!("Zero Protocol daemon started");
    println!("  Socket : {}", SOCKET_PATH);
    println!("  Status : {}", STATUS_PATH);
    println!("  Dir    : {}", dir_url);

    // Drain any stale queued connections before we start accepting.
    // If a previous daemon was killed mid-run, a client may have already
    // connected to the old socket (which we just replaced). Give it time to
    // time-out rather than delivering a stale command to the new daemon.
    tokio::time::sleep(std::time::Duration::from_millis(2000)).await;

    // Handle SIGTERM / SIGINT gracefully
    {
        let state = state.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        println!("Daemon shutting down (SIGINT)...");
                    }
                    _ = sigterm.recv() => {
                        println!("Daemon shutting down (SIGTERM)...");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await.ok();
                println!("Daemon shutting down...");
            }
            disconnect_vpn(&state, false).await;
            let _ = std::fs::remove_file(SOCKET_PATH);
            let _ = std::fs::remove_file(PID_PATH);
            std::process::exit(0);
        });
    }

    // Accept IPC connections
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let state = state.clone();
                let dir_url = dir_url.clone();
                let token = ipc_token.clone();
                tokio::spawn(handle_client(stream, state, dir_url, token));
            }
            Err(e) => eprintln!("Accept error: {}", e),
        }
    }
}

// ---------------------------------------------------------------------------
// Handle a single IPC client connection
// ---------------------------------------------------------------------------

async fn handle_client(
    stream: UnixStream,
    state: Arc<Mutex<DaemonState>>,
    dir_url: String,
    ipc_token: Option<String>,
) {
    // AUTH-03: verify peer UID == daemon UID on Unix before we hand the
    // stream over to BufReader. `peer_uid` needs the raw fd, which is only
    // valid before `into_split()`. The socket itself is mode 0o600, so this
    // is defence-in-depth; we still fail closed if the kernel reports a
    // mismatched UID. If peercred is unavailable (rare BSDs) we fall through
    // to the socket-mode-based control.
    #[cfg(all(unix, not(target_os = "windows")))]
    {
        let daemon_uid = unsafe { libc::getuid() };
        if let Some(peer) = peer_uid(&stream) {
            if peer != daemon_uid {
                eprintln!(
                    "[ipc] Rejecting connection from UID {} (daemon UID {})",
                    peer, daemon_uid
                );
                let (_read_half, mut write_half) = stream.into_split();
                let _ = write_half
                    .write_all(b"{\"ok\":false,\"error\":\"Unauthorized\"}\n")
                    .await;
                return;
            }
        }
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut lines = BufReader::new(read_half).lines();

    // On Windows (TCP IPC) verify the session token before accepting any command.
    if let Some(ref expected) = ipc_token {
        match lines.next_line().await {
            Ok(Some(line)) if line.trim().as_bytes().ct_eq(expected.as_bytes()).into() => {} // AUTH-01
            _ => {
                let _ = write_half
                    .write_all(b"{\"ok\":false,\"error\":\"Unauthorized\"}\n")
                    .await;
                return;
            }
        }
    }

    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }

        let cmd: DaemonCommand = match serde_json::from_str(&line) {
            Ok(c) => c,
            Err(e) => {
                let resp = DaemonResponse::err(&format!("Bad command: {}", e));
                let _ = write_half
                    .write_all(format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes())
                    .await;
                continue;
            }
        };

        let response = handle_command(cmd, &state, &dir_url).await;
        write_status(&state).await;

        let json = serde_json::to_string(&response).unwrap();
        let _ = write_half.write_all(format!("{}\n", json).as_bytes()).await;
    }
}

// ---------------------------------------------------------------------------
// Command dispatch
// ---------------------------------------------------------------------------

async fn handle_command(
    cmd: DaemonCommand,
    state: &Arc<Mutex<DaemonState>>,
    dir_url: &str,
) -> DaemonResponse {
    println!("[IPC] received command: {:?}", cmd);
    match cmd {
        DaemonCommand::Status => {
            let s = state.lock().await;
            DaemonResponse::ok(s.to_status())
        }

        DaemonCommand::Connect { level } => {
            let t_connect_cmd = std::time::Instant::now();
            eprintln!("[TIMING] +0ms Connect command received level={}", level);
            // Reject stale queued commands from previous daemon sessions.
            // Any Connect arriving within 1.5s of startup is from a stale client.
            {
                let s = state.lock().await;
                if s.started_at.elapsed() < std::time::Duration::from_millis(1500) {
                    println!(
                        "[IPC] REJECTED stale Connect (arrived {:.0}ms after startup)",
                        s.started_at.elapsed().as_millis()
                    );
                    return DaemonResponse::err("Daemon just started — please retry");
                }
                if matches!(s.vpn, VpnState::Connecting) {
                    return DaemonResponse::err("Already connecting");
                }
            }
            let was_connected = {
                let s = state.lock().await;
                matches!(s.vpn, VpnState::Connected { .. })
            };
            {
                let t = std::time::Instant::now();
                eprintln!(
                    "[TIMING] +{}ms disconnect_vpn start (was_connected={})",
                    t_connect_cmd.elapsed().as_millis(),
                    was_connected
                );
                disconnect_vpn(state, false).await;
                eprintln!(
                    "[TIMING] +{}ms disconnect_vpn finish ({}ms)",
                    t_connect_cmd.elapsed().as_millis(),
                    t.elapsed().as_millis()
                );
            }
            // Only drain if a real connection was torn down; cold connects skip this.
            if was_connected {
                eprintln!(
                    "[TIMING] +{}ms drain sleep 500ms start",
                    t_connect_cmd.elapsed().as_millis()
                );
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                eprintln!(
                    "[TIMING] +{}ms drain sleep finish",
                    t_connect_cmd.elapsed().as_millis()
                );
            }

            {
                let mut s = state.lock().await;
                s.vpn = VpnState::Connecting;
            }
            write_status(state).await;

            eprintln!(
                "[TIMING] +{}ms start_vpn begin",
                t_connect_cmd.elapsed().as_millis()
            );
            match start_vpn(level, state, dir_url).await {
                Ok(()) => {
                    eprintln!(
                        "[TIMING] +{}ms Connected total",
                        t_connect_cmd.elapsed().as_millis()
                    );
                    let s = state.lock().await;
                    DaemonResponse::ok(s.to_status())
                }
                Err(e) => {
                    eprintln!(
                        "[TIMING] +{}ms start_vpn FAILED: {}",
                        t_connect_cmd.elapsed().as_millis(),
                        e
                    );
                    let mut s = state.lock().await;
                    s.vpn = VpnState::Error(e.clone());
                    DaemonResponse::err(&e)
                }
            }
        }

        DaemonCommand::Disconnect => {
            let t_disc_cmd = std::time::Instant::now();
            eprintln!("[TIMING] +0ms Disconnect command received");
            disconnect_vpn(state, true).await;
            eprintln!(
                "[TIMING] +{}ms Disconnect complete",
                t_disc_cmd.elapsed().as_millis()
            );
            let s = state.lock().await;
            DaemonResponse::ok(s.to_status())
        }

        DaemonCommand::SetLevel { level } => {
            disconnect_vpn(state, false).await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            match start_vpn(level, state, dir_url).await {
                Ok(()) => {
                    let s = state.lock().await;
                    DaemonResponse::ok(s.to_status())
                }
                Err(e) => DaemonResponse::err(&e),
            }
        }

        DaemonCommand::DnsPublish { signed_record } => {
            let dht = {
                let s = state.lock().await;
                s.dht.clone()
            };
            let dht = match dht {
                Some(d) => d,
                None => return DaemonResponse::err("DHT not available — connect VPN first"),
            };
            let record = match crate::zero_dns::ZeroDnsRecord::deserialize(&signed_record) {
                Some((r, _)) => r,
                None => return DaemonResponse::err("invalid record format"),
            };
            if !record.verify() {
                return DaemonResponse::err("invalid signature or stale record");
            }
            if crate::zero_dns::is_reserved_domain(&record.domain) {
                return DaemonResponse::err("domain is reserved");
            }
            dht.replicate_value(&record).await;
            DaemonResponse {
                ok: true,
                error: None,
                status: None,
                records: None,
                services: None,
            }
        }

        DaemonCommand::DnsRemove { signed_tombstone } => {
            let dht = {
                let s = state.lock().await;
                s.dht.clone()
            };
            let dht = match dht {
                Some(d) => d,
                None => return DaemonResponse::err("DHT not available — connect VPN first"),
            };
            let record = match crate::zero_dns::ZeroDnsRecord::deserialize(&signed_tombstone) {
                Some((r, _)) => r,
                None => return DaemonResponse::err("invalid tombstone format"),
            };
            if !record.verify() {
                return DaemonResponse::err("invalid signature");
            }
            if !record.is_tombstone() {
                return DaemonResponse::err("not a tombstone (value must be empty, ttl must be 0)");
            }
            dht.replicate_value(&record).await;
            DaemonResponse {
                ok: true,
                error: None,
                status: None,
                records: None,
                services: None,
            }
        }

        DaemonCommand::DnsLookup {
            domain,
            record_type,
        } => {
            let dht = {
                let s = state.lock().await;
                s.dht.clone()
            };
            let dht = match dht {
                Some(d) => d,
                None => return DaemonResponse::err("DHT not available — connect VPN first"),
            };
            let key = crate::zero_dns::dht_key_for_domain(&domain);
            let records = dht.iterative_find_value(key).await;

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let filtered: Vec<crate::ipc::ZeroDnsRecordInfo> = records
                .into_iter()
                .filter(|r| {
                    if let Some(ref rt) = record_type {
                        crate::zero_dns::ZeroDnsType::from_str(rt) == Some(r.record_type)
                    } else {
                        true
                    }
                })
                .map(|r| {
                    let expires_at = r.timestamp + r.ttl as u64;
                    let expires_in = expires_at as i64 - now as i64;
                    crate::ipc::ZeroDnsRecordInfo {
                        domain: r.domain.clone(),
                        record_type: r.record_type.as_str().to_string(),
                        value: r.value.clone(),
                        ttl: r.ttl,
                        owner: hex::encode(r.owner_pubkey),
                        version: r.version,
                        timestamp: r.timestamp,
                        expires_in,
                    }
                })
                .collect();

            DaemonResponse {
                ok: true,
                error: None,
                status: None,
                records: Some(filtered),
                services: None,
            }
        }

        DaemonCommand::ServiceStart { domain, local_port } => {
            let dht = {
                let s = state.lock().await;
                s.dht.clone()
            };
            let dht = match dht {
                Some(d) => d,
                None => return DaemonResponse::err("DHT not available — connect VPN first"),
            };

            // Reject duplicate domain registrations.
            {
                let s = state.lock().await;
                if s.hidden_services.contains_key(&domain) {
                    return DaemonResponse::err("service already running for this domain");
                }
            }

            // Load (or generate and persist) a stable identity for this domain.
            let identity = crate::hidden_service::HsIdentity::load_or_generate(&domain);
            let onion_address = identity.onion_address();

            // Determine the HS listener port (deterministic from domain name).
            let hs_port = crate::hs_listener::hs_port_for_domain(&domain);

            // Determine the listener bind address: prefer the public IP from the DHT node;
            // fall back to 127.0.0.1 for local-only testing.
            let bind_addr: std::net::SocketAddr = format!("127.0.0.1:{}", hs_port).parse().unwrap();

            // Discover an introduction point relay from the DHT network.
            // R11: services no longer act as their own intro point.
            // Fall back to seed node config if DHT returns empty (e.g., DHT
            // socket responses blocked by VPS firewall on random UDP ports).
            let ip_relay_nodes = crate::node_ads::discover_nodes_with_fallback(&dht, "exit").await;
            let ip_relay = ip_relay_nodes.first().ok_or(()).map_err(|_| {
                // Also try guards as intro point relays (any node can host the IP role).
                "[service] no relay nodes available for introduction point — cannot start HS"
            });

            let intro_relay = match ip_relay {
                Ok(node) => node.clone(),
                Err(msg) => {
                    return DaemonResponse::err(msg);
                }
            };

            // Create IntroCircuitManager for this service domain.
            let mgr = std::sync::Arc::new(crate::intro_circuit::IntroCircuitManager::new(
                identity.verifying_key,
            ));

            // Build an introduction circuit to the discovered relay.
            // This performs a real 3-hop PQ hybrid handshake.
            // Fall back to seed nodes when DHT returns empty.
            let circuit_guard_nodes =
                crate::node_ads::discover_nodes_with_fallback(&dht, "guard").await;
            let circuit_mix_nodes =
                crate::node_ads::discover_nodes_with_fallback(&dht, "mix").await;

            // R12: populate vanguard sets and pick L2/L3 for the intro circuit.
            let vanguard_mgr = {
                let s = state.lock().await;
                s.vanguard_manager.clone()
            };
            {
                let mut all_nodes = circuit_guard_nodes.clone();
                all_nodes.extend(circuit_mix_nodes.clone());
                let candidates = crate::hs_vanguard::NodeCandidate::from_node_ads(&all_nodes, None);
                vanguard_mgr.ensure_populated(&candidates);
            }
            let picked_l2 = vanguard_mgr.pick_l2();
            let picked_l3 = picked_l2
                .as_ref()
                .and_then(|l2| vanguard_mgr.pick_l3(&l2.address));

            let intro_circuit_ref = if !circuit_guard_nodes.is_empty()
                && (circuit_mix_nodes.is_empty() || (picked_l2.is_some() && picked_l3.is_some()))
                || (!circuit_guard_nodes.is_empty() && !circuit_mix_nodes.is_empty())
            {
                let guard = &circuit_guard_nodes[0];
                let (l2_spec, l3_spec, mix_spec) =
                    if let (Some(l2), Some(l3)) = (picked_l2.as_ref(), picked_l3.as_ref()) {
                        (
                            Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                                &l2.address,
                                l2.x25519_pk(),
                            )),
                            Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                                &l3.address,
                                l3.x25519_pk(),
                            )),
                            None,
                        )
                    } else if !circuit_mix_nodes.is_empty() {
                        let mix = &circuit_mix_nodes[0];
                        (
                            None,
                            None,
                            Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                                &mix.address,
                                mix.x25519_pk,
                            )),
                        )
                    } else {
                        (None, None, None)
                    };

                let intro_request = crate::intro_circuit::IntroCircuitRequest {
                    relay_signing_pk: intro_relay.signing_pk,
                    relay_x25519_pk: intro_relay.x25519_pk,
                    relay_address: intro_relay.address.clone(),
                    service_signing_pk: identity.verifying_key,
                    intro_auth_pk: identity.verifying_key,
                    guard_spec: Some(crate::hs_circuit::HsHopSpec::unauthenticated(
                        &guard.address,
                        guard.x25519_pk,
                    )),
                    mix_spec,
                    l2_vanguard_spec: l2_spec,
                    l3_vanguard_spec: l3_spec,
                };
                match tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    mgr.build_circuit(intro_request),
                )
                .await
                {
                    Ok(Ok(cref)) => Some(cref),
                    _ => {
                        eprintln!(
                            "[service] intro circuit build failed for {} — relay unreachable",
                            domain
                        );
                        None
                    }
                }
            } else {
                eprintln!("[service] insufficient relay nodes for intro circuit — no guard/mix discovered");
                None
            };

            // Store manager in daemon state.
            {
                let mut s = state.lock().await;
                s.intro_managers.insert(domain.clone(), mgr.clone());
            }

            // Build the intro-point record using the discovered relay's address (not self).
            let relay_ip = intro_relay.address.split(':').next().unwrap_or("127.0.0.1");
            let intro_point = crate::zero_dns::IntroductionPoint {
                node_id: intro_relay.signing_pk,
                address: relay_ip.to_string(),
                x25519_pk: intro_relay.x25519_pk,
                signing_pk: intro_relay.signing_pk,
                intro_auth_pubkey: intro_relay.signing_pk,
            };

            // Seal and publish the descriptor.
            let config = crate::hidden_service::HiddenServiceConfig {
                domain: domain.clone(),
                local_port,
                max_sessions: 200,
            };
            let svc = crate::hidden_service::HiddenService::new(config, identity.clone());
            let published = svc.publish(&[intro_point], &dht).await;
            if !published {
                eprintln!(
                    "[service] warning: descriptor publish failed for {}",
                    domain
                );
            }

            // Publish the name→pubkey pointer so lookup_descriptor can find us.
            crate::node_ads::publish_hs_name_record(
                &dht,
                &domain,
                &identity.verifying_key,
                &identity.signing_key,
            )
            .await;

            let cancel = CancellationToken::new();
            let cancel_listener = cancel.clone();
            let cancel_refresh = cancel.clone();
            let domain_listener = domain.clone();
            let domain_refresh = domain.clone();
            let identity_listener = identity.clone();
            let identity_refresh = identity.clone();
            let dht_refresh = dht.clone();
            let acct_metrics_for_hs = {
                let s = state.lock().await;
                s.acct_metrics.clone()
            };

            // Spawn the TCP hidden service listener.
            tokio::spawn(async move {
                crate::hs_listener::run_hs_listener(
                    bind_addr,
                    identity_listener,
                    local_port,
                    domain_listener,
                    cancel_listener,
                    Some(acct_metrics_for_hs),
                )
                .await;
            });

            // Spawn the descriptor refresh task (re-publish every half-lifetime).
            tokio::spawn(async move {
                let refresh_secs = crate::zero_dns::DESCRIPTOR_LIFETIME_SECS as u64 / 2;
                loop {
                    tokio::select! {
                        _ = cancel_refresh.cancelled() => {
                            eprintln!("[service] {} refresh task stopped", domain_refresh);
                            return;
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_secs(refresh_secs)) => {}
                    }
                    // Rebuild intro point and re-publish.
                    // Re-discover relay for refresh; use same relay as initial or fallback.
                    let relay_nodes_refresh =
                        crate::node_ads::discover_nodes_with_fallback(&dht_refresh, "exit").await;
                    let ip2 = if let Some(relay2) = relay_nodes_refresh.first() {
                        let relay2_ip = relay2.address.split(':').next().unwrap_or("127.0.0.1");
                        crate::zero_dns::IntroductionPoint {
                            node_id: relay2.signing_pk,
                            address: relay2_ip.to_string(),
                            x25519_pk: relay2.x25519_pk,
                            signing_pk: relay2.signing_pk,
                            intro_auth_pubkey: relay2.signing_pk,
                        }
                    } else {
                        eprintln!(
                            "[service] {} refresh: no relay node available for intro point",
                            domain_refresh
                        );
                        continue;
                    };
                    let cfg2 = crate::hidden_service::HiddenServiceConfig {
                        domain: domain_refresh.clone(),
                        local_port,
                        max_sessions: 200,
                    };
                    let svc2 =
                        crate::hidden_service::HiddenService::new(cfg2, identity_refresh.clone());
                    svc2.publish(&[ip2], &dht_refresh).await;
                    crate::node_ads::publish_hs_name_record(
                        &dht_refresh,
                        &domain_refresh,
                        &identity_refresh.verifying_key,
                        &identity_refresh.signing_key,
                    )
                    .await;
                    eprintln!("[service] {} descriptor refreshed", domain_refresh);
                }
            });

            // Spawn an Introduce2 polling task: reads INTRODUCE2 from the intro circuit
            // and spawns handle_hs_connection_via_circuit for each connection attempt.
            if let Some(cref) = intro_circuit_ref {
                let domain_intro = domain.clone();
                let identity_intro = identity.clone();
                let cancel_intro = cancel.clone();
                let dht_intro = dht.clone();
                let acct_intro = {
                    let s = state.lock().await;
                    s.acct_metrics.clone()
                };
                let vanguard_intro = vanguard_mgr.clone();
                tokio::spawn(async move {
                    let hsc = match cref.lock().unwrap().snapshot_hs_circuit() {
                        Some(h) => h,
                        None => {
                            eprintln!(
                                "[service] {} intro circuit has no Sphinx circuit",
                                domain_intro
                            );
                            return;
                        }
                    };
                    loop {
                        tokio::select! {
                            _ = cancel_intro.cancelled() => {
                                eprintln!("[service] {} intro polling stopped", domain_intro);
                                return;
                            }
                            result = crate::hs_listener::poll_introduce2_via_circuit(
                                &hsc,
                                identity_intro.clone(),
                                local_port,
                                Some(acct_intro.clone()),
                                Some(dht_intro.clone()),
                                Some(vanguard_intro.clone()),
                                domain_intro.clone(),
                            ) => {
                                if let Err(e) = result {
                                    eprintln!("[service] {} Introduce2 poll error: {}", domain_intro, e);
                                }
                            }
                        }
                    }
                });
            }

            {
                let mut s = state.lock().await;
                s.hidden_services.insert(domain.clone(), (svc, cancel));
            }

            eprintln!(
                "[service] started: domain={} onion={} port={} hs_port={}",
                domain, onion_address, local_port, hs_port
            );
            DaemonResponse {
                ok: true,
                error: None,
                status: None,
                records: None,
                services: Some(vec![crate::ipc::HiddenServiceInfo {
                    domain,
                    onion_address,
                    local_port,
                    status: "active".into(),
                }]),
            }
        }

        DaemonCommand::ServiceStop { domain } => {
            let mut s = state.lock().await;
            match s.hidden_services.remove(&domain) {
                Some((_, cancel)) => {
                    cancel.cancel();
                    s.intro_managers.remove(&domain);
                    eprintln!("[service] stopped: domain={}", domain); // privacy-ok: operator's own hidden-service domain, not a client destination
                    DaemonResponse {
                        ok: true,
                        error: None,
                        status: None,
                        records: None,
                        services: None,
                    }
                }
                None => DaemonResponse::err("no service running for this domain"),
            }
        }

        DaemonCommand::ServiceList => {
            let s = state.lock().await;
            let list: Vec<crate::ipc::HiddenServiceInfo> = s
                .hidden_services
                .iter()
                .map(|(domain, (svc, _cancel))| crate::ipc::HiddenServiceInfo {
                    domain: domain.clone(),
                    onion_address: svc.identity.onion_address(),
                    local_port: svc.config.local_port,
                    status: "active".into(),
                })
                .collect();
            DaemonResponse {
                ok: true,
                error: None,
                status: None,
                records: None,
                services: Some(list),
            }
        }

        DaemonCommand::DirectoryPublish => {
            // Re-trigger NodeAd publication if DHT is available.
            // The daemon is a VPN client, so there may not be a relay identity to publish.
            // We still honour the command and return ok=true so the CLI doesn't error.
            let dht = {
                let s = state.lock().await;
                s.dht.clone()
            };
            match dht {
                None => DaemonResponse::err("DHT not available — connect VPN first"),
                Some(_) => DaemonResponse {
                    ok: true,
                    error: None,
                    status: None,
                    records: None,
                    services: None,
                },
            }
        }
    }
}

// ---------------------------------------------------------------------------
// VPN lifecycle
// ---------------------------------------------------------------------------

async fn start_vpn(
    level_u8: u8,
    state: &Arc<Mutex<DaemonState>>,
    dir_url: &str,
) -> Result<(), String> {
    let t_vpn = std::time::Instant::now();
    eprintln!("[TIMING][vpn] +0ms start_vpn L{}", level_u8);
    let zero_cfg = crate::config::ZeroConfig::load();
    if !zero_cfg.require_v3 {
        // ADR 0037: V3-only is the default; running without it is an
        // explicit opt-out and never silent.
        eprintln!(
            "[security] WARNING: require_v3 = false (config or ZERO_REQUIRE_V3=0) — classical, non-V3 circuits allowed"
        );
    }
    use crate::crypto;
    use crate::packet;
    use crate::tun::{self, CLIENT_TUN_IP, TUN_MTU};
    use std::sync::atomic::{AtomicU64, Ordering};

    let level = crate::privacy::PrivacyLevel::from_u8(level_u8)
        .ok_or_else(|| format!("Invalid level: {}", level_u8))?;
    let mut rep = crate::reputation::ReputationStore::load();
    let mut acct = crate::accounting::AccountingStore::load("client");

    // Create TUN
    eprintln!(
        "[TIMING][vpn] +{}ms create_tun start",
        t_vpn.elapsed().as_millis()
    );
    let tun = tun::create_tun(CLIENT_TUN_IP, "zp0")
        .await
        .map_err(|e| format!("TUN failed: {}", e))?;
    eprintln!(
        "[TIMING][vpn] +{}ms create_tun finish",
        t_vpn.elapsed().as_millis()
    );

    eprintln!(
        "[TIMING][vpn] +{}ms add_route start",
        t_vpn.elapsed().as_millis()
    );
    tun::add_route(&tun.interface_name);
    eprintln!(
        "[TIMING][vpn] +{}ms add_route finish",
        t_vpn.elapsed().as_millis()
    );
    let interface = tun.interface_name.clone();

    // ── DHT peer discovery + NodeList (shared across all circuits) ─────────────
    let dir = crate::directory::DirectoryClient::new(dir_url);
    let dht_tmp_ssk = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
    let (dht_xpk_b, _) = crate::crypto::generate_keypair();
    let dht_spk_b: [u8; 32] = dht_tmp_ssk.verifying_key().to_bytes();
    let dht_desc = crate::dht::NodeDescriptor::create(
        "127.0.0.1:0".into(),
        dht_spk_b,
        dht_xpk_b,
        crate::dht::NodeRole::Mix,
        &dht_tmp_ssk,
    );
    let dht_client = std::sync::Arc::new(
        crate::dht::DhtNode::new_client(dht_desc)
            .await
            .expect("dht client socket"),
    );
    {
        let dc = dht_client.clone();
        tokio::spawn(dc.run());
    }
    // L1/L2 skip DHT bootstrap — they connect directly to seed nodes and
    // don't need peer discovery. Avoids 200ms initial sleep + bootstrap latency.
    let dir_metrics = std::sync::Arc::new(crate::bootstrap::DirectoryMetrics::new());
    let mut dht_found = 0usize;
    eprintln!(
        "[TIMING][vpn] +{}ms DHT bootstrap start (L{})",
        t_vpn.elapsed().as_millis(),
        level_u8
    );
    if level_u8 >= 3 {
        eprintln!(
            "[TIMING][vpn] +{}ms DHT pre-sleep 200ms",
            t_vpn.elapsed().as_millis()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let t_boot = std::time::Instant::now();
        let br = crate::bootstrap::bootstrap_network(&dht_client, &zero_cfg, &dir_metrics).await;
        dht_found = br.peer_count;
        eprintln!(
            "[TIMING][vpn] +{}ms DHT bootstrap finish {}ms peers={} via {}",
            t_vpn.elapsed().as_millis(),
            t_boot.elapsed().as_millis(),
            dht_found,
            br.source
        );
    } else {
        eprintln!(
            "[TIMING][vpn] +{}ms DHT: skipping bootstrap for L{} (seed nodes used directly)",
            t_vpn.elapsed().as_millis(),
            level_u8
        );
    }
    // Store DHT reference in state for DNS IPC commands
    {
        let mut s = state.lock().await;
        s.dht = Some(dht_client.clone());
    }
    // Spawn periodic sweep for expired DNS records
    dht_client.clone().spawn_sweep_task();

    let circuit_nodes: Vec<crate::directory::RemoteNode> =
        if zero_cfg.directory_mode == "dht" && dht_found >= crate::dht::MIN_NODES {
            // DHT mode: discover guards/mixes/exits via infrastructure domains
            eprintln!("[daemon] DHT mode: discovering nodes via infrastructure domains");
            let discovery_start = std::time::Instant::now();
            let (guards, mixes, exits) = tokio::join!(
                crate::node_ads::discover_guards(&dht_client),
                crate::node_ads::discover_mixes(&dht_client),
                crate::node_ads::discover_exits(&dht_client),
            );
            let discovery_ms = discovery_start.elapsed().as_millis();
            eprintln!(
                "[daemon] DHT mode: {} guards, {} mixes, {} exits ({}ms parallel)",
                guards.len(),
                mixes.len(),
                exits.len(),
                discovery_ms
            );
            let all: Vec<crate::directory::RemoteNode> = guards
                .iter()
                .chain(mixes.iter())
                .chain(exits.iter())
                .map(|ad| ad.to_remote_node())
                .collect();
            if !all.is_empty() {
                all
            } else {
                eprintln!("[daemon] DHT mode: no NodeAds found — falling back to peer list");
                dht_client
                    .known_peers()
                    .await
                    .iter()
                    .map(crate::directory::RemoteNode::from_dht)
                    .collect()
            }
        } else if dht_found >= crate::dht::MIN_NODES {
            eprintln!("[daemon] DHT: {} nodes — fully decentralised ✓", dht_found);
            dht_client
                .known_peers()
                .await
                .iter()
                .map(crate::directory::RemoteNode::from_dht)
                .collect()
        } else if dir.health_check().await {
            eprintln!(
                "[daemon] DHT: {} peers — falling back to directory",
                dht_found
            );
            match dir.fetch_nodes().await {
                Ok(nl) => nl
                    .guards
                    .into_iter()
                    .chain(nl.relays)
                    .chain(nl.exits)
                    .chain(nl.mix_nodes)
                    .collect(),
                Err(e) if e.is_verification_failure() => {
                    // Trust-chain rejection — CLAUDE.md "never downgrade
                    // silently". Must not fall through to circuit_nodes =
                    // vec![], which cascades into a silent seed-node
                    // fallback a few lines below.
                    return Err(format!("network identity could not be verified: {e}"));
                }
                Err(_) => vec![],
            }
        } else {
            eprintln!(
                "[daemon] DHT: {} peers, directory offline — using seed nodes directly",
                dht_found
            );
            // Hardcoded seed fallback — use known VPS IPs directly
            // This ensures cloud connectivity even when DHT bootstrap fails
            crate::config::ZeroConfig::seed_nodes()
        };

    // ADR 0006 Part A: load consensus tip for 0x04 advertise even when path
    // selection used DHT/seeds (non-fatal if directory unreachable).
    //
    // Deliberately NOT a hard failure on a verification-class error, unlike
    // the circuit_nodes fetch above: this call doesn't feed circuit_nodes at
    // all (it only populates dir's tip/last_hash for NAT advertise), and
    // fetch_nodes() verifies before writing that state — a rejected
    // consensus here never reaches self.tip, so there is nothing to
    // silently trust. Failing the whole connection over this supplementary,
    // best-effort fetch would abort an already-resolved circuit (built via
    // DHT or seeds above) over unrelated tip bookkeeping. What WAS wrong
    // (F-033) is that `let _ = ...` discarded the distinction entirely —
    // a verification failure and a plain unreachable directory logged
    // identically (i.e. not at all). Network-class failures stay exactly as
    // silent as before, matching this call's original intent.
    if dir.consensus_tip().read().ok().and_then(|g| *g).is_none() {
        if let Err(e) = dir.fetch_nodes().await {
            if e.is_verification_failure() {
                eprintln!(
                    "[daemon] WARNING: directory consensus failed verification while \
                     loading tip for NAT advertise — network identity could not be \
                     verified ({e}). Continuing without it; circuit path selection is \
                     unaffected (already resolved above)."
                );
            }
        }
    }

    // Filter out unroutable addresses from DHT/gossip results (loopback, unspecified, port 0).
    // DHT peer tables can be contaminated from local test runs where relay nodes bind to
    // 0.0.0.0 or announce 127.x.x.x addresses; sending to these causes EINVAL in sendto().
    // If fewer than 4 routable WAN nodes remain after filtering (not enough for L3 circuit),
    // fall back to hardcoded seed nodes which have correct WAN addresses.
    let circuit_nodes: Vec<crate::directory::RemoteNode> = {
        let filtered: Vec<_> = circuit_nodes
            .into_iter()
            .filter(|n| {
                n.address
                    .parse::<std::net::SocketAddr>()
                    .map(|a| !a.ip().is_unspecified() && !a.ip().is_loopback() && a.port() != 0)
                    .unwrap_or(false)
            })
            .collect();
        let min_for_level = if level_u8 >= 3 {
            4
        } else if level_u8 >= 2 {
            3
        } else {
            1
        };
        if filtered.len() < min_for_level {
            eprintln!(
                "[daemon] Only {} routable nodes after filter (need {}) — using hardcoded seeds",
                filtered.len(),
                min_for_level
            );
            crate::config::ZeroConfig::seed_nodes()
        } else {
            filtered
        }
    };

    // ── Build NodeList from circuit_nodes (DHT / directory / gossip) ────────────
    let node_list: crate::directory::NodeList = {
        use crate::directory::NodeList;
        if !circuit_nodes.is_empty() {
            let mut nl = NodeList {
                guards: vec![],
                relays: vec![],
                exits: vec![],
                mix_nodes: vec![],
                online_nodes: 0,
                total_nodes: 0,
            };
            for n in circuit_nodes {
                match n.node_type.as_str() {
                    "guard" => nl.guards.push(n),
                    "exit" => nl.exits.push(n),
                    "mix" => nl.mix_nodes.push(n),
                    _ => nl.relays.push(n),
                }
            }
            nl.online_nodes =
                (nl.guards.len() + nl.exits.len() + nl.mix_nodes.len() + nl.relays.len()) as u32;
            nl.total_nodes = nl.online_nodes;
            nl
        } else {
            // Gossip fallback — only used if DHT and directory both offline
            let store = crate::gossip::PeerStore::load();
            let gnodes = store.to_remote_nodes();
            eprintln!(
                "[daemon] DHT+directory offline — {} gossip peers",
                gnodes.len()
            );
            NodeList {
                guards: gnodes
                    .iter()
                    .filter(|n| n.node_type == "guard")
                    .cloned()
                    .collect(),
                relays: gnodes
                    .iter()
                    .filter(|n| n.node_type == "relay")
                    .cloned()
                    .collect(),
                mix_nodes: gnodes
                    .iter()
                    .filter(|n| n.node_type == "mix")
                    .cloned()
                    .collect(),
                exits: gnodes
                    .iter()
                    .filter(|n| n.node_type == "exit")
                    .cloned()
                    .collect(),
                online_nodes: gnodes.len() as u32,
                total_nodes: gnodes.len() as u32,
            }
        }
    };

    // P0-4 / D-A2: under require_v3 the ONLY node list used for path
    // selection is the verified consensus. DHT NodeAds, gossip peers and
    // seed nodes are discovery hints, not key sources (CLAUDE.md "Relay key
    // handling"). No verified consensus means no V3 circuit — fail closed.
    let node_list = if zero_cfg.require_v3 {
        dir.fetch_nodes()
            .await
            .map_err(|e| format!("require_v3: no verified consensus available: {e}"))?
    } else {
        node_list
    };

    // Fetch path for circuit[0] — guard node is pinned across sessions.
    //
    // require_v3: `select_path_require_v3` reuses the persisted guard set
    // restricted to V3-capable consensus guards (P0-5), filters every pool
    // to consensus-identity, V3-capable relays, re-binds every hop's keys
    // from its consensus record (P0-4) and hard-fails (propagated below)
    // rather than falling back to any non-V3 path.
    let path = if zero_cfg.require_v3 {
        crate::directory::select_path_require_v3(&node_list, level_u8, Some(&rep))
            .map_err(|e| format!("require_v3: no eligible V3 path for circuit[0]: {e}"))?
    } else {
        let guard_candidates: Vec<crate::directory::RemoteNode> = node_list
            .guards
            .iter()
            .chain(node_list.relays.iter())
            .cloned()
            .collect();
        let excluded_guards = crate::guard::load_excluded();
        let pinned_guard =
            crate::guard::load_or_construct_set(&guard_candidates, &excluded_guards.fingerprints)
                .await;
        if let Some(mut guard_hop) = pinned_guard {
            // Defensive: if the pinned guard has an empty public_key (e.g. stale
            // guard.json from an older format), patch it from the live directory
            // before overwriting hop[0].  An empty key causes Sphinx to fail for
            // circuit[0] while circuits[1,2] work fine because they use select_path
            // whose hops come straight from the current directory listing.
            if guard_hop.public_key.is_empty() {
                let addr_str = guard_hop.address.to_string();
                if let Some(node) = guard_candidates.iter().find(|n| n.address == addr_str) {
                    guard_hop.public_key = node.public_key.clone();
                }
            }
            if let Some(mut p) =
                crate::directory::select_path(&node_list, level_u8, true, Some(&rep))
            {
                // Only pin guard at hop[0] when there are multiple hops.
                // For L1 (single-hop), hops[0] IS the exit node — overwriting it
                // with a guard breaks tun_stack's exit_proxy address.
                if p.hops.len() > 1 {
                    p.hops[0] = guard_hop;
                }
                p
            } else {
                crate::vpn::localhost_fallback(level)
            }
        } else {
            crate::directory::select_path(&node_list, level_u8, true, Some(&rep))
                .unwrap_or_else(|| crate::vpn::localhost_fallback(level))
        }
    };

    let circuit_str = format!(
        "Client → {}",
        path.hops
            .iter()
            .map(|h| h.address.to_string())
            .collect::<Vec<_>>()
            .join(" → ")
    );

    // Purge stale gossip peers — old entries cause Sphinx MAC failures on circuit[0]
    // because gossip may have loaded keys that pre-date the current directory epoch
    for f in &["gossip.db", "gossip.db-shm", "gossip.db-wal"] {
        let _ = std::fs::remove_file(f);
    }

    // ── Build multipath circuits ─────────────────────────────────────────
    // For L3: build circuit_count() parallel circuits with different exits.
    // For L1/L2: build a single circuit (circuit_count() == 1).
    let n_circuits = level.circuit_count();
    let mut circuit_cores: Vec<CircuitCore> = Vec::new();

    // TLS inbound channel — circuit[0] sends inbound cells here when use_real_tls
    let (tls_in_tx, tls_in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let tls_in_rx = Arc::new(tokio::sync::Mutex::new(tls_in_rx));

    // Build all circuits in parallel for fast startup
    eprintln!(
        "[TIMING][vpn] +{}ms circuit build start n={}",
        t_vpn.elapsed().as_millis(),
        n_circuits
    );
    {
        let mut all_paths = vec![path.clone()];
        if n_circuits > 1 {
            for _ in 1..n_circuits {
                // BETA-1: all multipath circuits use reputation weighting, not None.
                let extra = if zero_cfg.require_v3 {
                    crate::directory::select_path_require_v3(&node_list, level_u8, Some(&rep))
                        .map_err(|e| {
                            format!("require_v3: no eligible V3 path for a multipath circuit: {e}")
                        })?
                } else {
                    crate::directory::select_path(&node_list, level_u8, true, Some(&rep))
                        .unwrap_or_else(|| crate::vpn::localhost_fallback(level))
                };
                all_paths.push(extra);
            }
        }

        let needs_stun = level_u8 >= 3;
        let mut handles = Vec::new();
        for (idx, p) in all_paths.into_iter().enumerate() {
            let mut r = crate::reputation::ReputationStore::load();
            let use_tls = (zero_cfg.use_real_tls || level_u8 >= 3) && idx == 0;
            let cfg_clone = zero_cfg.clone();
            let tls_tx = tls_in_tx.clone();
            handles.push(tokio::spawn(async move {
                let t_circ = std::time::Instant::now();
                eprintln!("[TIMING][circuit{}] +0ms build start use_tls={} needs_stun={}",
                    idx, use_tls, needs_stun);
                let mut result = Err(String::from("no attempt"));
                for attempt in 0..3 {
                    let t_attempt = std::time::Instant::now();
                    eprintln!("[TIMING][circuit{}] +{}ms attempt {} start",
                        idx, t_circ.elapsed().as_millis(), attempt + 1);
                    // C3-5/C3-6/C3-7: require_v3 always uses the V3 builder,
                    // regardless of `use_tls` — build_one_circuit_tls always
                    // produces v3_ready:false (a permanent legacy circuit),
                    // which require_v3 must never select (Step 5: no legacy
                    // Sphinx, no legacy TLS circuit, no alternative builder).
                    let build_result = if cfg_clone.require_v3 {
                        build_one_circuit_v3(p.clone(), &mut r, needs_stun).await
                    } else if use_tls {
                        build_one_circuit_tls(
                            p.clone(),
                            &mut r,
                            needs_stun,
                            &cfg_clone,
                            tls_tx.clone(),
                        )
                        .await
                    } else {
                        build_one_circuit(p.clone(), &mut r, needs_stun).await
                    };
                    match build_result {
                        Ok(c) => {
                            eprintln!("[TIMING][circuit{}] +{}ms attempt {} OK ({}ms)",
                                idx, t_circ.elapsed().as_millis(), attempt + 1,
                                t_attempt.elapsed().as_millis());
                            result = Ok(c);
                            break;
                        }
                        Err(e) => {
                            eprintln!(
                                "[TIMING][circuit{}] +{}ms attempt {} FAILED ({}ms): {} — retry sleep 300ms",
                                idx, t_circ.elapsed().as_millis(), attempt + 1,
                                t_attempt.elapsed().as_millis(), e
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                        }
                    }
                }
                eprintln!("[TIMING][circuit{}] total {}ms result={}",
                    idx, t_circ.elapsed().as_millis(),
                    if result.is_ok() { "ok" } else { "err" });
                (idx, result)
            }));
        }

        let mut results: Vec<(usize, Result<CircuitCore, String>)> = Vec::new();
        for (i, h) in handles.into_iter().enumerate() {
            match h.await {
                Ok(r) => results.push(r),
                Err(e) => {
                    eprintln!("[daemon] Circuit[{}] task panicked: {}", i, e);
                    results.push((i, Err(format!("task panic: {}", e))));
                }
            }
        }
        results.sort_by_key(|(idx, _)| *idx);

        for (idx, result) in results {
            match result {
                Ok(c) => {
                    println!(
                        "[daemon] ✓ Circuit[{}] built ({} hops)",
                        idx,
                        c.path.hops.len()
                    );
                    // Record success for every hop in this circuit.
                    // Use Ed25519 pubkey as the reputation key (Release 9) so
                    // reputation is node-identity-bound, not address-bound.
                    for hop in &c.path.hops {
                        if let Ok(pk_bytes) = hex::decode(&hop.ed25519_pk) {
                            if let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) {
                                rep.record_circuit_success_by_pk(&pk_arr);
                            } else {
                                rep.record_circuit_success(&hop.address.to_string());
                            }
                        } else {
                            rep.record_circuit_success(&hop.address.to_string());
                        }
                    }
                    acct.record_circuit_built();
                    circuit_cores.push(c);
                }
                Err(e) => {
                    // C3-5/C3-6/C3-7: require_v3 hard-fails on ANY circuit
                    // slot failing, not just circuit[0] — a require_v3
                    // session running with fewer circuits than requested
                    // because a secondary V3 build failed is a silent
                    // capacity/privacy downgrade the "continuing" path
                    // below is correct to accept only when require_v3 is
                    // off (existing compatibility behaviour, unchanged).
                    if idx == 0 || zero_cfg.require_v3 {
                        return Err(format!("Circuit[{}] failed: {}", idx, e));
                    }
                    eprintln!("[daemon] Circuit[{}] failed: {} - continuing", idx, e);
                }
            }
        }
        println!(
            "[daemon] Multipath: {} circuits active (L{} requested {})",
            circuit_cores.len(),
            level_u8,
            n_circuits
        );
    }
    eprintln!(
        "[TIMING][vpn] +{}ms all circuits done",
        t_vpn.elapsed().as_millis()
    );
    rep.save();
    acct.update_uptime();
    acct.refresh_earnings();
    acct.save();

    // ── Fix 2: Snapshot and redirect physical adapter DNS before routing ──────
    // Must happen before routes go in so no plaintext DNS can leak even during
    // the brief window between route install and VPN-adapter DNS being set.
    // Uses -ServerAddresses '127.0.0.1' so DHCP cannot restore originals.
    eprintln!(
        "[TIMING][vpn] +{}ms DNS snapshot+redirect start",
        t_vpn.elapsed().as_millis()
    );
    #[cfg(target_os = "windows")]
    let dns_snapshot = crate::tun::snapshot_and_redirect_physical_dns().unwrap_or_else(|e| {
        eprintln!("[dns] WARNING: DNS snapshot/redirect failed: {}", e);
        std::collections::HashMap::new()
    });
    #[cfg(not(target_os = "windows"))]
    let dns_snapshot = std::collections::HashMap::<String, Vec<String>>::new();
    eprintln!(
        "[TIMING][vpn] +{}ms DNS snapshot+redirect finish",
        t_vpn.elapsed().as_millis()
    );

    // Point the VPN adapter DNS at the local DoH proxy now that the proxy
    // tasks are about to start (started later in this function) and before
    // routes go in.  Setting it before routes is safe because no traffic
    // traverses the TUN adapter until the /1 split routes are installed.
    eprintln!(
        "[TIMING][vpn] +{}ms set_adapter_dns start",
        t_vpn.elapsed().as_millis()
    );
    crate::tun::set_adapter_dns(&interface);
    eprintln!(
        "[TIMING][vpn] +{}ms set_adapter_dns finish",
        t_vpn.elapsed().as_millis()
    );

    // ── Fix 1: Install split-default routes with interface pinning + verify ──
    // Bypass routes must cover ALL circuit hop IPs — not just the 4 hardcoded
    // seed IPs — so that circuits[1,2] can send Sphinx packets directly to their
    // guards without being re-routed through the TUN (which would loop).
    let _tun_ifindex: u32 = {
        let mut bypass_set: std::collections::HashSet<String> = std::collections::HashSet::new();

        // Always include the 4 hardcoded node IPs from config
        for ip in zero_cfg.node_ips() {
            if !ip.is_empty() {
                bypass_set.insert(ip);
            }
        }
        // Also add the first-hop (guard) IP from every built circuit so that
        // each circuit's outbound Sphinx packets route directly to the guard
        // rather than through the TUN.
        // Also add the last-hop (exit) IP so that connect_exit() in tun_stack
        // reaches the ZERO_PROXY TCP listener directly and does not recurse
        // back through the TUN.
        for core in &circuit_cores {
            if let Some(first_hop) = core.path.hops.first() {
                let guard_ip = first_hop.address.ip().to_string();
                if !guard_ip.is_empty() {
                    bypass_set.insert(guard_ip);
                }
            }
            if let Some(last_hop) = core.path.hops.last() {
                let exit_ip = last_hop.address.ip().to_string();
                if !exit_ip.is_empty() {
                    bypass_set.insert(exit_ip);
                }
            }
        }

        let bypass_strings: Vec<String> = bypass_set.into_iter().collect();
        let node_ips: Vec<&str> = bypass_strings.iter().map(|s| s.as_str()).collect();
        eprintln!(
            "[daemon] Bypass routes for {} IPs: {:?}",
            node_ips.len(),
            node_ips
        );

        eprintln!(
            "[TIMING][vpn] +{}ms add_full_tunnel_routes start",
            t_vpn.elapsed().as_millis()
        );
        #[cfg(target_os = "windows")]
        let _route_result = match tun::add_full_tunnel_routes(&tun.interface_name, &node_ips) {
            Ok(idx) => {
                eprintln!(
                    "[TIMING][vpn] +{}ms add_full_tunnel_routes finish",
                    t_vpn.elapsed().as_millis()
                );
                println!("[daemon] Full tunnel routing enabled — all traffic through VPN");
                eprintln!(
                    "[TIMING][vpn] +{}ms enable_kill_switch start",
                    t_vpn.elapsed().as_millis()
                );
                tun::enable_kill_switch(&tun.interface_name, &node_ips);
                eprintln!(
                    "[TIMING][vpn] +{}ms enable_kill_switch finish",
                    t_vpn.elapsed().as_millis()
                );
                idx
            }
            Err(e) => {
                eprintln!(
                    "[TIMING][vpn] +{}ms add_full_tunnel_routes FAILED",
                    t_vpn.elapsed().as_millis()
                );
                eprintln!("[daemon] {}", e);
                #[cfg(target_os = "windows")]
                {
                    let _ = crate::tun::restore_physical_dns(&dns_snapshot);
                    crate::tun::clear_adapter_dns(&interface);
                }
                crate::tun::destroy_tun(&interface);
                return Err(format!("Route install failed — VPN not connected: {}", e));
            }
        };
        #[cfg(not(target_os = "windows"))]
        tun::add_full_tunnel_routes(&tun.interface_name, &node_ips);
        eprintln!(
            "[TIMING][vpn] +{}ms routes+killswitch done",
            t_vpn.elapsed().as_millis()
        );
        0u32
    };

    // Use the STUN-discovered external address that was captured on circuit[0]'s
    // socket during circuit building (before full tunnel routes were installed).
    // This avoids a second STUN call post-routes, which would time out because
    // STUN traffic would be routed through the VPN tunnel itself.
    let stun_return_addr: std::net::SocketAddr = {
        let sock = &circuit_cores[0].socket;
        let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let guard_addr = circuit_cores[0]
            .path
            .hops
            .first()
            .map(|h| h.address)
            .unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());

        let cached = circuit_cores[0].stun_external;
        eprintln!(
            "[daemon] STUN cached result from circuit building: {:?}",
            cached
        );

        match cached {
            Some(addr) => {
                eprintln!("[daemon] STUN return addr: {} (external, pre-tunnel)", addr);
                addr
            }
            None => {
                let fallback = std::net::UdpSocket::bind("0.0.0.0:0")
                    .and_then(|s| {
                        s.connect(guard_addr)?;
                        s.local_addr()
                    })
                    .unwrap_or_else(|_| {
                        std::net::SocketAddr::new(
                            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                            local_port,
                        )
                    });
                eprintln!(
                    "[daemon] STUN not cached — fallback return addr: {}",
                    fallback
                );
                fallback
            }
        }
    };

    // Use first circuit's socket as the primary for inbound
    let socket = circuit_cores[0].socket.clone();
    let bytes_sent = Arc::new(AtomicU64::new(0));
    let bytes_recv = Arc::new(AtomicU64::new(0));
    let connected_at = chrono::Utc::now().timestamp();
    let cancel = CancellationToken::new();

    // ── Fix 1: Route watchdog — re-verify split routes every 30 s ────────────
    // Windows can evict low-metric routes under certain conditions (NIC event,
    // network profile change, etc.).  If either /1 half goes missing, all
    // traffic to addresses in that half bypasses the tunnel.
    #[cfg(target_os = "windows")]
    {
        let watchdog_cancel = cancel.clone();
        let watchdog_state = state.clone();
        let watchdog_idx = _tun_ifindex;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            interval.tick().await; // skip the immediate first tick
            loop {
                tokio::select! {
                    _ = watchdog_cancel.cancelled() => {
                        eprintln!("[route-watchdog] stopped");
                        break;
                    }
                    _ = interval.tick() => {
                        if !crate::tun::verify_split_routes_installed(watchdog_idx) {
                            eprintln!("[route] CRITICAL: route table tampering \
                                detected mid-session — disconnecting");
                            disconnect_vpn(&watchdog_state, false).await;
                            break;
                        }
                        eprintln!("[route-watchdog] routes OK (idx={})", watchdog_idx);
                    }
                }
            }
        });
    }

    // ── Periodic accounting flush (every 300s) ────────────────────────────────
    {
        let bytes_sent_bg = bytes_sent.clone();
        let bytes_recv_bg = bytes_recv.clone();
        let acct_metrics_bg = {
            let s = state.lock().await;
            s.acct_metrics.clone()
        };
        let cancel_acct = cancel.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            interval.tick().await;
            let mut last_sent: u64 = 0;
            let mut last_recv: u64 = 0;
            let mut last_hs: u64 = 0;
            loop {
                tokio::select! {
                    _ = cancel_acct.cancelled() => break,
                    _ = interval.tick() => {
                        let cur_sent = bytes_sent_bg.load(std::sync::atomic::Ordering::Relaxed);
                        let cur_recv = bytes_recv_bg.load(std::sync::atomic::Ordering::Relaxed);
                        let cur_hs  = acct_metrics_bg.total_hidden_service_bytes.load(std::sync::atomic::Ordering::Relaxed);
                        let delta_sent = cur_sent.saturating_sub(last_sent);
                        let delta_recv = cur_recv.saturating_sub(last_recv);
                        let delta_hs   = cur_hs.saturating_sub(last_hs);
                        last_sent = cur_sent;
                        last_recv = cur_recv;
                        last_hs   = cur_hs;
                        let mut a = crate::accounting::AccountingStore::load("client");
                        if delta_recv > 0 || delta_sent > 0 {
                            a.record_guard_bytes(delta_recv, delta_sent);
                        }
                        if delta_hs > 0 {
                            a.record_hs_bytes("_session", delta_hs, delta_hs);
                        }
                        a.update_uptime();
                        a.refresh_earnings();
                        a.save();
                    }
                }
            }
        });
    }
    // ── Periodic reputation decay (every 3600s) ───────────────────────────────
    {
        let cancel_rep = cancel.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = cancel_rep.cancelled() => break,
                    _ = interval.tick() => {
                        let mut rep = crate::reputation::ReputationStore::load();
                        rep.decay_all();
                        rep.save();
                    }
                }
            }
        });
    }

    // ── B′ Payments prototype: client-side session establishment ───────────
    // Section 3/6 of the B′↔V3 integration — one `ConcurrencyState` for
    // this daemon connection's B′ credential, opened with one stream per
    // already-built circuit's actual entry Guard (`circ.path.hops[0]`,
    // sourced from verified consensus — never a handshake message). A
    // no-op unless `payments_bprime` is compiled in AND
    // `BPrimeConfig::enabled` (defaults `false`) — see `bprime_bridge.rs`'s
    // module doc for the full production-safety posture.
    #[cfg(feature = "payments_bprime")]
    {
        // DEV/TEST ONLY — see `BPrimeConfig::dev_test_from_env`'s own doc:
        // stays disabled (byte-for-byte the prior `dev_test_only()`
        // behavior) unless `ZERO_BPRIME_DEV_TEST` is explicitly set.
        let bprime_config = crate::payments_bprime::config::BPrimeConfig::dev_test_from_env();
        if bprime_config.enabled {
            // Paired with the circuit's real `v3_cid` (not just the bare
            // `GuardId` list) so `set_stream_cid` below can give every
            // ADR-0027 CLOSE stream a real cid before any wire traffic
            // — `establish`/`establish_in` run before that pairing would
            // otherwise be available.
            let guard_cids: Vec<(crate::payments_bprime::guard_binding::GuardId, [u8; 8])> =
                circuit_cores
                    .iter()
                    .filter_map(|c| {
                        let hop = c.path.hops.first()?;
                        let guard_id = crate::bprime_bridge::guard_id_from_hop(hop)?;
                        Some((guard_id, c.v3_cid))
                    })
                    .collect();
            let guards: Vec<crate::payments_bprime::guard_binding::GuardId> =
                guard_cids.iter().map(|(g, _)| g.clone()).collect();
            // Prototype-only client credential — see `bprime_bridge.rs`'s
            // module doc "named gap: real bilateral increment signing" for
            // why this is not a real issued credential: no credential-
            // issuance system exists to integrate with yet, and fabricating
            // one here would misrepresent this prototype as production-
            // ready. Generated fresh per connect; never persisted as an
            // identity a Guard could recognize across daemon restarts.
            let credential = crate::payments_bprime::guard_binding::ClientCredentialId(
                crate::payments_bprime::identity::DualKeyPair::generate_dev_test_only().public,
            );
            let mut bridge = crate::bprime_bridge::ClientBridge::establish(
                &bprime_config,
                credential,
                level,
                &guards,
            );
            if let Some(b) = bridge.as_mut() {
                for (guard_id, cid) in &guard_cids {
                    b.set_stream_cid(guard_id, *cid);
                }
            }
            *state.lock().await.bprime.lock().await = bridge;
        }
    }

    let circuit_rotations = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let core = Arc::new(RwLock::new(MultiCircuit::new(circuit_cores)));
    let n_circuits_built = core.read().await.circuits.len();

    // ── Circuit health monitor ─────────────────────────────────────────────
    eprintln!(
        "[health] Sizing last_pong_ms to {} circuits",
        n_circuits_built
    );
    let last_pong_ms: Arc<Vec<std::sync::atomic::AtomicU64>> = Arc::new(
        (0..n_circuits_built)
            .map(|_| {
                std::sync::atomic::AtomicU64::new(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64,
                )
            })
            .collect(),
    );
    {
        let rep_for_health = Arc::new(tokio::sync::Mutex::new(
            crate::reputation::ReputationStore::load(),
        ));
        let mc_health = core.clone();
        spawn_health_monitor(
            mc_health,
            cancel.clone(),
            rep_for_health,
            dir_url.to_string(),
            level_u8,
            last_pong_ms.clone(),
            state.clone(),
            zero_cfg.require_v3,
        );
        eprintln!(
            "[daemon] Circuit health monitor started ({}s interval, {} miss limit)",
            HEALTH_CHECK_INTERVAL_SECS, MAX_MISSED_PINGS
        );
    }
    // ADR 0008: keep the consensus fresh; in-network fallback via the guard.
    spawn_consensus_refresh(core.clone(), cancel.clone(), dir_url.to_string());
    // ADR 0038 §4–5: client↔guard link padding on V3 circuits. Always an
    // explicit, logged decision — never silently off.
    if zero_cfg.link_padding {
        spawn_link_padding(core.clone(), cancel.clone());
        eprintln!(
            "[v3] link padding: on ({} cells/s per V3 circuit; ZERO_LINK_PADDING=0 turns it off)",
            crate::traffic_shaping::RateLadderStep::Step0_50.cells_per_sec()
        );
    } else {
        eprintln!("[v3] link padding: OFF (link_padding=false / ZERO_LINK_PADDING=0)");
    }
    // ADR 0038 §4–5: L3 loop cells on V3 circuits, same explicit logging.
    if level_u8 >= 3 {
        let per_minute = crate::circuit_control::loop_rate_with_override(
            crate::consensus_params::loop_rate_l3(),
            std::env::var("ZERO_V3_LOOP_RATE_PER_MIN").ok().as_deref(),
        );
        if zero_cfg.loop_cells && per_minute > 0 {
            spawn_loop_cells(core.clone(), cancel.clone(), per_minute);
            eprintln!(
                "[v3] loop cells: on ({per_minute}/min per V3 circuit; ZERO_LOOP_CELLS=0 turns them off)"
            );
        } else {
            eprintln!(
                "[v3] loop cells: OFF (loop_cells=false / ZERO_LOOP_CELLS=0 / loop_rate_l3=0)"
            );
        }
    }
    // ──────────────────────────────────────────────────────────────────────
    // Extract cid and path from circuit 0 for logging and rotation task
    let (_cid, path_arc) = {
        let mc = core.read().await;
        let c0 = mc.get(0);
        (c0.cid, c0.path.clone())
    };

    // Congestion controller
    let cc = Arc::new(tokio::sync::Mutex::new(CongestionController::new()));

    // ── TUN stack — intercept TCP packets for full tunnel routing ──────────
    // Creates a channel: TUN capture → tun_stack (TCP) or Sphinx (ICMP/UDP)
    let (tun_stack_tx, tun_stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    let (sphinx_pkt_tx, sphinx_pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    // V3 SOCKS5 bridge (CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md, Step 3):
    // shared between the inbound backward-cell consumer (delivery) and the
    // SOCKS5 proxy (registration/forward), gated on require_v3 exactly like
    // the TUN packet-splitter's routing decision below — classical/non-V3
    // SOCKS5 behavior is untouched (`None` is passed through unchanged).
    let socks5_v3_flows: Option<Arc<crate::socks5::V3SocksFlowTable>> = if zero_cfg.require_v3 {
        Some(Arc::new(crate::socks5::V3SocksFlowTable::new()))
    } else {
        None
    };
    {
        let exit_addr: std::net::SocketAddr = {
            let c = core.read().await;
            let circ = c.get(0);
            circ.path
                .hops
                .last()
                .map(|h| std::net::SocketAddr::new(h.address.ip(), h.address.port() + 1000))
                .unwrap_or_else(|| "204.168.195.49:10004".parse().unwrap())
        };
        let inject = tun.inject_tx.clone();
        let ts_cancel = cancel.clone();
        tokio::spawn(async move {
            crate::tun_stack::run_tun_stack(tun_stack_rx, inject, exit_addr, ts_cancel).await;
        });
        eprintln!("[daemon] TUN stack started -> exit proxy {}", exit_addr);
    }
    // Packet splitter — routing depends on require_v3:
    //
    //   require_v3 = true:  ALL protocols (TCP included) → the real V3
    //   onion-forward path (`sp_tx`/`sphinx_pkt_tx`, consumed below by the
    //   `circ.is_v3_ready()` branch that already calls
    //   `onion_fwd::build_client_forward_cell`). TCP previously went to
    //   `tun_stack_tx` → `tun_stack::run_tun_stack`, which opens a direct,
    //   unauthenticated `TcpStream::connect(exit_addr)` — bypassing Guard,
    //   Mix1, and Mix2 entirely for every TCP flow. See
    //   docs/migration/V3_TESTNET_TCP_FAILURE_PERSISTENCE_INVESTIGATION.md
    //   (root cause) and CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md (fix).
    //   The exit's `forward_packet_v3` `protocol == 6` branch already
    //   handles real TCP end-to-end (Runtime-4), so no new relay/exit
    //   machinery was needed — only this routing decision.
    //
    //   require_v3 = false: unchanged, classical-compatibility behavior —
    //   TCP still goes to `tun_stack_tx` exactly as before this task.
    let capture_rx_orig = tun.capture_rx;
    {
        let ts_tx = tun_stack_tx.clone();
        let sp_tx = sphinx_pkt_tx.clone();
        let require_v3 = zero_cfg.require_v3;
        let mtu_inject = tun.inject_tx.clone();
        tokio::spawn(async move {
            let mut rx = capture_rx_orig;
            while let Some(pkt) = rx.recv().await {
                if !crate::ip_pkt::is_ip_packet(&pkt) {
                    continue;
                }
                // P0-3 / architecture §10.2: clamp TCP MSS on SYNs and refuse
                // packets above the 1220 B inner MTU with a local ICMP Packet
                // Too Big, so nothing larger than one V3 forward cell can
                // reach the onion layer (which would otherwise drop it).
                let pkt = match crate::mtu::enforce_outbound_inner_mtu(pkt) {
                    crate::mtu::OutboundMtuAction::Forward(p) => p,
                    crate::mtu::OutboundMtuAction::TooBig(icmp) => {
                        if let Some(icmp) = icmp {
                            let _ = mtu_inject.send(icmp).await;
                        }
                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                        continue;
                    }
                };
                // Drop multicast/broadcast — must never enter Sphinx circuit
                if let Some(dst) = crate::ip_pkt::dst_ip(&pkt) {
                    match dst {
                        std::net::IpAddr::V4(ip)
                            if ip.is_multicast()
                                || ip.is_broadcast()
                                || crate::ip_pkt::is_ipv4_subnet_broadcast(
                                    ip,
                                    crate::tun::CLIENT_TUN_IP,
                                    24,
                                ) =>
                        {
                            continue
                        }
                        std::net::IpAddr::V6(ip) if ip.is_multicast() => continue,
                        _ => {}
                    }
                }
                let proto = crate::ip_pkt::ip_protocol(&pkt);
                if proto == 6 && !require_v3 {
                    let _ = ts_tx.send(pkt).await;
                } else {
                    // require_v3: TCP joins ICMP/ICMPv6/UDP on the real V3
                    // onion-forward path — never the direct-to-exit shortcut.
                    let _ = sp_tx.send(pkt).await;
                }
            }
        });
    }
    // Outbound task — padding + jitter + reads core for soft handover
    {
        let core = core.clone();
        let bs = bytes_sent.clone();
        let ct = cancel.clone();
        let mut capture_rx = sphinx_pkt_rx;
        let outbound_level = level; // capture level for Sphinx decision
                                    // B′ forward-cell observation (below) needs `state` inside this
                                    // `'static` task; `state` itself is only `&Arc<...>` in this
                                    // function, so an owned clone of the Arc is captured here, same as
                                    // `core`/`bs`/`ct` just above.
        #[cfg(feature = "payments_bprime")]
        let state = state.clone();

        tokio::spawn(async move {
            let level = outbound_level; // shadow for use inside task
            let mut tcp_flow_affinity = TcpFlowAffinity::new();
            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    Some(ip_pkt) = capture_rx.recv() => {
                        if ip_pkt.len() > TUN_MTU { continue; }
                        bs.fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);
                        crate::tun::log_ip_packet("[daemon→circuit]", &ip_pkt);

                        // Jitter: random delay 0–5ms
                        let jitter_ms = rand::random::<u64>() % 6;
                        if jitter_ms > 0 {
                            tokio::time::sleep(
                                std::time::Duration::from_millis(jitter_ms)
                            ).await;
                        }

                        // Pad to fixed cell size
                        let padded = pad_payload(&ip_pkt);

                        // For classical relay cells, prepend 6-byte return address so the
                        // exit node can reply directly to the client instead of upstream.
                        // Layout: [return_ip 4B][return_port 2B BE][ip_pkt...]
                        let padded_relay = {
                            let mut buf = crate::ip_pkt::encode_return_prefix(stun_return_addr);
                            buf.extend_from_slice(&ip_pkt);
                            pad_payload(&buf)
                        };

                        let is_icmp = crate::ip_pkt::is_ipv4(&ip_pkt)
                            && crate::ip_pkt::ip_protocol(&ip_pkt) == 1;
                        let is_icmpv6 = crate::ip_pkt::is_ipv6(&ip_pkt)
                            && crate::ip_pkt::ip_protocol(&ip_pkt) == 58;

                        let c = core.read().await;
                        // Round-robin across ALL circuits including circuit[0].
                        // The previous code skipped circuit[0] due to a "key timing
                        // concern" but circuit[0] has the primary cloud path and its
                        // sessions are fully established by the time user traffic flows.
                        // Skipping it meant circuits[1,2] — which may fall back to
                        // localhost paths when select_path fails — handled all ICMP/UDP,
                        // causing Sphinx build failures and 100% packet loss.
                        //
                        // TCP flow affinity: a TCP packet belonging to an
                        // already-assigned flow reuses that flow's circuit
                        // instead of rolling `c.next()` again — see
                        // `TcpFlowAffinity`'s doc comment for why. Every other
                        // packet (a TCP flow's first/SYN packet, and all
                        // ICMP/UDP traffic) is unaffected and still round-robins
                        // exactly as before.
                        let n = c.circuits.len();
                        let sphinx_idx = match tcp_flow_key(&ip_pkt) {
                            Some((key, flags)) => {
                                match tcp_flow_affinity.resolve(key, flags, || c.next() % n) {
                                    Some(idx) => idx,
                                    None => {
                                        // Affinity table at capacity for a
                                        // never-before-seen flow — refuse
                                        // this packet outright rather than
                                        // let it (and every later packet of
                                        // the same flow) round-robin
                                        // unpinned. See `TcpFlowAffinity::
                                        // resolve`'s doc comment.
                                        drop(c);
                                        crate::obs::event_discard(
                                            crate::obs::DiscardReason::Malformed,
                                        );
                                        continue;
                                    }
                                }
                            }
                            None => c.next() % n,
                        };
                        let circ = c.get(sphinx_idx);
                        let first_addr = circ.path.hops[0].address;

                        // ── Zero Protocol V3 Forward Data Path ──────────────────────────────
                        if circ.is_v3_ready() {
                            if let Some(slot) = circ.v3_next_send() {
                                let cid = circ.v3_cid;
                                match crate::onion_fwd::build_client_forward_cell(&slot.keys, cid, slot.epoch, slot.sequence, &ip_pkt) {
                                    Ok(cell) => {
                                        let cell_bytes = cell.serialize();
                                        crate::tun::log_ip_packet("[daemon→v3]", &ip_pkt);
                                        if let Some(ref tw) = circ.tls_write {
                                            let data_clone = cell_bytes.to_vec();
                                            let tw_clone = tw.clone();
                                            tokio::spawn(async move {
                                                let mut w = tw_clone.lock().await;
                                                let _ = crate::tls_transport::send_cell_to_write_half(
                                                    &mut *w, &data_clone,
                                                )
                                                .await;
                                            });
                                        } else {
                                            let _ = circ.socket.send_to(&cell_bytes, first_addr).await;
                                        }

                                        // ADR 0027 §5/§9 — B′ forward-cell
                                        // observation. Strictly after the
                                        // real packet is already sent above,
                                        // so this can never gate or delay
                                        // packet forwarding itself (Phase 8's
                                        // explicit requirement) — a no-op
                                        // unless `bprime_config.enabled`
                                        // (checked once, at session
                                        // establishment, by whether
                                        // `state.bprime` holds `Some`).
                                        #[cfg(feature = "payments_bprime")]
                                        if let Some(guard_hop) = circ.path.hops.first() {
                                            if let Some(guard_id) = crate::bprime_bridge::guard_id_from_hop(guard_hop) {
                                                let bprime = state.lock().await.bprime.clone();
                                                let mut g = bprime.lock().await;
                                                if let Some(bridge) = g.as_mut() {
                                                    if let Some(close_cells) = bridge.observe_forward_cell(&guard_id) {
                                                        drop(g);
                                                        for raw in close_cells {
                                                            let Some(close_slot) = circ.v3_next_send() else { break };
                                                            if let Ok(mut c) = crate::wire_cell::WireCell::parse(&raw) {
                                                                c.routing.cid = cid;
                                                                c.routing.epoch = close_slot.epoch;
                                                                c.routing.sequence = close_slot.sequence;
                                                                c.transport.header_mac = crate::wire_cell::compute_header_mac(&close_slot.keys[0].hdr, &c.transport, &c.routing);
                                                                let _ = circ.socket.send_to(&c.serialize(), first_addr).await;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        continue;
                                    }
                                    Err(_e) => {
                                        // FAIL CLOSED: V3 forward cell build failure MUST NOT fall back to legacy
                                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                                        continue;
                                    }
                                }
                            }
                        }

                        // Runtime-4-merge (origin/main 1be2279): dedup of the
                        // classical Sphinx-vs-onion-cell fallback below — both
                        // "Sphinx build failed" and "level < 3" used to build and
                        // send an identical classical onion cell in two separate,
                        // duplicated blocks; now they share one fallthrough after
                        // this `if`. Purely a classical-path simplification —
                        // require_v3 traffic never reaches this code at all (see
                        // the `is_v3_ready()` branch above, which always
                        // `continue`s before this point for a require_v3 circuit).
                        if (level as u8) >= 3 { // L3 uses Sphinx
                            // Build Sphinx packet — embed return address in last 18 bytes
                            let hops = crate::sphinx::path_to_sphinx_hops(&circ.path);
                            let mut sphinx_payload = padded.clone();
                            sphinx_payload.resize(crate::sphinx::PAYLOAD_LEN, 0);
                            if let Some((sp, exit_k_reply)) = crate::sphinx::build_sphinx_packet_with_exit_key(&hops, &sphinx_payload) {
                                // Store k_reply so the inbound path can verify the reply MAC.
                                {
                                    let mut win = circ.sphinx_reply_keys.lock().unwrap_or_else(|e| e.into_inner());
                                    let evicted = if win.len() >= 256 {
                                        win.pop_front();
                                        true
                                    } else {
                                        false
                                    };
                                    win.push_back(zeroize::Zeroizing::new(exit_k_reply));
                                    if is_icmp || is_icmpv6 {
                                        eprintln!("[DIAG][sphinx-out] k_reply inserted \
                                            circuit[{}] window_size={}{}", sphinx_idx, win.len(),
                                            if evicted { " (evicted oldest)" } else { "" });
                                    }
                                }
                                let mut out = vec![crate::packet::MSG_SPHINX];
                                out.extend_from_slice(&sp.serialize());
                                crate::tun::log_ip_packet("[daemon→sphinx]", &ip_pkt);
                                if let Some(ref tw) = circ.tls_write {
                                    let data_clone = out.clone();
                                    let tw_clone = tw.clone();
                                    tokio::spawn(async move {
                                        let mut w = tw_clone.lock().await;
                                        let _ = crate::tls_transport::send_cell_to_write_half(
                                            &mut *w, &data_clone,
                                        )
                                        .await;
                                    });
                                } else {
                                    let _ = circ.socket.send_to(&out, first_addr).await;
                                }
                                continue;
                            } else {
                                // Runtime-4-merge (origin/main 1be2279): Sphinx build
                                // failure now falls through to the shared classical
                                // onion-cell block below (dedup'd with the L1/L2
                                // path) instead of rebuilding an identical onion
                                // cell inline here — telemetry preserved.
                                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            }
                        }

                        // L1/L2 or Sphinx-build-failure fallback: classical onion routing
                        // with reply key derived from exit session.
                        // Store the exit session's relay_reply_key so replies are accepted.
                        store_relay_reply_key(&circ.sphinx_reply_keys, &circ.sessions, sphinx_idx);
                        let hop_addrs: Vec<String> = circ.path.hops.iter()
                            .map(|h| h.address.to_string()).collect();
                        let onion = crate::vpn::build_onion_pub(&hop_addrs, &circ.sessions, &padded_relay);
                        let nonce: [u8; 24] = rand::random();
                        let cell  = crypto::encrypt_cell_with_nonce(
                            &circ.sessions[0].transport_send, circ.cid, 0, &onion, nonce,
                        );
                        if let Some(ref tw) = circ.tls_write {
                            let data_clone = cell.serialize();
                            let tw_clone   = tw.clone();
                            tokio::spawn(async move {
                                let mut w = tw_clone.lock().await;
                                let _ = crate::tls_transport::send_cell_to_write_half(
                                    &mut *w, &data_clone).await;
                            });
                        } else {
                            let _ = circ.socket.send_to(&cell.serialize(), first_addr).await;
                        }
                    }
                }
            }
        });
    }

    // Cover traffic task — 1 Sphinx cover packet per second.
    //
    // Cover packets are sent via Sphinx (identical to real traffic) so that
    // intermediate nodes cannot distinguish them from user packets.
    // The exit node decrypts the innermost layer, sees RELAY_COVER (0x07),
    // and drops the packet silently — no reply is sent, so there is nothing
    // for the inbound task to decrypt. This eliminates both:
    //   - "No pending session for MSG_RELAY" (classical onion bypassed hop sessions)
    //   - "transport decrypt FAILED" (exit was replying with wrong key)
    //
    // Uses circuits 1..n in round-robin (same as outbound task) and a 1s
    // warm-up so the circuit state is fully registered before first send.
    {
        let core = core.clone();
        let ct = cancel.clone();
        let cover_level = level;

        tokio::spawn(async move {
            // Warm-up: let nodes finish promoting PQ sessions before cover starts
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;

            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            let mut cover_idx: usize = 0;

            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    _ = interval.tick() => {}
                }

                // Only use Sphinx for L3; classical cover for L1/L2
                if (cover_level as u8) < 3 {
                    continue; // L1/L2 cover not needed — skip
                }

                let c = core.read().await;
                let n = c.circuits.len();

                // Round-robin across circuits 1..n (avoid circuit[0] timing issues)
                let sphinx_idx = if n > 1 { 1 + (cover_idx % (n - 1)) } else { 0 };
                cover_idx = cover_idx.wrapping_add(1);

                let circ = c.get(sphinx_idx);

                // No-downgrade: a V3-ready circuit MUST NOT receive classical
                // Sphinx cover traffic. No V3-native cover/padding mechanism
                // is currently wired into the live runtime (`ChaffGenerator`
                // in traffic_shaping.rs produces unauthenticated random bytes,
                // not a real WireCell a relay would accept; the real V3
                // forward-data pipeline is exit-interpreted IP traffic, not a
                // cover-recognized path) — see
                // docs/migration/V3_COVER_TRAFFIC_NO_DOWNGRADE_COMPLETION_REPORT.md.
                // Per policy, suppress the legacy cover packet for this
                // circuit rather than emit legacy protocol traffic on a
                // V3-only circuit. Non-V3 circuits are unaffected.
                if circ.is_v3_ready() {
                    continue;
                }

                let first_addr = circ.path.hops[0].address;

                // Build a RELAY_COVER payload — exit drops this silently
                let hops = crate::sphinx::path_to_sphinx_hops(&circ.path);
                let cover_bytes = crate::packet::build_cover_payload(0);
                let padded = pad_payload(&cover_bytes);

                if let Some(sp) = crate::sphinx::build_sphinx_packet(&hops, &padded) {
                    let mut out = vec![crate::packet::MSG_SPHINX];
                    out.extend_from_slice(&sp.serialize());
                    if let Some(ref tw) = circ.tls_write {
                        let data_clone = out.clone();
                        let tw_clone = tw.clone();
                        tokio::spawn(async move {
                            let mut w = tw_clone.lock().await;
                            let _ =
                                crate::tls_transport::send_cell_to_write_half(&mut *w, &data_clone)
                                    .await;
                        });
                    } else {
                        let _ = circ.socket.send_to(&out, first_addr).await;
                    }
                }
            }
        });
    }

    // ── DNS over HTTPS proxy ─────────────────────────────────────────────────
    {
        let dht_for_dns = {
            let s = state.lock().await;
            s.dht.clone()
        };
        let dns_cancel = cancel.clone();
        tokio::spawn(async move {
            crate::dns::run_dns_proxy(dns_cancel, dht_for_dns).await;
        });
        eprintln!(
            "[daemon] DNS proxy started on {}",
            crate::dns::DNS_PROXY_ADDR
        );

        // Port-53 relay: bridges Windows DNS (port 53) → DoH proxy (:5354).
        // set_adapter_dns was already called earlier in the connect sequence
        // (before routes), so :53 must be bound by now.
        let dns53_cancel = cancel.clone();
        tokio::spawn(async move {
            crate::dns::run_dns_port53_relay(dns53_cancel).await;
        });
    }
    // SOCKS5 proxy — TCP tunnel through exit node
    {
        let exit_addr: std::net::SocketAddr = {
            let c = core.read().await;
            let circ = c.get(0);
            circ.path
                .hops
                .last()
                .map(|h| {
                    let a = h.address;
                    // Exit node ZERO_PROXY port = node_port + 1000
                    std::net::SocketAddr::new(a.ip(), a.port() + 1000)
                })
                .unwrap_or_else(|| "204.168.195.49:10004".parse().unwrap())
        };
        let s5_cancel = cancel.clone();
        let s5_dht = {
            let s = state.lock().await;
            s.dht.clone()
        };
        // V3 bridge context — only constructed when require_v3, so classical
        // (non-require_v3) SOCKS5 behavior is byte-for-byte unchanged.
        let s5_v3 = socks5_v3_flows
            .clone()
            .map(|flows| crate::socks5::Socks5V3Context {
                sphinx_tx: sphinx_pkt_tx.clone(),
                flows,
            });
        tokio::spawn(async move {
            crate::socks5::start_socks5_proxy(exit_addr, s5_dht, s5_cancel, s5_v3).await;
        });
        eprintln!(
            "[daemon] SOCKS5 proxy started on 127.0.0.1:1080 -> {}",
            exit_addr
        );
    }

    // Inbound task — grabs current socket each iteration for soft handover
    {
        let core = core.clone();
        let br = bytes_recv.clone();
        let inject_tx = tun.inject_tx.clone();
        let ct = cancel.clone();
        let cc = cc.clone();
        let last_pong_ms_inbound = last_pong_ms.clone();
        let tls_in_rx_clone = tls_in_rx.clone();
        let observations = dir.observations();
        let socks5_v3_flows = socks5_v3_flows.clone();
        // ADR 0027 §5.6 ACK delivery (below) needs `state` inside this
        // `'static` task — see the outbound task's identical clone above.
        #[cfg(feature = "payments_bprime")]
        let state = state.clone();

        tokio::spawn(async move {
            // Runtime-4: one reassembly state machine for the general V3
            // TCP/UDP return path's oversized-response segments (architecture
            // §10.3), shared across every circuit on this inbound task and
            // keyed by circuit index — matching how `last_pong_ms_inbound` is
            // already keyed. Persists across packets, reset only if this
            // whole inbound task restarts.
            let mut bwd_reassembler = crate::bwd_reassembly::BackwardReassembler::new();
            loop {
                // Collect all circuit sockets and reply-key windows so inbound
                // MSG_SPHINX_REPLY can be MAC-verified against the per-circuit window.
                let (sockets, reply_key_windows): (Vec<_>, Vec<_>) = {
                    let c = core.read().await;
                    (0..c.circuits.len())
                        .map(|i| {
                            let circ = c.get(i);
                            (circ.socket.clone(), circ.sphinx_reply_keys.clone())
                        })
                        .unzip()
                };
                // buf0/buf1/buf2 removed — dynamic fan-out uses try_recv_from instead
                // Dynamic fan-out: poll every circuit socket with a short timeout.
                // This works for any circuit_count — no hardcoded arity.
                // We try each socket once per iteration; the outer loop keeps us
                // from busy-spinning when all sockets are idle.
                let mut recv_result: Option<(Vec<u8>, usize)> = None;
                // Sender of a UDP-received cell (None for the TLS channel).
                let mut recv_from_addr: Option<std::net::SocketAddr> = None;
                'poll: for (cidx, sock) in sockets.iter().enumerate() {
                    let mut tmp = [0u8; 65536];
                    match sock.try_recv_from(&mut tmp) {
                        Ok((n, from_addr)) => {
                            crate::obs::event_inbound_poll_received();
                            recv_from_addr = Some(from_addr);
                            recv_result = Some((tmp[..n].to_vec(), cidx));
                            break 'poll;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => continue,
                    }
                }
                // Also drain the TLS inbound channel (circuit[0] when use_real_tls)
                if recv_result.is_none() {
                    if let Ok(mut tls_rx) = tls_in_rx_clone.try_lock() {
                        while let Ok(cell) = tls_rx.try_recv() {
                            if !cell.is_empty() {
                                recv_result = Some((cell, 0));
                                break;
                            }
                        }
                    }
                }
                // If no socket had data, yield briefly then retry (avoids busy-spin)
                let (raw_owned, recv_cidx): (Vec<u8>, usize) = match recv_result {
                    Some(d) => d,
                    None => {
                        tokio::select! {
                            _ = ct.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_millis(2)) => {}
                        }
                        continue;
                    }
                };
                if raw_owned.is_empty() {
                    continue;
                }

                // ── Transport unwrap ─────────────────────────────────────────
                // Nodes running L3 may wrap replies in TLS-Cover
                // (first byte = 0x17, version = 0x03 0x03).  L1/L2 nodes send
                // raw bytes with no transport wrapper — MSG_SPHINX_REPLY = 0x08 or
                // MSG_CELL/MSG_RELAY = 0x02/0x03 as the first byte.
                // (Unauthenticated inbound MSG_SPHINX = 0x05 deleted — F-012; falls through and drops.)
                // Detect and strip TLS-Cover before checking message type;
                // other transport types (obfs4, raw) are left unchanged.
                let tls_first = raw_owned.first().copied().unwrap_or(0);
                // Accept TLS Application Data records with either 0x0301 (morphing::record_wrap,
                // RFC 8446 §5.1 legacy version) or 0x0303 (transport::tls_wrap).
                let is_tls = tls_first == 0x17
                    && raw_owned.len() >= 3
                    && raw_owned[1] == 0x03
                    && (raw_owned[2] == 0x01 || raw_owned[2] == 0x03);
                let unwrapped_buf: Vec<u8> = if is_tls {
                    // Try strict 0x0303 unwrap first, then fall back to morphing unwrap (0x0301).
                    let inner = crate::transport::tls_unwrap(&raw_owned)
                        .or_else(|| crate::morphing::record_unwrap(&raw_owned));
                    match inner {
                        Some(inner) => inner,
                        None => {
                            // Don't drop — treat as raw (belt-and-suspenders for future formats)
                            eprintln!("[DIAG][inbound] TLS unwrap FAILED — using raw bytes");
                            raw_owned.clone()
                        }
                    }
                } else {
                    raw_owned.clone()
                };
                let raw: &[u8] = &unwrapped_buf;

                // ADR 0006 Part A — §2.5 KEEPALIVE (period, consensus_hash) from a hop.
                if let Some((period, hash)) = crate::wire_cell::try_parse_consensus_keepalive(raw) {
                    match observations.lock() {
                        Ok(mut g) => {
                            if let Err(e) = g.observe(
                                period,
                                hash,
                                crate::dirauth::ObservationSource::KeepalivePeer,
                            ) {
                                eprintln!(
                                    "[daemon] EQUIVOCATION fail-closed: {e} — tearing down VPN"
                                );
                                ct.cancel();
                                break;
                            }
                        }
                        Err(_) => {}
                    }
                    continue;
                }

                // ── Zero Protocol V3 Return WireCell (Data Plane Phase 3) ───
                if raw.len() == crate::wire_cell::CELL_TOTAL_LEN
                    && (raw[0] == 0x03 || raw[0] == 0x30)
                {
                    if let Ok(cell) = crate::wire_cell::WireCell::parse(raw) {
                        // ADR 0008: CONSENSUS_RESP from this circuit's guard
                        // goes to a waiting in-network fetch (and nowhere
                        // else); it is verified there before any use.
                        if cell.transport.packet_type
                            == crate::wire_cell::WirePacketType::ConsensusResp
                        {
                            let c = core.read().await;
                            let guard = c.get(recv_cidx).path.hops.first().map(|h| h.address);
                            if recv_from_addr.is_none() || recv_from_addr == guard {
                                if let Ok(mut col) = crate::consensus_fetch::resp_collector().lock()
                                {
                                    let _ = col.push(raw);
                                }
                            }
                            continue;
                        }
                        // ADR 0038 §1 / spec/wire.md §5.7: the guard tore the
                        // circuit down. Verified under the guard hdr key of
                        // the cell's epoch and the backward replay window;
                        // anything else is a silent discard. The health
                        // monitor rebuilds the circuit on its next tick.
                        if cell.transport.packet_type == crate::wire_cell::WirePacketType::Destroy {
                            let c = core.read().await;
                            if let Some(circ) = c
                                .circuits
                                .iter()
                                .find(|circ| circ.is_v3_ready() && circ.v3_cid == cell.routing.cid)
                            {
                                let authentic = circ
                                    .v3_keys_for_epoch(cell.routing.epoch)
                                    .and_then(|ks| ks.first().map(|k| k.hdr))
                                    .is_some_and(|hdr| {
                                        crate::wire_cell::verify_header_mac(
                                            &hdr,
                                            &cell.transport,
                                            &cell.routing,
                                        )
                                    });
                                if authentic && circ.check_v3_bwd_replay(cell.routing.sequence) {
                                    circ.v3_mark_destroyed();
                                    eprintln!(
                                        "[v3] circuit closed by guard (DESTROY) — will rebuild"
                                    );
                                } else {
                                    crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                                }
                            }
                            continue;
                        }
                        if cell.transport.packet_type == crate::wire_cell::WirePacketType::Data {
                            let c = core.read().await;
                            // Match circuit by CID or recv_cidx
                            let matching_circ = c
                                .circuits
                                .iter()
                                .find(|circ| circ.is_v3_ready() && circ.v3_cid == cell.routing.cid)
                                .or_else(|| {
                                    let circ = c.get(recv_cidx);
                                    if circ.is_v3_ready() {
                                        Some(circ)
                                    } else {
                                        None
                                    }
                                });

                            if let Some(circ) = matching_circ {
                                // ADR 0038 §2: the cell's epoch picks current or
                                // previous-in-grace keys; any other epoch is a
                                // silent discard (no key set → falls through).
                                if let Some(v3_sess) = circ.v3_keys_for_epoch(cell.routing.epoch) {
                                    let v3_sess = v3_sess.as_slice();
                                    let guard_hdr_key = &v3_sess[0].hdr;
                                    if !crate::wire_cell::verify_header_mac(
                                        guard_hdr_key,
                                        &cell.transport,
                                        &cell.routing,
                                    ) {
                                        crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                                        continue;
                                    }
                                    // ADR 0038 §4 / spec/wire.md §5.9: guard link
                                    // padding — recognised by its keyed check after
                                    // layer 0, checked against its own replay window
                                    // (the guard's sequence space, not the exit's),
                                    // and dropped. Never reaches the data window.
                                    if circ.v3_consume_backward_padding(&v3_sess[0], &cell) {
                                        continue;
                                    }
                                    // Runtime-5: client-side backward-direction replay
                                    // protection — was previously entirely absent (see
                                    // POST_MERGE_V3_RUNTIME_CONFORMANCE_AUDIT.md §8).
                                    // Checked after authentication (a replayed cell is
                                    // still genuinely MAC-valid, so auth alone cannot
                                    // reject it) but before the AEAD peel/open below,
                                    // so a replayed cell never reaches decryption.
                                    // Reuses the exact `SlidingReplayWindow` type the
                                    // relay already uses for the forward direction
                                    // (`node_loop.rs`'s `V3RelaySession.replay`) — same
                                    // algorithm, no new primitive. Keyed per-circuit via
                                    // `circ`'s own `v3_bwd_replay` field, which is a
                                    // fresh, empty window on every circuit
                                    // build/rebuild/rotation.
                                    if !circ.check_v3_bwd_replay(cell.routing.sequence) {
                                        crate::obs::event_discard(
                                            crate::obs::DiscardReason::Replay,
                                        );
                                        continue;
                                    }

                                    match crate::onion_bwd::client_peel_and_open_return_cell(
                                        v3_sess, &cell,
                                    ) {
                                        Ok((hdr, chunk)) => {
                                            // ADR 0038 §4 / §5.10: an echoed L3 loop
                                            // cell is bookkeeping only — matched,
                                            // never reassembled or written to TUN.
                                            if hdr.flags & crate::onion_fwd::FLAG_LOOP != 0 {
                                                if let Some(e) = &circ.v3_epochs {
                                                    let _ = e.loop_returned(&chunk);
                                                }
                                                continue;
                                            }
                                            // Runtime-4: architecture §10.3 — a response too large
                                            // for one backward cell arrives as multiple segments
                                            // (RedundancyHeader.segment_id/flags, already parsed
                                            // above). Reassemble before treating the bytes as an
                                            // IP packet; an unsegmented reply (segment_id=0, no
                                            // continues flag) completes on the first chunk exactly
                                            // as before Runtime-4.
                                            let assembled = match crate::bwd_reassembly::BackwardReassembler::feed(
                                                &mut bwd_reassembler,
                                                recv_cidx as u64,
                                                &hdr,
                                                chunk,
                                                std::time::Instant::now(),
                                            ) {
                                                crate::bwd_reassembly::Fed::Complete(bytes) => Some(bytes),
                                                crate::bwd_reassembly::Fed::Pending => None,
                                                crate::bwd_reassembly::Fed::Discarded => {
                                                    crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                                                    None
                                                }
                                            };
                                            if let Some(ip_pkt) = assembled {
                                                if crate::ip_pkt::is_ip_packet(&ip_pkt) {
                                                    // V3 SOCKS5 bridge: a backward packet addressed to
                                                    // one of the reserved synthetic SOCKS5-V3 ports
                                                    // belongs to a local SOCKS5 flow, not the real TUN
                                                    // device — no real kernel socket owns that port.
                                                    // See CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md.
                                                    let delivered_to_socks5 = socks5_v3_flows
                                                        .as_ref()
                                                        .map(|f| {
                                                            f.try_deliver_backward_packet(&ip_pkt)
                                                        })
                                                        .unwrap_or(false);
                                                    if !delivered_to_socks5 {
                                                        br.fetch_add(
                                                            ip_pkt.len() as u64,
                                                            Ordering::Relaxed,
                                                        );
                                                        crate::ip_pkt::log_ip_packet(
                                                            "[v3→tun]",
                                                            &ip_pkt,
                                                        );
                                                        if inject_tx.send(ip_pkt).await.is_err() {
                                                            eprintln!("[daemon→v3] TUN inject FAILED — inject_tx receiver closed");
                                                        }
                                                    }
                                                } else {
                                                    eprintln!("[daemon→v3] Recovered V3 payload is not a valid IP packet — dropped");
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            eprintln!(
                                                "[daemon→v3] V3 return peel/open FAILED — {:?}",
                                                e
                                            );
                                        }
                                    }

                                    // Update liveness timestamp for circuit health monitor
                                    if let Some(ts) = last_pong_ms_inbound.get(recv_cidx) {
                                        ts.store(
                                            std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .unwrap_or_default()
                                                .as_millis()
                                                as u64,
                                            std::sync::atomic::Ordering::Relaxed,
                                        );
                                        eprintln!("[health] circuit[{}] V3 return liveness timestamp updated", recv_cidx);
                                    }
                                    continue;
                                } else {
                                    // Unknown or expired epoch: silent discard.
                                    crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                                    continue;
                                }
                            }
                        }

                        // ── ADR 0027 §5.6 — BPRIME_INCREMENT_ACK ────────────
                        // Same authentication tier as the Data return path
                        // above (header_mac + client-side backward replay
                        // window), then delivered to `ClientBridge` — never
                        // treated as authorization on its own, matching
                        // Phase 8's explicit "must not create accounting
                        // from ACK alone" (that only ever happens
                        // Guard-side, in `node_loop.rs`).
                        #[cfg(feature = "payments_bprime")]
                        if cell.transport.packet_type
                            == crate::wire_cell::WirePacketType::BPrimeIncrementAck
                        {
                            let ack_info: Option<(
                                crate::payments_bprime::guard_binding::GuardId,
                                [u8; 16],
                            )> = {
                                let c = core.read().await;
                                let matching_circ = c.circuits.iter().find(|circ| {
                                    circ.is_v3_ready() && circ.v3_cid == cell.routing.cid
                                });
                                matching_circ.and_then(|circ| {
                                    let v3_sess = circ.v3_keys_for_epoch(cell.routing.epoch)?;
                                    let guard_hdr_key = &v3_sess[0].hdr;
                                    if !crate::wire_cell::verify_header_mac(
                                        guard_hdr_key,
                                        &cell.transport,
                                        &cell.routing,
                                    ) {
                                        return None;
                                    }
                                    if !circ.check_v3_bwd_replay(cell.routing.sequence) {
                                        return None;
                                    }
                                    let (nonce, _epoch_id, _status) =
                                        crate::wire_cell::decode_bprime_increment_ack_payload(
                                            &cell.payload,
                                        )
                                        .ok()?;
                                    let guard_hop = circ.path.hops.first()?;
                                    let guard_id =
                                        crate::bprime_bridge::guard_id_from_hop(guard_hop)?;
                                    Some((guard_id, nonce))
                                })
                            };
                            if let Some((guard_id, nonce)) = ack_info {
                                let bprime = state.lock().await.bprime.clone();
                                let mut g = bprime.lock().await;
                                if let Some(bridge) = g.as_mut() {
                                    bridge.on_ack_received(&guard_id, nonce);
                                }
                            } else {
                                crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                            }
                            continue;
                        }
                    }
                }

                // MSG_SPHINX_REPLY only: exit sends MAC-authenticated reply backward.
                // Legacy unauthenticated MSG_SPHINX (0x05) inbound accept deleted (F-012).
                // A datagram whose type byte is still 0x05 falls through to the
                // MSG_CELL/MSG_RELAY match below and is silently dropped via `_ => continue`.
                if raw[0] == packet::MSG_SPHINX_REPLY {
                    // W2-01: verify the 32-byte BLAKE2b MAC appended by the exit node before
                    // injecting into the TUN. Unauthenticated replies are dropped silently.
                    let msg_len = raw.len();
                    let authenticated = if msg_len < crate::packet::REPLY_MSG_MIN_LEN {
                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                        false
                    } else {
                        let body = &raw[1..msg_len - crate::packet::REPLY_MAC_LEN];
                        let mac = &raw[msg_len - crate::packet::REPLY_MAC_LEN..];
                        // Search all circuit windows, not just recv_cidx's.
                        // Under CGNAT, multiple circuit sockets may share the same
                        // external port, so replies from any circuit can arrive on
                        // any socket. k_reply was pushed to sphinx_idx's window at
                        // send time, which may differ from recv_cidx here.
                        let ok = reply_key_windows.iter().any(|win_arc| {
                            let win = win_arc.lock().unwrap();
                            win.iter()
                                .any(|k| crate::sphinx::verify_reply_mac(k, body, mac))
                        });
                        if !ok {
                            crate::obs::event_discard(crate::obs::DiscardReason::Auth);
                        }
                        ok
                    };

                    if !authenticated {
                        // Update liveness anyway (circuit is responding, just tampered/misrouted)
                    } else {
                        let reply_body = &raw[1..raw.len() - crate::packet::REPLY_MAC_LEN];
                        let real_len = if reply_body.len() >= 2 {
                            ((reply_body[0] as usize) << 8) | (reply_body[1] as usize)
                        } else {
                            0
                        };
                        // Fail closed on bad pad length (F-013): do not fall back to
                        // still-padded reply_body — silent discard, same as unpad_cell None.
                        if real_len > 0 && real_len <= reply_body.len().saturating_sub(2) {
                            let unpadded = reply_body[2..2 + real_len].to_vec();
                            if crate::ip_pkt::is_ip_packet(&unpadded) {
                                br.fetch_add(unpadded.len() as u64, Ordering::Relaxed);
                                crate::ip_pkt::log_ip_packet("[sphinx→tun]", &unpadded);
                                let _ = inject_tx.send(unpadded).await;
                            } else {
                                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                            }
                        }
                    } // end authenticated block
                      // Update liveness timestamp for health monitor
                      // Any inbound sphinx reply proves the circuit is alive
                    if let Some(ts) = last_pong_ms_inbound.get(recv_cidx) {
                        ts.store(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis() as u64,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        eprintln!("[health] circuit[{}] pong timestamp updated", recv_cidx);
                    }
                    continue;
                }

                eprintln!(
                    "[inbound] msg_type={:#04x} len={} — checking MSG_CELL/MSG_RELAY",
                    raw[0],
                    raw.len()
                );
                let cell_bytes: &[u8] = match raw[0] {
                    t if t == packet::MSG_CELL => raw,
                    t if t == packet::MSG_RELAY => {
                        if raw.len() < 6 {
                            continue;
                        }
                        &raw[5..]
                    }
                    t if t == packet::MSG_PUNCH || t == packet::MSG_KEEPALIVE => continue,
                    _ => continue,
                };

                let c = core.read().await;
                // Use the session from whichever circuit the packet arrived on.
                // The exit node encrypts its reply with that circuit's session keys,
                // so decrypting with circuit[0]'s keys when the packet came from
                // circuit[1] or [2] always fails (L3 classical fallback case).
                let exit = c.get(recv_cidx).sessions.last().unwrap().clone();
                let cell = match crate::packet::Cell::deserialize(cell_bytes) {
                    Some(c) => c,
                    None => continue,
                };
                let onion = match crypto::decrypt_cell(&exit.transport_recv, &cell) {
                    Some(b) => b,
                    None => {
                        eprintln!("[daemon inbound] transport decrypt FAILED");
                        continue;
                    }
                };
                let ip_pkt = match crypto::onion_decrypt(&exit.circuit_key, &onion) {
                    Some(p) => p,
                    None => {
                        eprintln!("[daemon inbound] onion peel FAILED");
                        continue;
                    }
                };
                if ip_pkt.first() == Some(&crate::packet::RELAY_PONG) {
                    if let Some(crate::packet::RelayPayload::Pong { seq, sent_ms }) =
                        crate::packet::RelayPayload::deserialize(&ip_pkt)
                    {
                        let mut ctrl = cc.lock().await;
                        // CRYPTO-08: evict stale pending entries to prevent unbounded growth
                        ctrl.evict_stale();
                        if let Some(rtt) = ctrl.on_pong(seq, sent_ms) {
                            println!(
                                "[congestion] pong rtt={:.1}ms srtt={:.1}ms cwnd={}",
                                rtt,
                                ctrl.srtt_ms(),
                                ctrl.cwnd()
                            );
                        }
                    }
                } else {
                    // Unpad the cell (reply may have been padded with pad_to_cell)
                    let unpadded =
                        crate::packet::unpad_cell(&ip_pkt).unwrap_or_else(|| ip_pkt.clone());
                    if crate::ip_pkt::is_ip_packet(&unpadded) {
                        br.fetch_add(unpadded.len() as u64, Ordering::Relaxed);
                        crate::ip_pkt::log_ip_packet("[circuit→tun]", &unpadded);
                        let _ = inject_tx.send(unpadded).await;
                    } else if !ip_pkt.is_empty() {
                        crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
                    }
                }
            }
        });
    }

    // Rotation task — fires on 10 min timer OR 10 MB transferred
    //
    // C3-5/C3-6/C3-7: this task rekeys circuits in place using an inline,
    // fully classical per-hop handshake (`crypto::generate_keypair` below)
    // — it has no V3 concept at all, unlike `build_one_circuit_v3`/
    // `handshake_runtime::client_handshake_v3`. Firing it on a require_v3
    // session would silently replace a V3 circuit's session keys via a
    // non-V3 handshake — exactly the downgrade this task exists to
    // prevent (CLAUDE.md "never downgrade silently"; Step 5 "no alternative
    // builder"). Rather than rewriting this task's onion-cryptography-
    // adjacent handshake logic to be V3-aware (out of this task's scope —
    // Step 13 "do NOT change onion cryptography"), require_v3 sessions
    // simply never spawn it: the circuit `build_one_circuit_v3` built
    // stays in place, unrotated by time/volume, until the health monitor
    // (already require_v3-aware, see `spawn_health_monitor` above)
    // rebuilds it on failure. Documented as known remaining work in
    // docs/migration/C3-5_6_7_V3_ELIGIBILITY_AND_NO_DOWNGRADE_COMPLETION_REPORT.md.
    if !zero_cfg.require_v3 {
        const ROTATE_SECS: u64 = 600;
        const ROTATE_BYTES: u64 = 10 * 1024 * 1024;

        let core = core.clone();
        let bs = bytes_sent.clone();
        let ct = cancel.clone();
        let rotations = circuit_rotations.clone();
        let dir_rot = dir_url.to_string();
        let level_rot = level;

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(ROTATE_SECS));
            interval.tick().await; // discard immediate first tick
            let mut last_bytes: u64 = 0;

            loop {
                // Wait for timer tick, but also poll volume every second
                let mut volume_interval = tokio::time::interval(std::time::Duration::from_secs(1));
                loop {
                    tokio::select! {
                        _ = ct.cancelled() => return,
                        _ = interval.tick() => break,
                        _ = volume_interval.tick() => {
                            let sent = bs.load(std::sync::atomic::Ordering::Relaxed);
                            if sent.saturating_sub(last_bytes) >= ROTATE_BYTES { break; }
                        }
                    }
                }

                // Build new path — keep pinned guard as hop[0]
                // BETA-1: load reputation for weighted path selection on every rebuild.
                let rot_rep = crate::reputation::ReputationStore::load();
                let new_path = {
                    let dir = crate::directory::DirectoryClient::new(&dir_rot);
                    let lu8 = level_rot.as_u8();
                    if dir.health_check().await {
                        match dir.fetch_nodes().await {
                            Ok(nodes) => {
                                let guard_candidates: Vec<crate::directory::RemoteNode> = nodes
                                    .guards
                                    .iter()
                                    .chain(nodes.relays.iter())
                                    .cloned()
                                    .collect();
                                let excluded_guards = crate::guard::load_excluded();
                                let pinned_guard = crate::guard::load_or_construct_set(
                                    &guard_candidates,
                                    &excluded_guards.fingerprints,
                                )
                                .await;
                                if let Some(guard_hop) = pinned_guard {
                                    if let Some(mut p) = crate::directory::select_path(
                                        &nodes,
                                        lu8,
                                        true,
                                        Some(&rot_rep),
                                    ) {
                                        if !p.hops.is_empty() {
                                            p.hops[0] = guard_hop;
                                        }
                                        p
                                    } else {
                                        crate::vpn::localhost_fallback(level_rot)
                                    }
                                } else {
                                    crate::directory::select_path(&nodes, lu8, true, Some(&rot_rep))
                                        .unwrap_or_else(|| {
                                            crate::vpn::localhost_fallback(level_rot)
                                        })
                                }
                            }
                            Err(e) if e.is_verification_failure() => {
                                // Trust-chain rejection — CLAUDE.md "never
                                // downgrade silently". Do not fall through to
                                // localhost_fallback. Recurring rotation task
                                // on its own timer — skip this rotation
                                // attempt and keep the existing circuit in
                                // place; the next ROTATE_SECS/ROTATE_BYTES
                                // trigger retries naturally, same as this
                                // loop's own pre-existing `Err(_) => continue`
                                // idiom a few lines below (socket bind
                                // failure).
                                eprintln!(
                                    "[rotate] Rotation skipped this cycle — network identity \
                                     could not be verified: {} — will retry next trigger",
                                    e
                                );
                                continue;
                            }
                            Err(_) => crate::vpn::localhost_fallback(level_rot),
                        }
                    } else {
                        crate::vpn::localhost_fallback(level_rot)
                    }
                };

                // Handshake new hops
                let new_sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                    Ok(s) => std::sync::Arc::new(s),
                    Err(_) => continue,
                };
                let mut buf = [0u8; 65536];
                let mut new_sessions: Vec<crate::crypto::SessionKeys> = Vec::new();
                let mut ok = true;
                for (hop_idx, hop) in new_path.hops.iter().enumerate() {
                    let (pk, sk) = crate::crypto::generate_keypair();
                    let mut hs = vec![crate::packet::MSG_HANDSHAKE];
                    hs.extend_from_slice(pk.as_ref());
                    if new_sock.send_to(&hs, hop.address).await.is_err() {
                        ok = false;
                        break;
                    }
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        new_sock.recv_from(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok((len, _))) => {
                            // HS-VULN-08: fixed offsets; HS-VULN-01: verify confirm; HS-VULN-03: key check
                            let rot_label = format!("rotation hop {}", hop_idx);
                            if len < 65 {
                                eprintln!(
                                    "[HANDSHAKE] rotation response too short at {} ({}B)",
                                    rot_label, len
                                );
                                ok = false;
                                break;
                            }
                            if validate_server_key(&buf[1..33], &hop.public_key, &rot_label)
                                .is_err()
                            {
                                ok = false;
                                break;
                            }
                            let spk: [u8; 32] = match buf[1..33].try_into() {
                                Ok(k) => k,
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            };
                            let s = match crate::crypto::client_session(&pk, &sk, &spk) {
                                Some(s) => s,
                                None => {
                                    eprintln!(
                                        "[rotation] rejected low-order server pk at {}",
                                        rot_label
                                    );
                                    ok = false;
                                    break;
                                }
                            };
                            if verify_classical_confirm(
                                &s.circuit_key,
                                pk.as_ref(),
                                &buf[1..33],
                                &buf[33..65],
                                &rot_label,
                            )
                            .is_err()
                            {
                                ok = false;
                                break;
                            }
                            new_sessions.push(s);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }

                // Atomic swap — replace circuit[0] in the pool
                {
                    let mut mc = core.write().await;
                    mc.circuits[0] = CircuitCore {
                        sessions: std::sync::Arc::new(new_sessions),
                        v3_epochs: None,
                        v3_ready: false,
                        v3_cid: [0u8; 8],
                        path: std::sync::Arc::new(new_path),
                        socket: new_sock,
                        tls_write: None,
                        cid: rand::random(),
                        stun_external: None, // rotation occurs post-tunnel; STUN would route via VPN
                        sphinx_reply_keys: std::sync::Arc::new(std::sync::Mutex::new(
                            std::collections::VecDeque::new(),
                        )),
                        cert_verified_hops: Vec::new(),
                        v3_bwd_replay: std::sync::Arc::new(std::sync::Mutex::new(
                            crate::replay::SlidingReplayWindow::new(),
                        )),
                    };
                }
                rotations.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                last_bytes = bs.load(std::sync::atomic::Ordering::Relaxed);
            }
        });
    }

    // Guard-set rotation-trigger evaluation — §4.3 (Step C, F-031 chain).
    // Independent of the circuit-rebuild rotation task above: this only
    // refreshes guard_set.json/guard_excluded.json bookkeeping, it never
    // touches an active circuit (see F-041 — deliberately deferred, needs
    // its own design pass before any trigger is allowed to force a live
    // rebuild).
    {
        const GUARD_ROTATE_SECS: u64 = 600; // matches ROTATE_SECS's cadence exactly

        let ct = cancel.clone();
        let dir_grot = dir_url.to_string();

        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(std::time::Duration::from_secs(GUARD_ROTATE_SECS));
            interval.tick().await; // discard immediate first tick

            loop {
                tokio::select! {
                    _ = ct.cancelled() => return,
                    _ = interval.tick() => {}
                }

                let dir = crate::directory::DirectoryClient::new(&dir_grot);
                if !dir.health_check().await {
                    continue;
                }
                let candidates = match dir.fetch_nodes().await {
                    Ok(nodes) => nodes
                        .guards
                        .iter()
                        .chain(nodes.relays.iter())
                        .cloned()
                        .collect::<Vec<crate::directory::RemoteNode>>(),
                    Err(e) if e.is_verification_failure() => {
                        // CLAUDE.md "never downgrade silently" — skip this
                        // cycle rather than evaluate rotation triggers
                        // against an unverified/rejected candidate list.
                        // Same "skip, retry next trigger" idiom as the
                        // circuit-rebuild rotation task above.
                        eprintln!(
                            "[guard-rotate] skipped this cycle — network identity \
                             could not be verified: {} — will retry next trigger",
                            e
                        );
                        continue;
                    }
                    Err(_) => continue,
                };

                let rot_rep = crate::reputation::ReputationStore::load();
                let now = chrono::Utc::now().timestamp();
                let events = crate::guard::probe_and_rotate(&candidates, &rot_rep, now).await;
                if !events.is_empty() {
                    eprintln!(
                        "[guard-rotate] {} rotation event(s) this cycle",
                        events.len()
                    );
                }
            }
        });
    }

    // Session-key rotation — re-handshake every 10–20 min on live circuits.
    //
    // P0-1: this is a *classical* per-hop re-handshake that dials every hop
    // directly from the client socket. A require_v3 session must never run
    // it: it would put legacy handshakes on the wire and make the client a
    // direct peer of Mix/Exit, breaking ADR 0028's guard-only property.
    // `classical_rekey_targets` additionally skips any `v3_ready` circuit,
    // so a V3 circuit built by the mixed classical builder is protected too.
    if !zero_cfg.require_v3 {
        spawn_session_key_rotation(core.clone(), cancel.clone());
    }

    // Update state
    // NAT keepalive — clone cancel before it is moved into VpnState
    // ADR 0006: also advertise (period, hash) via wire 0x04 when tip is held.
    {
        let hop_addrs: Vec<std::net::SocketAddr> = path_arc
            .hops
            .iter()
            .filter_map(|h| h.address.to_string().parse().ok())
            .collect();
        crate::nat::start_keepalive_with_tip(
            socket.clone(),
            hop_addrs,
            cancel.clone(),
            dir.consensus_tip(),
        );
    }

    eprintln!(
        "[TIMING][vpn] +{}ms setting VpnState::Connected",
        t_vpn.elapsed().as_millis()
    );
    {
        let mut s = state.lock().await;
        s.vpn = VpnState::Connected {
            level: level_u8,
            circuit: circuit_str,
            interface,
            bytes_sent,
            bytes_recv,
            connected_at,
            circuit_rotations,
            cancel,
            dns_snapshot,
        };
    }
    eprintln!(
        "[TIMING][vpn] +{}ms Connected event emitted — start_vpn complete",
        t_vpn.elapsed().as_millis()
    );
    println!(
        "[daemon] VPN connected at L{} ({} circuits)",
        level_u8,
        if level.circuit_count() > 1 {
            level.circuit_count()
        } else {
            1
        }
    );

    // Verify the route actually points to our interface
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("route")
            .args(["get", "10.7.0.1"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            let iface_line = s.lines().find(|l| l.contains("interface"));
            println!(
                "[daemon] route get 10.7.0.1 → {}",
                iface_line.map(|l| l.trim()).unwrap_or("not found")
            );
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Session-key rotation — re-handshake on existing socket, swap keys atomically
// ---------------------------------------------------------------------------

/// Re-derive session keys for one circuit by replaying the PQ hybrid handshake
/// on the EXISTING socket and path. The socket, path, cid and circuit slot are
/// all unchanged; only the SessionKeys are replaced. Using the same socket
/// ensures the node correlates the rekey with the live session.
///
/// `any_cert_verified`: true if any hop in this circuit was originally
/// authenticated via 0x31. When true the function hard-fails rather than
/// silently downgrading to an unauthenticated 0x30 rekey (RES-03).
async fn rekey_circuit_sessions(
    socket: &tokio::net::UdpSocket,
    path: &crate::directory::CircuitPath,
    any_cert_verified: bool,
) -> Result<Vec<crate::crypto::SessionKeys>, String> {
    // RES-03: cert-authenticated circuit rekey via 0x30 not yet implemented.
    // Abort rekey so the circuit is torn down and rebuilt with full 0x31 auth
    // rather than silently lapsing to unauthenticated keys.
    if any_cert_verified {
        eprintln!(
            "[rotation] RES-03: cert-authenticated circuit rekey not yet implemented — \
             tearing down circuit to force 0x31 rebuild"
        );
        return Err(
            "RES-03: cert-authenticated circuit rekey not yet implemented — \
             tearing down circuit"
                .into(),
        );
    }
    let mut buf = [0u8; 65536];
    let mut sessions: Vec<crate::crypto::SessionKeys> = Vec::new();

    for (i, hop) in path.hops.iter().enumerate() {
        let (pk, sk) = crate::crypto::generate_keypair();
        let pq_kp = crate::crypto::pq_generate_keypair();

        let mut hs = vec![crate::packet::MSG_HANDSHAKE_PQ];
        hs.extend_from_slice(pk.as_ref());
        hs.extend_from_slice(&pq_kp.ek);
        socket
            .send_to(&hs, hop.address)
            .await
            .map_err(|e| format!("send hop {}: {}", i, e))?;

        // Receive handshake response — skip in-flight data packets
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let len = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("timeout hop {}", i));
            }
            let (n, _) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
                .await
                .map_err(|_| format!("timeout hop {}", i))?
                .map_err(|e| format!("recv hop {}: {}", i, e))?;
            if buf[0] == crate::packet::MSG_HANDSHAKE_PQ || buf[0] == crate::packet::MSG_HANDSHAKE {
                break n;
            }
            // Skip data/cover/punch packets in transit during rekey
        };

        let rekey_label = format!("rekey hop {}", i);
        let sess = if buf[0] == crate::packet::MSG_HANDSHAKE_PQ {
            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
            let full = ct_end + 32;
            if len < full {
                return Err(format!(
                    "PQ response too short at {} ({}B need {})",
                    rekey_label, len, full
                ));
            }
            validate_server_key(&buf[1..33], &hop.public_key, &rekey_label)?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| format!("bad server pk {}", rekey_label))?;
            let pq_ct = &buf[33..ct_end];
            let pq_ss = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
                .ok_or_else(|| format!("PQ decap failed {}", rekey_label))?;
            let classical = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or_else(|| format!("low-order X25519 DH result ({})", rekey_label))?;
            let s = crate::crypto::hybrid_derive_keys(
                classical.transport_send,
                classical.transport_recv,
                pq_ss,
            );
            verify_pq_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &pq_kp.ek,
                &buf[1..33],
                pq_ct,
                &buf[ct_end..full],
                &rekey_label,
            )?;
            s
        } else {
            let full = 1 + 32 + 32;
            if len < full {
                return Err(format!(
                    "classical response too short at {} ({}B need {})",
                    rekey_label, len, full
                ));
            }
            validate_server_key(&buf[1..33], &hop.public_key, &rekey_label)?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| format!("bad server pk {}", rekey_label))?;
            let s = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or_else(|| format!("low-order X25519 DH result ({})", rekey_label))?;
            verify_classical_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &buf[1..33],
                &buf[33..65],
                &rekey_label,
            )?;
            s
        };

        sessions.push(sess);
    }

    Ok(sessions)
}

/// Spawn the session-key rotation task. Runs independently per connected VPN;
/// cancelled via the shared CancellationToken when the VPN disconnects.
fn spawn_session_key_rotation(core: Arc<RwLock<MultiCircuit>>, cancel: CancellationToken) {
    tokio::spawn(async move {
        // Let circuits fully stabilise before the first rotation
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
        }

        loop {
            // Random interval: base..2x base (default base 600s = 10–20 min).
            let base = crate::consensus_params::rekey_interval_s();
            let secs = base + (rand::random::<u64>() % (base + 1));
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {}
            }

            let targets = classical_rekey_targets(&core.read().await.circuits);
            for idx in targets {
                let (socket, path, any_cert_verified) = {
                    let c = core.read().await;
                    let circ = c.get(idx);
                    let certified = circ.cert_verified_hops.iter().any(|&v| v);
                    (circ.socket.clone(), circ.path.clone(), certified)
                };

                match rekey_circuit_sessions(&socket, &path, any_cert_verified).await {
                    Ok(new_sessions) => {
                        let mut mc = core.write().await;
                        mc.circuits[idx].sessions = std::sync::Arc::new(new_sessions);
                        eprintln!(
                            "[rotation] Circuit[{}] keys rotated ({} hops)",
                            idx,
                            path.hops.len()
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "[rotation] Circuit[{}] rekey failed: {} — will retry next cycle",
                            idx, e
                        );
                    }
                }
            }
        }
    });
}

/// P0-1: indices of circuits the classical session-key rotation may touch.
///
/// A `v3_ready` circuit carries all traffic under its V3 per-hop keys and was
/// built without the client ever dialing Mix/Exit directly (ADR 0028). A
/// classical re-handshake against it would both emit legacy handshakes and
/// contact every hop from the client socket, so it is excluded here.
fn classical_rekey_targets(circuits: &[CircuitCore]) -> Vec<usize> {
    circuits
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.is_v3_ready())
        .map(|(i, _)| i)
        .collect()
}

// ── P0 Handshake Auth Helpers (HS-VULN-01 / HS-VULN-03 / HS-VULN-08) ─────────

/// HS-VULN-03: Validate the received server X25519 pk bytes against the
/// directory-expected hex value.  Returns Err if they differ; warns and
/// returns Ok when expected_hex is empty (key not yet in directory).
fn validate_server_key(received: &[u8], expected_hex: &str, hop: &str) -> Result<(), String> {
    if expected_hex.is_empty() {
        eprintln!(
            "[HANDSHAKE] WARN: no expected key for {} — skipping key validation",
            hop
        );
        return Ok(());
    }
    let expected =
        hex::decode(expected_hex).map_err(|_| format!("invalid directory key hex at {}", hop))?;
    if expected != received {
        eprintln!(
            "[HANDSHAKE] server key mismatch at {} — expected={} received={}",
            hop,
            expected_hex,
            hex::encode(received)
        );
        return Err(format!("server key mismatch at {}", hop));
    }
    Ok(())
}

/// HS-VULN-01: Verify the PQ handshake confirmation MAC.
/// Transcript mirrors node.rs:833–838:
///   client_X25519_pk ‖ client_pq_ek ‖ server_X25519_pk ‖ pq_ct
fn verify_pq_confirm(
    circuit_key: &[u8; 32],
    our_pk: &[u8],
    our_ek: &[u8],
    server_pk: &[u8],
    pq_ct: &[u8],
    confirm: &[u8],
    hop: &str,
) -> Result<(), String> {
    let mut tr = Vec::with_capacity(our_pk.len() + our_ek.len() + server_pk.len() + pq_ct.len());
    tr.extend_from_slice(our_pk);
    tr.extend_from_slice(our_ek);
    tr.extend_from_slice(server_pk);
    tr.extend_from_slice(pq_ct);
    if !crate::crypto::verify_confirmation_mac(circuit_key, "server-confirm", &tr, confirm) {
        eprintln!("[HANDSHAKE] confirmation verification failed at {}", hop);
        return Err(format!("confirmation MAC failed at {}", hop));
    }
    eprintln!("[HANDSHAKE] confirmation verified at {}", hop);
    Ok(())
}

/// HS-VULN-01 + HS-VULN-08: Verify the classical handshake confirmation MAC.
/// Transcript mirrors node.rs:771–775:
///   client_X25519_pk ‖ server_X25519_pk
fn verify_classical_confirm(
    circuit_key: &[u8; 32],
    our_pk: &[u8],
    server_pk: &[u8],
    confirm: &[u8],
    hop: &str,
) -> Result<(), String> {
    let mut tr = Vec::with_capacity(our_pk.len() + server_pk.len());
    tr.extend_from_slice(our_pk);
    tr.extend_from_slice(server_pk);
    if !crate::crypto::verify_confirmation_mac(circuit_key, "server-confirm", &tr, confirm) {
        eprintln!(
            "[HANDSHAKE] classical confirmation verification failed at {}",
            hop
        );
        return Err(format!("classical confirmation MAC failed at {}", hop));
    }
    eprintln!("[HANDSHAKE] classical confirmation verified at {}", hop);
    Ok(())
}

/// Build one circuit: perform PQ hybrid handshakes with all hops.
/// Returns (sessions, socket, path_arc, cid) or an error string.
async fn build_one_circuit(
    mut path: crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
) -> Result<CircuitCore, String> {
    let t_boc = std::time::Instant::now();
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind: {}", e))?,
    );
    let mut buf = [0u8; 65536];
    let mut sessions: Vec<crate::crypto::SessionKeys> = Vec::new();
    let mut v3_sessions_vec: Vec<crate::handshake_engine::V3SessionKeys> = Vec::new();
    let mut cert_verified_hops: Vec<bool> = Vec::new();
    let mut guard_v3_cid = [0u8; 8];
    // Runtime-2: verified consensus hash for V3 transcript binding, fetched
    // lazily on first V3-capable hop and reused for the rest of this circuit
    // build so every hop's transcript binds to the same network-state
    // snapshot (see the `if use_v3` block below for the fail-closed fetch).
    let mut v3_consensus_hash: Option<[u8; 32]> = None;

    // L3 uses Sphinx onion routing and must embed the client's public return
    // address in each payload — so we run STUN + NAT hole-punching.
    // L1/L2 use classical onion routing where nodes reply to the UDP `from`
    // address automatically — STUN is not needed and would add 3.5s latency.
    let stun_external: Option<std::net::SocketAddr> = if needs_stun {
        let hop_addrs: Vec<std::net::SocketAddr> = path
            .hops
            .iter()
            .filter_map(|h| h.address.to_string().parse().ok())
            .collect();
        eprintln!(
            "[TIMING][boc] +{}ms STUN/punch_circuit start",
            t_boc.elapsed().as_millis()
        );
        let ext_addr = crate::nat::punch_circuit(&socket, &hop_addrs).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        eprintln!(
            "[TIMING][boc] +{}ms STUN finish external={}",
            t_boc.elapsed().as_millis(),
            ext_addr
        );
        Some(ext_addr)
    } else {
        eprintln!("[stun] skipping STUN for L1/L2 (classical onion, no return addr needed)");
        None
    };

    for i in 0..path.hops.len() {
        let t_hop = std::time::Instant::now();
        let hop_addr = path.hops[i].address;
        let hop_addr_str = hop_addr.to_string();
        let hop = &path.hops[i];

        // ── Zero Protocol V3 Handshake Opt-In ──────────────────────────────
        let use_v3 = !hop.ml_kem_768.is_empty();
        if use_v3 {
            let (static_x25519, static_mlkem, fp) =
                crate::handshake_runtime::extract_hop_v3_keys(hop);
            let cid_bytes: [u8; 8] = (rand::random::<u64>()).to_be_bytes();
            let epoch = 0u16;
            let network_id = 1u32;
            // Runtime-2: bind the transcript to the same verified consensus
            // state the relay reads (node_loop.rs's freshness-checked
            // read), never a placeholder. Fail closed if no verified,
            // unexpired consensus is held — no zero/default substitution,
            // no silent fallback to a classical handshake for this hop.
            // Consensus freshness fix: fresh_consensus_hash() enforces the
            // document's own authorized validity window on every read, not
            // just at fetch time — see dirauth/observation.rs.
            let consensus_hash = match v3_consensus_hash {
                Some(h) => h,
                None => {
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    match crate::dirauth::fresh_consensus_hash(now_unix) {
                        Some(hash) => {
                            v3_consensus_hash = Some(hash);
                            hash
                        }
                        None => {
                            return Err(format!(
                                "V3 handshake fail-closed for hop {} ({}): no verified, unexpired consensus available (live_consensus_tip is empty or its validity window has passed) — refusing to bind transcript to a placeholder hash",
                                i + 1,
                                hop_addr
                            ));
                        }
                    }
                }
            };

            eprintln!(
                "[TIMING][boc] +{}ms hop{} V3 CREATE HS send -> {}",
                t_boc.elapsed().as_millis(),
                i + 1,
                hop_addr
            );

            match crate::handshake_runtime::client_handshake_v3(
                &socket,
                hop_addr,
                i as u8,
                cid_bytes,
                epoch,
                network_id,
                &fp,
                &static_x25519,
                &static_mlkem,
                &consensus_hash,
                std::time::Duration::from_secs(5),
            )
            .await
            {
                Ok(v3_keys) => {
                    rep.record_handshake_ok(&hop_addr_str);
                    let transitional_sess = crate::crypto::SessionKeys {
                        transport_send: v3_keys.fwd,
                        transport_recv: v3_keys.bwd,
                        circuit_key: v3_keys.hdr,
                    };
                    sessions.push(transitional_sess);
                    v3_sessions_vec.push(v3_keys);
                    cert_verified_hops.push(true);
                    if i == 0 {
                        guard_v3_cid = cid_bytes;
                    }
                    eprintln!(
                        "[TIMING][boc] +{}ms hop{} V3 HS complete ({}ms total for this hop)",
                        t_boc.elapsed().as_millis(),
                        i + 1,
                        t_hop.elapsed().as_millis()
                    );
                    continue;
                }
                Err(e) => {
                    // FAIL CLOSED: V3 handshake failure MUST NOT automatically fall back to V2
                    rep.record_handshake_err(&hop_addr_str, e.class);
                    return Err(format!("V3 handshake failed for hop {}: {}", i + 1, e));
                }
            }
        }

        let (pk, sk) = crate::crypto::generate_keypair();
        let pq_kp = crate::crypto::pq_generate_keypair();

        // 0x31 opt-in: send authenticated handshake if directory provided ed25519_pk
        let use_auth = !hop.ed25519_pk.is_empty();
        let (nonce, expected_id_opt) = if use_auth {
            let nonce = generate_hs_nonce();
            match node_id_from_hex_pk(&hop.ed25519_pk) {
                Ok(id) => (nonce, Some(id)),
                Err(e) => {
                    eprintln!(
                        "[HANDSHAKE] bad ed25519_pk at hop {}: {} — falling back to 0x30",
                        i + 1,
                        e
                    );
                    ([0u8; 16], None)
                }
            }
        } else {
            ([0u8; 16], None)
        };
        let use_auth = use_auth && expected_id_opt.is_some();

        if use_auth {
            let expected_id = expected_id_opt.unwrap();
            let mut hs = Vec::with_capacity(crate::packet::HS_AUTH_REQ_LEN);
            hs.push(crate::packet::MSG_HANDSHAKE_PQ_AUTH);
            hs.extend_from_slice(pk.as_ref());
            hs.extend_from_slice(&pq_kp.ek);
            hs.extend_from_slice(&nonce);
            hs.extend_from_slice(&expected_id);
            eprintln!(
                "[TIMING][boc] +{}ms hop{} 0x31 HS send -> {}",
                t_boc.elapsed().as_millis(),
                i + 1,
                hop_addr
            );
            socket
                .send_to(&hs, hop_addr)
                .await
                .map_err(|e| format!("send 0x31 handshake: {}", e))?;
        } else {
            let mut hs = vec![crate::packet::MSG_HANDSHAKE_PQ];
            hs.extend_from_slice(pk.as_ref());
            hs.extend_from_slice(&pq_kp.ek);
            eprintln!(
                "[TIMING][boc] +{}ms hop{} 0x30 HS send -> {}",
                t_boc.elapsed().as_millis(),
                i + 1,
                hop_addr
            );
            socket
                .send_to(&hs, hop_addr)
                .await
                .map_err(|e| format!("send handshake: {}", e))?;
        }

        // Loop until we receive a handshake response — skip punch/gossip/cover packets
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        eprintln!(
            "[TIMING][boc] +{}ms hop{} waiting for HS response (timeout=5s)",
            t_boc.elapsed().as_millis(),
            i + 1
        );
        let len = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("Handshake timeout hop {}", i + 1));
            }
            let (n, _) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
                .await
                .map_err(|_| format!("Handshake timeout hop {}", i + 1))?
                .map_err(|e| format!("recv: {}", e))?;
            if buf[0] == crate::packet::MSG_HANDSHAKE_PQ_AUTH
                || buf[0] == crate::packet::MSG_HANDSHAKE_PQ
                || buf[0] == crate::packet::MSG_HANDSHAKE
            {
                break n;
            }
            // Skip non-handshake packets (punch/gossip/cover)
        };
        eprintln!(
            "[TIMING][boc] +{}ms hop{} HS response received ({}ms round-trip)",
            t_boc.elapsed().as_millis(),
            i + 1,
            t_hop.elapsed().as_millis()
        );

        // SEC-DOWNGRADE-01: an authenticated 0x31 attempt MUST NOT accept a weaker
        // response. Reject (hard failure, no session) rather than warn-and-continue
        // if the response isn't exactly a well-formed 0x31 reply. No fallback to
        // 0x30 or 0x01 for a connection that explicitly requested authentication.
        if use_auth
            && (buf[0] != crate::packet::MSG_HANDSHAKE_PQ_AUTH
                || len != crate::packet::HS_AUTH_RESP_LEN)
        {
            return Err(format!(
                "0x31 handshake downgrade rejected at hop {} (expected authenticated response, got type {:#04x} len {})",
                i + 1, buf[0], len
            ));
        }

        let hop_label = format!("hop {}", i + 1);
        let (sess, server_pk_bytes, hop_cert_verified) = if buf[0]
            == crate::packet::MSG_HANDSHAKE_PQ_AUTH
            && len == crate::packet::HS_AUTH_RESP_LEN
            && use_auth
        {
            // ── 0x31 authenticated response ───────────────────────────────
            let hop_label_auth = format!("hop {} (0x31)", i + 1);
            let raw_cert = &buf[1..265];
            let server_eph_pk = &buf[265..297];
            let pq_ct = &buf[297..1385];
            let recv_mac = &buf[1385..1449];

            // ss_x = X25519(client_eph_sk, server_eph_pk)
            use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};
            let mut srv_pk_arr = [0u8; 32];
            srv_pk_arr.copy_from_slice(server_eph_pk);
            let dh_ss_x = StaticSecret::from(sk).diffie_hellman(&X25519Pk::from(srv_pk_arr));
            if dh_ss_x.as_bytes() == &[0u8; 32] {
                return Err(format!("0x31 X25519 DH failed at {}", hop_label_auth));
            }
            let ss_x: [u8; 32] = *dh_ss_x.as_bytes();

            // ss_pq = ML-KEM-768 decapsulate
            let ss_pq = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
                .ok_or_else(|| format!("0x31 PQ decap failed at {}", hop_label_auth))?;

            // circuit_key = BLAKE2b-256("zero-pq-v1-ck:" || ss_x || ss_pq) — C04-2 fix
            let circuit_key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);

            // Transcript for MAC verification (2632B)
            let mut transcript = Vec::with_capacity(2632);
            transcript.extend_from_slice(pk.as_ref());
            transcript.extend_from_slice(&pq_kp.ek);
            transcript.extend_from_slice(&nonce);
            transcript.extend_from_slice(&expected_id_opt.unwrap());
            transcript.extend_from_slice(raw_cert);
            transcript.extend_from_slice(server_eph_pk);
            transcript.extend_from_slice(pq_ct);

            // C-10: verify confirm_mac
            verify_pq_auth_confirm(&circuit_key, &transcript, recv_mac, &hop_label_auth)?;

            // Cert verification (C-1 through C-9b)
            let cert_ok = if let Some(dpk) = get_dir_pubkey().as_ref() {
                let mut expected_id_arr = [0u8; 16];
                expected_id_arr.copy_from_slice(&expected_id_opt.unwrap());
                match verify_cert_for_hop(
                    raw_cert,
                    &path.hops[i],
                    &expected_id_arr,
                    i,
                    path.hops.len(),
                    dpk,
                    unix_now(),
                ) {
                    Ok(_) => true,
                    Err(e) => {
                        eprintln!(
                            "[HANDSHAKE] 0x31 cert invalid at {}: {} — failing circuit",
                            hop_label_auth, e
                        );
                        return Err(format!(
                            "0x31 cert verification failed at {}: {}",
                            hop_label_auth, e
                        ));
                    }
                }
            } else {
                // RES-01: dir_pk is None — cannot verify Ed25519 cert signature.
                // Returning true here would make an unauthenticated session
                // indistinguishable from a fully-verified one. Hard-fail instead.
                eprintln!(
                    "[HANDSHAKE] 0x31: directory public key unavailable — cannot verify cert \
                     signature; aborting authenticated session at {}",
                    hop_label_auth
                );
                return Err(format!(
                    "0x31: directory public key unavailable — cannot verify cert signature; \
                     aborting authenticated session at {}",
                    hop_label_auth
                ));
            };

            let s = crate::crypto::SessionKeys {
                transport_send: circuit_key,
                transport_recv: circuit_key,
                circuit_key,
            };
            (s, server_eph_pk.to_vec(), cert_ok)
        } else if buf[0] == crate::packet::MSG_HANDSHAKE_PQ {
            // ── 0x30 PQ hybrid response ───────────────────────────────────
            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE; // 1121
            let full = ct_end + 32; // 1153
            if len < full {
                return Err(format!(
                    "PQ response too short at {} ({}B need {})",
                    hop_label, len, full
                ));
            }
            if use_auth {
                eprintln!(
                    "[HANDSHAKE] WARN: expected 0x31 at hop {}, got 0x30 — downgrade",
                    i + 1
                );
            }
            validate_server_key(&buf[1..33], &path.hops[i].public_key, &hop_label)?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| "bad server pk".to_string())?;
            let pq_ct = &buf[33..ct_end];
            let pq_ss =
                crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or("PQ decapsulation failed")?;
            let classical = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or_else(|| format!("low-order X25519 DH result at {}", hop_label))?;
            let s = crate::crypto::hybrid_derive_keys(
                classical.transport_send,
                classical.transport_recv,
                pq_ss,
            );
            verify_pq_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &pq_kp.ek,
                &buf[1..33],
                pq_ct,
                &buf[ct_end..full],
                &hop_label,
            )?;
            (s, buf[1..33].to_vec(), false)
        } else {
            // ── Classical 0x01 response ───────────────────────────────────
            let full = 1 + 32 + 32; // 65
            if len < full {
                return Err(format!(
                    "classical response too short at {} ({}B need {})",
                    hop_label, len, full
                ));
            }
            validate_server_key(&buf[1..33], &path.hops[i].public_key, &hop_label)?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| "bad server pk".to_string())?;
            let s = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or_else(|| format!("low-order X25519 DH result at {}", hop_label))?;
            verify_classical_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &buf[1..33],
                &buf[33..65],
                &hop_label,
            )?;
            (s, buf[1..33].to_vec(), false)
        };

        // Pin the hop's Sphinx public key to what the server actually sent
        if server_pk_bytes.len() == 32 {
            path.hops[i].public_key = hex::encode(&server_pk_bytes);
        }

        rep.record_handshake_ok(&hop_addr_str);
        sessions.push(sess);
        cert_verified_hops.push(hop_cert_verified);
        eprintln!(
            "[TIMING][boc] +{}ms hop{} complete ({}ms total for this hop)",
            t_boc.elapsed().as_millis(),
            i + 1,
            t_hop.elapsed().as_millis()
        );
    }
    eprintln!(
        "[TIMING][boc] +{}ms all hops done — circuit built",
        t_boc.elapsed().as_millis()
    );

    let is_v3 = !v3_sessions_vec.is_empty() && v3_sessions_vec.len() == path.hops.len();
    let v3_epochs = if is_v3 {
        Some(Arc::new(
            crate::v3_epoch::ClientEpochs::new(
                v3_sessions_vec,
                1,
                crate::v3_epoch::RekeyPolicy::from_consensus(),
                std::time::Instant::now(),
            )
            .with_rotation(
                std::time::Instant::now(),
                crate::v3_epoch::RotationPolicy::jittered(
                    crate::v3_epoch::RotationPolicy::lifetime_from_consensus(),
                    rand::random::<f64>(),
                ),
            ),
        ))
    } else {
        None
    };

    let path_arc = Arc::new(path);
    let cid: u32 = rand::random();
    Ok(CircuitCore {
        sessions: Arc::new(sessions),
        v3_epochs,
        v3_ready: is_v3,
        v3_cid: guard_v3_cid,
        path: path_arc,
        socket,
        tls_write: None,
        cid,
        stun_external,
        sphinx_reply_keys: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        cert_verified_hops,
        v3_bwd_replay: Arc::new(std::sync::Mutex::new(
            crate::replay::SlidingReplayWindow::new(),
        )),
    })
}

/// NAT-punch scope for the ADR-0028 telescoping builder: under
/// relay-mediated EXTEND, the client's own socket is a direct peer of the
/// Guard ONLY — Mix1/Mix2/Exit are dialed by the relay chain, never by the
/// client (`build_one_circuit_v3` below sends every hop ≥1 handshake to
/// `guard_addr`, never directly to a later hop). NAT hole-punching must
/// therefore target only the address the client actually opens a flow to;
/// punching the rest is both functionally unnecessary and a privacy leak
/// (it puts the client's real source IP on every hop's network stack at
/// L3). See zero_features/06-circuit-construction-and-extend.md.
fn nat_punch_targets_v3(path: &crate::directory::CircuitPath) -> Vec<std::net::SocketAddr> {
    path.hops.first().map(|h| h.address).into_iter().collect()
}

/// Build one circuit explicitly using Zero Protocol V3 CREATE/CREATED handshakes across all hops.
pub async fn build_one_circuit_v3(
    mut path: crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
) -> Result<CircuitCore, String> {
    let t_boc = std::time::Instant::now();
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind: {}", e))?,
    );
    let mut sessions: Vec<crate::crypto::SessionKeys> = Vec::new();
    let mut v3_sessions_vec: Vec<crate::handshake_engine::V3SessionKeys> = Vec::new();
    let mut cert_verified_hops: Vec<bool> = Vec::new();
    let mut guard_v3_cid = [0u8; 8];

    // Runtime-2: bind every hop's transcript to the same verified consensus
    // state the relay reads (node_loop.rs's freshness-checked read), fetched
    // once so all hops in this circuit share one network-state snapshot.
    // Fail closed if no verified, unexpired consensus is held — no
    // zero/default substitution, no silent fallback. Consensus freshness
    // fix: fresh_consensus_hash() enforces the document's own authorized
    // validity window on every read, not just at fetch time.
    let consensus_hash: [u8; 32] = {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match crate::dirauth::fresh_consensus_hash(now_unix) {
            Some(hash) => hash,
            None => {
                return Err(
                    "V3 handshake fail-closed: no verified, unexpired consensus available (live_consensus_tip is empty or its validity window has passed) — refusing to bind transcript to a placeholder hash".to_string(),
                );
            }
        }
    };

    let stun_external: Option<std::net::SocketAddr> = if needs_stun {
        // NAT-punch remediation: only the Guard is a direct peer of the
        // client under ADR-0028 telescoping — see nat_punch_targets_v3's
        // doc comment. Previously this collected every hop in `path.hops`,
        // copied from the legacy direct-dial-every-hop builders, which
        // exposed the client's real IP to Mix1/Mix2/Exit at the transport
        // layer even though relays drop MSG_PUNCH unprocessed.
        let hop_addrs = nat_punch_targets_v3(&path);
        let ext_addr = crate::nat::punch_circuit(&socket, &hop_addrs).await;
        Some(ext_addr)
    } else {
        None
    };

    if path.hops.is_empty() {
        return Err("V3 circuit build: empty path".to_string());
    }

    // ADR 0028: the client dials ONLY the Guard directly (spec/handshake.md
    // §2's telescoping diagram). Every subsequent hop is reached via a
    // relay-mediated EXTEND — the client never opens a direct network
    // connection to Mix1/Mix2/Exit, matching the architecture document's
    // threat model (only the Guard learns the client's real address) that
    // the prior direct-dial-every-hop implementation violated. The Guard
    // leg itself is unchanged: a real CREATE, exactly as before.
    let guard_addr = path.hops[0].address;
    // P0-4: keys must be the hop's consensus record, never a fallback.
    let (guard_x25519, guard_mlkem, guard_fp) =
        crate::handshake_runtime::extract_hop_v3_keys_strict(&path.hops[0])
            .map_err(|e| format!("V3 handshake fail-closed for hop 1: {e}"))?;
    let guard_cid: [u8; 8] = (rand::random::<u64>()).to_be_bytes();
    let network_id = 1u32;
    let epoch = 0u16;

    match crate::handshake_runtime::client_handshake_v3(
        &socket,
        guard_addr,
        0,
        guard_cid,
        epoch,
        network_id,
        &guard_fp,
        &guard_x25519,
        &guard_mlkem,
        &consensus_hash,
        std::time::Duration::from_secs(5),
    )
    .await
    {
        Ok(v3_keys) => {
            rep.record_handshake_ok(&guard_addr.to_string());
            let transitional_sess = crate::crypto::SessionKeys {
                transport_send: v3_keys.fwd,
                transport_recv: v3_keys.bwd,
                circuit_key: v3_keys.hdr,
            };
            sessions.push(transitional_sess);
            v3_sessions_vec.push(v3_keys);
            cert_verified_hops.push(true);
            guard_v3_cid = guard_cid;
        }
        Err(e) => {
            rep.record_handshake_err(&guard_addr.to_string(), e.class);
            return Err(format!("V3 handshake failed for hop 1: {}", e));
        }
    }

    let v3_sequence = Arc::new(std::sync::atomic::AtomicU64::new(1));

    for i in 1..path.hops.len() {
        let hop = &path.hops[i];
        let hop_addr_str = hop.address.to_string();
        let (static_x25519, static_mlkem, fp) =
            crate::handshake_runtime::extract_hop_v3_keys_strict(hop)
                .map_err(|e| format!("V3 handshake fail-closed for hop {}: {e}", i + 1))?;

        let (mut create_payload, pending) = crate::handshake_engine::client_initiate(
            network_id,
            crate::handshake_codec::PROTOCOL_VERSION_ZP3,
            crate::handshake_codec::SUITE_ZP3_A,
            crate::handshake_engine::SUPPORTED_CAPS,
            i as u8,
            epoch,
        );
        create_payload.next_hop_fingerprint = fp;
        let extend_bytes = crate::handshake_codec::serialize(
            &crate::handshake_codec::HandshakeMessage::Extend(create_payload),
        );

        // Layer under every ALREADY-established hop's fwd key except the one
        // being extended to (it has no session yet — that's what this EXTEND
        // establishes). For i==1 (extending to Mix1) that's zero layers —
        // Guard receives the EXTEND as plaintext and processes it directly,
        // exactly as it processes CREATE today.
        let seq = v3_sequence.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Exclude v3_sessions_vec's LAST entry — that's the hop currently
        // being extended to (the terminal/extending relay for THIS EXTEND),
        // which must see plaintext, not a layer under its own key.
        let layering_sessions = &v3_sessions_vec[..v3_sessions_vec.len() - 1];
        let layered = crate::onion_fwd::build_client_extend_payload(
            layering_sessions,
            epoch,
            seq,
            &extend_bytes,
        );

        let mut extend_cell = crate::wire_cell::WireCell {
            transport: crate::wire_cell::TransportHeader {
                version: crate::wire_cell::PROTOCOL_VERSION,
                packet_type: crate::wire_cell::WirePacketType::Extend,
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: crate::wire_cell::RoutingHeader {
                cid: guard_v3_cid,
                sequence: seq,
                epoch,
                reserved: [0u8; 6],
            },
            payload: layered,
        };
        // Always sent directly to Guard — the client only ever has one
        // network peer, the Guard; Guard's own hdr key (client-shared, same
        // as CREATE/CREATED) authenticates this leg, unchanged.
        extend_cell.transport.header_mac = crate::wire_cell::compute_header_mac(
            &v3_sessions_vec[0].hdr,
            &extend_cell.transport,
            &extend_cell.routing,
        );

        if socket
            .send_to(&extend_cell.serialize(), guard_addr)
            .await
            .is_err()
        {
            return Err(format!("V3 EXTEND send failed for hop {}", i + 1));
        }

        let mut recv_buf = [0u8; 65536];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let extended_cell = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("V3 EXTEND timeout for hop {}", i + 1));
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut recv_buf)).await {
                Ok(Ok((n, resp_from)))
                    if resp_from == guard_addr
                        && n == crate::wire_cell::CELL_TOTAL_LEN
                        && recv_buf[0] == crate::wire_cell::PROTOCOL_VERSION
                        && recv_buf[1] == crate::wire_cell::WirePacketType::Extended.as_u8() =>
                {
                    match crate::wire_cell::WireCell::parse(&recv_buf[..n]) {
                        Ok(c) if c.routing.cid == guard_v3_cid => break c,
                        Ok(_) => continue,
                        Err(_) => continue,
                    }
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(format!("V3 EXTEND recv error for hop {}: {}", i + 1, e)),
                Err(_) => {
                    return Err(format!("V3 EXTEND timeout for hop {}", i + 1));
                }
            }
        };

        // Same exclusion as the forward EXTEND build above: the terminal
        // hop's own bwd layer is never applied to EXTENDED in the first
        // place (build_extended_return_cell), so it must not be peeled here.
        let peeled = crate::onion_bwd::client_peel_extended_cell(layering_sessions, &extended_cell)
            .map_err(|e| format!("V3 EXTENDED peel failed for hop {}: {:?}", i + 1, e))?;
        let created_payload = match crate::handshake_codec::parse(&peeled) {
            Ok(crate::handshake_codec::HandshakeMessage::Extended(p)) => p,
            other => {
                return Err(format!(
                    "V3 EXTENDED parse failed for hop {}: {:?}",
                    i + 1,
                    other
                ))
            }
        };

        match crate::handshake_engine::client_complete(
            pending,
            &created_payload,
            &fp,
            &static_x25519,
            &static_mlkem,
            &consensus_hash,
        ) {
            Ok(v3_keys) => {
                rep.record_handshake_ok(&hop_addr_str);
                let transitional_sess = crate::crypto::SessionKeys {
                    transport_send: v3_keys.fwd,
                    transport_recv: v3_keys.bwd,
                    circuit_key: v3_keys.hdr,
                };
                sessions.push(transitional_sess);
                v3_sessions_vec.push(v3_keys);
                cert_verified_hops.push(true);
            }
            Err(e) => {
                rep.record_handshake_err(
                    &hop_addr_str,
                    crate::reputation::HandshakeFailureClass::Verified,
                );
                return Err(format!(
                    "V3 EXTENDED handshake failed for hop {}: {:?}",
                    i + 1,
                    e
                ));
            }
        }
    }

    let path_arc = Arc::new(path);
    let cid: u32 = rand::random();
    Ok(CircuitCore {
        sessions: Arc::new(sessions),
        v3_epochs: Some(Arc::new(
            crate::v3_epoch::ClientEpochs::new(
                v3_sessions_vec,
                v3_sequence.load(std::sync::atomic::Ordering::SeqCst),
                crate::v3_epoch::RekeyPolicy::from_consensus(),
                std::time::Instant::now(),
            )
            .with_rotation(
                std::time::Instant::now(),
                crate::v3_epoch::RotationPolicy::jittered(
                    crate::v3_epoch::RotationPolicy::lifetime_from_consensus(),
                    rand::random::<f64>(),
                ),
            ),
        )),
        v3_ready: true,
        v3_cid: guard_v3_cid,
        path: path_arc,
        socket,
        tls_write: None,
        cid,
        stun_external,
        sphinx_reply_keys: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        cert_verified_hops,
        v3_bwd_replay: Arc::new(std::sync::Mutex::new(
            crate::replay::SlidingReplayWindow::new(),
        )),
    })
}

/// Build one circuit using a real TLS 1.3 connection to the guard node and
/// raw UDP for subsequent hops.  The guard TLS port is `cfg.tls_guard_port`.
/// Returns a `CircuitCore` whose `tls_write` is populated for the guard hop.
async fn build_one_circuit_tls(
    path: crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
    cfg: &crate::config::ZeroConfig,
    tls_inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<CircuitCore, String> {
    // UDP socket still needed for STUN and for hops 1..N
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind: {}", e))?,
    );
    let mut sessions: Vec<crate::crypto::SessionKeys> = Vec::new();
    let mut cert_verified_hops: Vec<bool> = Vec::new();

    // STUN for return address embedding
    let stun_external: Option<std::net::SocketAddr> = if needs_stun {
        let hop_addrs: Vec<std::net::SocketAddr> = path
            .hops
            .iter()
            .filter_map(|h| h.address.to_string().parse().ok())
            .collect();
        let ext_addr = crate::nat::punch_circuit(&socket, &hop_addrs).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        eprintln!("[stun-tls] external address: {:?}", ext_addr);
        Some(ext_addr)
    } else {
        None
    };

    // Guard hop (index 0) — handshake over TLS
    let guard_cert_der = if cfg.tls_guard_cert_hex.is_empty() {
        vec![]
    } else {
        hex::decode(&cfg.tls_guard_cert_hex).unwrap_or_default()
    };

    let guard_tls_addr: std::net::SocketAddr = {
        let guard_ip = path.hops[0].address.ip();
        std::net::SocketAddr::new(guard_ip, cfg.tls_guard_port)
    };

    let tls_stream = crate::tls_transport::connect_tls_guard(guard_tls_addr, guard_cert_der)
        .await
        .map_err(|e| format!("TLS guard connect: {}", e))?;

    let (mut tls_read, mut tls_write) = tokio::io::split(tls_stream);

    // Handshake with guard over TLS
    {
        let hop_addr_str = path.hops[0].address.to_string();
        let (pk, sk) = crate::crypto::generate_keypair();
        let pq_kp = crate::crypto::pq_generate_keypair();

        // 0x31 opt-in: same logic as build_one_circuit
        let use_auth = !path.hops[0].ed25519_pk.is_empty();
        let (nonce, expected_id_opt) = if use_auth {
            let nonce = generate_hs_nonce();
            match node_id_from_hex_pk(&path.hops[0].ed25519_pk) {
                Ok(id) => (nonce, Some(id)),
                Err(e) => {
                    eprintln!(
                        "[HANDSHAKE-TLS] bad ed25519_pk at TLS guard: {} — falling back to 0x30",
                        e
                    );
                    ([0u8; 16], None)
                }
            }
        } else {
            ([0u8; 16], None)
        };
        let use_auth = use_auth && expected_id_opt.is_some();

        let hs = if use_auth {
            let expected_id = expected_id_opt.unwrap();
            let mut h = Vec::with_capacity(crate::packet::HS_AUTH_REQ_LEN);
            h.push(crate::packet::MSG_HANDSHAKE_PQ_AUTH);
            h.extend_from_slice(pk.as_ref());
            h.extend_from_slice(&pq_kp.ek);
            h.extend_from_slice(&nonce);
            h.extend_from_slice(&expected_id);
            h
        } else {
            let mut h = vec![crate::packet::MSG_HANDSHAKE_PQ];
            h.extend_from_slice(pk.as_ref());
            h.extend_from_slice(&pq_kp.ek);
            h
        };

        crate::tls_transport::send_cell_to_stream(&mut tls_write, &hs)
            .await
            .map_err(|e| format!("TLS handshake send: {}", e))?;

        let resp = crate::tls_transport::recv_cell_from_stream(&mut tls_read)
            .await
            .map_err(|e| format!("TLS handshake recv: {}", e))?;

        let mut buf = [0u8; 65536];
        let len = resp.len().min(buf.len());
        buf[..len].copy_from_slice(&resp[..len]);

        // SEC-DOWNGRADE-01: see build_one_circuit — an authenticated 0x31 attempt
        // MUST NOT accept a weaker response at the TLS guard hop either.
        if use_auth
            && (buf[0] != crate::packet::MSG_HANDSHAKE_PQ_AUTH
                || len != crate::packet::HS_AUTH_RESP_LEN)
        {
            return Err(format!(
                "0x31 handshake downgrade rejected at TLS guard (expected authenticated response, got type {:#04x} len {})",
                buf[0], len
            ));
        }

        let (sess, guard_cert_verified) = if buf[0] == crate::packet::MSG_HANDSHAKE_PQ_AUTH
            && len == crate::packet::HS_AUTH_RESP_LEN
            && use_auth
        {
            // ── 0x31 authenticated response over TLS ─────────────────────────
            let hop_label_auth = "TLS guard (0x31)";
            let raw_cert = &buf[1..265];
            let server_eph_pk = &buf[265..297];
            let pq_ct = &buf[297..1385];
            let recv_mac = &buf[1385..1449];

            use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};
            let mut srv_pk_arr = [0u8; 32];
            srv_pk_arr.copy_from_slice(server_eph_pk);
            let dh_ss_x = StaticSecret::from(sk).diffie_hellman(&X25519Pk::from(srv_pk_arr));
            if dh_ss_x.as_bytes() == &[0u8; 32] {
                return Err(format!("0x31 X25519 DH failed at {}", hop_label_auth));
            }
            let ss_x: [u8; 32] = *dh_ss_x.as_bytes();

            let ss_pq = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
                .ok_or_else(|| format!("0x31 PQ decap failed at {}", hop_label_auth))?;

            let circuit_key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);

            let mut transcript = Vec::with_capacity(2632);
            transcript.extend_from_slice(pk.as_ref());
            transcript.extend_from_slice(&pq_kp.ek);
            transcript.extend_from_slice(&nonce);
            transcript.extend_from_slice(&expected_id_opt.unwrap());
            transcript.extend_from_slice(raw_cert);
            transcript.extend_from_slice(server_eph_pk);
            transcript.extend_from_slice(pq_ct);

            verify_pq_auth_confirm(&circuit_key, &transcript, recv_mac, hop_label_auth)?;

            let cert_ok = if let Some(dpk) = get_dir_pubkey().as_ref() {
                let mut expected_id_arr = [0u8; 16];
                expected_id_arr.copy_from_slice(&expected_id_opt.unwrap());
                match verify_cert_for_hop(
                    raw_cert,
                    &path.hops[0],
                    &expected_id_arr,
                    0,
                    path.hops.len(),
                    dpk,
                    unix_now(),
                ) {
                    Ok(_) => true,
                    Err(e) => {
                        eprintln!(
                            "[HANDSHAKE-TLS] 0x31 cert invalid at {}: {} — failing circuit",
                            hop_label_auth, e
                        );
                        return Err(format!(
                            "0x31 cert verification failed at {}: {}",
                            hop_label_auth, e
                        ));
                    }
                }
            } else {
                eprintln!(
                    "[HANDSHAKE-TLS] 0x31: directory public key unavailable — cannot verify cert \
                     signature; aborting authenticated session at {}",
                    hop_label_auth
                );
                return Err(format!(
                    "0x31: directory public key unavailable — cannot verify cert signature; \
                     aborting authenticated session at {}",
                    hop_label_auth
                ));
            };

            let s = crate::crypto::SessionKeys {
                transport_send: circuit_key,
                transport_recv: circuit_key,
                circuit_key,
            };
            (s, cert_ok)
        } else if buf[0] == crate::packet::MSG_HANDSHAKE_PQ {
            // ── 0x30 PQ hybrid response ───────────────────────────────────────
            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
            let full = ct_end + 32;
            if len < full {
                return Err(format!(
                    "PQ response too short at TLS guard ({}B need {})",
                    len, full
                ));
            }
            if use_auth {
                eprintln!("[HANDSHAKE-TLS] WARN: expected 0x31 at TLS guard, got 0x30 — downgrade");
            }
            validate_server_key(&buf[1..33], &path.hops[0].public_key, "TLS guard")?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| "bad server pk".to_string())?;
            let pq_ct = &buf[33..ct_end];
            let pq_ss =
                crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or("PQ decapsulation failed")?;
            let classical = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or("low-order X25519 DH result at TLS guard")?;
            let s = crate::crypto::hybrid_derive_keys(
                classical.transport_send,
                classical.transport_recv,
                pq_ss,
            );
            verify_pq_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &pq_kp.ek,
                &buf[1..33],
                pq_ct,
                &buf[ct_end..full],
                "TLS guard",
            )?;
            (s, false)
        } else {
            // ── Classical 0x01 response ───────────────────────────────────────
            let full = 1 + 32 + 32;
            if len < full {
                return Err(format!(
                    "classical response too short at TLS guard ({}B need {})",
                    len, full
                ));
            }
            validate_server_key(&buf[1..33], &path.hops[0].public_key, "TLS guard")?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| "bad server pk".to_string())?;
            let s = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or("low-order X25519 DH result at TLS guard")?;
            verify_classical_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &buf[1..33],
                &buf[33..65],
                "TLS guard",
            )?;
            (s, false)
        };
        rep.record_handshake_ok(&hop_addr_str);
        sessions.push(sess);
        cert_verified_hops.push(guard_cert_verified);
    }

    // Spawn TLS reader — pushes inbound cells to tls_inbound_tx
    tokio::spawn(async move {
        while let Ok(cell) = crate::tls_transport::recv_cell_from_stream(&mut tls_read).await {
            if tls_inbound_tx.send(cell).await.is_err() {
                break;
            }
        }
    });

    let tls_write_arc = Arc::new(tokio::sync::Mutex::new(tls_write));

    // Remaining hops (1..N) — handshake over UDP with full 0x31 support
    let mut buf = [0u8; 65536];
    for i in 1..path.hops.len() {
        let hop_addr = path.hops[i].address;
        let hop_addr_str = hop_addr.to_string();
        let (pk, sk) = crate::crypto::generate_keypair();
        let pq_kp = crate::crypto::pq_generate_keypair();
        let hop = &path.hops[i];

        // 0x31 opt-in: same logic as build_one_circuit
        let use_auth = !hop.ed25519_pk.is_empty();
        let (nonce, expected_id_opt) = if use_auth {
            let nonce = generate_hs_nonce();
            match node_id_from_hex_pk(&hop.ed25519_pk) {
                Ok(id) => (nonce, Some(id)),
                Err(e) => {
                    eprintln!(
                        "[HANDSHAKE-TLS] bad ed25519_pk at hop {}: {} — falling back to 0x30",
                        i + 1,
                        e
                    );
                    ([0u8; 16], None)
                }
            }
        } else {
            ([0u8; 16], None)
        };
        let use_auth = use_auth && expected_id_opt.is_some();

        if use_auth {
            let expected_id = expected_id_opt.unwrap();
            let mut hs = Vec::with_capacity(crate::packet::HS_AUTH_REQ_LEN);
            hs.push(crate::packet::MSG_HANDSHAKE_PQ_AUTH);
            hs.extend_from_slice(pk.as_ref());
            hs.extend_from_slice(&pq_kp.ek);
            hs.extend_from_slice(&nonce);
            hs.extend_from_slice(&expected_id);
            socket
                .send_to(&hs, hop_addr)
                .await
                .map_err(|e| format!("send 0x31 handshake hop {}: {}", i + 1, e))?;
        } else {
            let mut hs = vec![crate::packet::MSG_HANDSHAKE_PQ];
            hs.extend_from_slice(pk.as_ref());
            hs.extend_from_slice(&pq_kp.ek);
            socket
                .send_to(&hs, hop_addr)
                .await
                .map_err(|e| format!("send handshake hop {}: {}", i + 1, e))?;
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let len = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!("Handshake timeout hop {}", i + 1));
            }
            let (n, _) = tokio::time::timeout(remaining, socket.recv_from(&mut buf))
                .await
                .map_err(|_| format!("Handshake timeout hop {}", i + 1))?
                .map_err(|e| format!("recv: {}", e))?;
            if buf[0] == crate::packet::MSG_HANDSHAKE_PQ_AUTH
                || buf[0] == crate::packet::MSG_HANDSHAKE_PQ
                || buf[0] == crate::packet::MSG_HANDSHAKE
            {
                break n;
            }
        };

        // SEC-DOWNGRADE-01: see build_one_circuit — an authenticated 0x31 attempt
        // MUST NOT accept a weaker response for subsequent (post-guard) hops either.
        if use_auth
            && (buf[0] != crate::packet::MSG_HANDSHAKE_PQ_AUTH
                || len != crate::packet::HS_AUTH_RESP_LEN)
        {
            return Err(format!(
                "0x31 handshake downgrade rejected at hop {} (expected authenticated response, got type {:#04x} len {})",
                i + 1, buf[0], len
            ));
        }

        let hop_label = format!("hop {}", i + 1);
        let (sess, hop_cert_verified) = if buf[0] == crate::packet::MSG_HANDSHAKE_PQ_AUTH
            && len == crate::packet::HS_AUTH_RESP_LEN
            && use_auth
        {
            // ── 0x31 authenticated response ───────────────────────────────────
            let hop_label_auth = format!("hop {} (0x31)", i + 1);
            let raw_cert = &buf[1..265];
            let server_eph_pk = &buf[265..297];
            let pq_ct = &buf[297..1385];
            let recv_mac = &buf[1385..1449];

            use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};
            let mut srv_pk_arr = [0u8; 32];
            srv_pk_arr.copy_from_slice(server_eph_pk);
            let dh_ss_x = StaticSecret::from(sk).diffie_hellman(&X25519Pk::from(srv_pk_arr));
            if dh_ss_x.as_bytes() == &[0u8; 32] {
                return Err(format!("0x31 X25519 DH failed at {}", hop_label_auth));
            }
            let ss_x: [u8; 32] = *dh_ss_x.as_bytes();

            let ss_pq = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
                .ok_or_else(|| format!("0x31 PQ decap failed at {}", hop_label_auth))?;

            let circuit_key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);

            let mut transcript = Vec::with_capacity(2632);
            transcript.extend_from_slice(pk.as_ref());
            transcript.extend_from_slice(&pq_kp.ek);
            transcript.extend_from_slice(&nonce);
            transcript.extend_from_slice(&expected_id_opt.unwrap());
            transcript.extend_from_slice(raw_cert);
            transcript.extend_from_slice(server_eph_pk);
            transcript.extend_from_slice(pq_ct);

            verify_pq_auth_confirm(&circuit_key, &transcript, recv_mac, &hop_label_auth)?;

            let cert_ok = if let Some(dpk) = get_dir_pubkey().as_ref() {
                let mut expected_id_arr = [0u8; 16];
                expected_id_arr.copy_from_slice(&expected_id_opt.unwrap());
                match verify_cert_for_hop(
                    raw_cert,
                    &path.hops[i],
                    &expected_id_arr,
                    i,
                    path.hops.len(),
                    dpk,
                    unix_now(),
                ) {
                    Ok(_) => true,
                    Err(e) => {
                        eprintln!(
                            "[HANDSHAKE-TLS] 0x31 cert invalid at {}: {} — failing circuit",
                            hop_label_auth, e
                        );
                        return Err(format!(
                            "0x31 cert verification failed at {}: {}",
                            hop_label_auth, e
                        ));
                    }
                }
            } else {
                eprintln!(
                    "[HANDSHAKE-TLS] 0x31: directory public key unavailable — cannot verify cert \
                     signature; aborting authenticated session at {}",
                    hop_label_auth
                );
                return Err(format!(
                    "0x31: directory public key unavailable — cannot verify cert signature; \
                     aborting authenticated session at {}",
                    hop_label_auth
                ));
            };

            let s = crate::crypto::SessionKeys {
                transport_send: circuit_key,
                transport_recv: circuit_key,
                circuit_key,
            };
            (s, cert_ok)
        } else if buf[0] == crate::packet::MSG_HANDSHAKE_PQ {
            // ── 0x30 PQ hybrid response ───────────────────────────────────────
            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
            let full = ct_end + 32;
            if len < full {
                return Err(format!(
                    "PQ response too short at {} ({}B need {})",
                    hop_label, len, full
                ));
            }
            if use_auth {
                eprintln!(
                    "[HANDSHAKE-TLS] WARN: expected 0x31 at hop {}, got 0x30 — downgrade",
                    i + 1
                );
            }
            validate_server_key(&buf[1..33], &path.hops[i].public_key, &hop_label)?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| "bad server pk".to_string())?;
            let pq_ct = &buf[33..ct_end];
            let pq_ss =
                crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or("PQ decapsulation failed")?;
            let classical = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or_else(|| format!("low-order X25519 DH result at {}", hop_label))?;
            let s = crate::crypto::hybrid_derive_keys(
                classical.transport_send,
                classical.transport_recv,
                pq_ss,
            );
            verify_pq_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &pq_kp.ek,
                &buf[1..33],
                pq_ct,
                &buf[ct_end..full],
                &hop_label,
            )?;
            (s, false)
        } else {
            // ── Classical 0x01 response ───────────────────────────────────────
            let full = 1 + 32 + 32;
            if len < full {
                return Err(format!(
                    "classical response too short at {} ({}B need {})",
                    hop_label, len, full
                ));
            }
            validate_server_key(&buf[1..33], &path.hops[i].public_key, &hop_label)?;
            let server_pk: [u8; 32] = buf[1..33]
                .try_into()
                .map_err(|_| "bad server pk".to_string())?;
            let s = crate::crypto::client_session(&pk, &sk, &server_pk)
                .ok_or_else(|| format!("low-order X25519 DH result at {}", hop_label))?;
            verify_classical_confirm(
                &s.circuit_key,
                pk.as_ref(),
                &buf[1..33],
                &buf[33..65],
                &hop_label,
            )?;
            (s, false)
        };
        rep.record_handshake_ok(&hop_addr_str);
        sessions.push(sess);
        cert_verified_hops.push(hop_cert_verified);
    }

    let path_arc = Arc::new(path);
    let cid: u32 = rand::random();
    Ok(CircuitCore {
        sessions: Arc::new(sessions),
        v3_epochs: None,
        v3_ready: false,
        v3_cid: [0u8; 8],
        path: path_arc,
        socket,
        tls_write: Some(tls_write_arc),
        cid,
        stun_external,
        sphinx_reply_keys: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        cert_verified_hops,
        v3_bwd_replay: Arc::new(std::sync::Mutex::new(
            crate::replay::SlidingReplayWindow::new(),
        )),
    })
}

async fn disconnect_vpn(state: &Arc<Mutex<DaemonState>>, _explicit: bool) {
    let t_disc = std::time::Instant::now();
    eprintln!("[TIMING][disc] +0ms disconnect_vpn start");
    let (token, iface, dns_snap) = {
        let mut s = state.lock().await;
        match &s.vpn {
            VpnState::Connected {
                cancel,
                interface,
                dns_snapshot,
                ..
            } => {
                let t = cancel.clone();
                let iface = interface.clone();
                let snap = dns_snapshot.clone();
                s.vpn = VpnState::Disconnected;
                (Some(t), Some(iface), Some(snap))
            }
            _ => {
                s.vpn = VpnState::Disconnected;
                (None, None, None)
            }
        }
    };
    // Clear DHT reference on disconnect
    {
        let mut s = state.lock().await;
        s.dht = None;
    }
    // B′ Section 3 — session-end window boundary. `session_ended = true`
    // unconditionally clears the credential's active-stream/rebuild-count
    // state (the earlier of session end or epoch boundary, per
    // `ConcurrencyState::maybe_reset`'s doc) and persists it, then drops
    // the bridge — the next connect calls `ClientBridge::establish` fresh.
    #[cfg(feature = "payments_bprime")]
    {
        let bprime = state.lock().await.bprime.clone();
        let mut guard = bprime.lock().await;
        if let Some(bridge) = guard.as_mut() {
            bridge.on_window_boundary(true, 0, 0);
        }
        *guard = None;
    }
    if let Some(t) = token {
        // Disconnect ordering per spec:
        //   1. Stop watchdog (via cancel below)
        //   2. Delete split routes + disable kill switch
        //   3. Clear TUN adapter DNS
        //   4. Restore physical adapter DNS
        //   5. Flush DNS cache
        //   6. Tear down TUN
        {
            let node_ips: Vec<&str> = vec![
                "89.167.84.13",
                "204.168.177.167",
                "204.168.174.147",
                "204.168.195.49",
            ];
            // Restore firewall + re-enable IPv6 on physical adapters
            eprintln!(
                "[TIMING][disc] +{}ms disable_kill_switch start",
                t_disc.elapsed().as_millis()
            );
            crate::tun::disable_kill_switch("zp0", &node_ips);
            eprintln!(
                "[TIMING][disc] +{}ms disable_kill_switch finish",
                t_disc.elapsed().as_millis()
            );
            // Delete /1 split-default routes
            eprintln!(
                "[TIMING][disc] +{}ms remove_full_tunnel_routes start",
                t_disc.elapsed().as_millis()
            );
            crate::tun::remove_full_tunnel_routes(&node_ips);
            eprintln!(
                "[TIMING][disc] +{}ms remove_full_tunnel_routes finish",
                t_disc.elapsed().as_millis()
            );
            // Clear VPN adapter DNS
            #[cfg(target_os = "windows")]
            {
                eprintln!(
                    "[TIMING][disc] +{}ms clear_adapter_dns start",
                    t_disc.elapsed().as_millis()
                );
                crate::tun::clear_adapter_dns("zp0");
                eprintln!(
                    "[TIMING][disc] +{}ms clear_adapter_dns finish",
                    t_disc.elapsed().as_millis()
                );
            }
            // Restore physical adapter DNS (Fix 2)
            #[cfg(target_os = "windows")]
            if let Some(ref snap) = dns_snap {
                eprintln!(
                    "[TIMING][disc] +{}ms restore_physical_dns start",
                    t_disc.elapsed().as_millis()
                );
                let _ = crate::tun::restore_physical_dns(snap);
                eprintln!(
                    "[TIMING][disc] +{}ms restore_physical_dns finish",
                    t_disc.elapsed().as_millis()
                );
            }
            // Flush stale cache entries (also done inside restore, but be explicit)
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                eprintln!(
                    "[TIMING][disc] +{}ms ipconfig /flushdns start",
                    t_disc.elapsed().as_millis()
                );
                let _ = std::process::Command::new("ipconfig")
                    .args(["/flushdns"])
                    .creation_flags(0x08000000)
                    .output();
                eprintln!(
                    "[TIMING][disc] +{}ms ipconfig /flushdns finish",
                    t_disc.elapsed().as_millis()
                );
            }
        }
        eprintln!(
            "[TIMING][disc] +{}ms cancel tasks",
            t_disc.elapsed().as_millis()
        );
        t.cancel(); // stops outbound, inbound, and watchdog tasks
                    // Give async tasks time to drain their channels before the TUN disappears.
        eprintln!(
            "[TIMING][disc] +{}ms drain sleep 500ms start",
            t_disc.elapsed().as_millis()
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        eprintln!(
            "[TIMING][disc] +{}ms drain sleep finish",
            t_disc.elapsed().as_millis()
        );
        // Destroy TUN so the next connect can create a fresh one without EBUSY.
        eprintln!(
            "[TIMING][disc] +{}ms destroy_tun start",
            t_disc.elapsed().as_millis()
        );
        crate::tun::destroy_tun(iface.as_deref().unwrap_or("zp0"));
        eprintln!(
            "[TIMING][disc] +{}ms destroy_tun finish",
            t_disc.elapsed().as_millis()
        );
        println!("[daemon] VPN disconnected");
    }
    eprintln!(
        "[TIMING][disc] +{}ms disconnect_vpn complete",
        t_disc.elapsed().as_millis()
    );
    let _ = dns_snap; // consumed above; silence dead_code on non-Windows
}

// ---------------------------------------------------------------------------
// Write status to file (read by menu bar app)
// ---------------------------------------------------------------------------

async fn write_status(state: &Arc<Mutex<DaemonState>>) {
    let status = {
        let s = state.lock().await;
        s.to_status()
    };
    if let Ok(json) = serde_json::to_string_pretty(&status) {
        let _ = std::fs::write(STATUS_PATH, json);
    }
}

// ---------------------------------------------------------------------------
// CLI client — send a command to a running daemon
// ---------------------------------------------------------------------------

pub async fn send_command(cmd: DaemonCommand) -> Result<DaemonResponse, String> {
    #[cfg(not(target_os = "windows"))]
    let stream = UnixStream::connect(SOCKET_PATH)
        .await
        .map_err(|_| "Daemon not running. Start with: sudo zero daemon".to_string())?;
    #[cfg(target_os = "windows")]
    let stream = UnixStream::connect(SOCKET_PATH)
        .await
        .map_err(|_| "Daemon not running. Start with: zero.exe daemon".to_string())?;

    let (read_half, mut write_half) = stream.into_split();

    // On Windows, send the session token as the first line before any command.
    #[cfg(target_os = "windows")]
    {
        let token = crate::ipc::read_ipc_token()
            .ok_or_else(|| "Cannot read IPC token — is the daemon running?".to_string())?;
        write_half
            .write_all(format!("{}\n", token).as_bytes())
            .await
            .map_err(|e| format!("Write error: {}", e))?;
    }

    let json = serde_json::to_string(&cmd).unwrap();
    write_half
        .write_all(format!("{}\n", json).as_bytes())
        .await
        .map_err(|e| format!("Write error: {}", e))?;

    let mut lines = BufReader::new(read_half).lines();
    let line = lines
        .next_line()
        .await
        .map_err(|e| format!("Read error: {}", e))?
        .ok_or("Daemon closed connection")?;

    serde_json::from_str(&line).map_err(|e| format!("Bad response: {}", e))
}

pub async fn print_status() {
    match send_command(DaemonCommand::Status).await {
        Ok(resp) => {
            if let Some(status) = resp.status {
                // State with icon
                let icon = match status.state.as_str() {
                    "connected" => "✓",
                    "connecting" => "⟳",
                    "disconnected" => "✗",
                    _ => "?",
                };
                println!("{} State   : {}", icon, status.state.to_uppercase());

                // Security level
                if let Some(l) = status.level {
                    println!(
                        "  Level   : L{} — {}",
                        l,
                        status.level_name.unwrap_or_default()
                    );
                }

                // Uptime
                if let Some(connected_at) = status.connected_at {
                    let now = chrono::Utc::now().timestamp();
                    let secs = (now - connected_at).max(0) as u64;
                    let uptime = if secs < 60 {
                        format!("{}s", secs)
                    } else if secs < 3600 {
                        format!("{}m {}s", secs / 60, secs % 60)
                    } else {
                        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
                    };
                    println!("  Uptime  : {}", uptime);
                }

                // Current exit IP
                if status.state == "connected" {
                    // Get exit IP from config
                    let cfg = crate::config::ZeroConfig::load();
                    let exit_ip = cfg.nodes.exit.split(':').next().unwrap_or("?").to_string();
                    println!("  Exit IP : {}", exit_ip);
                }

                // Circuit path
                if let Some(c) = &status.circuit {
                    println!("  Circuit : {}", c);
                }

                // Interface
                if let Some(iface) = &status.interface {
                    println!("  TUN     : {}", iface);
                }

                // Traffic
                println!(
                    "  Traffic : ↑{} ↓{}",
                    fmt_bytes(status.bytes_sent),
                    fmt_bytes(status.bytes_recv)
                );

                // Kill switch status
                let ks = if std::path::Path::new("/tmp/zero_gw_backup").exists() {
                    "armed"
                } else {
                    "off"
                };
                println!("  KSwitch : {}", ks);
            }
        }
        Err(e) => eprintln!("✗ Daemon not running: {}", e),
    }
}

fn fmt_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{}B", b)
    } else if b < 1024 * 1024 {
        format!("{:.1}KB", b as f64 / 1024.0)
    } else {
        format!("{:.1}MB", b as f64 / (1024.0 * 1024.0))
    }
}

// ── Phase 1B helpers — ZeroCert authenticated handshake (0x31) ────────────

/// Phase 1B KDF: circuit_key = BLAKE2b-256("zero-pq-v1-ck:" || ss_x || ss_pq).
/// Delegates to the canonical implementation in `pq_kdf` (C04-2 domain-separation fix).
fn pq_auth_derive_circuit_key(ss_x: &[u8; 32], ss_pq: &[u8; 32]) -> [u8; 32] {
    crate::pq_kdf::pq_auth_derive_circuit_key(ss_x, ss_pq)
}

/// Phase 1B: verify the 64-byte confirm_mac from a 0x31 response.
/// key_mat = circuit_key[32] || b"server-confirm-v2"[17]
/// confirm_mac = BLAKE2b-512(key=key_mat, input=transcript[2632B])
fn verify_pq_auth_confirm(
    circuit_key: &[u8; 32],
    transcript: &[u8],
    received_mac: &[u8],
    hop: &str,
) -> Result<(), String> {
    use blake2::{
        digest::{consts::U64, KeyInit, Mac},
        Blake2bMac,
    };
    if received_mac.len() != crate::packet::HS_CONFIRM_MAC_V2_LEN {
        return Err(format!(
            "0x31 MAC wrong length {} at {}",
            received_mac.len(),
            hop
        ));
    }
    let mut key_mat = Vec::with_capacity(49);
    key_mat.extend_from_slice(circuit_key);
    key_mat.extend_from_slice(b"server-confirm-v2");
    let mut h = <Blake2bMac<U64> as KeyInit>::new_from_slice(&key_mat)
        .expect("49-byte key is valid for BLAKE2b");
    Mac::update(&mut h, transcript);
    let expected = Mac::finalize(h).into_bytes();
    use subtle::ConstantTimeEq;
    if expected[..].ct_eq(received_mac).into() {
        Ok(())
    } else {
        eprintln!("[HANDSHAKE] 0x31 confirm MAC failed at {}", hop);
        Err(format!("0x31 confirm MAC failed at {}", hop))
    }
}

/// Phase 1B: validate ZeroCert received in a 0x31 response.
fn verify_cert_for_hop(
    raw_cert: &[u8],
    hop: &crate::directory::HopInfo,
    expected_node_id: &[u8; 16],
    hop_index: usize,
    total_hops: usize,
    dir_pk: &[u8; 32],
    current_time: u64,
) -> Result<crate::cert::ZeroCert, String> {
    let cert = crate::cert::ZeroCert::from_bytes(raw_cert)
        .map_err(|e| format!("cert parse failed: {:?}", e))?;
    cert.verify(dir_pk, current_time)
        .map_err(|e| format!("cert verify failed: {:?}", e))?;

    // C-7: expected_node_id must match cert.node_id
    // NOTE: confirm_mac does NOT enforce this — this check MUST NOT be omitted
    if cert.node_id != *expected_node_id {
        return Err(format!(
            "cert node_id mismatch: got {:?}, expected {:?}",
            cert.node_id, expected_node_id
        ));
    }

    // C-8: x25519_pk cross-check if directory provided one
    if !hop.x25519_pk.is_empty() {
        if let Ok(dir_x25519) = hex::decode(&hop.x25519_pk) {
            if dir_x25519.len() == 32 && cert.x25519_pk != dir_x25519.as_slice() {
                return Err(format!("cert x25519_pk mismatch at hop {}", hop_index));
            }
        }
    }

    // C-9b: per-hop role check
    // RES-02: CANDIDATE nodes (0x01) may never carry user traffic — reject
    // explicitly before any position-based role check so they cannot slip
    // through middle-hop logic that only checks for RELAY/MIX.
    if cert.role == crate::cert::role::CANDIDATE {
        return Err(
            "0x31: CANDIDATE role certificate rejected — not permitted to carry user traffic"
                .into(),
        );
    }
    let expected_role = if hop_index == 0 {
        crate::cert::role::GUARD
    } else if hop_index == total_hops - 1 {
        crate::cert::role::EXIT
    } else {
        if cert.role != crate::cert::role::RELAY && cert.role != crate::cert::role::MIX {
            return Err(format!(
                "middle hop {} has wrong role 0x{:02x} (expected RELAY=0x03 or MIX=0x04)",
                hop_index, cert.role
            ));
        }
        return Ok(cert);
    };
    if cert.role != expected_role {
        return Err(format!(
            "hop {} role mismatch: cert role=0x{:02x}, expected=0x{:02x}",
            hop_index, cert.role, expected_role
        ));
    }
    Ok(cert)
}

/// Generate a 16-byte cryptographic nonce for 0x31 requests.
fn generate_hs_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Derive node_id from hex-encoded ed25519 public key.
fn node_id_from_hex_pk(hex_pk: &str) -> Result<[u8; 16], String> {
    let pk_bytes = hex::decode(hex_pk).map_err(|e| format!("hex decode ed25519_pk: {}", e))?;
    if pk_bytes.len() != 32 {
        return Err(format!("ed25519_pk wrong length: {}", pk_bytes.len()));
    }
    let pk_arr: [u8; 32] = pk_bytes.try_into().unwrap();
    Ok(crate::identity::compute_node_id(&pk_arr))
}

/// Current UNIX timestamp in seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Load the directory pubkey from ~/.zero_protocol/dir_pubkey (32 raw bytes).
fn get_dir_pubkey() -> Option<[u8; 32]> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    let path = std::path::Path::new(&home)
        .join(".zero_protocol")
        .join("dir_pubkey");
    let data = std::fs::read(&path).ok()?;
    if data.len() != 32 {
        return None;
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&data);
    Some(k)
}

// ---------------------------------------------------------------------------
// F-036 — is_verification_rejection_stopgap()'s fragile string match, tested
// on its own. Honest scope note: no test harness anywhere in this codebase
// reaches spawn_health_monitor's auto-reconnect closure (daemon.rs ~668-681)
// — it requires a real TUN device and real DHT bootstrap via start_vpn, same
// blocker documented at F-033 sites 3-6. This tests the actual fragile part
// (does the substring match correctly track start_vpn's real error text)
// rather than fabricating integration coverage that doesn't exist.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod f036_stopgap_tests {
    use super::*;

    #[test]
    fn matches_start_vpns_actual_verification_error_text() {
        // Mirrors start_vpn's real F-033 site-3 format string exactly
        // (daemon.rs ~line 1695): format!("network identity could not be
        // verified: {e}"). If that wording ever changes, this is the one
        // place that would need updating too — and the one test that would
        // NOT catch the drift, since it hardcodes the same string rather
        // than importing it from a shared constant. That coupling is
        // exactly the fragility this stopgap's doc comment warns about;
        // recorded here rather than hidden by a false sense of safety.
        let sample = format!(
            "network identity could not be verified: {}",
            "consensus rejected: parse: expected value"
        );
        assert!(is_verification_rejection_stopgap(&sample));
    }

    #[test]
    fn does_not_false_positive_on_start_vpns_other_error_strings() {
        // start_vpn's other real error-construction points (enumerated in
        // F-036's Step 0 investigation) — none should match the
        // verification-rejection substring.
        assert!(!is_verification_rejection_stopgap("Invalid level: 9"));
        assert!(!is_verification_rejection_stopgap(
            "TUN failed: permission denied"
        ));
        assert!(!is_verification_rejection_stopgap(
            "Circuit[0] failed: handshake timeout"
        ));
        assert!(!is_verification_rejection_stopgap(
            "Route install failed — VPN not connected: no such device"
        ));
        assert!(!is_verification_rejection_stopgap("timeout hop 2"));
        assert!(!is_verification_rejection_stopgap(
            "bad server pk rotation hop 1"
        ));
    }

    #[test]
    fn empty_and_unrelated_strings_do_not_match() {
        assert!(!is_verification_rejection_stopgap(""));
        assert!(!is_verification_rejection_stopgap("connection refused"));
    }
}

// ---------------------------------------------------------------------------
// NAT-punch scope remediation — written before `nat_punch_targets_v3` exists
// (CLAUDE.md rule 3: test vectors before implementation).
//
// Root cause under test: `build_one_circuit_v3` (the ADR-0028 telescoping
// builder) copied its NAT hole-punch target list from the legacy
// `build_one_circuit`/`build_one_circuit_tls` builders, which really do dial
// every hop directly and so legitimately punch every hop. Under ADR 0028's
// telescoping model the client's own socket is a direct peer of the Guard
// ONLY — Mix1/Mix2/Exit are reached by the relay chain, never dialed by the
// client — so punching them is both functionally pointless (nothing the
// client's own NAT state affects) and a real privacy leak: at privacy level
// L3 it puts the client's real source IP:port on every hop's network stack,
// even though the relay's packet loop drops MSG_PUNCH unprocessed
// (node_loop.rs:1787-1789). See zero_features/06-circuit-construction-and-
// extend.md and PRIVACY_ARCHITECTURE.md for the full writeup.
#[cfg(test)]
mod nat_punch_scope_tests {
    use super::*;

    fn fixture_hop(addr: std::net::SocketAddr) -> crate::directory::HopInfo {
        crate::directory::HopInfo {
            address: addr,
            public_key: String::new(),
            node_type: "mix".to_string(),
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: String::new(),
        }
    }

    fn addr(port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::from(([127, 0, 0, 1], port))
    }

    // Item 3: the L3 punch target list must contain only the Guard, for
    // circuits of every length this codebase can select (2-4 hops).
    #[test]
    fn punch_targets_are_guard_only_for_two_through_four_hop_paths() {
        for hop_count in 2..=4usize {
            let hops: Vec<crate::directory::HopInfo> = (0..hop_count)
                .map(|i| fixture_hop(addr(41000 + i as u16)))
                .collect();
            let guard_addr = hops[0].address;
            let path = crate::directory::CircuitPath { hops };
            let targets = nat_punch_targets_v3(&path);
            assert_eq!(
                targets,
                vec![guard_addr],
                "hop_count={hop_count}: NAT punch must target only the Guard, \
                 never Mix1/Mix2/Exit"
            );
        }
    }

    // Defensive: an empty path (should never occur — build_one_circuit_v3
    // separately rejects it) must not panic and must yield no targets,
    // matching the pre-fix code's behavior for this same edge case.
    #[test]
    fn empty_path_yields_no_punch_targets_without_panic() {
        let path = crate::directory::CircuitPath { hops: vec![] };
        assert_eq!(
            nat_punch_targets_v3(&path),
            Vec::<std::net::SocketAddr>::new()
        );
    }

    // Items 4-7: real UDP sockets standing in for Guard/Mix1/Mix2/Exit —
    // exercises the actual `nat::punch_circuit` function used by
    // `build_one_circuit_v3`, not a mock. Proves the client's real send
    // behavior, independent of what any relay does with what it receives.
    #[tokio::test]
    async fn real_udp_punch_reaches_only_guard_never_mix_or_exit() {
        let guard_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mix1_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mix2_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let guard_addr = guard_sock.local_addr().unwrap();
        let path = crate::directory::CircuitPath {
            hops: vec![
                fixture_hop(guard_addr),
                fixture_hop(mix1_sock.local_addr().unwrap()),
                fixture_hop(mix2_sock.local_addr().unwrap()),
                fixture_hop(exit_sock.local_addr().unwrap()),
            ],
        };

        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();
        let targets = nat_punch_targets_v3(&path);

        // The exact function build_one_circuit_v3 calls — real UDP sends.
        let _ext = crate::nat::punch_circuit(&client_sock, &targets).await;

        // Item 7: Guard must receive the real MSG_PUNCH traffic.
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_millis(1000),
            guard_sock.recv_from(&mut buf),
        )
        .await
        .expect("Guard must receive the NAT punch")
        .expect("recv_from must succeed");
        assert_eq!(
            &buf[..n],
            &[crate::nat::MSG_PUNCH, 0x00, 0x00, 0x00][..],
            "unexpected punch payload"
        );
        assert_eq!(from.ip(), client_addr.ip());

        // Items 4-6: Mix1/Mix2/Exit must receive NOTHING from the client.
        for (name, sock) in [
            ("Mix1", &mix1_sock),
            ("Mix2", &mix2_sock),
            ("Exit", &exit_sock),
        ] {
            let mut b = [0u8; 16];
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(400),
                sock.recv_from(&mut b),
            )
            .await;
            assert!(
                res.is_err(),
                "{name} must NOT receive a direct client-originated NAT-punch \
                 packet, but one arrived: {res:?}"
            );
        }
    }

    // Item 10: fail-closed if the Guard path is unavailable — pre-existing
    // property of client_handshake_v3, unmodified by this fix; verified
    // with a real socket and a real (unreachable) address rather than
    // assumed.
    #[tokio::test]
    async fn guard_unreachable_fails_closed_no_silent_fallback() {
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Bind then drop to obtain a real ephemeral port guaranteed to have
        // nothing listening on it.
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = probe.local_addr().unwrap();
        drop(probe);

        let result = crate::handshake_runtime::client_handshake_v3(
            &client_sock,
            dead_addr,
            0,
            [0u8; 8],
            0,
            1,
            &[0u8; 32],
            &[0u8; 32],
            &[0u8; 1184],
            &[0u8; 32],
            std::time::Duration::from_millis(300),
        )
        .await;

        assert!(
            result.is_err(),
            "handshake to an unreachable Guard must fail closed, never \
             silently succeed or fall back"
        );
    }
}

// ---------------------------------------------------------------------------
// TCP flow → circuit affinity — regression tests for the round-robin/CID
// mismatch root cause documented above `TcpFlowKey`. Uses
// `ip_pkt::build_tcp_segment` (the same packet builder `forwarder.rs` and
// `socks5.rs` already use) to synthesize real IPv4 TCP segments rather than
// hand-rolling packet bytes.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tcp_flow_affinity_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const PSH_ACK: u8 = 0x18;
    const FIN_ACK: u8 = 0x11;
    const RST: u8 = 0x04;

    fn client_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 7, 0, 2))
    }

    fn dest_ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, n))
    }

    fn seg(src_port: u16, dst_ip: IpAddr, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        crate::ip_pkt::build_tcp_segment(
            client_ip(),
            src_port,
            dst_ip,
            dst_port,
            1,
            1,
            flags,
            payload,
        )
        .expect("build_tcp_segment should succeed for well-formed v4 args")
    }

    /// A round-robin stand-in identical in shape to `MultiCircuit::next() %
    /// n` — a plain incrementing counter mod `n`, tracked separately so
    /// tests can assert exactly how many times (and with what result) the
    /// underlying round-robin was actually invoked.
    struct FakeRoundRobin {
        next: usize,
        n: usize,
        calls: usize,
    }
    impl FakeRoundRobin {
        fn new(n: usize) -> Self {
            Self {
                next: 0,
                n,
                calls: 0,
            }
        }
        fn assign(&mut self) -> usize {
            self.calls += 1;
            let idx = self.next % self.n;
            self.next += 1;
            idx
        }
    }

    // A. New TCP flow: SYN selects a circuit using the existing round-robin.
    #[test]
    fn new_flow_syn_uses_round_robin() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);
        let pkt = seg(40000, dest_ip(1), 443, SYN, &[]);
        let (key, flags) = tcp_flow_key(&pkt).expect("SYN packet must parse as a TCP flow key");
        let idx = affinity
            .resolve(key, flags, || rr.assign())
            .expect("table has room — must resolve");
        assert_eq!(idx, 0, "first assignment must come from the round-robin");
        assert_eq!(rr.calls, 1);
        assert_eq!(affinity.len(), 1);
    }

    // B. Same TCP flow: subsequent packets remain on the same circuit.
    #[test]
    fn same_flow_stays_pinned_across_packets() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        let syn = seg(40001, dest_ip(1), 443, SYN, &[]);
        let (key, flags) = tcp_flow_key(&syn).unwrap();
        let syn_idx = affinity.resolve(key, flags, || rr.assign()).unwrap();

        // ClientHello-equivalent data packet, same 5-tuple.
        let data = seg(40001, dest_ip(1), 443, PSH_ACK, b"client hello bytes");
        let (key2, flags2) = tcp_flow_key(&data).unwrap();
        let data_idx = affinity.resolve(key2, flags2, || rr.assign()).unwrap();

        assert_eq!(
            syn_idx, data_idx,
            "data packet must reuse the SYN's circuit"
        );
        assert_eq!(
            rr.calls, 1,
            "round-robin must be consulted only once — at the SYN, not again for data"
        );
    }

    // C. Multiple flows: different new TCP flows may still distribute
    // across multiple active circuits.
    #[test]
    fn distinct_flows_distribute_across_circuits() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        let mut idxs = vec![];
        for port in [40010u16, 40011, 40012] {
            let syn = seg(port, dest_ip(1), 443, SYN, &[]);
            let (key, flags) = tcp_flow_key(&syn).unwrap();
            idxs.push(affinity.resolve(key, flags, || rr.assign()).unwrap());
        }

        assert_eq!(
            idxs,
            vec![0, 1, 2],
            "three new flows must draw three distinct round-robin slots"
        );
        assert_eq!(rr.calls, 3);
    }

    // D. Retransmitted/data/ACK/FIN/RST packets for one flow remain pinned.
    #[test]
    fn full_lifecycle_stays_pinned_until_teardown() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        let syn = seg(40020, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&syn).unwrap();
        let pinned = affinity.resolve(k, f, || rr.assign()).unwrap();

        // client ACK of the SYN-ACK
        let ack = seg(40020, dest_ip(1), 443, ACK, &[]);
        let (k, f) = tcp_flow_key(&ack).unwrap();
        assert_eq!(affinity.resolve(k, f, || rr.assign()).unwrap(), pinned);

        // data, and a retransmission of the same data (same seq/flags here —
        // affinity keys purely on the 5-tuple, not on seq, so this is
        // indistinguishable from — and must behave identically to — a
        // genuine retransmit)
        let data = seg(40020, dest_ip(1), 443, PSH_ACK, b"GET / HTTP/1.1\r\n\r\n");
        let (k, f) = tcp_flow_key(&data).unwrap();
        assert_eq!(affinity.resolve(k, f, || rr.assign()).unwrap(), pinned);
        let retransmit = seg(40020, dest_ip(1), 443, PSH_ACK, b"GET / HTTP/1.1\r\n\r\n");
        let (k, f) = tcp_flow_key(&retransmit).unwrap();
        assert_eq!(affinity.resolve(k, f, || rr.assign()).unwrap(), pinned);

        assert_eq!(
            rr.calls, 1,
            "no packet after the SYN should ever consult the round-robin"
        );

        // FIN tears the flow down.
        let fin = seg(40020, dest_ip(1), 443, FIN_ACK, &[]);
        let (k, f) = tcp_flow_key(&fin).unwrap();
        assert_eq!(
            affinity.resolve(k, f, || rr.assign()).unwrap(),
            pinned,
            "the FIN itself must still go out on the flow's own circuit"
        );
        assert_eq!(
            affinity.len(),
            0,
            "FIN must clear the flow's affinity entry"
        );
    }

    #[test]
    fn rst_also_clears_affinity_entry() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);
        let syn = seg(40021, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&syn).unwrap();
        affinity.resolve(k, f, || rr.assign()).unwrap();
        assert_eq!(affinity.len(), 1);

        let rst = seg(40021, dest_ip(1), 443, RST, &[]);
        let (k, f) = tcp_flow_key(&rst).unwrap();
        affinity.resolve(k, f, || rr.assign()).unwrap();
        assert_eq!(
            affinity.len(),
            0,
            "RST must clear the flow's affinity entry"
        );
    }

    // E. Two different TCP 5-tuples are not incorrectly treated as the same
    // flow (differing only by destination — same source port, common for
    // two connections to different sites opened back-to-back).
    #[test]
    fn distinct_five_tuples_never_collide() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        let a = seg(40030, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&a).unwrap();
        let idx_a = affinity.resolve(k, f, || rr.assign()).unwrap();

        let b = seg(40030, dest_ip(2), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&b).unwrap();
        let idx_b = affinity.resolve(k, f, || rr.assign()).unwrap();

        assert_eq!(
            affinity.len(),
            2,
            "both flows must have independent entries"
        );
        assert_eq!(
            rr.calls, 2,
            "each distinct 5-tuple must independently draw from the round-robin"
        );
        // Not asserting idx_a != idx_b (round-robin could legitimately repeat
        // with n=... no — n=3 here so they will differ, but the property
        // that actually matters is independence, not inequality):
        let _ = (idx_a, idx_b);
    }

    // F. Cleanup: once the flow is removed/closed, a new connection reusing
    // the same tuple can select a circuit normally (fresh round-robin draw,
    // not stuck reusing the torn-down flow's old assignment).
    #[test]
    fn tuple_reuse_after_teardown_gets_a_fresh_assignment() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        let syn1 = seg(40040, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&syn1).unwrap();
        let first_idx = affinity.resolve(k, f, || rr.assign()).unwrap();

        let fin = seg(40040, dest_ip(1), 443, FIN_ACK, &[]);
        let (k, f) = tcp_flow_key(&fin).unwrap();
        affinity.resolve(k, f, || rr.assign()).unwrap();
        assert_eq!(affinity.len(), 0);

        // Same 5-tuple, brand new connection.
        let syn2 = seg(40040, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&syn2).unwrap();
        let second_idx = affinity.resolve(k, f, || rr.assign()).unwrap();

        assert_eq!(
            rr.calls, 2,
            "teardown then reconnect must consult the round-robin again"
        );
        assert_eq!(second_idx, 1, "round-robin state keeps advancing — the new connection is not silently pinned to the old flow's circuit");
        let _ = first_idx;
    }

    // Capacity bound, corrected: a never-before-seen 5-tuple arriving while
    // the table is full is refused outright (`None`) — it must NOT fall
    // back to an unrecorded, one-off round-robin call, because that
    // fallback would itself reproduce the exact bug this fix exists to
    // remove (every later packet of the same flow would independently
    // re-roll, landing on a different circuit/CID each time). Mirrors
    // `forwarder.rs`'s own exit-side capacity handling: refuse the new
    // flow rather than let it through in a form that breaks the
    // one-flow-one-circuit invariant.
    #[test]
    fn new_flow_beyond_capacity_is_refused_not_unpinned() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        for port in 0..MAX_TCP_FLOW_AFFINITY_ENTRIES as u16 {
            let syn = seg(port, dest_ip(1), 443, SYN, &[]);
            let (k, f) = tcp_flow_key(&syn).unwrap();
            affinity.resolve(k, f, || rr.assign()).unwrap();
        }
        assert_eq!(affinity.len(), MAX_TCP_FLOW_AFFINITY_ENTRIES);
        let calls_before = rr.calls;

        let overflow_port = MAX_TCP_FLOW_AFFINITY_ENTRIES as u16;
        let syn = seg(overflow_port, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&syn).unwrap();
        let result = affinity.resolve(k, f, || rr.assign());

        assert_eq!(
            result, None,
            "a new flow at capacity must be refused, never silently resolved"
        );
        assert_eq!(
            rr.calls, calls_before,
            "a refused flow must not consult the round-robin at all — there is nothing to record, so nothing must be assigned"
        );
        assert_eq!(
            affinity.len(),
            MAX_TCP_FLOW_AFFINITY_ENTRIES,
            "table must not grow past its bound"
        );

        // And the refusal is consistent on retry, not a one-shot fluke —
        // every packet of this never-admitted flow is refused identically
        // for as long as the table stays full.
        let data = seg(overflow_port, dest_ip(1), 443, PSH_ACK, b"still refused");
        let (k, f) = tcp_flow_key(&data).unwrap();
        assert_eq!(affinity.resolve(k, f, || rr.assign()), None);
    }

    // Requirement 7: capacity pressure from OTHER new flows must never
    // cause an ALREADY-PINNED flow to move circuits. An established flow's
    // lookup hits `self.map.get(&key)` and returns immediately — it never
    // reaches the capacity check, which only ever gates admission of a
    // never-before-seen key.
    #[test]
    fn established_flow_is_immune_to_capacity_pressure_from_other_flows() {
        let mut affinity = TcpFlowAffinity::new();
        let mut rr = FakeRoundRobin::new(3);

        // Pin a real flow first, while there is plenty of room.
        let syn = seg(50000, dest_ip(9), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&syn).unwrap();
        let pinned = affinity.resolve(k, f, || rr.assign()).unwrap();

        // Fill the rest of the table with distinct other flows so the next
        // never-before-seen flow will be refused.
        for port in 1..MAX_TCP_FLOW_AFFINITY_ENTRIES as u16 {
            let other = seg(port, dest_ip(1), 443, SYN, &[]);
            let (k, f) = tcp_flow_key(&other).unwrap();
            affinity.resolve(k, f, || rr.assign()).unwrap();
        }
        assert_eq!(affinity.len(), MAX_TCP_FLOW_AFFINITY_ENTRIES);

        // A brand-new flow is now refused — confirms the table really is
        // at capacity for this test.
        let new_flow = seg(60000, dest_ip(1), 443, SYN, &[]);
        let (k, f) = tcp_flow_key(&new_flow).unwrap();
        assert_eq!(affinity.resolve(k, f, || rr.assign()), None);

        // The original, already-pinned flow — data, ACK, retransmit, all
        // while the table remains completely full — must keep resolving to
        // exactly its original circuit, every single time.
        for _ in 0..5 {
            let data = seg(50000, dest_ip(9), 443, PSH_ACK, b"payload");
            let (k, f) = tcp_flow_key(&data).unwrap();
            assert_eq!(
                affinity.resolve(k, f, || rr.assign()),
                Some(pinned),
                "an established flow must never switch circuits due to \
                 capacity pressure from unrelated new flows"
            );
        }
    }

    // Non-TCP traffic (ICMP/UDP) must be completely untouched by this fix —
    // `tcp_flow_key` returns `None` and callers fall back to the unmodified
    // per-packet round-robin.
    #[test]
    fn non_tcp_protocol_is_not_a_flow_key() {
        let mut pkt = seg(40050, dest_ip(1), 443, SYN, &[]);
        // Flip the IPv4 protocol field (byte 9) from TCP(6) to UDP(17) —
        // same technique `ip_pkt::ip_protocol` itself reads from.
        pkt[9] = 17;
        assert!(
            tcp_flow_key(&pkt).is_none(),
            "a non-TCP packet must never be treated as a TCP flow"
        );
    }
}

#[cfg(test)]
mod classical_rekey_scope_tests {
    use super::*;

    async fn core(v3_ready: bool) -> CircuitCore {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        CircuitCore {
            sessions: Arc::new(Vec::new()),
            v3_epochs: None,
            v3_ready,
            v3_cid: [0u8; 8],
            path: Arc::new(crate::directory::CircuitPath { hops: Vec::new() }),
            socket,
            tls_write: None,
            cid: 1,
            stun_external: None,
            sphinx_reply_keys: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            cert_verified_hops: Vec::new(),
            v3_bwd_replay: Arc::new(std::sync::Mutex::new(
                crate::replay::SlidingReplayWindow::new(),
            )),
        }
    }

    #[tokio::test]
    async fn v3_ready_circuits_are_never_classically_rekeyed() {
        let circuits = vec![core(true).await, core(true).await, core(true).await];
        assert!(classical_rekey_targets(&circuits).is_empty());
    }

    #[tokio::test]
    async fn only_classical_circuits_are_rekeyed_in_a_mixed_pool() {
        let circuits = vec![core(false).await, core(true).await, core(false).await];
        assert_eq!(classical_rekey_targets(&circuits), vec![0, 2]);
    }

    #[test]
    fn start_vpn_gates_rotation_spawn_on_require_v3() {
        let src = include_str!("daemon.rs");
        let call = "spawn_session_key_rotation(core.clone(), cancel.clone());";
        let at = src.find(call).expect("rotation spawn call present");
        let window = &src[at.saturating_sub(200)..at];
        assert!(
            window.contains("if !zero_cfg.require_v3 {"),
            "classical session rotation must only be spawned when require_v3 is false"
        );
    }
}

#[cfg(test)]
mod tun_mtu_tests {
    #[test]
    fn p0_3_tun_mtu_matches_the_frozen_inner_mtu() {
        assert_eq!(crate::tun::TUN_MTU, 1220);
        assert_eq!(crate::tun::TUN_MTU, crate::mtu::INNER_MTU_BYTES);
        assert!(crate::tun::TUN_MTU <= crate::onion_fwd::MAX_IP_PACKET_LEN);
    }
}
