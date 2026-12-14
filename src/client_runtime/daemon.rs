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
    /// Runtime-5: client-side replay window for the V3 backward (exit→client)
    /// direction, keyed to this circuit only — a fresh, empty window every
    /// time a `CircuitCore` is constructed, so circuit rebuild/rotation
    /// resets it automatically (there is no code path that reuses an old
    /// `CircuitCore` in place). Reuses the exact `SlidingReplayWindow` type
    /// the relay side already uses for the forward direction
    /// (`node_loop.rs`'s `V3RelaySession.replay`) — no new replay algorithm.
    /// `std::sync::Mutex` for interior mutability, since this circuit is
    /// normally accessed through a `RwLock` read guard.
    v3_bwd_replay: Arc<std::sync::Mutex<crate::replay::SlidingReplayWindow>>,
    /// P2-14: packets waiting for an emission slot on this circuit.
    /// Always present; used only when the slot scheduler is on
    /// (`ZeroConfig::emission_scheduler`), in which case arrival from the
    /// TUN device enqueues here and nothing else, and
    /// `spawn_emission_scheduler` is the only thing that transmits.
    pub(crate) emission: Arc<crate::emission::EmissionQueue>,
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

    /// Slot-scheduled emission (P2-14, architecture §12.3 rule 2; the
    /// padding cell itself is ADR 0038 §4).
    ///
    /// `slots` rate-ladder slots have elapsed since this circuit's
    /// forward-cell total was `last_total`. Cells that already went out in
    /// those slots — real data on the unscheduled path, loop cells, control
    /// cells — pay for their own slots. Every slot still owed carries the
    /// oldest queued packet if the emission queue has one, and PADDING
    /// otherwise: *a slot is never skipped and never empty*, which is the
    /// whole of rule 2. Returns the new total to compare against next time.
    ///
    /// `shaper` makes the real-vs-padding decision and keeps the
    /// link-aggregate counts; it is shared across circuits because §12.3 is
    /// a property of the client↔guard link, not of one circuit.
    pub async fn v3_emit_slots(
        &self,
        last_total: u64,
        slots: u64,
        shaper: &mut crate::traffic_shaping::LinkShaper,
    ) -> u64 {
        let Some(e) = &self.v3_epochs else {
            return last_total;
        };
        let already_sent = e.sends_total().saturating_sub(last_total);
        for _ in 0..crate::circuit_control::padding_shortfall(slots, already_sent) {
            // Popped before the decision, and the cell is built *after* it:
            // epoch and sequence are drawn at transmit time, so a padding
            // cell can never overtake a queued packet's sequence number.
            let queued = self.emission.pop();
            let Some(slot) = e.next_send(std::time::Instant::now()) else {
                break;
            };
            let Some(guard) = slot.keys.first() else {
                break;
            };
            match shaper.next_slot(queued.is_some(), false) {
                crate::traffic_shaping::SlotKind::Real => {
                    let Some(packet) = queued else { break };
                    if let Ok(cell) = crate::onion_fwd::build_client_forward_cell(
                        &slot.keys,
                        self.v3_cid,
                        slot.epoch,
                        slot.sequence,
                        &packet,
                    ) {
                        self.send_to_guard(&cell.serialize()).await;
                    }
                }
                // Loop cells have their own scheduler (`spawn_loop_cells`)
                // and consume slots through `sends_total` above, so this
                // shaper is never told a loop is due and the arm is the
                // padding arm.
                crate::traffic_shaping::SlotKind::Loop
                | crate::traffic_shaping::SlotKind::Padding => {
                    if let Ok(cell) = crate::circuit_control::build_forward_padding_cell(
                        guard,
                        self.v3_cid,
                        slot.epoch,
                        slot.sequence,
                    ) {
                        self.send_to_guard(&cell.serialize()).await;
                    }
                }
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
    /// Shared rendezvous point state — swept by background task every 30s.
    pub(crate) rendezvous_table: std::sync::Arc<crate::rendezvous::RendezvousTable>,
    /// Shared introduction point registry — swept by background task every 60s.
    pub(crate) intro_registry: std::sync::Arc<crate::intro_point::IntroRegistry>,
    /// Live accounting counters — shared between VPN session and HS listener.
    pub(crate) acct_metrics: std::sync::Arc<crate::accounting::AccountingMetrics>,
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
            rendezvous_table: std::sync::Arc::new(crate::rendezvous::RendezvousTable::new()),
            intro_registry: std::sync::Arc::new(crate::intro_point::IntroRegistry::new()),
            acct_metrics: std::sync::Arc::new(crate::accounting::AccountingMetrics::new()),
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
// Circuit health monitor — detects dead circuits and triggers self-repair
// ---------------------------------------------------------------------------

/// How often to send a health-check ping on each circuit (seconds)
/// Hard ceiling on one packet's ZDIL mixing hold (ADR 0024).
///
/// `sample_from_os` draws from an exponential distribution, whose tail is
/// unbounded: with a 75 ms mean, roughly one packet in 22 000 would
/// otherwise wait over a second. The clamp is what stops a rare draw from
/// looking to the user like a hung connection. 250 ms is >3x the largest
/// permitted mean, so it truncates only the far tail and does not move the
/// distribution the mixing depends on.
const ZDIL_MIXING_MAX_HOLD: std::time::Duration = std::time::Duration::from_millis(250);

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

/// Slot-scheduled emission (P2-14, architecture §12.3; ADR 0038 §4).
///
/// Every `step` slot (20 ms at step 0), each V3 circuit that owes the link
/// a cell for that slot sends one: the oldest packet waiting in its
/// emission queue if there is one, and PADDING otherwise (§12.3 rule 2).
/// The rate comes from the ladder step alone and never from demand (rule
/// 4) — a busy circuit and an idle one emit the same number of cells per
/// second, and the queue only changes *what* the slot carries.
///
/// With `ZeroConfig::emission_scheduler` off (the default), nothing is
/// ever in the queue — arrival transmits directly, from the TUN task —
/// and this degenerates to the link padding top-up it grew out of.
///
/// The [`LinkShaper`](crate::traffic_shaping::LinkShaper) is one per link,
/// not one per circuit: it holds the ladder step (and the 60 s minimum
/// hold on changing it, §12.3 rule 4) and the aggregate real/padding
/// counts. Only link totals are logged — never a per-circuit count, which
/// is on CLAUDE.md's forbidden list.
fn spawn_emission_scheduler(
    core: Arc<RwLock<MultiCircuit>>,
    cancel: CancellationToken,
    step: crate::traffic_shaping::RateLadderStep,
) {
    let slot = step.slot_interval();
    tokio::spawn(async move {
        let mut shaper = crate::traffic_shaping::LinkShaper::new(step, std::time::Instant::now());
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
                let new_total = circ.v3_emit_slots(total, slots, &mut shaper).await;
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
    // How to rebuild circuit[0]'s Guard leg, when it runs over TLS.
    // `None` means every circuit is UDP. A rebuild must not quietly move a
    // TLS circuit onto raw UDP: the onion layers would be unaffected, but
    // the transport a censor sees would change from a TLS 1.3 stream to
    // bare UDP the moment a circuit was replaced — exactly the sort of
    // silent transport change the operator opted out of.
    tls_rebuild: Option<(u16, Vec<u8>, tokio::sync::mpsc::Sender<Vec<u8>>)>,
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

                    // V3-only (P3-6): the liveness probe is a V3 loop-back ICMP
                    // echo, onion-encrypted with the circuit's own session keys
                    // (architecture §12.4) — never a classical Sphinx packet.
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
                            None => fetch_consensus_in_network(&core, &dir).await.ok(),
                        };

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
                    };

                    let mut r = rep.lock().await;
                    // V3-only (P3-6): every circuit is telescoped V3.
                    // Rebuild on the same transport the circuit had:
                    // only circuit[0] ever takes the TLS leg (see the
                    // build call in `start_vpn`).
                    let tls_params = match (&tls_rebuild, idx) {
                        (Some((port, cert, tx)), 0) => Some(GuardTlsParams {
                            port: *port,
                            cert_der: cert.clone(),
                            inbound_tx: tx.clone(),
                        }),
                        _ => None,
                    };
                    let rebuild_result = crate::daemon::build_one_circuit_v3_over(
                        new_path,
                        &mut r,
                        level >= 3,
                        tls_params,
                    )
                    .await;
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
                                        // Via the circuit's own transport:
                                        // on a TLS circuit these must not
                                        // fall out onto raw UDP, which
                                        // would both defeat the
                                        // obfuscation and single these
                                        // cells out as different.
                                        circ.send_to_guard(&cc.serialize()).await;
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

        // P4-6 (ADR 0039): classical hidden-service hosting — the
        // intro/rendezvous/listener transport built on `crypto::onion_*`,
        // `RelayCell` and the classical circuit builder — was removed. The
        // V3-native service is `zero hs-serve` (`hs_v3_conn`). These IPC
        // commands are refused rather than silently running a removed path.
        DaemonCommand::ServiceStart { domain, local_port } => {
            let _ = (domain, local_port);
            DaemonResponse::err(
                "classical `zero service start` was removed (P4-6); host with `zero hs-serve` (ADR 0039)",
            )
        }

        DaemonCommand::ServiceStop { domain } => {
            let _ = domain;
            DaemonResponse::err(
                "classical hidden-service hosting was removed (P4-6); use `zero hs-serve`",
            )
        }

        DaemonCommand::ServiceList => DaemonResponse {
            ok: true,
            error: None,
            status: None,
            records: None,
            services: Some(Vec::new()),
        },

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
    eprintln!(
        "[TIMING][vpn] +{}ms DHT bootstrap start (L{})",
        t_vpn.elapsed().as_millis(),
        level_u8
    );
    // The bootstrap pings the DHT seed addresses from the client's own
    // address, before containment: those hosts are not the Guard and are not
    // in the verified consensus, so by default the client does not contact
    // them (`dht_direct_bootstrap`, ZERO_DHT_DIRECT_BOOTSTRAP=1 to opt in).
    if level_u8 >= 3 && zero_cfg.dht_direct_bootstrap {
        eprintln!(
            "[TIMING][vpn] +{}ms DHT pre-sleep 200ms",
            t_vpn.elapsed().as_millis()
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let t_boot = std::time::Instant::now();
        let br = crate::bootstrap::bootstrap_network(&dht_client, &zero_cfg, &dir_metrics).await;
        eprintln!(
            "[TIMING][vpn] +{}ms DHT bootstrap finish {}ms peers={} via {}",
            t_vpn.elapsed().as_millis(),
            t_boot.elapsed().as_millis(),
            br.peer_count,
            br.source
        );
    } else {
        eprintln!(
            "[TIMING][vpn] +{}ms DHT: no direct bootstrap (L{}, dht_direct_bootstrap={})",
            t_vpn.elapsed().as_millis(),
            level_u8,
            zero_cfg.dht_direct_bootstrap
        );
    }
    // Store DHT reference in state for DNS IPC commands
    {
        let mut s = state.lock().await;
        s.dht = Some(dht_client.clone());
    }
    // Spawn periodic sweep for expired DNS records
    dht_client.clone().spawn_sweep_task();

    // P3-10: the DHT/gossip/seed-node candidate list that used to feed path
    // selection is gone. A relay's keys and address now come only from the
    // verified consensus (`dir.fetch_nodes()` below) — CLAUDE.md, "Relay
    // public keys come from the verified consensus". The DHT client above
    // stays: it still serves `.zero` name resolution and peer discovery,
    // neither of which decides who a circuit is built through.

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

    // P3-6: V3-only — the verified consensus is the only node source.
    let node_list = dir
        .fetch_nodes()
        .await
        .map_err(|e| format!("no verified consensus available: {e}"))?;

    // Fetch path for circuit[0] — guard node is pinned across sessions.
    //
    // require_v3: `select_path_require_v3` reuses the persisted guard set
    // restricted to V3-capable consensus guards (P0-5), filters every pool
    // to consensus-identity, V3-capable relays, re-binds every hop's keys
    // from its consensus record (P0-4) and hard-fails (propagated below)
    // rather than falling back to any non-V3 path.
    let path = crate::directory::select_path_require_v3(&node_list, level_u8, Some(&rep))
        .map_err(|e| format!("no eligible V3 path for circuit[0]: {e}"))?;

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
    // One definition of "this client's Guard leg runs over TLS", shared by
    // the initial build and the health monitor's rebuild so the two cannot
    // drift into rebuilding a TLS circuit as a UDP one.
    //
    // Explicit operator opt-in ONLY — deliberately not `|| level_u8 >= 3`.
    // A client's own privacy level says nothing about whether its guard is
    // listening on `tls_guard_port`: the relay binds that listener from its
    // OWN config (`use_real_tls || its own level == L3`, node_loop.rs), and
    // the two are independent. Nothing in the consensus advertises a relay's
    // TLS port either, so the client cannot discover it. Inferring TLS from
    // the client's level made an L3 client dial a port an L2 relay had never
    // opened and fail the whole circuit build — which is exactly what the
    // testnet does, since its relays run at L2 and its loop-cell test runs
    // the client at L3. Until a relay advertises TLS in its descriptor, this
    // stays a both-sides configuration choice.
    let guard_leg_uses_tls = zero_cfg.use_real_tls;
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
                let extra =
                    crate::directory::select_path_require_v3(&node_list, level_u8, Some(&rep))
                        .map_err(|e| format!("no eligible V3 path for a multipath circuit: {e}"))?;
                all_paths.push(extra);
            }
        }

        let needs_stun = level_u8 >= 3;
        let mut handles = Vec::new();
        for (idx, p) in all_paths.into_iter().enumerate() {
            let mut r = crate::reputation::ReputationStore::load();
            // Only circuit[0] takes the TLS leg: the Guard's TLS listener
            // bridges one stream to one client leg, and the other circuits
            // deliberately use different guards.
            let use_tls = guard_leg_uses_tls && idx == 0;
            let tls_cert_der = if use_tls {
                hex::decode(&zero_cfg.tls_guard_cert_hex).unwrap_or_default()
            } else {
                Vec::new()
            };
            let tls_port = zero_cfg.tls_guard_port;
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
                    // P3-6: V3-only — the telescoped V3 builder is the only
                    // circuit builder. `use_tls` picks the Guard leg's
                    // transport; everything past that point is identical.
                    let tls_params = if use_tls {
                        Some(GuardTlsParams {
                            port: tls_port,
                            cert_der: tls_cert_der.clone(),
                            inbound_tx: tls_tx.clone(),
                        })
                    } else {
                        None
                    };
                    let build_result =
                        build_one_circuit_v3_over(p.clone(), &mut r, needs_stun, tls_params).await;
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
                    // V3-only: any circuit slot failing is a hard failure —
                    // never continue with fewer circuits than requested.
                    return Err(format!("Circuit[{}] failed: {}", idx, e));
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

    // ── P2-13 / EDS-007-T01: containment that outlives this process ────────
    //
    // Installed once the tunnel interface exists and before any application
    // traffic can flow. The filter is kernel state, not process state, so a
    // crash or `kill -9` leaves it standing — which is the entire point: the
    // TUN device dies with the process, its routes are withdrawn, and
    // without this the very next packet would leave in the clear.
    //
    // Only the Guards are allowlisted. Under ADR 0028 the Guard is the
    // client's one direct peer; Mix and Exit are reached through the
    // circuit and must not have holes.
    {
        let peers: Vec<crate::containment::AllowedPeer> = circuit_cores
            .iter()
            .filter_map(|c| c.path.hops.first())
            .map(|g| crate::containment::AllowedPeer {
                addr: g.address,
                proto: crate::containment::Proto::Udp,
            })
            .collect();
        let mut spec = crate::containment::ContainmentSpec {
            tun_interface: interface.clone(),
            peers,
        };
        // The TLS Guard leg (opt-in) dials tls_guard_port over TCP.
        if zero_cfg.use_real_tls {
            let tls_peers: Vec<_> = circuit_cores
                .iter()
                .filter_map(|c| c.path.hops.first())
                .map(|g| crate::containment::AllowedPeer {
                    addr: std::net::SocketAddr::new(g.address.ip(), zero_cfg.tls_guard_port),
                    proto: crate::containment::Proto::Tcp,
                })
                .collect();
            spec.peers.extend(tls_peers);
        }

        if zero_cfg.containment {
            match crate::containment::install(&spec) {
                Ok(()) => {
                    println!(
                        "[containment] active — only loopback, {} and {} guard endpoint(s) \
                         can leave this host; survives daemon death until an explicit disconnect",
                        interface,
                        spec.peers.len()
                    );
                }
                Err(e) => {
                    // Fail closed. Connecting now would leave the user
                    // believing in protection that is not installed.
                    return Err(format!(
                        "containment could not be installed ({e}) — refusing to connect. \
                         Traffic would leave in the clear if this daemon died. \
                         Set containment = false in config.toml (or ZERO_CONTAINMENT=0) \
                         to connect without it."
                    ));
                }
            }
        } else {
            eprintln!(
                "[containment] ERROR: DISABLED by configuration — if this daemon dies, \
                 traffic will leave this host in the clear from your real address. \
                 This is not a supported configuration."
            );
        }
    }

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
            // P2-13: the Exit is deliberately NOT bypassed. It used to be,
            // so the classical `connect_exit()`/ZERO_PROXY path could dial
            // it directly — both deleted in P3-4/P3-5. Under ADR 0028 the
            // Guard is the client's only direct peer; a bypass route for
            // the Exit is a hole that lets traffic addressed to it leave
            // outside the tunnel, and containment below would have to
            // whitelist it to match.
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

    // P3-10: the STUN-derived return address is gone with the classical
    // exit path that needed it. A V3 exit never replies to the client
    // directly — every backward cell is onion-layered back up the same
    // circuit — so there is no return address to discover, and nothing
    // logs the client's external address any more.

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
        if bprime_config.enabled && zero_cfg.emission_scheduler {
            // Known gap, recorded in ADR 0042 §4: B′'s forward-cell
            // observation hangs off the TUN arrival path, which the slot
            // scheduler bypasses (arrival enqueues, the scheduler
            // transmits). With both on, B′ would silently stop counting
            // forward cells. Said out loud rather than left to be
            // discovered — "never downgrade silently" — and it must be
            // resolved before the scheduler's default can flip.
            eprintln!(
                "[security] ERROR: B\u{2032} accounting and the slot emission scheduler are both \
                 enabled. B\u{2032} forward-cell observation runs on the arrival path, which the \
                 scheduler bypasses, so forward cells will not be counted (ADR 0042 \u{a7}4). Turn \
                 one of them off."
            );
        }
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
            if guard_leg_uses_tls {
                Some((
                    zero_cfg.tls_guard_port,
                    hex::decode(&zero_cfg.tls_guard_cert_hex).unwrap_or_default(),
                    tls_in_tx.clone(),
                ))
            } else {
                None
            },
        );
        eprintln!(
            "[daemon] Circuit health monitor started ({}s interval, {} miss limit)",
            HEALTH_CHECK_INTERVAL_SECS, MAX_MISSED_PINGS
        );
    }
    // ADR 0008: keep the consensus fresh; in-network fallback via the guard.
    spawn_consensus_refresh(core.clone(), cancel.clone(), dir_url.to_string());
    // ADR 0038 §4–5 link padding and P2-14 slot-scheduled emission share
    // one task: both are "what does this slot carry". Always an explicit,
    // logged decision — never silently off.
    //
    // With the scheduler on, the task is also the only thing that
    // transmits real data, so it must run even if link padding was turned
    // off — otherwise queued packets would never reach the wire.
    let emission_step = crate::traffic_shaping::RateLadderStep::from_step(zero_cfg.emission_step)
        .unwrap_or(crate::traffic_shaping::RateLadderStep::Step0_50);
    let slot_scheduled_emission = zero_cfg.emission_scheduler;
    let zdil_poisson_mixing = zero_cfg.zdil_poisson_mixing;
    if zdil_poisson_mixing {
        eprintln!(
            "[zdil] Poisson mixing: on — outbound packets are held for a memoryless delay \
             (mean {} ms now, bounded [{}, {}] by ADR 0024 §3.1; ZERO_ZDIL_POISSON_MIXING=0 \
             turns it off)",
            crate::zdil::active_zdil_params().poisson_mean_delay_ms(),
            crate::zdil::types::POISSON_LAMBDA_INV_MIN_MS,
            crate::zdil::types::POISSON_LAMBDA_INV_MAX_MS
        );
    }
    if zero_cfg.link_padding || slot_scheduled_emission {
        spawn_emission_scheduler(core.clone(), cancel.clone(), emission_step);
        if slot_scheduled_emission {
            eprintln!(
                "[v3] emission: slot-scheduled (§12.3 rule 2) at ladder step {} = {} cells/s                  per V3 circuit; real traffic leaves on its slot, not on arrival                  (ZERO_EMISSION_SCHEDULER=0 turns it off)",
                emission_step.step_number(),
                emission_step.cells_per_sec()
            );
        } else {
            eprintln!(
                "[v3] link padding: on ({} cells/s per V3 circuit; ZERO_LINK_PADDING=0 turns it                  off). Emission is arrival-driven: ZERO_EMISSION_SCHEDULER=1 paces real traffic                  onto slots too.",
                emission_step.cells_per_sec()
            );
        }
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

    // TUN capture → the V3 onion-forward path. P3-4: the classical
    // `tun_stack` TCP shortcut (a direct, unauthenticated
    // `TcpStream::connect(exit_addr)` that bypassed Guard/Mix1/Mix2 for every
    // TCP flow) is deleted; every protocol now goes through the real V3
    // pipeline, whose exit-side `forward_packet_v3` handles TCP end to end.
    let (sphinx_pkt_tx, sphinx_pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    // V3 SOCKS5 bridge: shared between the inbound backward-cell consumer
    // (delivery) and the SOCKS5 proxy (registration/forward).
    let socks5_v3_flows: Arc<crate::socks5::V3SocksFlowTable> =
        Arc::new(crate::socks5::V3SocksFlowTable::new());
    crate::socks5::warn_if_reserved_range_overlaps_ephemeral();
    let capture_rx_orig = tun.capture_rx;
    {
        let sp_tx = sphinx_pkt_tx.clone();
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
                // P3-4: V3-only — every protocol (TCP included) goes to the
                // real V3 onion-forward path; the direct-to-exit tun_stack
                // shortcut is gone.
                let _ = sp_tx.send(pkt).await;
            }
        });
    }
    // Outbound task — padding + jitter + reads core for soft handover
    {
        let core = core.clone();
        let bs = bytes_sent.clone();
        let ct = cancel.clone();
        let mut capture_rx = sphinx_pkt_rx;
        // B′ forward-cell observation (below) needs `state` inside this
        // `'static` task; `state` itself is only `&Arc<...>` in this
        // function, so an owned clone of the Arc is captured here, same as
        // `core`/`bs`/`ct` just above.
        #[cfg(feature = "payments_bprime")]
        let state = state.clone();

        tokio::spawn(async move {
            let mut tcp_flow_affinity = TcpFlowAffinity::new();
            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    Some(ip_pkt) = capture_rx.recv() => {
                        if ip_pkt.len() > TUN_MTU { continue; }
                        bs.fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);
                        crate::tun::log_ip_packet("[daemon→circuit]", &ip_pkt);

                        // Hold this packet briefly before it is onion-wrapped.
                        //
                        // Off by default this is the historical fixed 0–5 ms
                        // uniform jitter. With ZDIL mixing on (ADR 0024,
                        // P5-6) it is instead a memoryless Poisson hold whose
                        // mean comes from the verified consensus, clamped to
                        // [25, 75] ms — uniform jitter blurs the arrival
                        // process, an exponential hold is what actually
                        // breaks the correlation, and the cost is the
                        // difference between a ~2.5 ms and a ~40 ms mean.
                        // `active_zdil_params()` is the fallback snapshot
                        // unless a verified knowledge state has been adopted.
                        let hold = if zdil_poisson_mixing {
                            let params = crate::zdil::active_zdil_params();
                            crate::traffic_shaping::PoissonDelay::sample_with_zdil_params(
                                &params,
                                ZDIL_MIXING_MAX_HOLD,
                            )
                        } else {
                            std::time::Duration::from_millis(rand::random::<u64>() % 6)
                        };
                        if !hold.is_zero() {
                            tokio::time::sleep(hold).await;
                        }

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
                            // P2-14 / architecture §12.3 rule 2: with the
                            // slot scheduler on, arrival enqueues and does
                            // nothing else. There is deliberately no
                            // fallback send when the queue is full — a
                            // direct transmit here is exactly the
                            // arrival-to-emission edge the scheduler
                            // exists to remove, so a full queue drops the
                            // packet (bounded, counted) and lets the
                            // transport retransmit.
                            if slot_scheduled_emission {
                                if !circ.emission.try_enqueue(ip_pkt) {
                                    let (_, dropped) = circ.emission.counters();
                                    if dropped.is_power_of_two() {
                                        eprintln!(
                                            "[v3] emission queue full — {dropped} packets dropped                                              so far (raise ZERO_EMISSION_STEP for more slots/s)"
                                        );
                                    }
                                }
                                continue;
                            }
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
                                                                // Same transport as the rest of the circuit — see the retry path above.
                                                                circ.send_to_guard(&c.serialize()).await;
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
        // V3 bridge context — SOCKS5 is V3-only (P3-5).
        let s5_v3 = crate::socks5::Socks5V3Context {
            sphinx_tx: sphinx_pkt_tx.clone(),
            flows: socks5_v3_flows.clone(),
        };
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
                let sockets: Vec<_> = {
                    let c = core.read().await;
                    (0..c.circuits.len())
                        .map(|i| c.get(i).socket.clone())
                        .collect()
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
                                                        .try_deliver_backward_packet(&ip_pkt);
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

                // P3-10: the classical MSG_CELL / MSG_RELAY inbound path is
                // removed. A V3 backward cell is handled above (that branch
                // always continues); anything reaching here is unrecognised
                // and is dropped without any observable response.
                crate::obs::event_discard(crate::obs::DiscardReason::Malformed);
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

/// The exit relay's IP, taken from the circuit string the daemon reports
/// (`"Client → ip:port → … → ip:port"`): the last hop, without its port.
/// `None` for a string with no parseable hop.
pub(crate) fn exit_ip_from_circuit(circuit: &str) -> Option<String> {
    // The status string is "<path> [r<rotations>]": drop the rotation tag, then take the last hop.
    let last = circuit.split('→').next_back()?.split_whitespace().next()?;
    last.parse::<std::net::SocketAddr>()
        .ok()
        .map(|a| a.ip().to_string())
}

/// Re-derive session keys for one circuit by replaying the PQ hybrid handshake
/// on the EXISTING socket and path. The socket, path, cid and circuit slot are
/// all unchanged; only the SessionKeys are replaced. Using the same socket
/// ensures the node correlates the rekey with the live session.
///
/// `any_cert_verified`: true if any hop in this circuit was originally
/// authenticated via 0x31. When true the function hard-fails rather than
/// silently downgrading to an unauthenticated 0x30 rekey (RES-03).
/// L3). See zero_features/06-circuit-construction-and-extend.md.
fn nat_punch_targets_v3(path: &crate::directory::CircuitPath) -> Vec<std::net::SocketAddr> {
    path.hops.first().map(|h| h.address).into_iter().collect()
}

/// Build one circuit explicitly using Zero Protocol V3 CREATE/CREATED handshakes across all hops.
/// Everything `build_one_circuit_v3` needs to run this circuit's Guard leg
/// over a real TLS 1.3 stream instead of raw UDP.
///
/// `inbound_tx` is where the Guard's backward cells go once the circuit is
/// built: TLS reads are owned by one pump task per circuit (the read half
/// cannot be shared the way a `UdpSocket` can), so the daemon's inbound
/// loop consumes them from this channel rather than from the socket.
pub(crate) struct GuardTlsParams {
    pub(crate) port: u16,
    /// Pinned Guard certificate, or empty for `TofuVerifier`'s
    /// pin-on-first-use — same contract as `connect_tls_guard`.
    pub(crate) cert_der: Vec<u8>,
    pub(crate) inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

pub async fn build_one_circuit_v3(
    path: crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
) -> Result<CircuitCore, String> {
    build_one_circuit_v3_over(path, rep, needs_stun, None).await
}

/// [`build_one_circuit_v3`], optionally carrying the Guard leg over TLS.
///
/// ADR 0028 telescopes the circuit, so the Guard is the client's only
/// network peer: CREATE, every EXTEND, and all data cells ride this one
/// link. Choosing TLS therefore changes the transport for the whole
/// circuit, not just its first handshake — and changes nothing else. The
/// hops, keys, transcript binding and verification are identical either
/// way, because both paths drive the same `GuardLink` through the same
/// `client_handshake_v3_over`.
///
/// The UDP socket is still bound and kept even on a TLS circuit: STUN /
/// NAT-punch (`needs_stun`) runs on it, and `CircuitCore` keeps it so the
/// non-TLS send paths stay valid.
pub(crate) async fn build_one_circuit_v3_over(
    path: crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
    tls: Option<GuardTlsParams>,
) -> Result<CircuitCore, String> {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind: {}", e))?,
    );
    let mut v3_sessions_vec: Vec<crate::handshake_engine::V3SessionKeys> = Vec::new();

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

    if needs_stun {
        // NAT-punch remediation: only the Guard is a direct peer of the
        // client under ADR-0028 telescoping — see nat_punch_targets_v3's
        // doc comment. Previously this collected every hop in `path.hops`,
        // copied from the legacy direct-dial-every-hop builders, which
        // exposed the client's real IP to Mix1/Mix2/Exit at the transport
        // layer even though relays drop MSG_PUNCH unprocessed.
        //
        // P3-10: the discovered external address is no longer stored. The
        // classical exit that replied to it directly is gone; what the
        // punch is still for is the NAT mapping it opens toward the Guard.
        //
        // ADR 0047: no STUN. The old `punch_circuit` also asked
        // stun.l.google.com for the external address from the client's real
        // address — a contact with a host that is neither the Guard nor in
        // the consensus — and this builder throws the answer away.
        let hop_addrs = nat_punch_targets_v3(&path);
        crate::nat::punch_hops(&socket, &hop_addrs).await;
    }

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

    // Connect the Guard leg's transport before any handshake runs. On a TLS
    // circuit this is a real TLS 1.3 session to the Guard's
    // `tls_guard_port`, which the Guard bridges to its own main UDP port —
    // so from here down the cell stream is identical to the UDP case.
    let mut tls_halves = match &tls {
        Some(t) => {
            let tls_addr = std::net::SocketAddr::new(guard_addr.ip(), t.port);
            let stream = crate::tls_transport::connect_tls_guard(tls_addr, t.cert_der.clone())
                .await
                .map_err(|e| format!("TLS guard connect to {}: {}", tls_addr, e))?;
            eprintln!("[v3] guard leg over real TLS 1.3 (port {})", t.port);
            Some(tokio::io::split(stream))
        }
        None => None,
    };
    // P0-4: keys must be the hop's consensus record, never a fallback.
    let (guard_x25519, guard_mlkem, guard_fp) =
        crate::handshake_runtime::extract_hop_v3_keys_strict(&path.hops[0])
            .map_err(|e| format!("V3 handshake fail-closed for hop 1: {e}"))?;
    let guard_cid: [u8; 8] = (rand::random::<u64>()).to_be_bytes();
    let network_id = 1u32;
    let epoch = 0u16;

    let mut link = match &mut tls_halves {
        Some((r, w)) => crate::guard_link::GuardLink::Tls { read: r, write: w },
        None => crate::guard_link::GuardLink::Udp {
            socket: &socket,
            peer: guard_addr,
        },
    };

    match crate::handshake_runtime::client_handshake_v3_over(
        &mut link,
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
            v3_sessions_vec.push(v3_keys);
        }
        Err(e) => {
            rep.record_handshake_err(&guard_addr.to_string(), e.class);
            return Err(format!("V3 handshake failed for hop 1: {}", e));
        }
    }
    let guard_v3_cid = guard_cid;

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

        // Layer under EVERY already-established hop's fwd key, including the
        // extending relay's own (the last entry). The hop being extended TO
        // has no session yet — that is what this EXTEND establishes — so it
        // gets no layer. For i==1 (extending to hop 2) that is exactly one
        // layer, under the Guard's key: the Guard peels it and then reads the
        // EXTEND, so the EXTEND (next-hop fingerprint, ephemeral keys) never
        // crosses the client<->Guard link in the clear and the bytes the
        // Guard forwards to the next hop share no payload positions with the
        // bytes it received (spec/handshake.md §2, ADR 0047). Before ADR 0047
        // the extending relay's layer was left off and this cell was plaintext
        // on that link.
        let seq = v3_sequence.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let layering_sessions = &v3_sessions_vec[..];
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

        // Always sent over the circuit's own Guard link — the client has
        // exactly one network peer whichever transport carries it.
        if link.send_cell(&extend_cell.serialize()).await.is_err() {
            return Err(format!("V3 EXTEND send failed for hop {}", i + 1));
        }

        let mut recv_buf = [0u8; 65536];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let extended_cell = loop {
            // The link drops anything not from the Guard; this loop still
            // skips the Guard's own non-EXTENDED traffic (padding, a data
            // cell racing the build) until the EXTENDED for our CID lands.
            let n = match link.recv_cell(&mut recv_buf, deadline).await {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(format!("V3 EXTEND timeout for hop {}", i + 1));
                }
                Err(e) => return Err(format!("V3 EXTEND recv error for hop {}: {}", i + 1, e)),
            };
            if n != crate::wire_cell::CELL_TOTAL_LEN
                || recv_buf[0] != crate::wire_cell::PROTOCOL_VERSION
                || recv_buf[1] != crate::wire_cell::WirePacketType::Extended.as_u8()
            {
                continue;
            }
            match crate::wire_cell::WireCell::parse(&recv_buf[..n]) {
                Ok(c) if c.routing.cid == guard_v3_cid => break c,
                Ok(_) => continue,
                Err(_) => continue,
            }
        };

        // Same slice as the forward EXTEND build above: the extending relay
        // applies its own bwd layer to the EXTENDED it originates (ADR 0047),
        // so every established hop's layer, the extending relay's included,
        // is peeled here. The new hop's keys come out of the payload itself.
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
                v3_sessions_vec.push(v3_keys);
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

    // The build is done, so release the link's borrow and take the halves
    // back. Nothing is lost in the handover: TLS runs over TCP, so any cell
    // the Guard sends between the last EXTENDED and the pump's first read
    // sits in the stream until the pump reads it.
    drop(link);
    let tls_write = match (tls, tls_halves) {
        (Some(t), Some((mut read, write))) => {
            let inbound_tx = t.inbound_tx;
            tokio::spawn(async move {
                // One pump per TLS circuit: the read half cannot be shared
                // the way a UdpSocket can, so the daemon's inbound loop
                // takes this circuit's backward cells off the channel.
                // Ends when the Guard closes the stream or the daemon drops
                // the receiver — both are ordinary teardown, not errors.
                while let Ok(cell) = crate::tls_transport::recv_cell_from_stream(&mut read).await {
                    if inbound_tx.send(cell).await.is_err() {
                        break;
                    }
                }
            });
            Some(Arc::new(tokio::sync::Mutex::new(write)))
        }
        _ => None,
    };

    let path_arc = Arc::new(path);
    let cid: u32 = rand::random();
    Ok(CircuitCore {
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
        tls_write,
        cid,
        emission: Arc::new(crate::emission::EmissionQueue::new()),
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
            // P2-13: an explicit disconnect is the ONLY thing that takes
            // containment down. Idempotent, so a disconnect with nothing
            // installed (or after a crash-and-restart) is not an error.
            match crate::containment::remove() {
                Ok(()) => println!("[containment] removed (explicit disconnect)"),
                Err(e) => eprintln!(
                    "[containment] WARNING: could not remove the filter ({e}) — \
                     this host may still be restricted to the tunnel. \
                     Remove it with: nft delete table inet {}",
                    crate::containment::TABLE
                ),
            }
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

                // Current exit IP: the last hop of the circuit this daemon is
                // actually using. (It used to print `cfg.nodes.exit`, the config
                // default, which has nothing to do with the live circuit.)
                if status.state == "connected" {
                    let exit_ip = status
                        .circuit
                        .as_deref()
                        .and_then(exit_ip_from_circuit)
                        .unwrap_or_else(|| "unknown".to_string());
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
// builder) once copied its NAT hole-punch target list from the now-removed
// legacy direct-dial builders, which really did dial
// every hop directly and so legitimately punched every hop. Under ADR 0028's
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
    fn exit_ip_comes_from_the_last_hop_of_the_live_circuit() {
        assert_eq!(
            exit_ip_from_circuit(
                "Client → 34.47.161.96:9001 → 34.62.63.31:9002 → 34.74.48.189:9003 → 34.45.159.70:9004"
            )
            .as_deref(),
            Some("34.45.159.70")
        );
        assert_eq!(
            exit_ip_from_circuit("Client → [2001:db8::1]:9004").as_deref(),
            Some("2001:db8::1")
        );
        // the real status string carries a rotation tag after the last hop (found live: it printed "unknown")
        assert_eq!(
            exit_ip_from_circuit(
                "Client → 34.47.161.96:9001 → 34.62.63.31:9002 → 34.74.48.189:9003 → 34.45.159.70:9004 [r0]"
            )
            .as_deref(),
            Some("34.45.159.70")
        );
        assert_eq!(
            exit_ip_from_circuit("Client → [2001:db8::1]:9004 [r12]").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(exit_ip_from_circuit("Client"), None);
        assert_eq!(exit_ip_from_circuit(""), None);
    }

    #[test]
    fn empty_path_yields_no_punch_targets_without_panic() {
        let path = crate::directory::CircuitPath { hops: vec![] };
        assert_eq!(
            nat_punch_targets_v3(&path),
            Vec::<std::net::SocketAddr>::new()
        );
    }

    // Items 4-7: real UDP sockets standing in for Guard/Mix1/Mix2/Exit —
    // exercises the actual `nat::punch_hops` function used by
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
        crate::nat::punch_hops(&client_sock, &targets).await;

        // Item 7: Guard must receive the real MSG_PUNCH traffic.
        let mut buf = [0u8; 2048];
        let (n, from) = tokio::time::timeout(
            std::time::Duration::from_millis(1000),
            guard_sock.recv_from(&mut buf),
        )
        .await
        .expect("Guard must receive the NAT punch")
        .expect("recv_from must succeed");
        // ADR 0047: a full-size datagram, tagged MSG_PUNCH in byte 0 (the relay
        // fast path keys on that byte), never the bare 4-byte form.
        assert_eq!(
            n,
            crate::wire_cell::CELL_TOTAL_LEN,
            "punch must be cell-sized"
        );
        assert_eq!(buf[0], crate::nat::MSG_PUNCH, "unexpected punch tag");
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
mod tun_mtu_tests {
    #[test]
    fn p0_3_tun_mtu_matches_the_frozen_inner_mtu() {
        assert_eq!(crate::tun::TUN_MTU, 1220);
        assert_eq!(crate::tun::TUN_MTU, crate::mtu::INNER_MTU_BYTES);
        assert!(crate::tun::TUN_MTU <= crate::onion_fwd::MAX_IP_PACKET_LEN);
    }
}
