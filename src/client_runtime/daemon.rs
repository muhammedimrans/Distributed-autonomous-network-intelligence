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

pub struct CircuitCore {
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
    /// What waits for its cell, on a steady circuit (ADR 0055). Steady here means
    /// that the exit has agreed; no data leaves before that.
    pub(crate) slots: Arc<crate::steady::Slots>,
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

    /// Fill `slots` padding slots (ADR 0038 §4) that have passed since this
    /// circuit's forward-cell total was `last_total`. Cells that went out in the
    /// meantime pay for their own slots. Returns the new total.
    async fn top_up_padding(&self, last_total: u64, slots: u64) -> u64 {
        let Some(e) = &self.v3_epochs else {
            return last_total;
        };
        let sent = e.sends_total().saturating_sub(last_total);
        for _ in 0..crate::circuit_control::padding_shortfall(slots, sent) {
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

    /// One tick of a steady circuit (ADR 0055): exactly one cell for the exit, with
    /// what is waiting or with cover.
    async fn send_steady(&self, replies: u8) {
        let Some(slot) = self.v3_next_send() else {
            return;
        };
        let waiting = if self.slots.is_steady() {
            self.slots.next(crate::onion_fwd::MAX_IP_PACKET_LEN)
        } else {
            None
        };
        let item = waiting.unwrap_or_else(|| crate::steady::Item::cover(replies));
        let payload = crate::onion_fwd::build_client_forward_payload_with_flags(
            &slot.keys,
            slot.epoch,
            slot.sequence,
            &item.body,
            item.flags,
        );
        if let (Some(guard), Ok(payload)) = (slot.keys.first(), payload) {
            let cell = crate::onion_fwd::build_forward_data_cell(
                guard,
                self.v3_cid,
                slot.epoch,
                slot.sequence,
                payload,
            );
            self.send_to_guard(&cell.serialize()).await;
        }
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

/// A pool of N circuits. TCP connections choose theirs in `tunnel_tcp`; other
/// packets take turns.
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
        steady_mb_per_hour: Option<u64>,
        /// Cancel token — drop to stop both outbound and inbound tasks
        cancel: CancellationToken,
        circuit_rotations: Arc<std::sync::atomic::AtomicU32>,
        /// Physical adapter DNS state captured on connect; restored on disconnect.
        dns_snapshot: std::collections::HashMap<String, Vec<String>>,
        /// Guards with a host route around the tunnel; removed on disconnect.
        bypass_ips: Vec<String>,
    },
    Error(String),
}

struct DaemonState {
    vpn: VpnState,
    /// Timestamp of daemon start — used to reject stale queued IPC commands
    started_at: std::time::Instant,
}

impl DaemonState {
    fn new() -> Self {
        Self {
            vpn: VpnState::Disconnected,
            started_at: std::time::Instant::now(),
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
                steady_mb_per_hour,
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
                steady_mb_per_hour: *steady_mb_per_hour,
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

/// Hard ceiling on one packet's Poisson hold.
///
/// `sample_from_os` draws from an exponential distribution, whose tail is
/// unbounded: with a 75 ms mean, roughly one packet in 22 000 would
/// otherwise wait over a second. The clamp is what stops a rare draw from
/// looking to the user like a hung connection. 250 ms is >3x the largest
/// permitted mean, so it truncates only the far tail and does not move the
/// distribution the mixing depends on.
const POISSON_MAX_HOLD: std::time::Duration = std::time::Duration::from_millis(250);

/// How often to send a health-check ping on each circuit (seconds)
const HEALTH_CHECK_INTERVAL_SECS: u64 = 5;

/// How many consecutive missed pings before a circuit is declared dead
const MAX_MISSED_PINGS: u32 = 3;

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

/// How long an exit has to agree to a steady circuit.
const STEADY_ANSWER: std::time::Duration = std::time::Duration::from_secs(10);

/// Drives the steady circuits (ADR 0055). Nothing that arrives can change when a
/// cell leaves: that is decided here, by the clock alone.
fn spawn_steady_clock(
    core: Arc<RwLock<MultiCircuit>>,
    cancel: CancellationToken,
    rate: crate::steady::Rate,
    circuits: usize,
) {
    tokio::spawn(async move {
        let mut clock = tokio::time::interval(rate.tick(circuits));
        // A late tick is made up for, so that a busy moment on this machine does
        // not show as fewer cells.
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
        // By circuit: which one it was, and when it started.
        let mut since: Vec<([u8; 8], tokio::time::Instant)> = Vec::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                now = clock.tick() => {
                    let c = core.read().await;
                    since.resize(c.circuits.len(), ([0; 8], now));
                    for (circ, started) in c.circuits.iter().zip(&mut since) {
                        if started.0 != circ.v3_cid {
                            *started = (circ.v3_cid, now);
                        }
                        // Without it the circuit must not be used at all.
                        if !circ.slots.is_steady() && now.duration_since(started.1) > STEADY_ANSWER {
                            circ.v3_mark_destroyed();
                        }
                        circ.send_steady(rate.replies).await;
                    }
                }
            }
        }
    });
}

/// Whether every exit has agreed to a steady circuit in time.
async fn all_steady(core: &RwLock<MultiCircuit>) -> bool {
    let until = tokio::time::Instant::now() + STEADY_ANSWER;
    while tokio::time::Instant::now() < until {
        if (core.read().await.circuits.iter()).all(|c| c.slots.is_steady()) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// Link padding (ADR 0038 §4) for circuits that are not steady: 50 cells a second
/// on each, of which real cells take their part. It hides from an observer of the
/// first link that nothing is happening, and nothing more.
fn spawn_link_padding(core: Arc<RwLock<MultiCircuit>>, cancel: CancellationToken) {
    let slot = crate::circuit::LINK_PADDING_SLOT;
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
                let new_total = circ.top_up_padding(total, slots).await;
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
#[allow(clippy::too_many_arguments)]
fn spawn_health_monitor(
    core: Arc<RwLock<MultiCircuit>>,
    tcp: Arc<crate::tunnel_tcp::TunnelTcp>,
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
                    // Check if we received a pong recently
                    // last_pong_ms is updated by the inbound task
                    let last = if idx < last_pong_ms.len() {
                        last_pong_ms[idx].load(std::sync::atomic::Ordering::Relaxed)
                    } else {
                        now_ms // new circuit, give it benefit of doubt
                    };

                    let age_ms = now_ms.saturating_sub(last);
                    // Long, because connections survive an outage as long as the
                    // circuit does, and a new circuit ends them.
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
                            let mut mc = core.write().await;
                            let old = std::mem::replace(&mut mc.circuits[idx], new_core);
                            drop(mc);
                            tcp.circuit_replaced(idx);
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

            // If ALL circuits dead — auto-reconnect
            let n = last_pong_ms.len();
            if (0..n).all(|i| missed[i] >= MAX_MISSED_PINGS) {
                eprintln!("[health] ALL {} circuits dead — auto-reconnecting", n);
                let state_clone = state.clone();
                let du = dir_url.clone();
                let lv = level;
                tokio::spawn(reconnect_until_it_works(lv, state_clone, du));
                break;
            }
        }
    });
}

/// After all circuits are gone, such as when a laptop wakes up elsewhere. Goes on
/// until there is a connection or the user does something else. Containment is up
/// all the time.
async fn reconnect_until_it_works(level: u8, state: Arc<Mutex<DaemonState>>, dir_url: String) {
    let mut wait = std::time::Duration::from_secs(3);
    loop {
        tokio::time::sleep(wait).await;
        {
            let mut s = state.lock().await;
            if !matches!(s.vpn, VpnState::Connected { .. } | VpnState::Error(_)) {
                return;
            }
            if let VpnState::Error(_) = s.vpn {
                s.vpn = VpnState::Connecting;
            }
        }
        let Err(e) = connect_anew(level, &state, &dir_url).await else {
            return;
        };
        wait = (wait * 2).min(std::time::Duration::from_secs(60));
        eprintln!("[health] reconnecting failed: {e}");
        fail(&state, e).await;
        write_status(&state).await;
    }
}

pub async fn run_daemon(dir_url: &str) {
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
            let held;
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
                held = match end_connection(state, dir_url).await {
                    Ok(held) => held,
                    Err(e) => return DaemonResponse::err(&e),
                };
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
            match start_vpn(level, state, dir_url, held).await {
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
                    fail(state, e).await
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

        DaemonCommand::SetLevel { level } => match connect_anew(level, state, dir_url).await {
            Ok(()) => {
                let s = state.lock().await;
                DaemonResponse::ok(s.to_status())
            }
            Err(e) => fail(state, e).await,
        },
    }
}

// ---------------------------------------------------------------------------
// VPN lifecycle
// ---------------------------------------------------------------------------

/// Destroys the TUN device unless the connection was completed.
struct RemoveTunOnFailure(Option<String>);

impl Drop for RemoveTunOnFailure {
    fn drop(&mut self) {
        if let Some(name) = self.0.take() {
            crate::tun::destroy_tun(&name);
        }
    }
}

/// What the firewall lets out while there is no tunnel: the directory, and the
/// guards once they are known. Nothing else, whoever sends it.
fn while_connecting(
    directory: &[std::net::SocketAddr],
    guards: &[std::net::SocketAddr],
    tls_port: Option<u16>,
) -> crate::containment::ContainmentSpec {
    use crate::containment::{AllowedPeer, ContainmentSpec, Proto};
    let peer = |addr, proto| AllowedPeer { addr, proto };
    let mut peers: Vec<_> = directory.iter().map(|a| peer(*a, Proto::Tcp)).collect();
    for guard in guards {
        peers.push(peer(*guard, Proto::Udp));
        peers.extend(tls_port.map(|p| peer((guard.ip(), p).into(), Proto::Tcp)));
    }
    ContainmentSpec {
        tun_interface: "zp0".to_string(),
        peers,
    }
}

/// Ends the connection there is, before a new one. Containment stays up: it only
/// lets the directory through as well. Returns where that is, or `None` if this
/// machine was not contained.
async fn end_connection(
    state: &Arc<Mutex<DaemonState>>,
    dir_url: &str,
) -> Result<Option<Vec<std::net::SocketAddr>>, String> {
    // While there may still be a tunnel to look it up through.
    let memory = crate::node_ops::config_dir().join("directory_address");
    let directory = crate::directory::addresses(dir_url, &memory).await;
    let contained =
        crate::config::ZeroConfig::load().containment && crate::containment::is_active();
    if contained {
        if directory.is_empty() {
            return Err(
                "the directory's address is not known, and this machine is contained, so it \
                 cannot be looked up. Run `zero daemon --disconnect` first: then other \
                 programs can reach the internet without the tunnel until you are connected"
                    .to_string(),
            );
        }
        crate::containment::install(&while_connecting(&directory, &[], None))
            .map_err(|e| format!("containment could not be kept while connecting: {e}"))?;
    }
    disconnect_vpn(state, !contained).await;
    Ok(contained.then_some(directory))
}

async fn connect_anew(
    level: u8,
    state: &Arc<Mutex<DaemonState>>,
    dir_url: &str,
) -> Result<(), String> {
    let held = end_connection(state, dir_url).await?;
    state.lock().await.vpn = VpnState::Connecting;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    start_vpn(level, state, dir_url, held).await
}

/// Says that connecting failed, unless the old connection is still there.
async fn fail(state: &Arc<Mutex<DaemonState>>, mut why: String) -> DaemonResponse {
    if crate::containment::is_active() {
        why += ". Nothing leaves this machine until it is connected or you run \
                `zero daemon --disconnect`";
    }
    let answer = DaemonResponse::err(&why);
    let mut s = state.lock().await;
    if !matches!(s.vpn, VpnState::Connected { .. }) {
        s.vpn = VpnState::Error(why);
    }
    answer
}

/// `held`: see [`end_connection`].
async fn start_vpn(
    level_u8: u8,
    state: &Arc<Mutex<DaemonState>>,
    dir_url: &str,
    held: Option<Vec<std::net::SocketAddr>>,
) -> Result<(), String> {
    let t_vpn = std::time::Instant::now();
    eprintln!("[TIMING][vpn] +0ms start_vpn L{}", level_u8);
    let zero_cfg = crate::config::ZeroConfig::load();
    let steady_rate = zero_cfg.steady_rate_at(level_u8);
    let steady = crate::steady::Rate::from_setting(steady_rate);
    if steady.is_none() && steady_rate != 0 {
        return Err("steady_rate must be a number from 0 (off) to 4".into());
    }
    use crate::tun::{self, CLIENT_TUN_IP, TUN_MTU};
    use std::sync::atomic::{AtomicU64, Ordering};

    let level = crate::privacy::PrivacyLevel::from_u8(level_u8)
        .ok_or_else(|| format!("Invalid level: {}", level_u8))?;
    let mut rep = crate::reputation::ReputationStore::load();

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
    // Every failure below must remove the device again, or no later connect
    // can create it.
    let mut unfinished = RemoveTunOnFailure(Some(interface.clone()));

    let dir =
        crate::directory::DirectoryClient::new_at(dir_url, held.as_deref().unwrap_or_default());
    // ADR 0006 part A: the tip that keepalives advertise. Best effort, because
    // paths come from the fetch below, which must succeed; but a document that
    // fails verification is worth a warning.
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
    if let Some(directory) = &held {
        let tls_port = zero_cfg.use_real_tls.then_some(zero_cfg.tls_guard_port);
        let guards = node_list.guards.iter().map(|g| g.address.parse());
        let guards: Vec<_> = guards.filter_map(Result::ok).collect();
        crate::containment::install(&while_connecting(directory, &guards, tls_port))
            .map_err(|e| format!("containment could not be kept while connecting: {e}"))?;
    }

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
    // Opt-in only. Every guard listens on its TLS port, but nothing in the
    // consensus says so or which port it is, so a client cannot know whether
    // the port is reachable; assuming it would fail the whole circuit.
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
                    // Credit every hop under the same key (its address) that
                    // penalties and blacklist checks use.
                    for hop in &c.path.hops {
                        rep.record_circuit_success(&hop.address.to_string());
                    }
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
    let (_tun_ifindex, bypass_ips): (u32, Vec<String>) = {
        let mut bypass_set: std::collections::HashSet<String> = std::collections::HashSet::new();

        // Only each circuit's Guard is reached directly; everything else goes
        // through the TUN (ADR 0028: the Guard is the client's only peer).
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
        eprintln!("[daemon] bypass routes for {} guard(s)", node_ips.len());

        eprintln!(
            "[TIMING][vpn] +{}ms add_full_tunnel_routes start",
            t_vpn.elapsed().as_millis()
        );
        #[cfg(target_os = "windows")]
        let ifindex = match tun::add_full_tunnel_routes(&tun.interface_name, &node_ips) {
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
                tun::enable_kill_switch();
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
        let ifindex = {
            if let Err(e) = tun::add_full_tunnel_routes(&tun.interface_name, &node_ips) {
                tun::remove_full_tunnel_routes(&node_ips);
                return Err(format!("Route install failed — VPN not connected: {e}"));
            }
            0
        };
        eprintln!(
            "[TIMING][vpn] +{}ms routes+killswitch done",
            t_vpn.elapsed().as_millis()
        );
        (ifindex, bypass_strings)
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

    let circuit_rotations = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let core = Arc::new(RwLock::new(MultiCircuit::new(circuit_cores)));
    let n_circuits_built = core.read().await.circuits.len();
    let (tcp_in, tcp_out): (Vec<_>, Vec<_>) = (0..n_circuits_built)
        .map(|_| tokio::sync::mpsc::channel(1024))
        .unzip();
    let tunnel_tcp = crate::tunnel_tcp::TunnelTcp::new(
        tcp_in,
        tun.inject_tx.clone(),
        zero_cfg.instant_connect,
        steady.map_or_else(Default::default, |rate| {
            crate::steady::Clock::new(rate.tick(n_circuits_built))
        }),
    );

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
            tunnel_tcp.clone(),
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
    // ADR 0055 steady circuits, or else ADR 0038 link padding. Always an explicit,
    // logged decision.
    let poisson_mixing = zero_cfg.poisson_mixing;
    if poisson_mixing {
        eprintln!(
            "[mixing] Poisson hold: on — outbound packets wait a memoryless delay (mean {} ms; \
             ZERO_POISSON_MIXING=0 turns it off)",
            crate::traffic_shaping::POISSON_HOLD_MEAN_MS
        );
    }
    if let Some(rate) = steady {
        spawn_steady_clock(core.clone(), cancel.clone(), rate, n_circuits_built);
        let (_, down) = rate.cost();
        eprintln!(
            "[steady] on: {} cells/s to the exits and {} back for each, whatever you do. This uses \
             {} MB an hour, up to {} KB/s down (steady_rate = {}; 0 turns it off)",
            rate.up,
            rate.replies,
            rate.mb_per_hour(),
            down / 1000,
            steady_rate
        );
    } else if zero_cfg.link_padding {
        spawn_link_padding(core.clone(), cancel.clone());
        eprintln!(
            "[v3] link padding: on (50 cells/s per V3 circuit; ZERO_LINK_PADDING=0 turns it off)"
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

    // TUN capture → the V3 onion-forward path. P3-4: the classical
    // `tun_stack` TCP shortcut (a direct, unauthenticated
    // `TcpStream::connect(exit_addr)` that bypassed Guard/Mix1/Mix2 for every
    // TCP flow) is deleted; every protocol now goes through the real V3
    // pipeline, whose exit-side `forward_packet_v3` handles TCP end to end.
    // Each packet comes with the time it may leave.
    let (sphinx_pkt_tx, sphinx_pkt_rx) =
        tokio::sync::mpsc::channel::<(tokio::time::Instant, Option<usize>, Vec<u8>)>(1024);
    let capture_rx_orig = tun.capture_rx;
    {
        let sp_tx = sphinx_pkt_tx.clone();
        let mtu_inject = tun.inject_tx.clone();
        // What goes into the circuits: our own TCP, each packet with the number
        // of its circuit, and everybody's other packets.
        let (to_circuits, mut out) = tokio::sync::mpsc::channel::<(Option<usize>, Vec<u8>)>(1024);
        for (circuit, mut tcp) in tcp_out.into_iter().enumerate() {
            let to_circuits = to_circuits.clone();
            tokio::spawn(async move {
                while let Some(pkt) = tcp.recv().await {
                    let _ = to_circuits.send((Some(circuit), pkt)).await;
                }
            });
        }
        let programs = tunnel_tcp.clone();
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
                if crate::ip_pkt::ip_protocol(&pkt) == 6 {
                    programs.packet_from_program(pkt);
                } else {
                    let _ = to_circuits.send((None, pkt)).await;
                }
            }
        });
        tokio::spawn(async move {
            let mut last_departure = tokio::time::Instant::now();
            while let Some((circuit, pkt)) = out.recv().await {
                // Hold every packet for a moment, so that its arrival here
                // does not show on the wire: up to 5 ms, or with
                // `poisson_mixing` an exponential time of 40 ms on average.
                // The times overlap, so holding costs delay but no speed, and
                // no packet overtakes another.
                let hold = if steady.is_some() {
                    std::time::Duration::ZERO
                } else if poisson_mixing {
                    crate::traffic_shaping::PoissonDelay::sample_from_os(
                        crate::traffic_shaping::POISSON_HOLD_MEAN_MS as f64,
                        POISSON_MAX_HOLD,
                    )
                } else {
                    std::time::Duration::from_micros(rand::random::<u64>() % 5000)
                };
                last_departure = last_departure.max(tokio::time::Instant::now() + hold);
                let _ = sp_tx.send((last_departure, circuit, pkt)).await;
            }
        });
    }
    // Outbound task — padding + jitter + reads core for soft handover
    {
        let core = core.clone();
        let bs = bytes_sent.clone();
        let ct = cancel.clone();
        let mut capture_rx = sphinx_pkt_rx;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ct.cancelled() => break,
                    Some((departs, circuit, ip_pkt)) = capture_rx.recv() => {
                        if ip_pkt.len() > TUN_MTU { continue; }
                        bs.fetch_add(ip_pkt.len() as u64, Ordering::Relaxed);

                        tokio::time::sleep_until(departs).await;

                        let c = core.read().await;
                        let circ = c.get(circuit.unwrap_or_else(|| c.next()));
                        let first_addr = circ.path.hops[0].address;

                        // ── Zero Protocol V3 Forward Data Path ──────────────────────────────
                        if circ.is_v3_ready() {
                            // On a steady circuit an arriving packet waits for
                            // its cell and causes none. There is no other way
                            // out: a full queue drops it, and TCP repeats it.
                            if steady.is_some() {
                                circ.slots.offer(crate::steady::Item::packet(ip_pkt));
                                continue;
                            }
                            if let Some(slot) = circ.v3_next_send() {
                                let cid = circ.v3_cid;
                                match crate::onion_fwd::build_client_forward_cell(&slot.keys, cid, slot.epoch, slot.sequence, &ip_pkt) {
                                    Ok(cell) => {
                                        let cell_bytes = cell.serialize();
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
        let dns_cancel = cancel.clone();
        tokio::spawn(async move {
            crate::dns::run_dns_proxy(dns_cancel).await;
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
        let s5_cancel = cancel.clone();
        let tcp = tunnel_tcp.clone();
        tokio::spawn(async move {
            crate::socks5::start_socks5_proxy(s5_cancel, tcp).await;
        });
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
        let tcp = tunnel_tcp.clone();

        tokio::spawn(async move {
            // Runtime-4: one reassembly state machine for the general V3
            // TCP/UDP return path's oversized-response segments (architecture
            // §10.3), shared across every circuit on this inbound task and
            // keyed by circuit index — matching how `last_pong_ms_inbound` is
            // already keyed. Persists across packets, reset only if this
            // whole inbound task restarts.
            let mut bwd_reassembler = crate::bwd_reassembly::BackwardReassembler::new();
            let mut datagram = [0u8; 2048];
            let mut turn = 0usize;
            loop {
                let now = std::time::Instant::now();
                // Read again each time: circuits are replaced while running.
                let (sockets, uses_tls): (Vec<_>, bool) = {
                    let c = core.read().await;
                    (
                        (0..c.circuits.len())
                            .map(|i| c.get(i).socket.clone())
                            .collect(),
                        c.circuits.iter().any(|x| x.tls_write.is_some()),
                    )
                };
                let mut recv_result: Option<(Vec<u8>, usize)> = None;
                // Sender of a UDP-received cell (None for the TLS channel).
                let mut recv_from_addr: Option<std::net::SocketAddr> = None;
                // A different circuit goes first each time, or a busy one
                // would keep the others waiting.
                turn = turn.wrapping_add(1);
                for k in 0..sockets.len() {
                    let cidx = turn.wrapping_add(k) % sockets.len();
                    if let Ok((n, from_addr)) = sockets[cidx].try_recv_from(&mut datagram) {
                        recv_from_addr = Some(from_addr);
                        recv_result = Some((datagram[..n].to_vec(), cidx));
                        break;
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
                let (raw_owned, recv_cidx): (Vec<u8>, usize) = match recv_result {
                    Some(d) => d,
                    None => {
                        // Wait for a datagram, a TLS cell or a replaced circuit.
                        let wait = std::time::Duration::from_millis(if uses_tls { 2 } else { 25 });
                        let any_readable = std::future::poll_fn(|cx| {
                            if sockets.iter().any(|s| s.poll_recv_ready(cx).is_ready()) {
                                std::task::Poll::Ready(())
                            } else {
                                std::task::Poll::Pending
                            }
                        });
                        tokio::select! {
                            _ = ct.cancelled() => break,
                            _ = any_readable => {}
                            _ = tokio::time::sleep(wait) => {}
                        }
                        continue;
                    }
                };
                if raw_owned.is_empty() {
                    continue;
                }

                let raw: &[u8] = &raw_owned;

                // ADR 0006 Part A — §2.5 KEEPALIVE (period, consensus_hash) from a hop.
                if let Some((period, hash)) = crate::wire_cell::try_parse_consensus_keepalive(raw) {
                    if let Ok(mut g) = observations.lock() {
                        if let Err(e) = g.observe(
                            period,
                            hash,
                            crate::dirauth::ObservationSource::KeepalivePeer,
                        ) {
                            eprintln!("[daemon] EQUIVOCATION fail-closed: {e} — tearing down VPN");
                            ct.cancel();
                            break;
                        }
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
                                            // ADR 0055: cover from the exit, which
                                            // also says that it has agreed.
                                            if hdr.flags & crate::onion_fwd::FLAG_COVER != 0 {
                                                if let Some(rate) = steady {
                                                    circ.slots.make_steady(rate.replies);
                                                }
                                                continue;
                                            }
                                            // ADR 0038 §4 / §5.10: an echoed L3 loop
                                            // cell is bookkeeping only — matched,
                                            // never reassembled or written to TUN.
                                            if hdr.flags & crate::onion_fwd::FLAG_LOOP != 0 {
                                                if let Some(e) = &circ.v3_epochs {
                                                    let _ = e.loop_returned(&chunk);
                                                }
                                                continue;
                                            }
                                            // A reply too large for one cell arrives in segments.
                                            let packet = if chunk.is_empty() {
                                                chunk
                                            } else {
                                                match bwd_reassembler.feed(
                                                    recv_cidx as u64,
                                                    &hdr,
                                                    chunk,
                                                    now,
                                                ) {
                                                    crate::bwd_reassembly::Fed::Complete(bytes)
                                                        if crate::ip_pkt::is_ip_packet(&bytes) =>
                                                    {
                                                        bytes
                                                    }
                                                    crate::bwd_reassembly::Fed::Pending => {
                                                        Vec::new()
                                                    }
                                                    _ => {
                                                        crate::obs::event_discard(
                                                            crate::obs::DiscardReason::Malformed,
                                                        );
                                                        Vec::new()
                                                    }
                                                }
                                            };
                                            br.fetch_add(packet.len() as u64, Ordering::Relaxed);
                                            for packet in crate::steady::packets(hdr.flags, &packet)
                                            {
                                                if crate::ip_pkt::ip_protocol(packet) == 6 {
                                                    tcp.packet_from_exit(
                                                        recv_cidx,
                                                        packet.to_vec(),
                                                    );
                                                } else if inject_tx
                                                    .send(packet.to_vec())
                                                    .await
                                                    .is_err()
                                                {
                                                    eprintln!("[daemon→v3] TUN inject FAILED — inject_tx receiver closed");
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
                                    }
                                    continue;
                                } else {
                                    // Unknown or expired epoch: silent discard.
                                    crate::obs::event_discard(crate::obs::DiscardReason::Replay);
                                    continue;
                                }
                            }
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
    if let Some(guard) = path_arc.hops.first() {
        crate::nat::start_keepalive_with_tip(
            socket.clone(),
            guard.address,
            cancel.clone(),
            dir.consensus_tip(),
        );
    }

    if steady.is_some() && !all_steady(&core).await {
        cancel.cancel();
        let guards: Vec<&str> = bypass_ips.iter().map(String::as_str).collect();
        crate::tun::remove_full_tunnel_routes(&guards);
        #[cfg(target_os = "windows")]
        {
            let _ = crate::tun::restore_physical_dns(&dns_snapshot);
            crate::tun::clear_adapter_dns(&interface);
        }
        return Err(
            "an exit did not agree to a steady circuit; it may run an older version. Not \
             connected, because without it your traffic could be seen to come and go. Set \
             steady_rate = 0 in config.toml to connect without"
                .into(),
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
            steady_mb_per_hour: steady.map(|r| r.mb_per_hour()),
            circuit_rotations,
            cancel,
            dns_snapshot,
            bypass_ips,
        };
    }
    unfinished.0 = None;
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
#[derive(Clone)]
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
    let now_unix = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    };
    // Every hop's transcript is bound to one verified, unexpired consensus,
    // read once for the whole circuit. Without one there is no handshake:
    // never a zero or default hash.
    let Some(loaded) = crate::dirauth::fresh_consensus_hash(now_unix()) else {
        return Err("V3 handshake fail-closed: no verified, unexpired consensus available".into());
    };
    build_circuit(path, rep, needs_stun, tls, loaded, |tried| {
        crate::dirauth::previous_period_fallback(tried, now_unix())
    })
    .await
}

/// Build a circuit bound to the consensus hash `loaded`. `previous` gives the
/// hash to retry a hop with after an `auth_tag` mismatch, if there is one.
async fn build_circuit(
    path: crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
    tls: Option<GuardTlsParams>,
    loaded: [u8; 32],
    previous: impl Fn(&[u8; 32]) -> Option<[u8; 32]>,
) -> Result<CircuitCore, String> {
    let mut bound = vec![loaded; path.hops.len()];
    loop {
        let failed = match build_circuit_attempt(&path, rep, needs_stun, tls.clone(), &bound).await
        {
            Ok(core) => return Ok(core),
            Err(BuildError::Other(message)) => return Err(message),
            Err(BuildError::AuthTagMismatch { hop, message }) => (hop, message),
        };
        // ADR 0050: just after an hourly boundary the relay may still hold the
        // previous document. Try the hop once more bound to that one, whose
        // hash our own signed document names. The relay has already joined
        // the failed hop to the circuit, so the retry is a new circuit from
        // the Guard: new CID, new ephemeral keys, new sessions.
        let (hop, message) = failed;
        // `None` once the hop is on the previous hash: at most one retry each.
        match previous(&bound[hop]) {
            Some(previous) => {
                eprintln!(
                    "[v3] hop {}: no match with the current directory period; \
                     rebuilding once against the previous period",
                    hop + 1
                );
                bound[hop] = previous;
            }
            None => {
                rep.record_handshake_err(
                    &path.hops[hop].address.to_string(),
                    crate::reputation::HandshakeFailureClass::Transient,
                );
                return Err(message);
            }
        }
    }
}

/// Why one attempt at a circuit ended.
enum BuildError {
    /// Hop `hop` (from 0) answered under different transcript inputs. Not
    /// scored yet: the caller decides whether this was the last attempt.
    AuthTagMismatch {
        hop: usize,
        message: String,
    },
    Other(String),
}

impl From<String> for BuildError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

/// One attempt at a circuit; `bound[i]` is the consensus hash hop `i`'s
/// transcript is bound to.
async fn build_circuit_attempt(
    path: &crate::directory::CircuitPath,
    rep: &mut crate::reputation::ReputationStore,
    needs_stun: bool,
    tls: Option<GuardTlsParams>,
    bound: &[[u8; 32]],
) -> Result<CircuitCore, BuildError> {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| format!("bind: {}", e))?,
    );
    crate::udp_buffer::enlarge(&socket);
    let mut v3_sessions_vec: Vec<crate::handshake_engine::V3SessionKeys> = Vec::new();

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
        let hop_addrs = nat_punch_targets_v3(path);
        crate::nat::punch_hops(&socket, &hop_addrs).await;
    }

    if path.hops.is_empty() {
        return Err("V3 circuit build: empty path".to_string().into());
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
        &bound[0],
        std::time::Duration::from_secs(5),
    )
    .await
    {
        Ok(v3_keys) => {
            rep.record_handshake_ok(&guard_addr.to_string());
            v3_sessions_vec.push(v3_keys);
        }
        Err(e) => {
            let message = format!("V3 handshake failed for hop 1: {}", e);
            if e.auth_tag_mismatch {
                return Err(BuildError::AuthTagMismatch { hop: 0, message });
            }
            rep.record_handshake_err(&guard_addr.to_string(), e.class);
            return Err(message.into());
        }
    }
    let guard_v3_cid = guard_cid;

    let v3_sequence = Arc::new(std::sync::atomic::AtomicU64::new(1));

    for (i, hop) in path.hops.iter().enumerate().skip(1) {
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
            return Err(format!("V3 EXTEND send failed for hop {}", i + 1).into());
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
                    return Err(format!("V3 EXTEND timeout for hop {}", i + 1).into());
                }
                Err(e) => {
                    return Err(format!("V3 EXTEND recv error for hop {}: {}", i + 1, e).into())
                }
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
                return Err(
                    format!("V3 EXTENDED parse failed for hop {}: {:?}", i + 1, other).into(),
                )
            }
        };

        match crate::handshake_engine::client_complete(
            pending,
            &created_payload,
            &fp,
            &static_x25519,
            &static_mlkem,
            &bound[i],
        ) {
            Ok(v3_keys) => {
                rep.record_handshake_ok(&hop_addr_str);
                v3_sessions_vec.push(v3_keys);
            }
            Err(e) => {
                let message = format!("V3 EXTENDED handshake failed for hop {}: {:?}", i + 1, e);
                if e == crate::handshake_engine::HandshakeError::AuthTagMismatch {
                    return Err(BuildError::AuthTagMismatch { hop: i, message });
                }
                rep.record_handshake_err(
                    &hop_addr_str,
                    crate::reputation::HandshakeFailureClass::of(&e),
                );
                return Err(message.into());
            }
        }
    }

    // The build is done, so the link's borrow ends here and the halves come
    // back. Nothing is lost in the handover: TLS runs over TCP, so any cell
    // the Guard sends between the last EXTENDED and the pump's first read
    // sits in the stream until the pump reads it.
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

    let path_arc = Arc::new(path.clone());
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
        slots: Arc::default(),
        v3_bwd_replay: Arc::new(std::sync::Mutex::new(
            crate::replay::SlidingReplayWindow::new(),
        )),
    })
}

/// `explicit`: the user asked for it, also as part of connecting anew. That is the
/// only thing that takes containment down (ADR 0041), and it does so without a
/// connection too: a failed connect leaves the machine contained.
async fn disconnect_vpn(state: &Arc<Mutex<DaemonState>>, explicit: bool) {
    if !explicit {
        if crate::containment::is_active() {
            eprintln!(
            "[containment] stays: nothing leaves this machine until it is connected again or you \
             run `zero daemon --disconnect` (or, without a daemon: nft delete table inet {})",
            crate::containment::TABLE
        );
        }
    } else if let Err(e) = crate::containment::remove() {
        eprintln!(
            "[containment] WARNING: could not remove the filter ({e}). This machine may still \
             be limited to the tunnel. Remove it with: nft delete table inet {}",
            crate::containment::TABLE
        );
    } else {
        println!("[containment] removed (explicit disconnect)");
    }
    let t_disc = std::time::Instant::now();
    eprintln!("[TIMING][disc] +0ms disconnect_vpn start");
    let (token, iface, dns_snap, bypass_ips) = {
        let mut s = state.lock().await;
        match &s.vpn {
            VpnState::Connected {
                cancel,
                interface,
                dns_snapshot,
                bypass_ips,
                ..
            } => {
                let t = cancel.clone();
                let bypass = bypass_ips.clone();
                let iface = interface.clone();
                let snap = dns_snapshot.clone();
                s.vpn = VpnState::Disconnected;
                (Some(t), Some(iface), Some(snap), bypass)
            }
            _ => {
                s.vpn = VpnState::Disconnected;
                (None, None, None, Vec::new())
            }
        }
    };
    if let Some(t) = token {
        // Disconnect ordering per spec:
        //   1. Stop watchdog (via cancel below)
        //   2. Delete split routes + disable kill switch
        //   3. Clear TUN adapter DNS
        //   4. Restore physical adapter DNS
        //   5. Flush DNS cache
        //   6. Tear down TUN
        {
            #[cfg(target_os = "windows")]
            crate::tun::disable_kill_switch();
            eprintln!(
                "[TIMING][disc] +{}ms disable_kill_switch finish",
                t_disc.elapsed().as_millis()
            );
            // Delete /1 split-default routes
            eprintln!(
                "[TIMING][disc] +{}ms remove_full_tunnel_routes start",
                t_disc.elapsed().as_millis()
            );
            let node_ips: Vec<&str> = bypass_ips.iter().map(String::as_str).collect();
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
                let steady = status.steady_line();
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

                if let Some(line) = &steady {
                    println!("  Traffic : {line}");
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
                let ks = if crate::containment::is_active() {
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

#[cfg(test)]
mod tun_mtu_tests {
    #[test]
    fn p0_3_tun_mtu_matches_the_frozen_inner_mtu() {
        assert_eq!(crate::tun::TUN_MTU, 1220);
        assert_eq!(crate::tun::TUN_MTU, crate::mtu::INNER_MTU_BYTES);
        assert!(crate::tun::TUN_MTU <= crate::onion_fwd::MAX_IP_PACKET_LEN);
    }
}

/// ADR 0050: a hop still on the previous period's consensus.
#[cfg(test)]
mod previous_period_retry_tests {
    use super::*;
    use crate::handshake_codec::{parse, serialize, HandshakeMessage};
    use crate::handshake_runtime::relay_handle_v3_create;
    use crate::wire_cell::{WireCell, WirePacketType};
    use std::sync::Mutex as StdMutex;

    const CURRENT: [u8; 32] = [0x46; 32];
    const PREVIOUS: [u8; 32] = [0x33; 32];

    struct Relay {
        pk: [u8; 32],
        sk: [u8; 32],
        ek: [u8; 1184],
        fp: [u8; 32],
        holds: [u8; 32],
    }

    impl Relay {
        fn new(fp: u8, holds: [u8; 32]) -> Self {
            let (pk, sk) = crate::crypto::generate_keypair();
            Self {
                pk,
                sk,
                ek: crate::crypto::pq_generate_keypair().ek,
                fp: [fp; 32],
                holds,
            }
        }
        fn hop(&self, address: std::net::SocketAddr) -> crate::directory::HopInfo {
            crate::directory::HopInfo {
                address,
                public_key: String::new(),
                node_type: "mix".into(),
                ed25519_pk: String::new(),
                ml_dsa65_pk: String::new(),
                x25519_pk: hex::encode(self.pk),
                ml_kem_768: hex::encode(self.ek),
                fingerprint: format!("b2:{}", hex::encode(self.fp)),
            }
        }
        fn create(&self, cell: &WireCell) -> (WireCell, crate::handshake_engine::V3SessionKeys) {
            relay_handle_v3_create(cell, &self.sk, &self.pk, &self.ek, &self.fp, 1, &self.holds)
                .unwrap()
        }
    }

    /// CID and client ephemeral key of every CREATE a relay has seen.
    type Seen = Arc<StdMutex<Vec<([u8; 8], [u8; 32])>>>;

    fn record(seen: &Seen, cell: &WireCell) {
        let Ok(HandshakeMessage::Create(p)) = parse(&cell.payload) else {
            panic!("expected CREATE");
        };
        seen.lock()
            .unwrap()
            .push((cell.routing.cid, p.client_x25519_pk));
    }

    /// A guard, and a second hop reached through its EXTEND, on one socket.
    /// As on a real relay, a circuit extends once: after that the guard only
    /// passes cells on.
    async fn network(guard: Relay, second: Relay) -> (crate::directory::CircuitPath, Seen, Seen) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let guard_addr = sock.local_addr().unwrap();
        let path = crate::directory::CircuitPath {
            hops: vec![
                guard.hop(guard_addr),
                second.hop("127.0.0.1:9".parse().unwrap()),
            ],
        };
        let (at_guard, at_second) = (Seen::default(), Seen::default());
        let (g, s) = (at_guard.clone(), at_second.clone());
        tokio::spawn(async move {
            let mut circuits = std::collections::HashMap::new();
            let mut buf = [0u8; 2048];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let mut cell = WireCell::parse(&buf[..n]).unwrap();
                let cid = cell.routing.cid;
                if cell.transport.packet_type == WirePacketType::Create {
                    record(&g, &cell);
                    let (reply, keys) = guard.create(&cell);
                    circuits.insert(cid, (keys, false));
                    sock.send_to(&reply.serialize(), from).await.unwrap();
                    continue;
                }
                let (keys, extended) = circuits.get_mut(&cid).unwrap();
                if std::mem::replace(extended, true) {
                    continue;
                }
                crate::onion_fwd::peel_forward_layer(keys, 0, &mut cell).unwrap();
                let Ok(HandshakeMessage::Extend(mut p)) = parse(&cell.payload) else {
                    panic!("expected EXTEND");
                };
                p.next_hop_fingerprint = [0; 32];
                let epoch = cell.routing.epoch;
                cell.transport.packet_type = WirePacketType::Create;
                cell.routing.cid = rand::random();
                cell.routing.sequence = 1;
                cell.payload = serialize(&HandshakeMessage::Create(p));
                record(&s, &cell);
                let (created, _) = second.create(&cell);
                let Ok(HandshakeMessage::Created(c)) = parse(&created.payload) else {
                    panic!("expected CREATED");
                };
                let mut reply = crate::onion_bwd::build_extended_return_cell(
                    &keys.hdr,
                    cid,
                    epoch,
                    1,
                    &serialize(&HandshakeMessage::Extended(c)),
                );
                crate::onion_bwd::apply_relay_backward_layer(keys, 0, &mut reply).unwrap();
                sock.send_to(&reply.serialize(), from).await.unwrap();
            }
        });
        (path, at_guard, at_second)
    }

    fn assert_fresh(seen: &Seen, count: usize) {
        let v = seen.lock().unwrap();
        let cids: std::collections::HashSet<_> = v.iter().map(|x| x.0).collect();
        let keys: std::collections::HashSet<_> = v.iter().map(|x| x.1).collect();
        assert_eq!(
            (v.len(), cids.len(), keys.len()),
            (count, count, count),
            "every attempt needs its own circuit ID and ephemeral key"
        );
    }

    fn one_period_back(tried: &[u8; 32]) -> Option<[u8; 32]> {
        (*tried == CURRENT).then_some(PREVIOUS)
    }

    #[tokio::test]
    async fn a_second_hop_one_period_behind_is_reached_on_a_fresh_circuit() {
        let (path, guard, second) = network(Relay::new(1, CURRENT), Relay::new(2, PREVIOUS)).await;
        let addr = path.hops[1].address.to_string();
        let mut rep = crate::reputation::ReputationStore::new_in_memory();
        let before = rep.score(&addr);
        build_circuit(path, &mut rep, false, None, CURRENT, one_period_back)
            .await
            .map(|_| ())
            .unwrap();
        assert_fresh(&guard, 2);
        assert_fresh(&second, 2);
        assert!(rep.score(&addr) >= before, "a retried hop is not penalised");
    }

    #[tokio::test]
    async fn guard_and_second_hop_may_both_be_behind() {
        let (path, guard, second) = network(Relay::new(1, PREVIOUS), Relay::new(2, PREVIOUS)).await;
        let mut rep = crate::reputation::ReputationStore::new_in_memory();
        build_circuit(path, &mut rep, false, None, CURRENT, one_period_back)
            .await
            .map(|_| ())
            .unwrap();
        assert_fresh(&guard, 3);
        assert_fresh(&second, 2);
    }

    #[tokio::test]
    async fn a_hop_on_any_other_document_fails_after_one_retry_with_a_soft_penalty() {
        let (path, _, second) = network(Relay::new(1, CURRENT), Relay::new(2, [9; 32])).await;
        let addr = path.hops[1].address.to_string();
        let mut rep = crate::reputation::ReputationStore::new_in_memory();
        let mut once = crate::reputation::ReputationStore::new_in_memory();
        once.record_timeout(&addr);
        assert!(
            build_circuit(path, &mut rep, false, None, CURRENT, one_period_back)
                .await
                .is_err()
        );
        assert_fresh(&second, 2);
        assert_eq!(rep.score(&addr), once.score(&addr));
    }

    #[tokio::test]
    async fn outside_the_window_there_is_no_retry() {
        let (path, _, second) = network(Relay::new(1, CURRENT), Relay::new(2, PREVIOUS)).await;
        let mut rep = crate::reputation::ReputationStore::new_in_memory();
        assert!(
            build_circuit(path, &mut rep, false, None, CURRENT, |_| None)
                .await
                .is_err()
        );
        assert_fresh(&second, 1);
    }
}

#[cfg(test)]
mod while_connecting_tests {
    use super::*;

    /// Between two connections nothing but the directory and the guards.
    #[test]
    fn only_the_directory_and_the_guards_are_let_through_while_connecting() {
        let directory = ["192.0.2.7:443".parse().unwrap()];
        let holes = |guards: &[std::net::SocketAddr], tls| {
            let spec = while_connecting(&directory, guards, tls);
            let rules = crate::containment::render_ruleset(&spec).unwrap();
            assert!(rules.contains("policy drop;"));
            let holes = rules.lines().filter(|l| l.contains("daddr"));
            holes.map(|l| l.trim().to_string()).collect::<Vec<_>>()
        };
        let to_directory = "ip daddr 192.0.2.7 tcp dport 443 accept";
        assert_eq!(holes(&[], Some(8443)), [to_directory]);
        let guard = "203.0.113.7:9001".parse().unwrap();
        assert_eq!(
            holes(&[guard], Some(8443)),
            [
                to_directory,
                "ip daddr 203.0.113.7 udp dport 9001 accept",
                "ip daddr 203.0.113.7 tcp dport 8443 accept",
            ]
        );
    }
}
