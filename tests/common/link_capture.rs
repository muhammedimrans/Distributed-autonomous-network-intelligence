//! A real packet capture of the loopback interface, for the CLAUDE.md
//! proof test: "Capture two consecutive links of one circuit. Payload
//! bytes MUST differ in >99% of positions."
//!
//! The in-process version of that test (`onion_fwd::two_consecutive_
//! links_differ_in_over_99_percent_of_payload_bytes`) builds the cells in
//! memory and compares the buffers. That proves the *construction* is
//! right; it cannot prove that what a relay actually puts on a socket is
//! the re-encrypted cell rather than a pass-through of what it received.
//! Only bytes read off the wire can say that, which is what this is for.
//!
//! Mechanism: `AF_PACKET`/`SOCK_DGRAM` bound to `lo`. `SOCK_DGRAM` (rather
//! than `SOCK_RAW`) makes the kernel strip the link-layer header, so each
//! read starts at the IPv4 header. Needs `CAP_NET_RAW`, which the
//! multiprocess suite already requires for its `ip addr add` aliases.
//!
//! Deliberately minimal: no pcap dependency, no BPF program, no promiscuous
//! mode. It reads IPv4/UDP frames, keeps the ones addressed to the two
//! relay ports under test, and drops everything else.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// One captured UDP datagram payload, with the endpoint it was addressed to.
#[derive(Clone)]
pub struct CapturedDatagram {
    pub dst_ip: [u8; 4],
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// Bounded so a chatty link cannot grow the capture without limit — the
/// proof needs a handful of cells per link, not all of them.
///
/// The cap is **per destination port**, not global, and that distinction
/// is load-bearing. With one shared budget the busier link starves the
/// other: the client sends padding to its guard at ~50 cells/s from the
/// moment the circuit is up, so a global cap fills with client->guard
/// frames long before the round trip that produces any guard->mix1 frame,
/// and the capture comes back with zero cells on link 2. That is exactly
/// how this failed the first time it ran inside the full suite, where the
/// round trip starts later than it does in isolation.
const MAX_CAPTURED_PER_PORT: usize = 4096;

pub struct LoopbackCapture {
    stop: Arc<AtomicBool>,
    frames: Arc<Mutex<Vec<CapturedDatagram>>>,
    join: Option<std::thread::JoinHandle<()>>,
}

/// Start capturing IPv4/UDP datagrams on `lo` that are addressed to one of
/// `ports`. Returns `None` if the capture socket cannot be opened (no
/// `CAP_NET_RAW`), so a caller can report "not proven here" rather than
/// fail for the wrong reason.
pub fn start(ports: &[u16]) -> Option<LoopbackCapture> {
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM,
            (libc::ETH_P_IP as u16).to_be() as i32,
        )
    };
    if fd < 0 {
        return None;
    }

    let ifindex = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if ifindex == 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    let bound = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    // A short receive timeout is what lets the reader notice `stop` —
    // without it the thread would block in `recv` past the end of the test.
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 200_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let stop = Arc::new(AtomicBool::new(false));
    let frames: Arc<Mutex<Vec<CapturedDatagram>>> = Arc::new(Mutex::new(Vec::new()));
    let wanted: Vec<u16> = ports.to_vec();
    let thread_stop = stop.clone();
    let thread_frames = frames.clone();
    let join = std::thread::spawn(move || {
        // Closed here, on the reader thread, once the loop ends — the fd
        // is owned by exactly one place and never double-closed.
        let mut buf = vec![0u8; 65_535];
        while !thread_stop.load(Ordering::Relaxed) {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n <= 0 {
                continue; // timeout, or an interrupted read
            }
            if let Some(d) = parse_ipv4_udp(&buf[..n as usize], &wanted) {
                if let Ok(mut f) = thread_frames.lock() {
                    let for_this_port = f.iter().filter(|c| c.dst_port == d.dst_port).count();
                    if for_this_port < MAX_CAPTURED_PER_PORT {
                        f.push(d);
                    }
                }
            }
        }
        unsafe { libc::close(fd) };
    });

    Some(LoopbackCapture {
        stop,
        frames,
        join: Some(join),
    })
}

impl LoopbackCapture {
    /// Stop the reader and return everything captured.
    pub fn finish(mut self) -> Vec<CapturedDatagram> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        self.frames.lock().map(|f| f.clone()).unwrap_or_default()
    }
}

/// Pull the UDP payload out of one IPv4 frame, if it is UDP and addressed
/// to one of `wanted`. Every length is checked before it is used: a
/// malformed or truncated frame yields `None` rather than a panic.
fn parse_ipv4_udp(frame: &[u8], wanted: &[u16]) -> Option<CapturedDatagram> {
    if frame.len() < 20 {
        return None;
    }
    if frame[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((frame[0] & 0x0f) as usize) * 4;
    if ihl < 20 || frame.len() < ihl + 8 {
        return None;
    }
    if frame[9] != 17 {
        return None; // not UDP
    }
    let dst_ip = [frame[16], frame[17], frame[18], frame[19]];
    let udp = &frame[ihl..];
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    if !wanted.contains(&dst_port) {
        return None;
    }
    // Trust the UDP length field only as far as the bytes actually read.
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    Some(CapturedDatagram {
        dst_ip,
        dst_port,
        payload: udp[8..udp_len].to_vec(),
    })
}

/// Fraction of positions at which two equal-length byte strings differ.
/// Returns `None` for differing lengths, so a caller can never silently
/// compare a prefix and call it a match.
pub fn differing_fraction(a: &[u8], b: &[u8]) -> Option<f64> {
    if a.len() != b.len() || a.is_empty() {
        return None;
    }
    let differing = a.iter().zip(b.iter()).filter(|(x, y)| x != y).count();
    Some(differing as f64 / a.len() as f64)
}
