//! TCP through the tunnel, from the client's side (ADR 0054).
//!
//! A program's connection ends here, in this process, and a connection of our own
//! carries its data through the circuit to the exit. The program gets its answers
//! at once, and the long way is crossed by an end that knows it, whatever the
//! operating system's TCP is like. The SOCKS5 proxy uses the same connections.

use crate::tcp_endpoint::{carry, is_syn, End, Start};
use crate::tcp_sender::Path;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Packets waiting for one connection.
const QUEUE: usize = 1024;
/// Data between a program's connection and ours.
const PIPE: usize = 256 * 1024;
/// Most connections at one time.
const MOST: usize = 8192;

type Packets = mpsc::Sender<Vec<u8>>;

#[derive(Default)]
struct Connections {
    /// By the program's address and the destination.
    programs: HashMap<(SocketAddr, SocketAddr), Packets>,
    /// By our port on the way to the exit.
    tunnel: HashMap<u16, Packets>,
}

pub struct TunnelTcp {
    connections: Mutex<Connections>,
    to_exit: Packets,
    to_programs: Packets,
    /// What is known about the way to the exit.
    path: Arc<Path>,
    /// Answer programs before the exit has.
    instant: bool,
}

/// Our half of a connection that is being opened.
pub struct Opening {
    port: u16,
    arriving: mpsc::Receiver<Vec<u8>>,
    to: SocketAddr,
}

impl TunnelTcp {
    pub fn new(to_exit: Packets, to_programs: Packets, instant: bool) -> Arc<Self> {
        Arc::new(Self {
            connections: Mutex::default(),
            to_exit,
            to_programs,
            path: Arc::default(),
            instant,
        })
    }

    fn connections(&self) -> MutexGuard<'_, Connections> {
        self.connections.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A TCP packet from a program, out of the TUN device.
    pub fn from_program(self: &Arc<Self>, packet: Vec<u8>) {
        let Some((from, to)) = addresses(&packet) else {
            return;
        };
        let mut connections = self.connections();
        if let Some(open) = connections.programs.get(&(from, to)) {
            // A full queue drops the packet and TCP sends it again.
            let _ = open.try_send(packet);
            return;
        }
        if !is_syn(&packet) {
            drop(connections);
            // A connection from before the tunnel, or one that has ended. Say
            // so, or the program would wait for minutes.
            if let Some(reset) = stray(&packet) {
                let _ = self.to_programs.try_send(reset);
            }
            return;
        }
        if connections.programs.len() >= MOST {
            return;
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        let _ = tx.try_send(packet);
        connections.programs.insert((from, to), tx);
        drop(connections);
        let this = self.clone();
        tokio::spawn(async move {
            this.relay_program(to, rx).await;
            this.connections().programs.remove(&(from, to));
        });
    }

    /// Both halves of one program's connection.
    async fn relay_program(self: &Arc<Self>, to: SocketAddr, rx: mpsc::Receiver<Vec<u8>>) {
        let Some(opening) = self.open(to) else {
            return;
        };
        let (near, far) = tokio::io::duplex(PIPE);
        let broken = CancellationToken::new();
        let (answered, answer) = oneshot::channel();
        let program = async {
            // Programs try IPv6 and IPv4 at once and keep what answers first,
            // so only what every exit can reach is answered in advance.
            let mut rx = rx;
            if !self.answers_at_once(to) && answer.await.is_err() {
                let reset = rx
                    .recv()
                    .await
                    .as_deref()
                    .and_then(crate::forwarder::reset_for);
                if let Some(reset) = reset {
                    let _ = self.to_programs.send(reset).await;
                }
                return;
            }
            let end = End {
                local: to,
                start: Start::Answer,
                path: None,
                broken: broken.clone(),
                answered: None,
            };
            carry(end, rx, self.to_programs.clone(), near).await;
        };
        tokio::join!(
            program,
            self.carry(opening, far, broken.clone(), Some(answered))
        );
    }

    fn answers_at_once(&self, to: SocketAddr) -> bool {
        self.instant && to.is_ipv4()
    }

    /// Reserve a port for a connection to `to`.
    pub fn open(&self, to: SocketAddr) -> Option<Opening> {
        let (tx, arriving) = mpsc::channel(QUEUE);
        let mut connections = self.connections();
        if connections.tunnel.len() >= MOST {
            return None;
        }
        loop {
            let port = rand::random::<u16>().max(1024);
            if let std::collections::hash_map::Entry::Vacant(free) = connections.tunnel.entry(port)
            {
                free.insert(tx);
                return Some(Opening { port, arriving, to });
            }
        }
    }

    /// Carry `stream` through the tunnel until it ends. `answered` is told when
    /// the exit has connected, which an instant connection does not wait for.
    pub async fn carry<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        opening: Opening,
        stream: S,
        broken: CancellationToken,
        answered: Option<oneshot::Sender<()>>,
    ) {
        let Opening { port, arriving, to } = opening;
        let ip = match to {
            SocketAddr::V4(_) => IpAddr::V4(crate::tun::CLIENT_TUN_IP),
            SocketAddr::V6(_) => IpAddr::V6(crate::ip_pkt::CLIENT_TUN_IPV6),
        };
        let end = End {
            local: SocketAddr::new(ip, port),
            start: Start::Open {
                to,
                instant: self.answers_at_once(to),
            },
            path: Some(self.path.clone()),
            broken,
            answered,
        };
        carry(end, arriving, self.to_exit.clone(), stream).await;
        self.connections().tunnel.remove(&port);
    }

    /// Whether [`Self::carry`] reports success before the exit has connected.
    pub fn is_instant(&self, to: SocketAddr) -> bool {
        self.answers_at_once(to)
    }

    /// A TCP packet from the exit.
    pub fn from_exit(&self, packet: Vec<u8>) {
        let port = addresses(&packet).map(|(_, to)| to.port());
        let connections = self.connections();
        if let Some(open) = port.and_then(|p| connections.tunnel.get(&p)) {
            let _ = open.try_send(packet);
        } else if let Some(reset) = stray(&packet) {
            // Tell the exit, or it would repeat this for minutes.
            let _ = self.to_exit.try_send(reset);
        }
    }
}

/// The answer to a packet whose connection does not exist, unless it is a reset
/// itself.
fn stray(packet: &[u8]) -> Option<Vec<u8>> {
    const RST: u8 = 0x04;
    let flags = packet.get(crate::ip_pkt::l4_offset(packet)? + 13)?;
    (flags & RST == 0).then(|| crate::forwarder::reset_for(packet))?
}

/// Source and destination of a TCP packet.
fn addresses(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let flow = crate::forwarder::FlowKey::from_packet(packet)?;
    (flow.protocol == 6).then(|| {
        (
            SocketAddr::new(flow.src_ip, flow.src_port),
            SocketAddr::new(flow.dst_ip, flow.dst_port),
        )
    })
}
