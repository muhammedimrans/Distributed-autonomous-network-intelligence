//! TCP through the tunnel, from the client's side (ADR 0054).
//!
//! A program's connection ends here, in this process, and a connection of our own
//! carries its data through the circuit to the exit. The program gets its answers
//! at once, and the long way is crossed by an end that knows it, whatever the
//! operating system's TCP is like. The SOCKS5 proxy uses the same connections.
//!
//! With several circuits every connection gets one when it opens and stays there
//! to its last packet: the exit knows a connection only together with its circuit.

use crate::tcp_endpoint::{carry, is_syn, End, Start};
use crate::tcp_sender::Path;
use rand::Rng;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Packets waiting for one connection.
const QUEUE: usize = 1024;
/// Data between a program's connection and ours.
const PIPE: usize = 256 * 1024;
/// Most connections at one time.
const MOST: usize = 8192;
/// A port is not used again for this long after its connection has ended: late
/// packets of the old connection would end the new one.
const PORT_RESTS: Duration = Duration::from_secs(60);
/// Most ports that rest; with those in use this leaves enough to choose from.
const MOST_RESTING: usize = 32 * 1024;

type Packets = mpsc::Sender<Vec<u8>>;

#[derive(Default)]
struct Connections {
    /// By the program's address and the destination.
    programs: HashMap<(SocketAddr, SocketAddr), Packets>,
    /// By our port on the way to the exit; the number is the circuit.
    tunnel: HashMap<u16, (usize, Packets)>,
    circuits: Vec<Way>,
    /// Ports of ended connections, the oldest first.
    resting: VecDeque<(Instant, u16)>,
    rests: HashSet<u16>,
}

impl Connections {
    /// A port for a new connection. It is random and not the next one, because
    /// numbers in a row would show two exits that they serve the same client.
    fn free_port(&mut self) -> u16 {
        while let Some((since, port)) = self.resting.front() {
            if since.elapsed() < PORT_RESTS && self.resting.len() <= MOST_RESTING {
                break;
            }
            self.rests.remove(port);
            self.resting.pop_front();
        }
        loop {
            let port = rand::thread_rng().gen_range(1024..=u16::MAX);
            if !self.tunnel.contains_key(&port) && !self.rests.contains(&port) {
                return port;
            }
        }
    }

    fn ended(&mut self, port: u16) {
        if self.tunnel.remove(&port).is_some() && self.rests.insert(port) {
            self.resting.push_back((Instant::now(), port));
        }
    }
}

/// One circuit, as its connections see it.
struct Way {
    to_exit: Packets,
    /// What is known about the way to its exit.
    path: Arc<Path>,
    /// Cancelled when the circuit is gone, and its connections with it.
    gone: CancellationToken,
}

impl Way {
    fn new(to_exit: Packets) -> Self {
        Self {
            to_exit,
            path: Arc::default(),
            gone: CancellationToken::new(),
        }
    }
}

pub struct TunnelTcp {
    connections: Mutex<Connections>,
    to_programs: Packets,
    /// Answer programs before the exit has.
    instant: bool,
}

/// Our half of a connection that is being opened.
pub struct Opening {
    port: u16,
    arriving: mpsc::Receiver<Vec<u8>>,
    to: SocketAddr,
    to_exit: Packets,
    path: Arc<Path>,
    /// Cancelled when the connection breaks off.
    pub broken: CancellationToken,
}

impl TunnelTcp {
    /// `circuits` take packets to the exit, one sender for each circuit.
    pub fn new(circuits: Vec<Packets>, to_programs: Packets, instant: bool) -> Arc<Self> {
        Arc::new(Self {
            connections: Mutex::new(Connections {
                circuits: circuits.into_iter().map(Way::new).collect(),
                ..Default::default()
            }),
            to_programs,
            instant,
        })
    }

    /// A new circuit has taken the place of number `circuit`. Its exit does not
    /// know the connections of the old one, so they end now and not after minutes
    /// of silence.
    pub fn circuit_replaced(&self, circuit: usize) {
        if let Some(way) = self.connections().circuits.get_mut(circuit) {
            way.gone.cancel();
            *way = Way::new(way.to_exit.clone());
        }
    }

    fn connections(&self) -> MutexGuard<'_, Connections> {
        self.connections.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A TCP packet from a program, out of the TUN device.
    pub fn packet_from_program(self: &Arc<Self>, packet: Vec<u8>) {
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
        let broken = opening.broken.clone();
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
        tokio::join!(program, self.carry(opening, far, Some(answered)));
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
        // The quickest circuit, unless it is busier than others.
        let mut open = vec![0; connections.circuits.len()];
        for (circuit, _) in connections.tunnel.values() {
            open[*circuit] += 1;
        }
        let (circuit, way) = connections
            .circuits
            .iter()
            .enumerate()
            .min_by_key(|(i, way)| (way.path.cost(open[*i]), open[*i]))?;
        let (to_exit, path) = (way.to_exit.clone(), way.path.clone());
        let broken = way.gone.child_token();
        let port = connections.free_port();
        connections.tunnel.insert(port, (circuit, tx));
        Some(Opening {
            port,
            arriving,
            to,
            to_exit,
            path,
            broken,
        })
    }

    /// Carry `stream` through the tunnel until it ends. `answered` is told when
    /// the exit has connected, which an instant connection does not wait for.
    pub async fn carry<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        opening: Opening,
        stream: S,
        answered: Option<oneshot::Sender<()>>,
    ) {
        let Opening { port, to, .. } = opening;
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
            path: Some(opening.path),
            broken: opening.broken,
            answered,
        };
        carry(end, opening.arriving, opening.to_exit, stream).await;
        self.connections().ended(port);
    }

    /// Whether [`Self::carry`] reports success before the exit has connected.
    pub fn is_instant(&self, to: SocketAddr) -> bool {
        self.answers_at_once(to)
    }

    /// A TCP packet from the exit, out of number `circuit`.
    pub fn packet_from_exit(&self, circuit: usize, packet: Vec<u8>) {
        let port = addresses(&packet).map(|(_, to)| to.port());
        let connections = self.connections();
        match port.and_then(|p| connections.tunnel.get(&p)) {
            // Only the exit that has the connection may speak in it.
            Some((its, open)) if *its == circuit => {
                let _ = open.try_send(packet);
            }
            _ => {
                // Tell the exit, or it would repeat this for minutes.
                let way = connections.circuits.get(circuit);
                if let Some((way, reset)) = way.zip(stray(&packet)) {
                    let _ = way.to_exit.try_send(reset);
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_pkt::build_tcp_segment;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const SITE: &str = "192.0.2.1:443";

    type Out = mpsc::Receiver<Vec<u8>>;

    fn tunnel(circuits: usize) -> (Arc<TunnelTcp>, Vec<Out>, Out) {
        let (to_exit, out) = (0..circuits).map(|_| mpsc::channel(256)).unzip();
        let (to_programs, programs) = mpsc::channel(256);
        (TunnelTcp::new(to_exit, to_programs, true), out, programs)
    }

    /// The circuits' numbers of the next `n` connections, which stay open.
    fn next(tunnel: &TunnelTcp, n: usize) -> (Vec<usize>, Vec<Opening>) {
        let open: Vec<_> = (0..n)
            .map(|_| tunnel.open(SITE.parse().unwrap()).unwrap())
            .collect();
        let connections = tunnel.connections();
        let circuits = open.iter().map(|o| connections.tunnel[&o.port].0);
        (circuits.collect(), open)
    }

    #[tokio::test]
    async fn the_quicker_circuit_comes_first_until_it_is_busy() {
        let (tunnel, _out, _) = tunnel(3);
        let ways: Vec<_> = {
            let connections = tunnel.connections();
            connections
                .circuits
                .iter()
                .map(|w| w.path.clone())
                .collect()
        };
        for (way, ms) in ways.iter().zip([700, 500, 900]) {
            way.measured(Duration::from_millis(ms), Instant::now());
        }
        let (circuits, open) = next(&tunnel, 4);
        assert_eq!(circuits, [1, 0, 2, 1]);
        drop(open);
    }

    #[tokio::test]
    async fn a_circuit_without_a_measurement_is_tried() {
        let (tunnel, _out, _) = tunnel(2);
        let way = tunnel.connections().circuits[0].path.clone();
        way.measured(Duration::from_millis(1), Instant::now());
        assert_eq!(next(&tunnel, 1).0, [1]);
        // Before anything is known they take turns.
        let (tunnel, _out, _) = self::tunnel(3);
        assert_eq!(next(&tunnel, 4).0, [0, 1, 2, 0]);
    }

    /// The exit has to see the end of a connection too, also when the program
    /// stopped sending long before.
    #[tokio::test]
    async fn a_connection_stays_on_its_circuit_to_the_last_packet() {
        let (tunnel, mut out, _) = tunnel(3);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let (mut program, ours) = tokio::io::duplex(1 << 16);
        let opening = tunnel.open(to).unwrap();
        let its = tunnel.connections().tunnel[&opening.port].0;
        // The exit: gets what comes out of that circuit and nothing else.
        let (to_client, mut back) = mpsc::channel(256);
        let (to_exit, arriving) = mpsc::channel(256);
        let mut circuit = out.remove(its);
        tokio::spawn(async move {
            while let Some(packet) = circuit.recv().await {
                let _ = to_exit.send(packet).await;
            }
        });
        let destination = TcpStream::connect(to).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let end = End {
            local: to,
            start: Start::Answer,
            path: Some(Arc::default()),
            broken: CancellationToken::new(),
            answered: None,
        };
        let exit = tokio::spawn(carry(end, arriving, to_client, destination));
        let this = tunnel.clone();
        tokio::spawn(async move {
            while let Some(packet) = back.recv().await {
                this.packet_from_exit(its, packet);
            }
        });
        let this = tunnel.clone();
        let client = tokio::spawn(async move { this.carry(opening, ours, None).await });

        program.write_all(b"question").await.unwrap();
        program.shutdown().await.unwrap();
        let mut question = String::new();
        server.read_to_string(&mut question).await.unwrap();
        assert_eq!(question, "question");
        server.write_all(&[7; 500_000]).await.unwrap();
        drop(server);
        let mut answer = Vec::new();
        program.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer.len(), 500_000);
        client.await.unwrap();
        tokio::time::timeout(Duration::from_millis(500), exit)
            .await
            .expect("the exit did not see the end")
            .unwrap();
        assert!(out.iter_mut().all(|other| other.try_recv().is_err()));
    }

    #[tokio::test]
    async fn an_exit_cannot_speak_in_anothers_connection() {
        let (tunnel, mut out, _) = tunnel(2);
        let mut opening = tunnel.open(SITE.parse().unwrap()).unwrap();
        let its = tunnel.connections().tunnel[&opening.port].0;
        let packet = build_tcp_segment(
            "192.0.2.1".parse().unwrap(),
            443,
            "10.7.0.2".parse().unwrap(),
            opening.port,
            1,
            1,
            0x18,
            b"forged",
        )
        .unwrap();
        tunnel.packet_from_exit(1 - its, packet.clone());
        assert!(opening.arriving.try_recv().is_err());
        // The other exit is told that there is no such connection.
        let answer = out[1 - its].try_recv().unwrap();
        assert_ne!(answer[33] & 0x04, 0);
        tunnel.packet_from_exit(its, packet);
        assert!(opening.arriving.try_recv().is_ok());
    }

    /// Late packets of a connection must not meet the next one.
    #[test]
    fn a_port_rests_after_use() {
        let mut connections = Connections::default();
        let (tx, _rx) = mpsc::channel(1);
        let mut used = HashSet::new();
        for _ in 0..20_000 {
            let port = connections.free_port();
            assert!(used.insert(port), "{port} again");
            connections.tunnel.insert(port, (0, tx.clone()));
            connections.ended(port);
        }
        assert!(used.iter().all(|port| *port >= 1024));
        // Nor does it run out of them.
        for _ in 0..100_000 {
            let port = connections.free_port();
            connections.tunnel.insert(port, (0, tx.clone()));
            connections.ended(port);
        }
        assert_eq!(connections.resting.len(), connections.rests.len());
        assert!(connections.resting.len() <= MOST_RESTING + 1);
    }

    #[tokio::test]
    async fn connections_end_with_their_circuit() {
        let (tunnel, _out, _) = tunnel(2);
        let (circuits, open) = next(&tunnel, 2);
        tunnel.circuit_replaced(circuits[0]);
        assert!(open[0].broken.is_cancelled());
        assert!(!open[1].broken.is_cancelled());
        let (_, later) = next(&tunnel, 1);
        assert!(!later[0].broken.is_cancelled());
    }
}
