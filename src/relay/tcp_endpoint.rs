//! The exit's half of a client's TCP connection (ADR 0053).
//!
//! The exit ends the client's TCP connection and opens its own to the
//! destination, so the destination never sees the client's TCP fingerprint.
//! Cells arrive reordered by the mixes and some are lost; ordering, repeats,
//! windows and congestion are smoltcp's work, one small stack per connection.

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Largest IP packet either way: what fits one cell.
const MTU: usize = crate::onion_bwd::MAX_BWD_IP_LEN;
/// From the client. The kernel commits the pages only as they are used.
const RECEIVE_BUFFER: usize = 256 * 1024;
/// Toward the client: a round trip through four relays is most of a second,
/// and this is all that can be under way in that time.
const SEND_BUFFER: usize = 512 * 1024;
/// Packets handed over before looking at the inputs again.
const BURST: usize = 32;
const KEEP_ALIVE: SmolDuration = SmolDuration::from_secs(60);
const PEER_GONE: SmolDuration = SmolDuration::from_secs(150);

/// The packets waiting to go into and out of the stack.
#[derive(Default)]
struct Link {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}

struct Arrived(Vec<u8>);
struct Departing<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Arrived {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Departing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Arrived;
    type TxToken<'a> = Departing<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Arrived, Departing<'_>)> {
        let packet = self.incoming.pop_front()?;
        Some((Arrived(packet), Departing(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Departing<'_>> {
        (self.outgoing.len() < BURST).then_some(Departing(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

/// One TCP socket with a stack of its own.
struct Endpoint {
    link: Link,
    interface: Interface,
    sockets: SocketSet<'static>,
    socket: SocketHandle,
    started: Instant,
}

impl Endpoint {
    fn new(local: SocketAddr) -> Self {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let started = Instant::now();
        let mut link = Link::default();
        let mut interface = Interface::new(config, &mut link, SmolInstant::ZERO);
        // One address, and everybody else is directly reachable.
        interface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(local.ip().into(), 0));
        });
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; RECEIVE_BUFFER]),
            tcp::SocketBuffer::new(vec![0; SEND_BUFFER]),
        );
        socket.set_nagle_enabled(false);
        socket.set_congestion_control(tcp::CongestionControl::Cubic);
        socket.set_keep_alive(Some(KEEP_ALIVE));
        socket.set_timeout(Some(PEER_GONE));
        let mut sockets = SocketSet::new(Vec::new());
        let socket = sockets.add(socket);
        Self {
            link,
            interface,
            sockets,
            socket,
            started,
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.started.elapsed().as_micros() as i64)
    }

    fn tcp(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(self.socket)
    }

    fn poll(&mut self) {
        let now = self.now();
        self.interface.poll(now, &mut self.link, &mut self.sockets);
    }

    fn next_event(&mut self) -> Duration {
        let now = self.now();
        self.interface
            .poll_delay(now, &self.sockets)
            .map_or(Duration::from_secs(60), |d| {
                Duration::from_micros(d.total_micros())
            })
    }
}

/// Carry one connection between the client, whose IP packets arrive on
/// `from_client` starting with the SYN, and `destination`. `local` is the
/// address the client asked for. Returns when both sides are finished, or
/// either has failed.
pub async fn serve(
    local: SocketAddr,
    mut from_client: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<Vec<u8>>,
    destination: TcpStream,
) {
    let mut end = Endpoint::new(local);
    if end.tcp().listen(local).is_err() {
        return;
    }
    let _ = destination.set_nodelay(true);
    let (reader, writer) = destination.into_split();
    let mut writer = Some(writer);
    let mut destination_finished = false;
    loop {
        end.poll();
        while let Some(packet) = end.link.outgoing.pop_front() {
            if to_client.send(packet).await.is_err() {
                return;
            }
        }
        if !end.tcp().is_open() {
            return;
        }
        let socket = end.tcp();
        let established = socket.may_send() || socket.may_recv();
        // The client closed its sending side and everything was passed on.
        if writer.is_some()
            && !socket.may_recv()
            && !socket.can_recv()
            && !matches!(socket.state(), tcp::State::Listen | tcp::State::SynReceived)
        {
            // Dropping the write half closes that direction only.
            writer = None;
        }
        let can_write = socket.can_recv();
        let can_read = established && !destination_finished && socket.can_send();
        let wait = end.next_event();

        tokio::select! {
            packet = from_client.recv() => {
                let Some(packet) = packet else { return };
                end.link.incoming.push_back(packet);
                while let Ok(more) = from_client.try_recv() {
                    end.link.incoming.push_back(more);
                    if end.link.incoming.len() >= BURST {
                        break;
                    }
                }
            }
            r = reader.readable(), if can_read => {
                let moved = r.and_then(|()| {
                    end.tcp()
                        .send(|room| match reader.try_read(room) {
                            Ok(n) => (n, Ok(n)),
                            Err(e) => (0, Err(e)),
                        })
                        .unwrap_or(Ok(0))
                });
                match moved {
                    Ok(0) => {
                        destination_finished = true;
                        end.tcp().close();
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    // Reset by the destination: tell the client the same.
                    Err(_) => end.tcp().abort(),
                }
            }
            r = writable(&writer), if can_write => {
                let moved = r.and_then(|()| {
                    let Some(w) = &writer else { return Ok(0) };
                    end.tcp()
                        .recv(|bytes| match w.try_write(bytes) {
                            Ok(n) => (n, Ok(n)),
                            Err(e) => (0, Err(e)),
                        })
                        .unwrap_or(Ok(0))
                });
                match moved {
                    Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => end.tcp().abort(),
                    _ => {}
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

async fn writable(writer: &Option<tokio::net::tcp::OwnedWriteHalf>) -> std::io::Result<()> {
    match writer {
        Some(w) => w.writable().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, RngCore, SeedableRng};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Carries packets with a random delay each, so that they change places,
    /// and loses `loss` of them.
    fn rough_link(
        loss: f64,
        delay_ms: std::ops::Range<u64>,
        seed: u64,
    ) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (tx, mut rx_in) = mpsc::channel::<Vec<u8>>(256);
        let (tx_out, rx) = mpsc::channel(4096);
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        tokio::spawn(async move {
            while let Some(packet) = rx_in.recv().await {
                if rng.gen_bool(loss) {
                    continue;
                }
                let delay = Duration::from_millis(rng.gen_range(delay_ms.clone()));
                let out = tx_out.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = out.send(packet).await;
                });
            }
        });
        (tx, rx)
    }

    /// A client whose TCP is the same stack, sending `upload` and returning
    /// everything it received until the exit's FIN.
    async fn client(
        to: SocketAddr,
        upload: Vec<u8>,
        out: mpsc::Sender<Vec<u8>>,
        mut input: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Vec<u8>, tcp::State> {
        let mut end = Endpoint::new("10.7.0.2:40000".parse().unwrap());
        let Endpoint {
            interface,
            sockets,
            socket,
            ..
        } = &mut end;
        sockets
            .get_mut::<tcp::Socket>(*socket)
            .connect(interface.context(), to, 40000)
            .unwrap();
        let (mut sent, mut received) = (0, Vec::new());
        loop {
            end.poll();
            while let Some(p) = end.link.outgoing.pop_front() {
                let _ = out.send(p).await;
            }
            let s = end.tcp();
            if s.can_send() && sent < upload.len() {
                sent += s.send_slice(&upload[sent..]).unwrap();
                if sent == upload.len() {
                    s.close();
                }
                continue;
            }
            if s.can_recv() {
                s.recv(|b| (b.len(), received.extend_from_slice(b)))
                    .unwrap();
                continue;
            }
            match s.state() {
                tcp::State::TimeWait => return Ok(received),
                tcp::State::Closed => return Err(tcp::State::Closed),
                _ => {}
            }
            let wait = end.next_event();
            tokio::select! {
                p = input.recv() => match p {
                    Some(p) => end.link.incoming.push_back(p),
                    None => return Err(end.tcp().state()),
                },
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut v = vec![0; len];
        rand::rngs::StdRng::seed_from_u64(seed).fill_bytes(&mut v);
        v
    }

    async fn transfer(up: usize, down: usize, loss: f64, delay: std::ops::Range<u64>) -> Duration {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let (upload, download) = (noise(up, 1), noise(down, 2));
        let answer = download.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            // Reads to the client's FIN, then answers: half-close must work.
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(&answer).await.unwrap();
            got
        });
        let (to_exit, exit_in) = rough_link(loss, delay.clone(), 3);
        let (to_client, client_in) = rough_link(loss, delay, 4);
        let destination = TcpStream::connect(to).await.unwrap();
        let exit = tokio::spawn(serve(to, exit_in, to_client, destination));
        let started = Instant::now();
        let received = client(to, upload.clone(), to_exit, client_in)
            .await
            .unwrap();
        let took = started.elapsed();
        assert!(received == download, "download differs");
        assert!(server.await.unwrap() == upload, "upload differs");
        exit.abort();
        took
    }

    #[tokio::test]
    async fn streams_survive_reordering_and_loss() {
        // Two mixes with a mean of 20 ms each reorder almost everything.
        transfer(200_000, 600_000, 0.01, 20..80).await;
    }

    #[tokio::test]
    async fn an_ordered_link_carries_megabytes() {
        transfer(1_000_000, 3_000_000, 0.0, 1..2).await;
    }

    #[tokio::test]
    async fn a_reset_by_the_destination_reaches_the_client() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let destination = TcpStream::connect(to).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        // Closing with a zero linger sends RST instead of FIN.
        socket2::SockRef::from(&server)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(server);
        let (to_exit, exit_in) = rough_link(0.0, 0..1, 5);
        let (to_client, client_in) = rough_link(0.0, 0..1, 6);
        let exit = tokio::spawn(serve(to, exit_in, to_client, destination));
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client(to, vec![1; 10], to_exit, client_in),
        )
        .await
        .unwrap();
        assert_eq!(result, Err(tcp::State::Closed));
        exit.await.unwrap();
    }
}
