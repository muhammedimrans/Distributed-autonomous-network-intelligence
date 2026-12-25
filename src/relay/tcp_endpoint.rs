//! The exit's half of a client's TCP connection (ADR 0053).
//!
//! The exit ends the client's TCP connection and opens its own to the
//! destination, so the destination never sees the client's TCP fingerprint.
//! Cells arrive reordered by the mixes and some are lost; ordering, repeats,
//! windows and congestion are smoltcp's work, one small stack per connection.

use crate::in_order::HOLD;
use crate::tcp_sender::{data_range, Sender};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::collections::{BTreeMap, VecDeque};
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
const SEND_BUFFER: usize = 1024 * 1024;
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
    fn new(local: SocketAddr, receive_buffer: usize) -> Self {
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
            tcp::SocketBuffer::new(vec![0; receive_buffer]),
            tcp::SocketBuffer::new(vec![0; SEND_BUFFER]),
        );
        socket.set_nagle_enabled(false);
        // `Sender` decides how much is under way.
        socket.set_congestion_control(tcp::CongestionControl::None);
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

/// The client's data in the order it was sent. The mixes change that order, and
/// a stack that sees a gap reports a loss at once, which halves the client's
/// speed. So a packet after a gap waits a moment for what is missing.
struct Arrivals {
    /// Position in the stream that comes next, counted from the client's SYN.
    next: Option<(u64, u32)>,
    waiting: BTreeMap<u64, (Instant, Vec<u8>)>,
}

impl Arrivals {
    /// Most packets that may wait; the socket has no room for more anyway.
    const MOST: usize = RECEIVE_BUFFER / 1024;

    fn new() -> Self {
        Self {
            next: None,
            waiting: BTreeMap::new(),
        }
    }

    /// Take a packet from the client and put what is due into `out`.
    fn push(&mut self, packet: Vec<u8>, now: Instant, out: &mut VecDeque<Vec<u8>>) {
        // A FIN takes its place in the stream like data.
        let place = data_range(&packet).or_else(|| Some((fin_at(&packet)?, 0)));
        let Some((sequence, length)) = place else {
            if let (None, Some(syn)) = (self.next, sequence_number(&packet)) {
                self.next = Some((1 << 32, syn.wrapping_add(1)));
            }
            out.push_back(packet);
            return;
        };
        let Some((position, expected)) = self.next else {
            out.push_back(packet);
            return;
        };
        let ahead = i64::from(sequence.wrapping_sub(expected) as i32);
        if ahead <= 0 {
            self.pass(position.saturating_add_signed(ahead), length, packet, out);
        } else if self.waiting.len() < Self::MOST {
            let at = position.saturating_add_signed(ahead);
            self.waiting.entry(at).or_insert((now, packet));
        }
        self.due(now, out);
    }

    fn pass(&mut self, at: u64, length: u32, packet: Vec<u8>, out: &mut VecDeque<Vec<u8>>) {
        let end = at + u64::from(length);
        if let Some((position, expected)) = &mut self.next {
            if end > *position {
                *expected = expected.wrapping_add((end - *position) as u32);
                *position = end;
            }
        }
        out.push_back(packet);
    }

    /// Hand on everything that follows without a gap or has waited long enough.
    fn due(&mut self, now: Instant, out: &mut VecDeque<Vec<u8>>) {
        while let (Some((position, _)), Some(first)) = (self.next, self.waiting.first_entry()) {
            let at = *first.key();
            if at > position && first.get().0 + HOLD > now {
                break;
            }
            let (_, packet) = first.remove();
            let length = data_range(&packet).map_or(0, |(_, length)| length);
            self.pass(at, length, packet, out);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.waiting
            .first_key_value()
            .map(|(_, (at, _))| *at + HOLD)
    }
}

/// The sequence number of a packet that ends the stream.
fn fin_at(packet: &[u8]) -> Option<u32> {
    const FIN: u8 = 0x01;
    let flags = *packet.get(crate::ip_pkt::l4_offset(packet)? + 13)?;
    (flags & FIN != 0).then(|| sequence_number(packet))?
}

fn sequence_number(packet: &[u8]) -> Option<u32> {
    let at = crate::ip_pkt::l4_offset(packet)? + 4;
    Some(u32::from_be_bytes(packet.get(at..at + 4)?.try_into().ok()?))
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
    let mut end = Endpoint::new(local, RECEIVE_BUFFER);
    if end.tcp().listen(local).is_err() {
        return;
    }
    let _ = destination.set_nodelay(true);
    let (reader, writer) = destination.into_split();
    let mut writer = Some(writer);
    let mut destination_finished = false;
    let mut sender = Sender::new(SEND_BUFFER);
    let mut arrivals = Arrivals::new();
    loop {
        arrivals.due(Instant::now(), &mut end.link.incoming);
        end.poll();
        sender.acknowledged(end.tcp().send_queue());
        let over = !end.tcp().is_open();
        loop {
            let now = Instant::now();
            let may_leave = over || sender.next_departure() <= now;
            if may_leave {
                if let Some(packet) = sender.repair(now) {
                    if to_client.send(packet).await.is_err() {
                        return;
                    }
                    continue;
                }
            }
            match end.link.outgoing.front() {
                Some(packet) if may_leave || data_range(packet).is_none() => {}
                _ => break,
            }
            let packet = end.link.outgoing.pop_front().unwrap_or_default();
            if sender.sending(&packet, now) && to_client.send(packet).await.is_err() {
                return;
            }
        }
        if over {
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
        let room = sender.room();
        let can_read = established && !destination_finished && socket.can_send() && room > 0;
        // With packets waiting for their turn, that turn is the next event.
        let mut wait = if end.link.outgoing.is_empty() && !sender.has_repairs() {
            end.next_event()
        } else {
            sender
                .next_departure()
                .saturating_duration_since(Instant::now())
        };
        if let Some(at) = arrivals.deadline() {
            wait = wait.min(at.saturating_duration_since(Instant::now()));
        }

        tokio::select! {
            packet = from_client.recv() => {
                let Some(packet) = packet else { return };
                sender.heard(&packet);
                let now = Instant::now();
                arrivals.push(packet, now, &mut end.link.incoming);
                while let Ok(more) = from_client.try_recv() {
                    sender.heard(&more);
                    arrivals.push(more, now, &mut end.link.incoming);
                    if end.link.incoming.len() >= BURST {
                        break;
                    }
                }
            }
            r = reader.readable(), if can_read => {
                let moved = r.and_then(|()| {
                    end.tcp()
                        .send(|free| {
                            let most = free.len().min(room);
                            match reader.try_read(&mut free[..most]) {
                            Ok(n) => (n, Ok(n)),
                            Err(e) => (0, Err(e)),
                        }})
                        .unwrap_or(Ok(0))
                });
                match moved {
                    Ok(0) => {
                        destination_finished = true;
                        end.tcp().close();
                    }
                    Ok(n) => sender.given(n),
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
        let mut end = Endpoint::new("10.7.0.2:40000".parse().unwrap(), 4 << 20);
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

    /// A path through two mixes, each adding an exponential delay of 20 ms on
    /// average, with or without the client's reordering.
    #[derive(Clone, Copy)]
    struct Mixed {
        base: u64,
        ordered: bool,
        /// Packets per second the narrowest relay passes on, and how many it
        /// queues before it drops the rest.
        rate: Option<(f64, f64)>,
    }

    fn mixed_link(m: Mixed, seed: u64) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (tx, mut rx_in) = mpsc::channel::<Vec<u8>>(256);
        let (numbered, mut arriving) = mpsc::unbounded_channel::<(u64, Vec<u8>)>();
        let (tx_out, rx) = mpsc::channel(65536);
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        tokio::spawn(async move {
            let mut n = 0;
            let mut free_at = Instant::now();
            while let Some(packet) = rx_in.recv().await {
                let mut queued = Duration::ZERO;
                if let Some((rate, holds)) = m.rate {
                    let now = Instant::now();
                    queued = free_at.saturating_duration_since(now);
                    if queued.as_secs_f64() * rate > holds {
                        n += 1;
                        continue;
                    }
                    free_at = free_at.max(now) + Duration::from_secs_f64(1.0 / rate);
                }
                let exp: f64 = (0..2)
                    .map(|_| -20.0 * rng.gen_range(1e-9f64..1.0).ln())
                    .sum();
                let delay = queued + Duration::from_micros(m.base * 500 + (exp * 1000.0) as u64);
                let out = numbered.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = out.send((n, packet));
                });
                n += 1;
            }
        });
        tokio::spawn(async move {
            let mut queue = crate::in_order::InOrder::default();
            loop {
                let due = queue.deadline();
                let ready = tokio::select! {
                    a = arriving.recv() => match a {
                        Some((n, p)) if m.ordered => queue.push(n, p, Instant::now()),
                        Some((_, p)) => vec![p],
                        None => return,
                    },
                    _ = tokio::time::sleep_until(due.unwrap_or_else(Instant::now).into()), if due.is_some() =>
                        queue.due(Instant::now()),
                };
                for p in ready {
                    let _ = tx_out.send(p).await;
                }
            }
        });
        (tx, rx)
    }

    async fn transfer_over(up: usize, down: usize, m: Mixed) -> Duration {
        let forward = mixed_link(
            Mixed {
                ordered: false,
                ..m
            },
            3,
        );
        transfer_on(up, down, forward, mixed_link(m, 4)).await
    }

    async fn transfer(up: usize, down: usize, loss: f64, delay: std::ops::Range<u64>) -> Duration {
        let forward = rough_link(loss, delay.clone(), 3);
        transfer_on(up, down, forward, rough_link(loss, delay, 4)).await
    }

    type Path = (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>);

    async fn transfer_on(up: usize, down: usize, forward: Path, backward: Path) -> Duration {
        let ((to_exit, exit_in), (to_client, client_in)) = (forward, backward);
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

    /// Not a check but a measurement: `cargo test --release speed -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "measurement"]
    async fn speed_over_a_mixed_link() {
        for (ordered, rate, bytes) in [
            (false, None, 1_000_000),
            (true, None, 5_000_000),
            (true, Some((250.0, 150.0)), 5_000_000),
            // A fast relay whose socket holds ninety packets.
            (true, Some((20_000.0, 90.0)), 5_000_000),
            (true, Some((1_000.0, 90.0)), 5_000_000),
            (true, None, 100_000),
        ] {
            let path = Mixed {
                base: 330,
                ordered,
                rate,
            };
            let took = transfer_over(100, bytes, path).await.as_secs_f64();
            println!(
                "ordered={ordered} limit={rate:?} (packets/s, queue): {bytes} bytes in {took:.1} s, {:.0} KB/s",
                bytes as f64 / took / 1000.0
            );
        }
    }

    #[test]
    fn data_after_a_gap_waits_a_moment() {
        let (from, to) = ("10.7.0.2".parse().unwrap(), "192.0.2.1".parse().unwrap());
        let isn = u32::MAX - 1500;
        let packet = |at: u32, flags: u8, data: &[u8]| {
            crate::ip_pkt::build_tcp_segment(from, 5, to, 443, isn.wrapping_add(at), 0, flags, data)
                .unwrap()
        };
        let part = |n: u32| packet(1 + n * 1000, 0x18, &[n as u8; 1000]);
        let (mut a, mut out, t) = (Arrivals::new(), VecDeque::new(), Instant::now());
        a.push(packet(0, 0x02, &[]), t, &mut out);
        for n in [0, 2, 3, 1, 1] {
            a.push(part(n), t, &mut out);
        }
        assert_eq!(out.len(), 6, "the SYN, 0 to 3 in order, and the repeat");
        assert_eq!(
            out.make_contiguous()[1..5],
            [part(0), part(1), part(2), part(3)]
        );
        out.clear();
        a.push(part(5), t, &mut out);
        a.push(packet(4001, 0x10, &[]), t, &mut out);
        assert_eq!(out.len(), 1, "an acknowledgement does not wait");
        assert_eq!(a.deadline(), Some(t + HOLD));
        a.due(t + HOLD, &mut out);
        assert_eq!(out.pop_back(), Some(part(5)));
        a.push(part(4), t + HOLD, &mut out);
        assert_eq!(out.pop_back(), Some(part(4)), "late, but delivered");
        out.clear();
        let fin = packet(7001, 0x11, &[]);
        a.push(fin.clone(), t, &mut out);
        assert!(out.is_empty(), "the end waits for part 6");
        a.push(part(6), t, &mut out);
        assert_eq!(out, [part(6), fin]);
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
