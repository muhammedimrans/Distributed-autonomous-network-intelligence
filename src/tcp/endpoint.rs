//! One end of a TCP connection in this process, on smoltcp (ADRs 0053, 0054).
//!
//! The client ends the connections of its programs here and opens new ones
//! through the circuit; the exit ends those and opens its own to the
//! destination. So a destination never sees the client's TCP fingerprint, and the
//! long way between client and exit is crossed by two ends that know it.
//! smoltcp does ordering, repeats and flow control, one small stack per
//! connection; [`Sender`] decides what is under way.
//!
//! # Instant connections
//!
//! The client does not wait for the exit's answer to its SYN. It chooses the
//! exit's first sequence number itself, puts it into the acknowledgement field
//! of the SYN, which TCP leaves unused there, and starts to send. The exit moves
//! its own numbers to match. That saves one round trip per connection.

use crate::ip_pkt::rewrite_tcp;
use crate::tcp_sender::{before, data_range, Path, Sender};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// Largest IP packet either way: what fits one cell.
const MTU: usize = crate::onion_bwd::MAX_BWD_IP_LEN;
/// Each way: a round trip through four relays is most of a second, and this is
/// all that can be under way in that time. The kernel commits the pages only as
/// they are used, and a connection uses them only as its window grows.
const BUFFER: usize = 2 << 20;
/// The scale of the window field that belongs to [`BUFFER`]. Both ends must
/// know it, because an instant connection does not wait to be told.
const WINDOW_SHIFT: u8 = 6;
/// How long a packet waits for the ones before it. The delay of two mixes with
/// a mean of 20 ms each exceeds this once in 20,000 cells; at half the time it
/// would be once in 60, and each of those looks like a loss to TCP.
const HOLD: Duration = Duration::from_millis(250);
/// Longer than smoltcp holds back an acknowledgement (10 ms).
const LAST_WORD: Duration = Duration::from_millis(15);
/// Packets handed over before looking at the inputs again.
const BURST: usize = 32;
const KEEP_ALIVE: SmolDuration = SmolDuration::from_secs(60);
const PEER_GONE: SmolDuration = SmolDuration::from_secs(150);
/// The SYN of an instant connection is sent again when nothing has come back for
/// this long. Shorter than smoltcp's first repeat of the data behind it.
const SYN_AGAIN: Duration = Duration::from_millis(900);
const SYN_TRIES: u32 = 6;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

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
        // Packets arrive in authenticated cells or from this machine.
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.ipv4 = Checksum::Tx;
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
            tcp::SocketBuffer::new(vec![0; BUFFER]),
            tcp::SocketBuffer::new(vec![0; BUFFER]),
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

    fn socket(&mut self) -> &mut tcp::Socket<'static> {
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

    fn open(&mut self, local: SocketAddr, to: SocketAddr) -> bool {
        let socket = self.sockets.get_mut::<tcp::Socket>(self.socket);
        socket.connect(self.interface.context(), to, local).is_ok()
    }

    /// Take the SYN this end has just produced, choose the other side's first
    /// sequence number, and answer in its place. Returns the SYN to send.
    fn answer_own_syn(&mut self, local: SocketAddr, to: SocketAddr) -> Option<Vec<u8>> {
        let mut syn = self.link.outgoing.pop_front()?;
        let first = sequence_number(&syn)?;
        // Zero would mean that nothing was chosen.
        let chosen = rand::random::<u32>() | 1;
        rewrite_tcp(&mut syn, |tcp| {
            tcp[8..12].copy_from_slice(&chosen.to_be_bytes())
        });
        let mss = (MTU - if to.is_ipv4() { 40 } else { 60 }) as u16;
        let [mss_high, mss_low] = mss.to_be_bytes();
        // Maximum segment size, selective acknowledgements, window scale.
        #[rustfmt::skip]
        let options = [2, 4, mss_high, mss_low, 4, 2, 3, 3, WINDOW_SHIFT, 0, 0, 0];
        let mut answer = crate::ip_pkt::build_tcp_segment(
            to.ip(),
            to.port(),
            local.ip(),
            local.port(),
            chosen,
            first.wrapping_add(1),
            SYN | ACK,
            &options,
        )?;
        // The options were passed as data; make them part of the header.
        let header = (20 + options.len()) / 4;
        rewrite_tcp(&mut answer, |tcp| tcp[12] = (header as u8) << 4);
        self.link.incoming.push_back(answer);
        Some(syn)
    }
}

/// The other side's data in the order it was sent. The mixes change that order,
/// and a stack that sees a gap reports a loss at once, which slows the sender
/// down. So a packet after a gap waits a moment for what is missing.
struct Arrivals {
    /// Position in the stream that comes next, counted from the SYN.
    next: Option<(u64, u32)>,
    waiting: BTreeMap<u64, (Instant, Vec<u8>)>,
}

impl Arrivals {
    /// Most packets that may wait; the socket has no room for more anyway.
    const MOST: usize = BUFFER / 1024;

    fn new() -> Self {
        Self {
            next: None,
            waiting: BTreeMap::new(),
        }
    }

    /// Take a packet and put what is due into `out`.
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

/// What has arrived beyond a gap, for the other side's [`Sender`]. smoltcp
/// reports one range per acknowledgement; with several gaps that would make
/// everything behind the first look lost.
#[derive(Default)]
struct Received {
    /// First sequence number and end, the one that changed last in front.
    ranges: Vec<(u32, u32)>,
}

impl Received {
    /// Most ranges that fit an acknowledgement, and most that are kept.
    const REPORTED: usize = 4;
    const KEPT: usize = 256;

    fn add(&mut self, packet: &[u8]) {
        let Some((from, length)) = data_range(packet) else {
            return;
        };
        let mut new = (from, from.wrapping_add(length));
        self.ranges.retain(|&(from, to)| {
            let apart = before(to, new.0) || before(new.1, from);
            if !apart {
                new.0 = if before(from, new.0) { from } else { new.0 };
                new.1 = if before(new.1, to) { to } else { new.1 };
            }
            apart
        });
        self.ranges.insert(0, new);
        self.ranges.truncate(Self::KEPT);
    }

    /// Put the ranges into `packet` if it is an acknowledgement without data.
    fn report(&mut self, packet: &mut Vec<u8>) {
        let Some(tcp) = tcp_part(packet).filter(|t| t[13] == ACK) else {
            return;
        };
        let (Some(sequence), Some(acknowledged)) = (word(tcp, 4), word(tcp, 8)) else {
            return;
        };
        self.ranges.retain(|&(_, to)| before(acknowledged, to));
        let beyond: Vec<_> = self
            .ranges
            .iter()
            .filter(|&&(from, _)| before(acknowledged, from))
            .take(Self::REPORTED)
            .collect();
        if beyond.is_empty() || data_range(packet).is_some() {
            return;
        }
        let window = [tcp[14], tcp[15]];
        // Two fillers, then the option (RFC 2018).
        let mut options = vec![1, 1, 5, 2 + 8 * beyond.len() as u8];
        for (from, to) in &beyond {
            options.extend_from_slice(&from.to_be_bytes());
            options.extend_from_slice(&to.to_be_bytes());
        }
        let Some((from, to)) = crate::ip_pkt::src_ip(packet).zip(crate::ip_pkt::dst_ip(packet))
        else {
            return;
        };
        let port = |at: usize| u16::from_be_bytes([tcp[at], tcp[at + 1]]);
        let full = crate::ip_pkt::build_tcp_segment(
            from,
            port(0),
            to,
            port(2),
            sequence,
            acknowledged,
            ACK,
            &options,
        );
        if let Some(mut full) = full {
            // The options were passed as data; make them part of the header.
            rewrite_tcp(&mut full, |tcp| {
                tcp[12] = (((20 + options.len()) / 4) as u8) << 4;
                tcp[14..16].copy_from_slice(&window);
            });
            *packet = full;
        }
    }
}

/// The newest acknowledgement the socket has seen, and the window with it.
/// smoltcp drops a packet with an older one, and the data in it as well. Where
/// packets change places that happens to every connection with data both ways.
#[derive(Default)]
struct Newest(Option<(u32, [u8; 2])>);

impl Newest {
    /// Bring the acknowledgement of a packet that was overtaken up to date.
    fn apply(&mut self, packet: &mut [u8]) {
        let carries = data_range(packet).is_some() || fin_at(packet).is_some();
        let Some(tcp) = crate::ip_pkt::l4_offset(packet).and_then(|off| packet.get_mut(off..))
        else {
            return;
        };
        let Some(acknowledged) = word(tcp, 8) else {
            return;
        };
        if tcp.get(13).is_none_or(|flags| flags & (ACK | RST) != ACK) {
            return;
        }
        match self.0 {
            // Without data it has nothing to say any more, and would count as a
            // repeat of the newest.
            Some((newest, _)) if before(acknowledged, newest) && !carries => {}
            // The checksum is not looked at again.
            Some((newest, window)) if before(acknowledged, newest) => {
                tcp[8..12].copy_from_slice(&newest.to_be_bytes());
                tcp[14..16].copy_from_slice(&window);
            }
            _ => self.0 = Some((acknowledged, [tcp[14], tcp[15]])),
        }
    }
}

/// How this end begins.
pub enum Start {
    /// Answer the SYN that is the first packet from the other side.
    Answer,
    /// Open a connection to this address; `instant` does not wait for the answer.
    Open { to: SocketAddr, instant: bool },
}

/// Everything about one end except the two streams of data.
pub struct End {
    /// The address this end has towards the other side.
    pub local: SocketAddr,
    pub start: Start,
    /// What is known about the way to the other side. `None`: it is this
    /// machine, and nothing is gained by holding back.
    pub path: Option<Arc<Path>>,
    /// Cancelled when the connection breaks off instead of ending, here or by
    /// whoever holds the other half of the relay; ends this side the same way.
    pub broken: CancellationToken,
    /// Told when the other side has answered.
    pub answered: Option<oneshot::Sender<()>>,
}

/// The state of an instant connection at the side that opened it.
struct Unconfirmed {
    syn: Vec<u8>,
    sent: Instant,
    tries: u32,
}

/// Carry one connection between the other side, whose IP packets come in through
/// `arriving` and go out through `leaving`, and `stream`. Returns when both
/// directions have ended or the connection broke off.
pub async fn carry<S>(
    end: End,
    mut arriving: mpsc::Receiver<Vec<u8>>,
    leaving: mpsc::Sender<Vec<u8>>,
    stream: S,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let End {
        local,
        start,
        path,
        broken,
        mut answered,
    } = end;
    // Whatever ends this function early must end the other half as well.
    let mut guard = Some(broken.clone().drop_guard());
    let mut tcp = Endpoint::new(local);
    let mut pipe = Pipe::new(stream);
    let mut sender = path.map(Sender::new);
    let mut arrivals = Arrivals::new();
    let mut received = Received::default();
    let mut unconfirmed = None;
    // Added to the sequence numbers this end sends.
    let mut shift = 0u32;
    match start {
        Start::Answer => {
            if tcp.socket().listen(local).is_err() {
                return;
            }
        }
        Start::Open { to, instant } => {
            if !tcp.open(local, to) {
                return;
            }
            tcp.poll();
            if instant {
                let Some(syn) = tcp.answer_own_syn(local, to) else {
                    return;
                };
                if leaving.send(syn.clone()).await.is_err() {
                    return;
                }
                unconfirmed = Some(Unconfirmed {
                    syn,
                    sent: Instant::now(),
                    tries: 1,
                });
            }
        }
    }
    let mut leave = None;
    let mut newest = Newest::default();
    loop {
        arrivals.due(Instant::now(), &mut tcp.link.incoming);
        for packet in &mut tcp.link.incoming {
            received.add(packet);
            newest.apply(packet);
        }
        tcp.poll();
        if let Some(s) = &mut sender {
            s.acknowledged(tcp.socket().send_queue());
        }
        // Both directions can be finished on the wire while the last data still
        // waits here for the stream.
        let state = tcp.socket().state();
        if state == tcp::State::TimeWait && pipe.write_ended && leave.is_none() {
            // The last acknowledgement may still be waiting for company. Without
            // it the other side would send its last data again.
            leave = Some(Instant::now() + LAST_WORD);
        }
        let over = state == tcp::State::Closed || leave.is_some_and(|at| at <= Instant::now());
        if let Some(u) = &mut unconfirmed {
            if u.sent.elapsed() >= SYN_AGAIN * u.tries {
                if u.tries == SYN_TRIES {
                    return;
                }
                (u.sent, u.tries) = (Instant::now(), u.tries + 1);
                if leaving.send(u.syn.clone()).await.is_err() {
                    return;
                }
            }
        }
        loop {
            let now = Instant::now();
            let may_leave = over || sender.as_ref().is_none_or(|s| s.next_departure() <= now);
            if may_leave {
                if let Some(packet) = sender.as_mut().and_then(|s| s.repair(now)) {
                    if leaving.send(packet).await.is_err() {
                        return;
                    }
                    continue;
                }
            }
            match tcp.link.outgoing.front() {
                Some(packet) if may_leave || data_range(packet).is_none() => {}
                _ => break,
            }
            let mut packet = tcp.link.outgoing.pop_front().unwrap_or_default();
            if shift != 0 {
                move_sequence(&mut packet, shift);
            }
            received.report(&mut packet);
            if sender.as_mut().is_none_or(|s| s.sending(&packet, now))
                && leaving.send(packet).await.is_err()
            {
                return;
            }
        }
        let socket = tcp.socket();
        if over {
            if pipe.read_ended && pipe.write_ended {
                // A clean end is no reason to break off the other half.
                if let Some(guard) = guard.take() {
                    guard.disarm();
                }
            }
            return;
        }
        if socket.may_send() && unconfirmed.is_none() {
            if let Some(answered) = answered.take() {
                let _ = answered.send(());
            }
        }
        // With packets waiting for their turn, that turn is the next event.
        let now = Instant::now();
        let mut wait = match &sender {
            Some(s) if !tcp.link.outgoing.is_empty() || s.has_repairs() => {
                s.next_departure().saturating_duration_since(now)
            }
            _ => tcp.next_event(),
        };
        if let Some(at) = arrivals.deadline() {
            wait = wait.min(at.saturating_duration_since(now));
        }
        if let Some(at) = leave {
            wait = wait.min(at.saturating_duration_since(now));
        }
        if let Some(u) = &unconfirmed {
            wait = wait.min((SYN_AGAIN * u.tries).saturating_sub(u.sent.elapsed()));
        }
        let room = sender.as_ref().map_or(BUFFER, Sender::room);
        let shared = sender.as_ref().map(|s| s.path().clone());
        let more_room = async {
            match shared {
                Some(path) if room == 0 => path.more_room().await,
                _ => std::future::pending().await,
            }
        };
        if room == 0 {
            // In case the word came between looking and listening.
            wait = wait.min(Duration::from_millis(50));
        }

        tokio::select! {
            packet = arriving.recv() => {
                let Some(packet) = packet else { return };
                let now = Instant::now();
                let mut next = Some(packet);
                while let Some(mut packet) = next {
                    unconfirmed = None;
                    if sender.as_mut().is_some_and(|s| !s.heard(&packet, now)) {
                        next = arriving.try_recv().ok();
                        continue;
                    }
                    let listening = tcp.socket().state() == tcp::State::Listen;
                    if let Some(chosen) = chosen_sequence(&packet).filter(|_| listening) {
                        // Our own first number is not known yet: learn it from
                        // the SYN-ACK, which the other side does not need.
                        tcp.link.incoming.push_back(packet.clone());
                        arrivals.push(packet, now, &mut VecDeque::new());
                        tcp.poll();
                        let Some(ours) = tcp.link.outgoing.pop_front().as_deref().and_then(sequence_number) else {
                            return;
                        };
                        shift = chosen.wrapping_sub(ours);
                    } else {
                        if shift != 0 {
                            move_acknowledgement(&mut packet, shift);
                        }
                        arrivals.push(packet, now, &mut tcp.link.incoming);
                    }
                    if tcp.link.incoming.len() >= BURST {
                        break;
                    }
                    next = arriving.try_recv().ok();
                }
            }
            result = std::future::poll_fn(|cx| pipe.exchange(cx, tcp.socket(), room)) => {
                match result {
                    Ok(taken) => {
                        if let Some(s) = sender.as_mut().filter(|_| taken > 0) {
                            s.given(taken);
                        }
                    }
                    Err(_) => tcp.socket().abort(),
                }
            }
            _ = more_room => {}
            _ = broken.cancelled() => tcp.socket().abort(),
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// The stream on this side of the relay and which directions have ended.
struct Pipe<S> {
    stream: S,
    read_ended: bool,
    write_ended: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Pipe<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            read_ended: false,
            write_ended: false,
        }
    }

    /// Move what can be moved between the stream and the socket, at most `room`
    /// bytes towards the socket. Returns those once anything has moved or ended.
    fn exchange(
        &mut self,
        cx: &mut Context<'_>,
        socket: &mut tcp::Socket<'static>,
        room: usize,
    ) -> Poll<io::Result<usize>> {
        let mut moved = false;
        let mut taken = 0;
        if !self.read_ended && room > 0 && socket.can_send() {
            let read = socket.send(|free| {
                let most = free.len().min(room);
                let mut buffer = ReadBuf::new(&mut free[..most]);
                match Pin::new(&mut self.stream).poll_read(cx, &mut buffer) {
                    Poll::Ready(Ok(())) => (buffer.filled().len(), Some(Ok(buffer.filled().len()))),
                    Poll::Ready(Err(e)) => (0, Some(Err(e))),
                    Poll::Pending => (0, None),
                }
            });
            match read {
                Ok(Some(Ok(0))) => {
                    (self.read_ended, moved) = (true, true);
                    socket.close();
                }
                Ok(Some(Ok(n))) => (taken, moved) = (n, true),
                Ok(Some(Err(e))) => return Poll::Ready(Err(e)),
                Ok(None) | Err(_) => {}
            }
        }
        while socket.can_recv() {
            let written =
                socket.recv(
                    |bytes| match Pin::new(&mut self.stream).poll_write(cx, bytes) {
                        Poll::Ready(Ok(n)) => (n, Some(Ok(n))),
                        Poll::Ready(Err(e)) => (0, Some(Err(e))),
                        Poll::Pending => (0, None),
                    },
                );
            match written {
                Ok(Some(Ok(n))) if n > 0 => moved = true,
                Ok(Some(Err(e))) => return Poll::Ready(Err(e)),
                Ok(Some(Ok(_))) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(None) | Err(_) => break,
            }
        }
        // The other side has finished and everything was passed on.
        let begun = !matches!(
            socket.state(),
            tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
        );
        if !self.write_ended && begun && !socket.may_recv() && !socket.can_recv() {
            match Pin::new(&mut self.stream).poll_shutdown(cx) {
                Poll::Ready(_) => (self.write_ended, moved) = (true, true),
                Poll::Pending => {}
            }
        }
        if moved {
            Poll::Ready(Ok(taken))
        } else {
            Poll::Pending
        }
    }
}

fn tcp_part(packet: &[u8]) -> Option<&[u8]> {
    packet
        .get(crate::ip_pkt::l4_offset(packet)?..)
        .filter(|t| t.len() >= 20)
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn sequence_number(packet: &[u8]) -> Option<u32> {
    word(tcp_part(packet)?, 4)
}

/// The sequence number of a packet that ends the stream.
fn fin_at(packet: &[u8]) -> Option<u32> {
    (tcp_part(packet)?[13] & FIN != 0).then(|| sequence_number(packet))?
}

/// Whether `packet` opens a connection.
pub fn is_syn(packet: &[u8]) -> bool {
    tcp_part(packet).is_some_and(|t| t[13] & (SYN | ACK) == SYN)
}

/// The first sequence number that an instant SYN has chosen for its receiver.
fn chosen_sequence(packet: &[u8]) -> Option<u32> {
    let chosen = word(tcp_part(packet)?, 8)?;
    (is_syn(packet) && chosen != 0).then_some(chosen)
}

fn add(bytes: &mut [u8], by: u32) {
    if let Some(value) = word(bytes, 0) {
        bytes[..4].copy_from_slice(&value.wrapping_add(by).to_be_bytes());
    }
}

/// Add `shift` to the sequence number of a packet this end sends.
fn move_sequence(packet: &mut [u8], shift: u32) {
    rewrite_tcp(packet, |tcp| add(&mut tcp[4..8], shift));
}

/// Take `shift` from the acknowledgement of a packet this end receives. Its
/// selective ones were read before and smoltcp does not use them. The checksum
/// is not looked at any more either.
fn move_acknowledgement(packet: &mut [u8], shift: u32) {
    let Some(off) = crate::ip_pkt::l4_offset(packet) else {
        return;
    };
    if packet.get(off + 13).is_some_and(|flags| flags & ACK != 0) {
        add(&mut packet[off + 8..off + 12], shift.wrapping_neg());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, RngCore, SeedableRng};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::net::{TcpListener, TcpStream};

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

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut v = vec![0; len];
        rand::rngs::StdRng::seed_from_u64(seed).fill_bytes(&mut v);
        v
    }

    /// A path through two mixes, each adding an exponential delay of 20 ms on
    /// average.
    #[derive(Clone, Copy)]
    struct Mixed {
        base: u64,
        /// Packets per second the narrowest relay passes on, and how many it
        /// queues before it drops the rest.
        rate: Option<(f64, f64)>,
    }

    fn mixed_link(m: Mixed, seed: u64) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (tx, mut rx_in) = mpsc::channel::<Vec<u8>>(256);
        let (tx_out, rx) = mpsc::channel(65536);
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        tokio::spawn(async move {
            let mut free_at = Instant::now();
            while let Some(packet) = rx_in.recv().await {
                let mut queued = Duration::ZERO;
                if let Some((rate, holds)) = m.rate {
                    let now = Instant::now();
                    queued = free_at.saturating_duration_since(now);
                    if queued.as_secs_f64() * rate > holds {
                        continue;
                    }
                    free_at = free_at.max(now) + Duration::from_secs_f64(1.0 / rate);
                }
                let exp: f64 = (0..2)
                    .map(|_| -20.0 * rng.gen_range(1e-9f64..1.0).ln())
                    .sum();
                let delay = queued + Duration::from_micros(m.base * 500 + (exp * 1000.0) as u64);
                let out = tx_out.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = out.send(packet).await;
                });
            }
        });
        (tx, rx)
    }

    type Link = (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>);

    fn end(local: &str, start: Start, path: &Arc<Path>) -> End {
        End {
            local: local.parse().unwrap(),
            start,
            path: Some(path.clone()),
            broken: CancellationToken::new(),
            answered: None,
        }
    }

    /// The two ends of a tunnel with a program at one side and `destination` at
    /// the other. Returns the program's stream and the two tasks.
    fn tunnel(
        to: SocketAddr,
        destination: TcpStream,
        (forward, backward): (Link, Link),
        instant: bool,
    ) -> (DuplexStream, [tokio::task::JoinHandle<()>; 2]) {
        let (program, ours) = tokio::io::duplex(64 * 1024);
        let open = end(
            "10.7.0.2:40000",
            Start::Open { to, instant },
            &Arc::default(),
        );
        let answer = end(&to.to_string(), Start::Answer, &Arc::default());
        let client = tokio::spawn(carry(open, backward.1, forward.0, ours));
        let exit = tokio::spawn(carry(answer, forward.1, backward.0, destination));
        (program, [client, exit])
    }

    /// Sends `up` bytes, half-closes, and gets `down` bytes back.
    async fn transfer(up: usize, down: usize, links: (Link, Link), instant: bool) -> Duration {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let (upload, download) = (noise(up, 1), noise(down, 2));
        let answer = download.clone();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(&answer).await.unwrap();
            got
        });
        let destination = TcpStream::connect(to).await.unwrap();
        let started = Instant::now();
        let (program, tasks) = tunnel(to, destination, links, instant);
        let (mut from_exit, mut to_exit) = tokio::io::split(program);
        let sent = upload.clone();
        let sending = tokio::spawn(async move {
            to_exit.write_all(&sent).await.unwrap();
            to_exit.shutdown().await.unwrap();
        });
        let mut received = Vec::new();
        from_exit.read_to_end(&mut received).await.unwrap();
        let took = started.elapsed();
        assert!(received == download, "download differs");
        assert!(server.await.unwrap() == upload, "upload differs");
        sending.await.unwrap();
        tasks.iter().for_each(|t| t.abort());
        took
    }

    #[tokio::test]
    async fn streams_survive_reordering_and_loss() {
        // Two mixes with a mean of 20 ms each reorder almost everything.
        for instant in [true, false] {
            let links = (rough_link(0.01, 20..80, 3), rough_link(0.01, 20..80, 4));
            transfer(200_000, 600_000, links, instant).await;
        }
    }

    #[test]
    fn an_overtaken_packet_keeps_its_data() {
        let (a, b) = ("192.0.2.1".parse().unwrap(), "10.7.0.2".parse().unwrap());
        let packet = |acknowledged, data: &[u8]| {
            crate::ip_pkt::build_tcp_segment(a, 443, b, 5000, 9, acknowledged, 0x18, data).unwrap()
        };
        let mut newest = Newest::default();
        for (arrives, stands) in [(u32::MAX, u32::MAX), (5, 5), (u32::MAX, 5), (6, 6)] {
            let mut p = packet(arrives, b"data");
            newest.apply(&mut p);
            assert_eq!(acknowledged_by(&p), Some(stands));
            assert!(p.ends_with(b"data"));
        }
        let mut bare = packet(3, b"");
        newest.apply(&mut bare);
        assert_eq!(acknowledged_by(&bare), Some(3));
    }

    fn acknowledged_by(packet: &[u8]) -> Option<u32> {
        word(tcp_part(packet)?, 8)
    }

    #[tokio::test]
    async fn an_ordered_link_carries_megabytes() {
        let links = (rough_link(0.0, 1..2, 3), rough_link(0.0, 1..2, 4));
        transfer(3_000_000, 3_000_000, links, true).await;
    }

    #[tokio::test]
    async fn an_instant_connection_saves_a_round_trip() {
        for (instant, trips) in [(true, 1), (false, 2)] {
            let links = (rough_link(0.0, 100..101, 3), rough_link(0.0, 100..101, 4));
            let took = transfer(100, 100, links, instant).await.as_millis();
            assert!(
                (trips * 200..trips * 200 + 100).contains(&took),
                "{instant}: {took} ms"
            );
        }
    }

    /// The first packet of an instant connection carries the numbers of both
    /// sides, so nothing works until it has arrived.
    #[tokio::test]
    async fn a_lost_request_is_repeated() {
        let (to_exit, mut middle) = mpsc::channel::<Vec<u8>>(256);
        let (out, exit_in) = mpsc::channel(256);
        tokio::spawn(async move {
            middle.recv().await;
            // The exit keeps what comes before the SYN (`keep_for_syn`).
            let mut early = Vec::new();
            while let Some(packet) = middle.recv().await {
                if !is_syn(&packet) {
                    early.push(packet);
                    continue;
                }
                let _ = out.send(packet).await;
                break;
            }
            for packet in early {
                let _ = out.send(packet).await;
            }
            while let Some(packet) = middle.recv().await {
                let _ = out.send(packet).await;
            }
        });
        let links = ((to_exit, exit_in), rough_link(0.0, 1..2, 4));
        let took = transfer(100, 100, links, true).await;
        assert!(took < Duration::from_secs(3), "{took:?}");
    }

    #[tokio::test]
    async fn everything_is_acknowledged_before_an_end_leaves() {
        let links = (rough_link(0.0, 30..31, 3), rough_link(0.0, 30..31, 4));
        // A circuit stays when one connection over it ends.
        let _circuit = links.0 .0.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let destination = TcpStream::connect(to).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (mut program, [client, exit]) = tunnel(to, destination, links, true);
        program.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0; 5]).await.unwrap(), 0);
        server.write_all(b"goodbye").await.unwrap();
        drop(server);
        let mut last = Vec::new();
        program.read_to_end(&mut last).await.unwrap();
        assert_eq!(last, b"goodbye");
        client.await.unwrap();
        // One way, not the second after which the exit would repeat it.
        tokio::time::timeout(Duration::from_millis(200), exit)
            .await
            .expect("the exit is still waiting")
            .unwrap();
    }

    /// A program goes away with data still on its way to it. The exit must learn
    /// that at once, or it repeats the data and takes the silence for loss.
    #[tokio::test]
    async fn the_exit_learns_that_a_program_is_gone() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let destination = TcpStream::connect(to).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let links = (rough_link(0.0, 20..21, 5), rough_link(0.0, 20..21, 6));
        let _circuit = links.0 .0.clone();
        let (mut program, [client, exit]) = tunnel(to, destination, links, true);
        program.write_all(b"hello").await.unwrap();
        server.read_exact(&mut [0; 5]).await.unwrap();
        program.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0; 5]).await.unwrap(), 0);
        drop(program);
        server.write_all(b"goodbye").await.unwrap();
        drop(server);
        let both = async { (client.await.unwrap(), exit.await.unwrap()) };
        tokio::time::timeout(Duration::from_millis(500), both)
            .await
            .expect("one end is still there");
    }

    #[tokio::test]
    async fn a_reset_by_the_destination_reaches_the_program() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let destination = TcpStream::connect(to).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        // Closing with a zero linger sends RST instead of FIN.
        socket2::SockRef::from(&server)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(server);
        let links = (rough_link(0.0, 0..1, 5), rough_link(0.0, 0..1, 6));
        let (_program, [client, exit]) = tunnel(to, destination, links, true);
        let both = async { (client.await.unwrap(), exit.await.unwrap()) };
        tokio::time::timeout(Duration::from_secs(2), both)
            .await
            .expect("both ends finish");
    }

    /// Not a check but a measurement: `cargo test speed -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "measurement"]
    async fn speed_over_a_mixed_link() {
        for (rate, bytes) in [
            (None, 5_000_000),
            (Some((250.0, 150.0)), 5_000_000),
            (Some((1_000.0, 90.0)), 5_000_000),
            (None, 100_000),
        ] {
            let path = Mixed { base: 330, rate };
            let took = transfer(100, bytes, (mixed_link(path, 3), mixed_link(path, 4)), true)
                .await
                .as_secs_f64();
            println!(
                "limit={rate:?} (packets/s, queue): {bytes} bytes in {took:.1} s, {:.0} KB/s",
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
}
