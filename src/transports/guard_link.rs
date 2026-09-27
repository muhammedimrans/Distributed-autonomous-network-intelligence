//! The client's one network peer: its Guard.
//!
//! ADR 0028 telescopes every circuit, so a client only ever speaks to the
//! Guard directly — CREATE/CREATED for the Guard leg, then EXTEND/EXTENDED
//! for every deeper hop, then data cells, all over the same link. That link
//! is either raw UDP or a real TLS 1.3 stream (`tls_guard_port`), and the
//! only thing that differs between them is how one 1320-byte cell is put on
//! the wire and taken off it again.
//!
//! `GuardLink` is that difference and nothing else. It deliberately does not
//! know what a cell *means*: framing, the header MAC, the CID filter and the
//! handshake state machine all stay in `handshake_runtime`, which drives a
//! link without caring which kind it is.
//!
//! **Cell-boundary semantics differ by transport and are normalised here.**
//! UDP is already datagram-framed, so one `recv` is one cell — but it will
//! happily hand back a datagram from *anyone*, so this filters on the peer
//! address. TLS is a byte stream with no boundaries of its own, so
//! `tls_transport`'s 4-byte length prefix supplies them, and the peer is
//! authenticated by the TLS session itself — there is nothing to filter.
//! Neither case inspects the cell body; a caller that wants a specific CID
//! or packet type checks that itself, exactly as it did against a bare
//! `UdpSocket`.

use std::io;
use std::net::SocketAddr;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

/// One 1320-byte cell in each direction, over whichever transport carries
/// this circuit's Guard leg.
pub enum GuardLink<'a> {
    /// Raw UDP to the Guard's main port.
    Udp {
        socket: &'a UdpSocket,
        /// Datagrams from any other source are discarded — see the module
        /// doc. This is a liveness filter, not an authentication one: the
        /// cell's own header MAC is what actually authenticates it.
        peer: SocketAddr,
    },
    /// A real TLS 1.3 stream to the Guard's `tls_guard_port`, already
    /// connected and split. The Guard bridges it to its own main UDP port
    /// (`tls_transport::run_tls_udp_bridge`), so what rides this link is
    /// byte-for-byte the same cell stream the UDP variant carries.
    Tls {
        read: &'a mut ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>,
        write: &'a mut WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    },
}

impl GuardLink<'_> {
    /// Put one already-serialized cell on the wire.
    pub async fn send_cell(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            GuardLink::Udp { socket, peer } => {
                socket.send_to(bytes, *peer).await?;
                Ok(())
            }
            GuardLink::Tls { write, .. } => {
                crate::tls_transport::send_cell_to_write_half(&mut **write, bytes).await
            }
        }
    }

    /// Read the next cell from the Guard into `buf`, returning its length.
    ///
    /// Returns `ErrorKind::TimedOut` once `deadline` passes. On UDP that
    /// deadline spans however many foreign datagrams arrive in the meantime:
    /// each is discarded and the read resumes on the remaining time, so an
    /// off-path source cannot extend the wait, only consume it.
    pub async fn recv_cell(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        match self {
            GuardLink::Udp { socket, peer } => loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "guard link timeout",
                    ));
                }
                match tokio::time::timeout(remaining, socket.recv_from(buf)).await {
                    Ok(Ok((n, from))) if from == *peer => return Ok(n),
                    Ok(Ok(_)) => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "guard link timeout",
                        ))
                    }
                }
            },
            GuardLink::Tls { read, .. } => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "guard link timeout",
                    ));
                }
                let cell = match tokio::time::timeout(
                    remaining,
                    crate::tls_transport::recv_cell_from_stream(&mut **read),
                )
                .await
                {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "guard link timeout",
                        ))
                    }
                };
                if cell.len() > buf.len() {
                    // `recv_cell_from_stream` already bounds this at 64 KiB;
                    // a caller with a smaller buffer must not get a silent
                    // truncation, which would look like a malformed cell.
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cell larger than the caller's buffer",
                    ));
                }
                buf[..cell.len()].copy_from_slice(&cell);
                Ok(cell.len())
            }
        }
    }

    /// The address to report in an error message. TLS carries no per-cell
    /// peer address, so it names the link instead of inventing one.
    pub fn peer_label(&self) -> String {
        match self {
            GuardLink::Udp { peer, .. } => peer.to_string(),
            GuardLink::Tls { .. } => "guard (TLS)".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The UDP variant must behave exactly like the bare `recv_from` +
    /// address check it replaced: a datagram from anyone but the Guard is
    /// discarded, and the wait continues on the time that is left rather
    /// than restarting. An off-path source that can guess the client's port
    /// must not be able to end a handshake early by injecting a cell.
    #[tokio::test]
    async fn udp_link_discards_datagrams_from_other_sources() {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let guard_addr = guard.local_addr().unwrap();

        // The stranger speaks first; the Guard answers after it.
        stranger
            .send_to(b"not-from-the-guard", client_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        guard.send_to(b"from-the-guard", client_addr).await.unwrap();

        let mut link = GuardLink::Udp {
            socket: &client,
            peer: guard_addr,
        };
        let mut buf = [0u8; 128];
        let deadline = Instant::now() + Duration::from_secs(5);
        let n = link
            .recv_cell(&mut buf, deadline)
            .await
            .expect("guard cell");
        assert_eq!(
            &buf[..n],
            b"from-the-guard",
            "the stranger's datagram must be skipped, not returned"
        );
    }

    /// A deadline that has already passed is a timeout, not a blocking read.
    #[tokio::test]
    async fn udp_link_times_out_without_a_reply() {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let guard_addr = "127.0.0.1:9".parse().unwrap();
        let mut link = GuardLink::Udp {
            socket: &client,
            peer: guard_addr,
        };
        let mut buf = [0u8; 128];
        let deadline = Instant::now() + Duration::from_millis(50);
        let err = link.recv_cell(&mut buf, deadline).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    /// Only a timeout is reported as a timeout — the handshake's error
    /// classification distinguishes the two, so a peer-filter miss must not
    /// masquerade as one.
    #[tokio::test]
    async fn udp_link_round_trips_a_full_size_cell() {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let guard = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let guard_addr = guard.local_addr().unwrap();

        let cell = vec![0xABu8; crate::wire_cell::CELL_TOTAL_LEN];
        guard.send_to(&cell, client_addr).await.unwrap();

        let mut link = GuardLink::Udp {
            socket: &client,
            peer: guard_addr,
        };
        let mut buf = [0u8; 65536];
        let n = link
            .recv_cell(&mut buf, Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(n, crate::wire_cell::CELL_TOTAL_LEN);
        assert_eq!(&buf[..n], &cell[..]);
    }

    #[tokio::test]
    async fn peer_label_names_the_transport() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer: SocketAddr = "10.0.0.1:9001".parse().unwrap();
        let link = GuardLink::Udp {
            socket: &sock,
            peer,
        };
        assert_eq!(link.peer_label(), "10.0.0.1:9001");
    }
}
