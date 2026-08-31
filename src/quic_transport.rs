//! QUIC Datagram transport implementation for Zero Protocol v3.0 (ADR 0012 / RFC 9221).
//!
//! Provides UDP datagram carrier over port 443 disguised as HTTP/3 / QUIC traffic.
//! Each 1320-byte cell is transmitted as an unreliable QUIC DATAGRAM frame (0x30 / 0x31)
//! avoiding TCP head-of-line blocking while traversing UDP 443 middleboxes.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;

use crate::transport::{
    TransportConn, TransportError, TransportId, TransportListener, ZeroTransport,
};
use crate::wire_cell::CELL_TOTAL_LEN;

// ── Constants ────────────────────────────────────────────────────────────────

/// QUIC Short Header Flag Byte with fixed bit set (0x40 | 0x20).
pub const QUIC_SHORT_HEADER_BYTE: u8 = 0x43;
/// RFC 9221 DATAGRAM frame type without length field (0x30).
pub const QUIC_DATAGRAM_FRAME_TYPE: u8 = 0x30;
/// Total QUIC Datagram framing overhead (1 B Header + 2 B Connection ID / Frame).
pub const QUIC_OVERHEAD: usize = 3;
pub const QUIC_FRAME_TOTAL: usize = QUIC_OVERHEAD + CELL_TOTAL_LEN; // 1323

// ── QuicTransport ────────────────────────────────────────────────────────────

pub struct QuicTransport {
    bind_port: u16,
}

impl QuicTransport {
    pub fn new() -> Self {
        Self { bind_port: 0 }
    }

    pub fn with_port(port: u16) -> Self {
        Self { bind_port: port }
    }

    /// Encapsulate a 1320-byte cell into a QUIC datagram frame format.
    pub fn encapsulate_datagram(cell: &[u8; CELL_TOTAL_LEN]) -> [u8; QUIC_FRAME_TOTAL] {
        let mut frame = [0u8; QUIC_FRAME_TOTAL];
        frame[0] = QUIC_SHORT_HEADER_BYTE;
        frame[1] = 0x01; // Connection ID short
        frame[2] = QUIC_DATAGRAM_FRAME_TYPE;
        frame[3..QUIC_FRAME_TOTAL].copy_from_slice(cell);
        frame
    }

    /// Decapsulate a QUIC datagram frame back into a pristine 1320-byte cell.
    pub fn decapsulate_datagram(frame: &[u8]) -> Result<[u8; CELL_TOTAL_LEN], TransportError> {
        if frame.len() != QUIC_FRAME_TOTAL {
            return Err(TransportError::FramingMismatch {
                got: frame.len(),
                expected: QUIC_FRAME_TOTAL,
            });
        }
        if frame[0] & 0x40 == 0 || frame[2] != QUIC_DATAGRAM_FRAME_TYPE {
            return Err(TransportError::Quic("invalid QUIC datagram header".into()));
        }
        let mut cell = [0u8; CELL_TOTAL_LEN];
        cell.copy_from_slice(&frame[QUIC_OVERHEAD..QUIC_FRAME_TOTAL]);
        Ok(cell)
    }
}

impl Default for QuicTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl ZeroTransport for QuicTransport {
    fn id(&self) -> TransportId {
        TransportId::Quic
    }

    async fn connect(
        &self,
        addr: SocketAddr,
        _server_name: Option<&str>,
    ) -> Result<Box<dyn TransportConn>, TransportError> {
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.connect(addr).await?;

        Ok(Box::new(QuicConn {
            socket: Arc::new(socket),
            peer_addr: addr,
        }))
    }

    async fn listen(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Box<dyn TransportListener>, TransportError> {
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(QuicListener {
            socket: Arc::new(socket),
            local_addr: bind_addr,
        }))
    }
}

pub struct QuicConn {
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
}

#[async_trait::async_trait]
impl TransportConn for QuicConn {
    async fn send_cell(&mut self, cell: &[u8; CELL_TOTAL_LEN]) -> Result<(), TransportError> {
        let frame = QuicTransport::encapsulate_datagram(cell);
        let sent = self.socket.send(&frame).await?;
        if sent != QUIC_FRAME_TOTAL {
            return Err(TransportError::FramingMismatch {
                got: sent,
                expected: QUIC_FRAME_TOTAL,
            });
        }
        Ok(())
    }

    async fn recv_cell(&mut self) -> Result<[u8; CELL_TOTAL_LEN], TransportError> {
        let mut buf = [0u8; QUIC_FRAME_TOTAL + 64];
        let len = self.socket.recv(&mut buf).await?;
        QuicTransport::decapsulate_datagram(&buf[..len])
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }

    fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
}

pub struct QuicListener {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
}

#[async_trait::async_trait]
impl TransportListener for QuicListener {
    async fn accept(&mut self) -> Result<Box<dyn TransportConn>, TransportError> {
        Ok(Box::new(QuicConn {
            socket: Arc::clone(&self.socket),
            peer_addr: self.local_addr,
        }))
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quic_datagram_roundtrip_1320() {
        let mut sample_cell = [0xBBu8; CELL_TOTAL_LEN];
        sample_cell[0] = 0x30;
        sample_cell[1] = 0x03;

        let frame = QuicTransport::encapsulate_datagram(&sample_cell);
        assert_eq!(frame.len(), QUIC_FRAME_TOTAL);
        assert_eq!(frame[2], QUIC_DATAGRAM_FRAME_TYPE);

        let recovered = QuicTransport::decapsulate_datagram(&frame)
            .expect("QUIC datagram decapsulation failed");
        assert_eq!(recovered, sample_cell);
    }

    #[test]
    fn test_quic_framing_mismatch_rejected() {
        let invalid_frame = [0x43u8; 100];
        let err = QuicTransport::decapsulate_datagram(&invalid_frame);
        assert!(err.is_err());
    }
}
