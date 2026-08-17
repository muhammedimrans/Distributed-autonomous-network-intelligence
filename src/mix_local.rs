//! Local mix-node queue implementation for Zero Protocol.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub struct QueueEntry {
    pub packet: Vec<u8>,
    pub dest: SocketAddr,
    pub delay_ms: u64,
    pub queued_at: Instant,
}

pub async fn flush_mix_queue(queue: &mut VecDeque<QueueEntry>, socket: &UdpSocket) {
    while let Some(entry) = queue.pop_front() {
        let elapsed = entry.queued_at.elapsed().as_millis() as u64;
        if elapsed < entry.delay_ms {
            tokio::time::sleep(Duration::from_millis(entry.delay_ms - elapsed)).await;
        }
        let _ = socket.send_to(&entry.packet, entry.dest).await;
    }
}
