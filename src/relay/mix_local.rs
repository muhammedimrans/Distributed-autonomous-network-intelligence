//! Mix queue entry and flush logic.
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::net::UdpSocket;

// ---------------------------------------------------------------------------
// Mix queue
// ---------------------------------------------------------------------------

pub(crate) struct QueueEntry {
    pub(crate) data: Vec<u8>,
    pub(crate) dest: SocketAddr,
    pub(crate) release_at: Instant,
}
// ---------------------------------------------------------------------------
// Mix queue flush
// ---------------------------------------------------------------------------

pub(crate) async fn flush_mix_queue(queue: &mut VecDeque<QueueEntry>, socket: &UdpSocket) {
    let now = Instant::now();
    let mut ready = Vec::new();
    let mut pending = VecDeque::new();

    while let Some(e) = queue.pop_front() {
        if e.release_at <= now {
            ready.push((e.data, e.dest));
        } else {
            pending.push_back(e);
        }
    }
    *queue = pending;
    if ready.is_empty() {
        return;
    }

    use rand::seq::SliceRandom;
    ready.shuffle(&mut rand::thread_rng());
    // Never log per-packet timing, destinations or bytes here (CLAUDE.md).
    for (data, dest) in ready {
        if socket.send_to(&data, dest).await.is_err() {
            crate::obs::event_transport_send_failed();
        }
    }
}
