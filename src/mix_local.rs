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
    println!("[mix] ⇒ Flushing {} packet(s)", ready.len());
    for (data, dest) in ready {
        eprintln!(
            "[DIAG][mix] sending {} bytes to {} (first_byte={:#02x})",
            data.len(),
            dest,
            data.first().copied().unwrap_or(0)
        );
        if let Err(e) = socket.send_to(&data, dest).await {
            eprintln!("[mix] send error: {}", e);
        } else {
            eprintln!("[DIAG][mix] send_to {} succeeded", dest);
        }
    }
}
