//! Reply and forward helpers: send_reply and forward.
use crate::{
    crypto::{self, SessionKeys},
    packet::RelayCell,
    privacy::MixPolicy,
};
use crate::mix_local::{flush_mix_queue, QueueEntry};
use rand_distr::{Distribution, Exp};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

// ---------------------------------------------------------------------------
// Forward helper
// ---------------------------------------------------------------------------

pub(crate) async fn forward(
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,
    policy: &MixPolicy,
    data: Vec<u8>,
    dest: SocketAddr,
    bind: &str,
    morph: bool,
) {
    eprintln!(
        "[{}] [TRACE][forward] dest={} len={} type=0x{:02x}",
        bind,
        dest,
        data.len(),
        data.first().copied().unwrap_or(0)
    );
    // Wrap in TLS AppData record framing when morphing is active
    let data = if morph {
        let wrapped = crate::morphing::record_wrap(&data);
        eprintln!(
            "[DIAG][forward] TLS record_wrap applied: raw_len={} → wrapped_len={} dest={}",
            data.len(),
            wrapped.len(),
            dest
        );
        wrapped
    } else {
        data
    };

    if policy.mixing_enabled {
        // Exponential (Poisson) delay — memoryless property prevents
        // timing correlation attacks. Mean delay = 1/lambda ms.
        let delay_ms = if policy.lambda_ms > 0.0 {
            let exp = Exp::new(policy.lambda_ms).unwrap();
            let sample_ms = exp.sample(&mut rand::thread_rng());
            // Cap at 5x mean to prevent extremely long outliers
            // Cap at 1.5x mean — keeps max latency bounded for ping timeouts
            let cap_ms = (1.5 / policy.lambda_ms) as u64;
            (sample_ms as u64).min(cap_ms)
        } else {
            // Fallback to uniform if lambda not set
            rand::random::<u64>() % policy.max_delay.as_millis().max(1) as u64
        };
        let release_at = Instant::now() + Duration::from_millis(delay_ms);
        mix_queue.push_back(QueueEntry {
            data,
            dest,
            release_at,
        });
        println!(
            "[{}] ⏱  Queued (exp_delay={}ms, depth={})",
            bind,
            delay_ms,
            mix_queue.len()
        );
        if mix_queue.len() >= policy.batch_min {
            flush_mix_queue(mix_queue, socket).await;
        }
    } else {
        socket.send_to(&data, dest).await.unwrap_or_else(|e| {
            eprintln!("[{}] send error → {}: {}", bind, dest, e);
            0
        });
    }
}

// ---------------------------------------------------------------------------
// send_reply — shared by Data and Tun exit paths
// ---------------------------------------------------------------------------

pub(crate) async fn send_reply(
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,
    policy: &MixPolicy,
    session: &SessionKeys,
    cid: u32,
    payload: &[u8],
    upstream: SocketAddr,
    bind: &str,
    morph: bool,
) {
    let nonce: [u8; 24] = rand::random();
    let reply_onion = crypto::onion_encrypt(&session.circuit_key, payload, Some(&nonce));
    let reply_cell =
        crypto::encrypt_cell_with_nonce(&session.transport_send, cid, 0, &reply_onion, nonce);
    let relay = RelayCell {
        circuit_id: cid,
        blob: reply_cell.serialize(),
    }
    .serialize();
    forward(socket, mix_queue, policy, relay, upstream, bind, morph).await;
}

