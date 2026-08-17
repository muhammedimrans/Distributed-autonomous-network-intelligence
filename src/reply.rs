//! Reply and forward helpers for mix routing.

use crate::{
    crypto::{self, SessionKeys},
    packet::RelayCell,
    privacy::MixPolicy,
};
use crate::mix_local::{flush_mix_queue, QueueEntry};
use rand::Rng;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::net::UdpSocket;

pub async fn forward(
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,
    policy: &MixPolicy,
    fwd: Vec<u8>,
    dest: SocketAddr,
    _bind: &str,
    morph: bool,
) {
    let fwd = if morph {
        crate::traffic_shaping::apply_morphing(&fwd)
    } else {
        fwd
    };
    if policy.delay_ms == 0 && policy.batch_min == 0 {
        let _ = socket.send_to(&fwd, dest).await;
    } else {
        let delay_ms = if policy.jitter_ms > 0 {
            let mut rng = rand::thread_rng();
            let jitter = rng.gen_range(0..=policy.jitter_ms);
            policy.delay_ms + jitter
        } else {
            policy.delay_ms
        };
        mix_queue.push_back(QueueEntry {
            packet: fwd,
            dest,
            delay_ms,
            queued_at: Instant::now(),
        });
        if mix_queue.len() >= policy.batch_min {
            flush_mix_queue(mix_queue, socket).await;
        }
    }
}

pub async fn send_reply(
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,
    policy: &MixPolicy,
    session: &SessionKeys,
    cid: u32,
    reply_payload: &[u8],
    upstream: SocketAddr,
    bind: &str,
    morph: bool,
) {
    let encrypted = crypto::onion_encrypt(&session.circuit_key, reply_payload, None);
    let relay = RelayCell {
        circuit_id: cid,
        blob: encrypted,
    }
    .serialize();
    forward(socket, mix_queue, policy, relay, upstream, bind, morph).await;
}
