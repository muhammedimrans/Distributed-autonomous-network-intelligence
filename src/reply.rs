//! Reply and forward helpers: send_reply and forward.
use crate::mix_local::{flush_mix_queue, QueueEntry};
use crate::{
    crypto::{self, SessionKeys},
    packet::RelayCell,
    privacy::MixPolicy,
};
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
    // Wrap in TLS AppData record framing when morphing is active
    let data = if morph {
        crate::morphing::record_wrap(&data)
    } else {
        data
    };

    if policy.mixing_enabled {
        // Exponential (Poisson) delay — memoryless property prevents
        // timing correlation attacks. Mean delay = 1/lambda ms.
        // P0-6: no panics on the forward path. `Exp::new` only rejects a
        // non-positive/NaN rate, which the `> 0.0` guard already excludes
        // (NaN compares false), but a malformed policy must degrade to the
        // uniform fallback below, never abort the relay's forward loop.
        let exp = if policy.lambda_ms > 0.0 {
            Exp::new(policy.lambda_ms).ok()
        } else {
            None
        };
        let delay_ms = if let Some(exp) = exp {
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
        socket.send_to(&data, dest).await.unwrap_or_else(|_e| {
            crate::obs::event_transport_send_failed();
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

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(lambda_ms: f64) -> MixPolicy {
        MixPolicy {
            mixing_enabled: true,
            max_delay: Duration::from_millis(5),
            batch_min: usize::MAX,
            lambda_ms,
            constant_cover: false,
            cover_interval_ms: 0,
        }
    }

    /// P0-6: a malformed (non-finite) mixing rate must degrade to the
    /// uniform delay, never panic inside the relay forward loop.
    #[tokio::test]
    async fn p0_6_forward_does_not_panic_on_non_finite_lambda() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = socket.local_addr().unwrap();
        for lambda in [f64::INFINITY, f64::NAN, 0.0, -1.0] {
            let mut q = VecDeque::new();
            forward(
                &socket,
                &mut q,
                &policy(lambda),
                vec![1, 2, 3],
                dest,
                "t",
                false,
            )
            .await;
            assert_eq!(q.len(), 1, "packet must be queued for lambda={lambda}");
        }
    }
}
