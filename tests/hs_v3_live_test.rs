//! Live, multi-process V3-native hidden service (ADR 0039, progress P4-7).
//!
//! Brings up the real PG-5 authority set and four real `zero node` relays,
//! then runs a real `zero hs-serve` process (registers at an introduction
//! point over a telescoped V3 circuit and relays the rendezvous splice to a
//! real local TCP service) and a real
//! `zero hs-connect` process (establishes a rendezvous point, introduces, and
//! exchanges end-to-end-sealed application data over the rendezvous splice).
//! Every hop and every actor is a separate OS process talking only over real
//! loopback sockets — no in-process simulation.
//!
//! The exit relay doubles as both introduction and rendezvous point so that,
//! on a four-relay testnet, each telescoped circuit (guard → mix → terminal)
//! still has three distinct hops.
#![cfg(feature = "dev-fixtures")]

use std::process::Command;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod hs_harness;
use hs_harness::{bring_up_testnet, zero_bin, KillOnDrop};

static SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A real TCP service for the hidden service to front.
///
/// The echo used to live inside `hs_v3_conn::serve`, which meant protocol
/// code inventing application data — and it carried a nonce-reuse bug
/// while it was there (ADR 0048). A hidden service relays bytes; what
/// answers them is the operator's business, so the echo belongs here, in
/// the test that wants one.
///
/// It runs on its **own thread with its own runtime**, deliberately. This
/// test drives `hs-connect` with a blocking `Command::output()`, and
/// `#[tokio::test]` is a current-thread runtime — so a server sharing
/// that runtime would stop accepting the moment the test blocks on the
/// subprocess, and the hidden service would relay into a socket nobody
/// was reading. That is exactly how this failed the first time, and it
/// looked like a protocol bug for a while.
fn start_local_echo() -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("echo runtime");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local echo service");
            let _ = tx.send(listener.local_addr().unwrap().port());
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let mut resp = b"echo:".to_vec();
                                resp.extend_from_slice(&buf[..n]);
                                if sock.write_all(&resp).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
    });
    rx.recv().expect("local echo service port")
}

#[tokio::test]
async fn test_live_v3_hidden_service_echo_end_to_end() {
    let _guard = SINGLETON_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let net = bring_up_testnet("hs").await;
    let bin = zero_bin();

    // Exit relay is both the introduction point and the rendezvous point.
    let intro_addr = net
        .relays
        .iter()
        .find(|(role, ..)| role == "exit")
        .map(|(_, addr, ..)| addr.clone())
        .expect("exit relay");
    let rp_addr = intro_addr.clone();

    // Deterministic service identity so the client can be handed the DH
    // public key out of band (what a descriptor would carry, §13.2).
    let service_pubkey =
        hex::encode(zero_protocol::hidden_service::HsIdentity::from_seed(7).dh_pubkey);

    let serve_home = net.base.join("hs-serve-home");
    std::fs::create_dir_all(serve_home.join(".zero_protocol")).unwrap();
    // The client and service resolve the same trust roots as the relays.
    std::fs::copy(
        net.base
            .join("homes/guard/.zero_protocol/dirauth_roots.toml"),
        serve_home.join(".zero_protocol/dirauth_roots.toml"),
    )
    .unwrap();
    let connect_home = net.base.join("hs-connect-home");
    std::fs::create_dir_all(connect_home.join(".zero_protocol")).unwrap();
    std::fs::copy(
        net.base
            .join("homes/guard/.zero_protocol/dirauth_roots.toml"),
        connect_home.join(".zero_protocol/dirauth_roots.toml"),
    )
    .unwrap();

    // A real local service for the hidden service to front, so the bytes
    // the client gets back are produced by something the hidden service
    // relayed to rather than by the hidden service itself.
    let local_port = start_local_echo().to_string();

    // hs-serve: registers at the intro point and relays until killed.
    let _serve = KillOnDrop(hs_harness::spawn_logged(
        &bin,
        &[
            "hs-serve",
            &intro_addr,
            "--local-port",
            &local_port,
            "--dir",
            &net.dir_url,
            "--seed",
            "7",
        ],
        &net.logs.join("hs-serve.log"),
        Some(&serve_home),
        &[("ZERO_REQUIRE_V3", "1")],
    ));
    // Let the service register before the client introduces.
    assert!(
        wait_for_log(
            &net.logs.join("hs-serve.log"),
            "registered at intro point",
            80
        )
        .await,
        "hs-serve did not register at the intro point"
    );

    // hs-connect: one request/response round trip through the splice.
    let out = Command::new(&bin)
        .args([
            "hs-connect",
            &intro_addr,
            &rp_addr,
            &service_pubkey,
            "hello-v3-hs",
            "--dir",
            &net.dir_url,
        ])
        .env("HOME", &connect_home)
        .env("ZERO_REQUIRE_V3", "1")
        .output()
        .expect("run hs-connect");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("[hs-connect stdout]\n{stdout}\n[hs-connect stderr]\n{stderr}");
    if !out.status.success() {
        // Surface the service log to diagnose a failure.
        if let Ok(s) = std::fs::read_to_string(net.logs.join("hs-serve.log")) {
            let tail = &s[s.len().saturating_sub(2000)..];
            eprintln!("[hs-serve.log tail]\n{tail}");
        }
    }
    assert!(out.status.success(), "hs-connect exited non-zero");
    assert!(
        stdout.contains("response: echo:hello-v3-hs"),
        "client did not receive the echoed response end to end"
    );
}

async fn wait_for_log(path: &std::path::Path, needle: &str, attempts: u32) -> bool {
    for _ in 0..attempts {
        if let Ok(content) = std::fs::read_to_string(path) {
            if content.contains(needle) {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    false
}
