//! Live, multi-process V3-native hidden service (ADR 0039, progress P4-7).
//!
//! Brings up the real PG-5 authority set and four real `zero node` relays,
//! then runs a real `zero hs-serve` process (registers at an introduction
//! point over a telescoped V3 circuit and serves an echo) and a real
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

mod hs_harness;
use hs_harness::{bring_up_testnet, zero_bin, KillOnDrop};

static SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

    // hs-serve: registers at the intro point and serves echo until killed.
    let _serve = KillOnDrop(hs_harness::spawn_logged(
        &bin,
        &[
            "hs-serve",
            &intro_addr,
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
