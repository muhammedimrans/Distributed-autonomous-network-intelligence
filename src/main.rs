//! Zero Protocol — entry point.
//!
//! Commands:
//!   cargo run -- demo   <level>          ← all-in-one test
//!   cargo run -- node   <addr> [level]   ← standalone relay node
//!   cargo run -- client <level>          ← send one test message
//!   sudo cargo run -- vpn <level>        ← full VPN mode
//!
//! Daemon mode (persistent background process):
//!   sudo zero daemon                     ← start daemon (managed by launchd/systemd)
//!   zero daemon --status                 ← print status
//!   zero daemon --connect 2              ← connect at L2
//!   zero daemon --disconnect             ← disconnect

#[path = "ops/accounting.rs"]
mod accounting;
#[path = "discovery/bootstrap.rs"]
mod bootstrap;
#[cfg(feature = "payments_bprime")]
mod bprime_bridge;
#[path = "v3/bwd_reassembly.rs"]
mod bwd_reassembly;
#[path = "v3/circuit_control.rs"]
mod circuit_control;
#[path = "legacy/client.rs"]
mod client;
mod config;
mod crypto;
#[path = "client_runtime/daemon.rs"]
mod daemon;
mod deep_tests;
#[path = "identity/descriptor.rs"]
mod descriptor;
#[cfg(feature = "dev-fixtures")]
#[path = "dirauth/dev_consensus_service.rs"]
mod dev_consensus_service;
#[path = "discovery/dht.rs"]
mod dht;
mod dirauth;
#[path = "path/directory.rs"]
mod directory;
#[path = "v3/handshake_codec.rs"]
mod handshake_codec;
#[path = "v3/handshake_engine.rs"]
mod handshake_engine;
#[path = "v3/handshake_runtime.rs"]
mod handshake_runtime;
#[path = "hs/hs_v3.rs"]
mod hs_v3;
#[path = "v3/kdf.rs"]
mod kdf;
#[path = "v3/mtu.rs"]
mod mtu;
mod obs;
#[path = "legacy/onion_build.rs"]
mod onion_build;
#[path = "v3/onion_bwd.rs"]
mod onion_bwd;
#[path = "v3/onion_fwd.rs"]
mod onion_fwd;
#[cfg(feature = "payments_bprime")]
mod payments_bprime;
#[path = "v3/transcript.rs"]
mod transcript;
#[path = "v3/epoch.rs"]
mod v3_epoch;
#[path = "v3/wire_cell.rs"]
mod wire_cell;
// Referenced only by traffic_shaping.rs's (uncalled, per
// docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md §13/§29) dead
// PoissonDelay::sample_with_zdil_params/sample_with_bounded_lambda function
// signatures. Declaring the module lets that existing, pre-written code
// type-check; it adds no new call site and wires nothing into any runtime
// path — R0 is a build-restoration pass only.
#[path = "relay/circuit.rs"]
mod circuit;
#[path = "v3/consensus_fetch.rs"]
mod consensus_fetch;
#[path = "v3/consensus_index.rs"]
mod consensus_index;
#[path = "v3/consensus_params.rs"]
mod consensus_params;
#[path = "client_runtime/dns.rs"]
mod dns;
#[path = "relay/forwarder.rs"]
mod forwarder;
#[path = "discovery/gossip.rs"]
mod gossip;
#[path = "path/guard.rs"]
mod guard;
#[path = "hs/hs_relay.rs"]
mod hs_relay;
mod ip_pkt;
#[path = "client_runtime/ipc.rs"]
mod ipc;
#[path = "identity/key_protect.rs"]
mod key_protect;
mod level_tests;
#[path = "relay/mix_local.rs"]
mod mix_local;
#[path = "transports/morphing.rs"]
mod morphing;
#[path = "client_runtime/nat.rs"]
mod nat;
#[path = "relay/node_loop.rs"]
mod node_loop;
mod packet;
#[path = "path/path_selection.rs"]
mod path_selection;
#[path = "legacy/pq_kdf.rs"]
mod pq_kdf;
#[path = "path/privacy.rs"]
mod privacy;
#[path = "v3/replay.rs"]
mod replay;
#[path = "relay/reply.rs"]
mod reply;
#[path = "path/reputation.rs"]
mod reputation;
#[path = "v3/retry.rs"]
mod retry;
#[path = "client_runtime/socks5.rs"]
mod socks5;
#[path = "legacy/sphinx.rs"]
mod sphinx;
#[path = "client_runtime/stun.rs"]
mod stun;
#[path = "transports/tls_transport.rs"]
mod tls_transport;
#[path = "path/traffic_shaping.rs"]
mod traffic_shaping;
#[path = "transports/transport.rs"]
mod transport;
#[path = "client_runtime/tun.rs"]
mod tun;
#[path = "legacy/tun_stack.rs"]
mod tun_stack;
#[cfg(target_os = "windows")]
#[path = "client_runtime/tun_windows.rs"]
mod tun_windows;
mod url_validation;
#[path = "legacy/vpn.rs"]
mod vpn;
mod zdil;
#[path = "discovery/zero_dns.rs"]
mod zero_dns;

#[path = "identity/admission.rs"]
mod admission;
#[path = "ops/alpha_validation.rs"]
mod alpha_validation;
#[path = "discovery/bootstrap_registry.rs"]
mod bootstrap_registry;
#[path = "identity/cert.rs"]
mod cert;
#[path = "hs/hidden_service.rs"]
mod hidden_service;
#[path = "hs/hs_circuit.rs"]
mod hs_circuit;
#[path = "hs/hs_client.rs"]
mod hs_client;
#[path = "hs/hs_control.rs"]
mod hs_control;
#[path = "hs/hs_crypto.rs"]
mod hs_crypto;
#[path = "hs/hs_listener.rs"]
mod hs_listener;
#[path = "hs/hs_relay_v3.rs"]
mod hs_relay_v3;
#[path = "hs/hs_v3_conn.rs"]
mod hs_v3_conn;
#[path = "hs/hs_vanguard.rs"]
mod hs_vanguard;
#[path = "identity/identity.rs"]
mod identity;
#[path = "hs/intro_circuit.rs"]
mod intro_circuit;
#[path = "hs/intro_point.rs"]
mod intro_point;
#[path = "ops/metrics.rs"]
mod metrics;
#[path = "path/net_prefix.rs"]
mod net_prefix;
#[path = "ops/network_status.rs"]
mod network_status;
#[path = "ops/network_validation.rs"]
mod network_validation;
#[path = "discovery/node_ads.rs"]
mod node_ads;
#[path = "ops/node_install.rs"]
mod node_install;
#[path = "ops/node_monitor.rs"]
mod node_monitor;
#[path = "ops/node_ops.rs"]
mod node_ops;
#[path = "ops/operational_monitor.rs"]
mod operational_monitor;
#[path = "identity/relay_publish.rs"]
mod relay_publish;
#[path = "ops/release_manager.rs"]
mod release_manager;
#[path = "ops/release_signing.rs"]
mod release_signing;
#[path = "hs/rendezvous.rs"]
mod rendezvous;
#[path = "hs/rendezvous_circuit.rs"]
mod rendezvous_circuit;

use privacy::PrivacyLevel;

#[tokio::main]
async fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("failed to install rustls ring CryptoProvider");
    let args: Vec<String> = std::env::args().collect();

    let dir_url = args
        .windows(2)
        .find(|w| w[0] == "--dir")
        .map(|w| w[1].as_str())
        .unwrap_or(directory::DEFAULT_DIRECTORY_URL)
        .to_string();

    // --directory=dht/legacy overrides directory_mode for this session only.
    // The override is communicated via env var so every ZeroConfig::load() call
    // in this process sees it without writing anything to disk.
    if args.contains(&"--directory=dht".to_string()) {
        std::env::set_var("ZERO_DIRECTORY_MODE", "dht");
        eprintln!("[config] directory_mode: dht (session-only, not persisted)");
    } else if args.contains(&"--directory=legacy".to_string()) {
        std::env::set_var("ZERO_DIRECTORY_MODE", "legacy");
        eprintln!("[config] directory_mode: legacy (session-only, not persisted)");
    }

    if let Err(e) = url_validation::validate_directory_url(&dir_url) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }

    match args.get(1).map(String::as_str) {
        // ── node install — must be checked BEFORE the generic `node` arm ──────
        Some("node") if args.get(2).map(String::as_str) == Some("upgrade") => {
            node_upgrade(&args).await;
        }

        Some("node") if args.get(2).map(String::as_str) == Some("install") => {
            if args[3..].iter().any(|a| a == "--help" || a == "-h") {
                print_node_usage();
                return;
            }
            let role_str = args
                .windows(2)
                .find(|w| w[0] == "--type")
                .map(|w| w[1].as_str())
                .unwrap_or("guard");
            let bind = args
                .windows(2)
                .find(|w| w[0] == "--bind")
                .map(|w| w[1].as_str())
                .unwrap_or("0.0.0.0:9001");
            match node_install::NodeRole::from_str(role_str) {
                Some(role) => {
                    if let Err(e) = node_install::install_node(role, bind) {
                        eprintln!("install error: {}", e);
                        std::process::exit(1);
                    }
                }
                None => {
                    eprintln!(
                        "error: unknown node type '{}'. Use guard, mix, or exit.",
                        role_str
                    );
                    std::process::exit(1);
                }
            }
        }

        Some("node") if args.get(2).map(String::as_str) == Some("register") => {
            let status = node_install::register_node_offline_check();
            if status.success {
                println!("Registration check: OK — {}", status.detail);
            } else {
                eprintln!("Registration check: FAIL — {}", status.detail);
                std::process::exit(1);
            }
        }

        // Submit this relay's already-installed self-descriptor
        // (`~/.zero_protocol/descriptor.json`, written by `node install` —
        // see `relay_publish.rs`) to a PG-5 dev/test Admin DA's `POST
        // /submit` endpoint. This is the "separate, out-of-repo
        // operator/DirAuth tooling" `relay_publish.rs`'s own doc comment
        // anticipated — no new wire format: same `RelayDescriptor` JSON,
        // same `POST /submit` route the P0 PG-5 task already built and
        // tested. DEV_TEST_ONLY: an Admin DA is a PG-5 dev/test concept,
        // so this arm is gated behind the same `dev-fixtures` feature as
        // `admin-da`/`trust-anchor`.
        Some("node") if args.get(2).map(String::as_str) == Some("submit-descriptor") => {
            #[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
            {
                let admin_da_url = args
                    .windows(2)
                    .find(|w| w[0] == "--admin-da")
                    .map(|w| w[1].clone());
                let Some(admin_da_url) = admin_da_url else {
                    eprintln!(
                        "Usage: zero node submit-descriptor --admin-da <http://host:port/submit> [--token <admission-token>]"
                    );
                    std::process::exit(1);
                };
                // Admission token (ADR 0034): required whenever the Admin
                // DA's config has `require_relay_admission = true`. Sent
                // as `Authorization: Bearer <token>` — see
                // `dirauth::relay_admission`. Absent (`None`) preserves
                // the pre-ADR-0034 behavior against an Admin DA that has
                // admission disabled.
                let token = args
                    .windows(2)
                    .find(|w| w[0] == "--token")
                    .map(|w| w[1].clone());
                let Some(desc) = relay_publish::read_self_descriptor() else {
                    eprintln!(
                        "[submit-descriptor] no descriptor.json found — run `zero node install` first"
                    );
                    std::process::exit(1);
                };
                let addr: std::net::SocketAddr = match admin_da_url
                    .trim_start_matches("http://")
                    .trim_end_matches("/submit")
                    .parse()
                {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!(
                            "[submit-descriptor] invalid --admin-da URL '{admin_da_url}': {e}"
                        );
                        std::process::exit(1);
                    }
                };
                match dirauth::dev_pg5_service::submit_descriptor_over_http(
                    addr,
                    &desc,
                    token.as_deref(),
                )
                .await
                {
                    Ok(200) => println!(
                        "[submit-descriptor] accepted by Admin DA at {admin_da_url} (fingerprint={})",
                        desc.fingerprint
                    ),
                    Ok(status) => {
                        eprintln!("[submit-descriptor] Admin DA rejected submission: HTTP {status}");
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("[submit-descriptor] request failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(any(feature = "dev-fixtures", feature = "authority-live")))]
            {
                eprintln!(
                    "node submit-descriptor requires a build with --features dev-fixtures \
                     or --features authority-live"
                );
                std::process::exit(1);
            }
        }

        Some("node") if matches!(args.get(2).map(String::as_str), Some("--help") | Some("-h")) => {
            print_node_usage();
        }

        Some("node") => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9001");
            let level = parse_level(args.get(3).map(String::as_str).unwrap_or("2"));
            // Allow explicit --type override so operators can register as "guard", "mix", etc.
            let explicit_type = args
                .windows(2)
                .find(|w| w[0] == "--type")
                .map(|w| w[1].clone());
            // Optional in-process metrics endpoint: --monitor-port N
            let monitor_port: Option<u16> = args
                .windows(2)
                .find(|w| w[0] == "--monitor-port")
                .and_then(|w| w[1].parse().ok());
            if let Some(t) = explicit_type {
                node_loop::run_node_typed_with_monitor(addr, level, &dir_url, &t, monitor_port)
                    .await;
            } else {
                node_loop::run_node_with_directory(addr, level, &dir_url).await;
            }
        }

        Some("dev-consensus-service") => {
            #[cfg(feature = "dev-fixtures")]
            {
                let bind = args
                    .windows(2)
                    .find(|w| w[0] == "--bind")
                    .map(|w| w[1].clone())
                    .unwrap_or_else(|| "127.0.0.1:8080".to_string());
                let relay_descriptor_paths: Vec<std::path::PathBuf> = args
                    .windows(2)
                    .filter(|w| w[0] == "--relay")
                    .map(|w| std::path::PathBuf::from(&w[1]))
                    .collect();
                let config = dev_consensus_service::DevConsensusServiceConfig {
                    bind,
                    relay_descriptor_paths,
                };
                if let Err(e) = dev_consensus_service::run(config).await {
                    eprintln!("[dev-consensus] {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(feature = "dev-fixtures"))]
            {
                eprintln!(
                    "dev-consensus-service requires a build with --features dev-fixtures \
                     (development/testnet only — never available in a production build)"
                );
                std::process::exit(1);
            }
        }

        Some("admin-da") => {
            #[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
            {
                match args.get(2).map(String::as_str) {
                    Some("keygen") => {
                        let out = args
                            .windows(2)
                            .find(|w| w[0] == "--out")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let key_id = args
                            .windows(2)
                            .find(|w| w[0] == "--key-id")
                            .map(|w| w[1].clone());
                        let index: Option<u8> = args
                            .windows(2)
                            .find(|w| w[0] == "--index")
                            .and_then(|w| w[1].parse().ok());
                        match (out, key_id) {
                            (Some(out), Some(key_id)) => {
                                if let Err(e) = dirauth::dev_pg5_process::keygen(
                                    dirauth::dev_pg5_process::ROLE_ADMIN_DA,
                                    key_id,
                                    index,
                                    &out,
                                ) {
                                    eprintln!("[admin-da keygen] {e}");
                                    std::process::exit(1);
                                }
                                println!(
                                    "wrote DEV_TEST_ONLY admin-DA key material to {}",
                                    out.display()
                                );
                            }
                            _ => {
                                eprintln!("Usage: zero admin-da keygen --out <path> --key-id <id> [--index N]");
                                std::process::exit(1);
                            }
                        }
                    }
                    Some("start") => {
                        let config_path = args
                            .windows(2)
                            .find(|w| w[0] == "--config")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let Some(config_path) = config_path else {
                            eprintln!("Usage: zero admin-da start --config <path>");
                            std::process::exit(1);
                        };
                        let config =
                            match dirauth::dev_pg5_process::AdminDaConfig::load(&config_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[admin-da] {e}");
                                    std::process::exit(1);
                                }
                            };
                        let handle =
                            match dirauth::dev_pg5_process::run_admin_da_process(config).await {
                                Ok(h) => h,
                                Err(e) => {
                                    eprintln!("[admin-da] {e}");
                                    std::process::exit(1);
                                }
                            };
                        let _ = tokio::signal::ctrl_c().await;
                        eprintln!("[admin-da] shutdown requested");
                        handle.abort();
                    }
                    _ => {
                        eprintln!("Usage: zero admin-da <keygen|start> ...");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(any(feature = "dev-fixtures", feature = "authority-live")))]
            {
                eprintln!(
                    "admin-da requires a build with --features dev-fixtures \
                     or --features authority-live"
                );
                std::process::exit(1);
            }
        }

        Some("trust-anchor") => {
            #[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
            {
                match args.get(2).map(String::as_str) {
                    Some("keygen") => {
                        let out = args
                            .windows(2)
                            .find(|w| w[0] == "--out")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let key_id = args
                            .windows(2)
                            .find(|w| w[0] == "--key-id")
                            .map(|w| w[1].clone());
                        let index: Option<u8> = args
                            .windows(2)
                            .find(|w| w[0] == "--index")
                            .and_then(|w| w[1].parse().ok());
                        match (out, key_id) {
                            (Some(out), Some(key_id)) => {
                                if let Err(e) = dirauth::dev_pg5_process::keygen(
                                    dirauth::dev_pg5_process::ROLE_TRUST_ANCHOR,
                                    key_id,
                                    index,
                                    &out,
                                ) {
                                    eprintln!("[trust-anchor keygen] {e}");
                                    std::process::exit(1);
                                }
                                println!(
                                    "wrote DEV_TEST_ONLY trust-anchor key material to {}",
                                    out.display()
                                );
                            }
                            _ => {
                                eprintln!("Usage: zero trust-anchor keygen --out <path> --key-id <id> [--index N]");
                                std::process::exit(1);
                            }
                        }
                    }
                    Some("run-once") => {
                        let config_path = args
                            .windows(2)
                            .find(|w| w[0] == "--config")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let Some(config_path) = config_path else {
                            eprintln!("Usage: zero trust-anchor run-once --config <path>");
                            std::process::exit(1);
                        };
                        let config =
                            match dirauth::dev_pg5_process::TrustAnchorConfig::load(&config_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            };
                        let now_unix = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let period = now_unix / 3600;
                        match dirauth::dev_pg5_process::run_trust_anchor_once(
                            config, period, now_unix,
                        )
                        .await
                        {
                            Ok((addr, doc, handle)) => {
                                println!(
                                    "[trust-anchor] DEV_TEST_ONLY — published period={} relays={} on {addr}",
                                    doc.period,
                                    doc.relays.len()
                                );
                                tokio::select! {
                                    _ = handle => {}
                                    _ = tokio::signal::ctrl_c() => {
                                        eprintln!("[trust-anchor] shutdown requested");
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("[trust-anchor] {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Some("start") => {
                        let config_path = args
                            .windows(2)
                            .find(|w| w[0] == "--config")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let interval_secs: u64 = args
                            .windows(2)
                            .find(|w| w[0] == "--interval-secs")
                            .and_then(|w| w[1].parse().ok())
                            .unwrap_or(10);
                        let Some(config_path) = config_path else {
                            eprintln!("Usage: zero trust-anchor start --config <path> [--interval-secs N]");
                            std::process::exit(1);
                        };
                        let config =
                            match dirauth::dev_pg5_process::TrustAnchorConfig::load(&config_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            };
                        tokio::select! {
                            r = dirauth::dev_pg5_process::run_trust_anchor_process(config, interval_secs) => {
                                if let Err(e) = r {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            }
                            _ = tokio::signal::ctrl_c() => {
                                eprintln!("[trust-anchor] shutdown requested");
                            }
                        }
                    }
                    Some("partial-sign") => {
                        let config_path = args
                            .windows(2)
                            .find(|w| w[0] == "--config")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let Some(config_path) = config_path else {
                            eprintln!("Usage: zero trust-anchor partial-sign --config <path>");
                            std::process::exit(1);
                        };
                        let config =
                            match dirauth::dev_pg5_process::TrustAnchorConfig::load(&config_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            };
                        match dirauth::dev_pg5_process::run_trust_anchor_partial_signing_process(
                            config,
                        )
                        .await
                        {
                            Ok(handle) => {
                                println!(
                                    "[trust-anchor] DEV_TEST_ONLY — serving GET /partial on {}",
                                    handle.partial_addr
                                );
                                tokio::signal::ctrl_c().await.ok();
                                eprintln!("[trust-anchor] shutdown requested");
                                handle.abort();
                            }
                            Err(e) => {
                                eprintln!("[trust-anchor] {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Some("merge-once") => {
                        let config_path = args
                            .windows(2)
                            .find(|w| w[0] == "--config")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let Some(config_path) = config_path else {
                            eprintln!(
                                "Usage: zero trust-anchor merge-once --config <path> [--period N]"
                            );
                            std::process::exit(1);
                        };
                        let config =
                            match dirauth::dev_pg5_process::TrustAnchorConfig::load(&config_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            };
                        let now_unix = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let period: u64 = args
                            .windows(2)
                            .find(|w| w[0] == "--period")
                            .and_then(|w| w[1].parse().ok())
                            .unwrap_or(now_unix / 3600);
                        match dirauth::dev_pg5_process::run_trust_anchor_merge_once(config, period)
                            .await
                        {
                            Ok((addr, doc, handle)) => {
                                println!(
                                    "[trust-anchor] DEV_TEST_ONLY — merged and published period={} relays={} on {addr}",
                                    doc.period,
                                    doc.relays.len()
                                );
                                tokio::select! {
                                    _ = handle => {}
                                    _ = tokio::signal::ctrl_c() => {
                                        eprintln!("[trust-anchor] shutdown requested");
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("[trust-anchor] {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Some("merge-start") => {
                        let config_path = args
                            .windows(2)
                            .find(|w| w[0] == "--config")
                            .map(|w| std::path::PathBuf::from(&w[1]));
                        let interval_secs: u64 = args
                            .windows(2)
                            .find(|w| w[0] == "--interval-secs")
                            .and_then(|w| w[1].parse().ok())
                            .unwrap_or(10);
                        let Some(config_path) = config_path else {
                            eprintln!("Usage: zero trust-anchor merge-start --config <path> [--interval-secs N]");
                            std::process::exit(1);
                        };
                        let config =
                            match dirauth::dev_pg5_process::TrustAnchorConfig::load(&config_path) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            };
                        tokio::select! {
                            r = dirauth::dev_pg5_process::run_trust_anchor_merge_process(config, interval_secs) => {
                                if let Err(e) = r {
                                    eprintln!("[trust-anchor] {e}");
                                    std::process::exit(1);
                                }
                            }
                            _ = tokio::signal::ctrl_c() => {
                                eprintln!("[trust-anchor] shutdown requested");
                            }
                        }
                    }
                    _ => {
                        eprintln!(
                            "Usage: zero trust-anchor <keygen|run-once|start|partial-sign|merge-once|merge-start> ..."
                        );
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(any(feature = "dev-fixtures", feature = "authority-live")))]
            {
                eprintln!(
                    "trust-anchor requires a build with --features dev-fixtures \
                     or --features authority-live"
                );
                std::process::exit(1);
            }
        }

        Some("relay-admission") => {
            #[cfg(any(feature = "dev-fixtures", feature = "authority-live"))]
            {
                use dirauth::relay_admission::RelayAdmissionRoster;

                let roster_path = args
                    .windows(2)
                    .find(|w| w[0] == "--roster")
                    .map(|w| std::path::PathBuf::from(&w[1]))
                    .unwrap_or_else(RelayAdmissionRoster::default_path);

                match args.get(2).map(String::as_str) {
                    Some("admit") => {
                        let fingerprint = args
                            .windows(2)
                            .find(|w| w[0] == "--fingerprint")
                            .map(|w| w[1].clone());
                        let label = args
                            .windows(2)
                            .find(|w| w[0] == "--label")
                            .map(|w| w[1].clone())
                            .unwrap_or_default();
                        let Some(fingerprint) = fingerprint else {
                            eprintln!(
                                "Usage: zero relay-admission admit --fingerprint <b2:...> [--label <text>] [--roster <path>]"
                            );
                            std::process::exit(1);
                        };
                        // Fail-closed roster load has one legitimate
                        // "missing" case here: first-ever admit on a
                        // brand-new roster file. Distinguish that from a
                        // present-but-corrupt file rather than silently
                        // overwriting either.
                        let mut roster = if roster_path.exists() {
                            match RelayAdmissionRoster::load(&roster_path) {
                                Ok(r) => r,
                                Err(e) => {
                                    eprintln!("[relay-admission] {e}");
                                    std::process::exit(1);
                                }
                            }
                        } else {
                            RelayAdmissionRoster::default()
                        };
                        let token = roster.admit(fingerprint.clone(), label);
                        if let Err(e) = roster.save(&roster_path) {
                            eprintln!(
                                "[relay-admission] failed to save roster to {}: {e}",
                                roster_path.display()
                            );
                            std::process::exit(1);
                        }
                        println!("[relay-admission] admitted {fingerprint}");
                        println!(
                            "[relay-admission] token (shown once — give to the relay operator, not recoverable from the roster file): {token}"
                        );
                        println!(
                            "[relay-admission] relay side: zero node submit-descriptor --admin-da <url> --token {token}"
                        );
                    }
                    Some("revoke") => {
                        let fingerprint = args
                            .windows(2)
                            .find(|w| w[0] == "--fingerprint")
                            .map(|w| w[1].clone());
                        let Some(fingerprint) = fingerprint else {
                            eprintln!(
                                "Usage: zero relay-admission revoke --fingerprint <b2:...> [--roster <path>]"
                            );
                            std::process::exit(1);
                        };
                        let mut roster = match RelayAdmissionRoster::load(&roster_path) {
                            Ok(r) => r,
                            Err(e) => {
                                eprintln!("[relay-admission] {e}");
                                std::process::exit(1);
                            }
                        };
                        if !roster.revoke(&fingerprint) {
                            eprintln!("[relay-admission] no roster entry found for {fingerprint}");
                            std::process::exit(1);
                        }
                        if let Err(e) = roster.save(&roster_path) {
                            eprintln!(
                                "[relay-admission] failed to save roster to {}: {e}",
                                roster_path.display()
                            );
                            std::process::exit(1);
                        }
                        println!("[relay-admission] revoked {fingerprint}");
                    }
                    Some("list") => {
                        let roster = match RelayAdmissionRoster::load(&roster_path) {
                            Ok(r) => r,
                            Err(e) => {
                                eprintln!("[relay-admission] {e}");
                                std::process::exit(1);
                            }
                        };
                        for e in &roster.entries {
                            println!(
                                "{}  revoked={}  label={:?}",
                                e.fingerprint, e.revoked, e.label
                            );
                        }
                    }
                    _ => {
                        eprintln!("Usage: zero relay-admission <admit|revoke|list> ...");
                        std::process::exit(1);
                    }
                }
            }
            #[cfg(not(any(feature = "dev-fixtures", feature = "authority-live")))]
            {
                eprintln!(
                    "relay-admission requires a build with --features dev-fixtures \
                     or --features authority-live"
                );
                std::process::exit(1);
            }
        }

        Some("client") => {
            let level = parse_level(args.get(2).map(String::as_str).unwrap_or("2"));
            client::run_client_with_directory(&level.as_u8().to_string(), &dir_url).await;
        }

        Some("demo") => {
            let level_str = args.get(2).map(String::as_str).unwrap_or("2");
            reset_directory().await;
            run_demo(level_str, &dir_url).await;
        }

        Some("transport") => {
            println!("── Pluggable Transport Self-Test ─────────────────────────");
            if transport::self_test() {
                println!("✓ All transports PASSED");
                println!();
                println!("Transport overview:");
                println!("  raw        L1/L2  — no obfuscation, max performance");
                println!("  obfs4-lite L3     — random noise, undetectable by DPI");
                println!("  tls-cover  L3     — looks like HTTPS, passes firewalls");
                println!("  http-cover manual — looks like web API traffic");
            } else {
                println!("✗ Transport self-test FAILED");
            }
        }

        Some("sphinx") => {
            let level_str = args.get(2).map(String::as_str).unwrap_or("3");
            let level = parse_level(level_str);
            // Run self-tests
            println!("── Transport self-test ───────────────────────────────────");
            if transport::self_test() {
                println!("✓ Transport self-test PASSED");
            } else {
                println!("✗ Transport self-test FAILED");
                return;
            }
            // Start nodes and run network demo
            start_local_nodes(level_str, &dir_url).await;
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            client::run_sphinx_demo(level).await;
        }

        Some("vpn") => {
            let level_str = args.get(2).map(String::as_str).unwrap_or("2");
            if !args.contains(&"--no-local-nodes".to_string()) {
                start_local_nodes(level_str, &dir_url).await;
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            vpn::run_vpn(level_str, &dir_url).await;
        }

        // ── Daemon mode ────────────────────────────────────────────────────
        Some("daemon") => {
            // Sub-commands for talking to a running daemon
            match args.get(2).map(String::as_str) {
                Some("--status") => {
                    daemon::print_status().await;
                }
                Some("--connect") => {
                    let level = args.get(3).and_then(|s| s.parse::<u8>().ok()).unwrap_or(2);
                    match daemon::send_command(ipc::DaemonCommand::Connect { level }).await {
                        Ok(r) if r.ok => println!("✓ Connected at L{}", level),
                        Ok(r) => eprintln!("✗ {}", r.error.unwrap_or_default()),
                        Err(e) => eprintln!("✗ {}", e),
                    }
                }
                Some("--disconnect") => {
                    match daemon::send_command(ipc::DaemonCommand::Disconnect).await {
                        Ok(r) if r.ok => println!("✓ Disconnected"),
                        Ok(r) => eprintln!("✗ {}", r.error.unwrap_or_default()),
                        Err(e) => eprintln!("✗ {}", e),
                    }
                }
                // No sub-command → start the daemon process
                _ => {
                    // Daemon needs local nodes unless external directory is used
                    if !args.contains(&"--no-local-nodes".to_string()) {
                        let level = args.get(2).and_then(|s| s.parse::<u8>().ok()).unwrap_or(2);
                        let level_str = level.to_string();
                        start_local_nodes(&level_str, &dir_url).await;
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    }
                    daemon::run_daemon(&dir_url).await;
                }
            }
        }

        // ── V3-native hidden services (ADR 0039, P4-7) ────────────────────
        Some("hs-serve") => {
            // zero hs-serve <intro_addr> --dir <url> [--pubkey-out <file>]
            let Some(intro) = args
                .get(2)
                .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
            else {
                eprintln!("usage: zero hs-serve <intro_addr> --dir <url> [--pubkey-out <file>] [--seed N]");
                std::process::exit(2);
            };
            let pubkey_out = args
                .windows(2)
                .find(|w| w[0] == "--pubkey-out")
                .map(|w| w[1].clone());
            let seed = args
                .windows(2)
                .find(|w| w[0] == "--seed")
                .and_then(|w| w[1].parse::<u8>().ok());
            #[cfg(feature = "dev-fixtures")]
            let identity = match seed {
                Some(n) => hidden_service::HsIdentity::from_seed(n),
                None => hidden_service::HsIdentity::generate(),
            };
            #[cfg(not(feature = "dev-fixtures"))]
            let identity = {
                if seed.is_some() {
                    eprintln!(
                        "[hs-serve] --seed requires a dev-fixtures build; using a fresh identity"
                    );
                }
                hidden_service::HsIdentity::generate()
            };
            if let Some(path) = &pubkey_out {
                let _ = std::fs::write(path, hex::encode(identity.dh_pubkey));
            }
            if let Err(e) = hs_v3_conn::serve(&dir_url, intro, identity).await {
                eprintln!("[hs-serve] {e}");
                std::process::exit(1);
            }
        }
        Some("hs-connect") => {
            // zero hs-connect <intro_addr> <rp_addr> <service_pubkey_hex> <request> --dir <url>
            let intro = args
                .get(2)
                .and_then(|a| a.parse::<std::net::SocketAddr>().ok());
            let rp = args
                .get(3)
                .and_then(|a| a.parse::<std::net::SocketAddr>().ok());
            let pk = args
                .get(4)
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            let request = args.get(5).cloned().unwrap_or_else(|| "ping".to_string());
            let (Some(intro), Some(rp), Some(pk)) = (intro, rp, pk) else {
                eprintln!("usage: zero hs-connect <intro_addr> <rp_addr> <service_pubkey_hex> <request> --dir <url>");
                std::process::exit(2);
            };
            match hs_v3_conn::connect(&dir_url, intro, rp, pk, request.as_bytes()).await {
                Ok(resp) => {
                    println!("[hs-connect] response: {}", String::from_utf8_lossy(&resp));
                }
                Err(e) => {
                    eprintln!("[hs-connect] {e}");
                    std::process::exit(1);
                }
            }
        }

        Some("dns") => match args.get(2).map(String::as_str) {
            Some("register") => dns_register(&args).await,
            Some("lookup") => dns_lookup(&args).await,
            Some("remove") => dns_remove(&args).await,
            _ => print_dns_usage(),
        },

        // ── Hidden service management ──────────────────────────────────────
        Some("service") => match args.get(2).map(String::as_str) {
            Some("start") => {
                let domain = match args.get(3) {
                    Some(d) => d.clone(),
                    None => {
                        eprintln!("Usage: zero service start <domain.zero> <port>");
                        return;
                    }
                };
                let port: u16 = match args.get(4).and_then(|s| s.parse().ok()) {
                    Some(p) => p,
                    None => {
                        eprintln!("Usage: zero service start <domain.zero> <port>");
                        return;
                    }
                };
                match daemon::send_command(ipc::DaemonCommand::ServiceStart {
                    domain: domain.clone(),
                    local_port: port,
                })
                .await
                {
                    Ok(r) if r.ok => {
                        if let Some(svcs) = r.services {
                            if let Some(s) = svcs.first() {
                                println!(
                                    "✓ Service started: {} → {} ({})",
                                    domain, s.onion_address, s.status
                                );
                            } else {
                                println!("✓ Service started: {}", domain); // privacy-ok: interactive CLI output of the operator's own service
                            }
                        } else {
                            println!("✓ Service started: {}", domain); // privacy-ok: interactive CLI output of the operator's own service
                        }
                    }
                    Ok(r) => eprintln!("✗ {}", r.error.unwrap_or_default()),
                    Err(e) => eprintln!("✗ {}", e),
                }
            }
            Some("stop") => {
                let domain = match args.get(3) {
                    Some(d) => d.clone(),
                    None => {
                        eprintln!("Usage: zero service stop <domain.zero>");
                        return;
                    }
                };
                match daemon::send_command(ipc::DaemonCommand::ServiceStop {
                    domain: domain.clone(),
                })
                .await
                {
                    Ok(r) if r.ok => println!("✓ Service stopped: {}", domain), // privacy-ok: interactive CLI output of the operator's own service
                    Ok(r) => eprintln!("✗ {}", r.error.unwrap_or_default()),
                    Err(e) => eprintln!("✗ {}", e),
                }
            }
            Some("list") => match daemon::send_command(ipc::DaemonCommand::ServiceList).await {
                Ok(r) if r.ok => match r.services {
                    Some(svcs) if !svcs.is_empty() => {
                        println!("Running hidden services:");
                        for s in &svcs {
                            println!(
                                "  {} → port {} | {} | {}",
                                s.domain, s.local_port, s.onion_address, s.status
                            );
                        }
                    }
                    _ => println!("No hidden services running."),
                },
                Ok(r) => eprintln!("✗ {}", r.error.unwrap_or_default()),
                Err(e) => eprintln!("✗ {}", e),
            },
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero service start <domain.zero> <local-port>");
                eprintln!("  zero service stop  <domain.zero>");
                eprintln!("  zero service list");
            }
        },

        // ── Decentralized directory commands ──────────────────────────────────
        Some("directory") => match args.get(2).map(String::as_str) {
            Some("status") => directory_status().await,
            Some("publish") => directory_publish().await,
            Some("lookup") => {
                let role = args.get(3).map(String::as_str).unwrap_or("guards");
                directory_lookup(role).await;
            }
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero directory status");
                eprintln!("  zero directory publish");
                eprintln!("  zero directory lookup guards|mixes|exits|directory");
            }
        },

        // ── Reputation commands ───────────────────────────────────────────────
        Some("reputation") => match args.get(2).map(String::as_str) {
            Some("status") => reputation_status(),
            Some("top") => {
                let role = args.get(3).map(String::as_str).unwrap_or("");
                reputation_top(role);
            }
            Some("reset") => reputation_reset(),
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero reputation status");
                eprintln!("  zero reputation top guards|mixes|exits");
                eprintln!("  zero reputation reset");
            }
        },

        // ── Accounting commands ───────────────────────────────────────────────
        Some("accounting") => match args.get(2).map(String::as_str) {
            Some("status") => accounting_status(),
            Some("usage") => accounting_usage(),
            Some("earnings") => accounting_earnings(),
            Some("top") => accounting_top(),
            Some("export") => accounting_export(),
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero accounting status");
                eprintln!("  zero accounting usage");
                eprintln!("  zero accounting earnings");
                eprintln!("  zero accounting top");
                eprintln!("  zero accounting export");
            }
        },

        // ── Node admission control ─────────────────────────────────────────────
        Some("admission") => match args.get(2).map(String::as_str) {
            Some("add") => {
                let token = args.get(3).cloned().unwrap_or_else(|| {
                    let t = admission::AdmissionConfig::generate_token();
                    println!("Generated token: {}", t);
                    t
                });
                let mut cfg = admission::AdmissionConfig::load();
                cfg.add_token(token.clone());
                cfg.enabled = true;
                if let Err(e) = cfg.save() {
                    eprintln!("error saving admission config: {}", e);
                    std::process::exit(1);
                }
                println!("admission: added token {}", token);
            }
            Some("remove") => {
                let token = args.get(3).map(String::as_str).unwrap_or("");
                let mut cfg = admission::AdmissionConfig::load();
                let removed = cfg.remove_token(token);
                if let Err(e) = cfg.save() {
                    eprintln!("error saving admission config: {}", e);
                    std::process::exit(1);
                }
                println!(
                    "admission: {} token {}",
                    if removed { "removed" } else { "not found" },
                    token
                );
            }
            Some("list") => {
                let cfg = admission::AdmissionConfig::load();
                println!("Admission enabled: {}", cfg.enabled);
                println!("Tokens ({}):", cfg.allowed_tokens.len());
                for t in &cfg.allowed_tokens {
                    println!("  {}", t);
                }
            }
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero admission add [token]");
                eprintln!("  zero admission remove <token>");
                eprintln!("  zero admission list");
            }
        },

        // ── zero doctor — production health check ─────────────────────────────
        Some("doctor") => {
            let checks = node_ops::run_doctor();
            node_ops::print_doctor_report(&checks);
            if !node_ops::doctor_passed(&checks) {
                std::process::exit(1);
            }
        }

        // ── zero metrics — operational metrics snapshot + metrics server (PC5) ─
        Some("metrics") => match args.get(2).map(String::as_str) {
            Some("serve") => {
                let port: u16 = args
                    .windows(2)
                    .find(|w| w[0] == "--port")
                    .and_then(|w| w[1].parse().ok())
                    .unwrap_or(metrics::DEFAULT_METRICS_PORT);
                let net_metrics = metrics::NetworkMetrics::new();
                if let Err(e) = metrics::start_metrics_server(port, net_metrics).await {
                    eprintln!("metrics server error: {}", e);
                    std::process::exit(1);
                }
            }
            _ => {
                let m = node_ops::collect_metrics();
                node_ops::print_metrics(&m);
            }
        },

        // ── zero backup — identity + config archive ───────────────────────────
        Some("backup") => {
            let output = args
                .windows(2)
                .find(|w| w[0] == "--output")
                .map(|w| std::path::PathBuf::from(&w[1]))
                .unwrap_or_else(node_ops::default_backup_path);
            if args.iter().any(|a| a == "--encrypt") {
                let pw = std::env::var("ZERO_BACKUP_PASSWORD").unwrap_or_else(|_| {
                    eprintln!("ZERO_BACKUP_PASSWORD not set; using empty password (insecure)");
                    String::new()
                });
                match node_ops::backup_encrypted(&output, &pw) {
                    Ok(n) => println!("✓ Encrypted {} file(s) to {}", n, output.display()),
                    Err(e) => {
                        eprintln!("✗ Encrypted backup failed: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                match node_ops::backup_to(&output) {
                    Ok(n) => println!("✓ Backed up {} file(s) to {}", n, output.display()),
                    Err(e) => {
                        eprintln!("✗ Backup failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }

        // ── zero restore — restore from backup archive ────────────────────────
        Some("restore") => {
            let path = match args.get(2) {
                Some(p) => std::path::PathBuf::from(p),
                None => {
                    eprintln!("Usage: zero restore <backup-file.json>");
                    std::process::exit(1);
                }
            };
            let password = std::env::var("ZERO_BACKUP_PASSWORD").ok();
            if password.is_some() || args.iter().any(|a| a == "--encrypted") {
                let pw = password.unwrap_or_default();
                match node_ops::restore_encrypted(&path, &pw) {
                    Ok(n) => println!("✓ Restored {} file(s) from {}", n, path.display()),
                    Err(e) => {
                        eprintln!("✗ Restore failed: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                match node_ops::restore_from(&path) {
                    Ok(n) => println!("✓ Restored {} file(s) from {}", n, path.display()),
                    Err(e) => {
                        eprintln!("✗ Restore failed: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }

        // ── zero recover — recovery workflow ──────────────────────────────────
        Some("recover") => {
            let path = match args.get(2) {
                Some(p) => std::path::PathBuf::from(p),
                None => {
                    eprintln!("Usage: zero recover <backup-file.json>");
                    std::process::exit(1);
                }
            };
            let password = std::env::var("ZERO_BACKUP_PASSWORD").ok();
            let report = node_ops::run_recovery(&path, password.as_deref());
            node_ops::print_recovery_report(&report);
            if !report.passed() {
                std::process::exit(1);
            }
        }

        // ── Release signing ────────────────────────────────────────────────────
        Some("release") => match args.get(2).map(String::as_str) {
            Some("keygen") => {
                match release_manager::generate_and_save_signing_key() {
                    Ok((_, pubkey_hex)) => {
                        println!("Release signing key generated and saved.");
                        println!("Public key (set as ZERO_RELEASE_PUBKEY or use 'zero release configure'):");
                        println!("  {}", pubkey_hex);
                        println!();
                        println!("To persist this key for release verification:");
                        println!("  zero release configure --pubkey {}", pubkey_hex);
                    }
                    Err(e) => {
                        eprintln!("error: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            Some("sign") => {
                let version = args
                    .windows(2)
                    .find(|w| w[0] == "--version")
                    .map(|w| w[1].as_str())
                    .unwrap_or("0.0.0-dev");
                let sk = match release_manager::load_persistent_signing_key() {
                    Some(k) => {
                        println!(
                            "Signing with persistent key: {}",
                            hex::encode(k.verifying_key().to_bytes())
                        );
                        k
                    }
                    None => {
                        use rand::rngs::OsRng;
                        let k = ed25519_dalek::SigningKey::generate(&mut OsRng);
                        println!(
                            "Signing with ephemeral key (run 'zero release keygen' to persist): {}",
                            hex::encode(k.verifying_key().to_bytes())
                        );
                        k
                    }
                };
                let dir = std::path::Path::new(".");
                match release_signing::build_manifest(version, &[], &sk) {
                    Ok((manifest, sig)) => {
                        if let Err(e) = release_signing::save_release(&manifest, &sig, dir) {
                            eprintln!("error: {}", e);
                            std::process::exit(1);
                        }
                        println!("release.json + release.sig written to current directory");
                    }
                    Err(e) => {
                        eprintln!("error: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            Some("configure") => {
                let release_url = args
                    .windows(2)
                    .find(|w| w[0] == "--url")
                    .map(|w| w[1].as_str());
                let release_pubkey = args
                    .windows(2)
                    .find(|w| w[0] == "--pubkey")
                    .map(|w| w[1].as_str());
                if release_url.is_none() && release_pubkey.is_none() {
                    eprintln!("Usage: zero release configure [--url <URL>] [--pubkey <HEX>]");
                    std::process::exit(1);
                }
                match release_manager::save_release_configuration(release_url, release_pubkey) {
                    Ok(_) => {
                        if let Some(u) = release_url {
                            println!("Release URL configured: {}", u);
                        }
                        if let Some(p) = release_pubkey {
                            println!("Trusted signing pubkey configured: {}", p);
                        }
                        println!("Saved to release.toml");
                    }
                    Err(e) => {
                        eprintln!("error: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            Some("verify") => {
                let dir = std::path::Path::new(".");
                match release_signing::verify_release(dir) {
                    Ok(m) => {
                        println!(
                            "VERIFIED: version={} files={} signer={}...",
                            m.version,
                            m.files.len(),
                            &m.signer_pk[..16]
                        );
                    }
                    Err(e) => {
                        eprintln!("FAILED: {}", e);
                        std::process::exit(1);
                    }
                }
            }
            Some("check") => {
                let channel = release_manager::get_channel();
                println!("Checking for updates on channel: {}", channel.as_str());
                let url_src = if std::env::var("ZERO_RELEASE_URL").is_ok() {
                    "ZERO_RELEASE_URL env var"
                } else if release_manager::load_channel_config().release_url.is_some() {
                    "release.toml"
                } else {
                    "not configured"
                };
                println!("Release URL source: {}", url_src);
                match release_manager::check_for_update(&channel).await {
                    Ok(Some(m)) => println!(
                        "Update available: {} (current: {})",
                        m.version,
                        env!("CARGO_PKG_VERSION")
                    ),
                    Ok(None) => println!("Already on latest version or no release URL configured"),
                    Err(e) => eprintln!("Check failed: {}", e),
                }
            }
            Some("channel") => {
                let ch_str = args.get(3).map(String::as_str).unwrap_or("stable");
                match release_manager::ReleaseChannel::from_str(ch_str) {
                    Some(ch) => match release_manager::set_channel(&ch) {
                        Ok(_) => println!("Release channel set to: {}", ch.as_str()),
                        Err(e) => eprintln!("error: {}", e),
                    },
                    None => eprintln!("Unknown channel '{}'. Use: stable, beta, dev", ch_str),
                }
            }
            Some("status") => {
                let status = release_manager::build_release_status_report();
                release_manager::print_release_status(&status);
            }
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero release keygen");
                eprintln!("  zero release sign [--version X.Y.Z]");
                eprintln!("  zero release verify");
                eprintln!("  zero release check");
                eprintln!("  zero release configure --url <URL> [--pubkey <HEX>]");
                eprintln!("  zero release channel stable|beta|dev");
                eprintln!("  zero release status");
            }
        },

        // ── zero network — network validation and metrics ──────────────────────
        Some("network") => match args.get(2).map(String::as_str) {
            Some("validate") => {
                // G5: live validation — makes actual TCP connections
                let report = network_validation::run_live_network_validation().await;
                network_validation::print_validation_report(&report);
                if !report.all_passed() {
                    std::process::exit(1);
                }
            }
            Some("metrics") => {
                let m = network_validation::collect_alpha_metrics();
                network_validation::print_alpha_metrics(&m);
            }
            Some("status") => {
                network_status::print_network_status();
            }
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero network validate");
                eprintln!("  zero network metrics");
                eprintln!("  zero network status");
            }
        },

        // ── zero ops — R18 operational validation ─────────────────────────────
        // ── zero monitor — Prometheus metrics server ──────────────────────────
        Some("monitor") => {
            let port: u16 = args
                .windows(2)
                .find(|w| w[0] == "--port")
                .and_then(|w| w[1].parse().ok())
                .unwrap_or(node_monitor::DEFAULT_MONITOR_PORT);
            let m = node_monitor::NodeMetrics::new();
            if let Err(e) = node_monitor::start_monitor(port, m).await {
                eprintln!("monitor error: {}", e);
                std::process::exit(1);
            }
        }

        Some("ops") => match args.get(2).map(String::as_str) {
            Some("validate") => {
                let assessment = operational_monitor::run_ops_assessment().await;
                operational_monitor::print_ops_assessment(&assessment);
                if assessment
                    .reports
                    .iter()
                    .any(|r| r.status == operational_monitor::OpsStatus::Fail)
                {
                    std::process::exit(1);
                }
            }
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero ops validate");
            }
        },

        // ── zero validate — live network validation (R17) ─────────────────────
        Some("validate") => match args.get(2).map(String::as_str) {
            Some("alpha") => {
                let assessment = alpha_validation::run_alpha_validation().await;
                alpha_validation::print_alpha_assessment(&assessment);
                if !assessment.overall_ready {
                    std::process::exit(1);
                }
            }
            _ => {
                eprintln!("Usage:");
                eprintln!("  zero validate alpha");
            }
        },

        _ => print_usage(),
    }
}

/// Print bootstrap cache stats — no daemon required.
async fn directory_status() {
    let cache = bootstrap::BootstrapCache::load();
    println!("Bootstrap cache: ~/.zero_protocol/bootstrap.cache");
    println!("  Total entries:  {}", cache.entries.len());
    let fresh = cache.peer_addresses();
    println!("  Fresh (<24h):   {}", fresh.len());
    println!("  Stale:          {}", cache.entries.len() - fresh.len());
    if !fresh.is_empty() {
        println!("  Fresh peers:");
        for addr in &fresh {
            println!("    {}", addr);
        }
    }
}

/// Send DirectoryPublish IPC command to the running daemon.
async fn directory_publish() {
    match daemon::send_command(ipc::DaemonCommand::DirectoryPublish).await {
        Ok(r) if r.ok => println!("✓ DirectoryPublish sent to daemon"),
        Ok(r) => eprintln!("✗ {}", r.error.unwrap_or_default()),
        Err(e) => eprintln!("✗ {}", e),
    }
}

/// Create a temporary DHT client, bootstrap, then discover nodes for the given role.
async fn directory_lookup(role: &str) {
    use std::sync::Arc;

    let zero_cfg = config::ZeroConfig::load();
    let metrics = bootstrap::DirectoryMetrics::new();

    // Create a temporary DHT client
    let tmp_sk = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
    let (xpk, _) = crypto::generate_keypair();
    let spk: [u8; 32] = tmp_sk.verifying_key().to_bytes();
    let desc =
        dht::NodeDescriptor::create("127.0.0.1:0".into(), spk, xpk, dht::NodeRole::Mix, &tmp_sk);
    let dht_client = match dht::DhtNode::new_client(desc).await {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("✗ DHT init failed: {}", e);
            return;
        }
    };
    {
        let dc = dht_client.clone();
        tokio::spawn(dc.run());
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let br = bootstrap::bootstrap_network(&dht_client, &zero_cfg, &metrics).await;
    eprintln!(
        "[directory] Bootstrap: {} peers via {}",
        br.peer_count, br.source
    );

    if br.peer_count == 0 {
        eprintln!("✗ No DHT peers — cannot perform lookup");
        return;
    }

    let lookup_role = match role {
        "guards" | "guard" => "guard",
        "mixes" | "mix" => "mix",
        "exits" | "exit" => "exit",
        "directory" => {
            // Special: resolve directory.zero
            use zero_dns::{dht_key_for_domain, ZeroDnsType};
            let key = dht_key_for_domain("directory.zero");
            let records = dht_client.iterative_find_value(key).await;
            let ads: Vec<node_ads::NodeAd> = records
                .iter()
                .filter(|r| r.record_type == ZeroDnsType::NodeAd)
                .filter_map(node_ads::NodeAd::from_dns_record)
                .filter(|ad| ad.verify() && !ad.is_expired())
                .collect();
            println!("directory.zero: {} node(s)", ads.len());
            for ad in &ads {
                println!("  {} role={} ts={}", ad.address, ad.role, ad.timestamp);
            }
            return;
        }
        _ => {
            eprintln!(
                "Unknown role '{}'. Use: guards, mixes, exits, directory",
                role
            );
            return;
        }
    };

    let ads = node_ads::discover_nodes(&dht_client, lookup_role).await;
    println!("{}: {} node(s)", role, ads.len());
    for ad in &ads {
        println!(
            "  {} role={} pk={}",
            ad.address,
            ad.role,
            hex::encode(&ad.signing_pk[..8])
        );
    }
}

fn reputation_status() {
    let store = crate::reputation::ReputationStore::load();
    let total = store.entries.len();
    let blacklisted = store.blacklisted_count();
    println!("Reputation store: ~/.zero_protocol/reputation.db");
    println!("  Total entries:    {}", total);
    println!("  Blacklisted:      {}", blacklisted);
    println!("  Top 5 (all roles):");
    for (addr, score) in store.top_by_role("", 5) {
        let e = store.entry(&addr);
        let role = e.map(|e| e.metrics.role.as_str()).unwrap_or("?");
        let bl = if store.is_blacklisted(&addr) {
            " [BLACKLISTED]"
        } else {
            ""
        };
        println!("    {:<40} score={:>6.1}  role={}{}", addr, score, role, bl);
    }
}

fn reputation_top(role: &str) {
    let store = crate::reputation::ReputationStore::load();
    let label = if role.is_empty() { "all" } else { role };
    println!("Top 10 nodes — role: {}", label);
    for (addr, score) in store.top_by_role(role, 10) {
        let e = store.entry(&addr);
        let metrics = e.map(|e| &e.metrics);
        let (builds, successes, failures) = metrics
            .map(|m| (m.circuit_builds, m.circuit_successes, m.circuit_failures))
            .unwrap_or((0, 0, 0));
        let bl = if store.is_blacklisted(&addr) {
            " [BL]"
        } else {
            ""
        };
        println!(
            "  {:<40} score={:>6.1}  builds={} ok={} fail={}{}",
            addr, score, builds, successes, failures, bl
        );
    }
}

fn reputation_reset() {
    let mut path = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(".zero_protocol");
    path.push("reputation.db");
    match std::fs::remove_file(&path) {
        Ok(_) => println!("Reputation store reset: {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("No reputation store found at {}", path.display());
        }
        Err(e) => eprintln!("Failed to remove {}: {}", path.display(), e),
    }
}

fn accounting_status() {
    let mut store = accounting::AccountingStore::load("local");
    store.update_uptime();
    store.refresh_earnings();
    store.print_status();
}

fn accounting_usage() {
    let store = accounting::AccountingStore::load("local");
    store.print_usage();
}

fn accounting_earnings() {
    let mut store = accounting::AccountingStore::load("local");
    store.refresh_earnings();
    store.print_earnings();
}

fn accounting_top() {
    // Phase 6: top is a future directory integration feature.
    // For now, shows local node's contribution score and earnings.
    let mut store = accounting::AccountingStore::load("local");
    store.update_uptime();
    store.refresh_earnings();
    let e = &store.snapshot.earnings;
    let c = &store.snapshot.contribution;
    println!("Local node contribution:");
    println!("  contribution_score: {:.1}/100", c.score);
    println!("  earned_units:       {}", e.earned_units);
    println!("  net_units:          {}", e.net_units());
    println!("  (zero accounting top shows local node only — directory integration in Release 9)");
}

fn accounting_export() {
    let store = accounting::AccountingStore::load("local");
    println!("{}", store.export_json());
}

async fn reset_directory() {
    // Kill stale nodes AND directory server, reset DB, restart directory
    let _ = std::process::Command::new("pkill")
        .args(["-9", "-f", "zero_directory"])
        .output();
    let _ = std::process::Command::new("pkill")
        .args(["-9", "-f", "zero daemon"])
        .output();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    for db in &[
        "../zero_directory/directory.db",
        "../zero_directory/directory.db-shm",
        "../zero_directory/directory.db-wal",
    ] {
        let _ = std::fs::remove_file(db);
    }
    // Restart directory server fresh
    std::process::Command::new("cargo")
        .args(["run"])
        .current_dir("../zero_directory")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
}

async fn start_local_nodes(level_str: &str, dir_url: &str) {
    let level = parse_level(level_str);
    let addrs: Vec<(&str, PrivacyLevel)> = match level {
        PrivacyLevel::L1Direct => vec![("127.0.0.1:9001", level)],
        PrivacyLevel::L2MultiHop => vec![
            ("127.0.0.1:9001", level),
            ("127.0.0.1:9002", level),
            ("127.0.0.1:9003", level),
        ],
        PrivacyLevel::L3SelectiveMix => vec![
            ("127.0.0.1:9001", level),
            ("127.0.0.1:9002", level),
            ("127.0.0.1:9003", level),
            ("127.0.0.1:9004", level),
        ],
    };
    let dir = dir_url.to_string();
    for (i, (addr, lvl)) in addrs.iter().enumerate() {
        let a = addr.to_string();
        let d = dir.clone();
        let lvl = *lvl;
        let n = addrs.len();
        let node_type = if n == 1 {
            "exit"
        } else if i == 0 {
            "guard"
        } else if i == n - 1 {
            "exit"
        } else if lvl == PrivacyLevel::L3SelectiveMix {
            "mix"
        } else {
            "relay"
        }
        .to_string();
        tokio::spawn(async move {
            node_loop::run_node_typed(&a, lvl, &d, &node_type).await;
        });
    }
}

async fn run_demo(level_str: &str, dir_url: &str) {
    let level = parse_level(level_str);
    println!("╔═══════════════════════════════════════════════════");
    println!("║  Zero Protocol — in-process demo");
    println!("╚═══════════════════════════════════════════════════");
    start_local_nodes(level_str, dir_url).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    client::run_client_with_directory(level_str, dir_url).await;
    let wait = level.max_mix_delay() * 4 + std::time::Duration::from_secs(2);
    tokio::time::sleep(wait).await;
}

async fn node_upgrade(args: &[String]) {
    let version = env!("CARGO_PKG_VERSION");
    println!("Zero Protocol Node Upgrade");
    println!("  Current version: {}", version);

    if args.iter().any(|a| a == "--rollback") {
        match node_ops::restore_rollback() {
            Ok(_) => println!("✓ Rollback complete — restart the node to apply"),
            Err(e) => {
                eprintln!("✗ Rollback failed: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    if args.iter().any(|a| a == "--check") {
        println!("  Rollback available: {}", node_ops::rollback_available());
        // In production: check release URL for newer version
        println!("  Update check: set ZERO_UPGRADE_URL to enable network check");
        return;
    }

    // Full upgrade flow
    println!("  Step 1: Creating rollback point...");
    match node_ops::create_rollback_point() {
        Ok(p) => println!("  ✓ Rollback saved: {}", p.display()),
        Err(e) => {
            eprintln!("  ✗ Cannot create rollback point: {}", e);
            std::process::exit(1);
        }
    }

    let upgrade_url = std::env::var("ZERO_UPGRADE_URL").unwrap_or_default();
    if upgrade_url.is_empty() {
        // Use channel-based release manager
        let channel = release_manager::get_channel();
        println!(
            "  Step 2: Checking {} channel for updates...",
            channel.as_str()
        );
        match release_manager::download_and_install(&channel).await {
            Ok(v) => println!("  ✓ Upgraded to version {} — restart to apply", v),
            Err(e) => {
                eprintln!("  ✗ Upgrade failed: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    println!("  Step 2: Downloading from {}...", upgrade_url);
    match node_ops::atomic_binary_replace(b"") {
        Ok(_) => println!("  ✓ Binary replaced — restart the node to apply"),
        Err(e) => {
            eprintln!("  ✗ Upgrade failed: {}", e);
            eprintln!("  Rolling back...");
            let _ = node_ops::restore_rollback();
            std::process::exit(1);
        }
    }
}

fn parse_level(s: &str) -> PrivacyLevel {
    PrivacyLevel::parse_level(s).unwrap_or(PrivacyLevel::L2MultiHop)
}

fn print_node_usage() {
    eprintln!("\nUsage:");
    eprintln!("  zero node <bind_addr> [level] [--type guard|mix|exit] [--dir <url>] [--monitor-port <port>]");
    eprintln!("  zero node install --type <guard|mix|exit> --bind <ip:port>");
    eprintln!("  zero node upgrade [--check | --rollback]");
    eprintln!("  zero node register");
    eprintln!(
        "  zero node submit-descriptor --admin-da <url> [--token <admission-token>]   (requires --features dev-fixtures or authority-live)\n"
    );
}

fn print_dns_usage() {
    eprintln!("\nZero DNS commands:\n");
    eprintln!("  zero dns register <domain> <type> <value> [--ttl <secs>]");
    eprintln!("  zero dns lookup   <domain> [--type <type>]");
    eprintln!("  zero dns remove   <domain> <type>\n");
    eprintln!("Types: A  AAAA  CNAME  TXT  MX  SRV");
    eprintln!("Example: zero dns register wallet.zero A 10.7.0.100\n");
}

fn load_or_generate_dns_key() -> ed25519_dalek::SigningKey {
    use ed25519_dalek::SigningKey;
    let mut path = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    path.push(".zero_protocol");
    path.push("dns_signing.key");

    if let Ok(data) = std::fs::read(&path) {
        // Try key_protect.rs unprotect first
        let raw = if key_protect::is_protected(&data) {
            key_protect::unprotect(&data).unwrap_or_else(|| data.clone())
        } else {
            data.clone()
        };
        // Expect 32-byte raw key
        if raw.len() == 32 {
            let bytes: [u8; 32] = raw.try_into().unwrap_or([0u8; 32]);
            return SigningKey::from_bytes(&bytes);
        }
        // 64 hex chars
        if raw.len() == 64 {
            if let Ok(hex_decoded) = hex::decode(&raw) {
                if hex_decoded.len() == 32 {
                    let bytes: [u8; 32] = hex_decoded.try_into().unwrap();
                    return SigningKey::from_bytes(&bytes);
                }
            }
        }
    }

    // Generate new key
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let _ = std::fs::create_dir_all(path.parent().unwrap());

    let raw = sk.to_bytes();
    let to_write = key_protect::protect(&raw).unwrap_or_else(|| raw.to_vec());
    if let Err(e) = std::fs::write(&path, &to_write) {
        eprintln!("[dns] warning: could not save key: {}", e);
    } else {
        eprintln!("[dns] generated new signing key -> {}", path.display());
        eprintln!(
            "[dns] owner pubkey: {}",
            hex::encode(sk.verifying_key().to_bytes())
        );
    }
    sk
}

async fn dns_register(args: &[String]) {
    // Parse: zero dns register <domain> <type> <value> [--ttl N]
    let domain = match args.get(3) {
        Some(d) => d.clone(),
        None => {
            print_dns_usage();
            return;
        }
    };
    let type_str = match args.get(4) {
        Some(t) => t.clone(),
        None => {
            print_dns_usage();
            return;
        }
    };
    let value = match args.get(5) {
        Some(v) => v.clone(),
        None => {
            print_dns_usage();
            return;
        }
    };
    let ttl: u32 = args
        .windows(2)
        .find(|w| w[0] == "--ttl")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(3600);

    let record_type = match zero_dns::ZeroDnsType::from_str(&type_str) {
        Some(t) => t,
        None => {
            eprintln!("Unknown record type: {}", type_str);
            return;
        }
    };

    let domain_norm = zero_dns::ZeroDnsRecord::normalize_domain(&domain);
    if !domain_norm.ends_with(zero_dns::DNS_DOMAIN_SUFFIX) {
        eprintln!("error: domain must end with .zero (got: {})", domain_norm);
        return;
    }
    if zero_dns::is_reserved_domain(&domain_norm) {
        eprintln!("error: '{}' is a reserved system domain", domain_norm);
        return;
    }

    // Step 1: lookup current version via daemon IPC
    let current_version = match daemon::send_command(ipc::DaemonCommand::DnsLookup {
        domain: domain_norm.clone(),
        record_type: Some(type_str.clone()),
    })
    .await
    {
        Ok(r) if r.ok => r
            .records
            .as_ref()
            .and_then(|recs| recs.iter().map(|r| r.version).max())
            .unwrap_or(0),
        _ => 0,
    };

    let sk = load_or_generate_dns_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut record = zero_dns::ZeroDnsRecord {
        version: current_version + 1,
        domain: domain_norm.clone(),
        record_type,
        value: value.clone(),
        ttl: ttl.clamp(zero_dns::DNS_TTL_MIN, zero_dns::DNS_TTL_MAX),
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    record.sign(&sk);

    match daemon::send_command(ipc::DaemonCommand::DnsPublish {
        signed_record: record.serialize(),
    })
    .await
    {
        Ok(r) if r.ok => {
            println!(
                "registered: {} {} {} (ttl={}s, v{})",
                domain_norm, type_str, value, record.ttl, record.version
            );
        }
        Ok(r) => eprintln!("error: {}", r.error.unwrap_or_default()),
        Err(e) => eprintln!("IPC error: {}", e),
    }
}

async fn dns_lookup(args: &[String]) {
    // Parse: zero dns lookup <domain> [--type T]
    let domain = match args.get(3) {
        Some(d) => d.clone(),
        None => {
            print_dns_usage();
            return;
        }
    };
    let record_type = args
        .windows(2)
        .find(|w| w[0] == "--type")
        .map(|w| w[1].clone());

    match daemon::send_command(ipc::DaemonCommand::DnsLookup {
        domain: domain.clone(),
        record_type,
    })
    .await
    {
        Ok(r) if r.ok => {
            let records = r.records.unwrap_or_default();
            if records.is_empty() {
                println!("no records found for {}", domain); // privacy-ok: interactive CLI answer to the user's own lookup
            } else {
                for rec in &records {
                    println!(
                        "{}\t{}\t{}\tttl={} expires_in={}s v{}",
                        rec.domain,
                        rec.record_type,
                        rec.value,
                        rec.ttl,
                        rec.expires_in,
                        rec.version
                    );
                }
            }
        }
        Ok(r) => eprintln!("error: {}", r.error.unwrap_or_default()),
        Err(e) => eprintln!("IPC error: {}", e),
    }
}

async fn dns_remove(args: &[String]) {
    // Parse: zero dns remove <domain> <type>
    let domain = match args.get(3) {
        Some(d) => d.clone(),
        None => {
            print_dns_usage();
            return;
        }
    };
    let type_str = match args.get(4) {
        Some(t) => t.clone(),
        None => {
            print_dns_usage();
            return;
        }
    };
    let record_type = match zero_dns::ZeroDnsType::from_str(&type_str) {
        Some(t) => t,
        None => {
            eprintln!("Unknown record type: {}", type_str);
            return;
        }
    };

    let domain_norm = zero_dns::ZeroDnsRecord::normalize_domain(&domain);

    // Get current version first
    let current_version = match daemon::send_command(ipc::DaemonCommand::DnsLookup {
        domain: domain_norm.clone(),
        record_type: Some(type_str.clone()),
    })
    .await
    {
        Ok(r) if r.ok => r
            .records
            .as_ref()
            .and_then(|recs| recs.iter().map(|r| r.version).max())
            .unwrap_or(0),
        _ => 0,
    };

    let sk = load_or_generate_dns_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut tombstone = zero_dns::ZeroDnsRecord {
        version: current_version + 1,
        domain: domain_norm.clone(),
        record_type,
        value: String::new(),
        ttl: 0,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    tombstone.sign(&sk);

    match daemon::send_command(ipc::DaemonCommand::DnsRemove {
        signed_tombstone: tombstone.serialize(),
    })
    .await
    {
        Ok(r) if r.ok => println!("removed {} {}", domain_norm, type_str),
        Ok(r) => eprintln!("error: {}", r.error.unwrap_or_default()),
        Err(e) => eprintln!("IPC error: {}", e),
    }
}

fn print_usage() {
    eprintln!("\nZero Protocol\n");
    eprintln!("  cargo run -- demo   <level>          ← one terminal test");
    eprintln!("  cargo run -- node   <addr> [level]   ← standalone node");
    eprintln!("  cargo run -- client <level>          ← test client");
    eprintln!("  sudo cargo run -- vpn <level>        ← VPN mode\n");
    eprintln!("  sudo zero daemon                     ← start background daemon");
    eprintln!("  zero daemon --status                 ← show status");
    eprintln!("  zero daemon --connect 2              ← connect at L2");
    eprintln!("  zero daemon --disconnect             ← disconnect\n");
    eprintln!("Levels:  1/l1  2/l2  3/l3  4/l4\n");
}
