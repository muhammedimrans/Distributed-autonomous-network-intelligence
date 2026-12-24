//! The module tree. Each file lives in the directory of its layer; `lib.rs` re-exports the modules at
//! the crate root, so `crate::daemon`, `crate::wire_cell` and so on are the names used everywhere.

// ── client_runtime ──────────────────────────────────────────────
#[path = "client_runtime/containment.rs"]
pub mod containment;
#[path = "client_runtime/daemon.rs"]
pub mod daemon;
#[path = "client_runtime/dns.rs"]
pub mod dns;
#[path = "client_runtime/ipc.rs"]
pub mod ipc;
#[path = "client_runtime/nat.rs"]
pub mod nat;
#[path = "client_runtime/socks5.rs"]
pub mod socks5;
#[path = "client_runtime/socks5_resolve.rs"]
pub mod socks5_resolve;
#[path = "client_runtime/stun.rs"]
pub mod stun;
#[path = "client_runtime/tun.rs"]
pub mod tun;
#[cfg(target_os = "windows")]
#[path = "client_runtime/tun_windows.rs"]
pub mod tun_windows;

#[path = "cli.rs"]
pub mod cli;
#[path = "config.rs"]
pub mod config;
#[path = "crypto.rs"]
pub mod crypto;
#[cfg(test)]
#[path = "deep_tests.rs"]
pub mod deep_tests;
#[path = "dirauth/mod.rs"]
pub mod dirauth;
#[path = "ip_pkt.rs"]
pub mod ip_pkt;
#[cfg(test)]
#[path = "level_tests.rs"]
pub mod level_tests;
#[path = "obs.rs"]
pub mod obs;
#[path = "packet.rs"]
pub mod packet;
#[path = "url_validation.rs"]
pub mod url_validation;

// ── dirauth ─────────────────────────────────────────────────────
#[cfg(feature = "dev-fixtures")]
#[path = "dirauth/dev_consensus_service.rs"]
pub mod dev_consensus_service;

// ── discovery ───────────────────────────────────────────────────
#[path = "discovery/bootstrap.rs"]
pub mod bootstrap;
#[path = "discovery/bootstrap_registry.rs"]
pub mod bootstrap_registry;
#[path = "discovery/dht.rs"]
pub mod dht;
#[path = "discovery/node_ads.rs"]
pub mod node_ads;
#[path = "discovery/zero_dns.rs"]
pub mod zero_dns;

// ── hs ──────────────────────────────────────────────────────────
#[path = "hs/hidden_service.rs"]
pub mod hidden_service;
#[path = "hs/hs_client.rs"]
pub mod hs_client;
#[path = "hs/hs_control.rs"]
pub mod hs_control;
#[path = "hs/hs_relay_v3.rs"]
pub mod hs_relay_v3;
#[path = "hs/hs_v3.rs"]
pub mod hs_v3;
#[path = "hs/hs_v3_conn.rs"]
pub mod hs_v3_conn;
#[path = "hs/intro_point.rs"]
pub mod intro_point;
#[path = "hs/rendezvous.rs"]
pub mod rendezvous;

// ── identity ────────────────────────────────────────────────────
#[path = "identity/admission.rs"]
pub mod admission;
#[path = "identity/descriptor.rs"]
pub mod descriptor;
#[path = "identity/key_protect.rs"]
pub mod key_protect;
#[path = "identity/relay_publish.rs"]
pub mod relay_publish;

// ── ops ─────────────────────────────────────────────────────────
#[path = "ops/accounting.rs"]
pub mod accounting;
#[path = "ops/enrollment.rs"]
pub mod enrollment;
#[path = "ops/node_install.rs"]
pub mod node_install;
#[path = "ops/node_monitor.rs"]
pub mod node_monitor;
#[path = "ops/node_ops.rs"]
pub mod node_ops;
#[path = "ops/release_manager.rs"]
pub mod release_manager;
#[path = "ops/release_signing.rs"]
pub mod release_signing;

// ── path ────────────────────────────────────────────────────────
#[path = "path/directory.rs"]
pub mod directory;
#[path = "path/guard.rs"]
pub mod guard;
#[path = "path/net_prefix.rs"]
pub mod net_prefix;
#[path = "path/path_selection.rs"]
pub mod path_selection;
#[path = "path/privacy.rs"]
pub mod privacy;
#[path = "path/reputation.rs"]
pub mod reputation;
#[path = "path/traffic_shaping.rs"]
pub mod traffic_shaping;

// ── relay ───────────────────────────────────────────────────────
#[path = "relay/circuit.rs"]
pub mod circuit;
#[path = "relay/forwarder.rs"]
pub mod forwarder;
#[path = "relay/mix_local.rs"]
pub mod mix_local;
#[path = "relay/node_loop.rs"]
pub mod node_loop;
#[path = "relay/reply.rs"]
pub mod reply;

// ── transports ──────────────────────────────────────────────────
#[path = "transports/guard_link.rs"]
pub mod guard_link;
#[path = "transports/tls_transport.rs"]
pub mod tls_transport;
#[path = "transports/transport.rs"]
pub mod transport;

// ── v3 ──────────────────────────────────────────────────────────
#[path = "v3/bwd_reassembly.rs"]
pub mod bwd_reassembly;
#[path = "v3/circuit_control.rs"]
pub mod circuit_control;
#[path = "v3/consensus_fetch.rs"]
pub mod consensus_fetch;
#[path = "v3/consensus_index.rs"]
pub mod consensus_index;
#[path = "v3/consensus_params.rs"]
pub mod consensus_params;
#[path = "v3/emission.rs"]
pub mod emission;
#[path = "v3/handshake_codec.rs"]
pub mod handshake_codec;
#[path = "v3/handshake_engine.rs"]
pub mod handshake_engine;
#[path = "v3/handshake_runtime.rs"]
pub mod handshake_runtime;
#[path = "v3/kdf.rs"]
pub mod kdf;
#[path = "v3/mtu.rs"]
pub mod mtu;
#[path = "v3/onion_bwd.rs"]
pub mod onion_bwd;
#[path = "v3/onion_fwd.rs"]
pub mod onion_fwd;
#[path = "v3/replay.rs"]
pub mod replay;
#[path = "v3/retry.rs"]
pub mod retry;
#[path = "v3/transcript.rs"]
pub mod transcript;
#[path = "v3/epoch.rs"]
pub mod v3_epoch;
#[path = "v3/wire_cell.rs"]
pub mod wire_cell;
