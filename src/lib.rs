#[path = "ops/accounting.rs"]
pub mod accounting;
#[path = "identity/admission.rs"]
pub mod admission;
#[path = "ops/alpha_validation.rs"]
pub mod alpha_validation;
#[path = "discovery/bootstrap.rs"]
pub mod bootstrap;
#[path = "discovery/bootstrap_registry.rs"]
pub mod bootstrap_registry;
#[path = "transports/bridge.rs"]
pub mod bridge;
#[path = "v3/bwd_reassembly.rs"]
pub mod bwd_reassembly;
#[path = "identity/cert.rs"]
pub mod cert;
#[path = "v3/circuit_control.rs"]
pub mod circuit_control;
pub mod config;
#[path = "v3/consensus_fetch.rs"]
pub mod consensus_fetch;
#[path = "v3/consensus_index.rs"]
pub mod consensus_index;
#[path = "v3/consensus_params.rs"]
pub mod consensus_params;
pub mod crypto;
#[path = "identity/descriptor.rs"]
pub mod descriptor;
#[cfg(feature = "dev-fixtures")]
#[path = "dirauth/dev_consensus_service.rs"]
pub mod dev_consensus_service;
#[path = "discovery/dht.rs"]
pub mod dht;
pub mod dirauth;
#[path = "path/directory.rs"]
pub mod directory;
#[path = "path/guard.rs"]
pub mod guard;
#[path = "v3/handshake_codec.rs"]
pub mod handshake_codec;
#[path = "v3/handshake_engine.rs"]
pub mod handshake_engine;
#[path = "v3/handshake_runtime.rs"]
pub mod handshake_runtime;
#[path = "hs/hidden_service.rs"]
pub mod hidden_service;
#[path = "hs/hs_circuit.rs"]
pub mod hs_circuit;
#[path = "hs/hs_client.rs"]
pub mod hs_client;
#[path = "hs/hs_control.rs"]
pub mod hs_control;
#[path = "hs/hs_crypto.rs"]
pub mod hs_crypto;
#[path = "hs/hs_listener.rs"]
pub mod hs_listener;
#[path = "hs/hs_relay_v3.rs"]
pub mod hs_relay_v3;
#[path = "hs/hs_v3.rs"]
pub mod hs_v3;
#[path = "hs/hs_vanguard.rs"]
pub mod hs_vanguard;
#[path = "identity/identity.rs"]
pub mod identity;
#[path = "hs/intro_circuit.rs"]
pub mod intro_circuit;
#[path = "hs/intro_point.rs"]
pub mod intro_point;
#[path = "v3/kdf.rs"]
pub mod kdf;
#[path = "identity/key_protect.rs"]
pub mod key_protect;
#[path = "ops/metrics.rs"]
pub mod metrics;
#[path = "v3/mtu.rs"]
pub mod mtu;
#[path = "path/net_prefix.rs"]
pub mod net_prefix;
#[path = "ops/network_status.rs"]
pub mod network_status;
#[path = "ops/network_validation.rs"]
pub mod network_validation;
#[path = "discovery/node_ads.rs"]
pub mod node_ads;
#[path = "ops/node_install.rs"]
pub mod node_install;
#[path = "ops/node_monitor.rs"]
pub mod node_monitor;
#[path = "ops/node_ops.rs"]
pub mod node_ops;
pub mod obs;
#[path = "v3/onion_bwd.rs"]
pub mod onion_bwd;
#[path = "v3/onion_fwd.rs"]
pub mod onion_fwd;
#[path = "ops/operational_monitor.rs"]
pub mod operational_monitor;
pub mod packet;
#[path = "path/path_selection.rs"]
pub mod path_selection;
#[cfg(feature = "payments_bprime")]
pub mod payments_bprime;
#[path = "legacy/pq_kdf.rs"]
pub mod pq_kdf;
#[path = "path/privacy.rs"]
pub mod privacy;
#[path = "transports/quic_transport.rs"]
pub mod quic_transport;
#[path = "identity/relay_publish.rs"]
pub mod relay_publish;
#[path = "ops/release_manager.rs"]
pub mod release_manager;
#[path = "ops/release_signing.rs"]
pub mod release_signing;
#[path = "hs/rendezvous.rs"]
pub mod rendezvous;
#[path = "hs/rendezvous_circuit.rs"]
pub mod rendezvous_circuit;
#[path = "v3/replay.rs"]
pub mod replay;
#[path = "path/reputation.rs"]
pub mod reputation;
#[path = "v3/retry.rs"]
pub mod retry;
#[path = "legacy/sphinx.rs"]
pub mod sphinx;
#[path = "transports/tls_transport.rs"]
pub mod tls_transport;
#[path = "path/traffic_shaping.rs"]
pub mod traffic_shaping;
#[path = "v3/transcript.rs"]
pub mod transcript;
#[path = "transports/transport.rs"]
pub mod transport;
#[path = "transports/transport_selector.rs"]
pub mod transport_selector;
#[path = "v3/epoch.rs"]
pub mod v3_epoch;
#[path = "v3/wire_cell.rs"]
pub mod wire_cell;
// ADR 0027 — brings `bprime_bridge::tests` (client/Guard-bridge B′ wire
// integration tests) into the `--lib` test target, matching
// `payments_bprime`'s own gating exactly. Previously declared only in
// `main.rs`, so those tests were unreachable via `cargo test --lib`; every
// dependency this module has (`directory`, `handshake_codec`, `privacy`,
// `wire_cell`, `node_install`, `payments_bprime`) is already `pub mod` here,
// so this is a pure visibility fix, not a new dependency edge.
#[cfg(feature = "payments_bprime")]
pub mod bprime_bridge;
pub mod url_validation;
pub mod zdil;
#[path = "discovery/zero_dns.rs"]
pub mod zero_dns;

pub use zero_dns::{
    DescriptorReplayCache, HiddenServiceDescriptor, IntroductionPoint, RendezvousCookie,
    DESCRIPTOR_FRESHNESS_SECS, DESCRIPTOR_LIFETIME_SECS, DESCRIPTOR_MAX_BYTES,
    DESCRIPTOR_ROTATION_SECS, DESCRIPTOR_VERSION_V3, MAX_INTRO_POINTS, MIN_INTRO_POINTS,
    RENDEZVOUS_TABLE_MAX, RENDEZVOUS_WAIT_SECS,
};

pub use packet::{
    HsMessage, HS_MSG_INTRODUCE1, HS_MSG_INTRODUCE2, HS_MSG_INTRODUCE_REGISTER,
    HS_MSG_INTRODUCE_REGISTER_ACK, HS_MSG_RENDEZVOUS1, HS_MSG_RENDEZVOUS2,
    HS_MSG_RENDEZVOUS_ESTABLISH, HS_MSG_RENDEZVOUS_JOINED,
};
