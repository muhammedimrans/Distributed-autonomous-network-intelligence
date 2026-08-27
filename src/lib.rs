pub mod accounting;
pub mod admission;
pub mod alpha_validation;
pub mod bootstrap;
pub mod bootstrap_registry;
pub mod cert;
pub mod config;
pub mod crypto;
pub mod descriptor;
pub mod dirauth;
#[cfg(feature = "dev-fixtures")]
pub mod dev_consensus_service;
pub mod transcript;
pub mod kdf;
pub mod handshake_codec;
pub mod handshake_engine;
pub mod handshake_runtime;
pub mod dht;
pub mod directory;
pub mod guard;
pub mod hidden_service;
pub mod hs_circuit;
pub mod hs_client;
pub mod hs_listener;
pub mod hs_vanguard;
pub mod identity;
pub mod intro_circuit;
pub mod intro_point;
pub mod key_protect;
pub mod metrics;
pub mod obs;
pub mod onion_fwd;
pub mod onion_bwd;
pub mod bwd_reassembly;
pub mod wire_cell;
pub mod consensus_fetch;
pub mod consensus_params;
pub mod network_status;
pub mod network_validation;
pub mod node_ads;
pub mod node_install;
pub mod node_monitor;
pub mod node_ops;
pub mod operational_monitor;
pub mod packet;
pub mod pq_kdf;
pub mod release_manager;
pub mod release_signing;
pub mod relay_publish;
pub mod rendezvous;
pub mod rendezvous_circuit;
pub mod replay;
pub mod reputation;
pub mod sphinx;
pub mod bridge;
pub mod tls_transport;
pub mod transport;
pub mod quic_transport;
pub mod transport_selector;
pub mod path_selection;
pub mod privacy;
pub mod traffic_shaping;
pub mod credentials;
pub mod double_spend;
pub mod link_handshake;
pub mod mtu;
pub mod hs_v3;
pub mod economics;
pub mod proof_of_relay;
#[cfg(feature = "payments_bprime")]
pub mod payments_bprime;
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
pub mod zero_dns;
pub mod zdil;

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
