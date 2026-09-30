//! Transport selector and sequential fallback state machine for Zero Protocol v3.0 (ADR 0012).
//!
//! Handles sequential probing, exponential backoff with jitter, bridge fallback,
//! and persistent transport state cache in `~/.zero/transport_state.json`.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::bridge::BridgeDescriptor;
use crate::tls_transport::TlsTransport;
use crate::transport::{
    ObfsTransport, RawUdpTransport, TransportConn, TransportError, TransportId, ZeroTransport,
};

// ── Constants & Configuration ────────────────────────────────────────────────

pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 800;
pub const MAX_PROBE_ATTEMPTS_PER_TIER: usize = 2;
pub const BASE_BACKOFF_MS: u64 = 150;
pub const MAX_BACKOFF_MS: u64 = 2000;

/// Sequential transport fallback hierarchy (§11.4).
///
/// `Quic` was tier 2 and is gone — see ADR 0044. What stood there was not
/// QUIC: a raw UDP socket with a constant three-byte prefix and a constant
/// 1323-byte datagram, which is a *sharper* fingerprint than the raw UDP it
/// sat above, not a disguise. A tier that makes a client easier to identify
/// has no place in a fallback ladder whose purpose is reachability under
/// censorship.
///
/// Falling through these tiers is not a downgrade in CLAUDE.md's sense:
/// every tier carries the same V3 cells with the same crypto, and only the
/// carrier differs.
pub const FALLBACK_ORDER: [TransportId; 2] = [
    TransportId::RawUdp, // Tier 1: 0-overhead raw datagrams
    TransportId::Tls13,  // Tier 2: HTTPS 443 streams
];

// ── Persistent State ─────────────────────────────────────────────────────────

/// Historical transport reachability record per node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeTransportState {
    pub last_working_transport: TransportId,
    pub last_success_ts: u64,
    pub consecutive_failures: u32,
}

/// Global transport state persisted to disk.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TransportCache {
    pub nodes: HashMap<String, NodeTransportState>,
}

impl TransportCache {
    pub fn default_path() -> PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zero")
            .join("transport_state.json")
    }

    pub fn load_from_disk(path: &PathBuf) -> Self {
        if let Ok(data) = std::fs::read(path) {
            serde_json::from_slice(&data).unwrap_or_default()
        } else {
            Self::default()
        }
    }

    pub fn save_to_disk(&self, path: &PathBuf) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

// ── Transport Selector ───────────────────────────────────────────────────────

pub struct TransportSelector {
    probe_timeout: Duration,
    state_path: PathBuf,
    cache: TransportCache,
    bridges: Vec<BridgeDescriptor>,
}

impl TransportSelector {
    pub fn new() -> Self {
        let state_path = TransportCache::default_path();
        let cache = TransportCache::load_from_disk(&state_path);
        Self {
            probe_timeout: Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
            state_path,
            cache,
            bridges: Vec::new(),
        }
    }

    pub fn with_bridges(mut self, bridges: Vec<BridgeDescriptor>) -> Self {
        self.bridges = bridges;
        self
    }

    pub fn set_probe_timeout(&mut self, timeout: Duration) {
        self.probe_timeout = timeout;
    }

    /// Calculate jittered exponential backoff duration.
    pub fn calculate_backoff(attempt: usize) -> Duration {
        let exp = 2u64.saturating_pow(attempt.min(6) as u32);
        let raw_ms = (BASE_BACKOFF_MS * exp).min(MAX_BACKOFF_MS);
        let jitter = rand::random::<u64>() % (raw_ms / 4 + 1);
        Duration::from_millis(raw_ms + jitter)
    }

    /// Instantiate a transport by ID, or refuse if that ID has no
    /// implementation.
    ///
    /// Fallible on purpose. `TransportId` is vocabulary shared with ZDIL's
    /// consensus-supplied rankings and with bridge descriptors, so an id
    /// can arrive from off-machine naming a transport this build does not
    /// have. The answer is to refuse it and let the caller move to the next
    /// tier — never to quietly substitute a different carrier than the one
    /// named, which would put a client on a transport it did not choose.
    pub fn create_transport(
        id: TransportId,
        node_secret: Option<[u8; 32]>,
    ) -> Result<Box<dyn ZeroTransport>, TransportError> {
        match id {
            TransportId::RawUdp => Ok(Box::new(RawUdpTransport::new())),
            TransportId::Obfs => Ok(Box::new(ObfsTransport::new(
                node_secret.unwrap_or([0u8; 32]),
            ))),
            TransportId::Tls13 => Ok(Box::new(TlsTransport::client_only())),
            // ADR 0044: removed rather than shipped. Re-adding this arm
            // means a real QUIC stack (a library, not hand-rolled framing)
            // and a new ADR.
            TransportId::Quic => Err(TransportError::Quic(
                "QUIC transport is not implemented (ADR 0044) — refusing rather than \
                 substituting another carrier"
                    .into(),
            )),
        }
    }

    /// Determine candidate transport probing sequence, respecting learned ASN ranking if available.
    pub fn select_order_for_asn(
        &self,
        target_asn: Option<u32>,
        params: Option<&crate::zdil::params::ActiveZdilParameters>,
    ) -> Vec<TransportId> {
        match (target_asn, params) {
            (Some(asn), Some(p)) => p.get_transport_order_for_asn(asn),
            _ => FALLBACK_ORDER.to_vec(),
        }
    }

    /// Connect to a target node, probing through fallback tiers with persistent memory.
    pub async fn connect(
        &mut self,
        node_id: &str,
        target_addr: SocketAddr,
        sni: Option<&str>,
        node_secret: Option<[u8; 32]>,
    ) -> Result<(Box<dyn TransportConn>, TransportId), TransportError> {
        self.connect_with_asn(node_id, target_addr, sni, node_secret, None, None)
            .await
    }

    /// Connect to a target node with optional ASN and active ZDIL parameters for learned transport ordering.
    pub async fn connect_with_asn(
        &mut self,
        node_id: &str,
        target_addr: SocketAddr,
        sni: Option<&str>,
        node_secret: Option<[u8; 32]>,
        target_asn: Option<u32>,
        params: Option<&crate::zdil::params::ActiveZdilParameters>,
    ) -> Result<(Box<dyn TransportConn>, TransportId), TransportError> {
        // 1. Check persistent cache: if a transport worked recently, try it first
        if let Some(cached) = self.cache.nodes.get(node_id) {
            if let Ok(transport) =
                Self::create_transport(cached.last_working_transport, node_secret)
            {
                if let Ok(conn) =
                    tokio::time::timeout(self.probe_timeout, transport.connect(target_addr, sni))
                        .await
                        .unwrap_or(Err(TransportError::Timeout))
                {
                    return Ok((conn, cached.last_working_transport));
                }
            }
        }

        // 2. Sequential probing through ASN-ranked or standard fallback order
        let probe_order = self.select_order_for_asn(target_asn, params);
        for &transport_id in &probe_order {
            for attempt in 0..MAX_PROBE_ATTEMPTS_PER_TIER {
                if attempt > 0 {
                    tokio::time::sleep(Self::calculate_backoff(attempt)).await;
                }

                let Ok(transport) = Self::create_transport(transport_id, node_secret) else {
                    // No implementation for this id — skip the tier
                    // entirely rather than retrying it.
                    break;
                };
                match tokio::time::timeout(self.probe_timeout, transport.connect(target_addr, sni))
                    .await
                {
                    Ok(Ok(conn)) => {
                        // Update cache on success
                        self.cache.nodes.insert(
                            node_id.to_string(),
                            NodeTransportState {
                                last_working_transport: transport_id,
                                last_success_ts: std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs(),
                                consecutive_failures: 0,
                            },
                        );
                        self.cache.save_to_disk(&self.state_path);
                        return Ok((conn, transport_id));
                    }
                    _ => continue,
                }
            }
        }

        // 3. Bridge fallback if direct tiers failed and bridges are available
        for bridge in &self.bridges {
            for entry in &bridge.content.transports {
                if let Some(t_id) = TransportId::from_u8(entry.id) {
                    if let Ok(bridge_addr) = entry.endpoint.parse::<SocketAddr>() {
                        let Ok(transport) = Self::create_transport(t_id, node_secret) else {
                            continue;
                        };
                        if let Ok(Ok(conn)) = tokio::time::timeout(
                            self.probe_timeout,
                            transport.connect(bridge_addr, sni),
                        )
                        .await
                        {
                            return Ok((conn, t_id));
                        }
                    }
                }
            }
        }

        Err(TransportError::Timeout)
    }
}

impl Default for TransportSelector {
    fn default() -> Self {
        Self::new()
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backoff_calculation_bounded() {
        for attempt in 0..10 {
            let backoff = TransportSelector::calculate_backoff(attempt);
            assert!(backoff >= Duration::from_millis(BASE_BACKOFF_MS));
            assert!(backoff <= Duration::from_millis(MAX_BACKOFF_MS + MAX_BACKOFF_MS / 4 + 100));
        }
    }

    #[test]
    fn test_transport_cache_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test_state.json");

        let mut cache = TransportCache::default();
        cache.nodes.insert(
            "node-alpha".to_string(),
            NodeTransportState {
                last_working_transport: TransportId::Tls13,
                last_success_ts: 1700000000,
                consecutive_failures: 0,
            },
        );

        cache.save_to_disk(&path);
        let loaded = TransportCache::load_from_disk(&path);

        assert_eq!(loaded.nodes.len(), 1);
        assert_eq!(
            loaded
                .nodes
                .get("node-alpha")
                .unwrap()
                .last_working_transport,
            TransportId::Tls13
        );
    }
}
