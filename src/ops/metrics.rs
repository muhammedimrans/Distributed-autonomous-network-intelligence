//! PC5-1 — Extended metrics server: /health, /metrics, /stats, /version endpoints.
//!
//! Extends node_monitor.rs with NetworkMetrics (runtime counters) and four endpoints
//! over a raw tokio TCP listener. No new HTTP framework dependency.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::node_monitor::{collect_protocol_metrics, render_prometheus, NodeMetrics};

const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_METRICS_PORT: u16 = 9091;

/// Runtime counters for network-level state. Updated by the daemon hot path.
pub struct NetworkMetrics {
    pub active_circuits: AtomicU64,
    pub active_hidden_services: AtomicU64,
    pub packets_forwarded: AtomicU64,
    pub packets_dropped: AtomicU64,
    pub replay_drops: AtomicU64,
    pub dht_peers: AtomicU64,
    pub relay_uptime_secs: AtomicU64,
    started_at: u64,
}

impl NetworkMetrics {
    pub fn new() -> Arc<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Arc::new(Self {
            active_circuits: AtomicU64::new(0),
            active_hidden_services: AtomicU64::new(0),
            packets_forwarded: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            replay_drops: AtomicU64::new(0),
            dht_peers: AtomicU64::new(0),
            relay_uptime_secs: AtomicU64::new(0),
            started_at: now,
        })
    }

    pub fn set_dht_peers(&self, n: u64) {
        self.dht_peers.store(n, Ordering::Relaxed);
    }

    pub fn set_active_circuits(&self, n: u64) {
        self.active_circuits.store(n, Ordering::Relaxed);
    }

    pub fn increment_packets_forwarded(&self) {
        self.packets_forwarded.fetch_add(1, Ordering::Relaxed);
    }

    pub fn increment_packets_dropped(&self) {
        self.packets_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn increment_replay_drops(&self) {
        self.replay_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> NetworkMetricsSnapshot {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let uptime = now.saturating_sub(self.started_at);
        NetworkMetricsSnapshot {
            active_circuits: self.active_circuits.load(Ordering::Relaxed),
            active_hidden_services: self.active_hidden_services.load(Ordering::Relaxed),
            packets_forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            replay_drops: self.replay_drops.load(Ordering::Relaxed),
            dht_peers: self.dht_peers.load(Ordering::Relaxed),
            relay_uptime_secs: uptime,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct NetworkMetricsSnapshot {
    pub active_circuits: u64,
    pub active_hidden_services: u64,
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
    pub replay_drops: u64,
    pub dht_peers: u64,
    pub relay_uptime_secs: u64,
}

/// Holds both node-level and network-level metrics for serving.
pub struct MetricsServer {
    pub node_metrics: Arc<NodeMetrics>,
    pub network_metrics: Arc<NetworkMetrics>,
}

impl MetricsServer {
    pub fn new(node_metrics: Arc<NodeMetrics>, network_metrics: Arc<NetworkMetrics>) -> Self {
        Self {
            node_metrics,
            network_metrics,
        }
    }
}

fn render_health_full(uptime_secs: u64) -> String {
    format!(
        "{{\"status\":\"ok\",\"version\":\"{}\",\"uptime_secs\":{}}}",
        VERSION, uptime_secs
    )
}

fn render_version() -> String {
    format!(
        "{{\"version\":\"{}\",\"protocol\":\"sphinx-v1\",\"pq\":\"ml-kem-768\"}}",
        VERSION
    )
}

fn render_stats(net: &NetworkMetricsSnapshot) -> String {
    format!(
        concat!(
            "{{",
            "\"active_circuits\":{},",
            "\"active_hidden_services\":{},",
            "\"packets_forwarded\":{},",
            "\"packets_dropped\":{},",
            "\"replay_drops\":{},",
            "\"dht_peers\":{},",
            "\"relay_uptime_secs\":{},",
            "\"version\":\"{}\"",
            "}}"
        ),
        net.active_circuits,
        net.active_hidden_services,
        net.packets_forwarded,
        net.packets_dropped,
        net.replay_drops,
        net.dht_peers,
        net.relay_uptime_secs,
        VERSION,
    )
}

fn render_extended_prometheus(net: &NetworkMetricsSnapshot, base: &str) -> String {
    let mut out = String::from(base);

    macro_rules! gauge {
        ($name:expr, $help:expr, $val:expr) => {
            out.push_str(&format!(
                "# HELP {} {}\n# TYPE {} gauge\n{} {}\n",
                $name, $help, $name, $name, $val
            ));
        };
    }
    macro_rules! counter {
        ($name:expr, $help:expr, $val:expr) => {
            out.push_str(&format!(
                "# HELP {} {}\n# TYPE {} counter\n{}_total {}\n",
                $name, $help, $name, $name, $val
            ));
        };
    }

    gauge!(
        "zero_network_active_circuits",
        "Number of active Sphinx circuits in the network",
        net.active_circuits
    );
    gauge!(
        "zero_network_active_hidden_services",
        "Number of active hidden services",
        net.active_hidden_services
    );
    gauge!(
        "zero_network_dht_peers",
        "Number of known DHT peers",
        net.dht_peers
    );
    gauge!(
        "zero_network_relay_uptime_seconds",
        "Seconds since this metrics server started",
        net.relay_uptime_secs
    );
    counter!(
        "zero_network_packets_forwarded",
        "Total packets forwarded by this node",
        net.packets_forwarded
    );
    counter!(
        "zero_network_packets_dropped",
        "Total packets dropped by this node",
        net.packets_dropped
    );
    counter!(
        "zero_network_replay_drops",
        "Total packets dropped due to replay detection",
        net.replay_drops
    );

    out
}

fn parse_request_path(buf: &[u8], n: usize) -> &str {
    let request = std::str::from_utf8(&buf[..n]).unwrap_or("");
    let first_line = request.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let _method = parts.next();
    parts.next().unwrap_or("/metrics")
}

async fn handle_metrics_connection(mut stream: tokio::net::TcpStream, server: Arc<MetricsServer>) {
    let mut buf = [0u8; 512];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
        .await
    {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };

    let path = parse_request_path(&buf, n);
    let net_snap = server.network_metrics.snapshot();

    let (status, content_type, body) = match path {
        "/health" => {
            let body = render_health_full(net_snap.relay_uptime_secs);
            ("200 OK", "application/json", body)
        }
        "/version" => {
            let body = render_version();
            ("200 OK", "application/json", body)
        }
        "/stats" => {
            let body = render_stats(&net_snap);
            ("200 OK", "application/json", body)
        }
        _ => {
            let proto_snap = collect_protocol_metrics();
            let hot_snap = server.node_metrics.snapshot();
            let base = render_prometheus(&proto_snap, &hot_snap);
            let body = render_extended_prometheus(&net_snap, &base);
            ("200 OK", "text/plain; version=0.0.4", body)
        }
    };

    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

/// Start the extended metrics server. Binds to 127.0.0.1:<port>.
pub async fn start_metrics_server(
    port: u16,
    network_metrics: Arc<NetworkMetrics>,
) -> std::io::Result<()> {
    let node_metrics = NodeMetrics::new();
    let server = Arc::new(MetricsServer::new(node_metrics, network_metrics));
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    println!("[metrics] listening on http://{}/metrics", addr);
    println!("[metrics] health   at http://{}/health", addr);
    println!("[metrics] stats    at http://{}/stats", addr);
    println!("[metrics] version  at http://{}/version", addr);

    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let s = Arc::clone(&server);
                tokio::spawn(async move {
                    handle_metrics_connection(stream, s).await;
                });
            }
            Err(e) => {
                eprintln!("[metrics] accept error: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_metrics_snapshot_is_consistent() {
        let nm = NetworkMetrics::new();
        nm.set_active_circuits(5);
        nm.set_dht_peers(12);
        nm.increment_packets_forwarded();
        nm.increment_packets_forwarded();
        nm.increment_packets_dropped();
        nm.increment_replay_drops();

        let snap = nm.snapshot();
        assert_eq!(snap.active_circuits, 5);
        assert_eq!(snap.dht_peers, 12);
        assert_eq!(snap.packets_forwarded, 2);
        assert_eq!(snap.packets_dropped, 1);
        assert_eq!(snap.replay_drops, 1);
    }

    #[test]
    fn health_json_has_uptime() {
        let body = render_health_full(42);
        assert!(body.contains("\"status\":\"ok\""));
        assert!(body.contains("\"uptime_secs\":42"));
        assert!(body.contains("\"version\""));
    }

    #[test]
    fn version_json_is_correct() {
        let body = render_version();
        assert!(body.contains("\"protocol\":\"sphinx-v1\""));
        assert!(body.contains("\"pq\":\"ml-kem-768\""));
        assert!(body.contains("\"version\""));
    }

    #[test]
    fn stats_json_has_required_fields() {
        let snap = NetworkMetricsSnapshot {
            active_circuits: 3,
            active_hidden_services: 1,
            packets_forwarded: 1000,
            packets_dropped: 5,
            replay_drops: 2,
            dht_peers: 8,
            relay_uptime_secs: 3600,
        };
        let body = render_stats(&snap);
        assert!(body.contains("\"active_circuits\":3"));
        assert!(body.contains("\"active_hidden_services\":1"));
        assert!(body.contains("\"packets_forwarded\":1000"));
        assert!(body.contains("\"packets_dropped\":5"));
        assert!(body.contains("\"replay_drops\":2"));
        assert!(body.contains("\"dht_peers\":8"));
        assert!(body.contains("\"relay_uptime_secs\":3600"));
        assert!(body.contains("\"version\""));
    }

    #[test]
    fn metrics_server_renders_all_endpoints() {
        let node_metrics = NodeMetrics::new();
        let network_metrics = NetworkMetrics::new();
        network_metrics.set_active_circuits(2);

        let server = Arc::new(MetricsServer::new(node_metrics, network_metrics));
        let net_snap = server.network_metrics.snapshot();

        let health = render_health_full(net_snap.relay_uptime_secs);
        assert!(health.contains("ok"));

        let version = render_version();
        assert!(version.contains("sphinx-v1"));

        let stats = render_stats(&net_snap);
        assert!(stats.contains("active_circuits"));

        let base = "";
        let prom = render_extended_prometheus(&net_snap, base);
        assert!(prom.contains("zero_network_active_circuits"));
        assert!(prom.contains("zero_network_packets_forwarded_total"));
    }
}
