//! PC1-2 — Node monitoring: Prometheus metrics endpoint + health check.
//!
//! Exports protocol and system metrics in Prometheus text format over a raw
//! tokio TCP listener. No new HTTP framework dependency — plain text over TCP.
//!
//! Endpoints (newline-terminated request line):
//!   GET /metrics   → Prometheus text exposition format
//!   GET /health    → JSON {"status":"ok","version":"<ver>"}
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const DEFAULT_MONITOR_PORT: u16 = 9090;
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Snapshot of all exportable metrics.
#[derive(Debug, Default, Clone)]
pub struct MetricsSnapshot {
    // Protocol
    pub reputation_entries: u64,
    pub accounting_earned_units: u64,
    pub dht_peer_count: u64,
    pub hs_key_count: u64,
    pub bootstrap_healthy_peers: u64,
    // System (Linux /proc, 0 on other platforms)
    pub memory_rss_kb: u64,
    pub uptime_secs: u64,
    // Process
    pub process_start_unix: u64,
}

/// Atomic counters updated by the daemon hot path.
pub struct NodeMetrics {
    pub relay_cells_forwarded: AtomicU64,
    pub sphinx_packets_built: AtomicU64,
    pub circuits_active: AtomicU64,
    pub bytes_relayed: AtomicU64,
    pub replay_window_hits: AtomicU64,
    /// ADR 0038 §4: link padding cells received from clients (aggregate).
    pub link_padding_cells: AtomicU64,
    /// Architecture §12.3: EVERY V3 forward cell this node received as a
    /// guard (hop 0) from a client — padding and real data alike
    /// (aggregate, node-wide).
    ///
    /// `link_padding_cells` alone cannot express §12.3's guarantee. The
    /// rule is that the client↔guard link carries a constant *cell* rate,
    /// with padding filling only the slots real traffic did not; so a busy
    /// link legitimately shows little or no padding. Measuring padding and
    /// calling a dip a fault asserts something the protocol never
    /// promised. This counter is the quantity the rule is actually about.
    pub v3_forward_cells: AtomicU64,
    /// P3-3: classical-plane messages dropped by a V3-only relay (aggregate).
    pub classical_refused: AtomicU64,
}

impl NodeMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            relay_cells_forwarded: AtomicU64::new(0),
            sphinx_packets_built: AtomicU64::new(0),
            circuits_active: AtomicU64::new(0),
            bytes_relayed: AtomicU64::new(0),
            replay_window_hits: AtomicU64::new(0),
            link_padding_cells: AtomicU64::new(0),
            v3_forward_cells: AtomicU64::new(0),
            classical_refused: AtomicU64::new(0),
        })
    }

    pub fn snapshot(&self) -> HotPathSnapshot {
        HotPathSnapshot {
            relay_cells_forwarded: self.relay_cells_forwarded.load(Ordering::Relaxed),
            sphinx_packets_built: self.sphinx_packets_built.load(Ordering::Relaxed),
            circuits_active: self.circuits_active.load(Ordering::Relaxed),
            bytes_relayed: self.bytes_relayed.load(Ordering::Relaxed),
            replay_window_hits: self.replay_window_hits.load(Ordering::Relaxed),
            link_padding_cells: self.link_padding_cells.load(Ordering::Relaxed),
            v3_forward_cells: self.v3_forward_cells.load(Ordering::Relaxed),
            classical_refused: self.classical_refused.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct HotPathSnapshot {
    pub relay_cells_forwarded: u64,
    pub sphinx_packets_built: u64,
    pub circuits_active: u64,
    pub bytes_relayed: u64,
    pub replay_window_hits: u64,
    pub link_padding_cells: u64,
    pub v3_forward_cells: u64,
    pub classical_refused: u64,
}

/// Collect system-level metrics from /proc on Linux; zeros elsewhere.
fn collect_system_metrics() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let rss_kb = read_proc_status_rss().unwrap_or(0);
        let uptime = read_proc_uptime().unwrap_or(0);
        return (rss_kb, uptime);
    }
    #[allow(unreachable_code)]
    (0, 0)
}

#[cfg(target_os = "linux")]
fn read_proc_status_rss() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in content.lines() {
        if line.starts_with("VmRSS:") {
            let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
            return Some(kb);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_proc_uptime() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = content.split_whitespace().next()?.parse().ok()?;
    Some(secs as u64)
}

/// Collect protocol metrics from on-disk stores.
pub fn collect_protocol_metrics() -> MetricsSnapshot {
    let (memory_rss_kb, uptime_secs) = collect_system_metrics();

    let process_start_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(uptime_secs);

    let config_dir = crate::node_install::config_dir();

    // Reputation entries
    let reputation_entries = std::fs::read_to_string(config_dir.join("reputation.db"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("nodes")
                .and_then(|n| n.as_object())
                .map(|m| m.len() as u64)
        })
        .unwrap_or(0);

    // Accounting earned units
    let accounting_earned_units = std::fs::read_to_string(config_dir.join("accounting.db"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("earnings")
                .and_then(|e| e.get("earned_units"))
                .and_then(|u| u.as_u64())
        })
        .unwrap_or(0);

    // DHT peer count from bootstrap cache
    let dht_peer_count = std::fs::read_to_string(config_dir.join("bootstrap.cache"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("peers")
                .and_then(|p| p.as_array())
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0);

    // HS key count
    let hs_key_count = config_dir
        .join("hs")
        .read_dir()
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().map(|x| x == "key").unwrap_or(false))
                .count() as u64
        })
        .unwrap_or(0);

    // Healthy bootstrap peers from peer_health.json
    let bootstrap_healthy_peers = std::fs::read_to_string(config_dir.join("peer_health.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("peers").and_then(|p| p.as_object()).map(|m| {
                m.values()
                    .filter(|v| v.get("healthy").and_then(|h| h.as_bool()).unwrap_or(false))
                    .count() as u64
            })
        })
        .unwrap_or(0);

    MetricsSnapshot {
        reputation_entries,
        accounting_earned_units,
        dht_peer_count,
        hs_key_count,
        bootstrap_healthy_peers,
        memory_rss_kb,
        uptime_secs,
        process_start_unix,
    }
}

/// Render a MetricsSnapshot + HotPathSnapshot in Prometheus text format.
pub fn render_prometheus(snap: &MetricsSnapshot, hot: &HotPathSnapshot) -> String {
    let mut out = String::with_capacity(2048);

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
        "zero_reputation_entries",
        "Number of nodes tracked in reputation store",
        snap.reputation_entries
    );
    gauge!(
        "zero_accounting_earned_units",
        "Total units earned by this node",
        snap.accounting_earned_units
    );
    gauge!(
        "zero_dht_peer_count",
        "Number of DHT peers in bootstrap cache",
        snap.dht_peer_count
    );
    gauge!(
        "zero_hs_key_count",
        "Number of hidden service keys on disk",
        snap.hs_key_count
    );
    gauge!(
        "zero_bootstrap_healthy_peers",
        "Number of healthy bootstrap peers",
        snap.bootstrap_healthy_peers
    );
    gauge!(
        "zero_memory_rss_kilobytes",
        "Resident set size of the zero process in KB",
        snap.memory_rss_kb
    );
    gauge!(
        "zero_system_uptime_seconds",
        "System uptime in seconds",
        snap.uptime_secs
    );
    gauge!(
        "zero_circuits_active",
        "Number of live V3 relay circuit sessions",
        hot.circuits_active
    );
    counter!(
        "zero_link_padding_cells",
        "Total client link padding cells received (V3, ADR 0038)",
        hot.link_padding_cells
    );
    counter!(
        "zero_v3_forward_cells",
        "Total V3 forward cells received from clients at hop 0 (architecture §12.3 constant cell rate)",
        hot.v3_forward_cells
    );
    counter!(
        "zero_classical_refused",
        "Classical (pre-V3) messages dropped by a V3-only relay",
        hot.classical_refused
    );
    counter!(
        "zero_relay_cells_forwarded",
        "Total Sphinx relay cells forwarded",
        hot.relay_cells_forwarded
    );
    counter!(
        "zero_sphinx_packets_built",
        "Total Sphinx packets built",
        hot.sphinx_packets_built
    );
    counter!(
        "zero_bytes_relayed",
        "Total bytes relayed through this node",
        hot.bytes_relayed
    );
    counter!(
        "zero_replay_window_hits",
        "Total replay window cache hits (rejected replays)",
        hot.replay_window_hits
    );

    out
}

/// Render a health JSON response.
fn render_health(healthy: bool) -> String {
    let status = if healthy { "ok" } else { "degraded" };
    format!("{{\"status\":\"{}\",\"version\":\"{}\"}}", status, VERSION)
}

/// Parse the first line of an HTTP-like request: "GET /path HTTP/1.1"
fn parse_path(line: &str) -> Option<&str> {
    let mut parts = line.split_whitespace();
    let _method = parts.next()?;
    parts.next()
}

/// Serve a single monitoring connection.
async fn handle_monitor_connection(mut stream: tokio::net::TcpStream, metrics: Arc<NodeMetrics>) {
    let mut buf = [0u8; 512];
    let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };

    let request = String::from_utf8_lossy(&buf[..n]);
    let first_line = request.lines().next().unwrap_or("");
    let path = parse_path(first_line).unwrap_or("/metrics");

    let (status, content_type, body) = match path {
        "/health" => {
            let health = render_health(true);
            ("200 OK", "application/json", health)
        }
        _ => {
            let snap = collect_protocol_metrics();
            let hot = metrics.snapshot();
            let body = render_prometheus(&snap, &hot);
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

/// Start the monitoring server. Binds to 127.0.0.1:<port>.
pub async fn start_monitor(port: u16, metrics: Arc<NodeMetrics>) -> std::io::Result<()> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    println!("[monitor] listening on http://{}/metrics", addr);
    println!("[monitor] health check at http://{}/health", addr);

    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let m = Arc::clone(&metrics);
                tokio::spawn(async move {
                    handle_monitor_connection(stream, m).await;
                });
            }
            Err(e) => {
                eprintln!("[monitor] accept error: {}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_output_has_required_metrics() {
        let snap = MetricsSnapshot {
            reputation_entries: 5,
            accounting_earned_units: 100,
            dht_peer_count: 3,
            hs_key_count: 2,
            bootstrap_healthy_peers: 4,
            memory_rss_kb: 15000,
            uptime_secs: 3600,
            process_start_unix: 0,
        };
        let hot = HotPathSnapshot {
            relay_cells_forwarded: 1000,
            sphinx_packets_built: 200,
            circuits_active: 3,
            bytes_relayed: 1024 * 1024,
            replay_window_hits: 0,
            link_padding_cells: 7,
            v3_forward_cells: 91,
            classical_refused: 2,
        };
        assert!(render_prometheus(&snap, &hot).contains("zero_classical_refused_total 2"));
        let output = render_prometheus(&snap, &hot);
        assert!(output.contains("zero_link_padding_cells_total 7"));
        // §12.3's constant-cell-rate guarantee is about the total, of
        // which padding is only the idle-slot filler, so the total is
        // exported separately and is always the larger of the two.
        assert!(output.contains("zero_v3_forward_cells_total 91"));
        assert!(output.contains("zero_reputation_entries 5"));
        assert!(output.contains("zero_accounting_earned_units 100"));
        assert!(output.contains("zero_dht_peer_count 3"));
        assert!(output.contains("zero_circuits_active 3"));
        assert!(output.contains("zero_relay_cells_forwarded_total 1000"));
        assert!(output.contains("# TYPE zero_reputation_entries gauge"));
        assert!(output.contains("# TYPE zero_relay_cells_forwarded counter"));
    }

    #[test]
    fn health_response_contains_status_and_version() {
        let h = render_health(true);
        assert!(h.contains("\"status\":\"ok\""));
        assert!(h.contains("\"version\":\""));
    }

    #[test]
    fn health_degraded_when_unhealthy() {
        let h = render_health(false);
        assert!(h.contains("\"status\":\"degraded\""));
    }

    #[test]
    fn parse_path_extracts_correctly() {
        assert_eq!(parse_path("GET /metrics HTTP/1.1"), Some("/metrics"));
        assert_eq!(parse_path("GET /health HTTP/1.1"), Some("/health"));
        assert_eq!(parse_path(""), None);
    }

    #[test]
    fn node_metrics_atomic_increments() {
        let m = NodeMetrics::new();
        m.relay_cells_forwarded.fetch_add(42, Ordering::Relaxed);
        m.bytes_relayed.fetch_add(1024, Ordering::Relaxed);
        let snap = m.snapshot();
        assert_eq!(snap.relay_cells_forwarded, 42);
        assert_eq!(snap.bytes_relayed, 1024);
    }
}
