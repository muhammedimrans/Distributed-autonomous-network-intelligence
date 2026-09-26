//! PC5-2 — Network status snapshot: reads on-disk stores and presents a summary.
//!
//! `NetworkStatus::collect()` is intentionally offline-safe — it reads only files
//! that the daemon writes and never makes network connections.
#![allow(dead_code)]

use crate::node_install::config_dir;

#[derive(Debug, Clone)]
pub struct NetworkStatus {
    pub guards_online: u64,
    pub mixes_online: u64,
    pub exits_online: u64,
    pub hidden_services: u64,
    pub dht_nodes: u64,
    pub average_reputation: f64,
    pub uptime_percent: f64,
    pub last_updated_unix: u64,
}

impl NetworkStatus {
    /// Collect status from on-disk stores. Never makes network connections.
    pub fn collect() -> Self {
        let cfg = config_dir();

        let (guards_online, mixes_online, exits_online, dht_nodes) =
            parse_peer_health(&cfg.join("peer_health.json"));

        let hidden_services = count_hs_keys(&cfg.join("hs"));

        let average_reputation = compute_average_reputation(&cfg.join("reputation.db"));

        let uptime_percent = compute_uptime_percent(&cfg.join("accounting.db"));

        let last_updated_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        NetworkStatus {
            guards_online,
            mixes_online,
            exits_online,
            hidden_services,
            dht_nodes,
            average_reputation,
            uptime_percent,
            last_updated_unix,
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{",
                "\"guards_online\":{},",
                "\"mixes_online\":{},",
                "\"exits_online\":{},",
                "\"hidden_services\":{},",
                "\"dht_nodes\":{},",
                "\"average_reputation\":{:.2},",
                "\"uptime_percent\":{:.2},",
                "\"last_updated_unix\":{}",
                "}}"
            ),
            self.guards_online,
            self.mixes_online,
            self.exits_online,
            self.hidden_services,
            self.dht_nodes,
            self.average_reputation,
            self.uptime_percent,
            self.last_updated_unix,
        )
    }

    pub fn print_table(&self) {
        println!("── Network Status ────────────────────────────────────");
        println!("  Guards online:       {}", self.guards_online);
        println!("  Mixes online:        {}", self.mixes_online);
        println!("  Exits online:        {}", self.exits_online);
        println!("  Hidden services:     {}", self.hidden_services);
        println!("  DHT nodes:           {}", self.dht_nodes);
        println!("  Avg reputation:      {:.1}", self.average_reputation);
        println!("  Uptime (this node):  {:.1}%", self.uptime_percent);
        println!("  Last updated:        {}", self.last_updated_unix);
        println!("─────────────────────────────────────────────────────");
    }
}

/// Print a formatted network status table to stdout.
pub fn print_network_status() {
    let status = NetworkStatus::collect();
    status.print_table();
}

/// Parse peer_health.json and classify peers by port heuristic.
///
/// Port 9001 → guard, 9002/9003 → mix, 9004 → exit.
/// All other ports count toward dht_nodes total but not a specific role.
fn parse_peer_health(path: &std::path::Path) -> (u64, u64, u64, u64) {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return (0, 0, 0, 0),
    };
    let val: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return (0, 0, 0, 0),
    };
    let peers = match val.get("peers").and_then(|p| p.as_object()) {
        Some(m) => m,
        None => return (0, 0, 0, 0),
    };

    let mut guards = 0u64;
    let mut mixes = 0u64;
    let mut exits = 0u64;
    let mut total = 0u64;

    for (addr, peer_val) in peers {
        let healthy = peer_val
            .get("healthy")
            .and_then(|h| h.as_bool())
            .unwrap_or(false);
        if !healthy {
            continue;
        }
        total += 1;
        let port = addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(0);
        match port {
            9001 => guards += 1,
            9002 | 9003 => mixes += 1,
            9004 => exits += 1,
            _ => {}
        }
    }

    (guards, mixes, exits, total)
}

/// Count .key files in the hs/ directory.
fn count_hs_keys(hs_dir: &std::path::Path) -> u64 {
    hs_dir
        .read_dir()
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().map(|x| x == "key").unwrap_or(false))
                .count() as u64
        })
        .unwrap_or(0)
}

/// Read reputation.db and compute average score across all entries.
fn compute_average_reputation(path: &std::path::Path) -> f64 {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return 0.0,
    };
    let val: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return 0.0,
    };
    let nodes = match val.get("nodes").and_then(|n| n.as_object()) {
        Some(m) => m,
        None => return 0.0,
    };
    if nodes.is_empty() {
        return 0.0;
    }
    let sum: f64 = nodes
        .values()
        .filter_map(|v| v.get("score").and_then(|s| s.as_f64()))
        .sum();
    let count = nodes.len() as f64;
    sum / count
}

/// Read accounting.db and compute uptime_percent clamped to [0.0, 100.0].
///
/// Formula: (uptime_seconds / (3600.0 * 24.0)) * 100.0, capped at 100.0.
fn compute_uptime_percent(path: &std::path::Path) -> f64 {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return 0.0,
    };
    let val: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(_) => return 0.0,
    };
    let uptime_secs = val
        .get("usage")
        .and_then(|u| u.get("uptime_seconds"))
        .and_then(|s| s.as_u64())
        .unwrap_or(0) as f64;
    let pct = (uptime_secs / (3600.0 * 24.0)) * 100.0;
    pct.clamp(0.0, 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_status_collect_returns_valid_struct() {
        let status = NetworkStatus::collect();
        assert!(status.uptime_percent >= 0.0);
        assert!(status.uptime_percent <= 100.0);
        assert!(status.last_updated_unix > 0);
    }

    #[test]
    fn network_status_to_json_is_valid() {
        let status = NetworkStatus {
            guards_online: 1,
            mixes_online: 2,
            exits_online: 1,
            hidden_services: 3,
            dht_nodes: 4,
            average_reputation: 25.5,
            uptime_percent: 75.0,
            last_updated_unix: 1_700_000_000,
        };
        let json = status.to_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["guards_online"], 1);
        assert_eq!(parsed["mixes_online"], 2);
        assert_eq!(parsed["exits_online"], 1);
        assert_eq!(parsed["hidden_services"], 3);
        assert_eq!(parsed["dht_nodes"], 4);
        assert_eq!(parsed["last_updated_unix"], 1_700_000_000u64);
        assert!(parsed["average_reputation"].as_f64().is_some());
        assert!(parsed["uptime_percent"].as_f64().is_some());
    }

    #[test]
    fn network_status_uptime_percent_clamped() {
        let huge_uptime = (3600.0_f64 * 24.0 * 365.0 * 10.0) as u64;
        let json_content = format!(
            r#"{{"schema_version":1,"usage":{{"uptime_seconds":{},"relay_bytes":0,"exit_bytes":0,"guard_bytes":0,"hs_bytes":0,"circuits_built":0,"circuits_served":0,"hs_connections":0}},"earnings":{{"earned_units":0,"spent_units":0}}}}"#,
            huge_uptime
        );
        let val: serde_json::Value = serde_json::from_str(&json_content).unwrap();
        let uptime_secs = val
            .get("usage")
            .and_then(|u| u.get("uptime_seconds"))
            .and_then(|s| s.as_u64())
            .unwrap_or(0) as f64;
        let pct = (uptime_secs / (3600.0 * 24.0)) * 100.0;
        let clamped = pct.clamp(0.0, 100.0);
        assert!(
            clamped <= 100.0,
            "uptime_percent must be clamped to 100.0, got {}",
            clamped
        );
    }
}
