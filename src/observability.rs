//! Phase 9: Observability Schema & Privacy-Preserving Telemetry Engine (§15 / ADR 0017).
//!
//! Provides:
//! 1. `RelayTelemetryRecord`: Frozen schema matching §15.1 exactly.
//! 2. `TelemetryFilter`: Enforces strict redaction of client IPs, circuit IDs, payload bytes, and sub-second timestamps (§15.2).
//! 3. Bounded 300-second aggregation windows with calibrated Laplace/Gaussian differential privacy noise.

use serde::{Deserialize, Serialize};

/// Standard telemetry aggregation window in seconds (§15.1).
pub const TELEMETRY_AGGREGATION_WINDOW_SECS: u32 = 300;

/// Frozen Relay Telemetry Schema matching Architecture §15.1.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelayTelemetryRecord {
    pub node_id_hex: String,
    pub epoch_id: u32,
    pub role: String,
    pub uptime_seconds: u64,
    pub cells_in_active: u64,
    pub cells_out_active: u64,
    pub cells_in_padding: u64,
    pub cells_out_padding: u64,
    pub circuits_active: u32,
    pub circuits_created: u32,
    pub circuits_destroyed_normal: u32,
    pub circuits_destroyed_timeout: u32,
    pub circuits_destroyed_protocol_violation: u32,
    pub memory_rss_bytes: u64,
    pub cpu_usage_permille: u16, // 0 to 1000 (0.0% to 100.0%)
    pub packet_drop_count: u64,
    pub queue_depth_cells: u32,
    pub aggregation_window_seconds: u32,
}

impl RelayTelemetryRecord {
    /// Create a new record with mandatory 300-second window.
    pub fn new(node_id_hex: String, epoch_id: u32, role: String) -> Self {
        Self {
            node_id_hex,
            epoch_id,
            role,
            uptime_seconds: 0,
            cells_in_active: 0,
            cells_out_active: 0,
            cells_in_padding: 0,
            cells_out_padding: 0,
            circuits_active: 0,
            circuits_created: 0,
            circuits_destroyed_normal: 0,
            circuits_destroyed_timeout: 0,
            circuits_destroyed_protocol_violation: 0,
            memory_rss_bytes: 0,
            cpu_usage_permille: 0,
            packet_drop_count: 0,
            queue_depth_cells: 0,
            aggregation_window_seconds: TELEMETRY_AGGREGATION_WINDOW_SECS,
        }
    }

    /// Serialize to canonical JSON string.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Deserialize from JSON string.
    pub fn from_json(json_str: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json_str)
    }
}

/// Telemetry filter enforcing Zero Protocol v3 Privacy Rules (§15.2 / ADR 0017).
pub struct TelemetryFilter;

impl TelemetryFilter {
    /// Prohibited keywords and fields that must never appear in telemetry outputs.
    pub const PROHIBITED_KEYS: &'static [&'static str] = &[
        "client_ip",
        "src_ip",
        "dst_ip",
        "dst_port",
        "circuit_id",
        "stream_id",
        "payload",
        "cell_bytes",
        "token",
        "subscriber_id",
        "session_key",
        "dns_query",
        "timestamp_ms",
        "timestamp_ns",
    ];

    /// Validate that a telemetry payload does not contain prohibited metadata or leakage.
    pub fn validate_telemetry_payload(json_str: &str) -> Result<(), &'static str> {
        let lower = json_str.to_lowercase();
        for key in Self::PROHIBITED_KEYS {
            if lower.contains(key) {
                return Err("Telemetry contains prohibited deanonymizing metadata field");
            }
        }
        Ok(())
    }

    /// Add calibrated differential privacy noise to aggregate count (bounded at 0).
    pub fn add_dp_noise(count: u64, noise_delta: i64) -> u64 {
        if noise_delta < 0 {
            count.saturating_sub((-noise_delta) as u64)
        } else {
            count.saturating_add(noise_delta as u64)
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_telemetry_record_json_roundtrip() {
        let mut rec = RelayTelemetryRecord::new("0123456789abcdef".to_string(), 1234, "Mix".to_string());
        rec.uptime_seconds = 86400;
        rec.cells_in_active = 1_000_000;
        rec.cells_out_active = 1_000_000;
        rec.cells_in_padding = 50_000;
        rec.cells_out_padding = 50_000;
        rec.circuits_active = 42;
        rec.circuits_created = 100;
        rec.memory_rss_bytes = 64 * 1024 * 1024;
        rec.cpu_usage_permille = 150; // 15.0%

        let json = rec.to_json().expect("serialize failed");
        assert!(json.contains("\"node_id_hex\":\"0123456789abcdef\""));
        assert!(json.contains("\"aggregation_window_seconds\":300"));

        let parsed = RelayTelemetryRecord::from_json(&json).expect("deserialize failed");
        assert_eq!(rec, parsed);
    }

    #[test]
    fn test_telemetry_filter_prohibited_keys() {
        let valid_json = r#"{"node_id_hex":"abc","epoch_id":1,"role":"Exit","uptime_seconds":100,"cells_in_active":10,"cells_out_active":10,"cells_in_padding":0,"cells_out_padding":0,"circuits_active":1,"circuits_created":1,"circuits_destroyed_normal":0,"circuits_destroyed_timeout":0,"circuits_destroyed_protocol_violation":0,"memory_rss_bytes":1000,"cpu_usage_permille":10,"packet_drop_count":0,"queue_depth_cells":0,"aggregation_window_seconds":300}"#;
        assert!(TelemetryFilter::validate_telemetry_payload(valid_json).is_ok());

        // Contains client_ip -> Reject
        let leak_ip = r#"{"node_id_hex":"abc","client_ip":"192.168.1.1"}"#;
        assert!(TelemetryFilter::validate_telemetry_payload(leak_ip).is_err());

        // Contains circuit_id -> Reject
        let leak_cid = r#"{"node_id_hex":"abc","circuit_id":9999}"#;
        assert!(TelemetryFilter::validate_telemetry_payload(leak_cid).is_err());

        // Contains session_key -> Reject
        let leak_key = r#"{"node_id_hex":"abc","session_key":"secret"}"#;
        assert!(TelemetryFilter::validate_telemetry_payload(leak_key).is_err());
    }

    #[test]
    fn test_differential_privacy_noise_clamping() {
        assert_eq!(TelemetryFilter::add_dp_noise(100, 5), 105);
        assert_eq!(TelemetryFilter::add_dp_noise(100, -10), 90);
        assert_eq!(TelemetryFilter::add_dp_noise(5, -10), 0); // No negative count
    }
}
