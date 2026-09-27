//! Release 16 — Public bootstrap registry with health tracking and rotation.
//!
//! Config: ~/.zero_protocol/bootstrap.toml
//!
//! Primary nodes are tried first; fallback nodes are used when primaries fail.
#![allow(dead_code)]
//! Health state tracks consecutive failures; after MAX_CONSECUTIVE_FAILURES a node
//! is marked unhealthy and skipped until it recovers.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const BOOTSTRAP_CONFIG_FILE: &str = "bootstrap.toml";
pub const MAX_CONSECUTIVE_FAILURES: u32 = 3;
pub const HEALTH_CHECK_INTERVAL_SECS: u64 = 300;

// ── BootstrapNode ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapNode {
    /// IP:port or host:port of this bootstrap node.
    pub address: String,
    /// Optional hex-encoded Ed25519 signing public key for identity verification.
    pub pubkey: Option<String>,
    /// Optional geographic region label (e.g. "eu-west", "us-east").
    pub region: Option<String>,
    /// Healthy state: false after MAX_CONSECUTIVE_FAILURES consecutive failures.
    #[serde(default = "default_true")]
    pub healthy: bool,
    /// Unix timestamp of last health check.
    #[serde(default)]
    pub last_checked: u64,
    /// Number of consecutive connection failures.
    #[serde(default)]
    pub consecutive_failures: u32,
}

fn default_true() -> bool {
    true
}

impl BootstrapNode {
    /// Validate that `addr` is a non-empty `host:port` string with port in 1..=65535.
    pub fn is_valid_address(addr: &str) -> bool {
        let parts: Vec<&str> = addr.rsplitn(2, ':').collect();
        if parts.len() != 2 {
            return false;
        }
        match parts[0].parse::<u16>() {
            Ok(p) => p > 0 && !parts[1].is_empty(),
            Err(_) => false,
        }
    }
}

// ── BootstrapRegistry ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BootstrapRegistry {
    /// Primary bootstrap nodes — tried first.
    #[serde(default)]
    pub primary: Vec<BootstrapNode>,
    /// Fallback bootstrap nodes — tried when primaries are unavailable.
    #[serde(default)]
    pub fallback: Vec<BootstrapNode>,
}

impl BootstrapRegistry {
    /// Load from `~/.zero_protocol/bootstrap.toml`. Falls back to `defaults()`.
    pub fn load() -> Self {
        let path = config_path();
        if path.exists() {
            if let Ok(s) = std::fs::read_to_string(&path) {
                if let Ok(reg) = toml::from_str::<BootstrapRegistry>(&s) {
                    if !reg.primary.is_empty() || !reg.fallback.is_empty() {
                        return reg;
                    }
                }
            }
        }
        Self::defaults()
    }

    /// Save to `~/.zero_protocol/bootstrap.toml`.
    pub fn save(&self) -> Result<(), String> {
        let path = config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create config dir: {}", e))?;
        }
        let s = toml::to_string_pretty(self)
            .map_err(|e| format!("cannot serialise registry: {}", e))?;
        std::fs::write(&path, s).map_err(|e| format!("cannot write bootstrap.toml: {}", e))
    }

    /// Built-in defaults matching the hardcoded seed addresses from `config.rs`.
    pub fn defaults() -> Self {
        Self {
            primary: vec![
                BootstrapNode {
                    address: "89.167.84.13:9001".to_string(),
                    pubkey: Some(
                        "6a8a42684dbdfac048f4690dff1e68901fac3611895515316f568692c864c17a"
                            .to_string(),
                    ),
                    region: Some("eu-west".to_string()),
                    healthy: true,
                    last_checked: 0,
                    consecutive_failures: 0,
                },
                BootstrapNode {
                    address: "204.168.177.167:9002".to_string(),
                    pubkey: Some(
                        "8480c9df52fa267efff84686618d6753094f513d351caad606cea42a51440c30"
                            .to_string(),
                    ),
                    region: Some("us-east".to_string()),
                    healthy: true,
                    last_checked: 0,
                    consecutive_failures: 0,
                },
            ],
            fallback: vec![
                BootstrapNode {
                    address: "204.168.174.147:9003".to_string(),
                    pubkey: Some(
                        "600eed32a2e20025f7075e58ef6645597582ad5e30cfce017bb92173f6d74469"
                            .to_string(),
                    ),
                    region: Some("us-east".to_string()),
                    healthy: true,
                    last_checked: 0,
                    consecutive_failures: 0,
                },
                BootstrapNode {
                    address: "204.168.195.49:9004".to_string(),
                    pubkey: Some(
                        "2e7b9ac34e69f0ad3f43db59aa4cea2d9b5fab4cbe644514ea29dd58026df577"
                            .to_string(),
                    ),
                    region: Some("us-east".to_string()),
                    healthy: true,
                    last_checked: 0,
                    consecutive_failures: 0,
                },
            ],
        }
    }

    /// Healthy primary nodes (consecutive_failures < MAX_CONSECUTIVE_FAILURES).
    pub fn healthy_primary(&self) -> Vec<&BootstrapNode> {
        self.primary.iter().filter(|n| n.healthy).collect()
    }

    /// Healthy fallback nodes.
    pub fn healthy_fallback(&self) -> Vec<&BootstrapNode> {
        self.fallback.iter().filter(|n| n.healthy).collect()
    }

    /// All addresses: healthy primaries → healthy fallbacks → unhealthy nodes.
    pub fn all_addresses(&self) -> Vec<String> {
        let mut out = Vec::new();
        for n in self.primary.iter().filter(|n| n.healthy) {
            out.push(n.address.clone());
        }
        for n in self.fallback.iter().filter(|n| n.healthy) {
            out.push(n.address.clone());
        }
        for n in self.primary.iter().filter(|n| !n.healthy) {
            out.push(n.address.clone());
        }
        for n in self.fallback.iter().filter(|n| !n.healthy) {
            out.push(n.address.clone());
        }
        out
    }

    /// Round-robin rotation: move the first primary to the end of the list.
    pub fn rotate_primary(&mut self) {
        if self.primary.len() > 1 {
            let first = self.primary.remove(0);
            self.primary.push(first);
        }
    }

    /// Mark a node as healthy (by address). Resets failure counter.
    pub fn mark_healthy(&mut self, addr: &str) {
        let now = crate::bootstrap::unix_now();
        for node in self.primary.iter_mut().chain(self.fallback.iter_mut()) {
            if node.address == addr {
                node.healthy = true;
                node.consecutive_failures = 0;
                node.last_checked = now;
            }
        }
    }

    /// Mark a node as failed. After `MAX_CONSECUTIVE_FAILURES`, marks it unhealthy.
    pub fn mark_failed(&mut self, addr: &str) {
        let now = crate::bootstrap::unix_now();
        for node in self.primary.iter_mut().chain(self.fallback.iter_mut()) {
            if node.address == addr {
                node.consecutive_failures += 1;
                node.last_checked = now;
                if node.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    node.healthy = false;
                }
            }
        }
    }

    /// Count of healthy primary nodes.
    pub fn healthy_primary_count(&self) -> usize {
        self.primary.iter().filter(|n| n.healthy).count()
    }

    /// Count of healthy fallback nodes.
    pub fn healthy_fallback_count(&self) -> usize {
        self.fallback.iter().filter(|n| n.healthy).count()
    }
}

// ── BootstrapHealthReport ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct BootstrapHealthReport {
    pub healthy_primary: usize,
    pub total_primary: usize,
    pub healthy_fallback: usize,
    pub total_fallback: usize,
}

impl BootstrapHealthReport {
    pub fn from_registry(registry: &BootstrapRegistry) -> Self {
        Self {
            healthy_primary: registry.healthy_primary_count(),
            total_primary: registry.primary.len(),
            healthy_fallback: registry.healthy_fallback_count(),
            total_fallback: registry.fallback.len(),
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy_primary > 0 || self.healthy_fallback > 0
    }
}

// ── NodeRegistrationStatus ────────────────────────────────────────────────────

/// Result of an offline node self-registration validation.
#[derive(Debug, Clone)]
pub struct NodeRegistrationStatus {
    pub success: bool,
    pub identity_valid: bool,
    pub admission_valid: bool,
    pub detail: String,
}

impl NodeRegistrationStatus {
    pub fn ok(detail: impl Into<String>) -> Self {
        Self {
            success: true,
            identity_valid: true,
            admission_valid: true,
            detail: detail.into(),
        }
    }
    pub fn fail(detail: impl Into<String>) -> Self {
        Self {
            success: false,
            identity_valid: false,
            admission_valid: false,
            detail: detail.into(),
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn config_path() -> PathBuf {
    dirs_next::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".zero_protocol")
        .join(BOOTSTRAP_CONFIG_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_has_primary_and_fallback() {
        let reg = BootstrapRegistry::defaults();
        assert!(!reg.primary.is_empty());
        assert!(!reg.fallback.is_empty());
    }

    #[test]
    fn valid_address_check() {
        assert!(BootstrapNode::is_valid_address("1.2.3.4:9001"));
        assert!(BootstrapNode::is_valid_address("localhost:9001"));
        assert!(!BootstrapNode::is_valid_address("nocolon"));
        assert!(!BootstrapNode::is_valid_address("1.2.3.4:0"));
        assert!(!BootstrapNode::is_valid_address("1.2.3.4:99999"));
        assert!(!BootstrapNode::is_valid_address(":9001"));
    }

    #[test]
    fn mark_failed_increments_failures() {
        let mut reg = BootstrapRegistry::defaults();
        let addr = reg.primary[0].address.clone();
        reg.mark_failed(&addr);
        assert_eq!(reg.primary[0].consecutive_failures, 1);
        assert!(reg.primary[0].healthy);
    }

    #[test]
    fn mark_failed_three_times_marks_unhealthy() {
        let mut reg = BootstrapRegistry::defaults();
        let addr = reg.primary[0].address.clone();
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            reg.mark_failed(&addr);
        }
        assert!(!reg.primary[0].healthy);
        assert_eq!(reg.healthy_primary_count(), reg.primary.len() - 1);
    }

    #[test]
    fn mark_healthy_resets_failures() {
        let mut reg = BootstrapRegistry::defaults();
        let addr = reg.primary[0].address.clone();
        for _ in 0..MAX_CONSECUTIVE_FAILURES {
            reg.mark_failed(&addr);
        }
        assert!(!reg.primary[0].healthy);
        reg.mark_healthy(&addr);
        assert!(reg.primary[0].healthy);
        assert_eq!(reg.primary[0].consecutive_failures, 0);
    }

    #[test]
    fn all_addresses_primary_before_fallback() {
        let reg = BootstrapRegistry::defaults();
        let primary_addrs: std::collections::HashSet<String> =
            reg.primary.iter().map(|n| n.address.clone()).collect();
        let fallback_addrs: std::collections::HashSet<String> =
            reg.fallback.iter().map(|n| n.address.clone()).collect();
        let all = reg.all_addresses();
        let last_primary = all
            .iter()
            .rposition(|a| primary_addrs.contains(a))
            .unwrap_or(0);
        let first_fallback = all
            .iter()
            .position(|a| fallback_addrs.contains(a))
            .unwrap_or(all.len());
        assert!(last_primary < first_fallback);
    }

    #[test]
    fn rotate_primary_moves_first_to_end() {
        let mut reg = BootstrapRegistry::defaults();
        let first = reg.primary[0].address.clone();
        let second = reg.primary[1].address.clone();
        reg.rotate_primary();
        assert_eq!(reg.primary[0].address, second);
        assert_eq!(reg.primary.last().unwrap().address, first);
    }

    #[test]
    fn health_report_from_defaults() {
        let reg = BootstrapRegistry::defaults();
        let report = BootstrapHealthReport::from_registry(&reg);
        assert_eq!(report.total_primary, reg.primary.len());
        assert_eq!(report.healthy_primary, reg.primary.len());
        assert!(report.is_healthy());
    }

    #[test]
    fn registry_toml_round_trip() {
        let reg = BootstrapRegistry::defaults();
        let s = toml::to_string_pretty(&reg).unwrap();
        let loaded: BootstrapRegistry = toml::from_str(&s).unwrap();
        assert_eq!(loaded.primary.len(), reg.primary.len());
        assert_eq!(loaded.fallback.len(), reg.fallback.len());
        assert_eq!(loaded.primary[0].address, reg.primary[0].address);
    }

    #[test]
    fn registration_status_ok_and_fail() {
        let ok = NodeRegistrationStatus::ok("all good");
        assert!(ok.success);
        let fail = NodeRegistrationStatus::fail("missing key");
        assert!(!fail.success);
    }
}
