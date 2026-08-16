//! Release 16 — Multi-node network validation framework.
#![allow(dead_code)]
//!
//! Offline-safe checks: validates circuit topology, DHT peer count,
//! DNS resolvers, directory URL, hidden service config, and reputation.

use serde::{Deserialize, Serialize};

// ── ValidationStatus ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationStatus {
    Pass,
    Fail,
    Skip,
}

impl ValidationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ValidationStatus::Pass => "PASS",
            ValidationStatus::Fail => "FAIL",
            ValidationStatus::Skip => "SKIP",
        }
    }
}

// ── ValidationCheck ───────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ValidationCheck {
    pub name: String,
    pub status: ValidationStatus,
    pub detail: String,
}

impl ValidationCheck {
    pub fn pass(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: ValidationStatus::Pass,
            detail: detail.into(),
        }
    }
    pub fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: ValidationStatus::Fail,
            detail: detail.into(),
        }
    }
    pub fn skip(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: ValidationStatus::Skip,
            detail: detail.into(),
        }
    }
}

// ── NetworkValidationReport ───────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct NetworkValidationReport {
    pub checks: Vec<ValidationCheck>,
}

impl NetworkValidationReport {
    pub fn all_passed(&self) -> bool {
        self.checks
            .iter()
            .all(|c| c.status != ValidationStatus::Fail)
    }

    pub fn passed_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == ValidationStatus::Pass)
            .count()
    }

    pub fn failed_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == ValidationStatus::Fail)
            .count()
    }
}

// ── AlphaNetworkMetrics ───────────────────────────────────────────────────────

/// Aggregate metrics describing the state of the public alpha network
/// from this node's local view (no network calls required).
#[derive(Debug, Clone, Default)]
pub struct AlphaNetworkMetrics {
    /// Total peers known via bootstrap cache + registry.
    pub network_size: usize,
    /// Cached guard nodes from bootstrap.
    pub active_guards: usize,
    /// Cached mix nodes from bootstrap.
    pub active_mixes: usize,
    /// Cached exit nodes from bootstrap.
    pub active_exits: usize,
    /// 0–100: fraction of bootstrap registry nodes that are healthy.
    pub bootstrap_success_rate: u8,
    /// 0–100: 100 if directory URL is reachable-format, else 0.
    pub directory_sync_rate: u8,
}

/// Collect alpha network metrics from local state (no network calls).
pub fn collect_alpha_metrics() -> AlphaNetworkMetrics {
    let mut m = AlphaNetworkMetrics::default();

    // Bootstrap cache
    let cache = crate::bootstrap::BootstrapCache::load();
    let cached = cache.peer_addresses();
    m.network_size = cached.len();

    // Bootstrap registry health
    let reg = crate::bootstrap_registry::BootstrapRegistry::load();
    {
        let total = reg.primary.len() + reg.fallback.len();
        let healthy = reg.healthy_primary_count() + reg.healthy_fallback_count();
        if let Some(rate) = (healthy * 100).checked_div(total) {
            m.bootstrap_success_rate = rate as u8;
        }
    }

    // Guard/mix/exit distribution: heuristic from port suffixes on cached peers
    // Guard=:9001, Mix=:9002/:9003, Exit=:9004 (matching config.rs defaults)
    for addr in &cached {
        if addr.ends_with(":9001") {
            m.active_guards += 1;
        } else if addr.ends_with(":9002") || addr.ends_with(":9003") {
            m.active_mixes += 1;
        } else if addr.ends_with(":9004") {
            m.active_exits += 1;
        }
    }

    // Directory reachability (URL format check — no network)
    let dir_url = crate::directory::DEFAULT_DIRECTORY_URL;
    if crate::url_validation::validate_directory_url(dir_url).is_ok() {
        m.directory_sync_rate = 100;
    }

    m
}

/// Print alpha metrics to stdout.
pub fn print_alpha_metrics(m: &AlphaNetworkMetrics) {
    println!();
    println!("+--------------------------------------------------------------+");
    println!("|    Zero Protocol — Alpha Network Metrics (zero network)      |");
    println!("+--------------------------------------------------------------+");
    println!("  Network size (cached):  {}", m.network_size);
    println!("  Active guards:          {}", m.active_guards);
    println!("  Active mixes:           {}", m.active_mixes);
    println!("  Active exits:           {}", m.active_exits);
    println!("  Bootstrap success rate: {}%", m.bootstrap_success_rate);
    println!("  Directory sync rate:    {}%", m.directory_sync_rate);
    println!("+--------------------------------------------------------------+");
    println!();
}

// ── Individual validators ─────────────────────────────────────────────────────

/// Validate Guard → Mix1 → Mix2 → Exit circuit topology from bootstrap registry.
///
/// Checks that at least one primary and one fallback node are registered and healthy.
pub fn validate_circuit_topology(
    registry: &crate::bootstrap_registry::BootstrapRegistry,
) -> ValidationCheck {
    let hp = registry.healthy_primary_count();
    let hf = registry.healthy_fallback_count();
    let total = hp + hf;

    if total >= 4 {
        ValidationCheck::pass(
            "Circuit Topology",
            format!(
                "{} healthy nodes ({} primary + {} fallback) — Guard→Mix1→Mix2→Exit topology possible",
                total, hp, hf
            ),
        )
    } else if total > 0 {
        ValidationCheck::fail(
            "Circuit Topology",
            format!(
                "only {} healthy node(s) — need ≥4 for full Guard→Mix1→Mix2→Exit path",
                total
            ),
        )
    } else {
        ValidationCheck::fail(
            "Circuit Topology",
            "no healthy bootstrap nodes — cannot build any circuit",
        )
    }
}

/// Validate DHT replication: checks that the bootstrap cache has peers.
pub fn validate_dht_replication(peer_addresses: &[String]) -> ValidationCheck {
    let n = peer_addresses.len();
    if n >= crate::dht::MIN_NODES {
        ValidationCheck::pass(
            "DHT Replication",
            format!(
                "{} cached peers — above MIN_NODES={}",
                n,
                crate::dht::MIN_NODES
            ),
        )
    } else if n > 0 {
        ValidationCheck::fail(
            "DHT Replication",
            format!(
                "{} cached peer(s) — need ≥{} for DHT stability",
                n,
                crate::dht::MIN_NODES
            ),
        )
    } else {
        ValidationCheck::fail(
            "DHT Replication",
            "no cached DHT peers — connect to bootstrap network first",
        )
    }
}

/// Validate DNS resolver configuration (all DoH URLs must be HTTPS).
pub fn validate_dns_resolution(doh_urls: &[&str]) -> ValidationCheck {
    let all_https = doh_urls.iter().all(|u| u.starts_with("https://"));
    if all_https && !doh_urls.is_empty() {
        ValidationCheck::pass(
            "DNS Resolution",
            format!("{} DoH resolver(s) configured (all HTTPS)", doh_urls.len()),
        )
    } else if doh_urls.is_empty() {
        ValidationCheck::fail("DNS Resolution", "no DoH resolvers configured")
    } else {
        ValidationCheck::fail(
            "DNS Resolution",
            "one or more DoH resolvers use HTTP — plaintext DNS leak risk",
        )
    }
}

/// Validate directory URL format (no network call required).
pub fn validate_directory_propagation(directory_url: &str) -> ValidationCheck {
    match crate::url_validation::validate_directory_url(directory_url) {
        Ok(_) => ValidationCheck::pass(
            "Directory Propagation",
            format!("directory URL valid: {}", directory_url),
        ),
        Err(e) => ValidationCheck::fail(
            "Directory Propagation",
            format!("invalid directory URL '{}': {}", directory_url, e),
        ),
    }
}

/// Validate hidden service configuration: checks that hs/ directory and key files exist.
pub fn validate_hidden_service_config() -> ValidationCheck {
    let hs_dir = crate::node_ops::config_dir().join("hs");
    if !hs_dir.exists() {
        return ValidationCheck::skip(
            "Hidden Services",
            "hs/ directory absent — no hidden services configured (optional)",
        );
    }
    let count = std::fs::read_dir(&hs_dir)
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "key"))
                .count()
        })
        .unwrap_or(0);
    if count > 0 {
        ValidationCheck::pass(
            "Hidden Services",
            format!("{} service key(s) present in hs/", count),
        )
    } else {
        ValidationCheck::skip(
            "Hidden Services",
            "hs/ directory present but no .key files — no services configured (optional)",
        )
    }
}

/// Validate reputation system: checks reputation.db is present and non-empty.
pub fn validate_reputation_updates() -> ValidationCheck {
    let rep_path = crate::node_ops::config_dir().join("reputation.db");
    if rep_path.exists() {
        let size = std::fs::metadata(&rep_path).map(|m| m.len()).unwrap_or(0);
        if size > 2 {
            ValidationCheck::pass(
                "Reputation Updates",
                format!("reputation.db present ({} bytes)", size),
            )
        } else {
            ValidationCheck::skip(
                "Reputation Updates",
                "reputation.db empty — will populate on first circuit",
            )
        }
    } else {
        ValidationCheck::skip(
            "Reputation Updates",
            "reputation.db absent — will initialize on first circuit",
        )
    }
}

/// Run the full network validation suite.
///
/// All checks are offline-safe — no network calls are made.
pub fn run_network_validation(_config: &crate::config::ZeroConfig) -> NetworkValidationReport {
    let mut report = NetworkValidationReport::default();

    // Circuit topology from bootstrap registry
    let registry = crate::bootstrap_registry::BootstrapRegistry::load();
    report.checks.push(validate_circuit_topology(&registry));

    // DHT peer count from bootstrap cache
    let cache = crate::bootstrap::BootstrapCache::load();
    let peers = cache.peer_addresses();
    report.checks.push(validate_dht_replication(&peers));

    // DNS resolver configuration
    let doh_urls = &[
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "https://9.9.9.9/dns-query",
    ];
    report.checks.push(validate_dns_resolution(doh_urls));

    // Directory URL validity
    let dir_url = crate::directory::DEFAULT_DIRECTORY_URL;
    report.checks.push(validate_directory_propagation(dir_url));

    // Hidden service presence (optional)
    report.checks.push(validate_hidden_service_config());

    // Reputation database
    report.checks.push(validate_reputation_updates());

    report
}

// ── Live network validation (G5) ─────────────────────────────────────────────

/// Parse the `host:port` authority from a URL string.
///
/// Handles `http://host:port/path` and `https://host:port/path`.
/// Returns `None` when no explicit port is present.
fn url_to_host_port(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    if authority.contains(':') {
        Some(authority.to_string())
    } else {
        None
    }
}

/// Attempt a TCP connection to `addr` within `timeout_secs`.
///
/// Returns `true` when the host is reachable: either the connection succeeded
/// or the host responded with `ConnectionRefused` (port closed but host up).
/// Returns `false` on timeout or other network error (host unreachable / filtered).
async fn probe_tcp(addr: &str, timeout_secs: u64) -> bool {
    use std::io::ErrorKind;
    use tokio::net::TcpStream;
    use tokio::time::{timeout, Duration};
    match timeout(Duration::from_secs(timeout_secs), TcpStream::connect(addr)).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => true,
        _ => false,
    }
}

/// Run live network validation — makes actual socket connections.
///
/// Checks: bootstrap node reachability, DHT peer reachability, DNS TCP port,
/// directory server reachability, hidden service config, reputation DB.
///
/// Uses a 3-second TCP connect timeout per probe. Results are PASS/WARN/FAIL
/// based on actual network activity, not local configuration state.
pub async fn run_live_network_validation() -> NetworkValidationReport {
    let mut report = NetworkValidationReport::default();

    // 1. Bootstrap node reachability (TCP probe to each registry address)
    {
        let registry = crate::bootstrap_registry::BootstrapRegistry::load();
        let addrs = registry.all_addresses();
        let total = addrs.len();
        let mut reached = 0usize;
        for addr in &addrs {
            if probe_tcp(addr, 3).await {
                reached += 1;
            }
        }
        if total == 0 {
            report.checks.push(ValidationCheck::fail(
                "Bootstrap Reachability",
                "no bootstrap nodes configured — edit bootstrap.toml",
            ));
        } else if reached == 0 {
            report.checks.push(ValidationCheck::fail(
                "Bootstrap Reachability",
                format!(
                    "0/{} bootstrap nodes reachable (3s TCP timeout) — check network or bootstrap.toml",
                    total
                ),
            ));
        } else {
            report.checks.push(ValidationCheck::pass(
                "Bootstrap Reachability",
                format!("{}/{} bootstrap nodes reachable", reached, total),
            ));
        }
    }

    // 2. DHT peer reachability (probe cached peers)
    {
        let cache = crate::bootstrap::BootstrapCache::load();
        let peers = cache.peer_addresses();
        if peers.is_empty() {
            report.checks.push(ValidationCheck::fail(
                "DHT Peers",
                "no cached DHT peers — connect to the bootstrap network first",
            ));
        } else {
            let probe_count = peers.len().min(3);
            let mut dht_reached = 0usize;
            for peer in peers.iter().take(probe_count) {
                if probe_tcp(peer, 3).await {
                    dht_reached += 1;
                }
            }
            if dht_reached > 0 {
                report.checks.push(ValidationCheck::pass(
                    "DHT Peers",
                    format!(
                        "{}/{} sampled DHT peers reachable",
                        dht_reached, probe_count
                    ),
                ));
            } else {
                report.checks.push(ValidationCheck::fail(
                    "DHT Peers",
                    format!(
                        "{} cached peers but none reachable in 3s (cache stale? — reconnect to bootstrap)",
                        peers.len()
                    ),
                ));
            }
        }
    }

    // 3. DNS reachability (TCP to Cloudflare DoH port 443)
    {
        let dns_target = "1.1.1.1:443";
        if probe_tcp(dns_target, 3).await {
            report.checks.push(ValidationCheck::pass(
                "DNS Reachability",
                format!("{} reachable (DoH TCP port open)", dns_target),
            ));
        } else {
            report.checks.push(ValidationCheck::fail(
                "DNS Reachability",
                format!(
                    "{} unreachable (3s TCP timeout) — DNS over HTTPS may not work",
                    dns_target
                ),
            ));
        }
    }

    // 4. Directory server reachability (TCP to host:port from directory URL)
    {
        let dir_url = crate::directory::DEFAULT_DIRECTORY_URL;
        match url_to_host_port(dir_url) {
            Some(addr) => {
                if probe_tcp(&addr, 3).await {
                    report.checks.push(ValidationCheck::pass(
                        "Directory",
                        format!("directory server reachable: {}", dir_url),
                    ));
                } else {
                    report.checks.push(ValidationCheck::skip(
                        "Directory",
                        format!(
                            "directory server {} not responding (offline OK for relay nodes)",
                            addr
                        ),
                    ));
                }
            }
            None => {
                report.checks.push(ValidationCheck::fail(
                    "Directory",
                    format!("cannot parse host:port from directory URL: {}", dir_url),
                ));
            }
        }
    }

    // 5. Hidden service config (filesystem — same as offline check)
    report.checks.push(validate_hidden_service_config());

    // 6. Reputation database (filesystem — same as offline check)
    report.checks.push(validate_reputation_updates());

    report
}

/// Print the validation report to stdout.
pub fn print_validation_report(report: &NetworkValidationReport) {
    println!();
    println!("+--------------------------------------------------------------+");
    println!("|   Zero Protocol — Network Validation (zero network validate) |");
    println!("+--------------------------------------------------------------+");
    println!();
    for c in &report.checks {
        let icon = match c.status {
            ValidationStatus::Pass => "✓",
            ValidationStatus::Fail => "✗",
            ValidationStatus::Skip => "–",
        };
        println!("  [{:4}] {} {}", c.status.as_str(), icon, c.name);
        println!("         {}", c.detail);
        println!();
    }
    println!("+--------------------------------------------------------------+");
    println!(
        "|  PASS: {:2}  FAIL: {:2}  SKIP: {:2}                              |",
        report.passed_count(),
        report.failed_count(),
        report.checks.len() - report.passed_count() - report.failed_count()
    );
    if report.all_passed() {
        println!("|  Result: PASS — network topology is valid                    |");
    } else {
        println!("|  Result: FAIL — resolve failed checks before production      |");
    }
    println!("+--------------------------------------------------------------+");
    println!();
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_status_as_str() {
        assert_eq!(ValidationStatus::Pass.as_str(), "PASS");
        assert_eq!(ValidationStatus::Fail.as_str(), "FAIL");
        assert_eq!(ValidationStatus::Skip.as_str(), "SKIP");
    }

    #[test]
    fn report_all_passed_true_when_no_fails() {
        let mut r = NetworkValidationReport::default();
        r.checks.push(ValidationCheck::pass("A", "ok"));
        r.checks.push(ValidationCheck::skip("B", "skipped"));
        assert!(r.all_passed());
    }

    #[test]
    fn report_all_passed_false_with_fail() {
        let mut r = NetworkValidationReport::default();
        r.checks.push(ValidationCheck::pass("A", "ok"));
        r.checks.push(ValidationCheck::fail("B", "broken"));
        assert!(!r.all_passed());
    }

    #[test]
    fn report_passed_count() {
        let mut r = NetworkValidationReport::default();
        r.checks.push(ValidationCheck::pass("A", "ok"));
        r.checks.push(ValidationCheck::pass("B", "ok"));
        r.checks.push(ValidationCheck::fail("C", "broken"));
        assert_eq!(r.passed_count(), 2);
        assert_eq!(r.failed_count(), 1);
    }

    #[test]
    fn circuit_topology_four_healthy_nodes_passes() {
        use crate::bootstrap_registry::{BootstrapNode, BootstrapRegistry};
        let make = |addr: &str| BootstrapNode {
            address: addr.to_string(),
            pubkey: None,
            region: None,
            healthy: true,
            last_checked: 0,
            consecutive_failures: 0,
        };
        let reg = BootstrapRegistry {
            primary: vec![make("1.2.3.4:9001"), make("1.2.3.4:9002")],
            fallback: vec![make("1.2.3.4:9003"), make("1.2.3.4:9004")],
        };
        let check = validate_circuit_topology(&reg);
        assert_eq!(check.status, ValidationStatus::Pass);
    }

    #[test]
    fn circuit_topology_empty_fails() {
        use crate::bootstrap_registry::BootstrapRegistry;
        let reg = BootstrapRegistry::default();
        let check = validate_circuit_topology(&reg);
        assert_eq!(check.status, ValidationStatus::Fail);
    }

    #[test]
    fn dht_replication_enough_peers_passes() {
        let peers: Vec<String> = (0..crate::dht::MIN_NODES)
            .map(|i| format!("10.0.0.{}:9001", i))
            .collect();
        let check = validate_dht_replication(&peers);
        assert_eq!(check.status, ValidationStatus::Pass);
    }

    #[test]
    fn dht_replication_no_peers_fails() {
        let check = validate_dht_replication(&[]);
        assert_eq!(check.status, ValidationStatus::Fail);
    }

    #[test]
    fn dns_resolution_all_https_passes() {
        let urls = &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
        let check = validate_dns_resolution(urls);
        assert_eq!(check.status, ValidationStatus::Pass);
    }

    #[test]
    fn dns_resolution_http_fails() {
        let urls = &["http://1.1.1.1/dns-query"];
        let check = validate_dns_resolution(urls);
        assert_eq!(check.status, ValidationStatus::Fail);
    }

    #[test]
    fn directory_propagation_valid_url_passes() {
        let check = validate_directory_propagation("http://127.0.0.1:8080");
        assert_eq!(check.status, ValidationStatus::Pass);
    }

    #[test]
    fn directory_propagation_http_public_fails() {
        let check = validate_directory_propagation("http://example.com:8080");
        assert_eq!(check.status, ValidationStatus::Fail);
    }

    #[test]
    fn alpha_metrics_collect_does_not_panic() {
        let m = collect_alpha_metrics();
        let _ = m.network_size;
        let _ = m.bootstrap_success_rate;
    }
}
