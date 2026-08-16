//! Phase 8: Exit Operator Protections, Anti-Abuse Firewall, and Hardened Policy Engine (§16.6 / ADR 0016).
//!
//! Provides:
//! 1. `ExitPolicy`: Rule table parsing CIDR/Port rules with frozen default safe profiles.
//! 2. `ExitAbuseFilter`: Rate limiter tracking destination diversity and mitigating abusive connection floods.
//! 3. Default Safe Exit Policy rejecting spam (25, 465, 587), NetBIOS/SMB (135, 137-139, 445), and BitTorrent (6881-6999).
//! 4. HTML / Plaintext Exit Notice generator for reverse DNS and HTTP port 80 inquiries.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// Exit policy action for matched rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitPolicyAction {
    Accept,
    Reject,
}

/// A single Exit Policy Rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitRule {
    pub action: ExitPolicyAction,
    pub ip_network: Option<(IpAddr, u8)>, // (Network IP, Prefix len), None = wildcard (*)
    pub port_range: (u16, u16),          // (min_port, max_port) inclusive
}

impl ExitRule {
    /// Create rule matching specific port or range on any IP.
    pub fn new(action: ExitPolicyAction, min_port: u16, max_port: u16) -> Self {
        Self {
            action,
            ip_network: None,
            port_range: (min_port, max_port),
        }
    }

    /// Check if target IP and port match this rule.
    pub fn matches(&self, dst_ip: &IpAddr, dst_port: u16) -> bool {
        // 1. Check port
        if dst_port < self.port_range.0 || dst_port > self.port_range.1 {
            return false;
        }

        // 2. Check IP network if specified
        if let Some((net_ip, prefix_len)) = &self.ip_network {
            match (dst_ip, net_ip) {
                (IpAddr::V4(dst_v4), IpAddr::V4(net_v4)) => {
                    let mask = if *prefix_len == 0 { 0u32 } else { !((1u32 << (32 - prefix_len)) - 1) };
                    let dst_val = u32::from_be_bytes(dst_v4.octets());
                    let net_val = u32::from_be_bytes(net_v4.octets());
                    if (dst_val & mask) != (net_val & mask) {
                        return false;
                    }
                }
                (IpAddr::V6(dst_v6), IpAddr::V6(net_v6)) => {
                    let mask = if *prefix_len == 0 { 0u128 } else { !((1u128 << (128 - prefix_len)) - 1) };
                    let dst_val = u128::from_be_bytes(dst_v6.octets());
                    let net_val = u128::from_be_bytes(net_v6.octets());
                    if (dst_val & mask) != (net_val & mask) {
                        return false;
                    }
                }
                _ => return false, // Address family mismatch
            }
        }

        true
    }
}

/// Hardened Exit Policy containing ordered list of rules evaluated top-to-bottom.
#[derive(Debug, Clone)]
pub struct ExitPolicy {
    pub rules: Vec<ExitRule>,
    pub default_action: ExitPolicyAction,
}

impl ExitPolicy {
    /// Create empty exit policy with default action.
    pub fn new(default_action: ExitPolicyAction) -> Self {
        Self {
            rules: Vec::new(),
            default_action,
        }
    }

    /// Zero Protocol v3 Hardened Safe Default Exit Policy (§16.6).
    ///
    /// 1. REJECT SMTP / SMTPS / Submission (25, 465, 587) - SPAM mitigation.
    /// 2. REJECT NetBIOS / SMB (135, 137..=139, 445) - Malware / worm mitigation.
    /// 3. REJECT NNTP (119).
    /// 4. REJECT BitTorrent DHT & Tracker ranges (6881..=6999).
    /// 5. ACCEPT Web (80, 443).
    /// 6. ACCEPT DNS / DoT (53, 853).
    /// 7. ACCEPT Standard Secure Services (SSH 22, XMPP 5222).
    /// 8. REJECT ALL OTHER PORTS by default.
    pub fn hardened_default() -> Self {
        let mut policy = Self::new(ExitPolicyAction::Reject);

        // Explicit Rejections (Top Priority)
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 25, 25));     // SMTP
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 465, 465));   // SMTPS
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 587, 587));   // Submission
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 135, 135));   // NetBIOS
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 137, 139));   // NetBIOS Name/Datagram/Session
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 445, 445));   // SMB
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 119, 119));   // NNTP
        policy.rules.push(ExitRule::new(ExitPolicyAction::Reject, 6881, 6999)); // BitTorrent

        // Explicit Standard Allowances
        policy.rules.push(ExitRule::new(ExitPolicyAction::Accept, 80, 80));     // HTTP
        policy.rules.push(ExitRule::new(ExitPolicyAction::Accept, 443, 443));   // HTTPS / QUIC
        policy.rules.push(ExitRule::new(ExitPolicyAction::Accept, 53, 53));     // DNS
        policy.rules.push(ExitRule::new(ExitPolicyAction::Accept, 853, 853));   // DoT
        policy.rules.push(ExitRule::new(ExitPolicyAction::Accept, 22, 22));     // SSH
        policy.rules.push(ExitRule::new(ExitPolicyAction::Accept, 5222, 5222)); // XMPP

        policy
    }

    /// Evaluate an outbound destination IP and port against policy.
    pub fn evaluate(&self, dst_ip: &IpAddr, dst_port: u16) -> ExitPolicyAction {
        for rule in &self.rules {
            if rule.matches(dst_ip, dst_port) {
                return rule.action;
            }
        }
        self.default_action
    }

    /// Check if destination is allowed.
    pub fn is_allowed(&self, dst_ip: &IpAddr, dst_port: u16) -> bool {
        self.evaluate(dst_ip, dst_port) == ExitPolicyAction::Accept
    }
}

// ---------------------------------------------------------------------------
// Exit Anti-Abuse Rate Limiter & Port-Scan Detector
// ---------------------------------------------------------------------------

/// Per-circuit activity tracker.
struct CircuitActivity {
    connection_attempts: u32,
    unique_dst_ips: HashMap<IpAddr, u32>,
    window_start: Instant,
}

/// Anti-Abuse filter to throttle port-scanning and connection flooding at Exit nodes.
pub struct ExitAbuseFilter {
    /// Max new connections per circuit per minute (e.g., 120 conn/min).
    max_conn_per_min: u32,
    /// Max unique target IPs per circuit per 10-second window (port scan threshold = 25).
    max_unique_ips_per_window: usize,
    circuits: RwLock<HashMap<u64, CircuitActivity>>,
}

impl ExitAbuseFilter {
    pub fn new(max_conn_per_min: u32, max_unique_ips_per_window: usize) -> Self {
        Self {
            max_conn_per_min,
            max_unique_ips_per_window,
            circuits: RwLock::new(HashMap::new()),
        }
    }

    /// Check and record an outbound connection attempt from a circuit.
    /// Returns `Ok(())` if permitted, `Err` if rate limit or port-scan threshold exceeded.
    pub fn check_and_record(
        &self,
        circuit_id: u64,
        dst_ip: IpAddr,
        now: Instant,
    ) -> Result<(), &'static str> {
        let mut map = self.circuits.write().unwrap();
        let activity = map.entry(circuit_id).or_insert_with(|| CircuitActivity {
            connection_attempts: 0,
            unique_dst_ips: HashMap::new(),
            window_start: now,
        });

        // 1. Reset window if 60 seconds passed
        if now.duration_since(activity.window_start) >= Duration::from_secs(60) {
            activity.connection_attempts = 0;
            activity.unique_dst_ips.clear();
            activity.window_start = now;
        }

        // 2. Check connection attempt rate limit
        if activity.connection_attempts >= self.max_conn_per_min {
            return Err("Exit rate limit exceeded: too many connections per minute on circuit");
        }

        // 3. Check unique destination IP diversity (port scanning detection)
        if activity.unique_dst_ips.len() >= self.max_unique_ips_per_window && !activity.unique_dst_ips.contains_key(&dst_ip) {
            return Err("Exit abuse detection: port scanning / IP sweep pattern detected");
        }

        // 4. Update counters
        activity.connection_attempts += 1;
        *activity.unique_dst_ips.entry(dst_ip).or_insert(0) += 1;

        Ok(())
    }

    /// Prune inactive circuits older than 5 minutes.
    pub fn prune_inactive(&self, now: Instant) -> usize {
        let mut map = self.circuits.write().unwrap();
        let initial_len = map.len();
        map.retain(|_, act| now.duration_since(act.window_start) < Duration::from_secs(300));
        initial_len - map.len()
    }
}

impl Default for ExitAbuseFilter {
    fn default() -> Self {
        Self::new(120, 25)
    }
}

// ---------------------------------------------------------------------------
// Exit Notice Generator (§16.6)
// ---------------------------------------------------------------------------

/// Generate standard Zero Protocol v3 Exit Notice for reverse DNS / HTTP 80 web server.
pub fn generate_exit_notice_html(node_fingerprint_hex: &str, contact_email: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Zero Protocol v3 - Exit Relay Notice</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; line-height: 1.6; max-width: 800px; margin: auto; }}
        h1 {{ color: #38bdf8; }}
        .badge {{ background: #1e293b; border: 1px solid #334155; padding: 1rem; border-radius: 8px; font-family: monospace; word-break: break-all; margin: 1.5rem 0; }}
        a {{ color: #38bdf8; }}
    </style>
</head>
<body>
    <h1>Zero Protocol Exit Relay Notice</h1>
    <p>This IP address hosts a public <strong>Zero Protocol v3 Exit Relay</strong>. The IP traffic originating from this server does not represent the actions of the server operator.</p>
    <p>Zero Protocol is a post-quantum onion routing network designed to preserve privacy, anonymity, and censorship resistance.</p>
    <div class="badge">
        <strong>Node Fingerprint:</strong> {}<br>
        <strong>Operator Contact:</strong> {}
    </div>
    <p>In accordance with Zero Protocol Architecture §16.6, this exit relay enforces a strict zero-logging policy and blocks abuse vectors including SMTP spam (ports 25, 465, 587) and NetBIOS/SMB malware (ports 135, 137-139, 445).</p>
</body>
</html>"#,
        node_fingerprint_hex, contact_email
    )
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hardened_default_exit_policy() {
        let policy = ExitPolicy::hardened_default();
        let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        // 1. SPAM ports blocked
        assert!(!policy.is_allowed(&target_ip, 25));
        assert!(!policy.is_allowed(&target_ip, 465));
        assert!(!policy.is_allowed(&target_ip, 587));

        // 2. Malware / SMB ports blocked
        assert!(!policy.is_allowed(&target_ip, 135));
        assert!(!policy.is_allowed(&target_ip, 139));
        assert!(!policy.is_allowed(&target_ip, 445));

        // 3. BitTorrent blocked
        assert!(!policy.is_allowed(&target_ip, 6881));
        assert!(!policy.is_allowed(&target_ip, 6999));

        // 4. Web and DNS allowed
        assert!(policy.is_allowed(&target_ip, 80));
        assert!(policy.is_allowed(&target_ip, 443));
        assert!(policy.is_allowed(&target_ip, 53));
        assert!(policy.is_allowed(&target_ip, 853));

        // 5. Unlisted arbitrary port blocked by default
        assert!(!policy.is_allowed(&target_ip, 31337));
    }

    #[test]
    fn test_exit_abuse_rate_limiter() {
        let filter = ExitAbuseFilter::new(5, 3);
        let circuit_id = 1001;
        let now = Instant::now();

        let ip_a = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2));
        let ip_c = IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3));
        let ip_d = IpAddr::V4(Ipv4Addr::new(4, 4, 4, 4));

        // First 3 distinct IPs ok
        assert!(filter.check_and_record(circuit_id, ip_a, now).is_ok());
        assert!(filter.check_and_record(circuit_id, ip_b, now).is_ok());
        assert!(filter.check_and_record(circuit_id, ip_c, now).is_ok());

        // 4th distinct IP within window exceeds unique IP threshold (port scan detection)
        let err_scan = filter.check_and_record(circuit_id, ip_d, now);
        assert!(err_scan.is_err());
        assert!(err_scan.unwrap_err().contains("port scanning"));

        // Sending to known IP_A is still within conn rate limit
        assert!(filter.check_and_record(circuit_id, ip_a, now).is_ok()); // 4th conn
        assert!(filter.check_and_record(circuit_id, ip_a, now).is_ok()); // 5th conn

        // 6th connection exceeds conn rate limit (max 5)
        let err_rate = filter.check_and_record(circuit_id, ip_a, now);
        assert!(err_rate.is_err());
        assert!(err_rate.unwrap_err().contains("rate limit exceeded"));
    }

    #[test]
    fn test_exit_notice_generation() {
        let html = generate_exit_notice_html("0123456789abcdef", "abuse@example.com");
        assert!(html.contains("0123456789abcdef"));
        assert!(html.contains("abuse@example.com"));
        assert!(html.contains("Zero Protocol"));
    }
}
