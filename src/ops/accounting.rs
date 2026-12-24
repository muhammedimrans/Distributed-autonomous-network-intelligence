//! Bandwidth marketplace accounting — Release 8.
//!
//! Tracks node contribution (bytes relayed, circuits served, uptime, HS connections)
//! and calculates deterministic accounting units. No blockchain, no token, no staking.
#![allow(clippy::field_reassign_with_default)]
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

// ---------------------------------------------------------------------------
// Earnings constants — all public so tests can reference them directly
// ---------------------------------------------------------------------------

pub const UNITS_PER_MB: u64 = 1;
pub const UNITS_PER_CIRCUIT: u64 = 10;
pub const UNITS_PER_HOUR: u64 = 100;
pub const UNITS_PER_HS_CONN: u64 = 50;
pub const BYTES_PER_MB: u64 = 1_048_576;

/// Schema version embedded in every persisted snapshot.
pub const SCHEMA_VERSION: u32 = 1;

const DB_FILE: &str = "accounting.db";

// ---------------------------------------------------------------------------
// Phase 1: Core structures
// ---------------------------------------------------------------------------

/// Aggregate traffic counters — role-agnostic totals.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeUsage {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub circuits_built: u64,
    pub circuits_served: u64,
    pub hidden_service_connections: u64,
    pub uptime_seconds: u64,
    pub started_at: i64,
    pub last_updated: i64,
}

/// Per-role bandwidth breakdown. Each byte is counted in exactly one role.
/// Guard bandwidth is tracked but NOT included in relay earnings (guards know
/// the client IP — excluded from incentive to avoid over-rewarding entry nodes).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BandwidthUsage {
    pub guard_bytes_in: u64,
    pub guard_bytes_out: u64,
    pub mix_bytes_in: u64,
    pub mix_bytes_out: u64,
    pub exit_bytes_in: u64,
    pub exit_bytes_out: u64,
    pub hs_bytes_in: u64,
    pub hs_bytes_out: u64,
}

impl BandwidthUsage {
    /// Total bytes across all relay roles (excludes guard — see module doc).
    pub fn relay_bytes_out(&self) -> u64 {
        self.mix_bytes_out
            .saturating_add(self.exit_bytes_out)
            .saturating_add(self.hs_bytes_out)
    }
}

/// Per-hidden-service accounting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceUsage {
    pub domain: String,
    pub connections: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub uptime_seconds: u64,
    pub last_connection: i64,
}

/// Accounting units — no blockchain, no token.
/// `net_units()` = earned − spent. `pending_units` reserved for future settlement.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NodeEarnings {
    pub earned_units: u64,
    pub spent_units: u64,
    pub pending_units: u64,
    pub last_calculated: i64,
}

impl NodeEarnings {
    pub fn net_units(&self) -> u64 {
        self.earned_units.saturating_sub(self.spent_units)
    }
}

/// Composite contribution score 0–100.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContributionScore {
    pub score: f32,
    pub reputation_component: f32,
    pub uptime_component: f32,
    pub bandwidth_component: f32,
    pub service_component: f32,
    pub last_calculated: i64,
}

impl Default for ContributionScore {
    fn default() -> Self {
        Self {
            score: 0.0,
            reputation_component: 0.0,
            uptime_component: 0.0,
            bandwidth_component: 0.0,
            service_component: 0.0,
            last_calculated: 0,
        }
    }
}

/// Persisted state. `schema_version` allows future extension without breaking the format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountingSnapshot {
    pub schema_version: u32,
    pub node_id: String,
    pub usage: NodeUsage,
    pub bandwidth: BandwidthUsage,
    pub earnings: NodeEarnings,
    pub contribution: ContributionScore,
    pub timestamp: i64,
}

impl Default for AccountingSnapshot {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            node_id: String::new(),
            usage: NodeUsage::default(),
            bandwidth: BandwidthUsage::default(),
            earnings: NodeEarnings::default(),
            contribution: ContributionScore::default(),
            timestamp: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 7: AccountingMetrics — live AtomicU64 counters
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct AccountingMetrics {
    pub total_bytes_relayed: AtomicU64,
    pub total_bytes_exited: AtomicU64,
    pub total_hidden_service_bytes: AtomicU64,
    pub total_circuits_served: AtomicU64,
    pub total_contribution_units: AtomicU64,
    pub total_hs_connections: AtomicU64,
}

impl AccountingMetrics {
    pub fn new() -> Self {
        Self::default()
    }
}

// ---------------------------------------------------------------------------
// Phase 3: Earnings calculation (pure function — no side effects)
// ---------------------------------------------------------------------------

/// Calculate earnings from usage and bandwidth.
/// Deterministic: same inputs always produce the same output.
pub fn calculate_earnings(usage: &NodeUsage, bandwidth: &BandwidthUsage) -> NodeEarnings {
    let relay_mb = bandwidth.relay_bytes_out() / BYTES_PER_MB;

    let earned = relay_mb
        .saturating_mul(UNITS_PER_MB)
        .saturating_add(usage.circuits_served.saturating_mul(UNITS_PER_CIRCUIT))
        .saturating_add((usage.uptime_seconds / 3600).saturating_mul(UNITS_PER_HOUR))
        .saturating_add(
            usage
                .hidden_service_connections
                .saturating_mul(UNITS_PER_HS_CONN),
        );

    NodeEarnings {
        earned_units: earned,
        spent_units: 0,
        pending_units: 0,
        last_calculated: unix_now(),
    }
}

// ---------------------------------------------------------------------------
// Phase 5: Contribution scoring
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Phase 4: AccountingStore — persistence layer
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct AccountingStore {
    pub snapshot: AccountingSnapshot,
    pub services: HashMap<String, ServiceUsage>,
    path: std::path::PathBuf,
}

impl Default for AccountingStore {
    fn default() -> Self {
        Self {
            snapshot: AccountingSnapshot::default(),
            services: HashMap::new(),
            path: Self::db_path(),
        }
    }
}

impl AccountingStore {
    fn db_path() -> std::path::PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(".zero_protocol")
            .join(DB_FILE)
    }

    /// Load from disk. On any error (missing file, invalid schema, corrupt JSON)
    /// returns a fresh default — never panics. (Phase 8: corruption handling)
    pub fn load(node_id: &str) -> Self {
        let path = Self::db_path();
        let snapshot = if path.exists() {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str::<AccountingSnapshot>(&s).ok())
                .filter(|s| s.schema_version == SCHEMA_VERSION)
                .unwrap_or_else(|| {
                    eprintln!(
                        "[accounting] DB at {} unreadable or wrong schema — starting fresh",
                        path.display()
                    );
                    let mut snap = AccountingSnapshot::default();
                    snap.node_id = node_id.to_string();
                    snap.usage.started_at = unix_now();
                    snap
                })
        } else {
            let mut snap = AccountingSnapshot::default();
            snap.node_id = node_id.to_string();
            snap.usage.started_at = unix_now();
            snap
        };

        let services = HashMap::new(); // ServiceUsage not persisted per-domain in this release
        eprintln!(
            "[accounting] Loaded — node_id={} earned={} circuits_served={}",
            snapshot.node_id, snapshot.earnings.earned_units, snapshot.usage.circuits_served
        );

        Self {
            snapshot,
            services,
            path,
        }
    }

    pub fn save(&mut self) {
        self.update_uptime();
        self.snapshot.timestamp = unix_now();
        self.snapshot.schema_version = SCHEMA_VERSION;
        if let Some(p) = self.path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Ok(s) = serde_json::to_string_pretty(&self.snapshot) {
            let _ = std::fs::write(&self.path, s);
        }
    }

    // -----------------------------------------------------------------------
    // Phase 2: Traffic metering — per-role recording
    // -----------------------------------------------------------------------

    /// Record guard-role bytes (client ↔ first hop).
    pub fn record_guard_bytes(&mut self, bytes_in: u64, bytes_out: u64) {
        self.snapshot.bandwidth.guard_bytes_in = self
            .snapshot
            .bandwidth
            .guard_bytes_in
            .saturating_add(bytes_in);
        self.snapshot.bandwidth.guard_bytes_out = self
            .snapshot
            .bandwidth
            .guard_bytes_out
            .saturating_add(bytes_out);
        self.snapshot.usage.bytes_in = self.snapshot.usage.bytes_in.saturating_add(bytes_in);
        self.snapshot.usage.bytes_out = self.snapshot.usage.bytes_out.saturating_add(bytes_out);
    }

    /// Record mix/relay-role bytes (forwarding between nodes).
    pub fn record_mix_bytes(&mut self, bytes_in: u64, bytes_out: u64) {
        self.snapshot.bandwidth.mix_bytes_in = self
            .snapshot
            .bandwidth
            .mix_bytes_in
            .saturating_add(bytes_in);
        self.snapshot.bandwidth.mix_bytes_out = self
            .snapshot
            .bandwidth
            .mix_bytes_out
            .saturating_add(bytes_out);
        self.snapshot.usage.bytes_in = self.snapshot.usage.bytes_in.saturating_add(bytes_in);
        self.snapshot.usage.bytes_out = self.snapshot.usage.bytes_out.saturating_add(bytes_out);
    }

    /// Record exit-role bytes (last hop ↔ real internet destination).
    pub fn record_exit_bytes(&mut self, bytes_in: u64, bytes_out: u64) {
        self.snapshot.bandwidth.exit_bytes_in = self
            .snapshot
            .bandwidth
            .exit_bytes_in
            .saturating_add(bytes_in);
        self.snapshot.bandwidth.exit_bytes_out = self
            .snapshot
            .bandwidth
            .exit_bytes_out
            .saturating_add(bytes_out);
        self.snapshot.usage.bytes_in = self.snapshot.usage.bytes_in.saturating_add(bytes_in);
        self.snapshot.usage.bytes_out = self.snapshot.usage.bytes_out.saturating_add(bytes_out);
    }

    /// Record hidden-service bytes.
    pub fn record_hs_bytes(&mut self, domain: &str, bytes_in: u64, bytes_out: u64) {
        self.snapshot.bandwidth.hs_bytes_in =
            self.snapshot.bandwidth.hs_bytes_in.saturating_add(bytes_in);
        self.snapshot.bandwidth.hs_bytes_out = self
            .snapshot
            .bandwidth
            .hs_bytes_out
            .saturating_add(bytes_out);
        self.snapshot.usage.bytes_in = self.snapshot.usage.bytes_in.saturating_add(bytes_in);
        self.snapshot.usage.bytes_out = self.snapshot.usage.bytes_out.saturating_add(bytes_out);

        let svc = self
            .services
            .entry(domain.to_string())
            .or_insert_with(|| ServiceUsage {
                domain: domain.to_string(),
                ..Default::default()
            });
        svc.bytes_in = svc.bytes_in.saturating_add(bytes_in);
        svc.bytes_out = svc.bytes_out.saturating_add(bytes_out);
    }

    /// Increment circuits_built counter.
    pub fn record_circuit_built(&mut self) {
        self.snapshot.usage.circuits_built = self.snapshot.usage.circuits_built.saturating_add(1);
    }

    /// Increment circuits_served counter (relay/exit role).
    pub fn record_circuit_served(&mut self) {
        self.snapshot.usage.circuits_served = self.snapshot.usage.circuits_served.saturating_add(1);
    }

    // -----------------------------------------------------------------------
    // Phase 3: Earnings & contribution
    // -----------------------------------------------------------------------

    /// Recalculate earnings from current usage/bandwidth and store the result.
    pub fn refresh_earnings(&mut self) {
        self.snapshot.earnings = calculate_earnings(&self.snapshot.usage, &self.snapshot.bandwidth);
    }

    // -----------------------------------------------------------------------
    // Phase 4: Uptime tracking
    // -----------------------------------------------------------------------

    /// Update `uptime_seconds` based on `started_at` vs now. Idempotent.
    pub fn update_uptime(&mut self) {
        let now = unix_now();
        let started = self.snapshot.usage.started_at;
        if started > 0 && now >= started {
            self.snapshot.usage.uptime_seconds = (now - started) as u64;
        }
        self.snapshot.usage.last_updated = now;
    }

    // -----------------------------------------------------------------------
    // Phase 8: Abuse resistance helpers
    // -----------------------------------------------------------------------

    /// CLI export: return full snapshot as JSON string.
    pub fn export_json(&self) -> String {
        serde_json::to_string_pretty(&self.snapshot).unwrap_or_default()
    }

    /// Print human-readable status summary.
    pub fn print_status(&self) {
        let u = &self.snapshot.usage;
        let b = &self.snapshot.bandwidth;
        let e = &self.snapshot.earnings;
        let c = &self.snapshot.contribution;
        println!("Accounting store: {}", self.path.display());
        println!("  node_id:        {}", self.snapshot.node_id);
        println!("  uptime:         {}s", u.uptime_seconds);
        println!("  bytes_in:       {}", u.bytes_in);
        println!("  bytes_out:      {}", u.bytes_out);
        println!("  circuits_built: {}", u.circuits_built);
        println!("  circuits_served:{}", u.circuits_served);
        println!("  hs_connections: {}", u.hidden_service_connections);
        println!("  contribution:   {:.1}/100", c.score);
        println!("  earned_units:   {}", e.earned_units);
        println!("  spent_units:    {}", e.spent_units);
        println!("  net_units:      {}", e.net_units());
        println!("  relay_mb_out:   {}", b.relay_bytes_out() / BYTES_PER_MB);
    }

    pub fn print_usage(&self) {
        let b = &self.snapshot.bandwidth;
        println!("Bandwidth breakdown:");
        println!(
            "  guard   in={:>12}  out={:>12}",
            b.guard_bytes_in, b.guard_bytes_out
        );
        println!(
            "  mix     in={:>12}  out={:>12}",
            b.mix_bytes_in, b.mix_bytes_out
        );
        println!(
            "  exit    in={:>12}  out={:>12}",
            b.exit_bytes_in, b.exit_bytes_out
        );
        println!(
            "  hs      in={:>12}  out={:>12}",
            b.hs_bytes_in, b.hs_bytes_out
        );
        println!(
            "  TOTAL   in={:>12}  out={:>12}",
            self.snapshot.usage.bytes_in, self.snapshot.usage.bytes_out
        );
    }

    pub fn print_earnings(&self) {
        let e = &self.snapshot.earnings;
        let b = &self.snapshot.bandwidth;
        let u = &self.snapshot.usage;
        let relay_mb = b.relay_bytes_out() / BYTES_PER_MB;
        let uptime_hours = u.uptime_seconds / 3600;
        println!("Earnings breakdown:");
        println!(
            "  relay_mb={} × UNITS_PER_MB={} = {}",
            relay_mb,
            UNITS_PER_MB,
            relay_mb * UNITS_PER_MB
        );
        println!(
            "  circuits_served={} × UNITS_PER_CIRCUIT={} = {}",
            u.circuits_served,
            UNITS_PER_CIRCUIT,
            u.circuits_served * UNITS_PER_CIRCUIT
        );
        println!(
            "  uptime_hours={} × UNITS_PER_HOUR={} = {}",
            uptime_hours,
            UNITS_PER_HOUR,
            uptime_hours * UNITS_PER_HOUR
        );
        println!(
            "  hs_connections={} × UNITS_PER_HS_CONN={} = {}",
            u.hidden_service_connections,
            UNITS_PER_HS_CONN,
            u.hidden_service_connections * UNITS_PER_HS_CONN
        );
        println!("  TOTAL earned: {}", e.earned_units);
        println!("  spent:        {}", e.spent_units);
        println!("  net:          {}", e.net_units());
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
