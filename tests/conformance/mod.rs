//! Zero Protocol V1.0 conformance harness.
//!
//! Implements the measurement apparatus identified as blocker **B-1** in
//! `version2/phase-07-implementation/10_PHASE7_READINESS_REPORT.md`.
//!
//! # What this is for
//!
//! The Phase 7 audit found 1,992 tests and **0 compliance tests**: no test named an EDS
//! requirement or an architecture invariant, so progress toward V1.0 could not be measured.
//! This harness registers all 125 compliance tests from
//! `version2/phase-03-engineering/CONFORMANCE_TEST_MATRIX.md` by identifier and produces a
//! per-test verdict.
//!
//! # Honesty rule
//!
//! A test that has not been written reports [`Verdict::NotImplemented`]. It is **never**
//! reported as passing. A harness that defaults to green would be worse than no harness,
//! because it would make an unmeasured system look measured.
//!
//! # Regression anchors
//!
//! Eleven registered tests are non-waivable anchors — ten protocol *regression anchors*
//! plus the operational anchor `OBS-T01`: each encodes a defect confirmed by the
//! Phase 2.5 ratification sprint. Each **must fail** against the current implementation.
//! An anchor reporting [`Verdict::Pass`] before its remediation lands means the anchor is
//! mis-specified, not that the defect is fixed — see [`Verdict::AnchorUnexpectedPass`].

use std::collections::BTreeMap;
use std::fmt;

/// Outcome of a single compliance test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The requirement is satisfied.
    Pass,
    /// The requirement is not satisfied. Expected for regression anchors pre-remediation.
    Fail,
    /// No test has been written yet. Never treated as a pass.
    NotImplemented,
    /// The test cannot execute in this environment (for example, needs a live topology).
    Skipped,
    /// A regression anchor passed before its remediation landed. The anchor is suspect.
    AnchorUnexpectedPass,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::NotImplemented => "NOT-IMPLEMENTED",
            Verdict::Skipped => "SKIPPED",
            Verdict::AnchorUnexpectedPass => "ANCHOR-UNEXPECTED-PASS",
        };
        write!(f, "{}", s)
    }
}

/// One registered compliance test.
#[derive(Debug, Clone)]
pub struct ComplianceTest {
    /// Test identifier, e.g. `EDS-001-T01`.
    pub id: &'static str,
    /// Owning Engineering Design Specification, e.g. `EDS-001`.
    pub eds: &'static str,
    /// Requirement identifiers this test proves, e.g. `R01`.
    pub requirements: &'static [&'static str],
    /// Architecture invariants verified, e.g. `INV-WIRE-01`.
    pub invariants: &'static [&'static str],
    /// True if this test encodes a confirmed defect and must fail pre-remediation.
    pub anchor: bool,
    /// True for the operational anchor (`OBS-T01`), added by Phase 6. Non-waivable like
    /// the ten protocol anchors, but tracked separately because it verifies the
    /// observability layer rather than the protocol.
    pub operational: bool,
    /// What the test establishes.
    pub description: &'static str,
    /// Current verdict.
    pub verdict: Verdict,
}

/// Aggregate report over all registered tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConformanceReport {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub not_implemented: usize,
    pub skipped: usize,
    pub anchor_unexpected_pass: usize,
    pub anchors_total: usize,
    pub anchors_failing: usize,
}

impl ConformanceReport {
    /// Conformance coverage: the share of registered tests that actually pass.
    ///
    /// `NotImplemented` counts against coverage. That is deliberate — an unwritten test
    /// is not evidence of conformance.
    pub fn coverage_percent(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        (self.pass as f64 / self.total as f64) * 100.0
    }

    /// True when every anchor is failing, which is the expected pre-remediation state.
    ///
    pub fn anchors_behaving(&self) -> bool {
        self.anchors_failing == self.anchors_total && self.anchor_unexpected_pass == 0
    }
}

/// The compliance registry.
pub struct Registry {
    tests: Vec<ComplianceTest>,
}

impl Registry {
    /// Build the registry with all 125 tests from the conformance matrix.
    pub fn new() -> Self {
        Registry {
            tests: build_registry(),
        }
    }

    pub fn all(&self) -> &[ComplianceTest] {
        &self.tests
    }

    pub fn get(&self, id: &str) -> Option<&ComplianceTest> {
        self.tests.iter().find(|t| t.id == id)
    }

    /// All non-waivable anchors: ten protocol plus one operational.
    pub fn anchors(&self) -> impl Iterator<Item = &ComplianceTest> {
        self.tests.iter().filter(|t| t.anchor)
    }

    /// The ten protocol regression anchors.
    pub fn protocol_anchors(&self) -> impl Iterator<Item = &ComplianceTest> {
        self.tests.iter().filter(|t| t.anchor && !t.operational)
    }

    /// The operational anchor(s) — currently `OBS-T01` only.
    pub fn operational_anchors(&self) -> impl Iterator<Item = &ComplianceTest> {
        self.tests.iter().filter(|t| t.anchor && t.operational)
    }

    /// Set a verdict for a test, once the test itself has been written.
    pub fn set_verdict(&mut self, id: &str, v: Verdict) -> bool {
        if let Some(t) = self.tests.iter_mut().find(|t| t.id == id) {
            t.verdict = if t.anchor && v == Verdict::Pass {
                Verdict::AnchorUnexpectedPass
            } else {
                v
            };
            true
        } else {
            false
        }
    }

    pub fn report(&self) -> ConformanceReport {
        let mut r = ConformanceReport {
            total: self.tests.len(),
            ..Default::default()
        };
        for t in &self.tests {
            match t.verdict {
                Verdict::Pass => r.pass += 1,
                Verdict::Fail => r.fail += 1,
                Verdict::NotImplemented => r.not_implemented += 1,
                Verdict::Skipped => r.skipped += 1,
                Verdict::AnchorUnexpectedPass => r.anchor_unexpected_pass += 1,
            }
            if t.anchor {
                r.anchors_total += 1;
                if t.verdict == Verdict::Fail {
                    r.anchors_failing += 1;
                }
            }
        }
        r
    }

    /// Machine-readable report, one line per test, for CI ingestion.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut by_eds: BTreeMap<&str, Vec<&ComplianceTest>> = BTreeMap::new();
        for t in &self.tests {
            by_eds.entry(t.eds).or_default().push(t);
        }
        for (eds, tests) in by_eds {
            out.push_str(&format!("## {}\n", eds));
            for t in tests {
                out.push_str(&format!(
                    "{:<16} {:<24} {}{}\n",
                    t.id,
                    t.verdict.to_string(),
                    if t.anchor { "[ANCHOR] " } else { "" },
                    t.description
                ));
            }
        }
        let r = self.report();
        out.push_str(&format!(
            "\nTOTAL {} | PASS {} | FAIL {} | NOT-IMPLEMENTED {} | SKIPPED {}\n\
             ANCHORS {} (failing {}) | COVERAGE {:.1}%\n",
            r.total,
            r.pass,
            r.fail,
            r.not_implemented,
            r.skipped,
            r.anchors_total,
            r.anchors_failing,
            r.coverage_percent()
        ));
        out
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

/// Shorthand for registering a test.
macro_rules! t {
    ($id:expr, $eds:expr, $reqs:expr, $invs:expr, $anchor:expr, $desc:expr) => {
        ComplianceTest {
            id: $id,
            eds: $eds,
            requirements: &$reqs,
            invariants: &$invs,
            anchor: $anchor,
            operational: false,
            description: $desc,
            verdict: Verdict::NotImplemented,
        }
    };
}

fn build_registry() -> Vec<ComplianceTest> {
    let mut v = Vec::with_capacity(125);

    // ── EDS-001 Packet Construction — 14 tests ────────────────────────────────
    v.push(t!(
        "EDS-001-T01",
        "EDS-001",
        ["R01"],
        ["INV-WIRE-01"],
        true,
        "Wire size byte-identical at every hop, every path length, every category"
    ));
    v.push(t!(
        "EDS-001-T02",
        "EDS-001",
        ["R02"],
        ["INV-WIRE-02"],
        false,
        "Actual path length not inferable from packet structure"
    ));
    v.push(t!(
        "EDS-001-T03",
        "EDS-001",
        ["R03"],
        ["INV-PKT-01"],
        false,
        "Exactly one packet construction path exists"
    ));
    v.push(t!(
        "EDS-001-T04",
        "EDS-001",
        ["R04"],
        ["INV-PKT-02"],
        false,
        "Payload length identical before and after each hop transform"
    ));
    v.push(t!(
        "EDS-001-T05",
        "EDS-001",
        ["R05"],
        ["INV-PKT-03"],
        false,
        "Mid-path payload modification detected only at the terminus"
    ));
    v.push(t!(
        "EDS-001-T06",
        "EDS-001",
        ["R06"],
        ["INV-ROUTE-03"],
        false,
        "Routing authentication covers every byte including filler"
    ));
    v.push(t!(
        "EDS-001-T07",
        "EDS-001",
        ["R07"],
        ["INV-ROUTE-04"],
        false,
        "A hop can recover no address other than its successor"
    ));
    v.push(t!(
        "EDS-001-T08",
        "EDS-001",
        ["R09"],
        ["INV-TIME-01"],
        false,
        "Packets outside the epoch window are rejected"
    ));
    v.push(t!(
        "EDS-001-T09",
        "EDS-001",
        ["R10"],
        ["INV-TIME-01"],
        false,
        "Previously processed packet rejected within validity period"
    ));
    v.push(t!(
        "EDS-001-T10",
        "EDS-001",
        ["R11"],
        ["INV-PKT-04"],
        false,
        "Real, cover and loop packets indistinguishable at intermediate hops"
    ));
    v.push(t!(
        "EDS-001-T11",
        "EDS-001",
        ["R12"],
        [],
        false,
        "Delay beyond maximum is rejected, never clamped"
    ));
    v.push(t!(
        "EDS-001-T12",
        "EDS-001",
        ["R13"],
        ["INV-IMPL-02"],
        false,
        "No network-reachable parse path terminates abnormally"
    ));
    v.push(t!(
        "EDS-001-T13",
        "EDS-001",
        ["R14"],
        ["INV-AUTH-05"],
        false,
        "Rejection indistinguishable from an unrelated host"
    ));
    v.push(t!(
        "EDS-001-T14",
        "EDS-001",
        ["R06"],
        ["INV-ROUTE-03"],
        false,
        "Rejection timing invariant across failure classes"
    ));

    // ── EDS-002 Circuit Lifecycle — 11 tests ──────────────────────────────────
    v.push(t!(
        "EDS-002-T01",
        "EDS-002",
        ["R01"],
        ["INV-ROUTE-02"],
        false,
        "No predecessor-successor association at non-L1-entry positions"
    ));
    v.push(t!(
        "EDS-002-T02",
        "EDS-002",
        ["R02", "R07"],
        ["INV-TRUST-04"],
        false,
        "Selection distributions identical across clients with differing histories"
    ));
    v.push(t!(
        "EDS-002-T03",
        "EDS-002",
        ["R03", "R04"],
        ["INV-AUTH-01", "INV-AUTH-02"],
        true,
        "Unauthenticatable hop causes failure with no weaker retry"
    ));
    v.push(t!(
        "EDS-002-T04",
        "EDS-002",
        ["R06"],
        ["INV-COVER-01"],
        false,
        "Liveness traffic indistinguishable from data traffic"
    ));
    v.push(t!(
        "EDS-002-T05",
        "EDS-002",
        ["R09"],
        [],
        false,
        "Rotation indistinguishable from any other establishment"
    ));
    v.push(t!(
        "EDS-002-T06",
        "EDS-002",
        ["R10"],
        ["INV-TIME-03"],
        false,
        "Key material destroyed on path destruction"
    ));
    v.push(t!(
        "EDS-002-T07",
        "EDS-002",
        ["R11"],
        ["INV-IMPL-01"],
        false,
        "Client termination mid-transfer produces zero egress"
    ));
    v.push(t!(
        "EDS-002-T08",
        "EDS-002",
        ["R12"],
        ["INV-LEVEL-02"],
        false,
        "Sustained failure does not change level, path length or constraints"
    ));
    v.push(t!(
        "EDS-002-T09",
        "EDS-002",
        ["R13"],
        ["INV-TRUST-05"],
        false,
        "Unsatisfiable diversity constraints surfaced, not silently relaxed"
    ));
    v.push(t!(
        "EDS-002-T10",
        "EDS-002",
        ["R14"],
        [],
        false,
        "Recovery does not reuse a failed selection"
    ));
    v.push(t!(
        "EDS-002-T11",
        "EDS-002",
        ["R15"],
        [],
        false,
        "Entry position pinned longer and drawn from a sampled set"
    ));

    // ── EDS-003 Reply Path — 10 tests ─────────────────────────────────────────
    v.push(t!(
        "EDS-003-T01",
        "EDS-003",
        ["R02"],
        ["INV-ROUTE-02", "INV-WIRE-01"],
        true,
        "Return traffic bytes differ on every link"
    ));
    v.push(t!(
        "EDS-003-T02",
        "EDS-003",
        ["R01"],
        ["INV-WIRE-01"],
        false,
        "Return and forward units identical in size and structure"
    ));
    v.push(t!(
        "EDS-003-T03",
        "EDS-003",
        ["R03"],
        ["INV-ROUTE-06"],
        false,
        "Relays retain no return-routing association"
    ));
    v.push(t!(
        "EDS-003-T04",
        "EDS-003",
        ["R04", "R12"],
        ["INV-TIME-01"],
        false,
        "Consumed reply unit cannot be replayed"
    ));
    v.push(t!(
        "EDS-003-T05",
        "EDS-003",
        ["R05"],
        [],
        false,
        "Client inbound processing cost constant in key count"
    ));
    v.push(t!(
        "EDS-003-T06",
        "EDS-003",
        ["R06"],
        [],
        false,
        "Unauthenticated return unit rejected"
    ));
    v.push(t!(
        "EDS-003-T07",
        "EDS-003",
        ["R07"],
        ["INV-ROUTE-06"],
        false,
        "Supply rate unchanged under varying return demand"
    ));
    v.push(t!(
        "EDS-003-T08",
        "EDS-003",
        ["R08"],
        ["INV-ROUTE-06"],
        false,
        "No message type or flag communicates exhaustion"
    ));
    v.push(t!(
        "EDS-003-T09",
        "EDS-003",
        ["R09", "R11"],
        ["INV-ROUTE-06"],
        false,
        "Exhaustion produces no observable change in emission"
    ));
    v.push(t!(
        "EDS-003-T10",
        "EDS-003",
        ["R10"],
        ["INV-IMPL-01"],
        false,
        "Exhaustion causes no fallback and no egress outside the tunnel"
    ));

    // ── EDS-004 Congestion — 12 tests ─────────────────────────────────────────
    v.push(t!(
        "EDS-004-T01",
        "EDS-004",
        ["R01"],
        ["INV-ROUTE-05"],
        false,
        "Queue rule consults no flow-distinguishing input"
    ));
    v.push(t!(
        "EDS-004-T02",
        "EDS-004",
        ["R02"],
        ["INV-ROUTE-05"],
        false,
        "No congestion notification message type exists"
    ));
    v.push(t!(
        "EDS-004-T03",
        "EDS-004",
        ["R03"],
        [],
        false,
        "Queue memory bounded by configuration"
    ));
    v.push(t!(
        "EDS-004-T04",
        "EDS-004",
        ["R04"],
        [],
        false,
        "Applied delay identical under normal and saturated conditions"
    ));
    v.push(t!(
        "EDS-004-T05",
        "EDS-004",
        ["R05"],
        [],
        false,
        "Relay output indistinguishable at equal input rate under load"
    ));
    v.push(t!(
        "EDS-004-T06",
        "EDS-004",
        ["R07"],
        ["INV-LEVEL-02"],
        false,
        "Loss does not change level, path length or constraints"
    ));
    v.push(t!(
        "EDS-004-T07",
        "EDS-004",
        ["R08"],
        [],
        false,
        "Induced congestion does not shift path selection"
    ));
    v.push(t!(
        "EDS-004-T08",
        "EDS-004",
        ["R06", "R06a"],
        ["INV-COVER-04"],
        false,
        "Transitions occur only at epoch boundaries, never at the moment of loss"
    ));
    v.push(t!(
        "EDS-004-T08a",
        "EDS-004",
        ["R06b"],
        ["INV-COVER-04"],
        false,
        "Decision epochs do not cluster across clients"
    ));
    v.push(t!(
        "EDS-004-T08b",
        "EDS-004",
        ["R06"],
        ["INV-COVER-04"],
        false,
        "No code path from congestion observation to rung change"
    ));
    v.push(t!(
        "EDS-004-T08c",
        "EDS-004",
        ["R06d"],
        ["INV-COVER-04"],
        false,
        "Emergency descent rare, bounded and unpredictable"
    ));
    v.push(t!(
        "EDS-004-T09",
        "EDS-004",
        ["R10"],
        ["INV-AUTH-05"],
        false,
        "Congested relay probe response indistinguishable"
    ));

    // ── EDS-005 Authority System — 11 tests ───────────────────────────────────
    v.push(t!(
        "EDS-005-T01",
        "EDS-005",
        ["R01"],
        ["INV-TRUST-01"],
        false,
        "Unsigned membership rejected"
    ));
    v.push(t!(
        "EDS-005-T02",
        "EDS-005",
        ["R01"],
        ["INV-TRUST-01"],
        false,
        "Below-threshold membership rejected"
    ));
    v.push(t!(
        "EDS-005-T03",
        "EDS-005",
        ["R02"],
        ["INV-TRUST-01"],
        false,
        "No alternative unsigned retrieval path exists"
    ));
    v.push(t!(
        "EDS-005-T04",
        "EDS-005",
        ["R06"],
        ["INV-TRUST-06"],
        false,
        "Client with fewer than three trust roots refuses to bootstrap"
    ));
    v.push(t!(
        "EDS-005-T05",
        "EDS-005",
        ["R04", "R05"],
        ["INV-TRUST-02"],
        false,
        "Replayed earlier membership document rejected"
    ));
    v.push(t!(
        "EDS-005-T06",
        "EDS-005",
        ["R05"],
        ["INV-TRUST-02"],
        false,
        "Future-dated membership rejected"
    ));
    v.push(t!(
        "EDS-005-T07",
        "EDS-005",
        ["R08"],
        ["INV-TRUST-06"],
        false,
        "Divergent authorities cause fail-closed, not majority selection"
    ));
    v.push(t!(
        "EDS-005-T08",
        "EDS-005",
        ["R09"],
        ["INV-TRUST-03"],
        false,
        "Discovery-learned node is not selectable until attested"
    ));
    v.push(t!(
        "EDS-005-T09",
        "EDS-005",
        ["R10"],
        [],
        false,
        "Discovery response does not exceed request size pre-validation"
    ));
    v.push(t!(
        "EDS-005-T10",
        "EDS-005",
        ["R03"],
        ["INV-AUTH-06"],
        false,
        "No key persisted from a peer without prior verification"
    ));
    v.push(t!(
        "EDS-005-T11",
        "EDS-005",
        ["R12"],
        ["INV-TRUST-01"],
        false,
        "Path construction ceases when membership expires"
    ));

    // ── EDS-006 Traffic Shaping — 13 tests ────────────────────────────────────
    v.push(t!(
        "EDS-006-T01",
        "EDS-006",
        ["R01"],
        ["INV-COVER-01"],
        true,
        "Emission rate distribution identical under idle and saturating load"
    ));
    v.push(t!(
        "EDS-006-T02",
        "EDS-006",
        ["R02"],
        ["INV-COVER-01"],
        true,
        "No code path from traffic arrival to emission"
    ));
    v.push(t!(
        "EDS-006-T03",
        "EDS-006",
        ["R04"],
        ["INV-COVER-02"],
        false,
        "No significant periodicity in emission times"
    ));
    v.push(t!(
        "EDS-006-T04",
        "EDS-006",
        ["R05"],
        ["INV-COVER-03"],
        false,
        "Ratio between adjacent rungs constant"
    ));
    v.push(t!(
        "EDS-006-T05",
        "EDS-006",
        ["R07"],
        ["INV-COVER-03"],
        false,
        "No rung skipping under any demand profile"
    ));
    v.push(t!(
        "EDS-006-T06",
        "EDS-006",
        ["R08", "R09"],
        ["INV-COVER-04"],
        false,
        "Transitions epoch-gated; descent requires a stronger excursion"
    ));
    v.push(t!(
        "EDS-006-T07",
        "EDS-006",
        ["R11"],
        ["INV-COVER-04"],
        false,
        "Transition times do not cluster across clients"
    ));
    v.push(t!(
        "EDS-006-T08",
        "EDS-006",
        ["R12", "R13"],
        ["INV-COVER-03"],
        false,
        "Two clients at different levels with equal volume occupy the same rung"
    ));
    v.push(t!(
        "EDS-006-T09",
        "EDS-006",
        ["R14"],
        ["INV-PKT-04"],
        false,
        "Cover, loop and real packets indistinguishable at intermediate hops"
    ));
    v.push(t!(
        "EDS-006-T10",
        "EDS-006",
        ["R15"],
        [],
        false,
        "Client-originated cover present on the access link at every level"
    ));
    v.push(t!(
        "EDS-006-T11",
        "EDS-006",
        ["R16"],
        [],
        false,
        "Cover suppression detectable by the originator"
    ));
    v.push(t!(
        "EDS-006-T12",
        "EDS-006",
        ["R17"],
        ["INV-ROUTE-06"],
        false,
        "Reply supply rate determined by rung alone"
    ));
    v.push(t!(
        "EDS-006-T13",
        "EDS-006",
        ["R18"],
        ["INV-WIRE-03"],
        false,
        "No separately identifiable keepalive traffic"
    ));

    // ── EDS-007 Client Behaviour — 14 tests ───────────────────────────────────
    v.push(t!(
        "EDS-007-T01",
        "EDS-007",
        ["R01"],
        ["INV-IMPL-01"],
        true,
        "Abnormal client termination mid-transfer produces zero egress"
    ));
    v.push(t!(
        "EDS-007-T02",
        "EDS-007",
        ["R02"],
        ["INV-IMPL-01"],
        false,
        "Tunnel does not operate when containment cannot be established"
    ));
    v.push(t!(
        "EDS-007-T03",
        "EDS-007",
        ["R03"],
        ["INV-IMPL-01"],
        false,
        "Containment removed only after traffic ceases on clean shutdown"
    ));
    v.push(t!(
        "EDS-007-T04",
        "EDS-007",
        ["R04"],
        ["INV-IMPL-01"],
        false,
        "No uncontained address family on a dual-stack network"
    ));
    v.push(t!(
        "EDS-007-T05",
        "EDS-007",
        ["R05"],
        [],
        false,
        "Configuration change handled on notification with zero egress"
    ));
    v.push(t!(
        "EDS-007-T06",
        "EDS-007",
        ["R06"],
        ["INV-LEVEL-03"],
        false,
        "Containment behaviour identical at every protection level"
    ));
    v.push(t!(
        "EDS-007-T07",
        "EDS-007",
        ["R07"],
        ["INV-LEVEL-02"],
        false,
        "Degraded conditions do not change protection level"
    ));
    v.push(t!(
        "EDS-007-T08",
        "EDS-007",
        ["R08"],
        ["INV-LEVEL-02"],
        false,
        "Level change from a local process is rejected"
    ));
    v.push(t!(
        "EDS-007-T09",
        "EDS-007",
        ["R09", "R10"],
        [],
        false,
        "Level change performs teardown, randomised wait and new entry selection"
    ));
    v.push(t!(
        "EDS-007-T10",
        "EDS-007",
        ["R11"],
        ["INV-TRUST-04"],
        false,
        "Selection identical across clients with differing histories"
    ));
    v.push(t!(
        "EDS-007-T11",
        "EDS-007",
        ["R12"],
        ["INV-EXIT-02"],
        false,
        "Context capacity exhaustion retires, never merges"
    ));
    v.push(t!(
        "EDS-007-T12",
        "EDS-007",
        ["R13"],
        ["INV-TRUST-05"],
        false,
        "Unsatisfiable constraints are surfaced"
    ));
    v.push(t!(
        "EDS-007-T13",
        "EDS-007",
        ["R14"],
        ["INV-WIRE-03"],
        false,
        "Fetch cadence invariant across levels and activity states"
    ));
    v.push(t!(
        "EDS-007-T14",
        "EDS-007",
        ["R15"],
        ["INV-TRUST-01"],
        false,
        "Path construction ceases without valid membership"
    ));

    // ── EDS-008 Relay Behaviour — 12 tests ────────────────────────────────────
    v.push(t!(
        "EDS-008-T01",
        "EDS-008",
        ["R02", "R02a"],
        ["INV-ROUTE-02"],
        true,
        "No predecessor-successor association at any non-L1-entry relay"
    ));
    v.push(t!(
        "EDS-008-T02",
        "EDS-008",
        ["R03"],
        [],
        false,
        "Delay beyond maximum discarded, never clamped"
    ));
    v.push(t!(
        "EDS-008-T03",
        "EDS-008",
        ["R05"],
        ["INV-TIME-02"],
        true,
        "Replay detection memory independent of session count"
    ));
    v.push(t!(
        "EDS-008-T04",
        "EDS-008",
        ["R06"],
        ["INV-TIME-02"],
        false,
        "Detection state discarded wholesale at epoch rollover"
    ));
    v.push(t!(
        "EDS-008-T05",
        "EDS-008",
        ["R07"],
        [],
        false,
        "No detection state restored after restart"
    ));
    v.push(t!(
        "EDS-008-T06",
        "EDS-008",
        ["R08"],
        ["INV-AUTH-05"],
        false,
        "Unauthenticated probe response indistinguishable from a control host"
    ));
    v.push(t!(
        "EDS-008-T07",
        "EDS-008",
        ["R09"],
        ["INV-AUTH-04"],
        false,
        "Invalid initiation rejection far cheaper than valid processing"
    ));
    v.push(t!(
        "EDS-008-T08",
        "EDS-008",
        ["R10"],
        ["INV-PKT-04"],
        false,
        "Cover and real packet handling indistinguishable at the relay"
    ));
    v.push(t!(
        "EDS-008-T09",
        "EDS-008",
        ["R11"],
        ["INV-IMPL-02"],
        false,
        "No network-reachable parse path terminates abnormally"
    ));
    v.push(t!(
        "EDS-008-T10",
        "EDS-008",
        ["R12"],
        [],
        false,
        "Relay output indistinguishable at low and high load"
    ));
    v.push(t!(
        "EDS-008-T11",
        "EDS-008",
        ["R13"],
        [],
        false,
        "No per-node delay parameter present in membership records"
    ));
    v.push(t!(
        "EDS-008-T12",
        "EDS-008",
        ["R14"],
        ["INV-TIME-03"],
        false,
        "Key material destroyed after the epoch grace period"
    ));

    // ── EDS-009 Exit Behaviour — 11 tests ─────────────────────────────────────
    v.push(t!(
        "EDS-009-T01",
        "EDS-009",
        ["R01", "R02"],
        ["INV-EXIT-01", "INV-IMPL-03"],
        true,
        "Blocked destinations rejected identically on every egress path"
    ));
    v.push(t!(
        "EDS-009-T02",
        "EDS-009",
        ["R03"],
        ["INV-EXIT-01"],
        false,
        "No egress when the enforcement point cannot evaluate"
    ));
    v.push(t!(
        "EDS-009-T03",
        "EDS-009",
        ["R04", "R05"],
        ["INV-EXIT-02"],
        false,
        "Distinct activity contexts not associable at the exit"
    ));
    v.push(t!(
        "EDS-009-T04",
        "EDS-009",
        ["R06"],
        ["INV-LEVEL-03"],
        false,
        "Isolation behaviour identical at every protection level"
    ));
    v.push(t!(
        "EDS-009-T05",
        "EDS-009",
        ["R07"],
        ["INV-EXIT-03"],
        false,
        "One client cannot exhaust exit resources"
    ));
    v.push(t!(
        "EDS-009-T06",
        "EDS-009",
        ["R08"],
        ["INV-EXIT-02"],
        true,
        "Flow attribute allocation uniformly random, not sequential"
    ));
    v.push(t!(
        "EDS-009-T07",
        "EDS-009",
        ["R09"],
        [],
        false,
        "Name resolution performed at the exit"
    ));
    v.push(t!(
        "EDS-009-T08",
        "EDS-009",
        ["R10"],
        [],
        false,
        "Resolution state isolated per activity context"
    ));
    v.push(t!(
        "EDS-009-T09",
        "EDS-009",
        ["R11"],
        [],
        false,
        "Exit retains no client network address"
    ));
    v.push(t!(
        "EDS-009-T10",
        "EDS-009",
        ["R12"],
        [],
        false,
        "Unauthenticated return traffic rejected by the client"
    ));
    v.push(t!(
        "EDS-009-T11",
        "EDS-009",
        ["R14"],
        [],
        false,
        "No public egress at the prohibiting protection level"
    ));

    // ── OBS Observability — 7 tests ───────────────────────────────────────────
    v.push(t!(
        "OBS-T01",
        "OBS",
        ["OBS-C1"],
        ["INV-ROUTE-02"],
        true,
        "No cross-node log correlation on any field"
    ));
    v.push(t!(
        "OBS-T02",
        "OBS",
        ["OBS-C1"],
        ["INV-ROUTE-02"],
        false,
        "No metric carries a peer, circuit or destination label"
    ));
    v.push(t!(
        "OBS-T03",
        "OBS",
        ["OBS-C3"],
        ["INV-AUTH-05"],
        false,
        "Health and metrics endpoints unreachable off-host"
    ));
    v.push(t!(
        "OBS-T04",
        "OBS",
        ["OBS-C2"],
        ["INV-COVER-01"],
        false,
        "Emitted traffic identical with telemetry enabled and disabled"
    ));
    v.push(t!(
        "OBS-T05",
        "OBS",
        ["OBS-C4"],
        [],
        false,
        "Release build contains no TRACE capability"
    ));
    v.push(t!(
        "OBS-T06",
        "OBS",
        ["OBS-C1", "OBS-C5"],
        ["INV-ROUTE-02"],
        false,
        "No prohibited field present in persisted logs"
    ));
    v.push(t!(
        "OBS-T07",
        "OBS",
        ["OBS-C1"],
        ["INV-TIME-02"],
        false,
        "replay_state_bytes does not scale with session count"
    ));

    // ── INST Installer — 10 tests ─────────────────────────────────────────────
    v.push(t!(
        "INST-T01",
        "INST",
        ["INST-C1"],
        ["INV-AUTH-05"],
        false,
        "Health endpoints unreachable off-host after install"
    ));
    v.push(t!(
        "INST-T02",
        "INST",
        ["INST-C3"],
        ["INV-TIME-03"],
        false,
        "No plaintext key material on disk"
    ));
    v.push(t!(
        "INST-T03",
        "INST",
        ["INST-C4"],
        [],
        false,
        "Tampered binary aborts install with no override path"
    ));
    v.push(t!(
        "INST-T04",
        "INST",
        ["INST-C5"],
        ["INV-TIME-01"],
        false,
        "Install aborts when the clock is outside tolerance"
    ));
    v.push(t!(
        "INST-T05",
        "INST",
        ["INST-C1"],
        [],
        false,
        "DEBUG logging cannot be configured on a production role"
    ));
    v.push(t!(
        "INST-T06",
        "INST",
        ["INST-C1"],
        ["INV-AUTH-05"],
        false,
        "No option exists to bind health endpoints externally"
    ));
    v.push(t!(
        "INST-T07",
        "INST",
        [],
        [],
        false,
        "Every install step is idempotent and resumable"
    ));
    v.push(t!(
        "INST-T08",
        "INST",
        ["INST-C6"],
        ["INV-TRUST-03"],
        false,
        "Node failing a probation criterion is not promoted"
    ));
    v.push(t!(
        "INST-T09",
        "INST",
        ["INST-C2"],
        [],
        false,
        "No private key material transmitted at any step"
    ));
    v.push(t!(
        "INST-T10",
        "INST",
        ["INST-C7"],
        [],
        false,
        "Exit role install cannot proceed without risk acknowledgement"
    ));

    // OBS-T01 is the operational anchor introduced by the Phase 6 package. It is
    // non-waivable like the ten protocol anchors but verifies the observability layer.
    if let Some(t) = v.iter_mut().find(|t| t.id == "OBS-T01") {
        t.operational = true;
    }

    v
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry must contain exactly the 125 tests in the conformance matrix.
    #[test]
    fn registry_contains_all_125_tests() {
        let r = Registry::new();
        assert_eq!(
            r.all().len(),
            125,
            "conformance matrix defines 125 tests; registry has {}",
            r.all().len()
        );
    }

    /// Ten protocol regression anchors plus one operational anchor.
    #[test]
    fn registry_contains_ten_protocol_and_one_operational_anchor() {
        let r = Registry::new();
        let protocol: Vec<_> = r.protocol_anchors().map(|t| t.id).collect();
        let operational: Vec<_> = r.operational_anchors().map(|t| t.id).collect();
        assert_eq!(
            protocol.len(),
            10,
            "expected 10 protocol anchors, found {}: {:?}",
            protocol.len(),
            protocol
        );
        assert_eq!(operational, vec!["OBS-T01"]);
        assert_eq!(r.anchors().count(), 11, "11 non-waivable anchors in total");
    }

    /// The ten anchors are the ones named in the conformance matrix.
    #[test]
    fn anchor_identities_match_the_matrix() {
        let r = Registry::new();
        let mut got: Vec<&str> = r.anchors().map(|t| t.id).collect();
        got.sort_unstable();
        let mut want = vec![
            "EDS-001-T01",
            "EDS-002-T03",
            "EDS-003-T01",
            "EDS-006-T01",
            "EDS-006-T02",
            "EDS-007-T01",
            "EDS-008-T01",
            "EDS-008-T03",
            "EDS-009-T01",
            "EDS-009-T06",
            "OBS-T01",
        ];
        want.sort_unstable();
        assert_eq!(got, want);
    }

    /// Test identifiers must be unique.
    #[test]
    fn test_ids_are_unique() {
        let r = Registry::new();
        let mut ids: Vec<&str> = r.all().iter().map(|t| t.id).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "duplicate test identifier in registry");
    }

    /// Unwritten tests must never report a pass.
    #[test]
    fn unwritten_tests_report_not_implemented() {
        let r = Registry::new();
        let rep = r.report();
        assert_eq!(rep.pass, 0, "no test may pass before it is written");
        assert_eq!(rep.not_implemented, 125);
        assert!((rep.coverage_percent() - 0.0).abs() < f64::EPSILON);
    }

    /// An anchor that passes is reclassified, never accepted as a pass.
    #[test]
    fn anchor_passing_is_flagged_as_suspect() {
        let mut r = Registry::new();
        assert!(r.set_verdict("EDS-003-T01", Verdict::Pass));
        assert_eq!(
            r.get("EDS-003-T01").unwrap().verdict,
            Verdict::AnchorUnexpectedPass,
            "an anchor passing pre-remediation means the anchor is mis-specified"
        );
    }

    /// Every registered test names its owning EDS and a description.
    #[test]
    fn every_test_is_fully_described() {
        let r = Registry::new();
        for t in r.all() {
            assert!(!t.id.is_empty(), "test with empty id");
            assert!(!t.eds.is_empty(), "{} has no EDS", t.id);
            assert!(!t.description.is_empty(), "{} has no description", t.id);
        }
    }

    /// Anchors must carry at least one invariant — an anchor that verifies nothing
    /// architectural is not an anchor.
    #[test]
    fn every_anchor_names_an_invariant() {
        let r = Registry::new();
        for t in r.anchors() {
            assert!(
                !t.invariants.is_empty(),
                "anchor {} names no invariant",
                t.id
            );
        }
    }
}
