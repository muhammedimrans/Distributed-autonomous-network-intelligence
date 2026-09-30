//! Developer / Admin side of node enrollment (ADR 0041). Authority-host tooling:
//! compiled only with `dev-fixtures` or `authority-live`, never into the operator's
//! normal release binary.
//!
//! Everything here is local-file state under `~/.zero_protocol/enrollment/requests/`
//! plus the existing `RelayAdmissionRoster`. There is **no** network API: the
//! operator hands over `enrollment-request.json` out of band (`request import`).
//!
//! Roles: the Developer runs `request review|approve|reject`; the Admin runs
//! `issue`. In this version the split is an operational boundary (file/OS
//! permissions, separate reviewer names in the record), not a cryptographic one.
//! `issue` refuses unless a request is `Approved`, and mints the code through the
//! existing roster — the same credential as ADR 0034, with expiry, single use and
//! request/fingerprint/role/endpoint binding.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::relay_admission::{IssueBinding, RelayAdmissionRoster};
use crate::enrollment::{
    all_nodes, encode_access_code, endpoint_string, fetch_verified_nodes, now_unix, parse_ttl,
    write_atomic, EnrollmentRequest,
};

pub const RECORD_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ReviewState {
    Pending,
    Approved {
        reviewer: String,
        at: u64,
    },
    Rejected {
        reviewer: String,
        reason: String,
        at: u64,
    },
    CodeIssued {
        issued_at: u64,
        expires_at: u64,
    },
}

impl ReviewState {
    pub fn label(&self) -> &'static str {
        match self {
            ReviewState::Pending => "PENDING_REVIEW",
            ReviewState::Approved { .. } => "APPROVED",
            ReviewState::Rejected { .. } => "REJECTED",
            ReviewState::CodeIssued { .. } => "CODE_ISSUED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Warn,
    NotEvaluable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

fn check(name: &str, status: CheckStatus, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        name: name.to_string(),
        status,
        detail: detail.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewSummary {
    pub at: u64,
    /// No check failed (warnings and not-evaluable items do not block).
    pub passed: bool,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReviewRecord {
    pub schema: u32,
    pub request: EnrollmentRequest,
    pub state: ReviewState,
    pub imported_at: u64,
    #[serde(default)]
    pub last_review: Option<ReviewSummary>,
}

pub fn default_requests_dir() -> PathBuf {
    crate::node_install::config_dir()
        .join("enrollment")
        .join("requests")
}

/// Request ids are 64 lowercase hex chars; anything else is rejected before it can
/// reach a filesystem path (no traversal through a crafted id).
fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn record_path(dir: &Path, id: &str) -> Result<PathBuf, String> {
    if !valid_id(id) {
        return Err("invalid request id".into());
    }
    Ok(dir.join(format!("{id}.json")))
}

/// Serialise read-modify-write cycles on the request records across processes (a
/// concurrent approve/reject/review/issue on one request must not overwrite another's
/// change). Lock order everywhere: records lock first, roster lock second.
fn records_lock(dir: &Path) -> Result<crate::enrollment::FileLock, String> {
    crate::enrollment::lock_exclusive(&dir.join(".records.lock"))
        .map_err(|e| format!("cannot lock request records: {e}"))
}

pub fn save_record(dir: &Path, rec: &ReviewRecord) -> Result<(), String> {
    let path = record_path(dir, &rec.request.request_id)?;
    let json = serde_json::to_vec_pretty(rec).map_err(|e| format!("serialize record: {e}"))?;
    write_atomic(&path, &json, 0o600).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn load_record(dir: &Path, id: &str) -> Result<ReviewRecord, String> {
    let path = record_path(dir, id)?;
    let raw = std::fs::read(&path).map_err(|_| format!("no such request: {id}"))?;
    let rec: ReviewRecord =
        serde_json::from_slice(&raw).map_err(|e| format!("request record is corrupt: {e}"))?;
    if rec.request.request_id != id {
        return Err("request record does not match its id".into());
    }
    Ok(rec)
}

pub fn list_records(dir: &Path) -> Result<Vec<ReviewRecord>, String> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("read {}: {e}", dir.display())),
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(id) = name.strip_suffix(".json") {
            if valid_id(id) {
                if let Ok(rec) = load_record(dir, id) {
                    out.push(rec);
                }
            }
        }
    }
    out.sort_by_key(|r| (r.imported_at, r.request.request_id.clone()));
    Ok(out)
}

/// Resolve a full id or a unique prefix of at least 8 characters.
pub fn resolve_id(dir: &Path, given: &str) -> Result<String, String> {
    if valid_id(given) {
        return Ok(given.to_string());
    }
    if given.len() < 8 || !given.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "request id must be the full id or a unique prefix of at least 8 hex chars".into(),
        );
    }
    let matches: Vec<String> = list_records(dir)?
        .into_iter()
        .map(|r| r.request.request_id)
        .filter(|id| id.starts_with(&given.to_ascii_lowercase()))
        .collect();
    match matches.len() {
        1 => Ok(matches.into_iter().next().unwrap_or_default()),
        0 => Err(format!("no such request: {given}")),
        _ => Err(format!("ambiguous request id prefix: {given}")),
    }
}

/// Import an operator's `enrollment-request.json`. Validates the request fully
/// (id, descriptor signature, fingerprint, role, endpoint) before storing it.
/// Idempotent for an identical, already-imported request.
pub fn import_request(dir: &Path, file: &Path, now: u64) -> Result<(String, bool), String> {
    let request = EnrollmentRequest::from_file(file)?;
    let id = request.request_id.clone();
    let _lock = records_lock(dir)?;
    if load_record(dir, &id).is_ok() {
        return Ok((id, false));
    }
    save_record(
        dir,
        &ReviewRecord {
            schema: RECORD_SCHEMA,
            request,
            state: ReviewState::Pending,
            imported_at: now,
            last_review: None,
        },
    )?;
    Ok((id, true))
}

fn load_roster_if_present(path: &Path) -> Result<Option<RelayAdmissionRoster>, String> {
    if !path.exists() {
        return Ok(None);
    }
    RelayAdmissionRoster::load(path)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Checks that need no network: request validity, role, endpoint syntax, and
/// duplicate/conflicting fingerprint or endpoint against other requests and the
/// admission roster.
pub fn local_checks(dir: &Path, rec: &ReviewRecord, roster_path: &Path) -> Vec<CheckResult> {
    let req = &rec.request;
    let mut out = Vec::new();

    match req.validate() {
        Ok(()) => out.push(check(
            "request-valid",
            CheckStatus::Pass,
            "id, descriptor signature, fingerprint, role and endpoint are consistent",
        )),
        Err(e) => out.push(check("request-valid", CheckStatus::Fail, e)),
    }
    out.push(check(
        "role",
        CheckStatus::Pass,
        format!("requested role: {}", req.role),
    ));
    match crate::node_install::validate_bind_addr(&req.announce_endpoint) {
        Ok(()) => out.push(check(
            "endpoint",
            CheckStatus::Pass,
            format!("{} is a routable ip:port", req.announce_endpoint),
        )),
        Err(e) => out.push(check("endpoint", CheckStatus::Fail, e)),
    }

    let others: Vec<ReviewRecord> = list_records(dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            r.request.request_id != req.request_id
                && !matches!(r.state, ReviewState::Rejected { .. })
        })
        .collect();
    let dup_fp: Vec<&str> = others
        .iter()
        .filter(|r| r.request.fingerprint() == req.fingerprint())
        .map(|r| r.request.request_id.as_str())
        .collect();
    if dup_fp.is_empty() {
        out.push(check(
            "duplicate-fingerprint",
            CheckStatus::Pass,
            "no other open request has this fingerprint",
        ));
    } else {
        out.push(check(
            "duplicate-fingerprint",
            CheckStatus::Fail,
            format!(
                "another open request already uses this fingerprint: {}",
                dup_fp[0]
            ),
        ));
    }
    let dup_ep: Vec<&str> = others
        .iter()
        .filter(|r| {
            r.request.fingerprint() != req.fingerprint()
                && r.request.announce_endpoint == req.announce_endpoint
        })
        .map(|r| r.request.request_id.as_str())
        .collect();
    if dup_ep.is_empty() {
        out.push(check(
            "duplicate-endpoint",
            CheckStatus::Pass,
            "no other open request advertises this endpoint",
        ));
    } else {
        out.push(check(
            "duplicate-endpoint",
            CheckStatus::Fail,
            format!(
                "another open request advertises this endpoint: {}",
                dup_ep[0]
            ),
        ));
    }

    match load_roster_if_present(roster_path) {
        Err(e) => out.push(check("admission-roster", CheckStatus::Fail, e)),
        Ok(None) => out.push(check(
            "admission-roster",
            CheckStatus::Pass,
            "no roster yet; this fingerprint is not admitted",
        )),
        Ok(Some(roster)) => match roster
            .entries
            .iter()
            .find(|e| e.fingerprint == req.fingerprint())
        {
            None => out.push(check(
                "admission-roster",
                CheckStatus::Pass,
                "fingerprint is not in the roster",
            )),
            Some(e) if e.revoked => out.push(check(
                "admission-roster",
                CheckStatus::Fail,
                "fingerprint is revoked in the roster",
            )),
            Some(e) if e.redeemed_at.is_some() || !RelayAdmissionRoster::is_one_time(e) => out
                .push(check(
                    "admission-roster",
                    CheckStatus::Fail,
                    "fingerprint is already admitted",
                )),
            Some(_) => out.push(check(
                "admission-roster",
                CheckStatus::Warn,
                "a one-time access code was already issued for this fingerprint",
            )),
        },
    }
    out
}

/// Checks that need the network: UDP reachability of the announced endpoint (the
/// existing ADR 0040 probe) and, when a consensus URL is given, endpoint/fingerprint
/// duplicates and /16 (IPv6 /32) subnet overlap against the verified consensus.
pub async fn network_checks(
    rec: &ReviewRecord,
    consensus_dir: Option<&str>,
    skip_reachability: bool,
) -> Vec<CheckResult> {
    let req = &rec.request;
    let mut out = Vec::new();
    let announce: Option<std::net::SocketAddr> = req.announce_endpoint.parse().ok();

    if skip_reachability {
        out.push(check(
            "reachability",
            CheckStatus::NotEvaluable,
            "skipped by the reviewer",
        ));
    } else {
        match announce {
            Some(a) if a.is_ipv4() => {
                if crate::guard::is_reachable(&req.announce_endpoint).await {
                    out.push(check(
                        "reachability",
                        CheckStatus::Pass,
                        "the node answered the V3 liveness probe over UDP (proves reachability, not identity)",
                    ));
                } else {
                    out.push(check(
                        "reachability",
                        CheckStatus::Fail,
                        "no answer to the UDP liveness probe: node stopped, port closed, or firewall",
                    ));
                }
            }
            Some(_) => out.push(check(
                "reachability",
                CheckStatus::NotEvaluable,
                "the liveness probe is IPv4-only (spec/handshake.md section 8)",
            )),
            None => out.push(check(
                "reachability",
                CheckStatus::Fail,
                "announce endpoint does not parse",
            )),
        }
    }

    match consensus_dir {
        None => out.push(check(
            "consensus-comparison",
            CheckStatus::NotEvaluable,
            "no --dir given: duplicate and subnet checks against the consensus were skipped",
        )),
        Some(url) => match fetch_verified_nodes(url).await {
            Err(e) => out.push(check(
                "consensus-comparison",
                CheckStatus::NotEvaluable,
                format!("could not obtain a verified consensus: {e}"),
            )),
            Ok(nl) => {
                let listed = all_nodes(&nl).any(|n| n.fingerprint == req.fingerprint());
                out.push(if listed {
                    check(
                        "consensus-fingerprint",
                        CheckStatus::Fail,
                        "this fingerprint is already in the consensus",
                    )
                } else {
                    check(
                        "consensus-fingerprint",
                        CheckStatus::Pass,
                        "fingerprint is not in the consensus",
                    )
                });
                let same_ep: Vec<&str> = all_nodes(&nl)
                    .filter(|n| {
                        n.address
                            .parse::<std::net::SocketAddr>()
                            .ok()
                            .and_then(|a| endpoint_string(&a.ip().to_string(), a.port()))
                            .as_deref()
                            == announce.map(|a| a.to_string()).as_deref()
                    })
                    .map(|n| n.fingerprint.as_str())
                    .collect();
                out.push(if same_ep.is_empty() {
                    check(
                        "consensus-endpoint",
                        CheckStatus::Pass,
                        "no consensus relay advertises this endpoint",
                    )
                } else {
                    check(
                        "consensus-endpoint",
                        CheckStatus::Fail,
                        format!("endpoint already used by {}", same_ep[0]),
                    )
                });
                let overlap = all_nodes(&nl)
                    .filter(|n| crate::net_prefix::same_subnet(&n.address, &req.announce_endpoint))
                    .count();
                out.push(if overlap == 0 {
                    check("diversity-subnet", CheckStatus::Pass, "no consensus relay shares this /16 (IPv6 /32)")
                } else {
                    check(
                        "diversity-subnet",
                        CheckStatus::Warn,
                        format!("{overlap} consensus relay(s) share this /16 (advisory: enforced at path selection, not at admission)"),
                    )
                });
                out.push(check(
                    "diversity-as-provider-country",
                    CheckStatus::NotEvaluable,
                    "AS / provider / country are attributed by the DirAuths after admission (ADR 0010)",
                ));
            }
        },
    }
    out
}

/// Run all checks, store the result on the record and return it. Only a `Pending`
/// request can be reviewed.
pub async fn review_request(
    dir: &Path,
    id: &str,
    roster_path: &Path,
    consensus_dir: Option<&str>,
    skip_reachability: bool,
    now: u64,
) -> Result<ReviewSummary, String> {
    let rec = load_record(dir, id)?;
    if rec.state != ReviewState::Pending {
        return Err(format!(
            "request is {}; only PENDING_REVIEW requests can be reviewed",
            rec.state.label()
        ));
    }
    let mut checks = local_checks(dir, &rec, roster_path);
    checks.extend(network_checks(&rec, consensus_dir, skip_reachability).await);
    let summary = ReviewSummary {
        at: now,
        passed: !checks.iter().any(|c| c.status == CheckStatus::Fail),
        checks,
    };
    let _lock = records_lock(dir)?;
    let mut rec = load_record(dir, id)?;
    if rec.state != ReviewState::Pending {
        return Err(format!(
            "request changed to {} while it was being reviewed",
            rec.state.label()
        ));
    }
    rec.last_review = Some(summary.clone());
    save_record(dir, &rec)?;
    Ok(summary)
}

/// Approve a pending request. Requires a stored review with no failed check, and
/// re-runs the local (network-free) checks so a change since the review is caught.
pub fn approve_request(
    dir: &Path,
    id: &str,
    roster_path: &Path,
    reviewer: &str,
    now: u64,
) -> Result<(), String> {
    if reviewer.trim().is_empty() || reviewer.len() > 128 {
        return Err("--reviewer <name> is required (1-128 chars)".into());
    }
    let _lock = records_lock(dir)?;
    let mut rec = load_record(dir, id)?;
    if rec.state != ReviewState::Pending {
        return Err(format!(
            "request is {}; only PENDING_REVIEW requests can be approved",
            rec.state.label()
        ));
    }
    match &rec.last_review {
        None => {
            return Err("run `zero relay-admission request review <id>` before approving".into())
        }
        Some(r) if !r.passed => {
            return Err("the last review had failing checks; fix them and re-run review".into())
        }
        Some(_) => {}
    }
    if let Some(bad) = local_checks(dir, &rec, roster_path)
        .into_iter()
        .find(|c| c.status == CheckStatus::Fail)
    {
        return Err(format!("check '{}' now fails: {}", bad.name, bad.detail));
    }
    rec.state = ReviewState::Approved {
        reviewer: reviewer.trim().to_string(),
        at: now,
    };
    save_record(dir, &rec)
}

pub fn reject_request(
    dir: &Path,
    id: &str,
    reviewer: &str,
    reason: &str,
    now: u64,
) -> Result<(), String> {
    if reason.trim().is_empty() || reason.len() > 512 {
        return Err("--reason <text> is required (1-512 chars)".into());
    }
    if reviewer.trim().is_empty() || reviewer.len() > 128 {
        return Err("--reviewer <name> is required (1-128 chars)".into());
    }
    let _lock = records_lock(dir)?;
    let mut rec = load_record(dir, id)?;
    if rec.state != ReviewState::Pending {
        return Err(format!(
            "request is {}; only PENDING_REVIEW requests can be rejected",
            rec.state.label()
        ));
    }
    rec.state = ReviewState::Rejected {
        reviewer: reviewer.trim().to_string(),
        reason: reason.trim().to_string(),
        at: now,
    };
    save_record(dir, &rec)
}

/// Admin: mint the short-lived, one-time access code for an approved request. The
/// credential is the existing roster token, extended (ADR 0041) and bound to the
/// request id, fingerprint, role and endpoint. Returns `(access_code, expires_at)`;
/// the plaintext exists only in the returned value.
pub fn issue_access_code(
    dir: &Path,
    id: &str,
    roster_path: &Path,
    ttl_secs: u64,
    now: u64,
) -> Result<(String, u64), String> {
    let _records = records_lock(dir)?;
    let mut rec = load_record(dir, id)?;
    match rec.state {
        ReviewState::Approved { .. } | ReviewState::CodeIssued { .. } => {}
        _ => {
            return Err(format!(
                "request is {}; a code can only be issued for an APPROVED request",
                rec.state.label()
            ))
        }
    }
    let req = rec.request.clone();
    let announce: std::net::SocketAddr = req
        .announce_endpoint
        .parse()
        .map_err(|_| "announce endpoint does not parse".to_string())?;

    // The roster change is one cross-process critical section: it must not race an
    // Admin DA redemption or another admin command.
    let (token, expires_at) = RelayAdmissionRoster::update(roster_path, true, |roster| {
        if let Some(e) = roster
            .entries
            .iter()
            .find(|e| e.fingerprint == req.fingerprint())
        {
            if e.revoked {
                return Err("this fingerprint is revoked in the roster".to_string());
            }
            if e.redeemed_at.is_some() || !RelayAdmissionRoster::is_one_time(e) {
                return Err(
                    "this fingerprint is already admitted; a new request is required to change it"
                        .to_string(),
                );
            }
        }
        let issued = roster.issue(
            req.fingerprint().to_string(),
            format!("enroll {} {}", req.role, &req.request_id[..12]),
            IssueBinding {
                request_id: req.request_id.clone(),
                role: req.role.clone(),
                endpoint: announce.to_string(),
            },
            ttl_secs,
            now,
        );
        Ok((issued, true))
    })
    .map_err(|e| e.to_string())?;
    rec.state = ReviewState::CodeIssued {
        issued_at: now,
        expires_at,
    };
    save_record(dir, &rec)?;
    Ok((
        encode_access_code(&req.request_id, expires_at, &token),
        expires_at,
    ))
}

// ---------------------------------------------------------------------------
// CLI drivers
// ---------------------------------------------------------------------------

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn requests_dir_from(args: &[String]) -> PathBuf {
    arg_value(args, "--requests-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_requests_dir)
}

fn roster_path_from(args: &[String]) -> PathBuf {
    arg_value(args, "--roster")
        .map(PathBuf::from)
        .unwrap_or_else(RelayAdmissionRoster::default_path)
}

fn print_request_usage() {
    eprintln!("\nUsage:");
    eprintln!("  zero relay-admission request import <enrollment-request.json>");
    eprintln!("  zero relay-admission request list");
    eprintln!("  zero relay-admission request show <id>");
    eprintln!(
        "  zero relay-admission request review <id> [--dir <consensus-url>] [--skip-reachability]"
    );
    eprintln!("  zero relay-admission request approve <id> --reviewer <name>");
    eprintln!("  zero relay-admission request reject  <id> --reviewer <name> --reason <text>");
    eprintln!("  zero relay-admission issue <id> --ttl <30m|2h|...> [--code-file <path>]");
    eprintln!("Common: [--requests-dir <dir>] [--roster <relay_admission.toml>]\n");
}

fn print_checks(checks: &[CheckResult]) {
    for c in checks {
        let tag = match c.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Warn => "WARN",
            CheckStatus::NotEvaluable => "N/A ",
        };
        println!("  [{tag}] {:<28} {}", c.name, c.detail);
    }
}

/// `zero relay-admission request <sub> ...` — returns the process exit code.
pub async fn run_request(args: &[String]) -> i32 {
    let dir = requests_dir_from(args);
    let roster = roster_path_from(args);
    let now = now_unix();
    let sub = args.get(3).map(String::as_str);
    let id_arg = args.get(4).map(String::as_str).unwrap_or("");
    let outcome: Result<i32, String> = async {
        match sub {
            Some("import") => {
                if id_arg.is_empty() {
                    print_request_usage();
                    return Ok(2);
                }
                let (id, new) = import_request(&dir, Path::new(id_arg), now)?;
                println!("{} request {id}", if new { "imported" } else { "already imported:" });
                Ok(0)
            }
            Some("list") => {
                for r in list_records(&dir)? {
                    println!(
                        "{}  {:<5} {:<15} {}  {}",
                        &r.request.request_id[..12],
                        r.request.role,
                        r.state.label(),
                        r.request.announce_endpoint,
                        r.request.fingerprint()
                    );
                }
                Ok(0)
            }
            Some("show") => {
                let id = resolve_id(&dir, id_arg)?;
                let r = load_record(&dir, &id)?;
                println!("Request     : {}", r.request.request_id);
                println!("State       : {}", r.state.label());
                println!("Role        : {}", r.request.role);
                println!("Fingerprint : {}", r.request.fingerprint());
                println!("Announce    : {}", r.request.announce_endpoint);
                println!("Bind        : {}", r.request.bind_addr);
                println!("Contact     : {}", r.request.contact);
                println!("Provider    : {}", r.request.provider);
                println!("Region      : {}", r.request.region);
                if let ReviewState::Rejected { reason, .. } = &r.state {
                    println!("Reason      : {reason}");
                }
                if let Some(rv) = &r.last_review {
                    println!("Last review : passed={} ({} checks)", rv.passed, rv.checks.len());
                    print_checks(&rv.checks);
                }
                Ok(0)
            }
            Some("review") => {
                let id = resolve_id(&dir, id_arg)?;
                let consensus = arg_value(args, "--dir");
                let skip = args.iter().any(|a| a == "--skip-reachability");
                let s = review_request(&dir, &id, &roster, consensus.as_deref(), skip, now).await?;
                println!("Review of {id}");
                print_checks(&s.checks);
                println!(
                    "\nResult: {}",
                    if s.passed { "no failing checks - may be approved" } else { "FAILING checks - cannot be approved" }
                );
                Ok(if s.passed { 0 } else { 1 })
            }
            Some("approve") => {
                let id = resolve_id(&dir, id_arg)?;
                let reviewer = arg_value(args, "--reviewer").ok_or("--reviewer <name> is required")?;
                approve_request(&dir, &id, &roster, &reviewer, now)?;
                println!("approved {id}. The Admin may now run: zero relay-admission issue {id} --ttl 30m");
                Ok(0)
            }
            Some("reject") => {
                let id = resolve_id(&dir, id_arg)?;
                let reviewer = arg_value(args, "--reviewer").ok_or("--reviewer <name> is required")?;
                let reason = arg_value(args, "--reason").ok_or("--reason <text> is required")?;
                reject_request(&dir, &id, &reviewer, &reason, now)?;
                println!("rejected {id}. Tell the operator the reason out of band.");
                Ok(0)
            }
            _ => {
                print_request_usage();
                Ok(2)
            }
        }
    }
    .await;
    match outcome {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[relay-admission] error: {e}");
            1
        }
    }
}

/// `zero relay-admission issue <id> --ttl <dur> [--code-file <path>]`.
pub fn run_issue(args: &[String]) -> i32 {
    let dir = requests_dir_from(args);
    let roster = roster_path_from(args);
    let res = (|| -> Result<(), String> {
        let id = resolve_id(&dir, args.get(3).map(String::as_str).unwrap_or(""))?;
        let ttl = parse_ttl(&arg_value(args, "--ttl").ok_or("--ttl <30m|2h|...> is required")?)?;
        let (code, expires_at) = issue_access_code(&dir, &id, &roster, ttl, now_unix())?;
        match arg_value(args, "--code-file") {
            Some(path) => {
                use std::io::Write;
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts
                    .open(&path)
                    .map_err(|e| format!("cannot create code file {path}: {e}"))?;
                f.write_all(code.as_bytes())
                    .map_err(|e| format!("write code file: {e}"))?;
                println!("access code written to {path} (mode 0600); it is not printed");
            }
            None => {
                println!(
                    "Access code (shown once - deliver it to the operator over a private channel):"
                );
                println!("{code}");
            }
        }
        println!("Expires at unix time {expires_at}; valid for one successful submission.");
        println!("Operator: zero node enroll activate --access-code-stdin");
        Ok(())
    })();
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("[relay-admission] error: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::RequestMeta;
    use crate::node_install::{self, NodeRole};

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "zero_review_{tag}_{}_{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_request(role: NodeRole, addr: &str) -> EnrollmentRequest {
        let id = node_install::generate_identity(role.clone(), "0.0.0.0:9001".into());
        let desc = crate::relay_publish::build_self_descriptor_for(&id, addr).unwrap();
        EnrollmentRequest::build(
            &role,
            "0.0.0.0:9001",
            addr,
            RequestMeta {
                contact: "ops@example.net".into(),
                ..Default::default()
            },
            desc,
            1_700_000_000,
        )
        .unwrap()
    }

    fn write_request(dir: &Path, req: &EnrollmentRequest, name: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, req.to_json_pretty().unwrap()).unwrap();
        p
    }

    fn setup(tag: &str, req: &EnrollmentRequest) -> (PathBuf, PathBuf, String) {
        let base = tmp(tag);
        let reqs = base.join("requests");
        let file = write_request(&base, req, "req.json");
        let (id, new) = import_request(&reqs, &file, 10).unwrap();
        assert!(new);
        (reqs, base.join("relay_admission.toml"), id)
    }

    fn pass_review(reqs: &Path, id: &str) {
        let mut rec = load_record(reqs, id).unwrap();
        rec.last_review = Some(ReviewSummary {
            at: 11,
            passed: true,
            checks: vec![],
        });
        save_record(reqs, &rec).unwrap();
    }

    #[test]
    fn import_is_validated_and_idempotent() {
        let req = make_request(NodeRole::Guard, "203.0.113.10:9001");
        let (reqs, _roster, id) = setup("import", &req);
        assert_eq!(id, req.request_id);
        let file = reqs.parent().unwrap().join("req.json");
        assert_eq!(
            import_request(&reqs, &file, 20).unwrap(),
            (id.clone(), false)
        );
        assert_eq!(list_records(&reqs).unwrap().len(), 1);

        // a tampered file is refused
        let mut bad = req.clone();
        bad.contact = "evil@example.net".into();
        let badf = write_request(reqs.parent().unwrap(), &bad, "bad.json");
        assert!(import_request(&reqs, &badf, 30).is_err());
        // a non-request file is refused
        let junk = reqs.parent().unwrap().join("junk.json");
        std::fs::write(&junk, "{}").unwrap();
        assert!(import_request(&reqs, &junk, 30).is_err());
    }

    #[test]
    fn ids_cannot_traverse_paths() {
        let d = tmp("traversal");
        assert!(load_record(&d, "../../etc/passwd").is_err());
        assert!(resolve_id(&d, "../../x").is_err());
        assert!(record_path(&d, &"A".repeat(64)).is_err());
    }

    #[test]
    fn approve_needs_a_passing_review_and_reject_records_reason() {
        let req = make_request(NodeRole::Mix, "203.0.113.11:9002");
        let (reqs, roster, id) = setup("approve", &req);
        assert!(approve_request(&reqs, &id, &roster, "dev", 20)
            .unwrap_err()
            .contains("before approving"));
        pass_review(&reqs, &id);
        assert!(approve_request(&reqs, &id, &roster, "", 20).is_err());
        approve_request(&reqs, &id, &roster, "dev-a", 21).unwrap();
        assert!(matches!(
            load_record(&reqs, &id).unwrap().state,
            ReviewState::Approved { .. }
        ));
        // cannot approve/reject twice
        assert!(approve_request(&reqs, &id, &roster, "dev", 22).is_err());
        assert!(reject_request(&reqs, &id, "dev", "no", 22).is_err());

        let req2 = make_request(NodeRole::Exit, "203.0.113.12:9004");
        let base = reqs.parent().unwrap();
        let f2 = write_request(base, &req2, "req2.json");
        let (id2, _) = import_request(&reqs, &f2, 12).unwrap();
        assert!(reject_request(&reqs, &id2, "dev", "  ", 30).is_err());
        reject_request(&reqs, &id2, "dev", "endpoint unreachable", 30).unwrap();
        match load_record(&reqs, &id2).unwrap().state {
            ReviewState::Rejected { reason, .. } => assert_eq!(reason, "endpoint unreachable"),
            other => panic!("unexpected state {other:?}"),
        }
        // a rejected request can never get a code
        assert!(issue_access_code(&reqs, &id2, &roster, 600, 40).is_err());
    }

    #[test]
    fn failing_review_blocks_approval() {
        let req = make_request(NodeRole::Guard, "203.0.113.13:9001");
        let (reqs, roster, id) = setup("failreview", &req);
        let mut rec = load_record(&reqs, &id).unwrap();
        rec.last_review = Some(ReviewSummary {
            at: 1,
            passed: false,
            checks: vec![check("reachability", CheckStatus::Fail, "x")],
        });
        save_record(&reqs, &rec).unwrap();
        assert!(approve_request(&reqs, &id, &roster, "dev", 2)
            .unwrap_err()
            .contains("failing"));
    }

    #[test]
    fn duplicate_fingerprint_and_endpoint_are_detected() {
        let a = make_request(NodeRole::Guard, "203.0.113.20:9001");
        let (reqs, roster, id_a) = setup("dups", &a);
        let base = reqs.parent().unwrap().to_path_buf();
        // same endpoint, different identity
        let b = make_request(NodeRole::Guard, "203.0.113.20:9001");
        let (id_b, _) = import_request(&reqs, &write_request(&base, &b, "b.json"), 12).unwrap();
        let rec_b = load_record(&reqs, &id_b).unwrap();
        let checks = local_checks(&reqs, &rec_b, &roster);
        assert!(checks
            .iter()
            .any(|c| c.name == "duplicate-endpoint" && c.status == CheckStatus::Fail));
        assert!(checks
            .iter()
            .any(|c| c.name == "duplicate-fingerprint" && c.status == CheckStatus::Pass));
        // a rejected duplicate no longer conflicts
        reject_request(&reqs, &id_a, "dev", "superseded", 20).unwrap();
        let checks = local_checks(&reqs, &rec_b, &roster);
        assert!(checks
            .iter()
            .any(|c| c.name == "duplicate-endpoint" && c.status == CheckStatus::Pass));
    }

    #[test]
    fn issue_requires_approval_and_binds_the_request() {
        let req = make_request(NodeRole::Guard, "203.0.113.30:9001");
        let (reqs, roster, id) = setup("issue", &req);
        assert!(issue_access_code(&reqs, &id, &roster, 1800, 100)
            .unwrap_err()
            .contains("APPROVED"));
        pass_review(&reqs, &id);
        approve_request(&reqs, &id, &roster, "dev", 101).unwrap();

        let (code, expires_at) = issue_access_code(&reqs, &id, &roster, 1800, 102).unwrap();
        assert_eq!(expires_at, 1902);
        let parsed = crate::enrollment::parse_access_code(&code).unwrap();
        assert_eq!(parsed.request_id, id);
        assert_eq!(parsed.expires_at, 1902);

        let r = RelayAdmissionRoster::load(&roster).unwrap();
        let e = r
            .entries
            .iter()
            .find(|e| e.fingerprint == req.fingerprint())
            .unwrap();
        assert_eq!(e.request_id.as_deref(), Some(id.as_str()));
        assert_eq!(e.approved_role.as_deref(), Some("guard"));
        assert_eq!(e.approved_endpoint.as_deref(), Some("203.0.113.30:9001"));
        assert_eq!(e.expires_at, Some(1902));
        // the roster stores only the hash, never the token
        let raw = std::fs::read_to_string(&roster).unwrap();
        assert!(!raw.contains(parsed.token()));
        assert!(matches!(
            load_record(&reqs, &id).unwrap().state,
            ReviewState::CodeIssued { .. }
        ));
        // re-issuing before redemption rotates the token
        let (code2, _) = issue_access_code(&reqs, &id, &roster, 1800, 103).unwrap();
        assert_ne!(code, code2);
        let mut r = RelayAdmissionRoster::load(&roster).unwrap();
        assert!(r
            .check_submission(&req.descriptor, Some(parsed.token()), 104)
            .is_err());
        assert!(r
            .check_submission(
                &req.descriptor,
                Some(
                    crate::enrollment::parse_access_code(&code2)
                        .unwrap()
                        .token()
                ),
                104
            )
            .is_ok());
        // once redeemed, no new code can be issued
        assert!(r.redeem(req.fingerprint(), 105));
        r.save(&roster).unwrap();
        assert!(issue_access_code(&reqs, &id, &roster, 1800, 106)
            .unwrap_err()
            .contains("already admitted"));
    }

    #[test]
    fn approve_and_reject_racing_on_one_request_have_exactly_one_winner() {
        for round in 0..6u64 {
            let req = make_request(NodeRole::Guard, &format!("203.0.113.{}:9001", 100 + round));
            let (reqs, roster, id) = setup(&format!("race{round}"), &req);
            pass_review(&reqs, &id);
            let (r1, ro1, i1) = (reqs.clone(), roster.clone(), id.clone());
            let (r2, i2) = (reqs.clone(), id.clone());
            let a = std::thread::spawn(move || approve_request(&r1, &i1, &ro1, "dev-a", 50));
            let b = std::thread::spawn(move || reject_request(&r2, &i2, "dev-b", "no", 50));
            let (ra, rb) = (a.join().unwrap(), b.join().unwrap());
            assert!(
                ra.is_ok() ^ rb.is_ok(),
                "exactly one of approve/reject may win: {ra:?} {rb:?}"
            );
            let state = load_record(&reqs, &id).unwrap().state;
            match (ra.is_ok(), state) {
                (true, ReviewState::Approved { .. }) | (false, ReviewState::Rejected { .. }) => {}
                (won_approve, s) => {
                    panic!("record ({s:?}) disagrees with the winner (approve won: {won_approve})")
                }
            }
        }
    }
}
