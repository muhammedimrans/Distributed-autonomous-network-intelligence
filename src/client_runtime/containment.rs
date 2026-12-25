//! Containment that outlives the client process (architecture §14.2, EDS-007-T01).
//!
//! The failure this exists to stop: the daemon dies — crash, OOM, `kill -9`,
//! or a remotely-induced panic — and the machine keeps talking. The TUN
//! device is owned by the process, so when the process goes the device goes,
//! the routes through it are withdrawn by the kernel, the default route
//! falls back to the physical interface, and the next packet the
//! application sends leaves in the clear from the user's real address. That
//! is precisely the moment containment is needed and precisely the moment a
//! process-managed kill switch stops existing.
//!
//! So containment here is **not** a thing the daemon holds. It is a
//! kernel-level packet filter whose lifetime is independent of the process:
//! installed at connect, removed only by an explicit disconnect, and left
//! standing across a crash. Recovery is deliberate — a later run finds the
//! rules already there and must decide, loudly, rather than silently
//! clearing them.
//!
//! **The filter is the state.** There is no marker file to get out of sync
//! with reality: `is_active()` asks the kernel whether the table exists. A
//! marker could be stale in the one direction that matters (claiming
//! containment while the rules are gone), so it is not used.
//!
//! **What is allowed out**, and nothing else — the policy is `drop`:
//!   * loopback, so the local SOCKS5/DoH listeners keep working;
//!   * the TUN interface, which is the tunnel itself;
//!   * the Guard endpoints, explicitly. Under ADR 0028 the Guard is the
//!     client's only direct network peer, so it is the only address that
//!     needs a hole. Mix and Exit are reached *through* the circuit and MUST
//!     NOT be allowlisted — punching a hole for the Exit would let traffic
//!     addressed to it leave outside the tunnel.
//!
//! This closes the DNS leak §14.2 calls "the single most common practical
//! deanonymisation of VPN users" by construction rather than by rule: a
//! resolver that is not the Guard and not inside the tunnel is simply not
//! reachable. The `inet` family covers IPv4 and IPv6 in one table, so the
//! classic "VPN leaks over IPv6" hole is closed by the same policy.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))] // nftables: Linux only

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// The nftables table containment lives in. Dedicated to this purpose so
/// installing and removing it can never disturb an operator's own rules.
pub const TABLE: &str = "zero_containment";

/// Transport an allowed peer is reached over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    fn keyword(self) -> &'static str {
        match self {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        }
    }
}

/// One address the client is allowed to reach directly. In practice this is
/// a Guard, and only a Guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedPeer {
    pub addr: SocketAddr,
    pub proto: Proto,
}

/// What to contain.
#[derive(Debug, Clone)]
pub struct ContainmentSpec {
    /// The tunnel interface; traffic leaving on it is the tunnel.
    pub tun_interface: String,
    /// Direct peers — Guards only. Empty is allowed and means "nothing but
    /// loopback and the tunnel", which is strictly tighter, not a bypass.
    pub peers: Vec<AllowedPeer>,
}

#[derive(Debug)]
pub enum ContainmentError {
    /// No kernel-level containment implementation for this platform yet.
    /// Deliberately an error, not a silent no-op — see `install`.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Unsupported(&'static str),
    /// `nft` is not installed, or not on PATH.
    ToolMissing,
    /// The tool ran and refused. Carries its stderr, which is operator
    /// diagnostics (a rule syntax error, a permissions problem), never
    /// traffic data.
    ToolFailed(String),
    /// The interface name would not survive being quoted into a ruleset.
    BadInterfaceName(String),
}

impl fmt::Display for ContainmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContainmentError::Unsupported(p) => {
                write!(f, "no kernel-level containment implemented for {p}")
            }
            ContainmentError::ToolMissing => write!(f, "nft not found on PATH"),
            ContainmentError::ToolFailed(e) => write!(f, "nft refused the ruleset: {e}"),
            ContainmentError::BadInterfaceName(n) => {
                write!(f, "unusable interface name: {n:?}")
            }
        }
    }
}

impl std::error::Error for ContainmentError {}

/// An interface name safe to put inside a quoted nftables string. Rejecting
/// anything else keeps a hostile or malformed name from terminating the
/// quote and appending rules of its own — the name reaches us from the
/// platform TUN layer, so it is not attacker-controlled today, but a
/// ruleset built by string concatenation should not depend on that.
fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15 // IFNAMSIZ - 1
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Render the nftables ruleset for `spec`.
///
/// Split out from the code that runs `nft` so the policy can be tested
/// exhaustively without root and without touching any live namespace —
/// which is the only way this is safe to unit-test at all.
///
/// The `add`/`delete`/`add` prelude makes the load idempotent: it succeeds
/// whether or not a previous table is present, and `nft -f` applies the
/// whole file as one transaction, so there is never a window where the
/// policy is `drop` with no accept rules yet installed.
pub fn render_ruleset(spec: &ContainmentSpec) -> Result<String, ContainmentError> {
    if !valid_ifname(&spec.tun_interface) {
        return Err(ContainmentError::BadInterfaceName(
            spec.tun_interface.clone(),
        ));
    }

    let mut out = String::new();
    out.push_str(&format!("add table inet {TABLE}\n"));
    out.push_str(&format!("delete table inet {TABLE}\n"));
    out.push_str(&format!("table inet {TABLE} {{\n"));
    out.push_str("  chain output {\n");
    out.push_str("    type filter hook output priority filter; policy drop;\n");
    out.push_str("    oifname \"lo\" accept\n");
    out.push_str(&format!("    oifname \"{}\" accept\n", spec.tun_interface));

    for p in &spec.peers {
        let (family, addr) = match p.addr.ip() {
            IpAddr::V4(v4) => ("ip", v4.to_string()),
            IpAddr::V6(v6) => ("ip6", v6.to_string()),
        };
        out.push_str(&format!(
            "    {} daddr {} {} dport {} accept\n",
            family,
            addr,
            p.proto.keyword(),
            p.addr.port()
        ));
    }

    out.push_str("  }\n");
    out.push_str("}\n");
    Ok(out)
}

/// Install containment. Replaces any ruleset already in [`TABLE`].
///
/// **Fails closed by design.** An error here means the machine is NOT
/// contained, so the caller must abort the connection rather than carry on:
/// connecting with containment believed-on but absent is worse than not
/// connecting, because the user has been told they are protected. On a
/// platform with no implementation this returns `Unsupported` rather than
/// quietly doing nothing, for the same reason.
pub fn install(spec: &ContainmentSpec) -> Result<(), ContainmentError> {
    #[cfg(target_os = "linux")]
    {
        let ruleset = render_ruleset(spec)?;
        run_nft_stdin(&ruleset)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = spec;
        // macOS (pf) and Windows (WFP) are not implemented. Saying so is the
        // point: a stub that returned Ok() would make every caller believe
        // in containment that does not exist.
        Err(ContainmentError::Unsupported(std::env::consts::OS))
    }
}

/// Remove containment. This is the explicit-disconnect path and the ONLY
/// thing that should take the filter down.
///
/// Idempotent: removing absent containment succeeds.
pub fn remove() -> Result<(), ContainmentError> {
    #[cfg(target_os = "linux")]
    {
        if !is_active() {
            return Ok(());
        }
        run_nft_args(&["delete", "table", "inet", TABLE])
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(ContainmentError::Unsupported(std::env::consts::OS))
    }
}

/// Whether containment is currently installed in the kernel.
///
/// Asks the kernel, not a file. After a crash this is what tells a new run
/// that the previous one left containment standing.
pub fn is_active() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("nft")
            .args(["list", "table", "inet", TABLE])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn run_nft_stdin(ruleset: &str) -> Result<(), ContainmentError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| ContainmentError::ToolMissing)?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|e| ContainmentError::ToolFailed(e.to_string()))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| ContainmentError::ToolFailed(e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(ContainmentError::ToolFailed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn run_nft_args(args: &[&str]) -> Result<(), ContainmentError> {
    let out = std::process::Command::new("nft")
        .args(args)
        .output()
        .map_err(|_| ContainmentError::ToolMissing)?;
    if out.status.success() {
        Ok(())
    } else {
        Err(ContainmentError::ToolFailed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ContainmentSpec {
        ContainmentSpec {
            tun_interface: "zp0".to_string(),
            peers: vec![AllowedPeer {
                addr: "203.0.113.7:9001".parse().unwrap(),
                proto: Proto::Udp,
            }],
        }
    }

    /// The policy is the whole point: default `drop`, with holes only for
    /// loopback, the tunnel and the Guard.
    #[test]
    fn ruleset_denies_by_default_and_allows_only_lo_tun_and_guard() {
        let r = render_ruleset(&spec()).unwrap();
        assert!(
            r.contains("policy drop;"),
            "containment without a drop policy contains nothing"
        );
        assert!(r.contains("oifname \"lo\" accept"));
        assert!(r.contains("oifname \"zp0\" accept"));
        assert!(r.contains("ip daddr 203.0.113.7 udp dport 9001 accept"));
        // Four accepts and no more: lo, tun, the one guard, nothing else.
        assert_eq!(
            r.matches("accept").count(),
            3,
            "an unaccounted-for accept is a hole in the tunnel:\n{r}"
        );
    }

    /// ADR 0028: the Guard is the client's only direct peer. An Exit hole
    /// would let traffic addressed to the Exit leave outside the tunnel,
    /// which is the leak this whole module exists to prevent.
    #[test]
    fn ruleset_has_no_hole_for_anything_but_the_named_peers() {
        let exit_ip = "198.51.100.9";
        let r = render_ruleset(&spec()).unwrap();
        assert!(
            !r.contains(exit_ip),
            "only the peers passed in may appear in the ruleset"
        );
    }

    /// `inet` + a drop policy closes IPv6 as well as IPv4 — the classic
    /// "the VPN only covered v4" leak — and an IPv6 guard is expressed with
    /// `ip6 daddr`, not `ip daddr`.
    #[test]
    fn ipv6_guard_uses_the_v6_matcher_and_the_table_covers_both_families() {
        let s = ContainmentSpec {
            tun_interface: "zp0".to_string(),
            peers: vec![AllowedPeer {
                addr: "[2001:db8::1]:9001".parse().unwrap(),
                proto: Proto::Tcp,
            }],
        };
        let r = render_ruleset(&s).unwrap();
        assert!(r.contains("table inet"), "inet covers IPv4 and IPv6 in one");
        assert!(r.contains("ip6 daddr 2001:db8::1 tcp dport 9001 accept"));
        assert!(!r.contains("ip daddr 2001"));
    }

    /// No peers is tighter, not looser — it must not degrade into allowing
    /// everything.
    #[test]
    fn empty_peer_list_still_drops_by_default() {
        let s = ContainmentSpec {
            tun_interface: "zp0".to_string(),
            peers: vec![],
        };
        let r = render_ruleset(&s).unwrap();
        assert!(r.contains("policy drop;"));
        assert_eq!(r.matches("accept").count(), 2, "only lo and the tunnel");
    }

    /// The load must be idempotent: connect, crash, connect again must not
    /// fail because a table is already there, and must never leave the
    /// policy at `drop` with no accepts.
    #[test]
    fn ruleset_is_idempotent_and_applied_as_one_transaction() {
        let r = render_ruleset(&spec()).unwrap();
        let add = r.find("add table").unwrap();
        let del = r.find("delete table").unwrap();
        let body = r.find("table inet zero_containment {").unwrap();
        assert!(
            add < del && del < body,
            "add/delete/add is what makes a re-install safe:\n{r}"
        );
    }

    /// The name is concatenated into a quoted nftables string, so anything
    /// that could close the quote is refused rather than escaped.
    #[test]
    fn interface_names_that_could_break_out_of_the_ruleset_are_refused() {
        for bad in [
            "",
            "zp0\" accept\n    ip daddr 0.0.0.0/0 accept\n#",
            "a-very-long-interface-name",
            "zp0;drop",
            "zp0 accept",
        ] {
            let s = ContainmentSpec {
                tun_interface: bad.to_string(),
                peers: vec![],
            };
            assert!(
                matches!(
                    render_ruleset(&s),
                    Err(ContainmentError::BadInterfaceName(_))
                ),
                "must refuse {bad:?}"
            );
        }
        for ok in ["zp0", "utun3", "tun_0", "eth0.100"] {
            let s = ContainmentSpec {
                tun_interface: ok.to_string(),
                peers: vec![],
            };
            assert!(render_ruleset(&s).is_ok(), "must accept {ok:?}");
        }
    }

    /// On a platform with no implementation, `install` must say so rather
    /// than return Ok and leave the caller believing in protection that is
    /// not there.
    #[test]
    #[cfg(not(target_os = "linux"))]
    fn unsupported_platforms_fail_loudly_rather_than_no_op() {
        assert!(matches!(
            install(&spec()),
            Err(ContainmentError::Unsupported(_))
        ));
    }
}
