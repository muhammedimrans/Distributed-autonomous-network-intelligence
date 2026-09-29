//! P2-13 / EDS-007-T01: containment must outlive the process that installed it.
//!
//! The anchor this closes states the failure precisely: "containment is
//! established and torn down by the running process, so it does not survive
//! the process dying — which is precisely when it is needed." Before this,
//! the Linux `enable_kill_switch` wrote a copy of the default route to
//! `/tmp` and printed `[killswitch] enabled` without installing a single
//! filtering rule, and it was only ever called from a Windows-gated branch.
//! So there was nothing to survive anything.
//!
//! This test does not assert on source text. It installs the real filter
//! with the real `containment::install`, hard-kills the process that
//! installed it, and then checks from a *different* process that the kernel
//! is still dropping traffic. That is the only form of evidence that
//! actually distinguishes a kill switch from a log line.
//!
//! **It runs inside a throwaway network namespace.** The rules it installs
//! have a default-drop policy; applying them to the host namespace would
//! cut the machine's networking. `unshare -n` gives the test its own stack,
//! so a mistake here cannot reach anything outside it. The test re-executes
//! itself inside that namespace — hence the env-var handshake below.
//!
//! Skipped, not failed, where it cannot run honestly: non-Linux, non-root,
//! or no `nft`. A skip prints why.

#![cfg(target_os = "linux")]

use std::process::Command;
use zero_protocol::containment::{self, AllowedPeer, ContainmentSpec, Proto};

/// Set when the process is already inside the private namespace.
const IN_NS: &str = "ZERO_CONTAINMENT_TEST_IN_NS";
/// Set on the child whose death the test is about.
const ROLE_VICTIM: &str = "ZERO_CONTAINMENT_TEST_VICTIM";

fn guard() -> AllowedPeer {
    AllowedPeer {
        addr: "203.0.113.7:9001".parse().unwrap(),
        proto: Proto::Udp,
    }
}

fn spec() -> ContainmentSpec {
    ContainmentSpec {
        tun_interface: "zp0".to_string(),
        peers: vec![guard()],
    }
}

/// Run a setup command inside the namespace, failing loudly if it does not
/// work — a half-built namespace would silently weaken the test.
fn sh(cmd: &str) {
    let out = Command::new("sh")
        .args(["-c", cmd])
        .output()
        .unwrap_or_else(|e| panic!("spawn {cmd:?}: {e}"));
    assert!(
        out.status.success(),
        "setup command failed: {cmd}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Try to send one UDP datagram to an address that is neither the guard nor
/// the tunnel. Returns (succeeded, stderr) so the caller can tell *why* it
/// failed — a filter rejection (EPERM) is the finding; an unroutable
/// network is a broken test.
fn probe() -> (bool, String) {
    let out = Command::new("timeout")
        .args(["3", "bash", "-c", "echo probe > /dev/udp/198.51.100.9/9999"])
        .output()
        .expect("probe");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
    )
}

fn can_run() -> Option<&'static str> {
    if !Command::new("sh")
        .args(["-c", "command -v nft >/dev/null"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        return Some("nft is not installed");
    }
    // Effective root is required both for nftables and for unshare -n.
    let uid = Command::new("id").arg("-u").output().ok()?;
    if String::from_utf8_lossy(&uid.stdout).trim() != "0" {
        return Some("not root");
    }
    None
}

#[test]
fn containment_outlives_the_process_that_installed_it() {
    // Role 1: the victim. Install containment, then block forever waiting to
    // be killed. Never removes anything — that is the whole point.
    if std::env::var(ROLE_VICTIM).is_ok() {
        containment::install(&spec()).expect("victim: install");
        std::thread::sleep(std::time::Duration::from_secs(600));
        return;
    }

    // Role 2: inside the namespace. Drive the real scenario.
    if std::env::var(IN_NS).is_ok() {
        assert!(
            !containment::is_active(),
            "a fresh namespace must start with no containment"
        );

        // Give the namespace a routable path out, or the leak probe below
        // proves nothing: in a bare namespace every address is already
        // "Network is unreachable" and the probe would fail whether or not
        // anything was filtering. A dummy interface with a default route
        // makes an un-contained send genuinely succeed, so the difference
        // the probe measures is the filter and only the filter.
        // A veth pair stands in for the physical NIC. (`dummy` would be the
        // obvious choice but its module is not loadable in every container;
        // veth is, and for this purpose — an interface that is up, has an
        // address, and can carry a default route — the two are equivalent.)
        sh("ip link set lo up");
        sh("ip link add egress0 type veth peer name egress0p");
        sh("ip addr add 10.99.0.1/24 dev egress0");
        sh("ip link set egress0 up");
        sh("ip link set egress0p up");
        sh("ip route add default via 10.99.0.2 dev egress0");

        // Control: with nothing installed, the probe must succeed. If this
        // fails the environment cannot demonstrate a leak and the rest of
        // the test would be meaningless.
        let (ok, err) = probe();
        assert!(
            ok,
            "control probe failed before containment was installed, so this \
             test could not tell a filter from an unroutable network: {err}"
        );

        let exe = std::env::current_exe().expect("test binary path");
        let mut victim = Command::new(&exe)
            .env(ROLE_VICTIM, "1")
            .env_remove(IN_NS)
            .spawn()
            .expect("spawn victim");

        // Wait for the victim to have installed it.
        let mut installed = false;
        for _ in 0..100 {
            if containment::is_active() {
                installed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(installed, "victim never installed containment");

        // SIGKILL: no unwinding, no Drop, no cleanup handler — the exact
        // case a process-managed kill switch cannot survive.
        let pid = victim.id();
        let killed = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .expect("kill -9");
        assert!(killed.success(), "kill -9 failed");
        let _ = victim.wait();

        // Give the kernel a moment to reap it, then prove the filter stands.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            containment::is_active(),
            "containment vanished when its installing process was killed — \
             this is exactly EDS-007-T01 and the reason the old kill switch \
             did not count"
        );

        // Still *enforcing*, not merely present: the same send that
        // succeeded a moment ago must now be refused by the kernel. The
        // route is unchanged, so the only thing that changed is the filter.
        let (leaked, err) = probe();
        assert!(
            !leaked,
            "traffic to a non-guard address left the host after the daemon \
             was killed — containment is present but not enforcing"
        );
        assert!(
            err.contains("not permitted") || err.contains("Permission denied"),
            "the send must be refused by the packet filter (EPERM), not by \
             something incidental like a missing route; got: {err}"
        );

        // Explicit disconnect is the one thing that may take it down, and
        // afterwards traffic flows again — proving the earlier block was
        // this filter and that removal genuinely restores the machine.
        containment::remove().expect("remove");
        assert!(!containment::is_active(), "remove() must clear the filter");
        let (restored, err) = probe();
        assert!(
            restored,
            "after an explicit disconnect the host must be usable again: {err}"
        );
        // Idempotent: a second disconnect is not an error.
        containment::remove().expect("remove is idempotent");
        return;
    }

    // Role 3: the outer test process. Re-execute inside a private netns.
    if let Some(why) = can_run() {
        eprintln!("SKIP containment_outlives_the_process_that_installed_it: {why}");
        return;
    }

    let exe = std::env::current_exe().expect("test binary path");
    let status = Command::new("unshare")
        .arg("-n")
        .arg(&exe)
        .arg("--exact")
        .arg("containment_outlives_the_process_that_installed_it")
        .arg("--nocapture")
        .env(IN_NS, "1")
        .status()
        .expect("unshare -n");
    assert!(
        status.success(),
        "the in-namespace run failed; see its output above"
    );
}
