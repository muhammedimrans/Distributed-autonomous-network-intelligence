# 0041 — Containment Outlives the Client Process, and Failing to Install It Refuses the Connection

**Date:** 2026-09-28
**Status:** Accepted
**Affects:** `src/client_runtime/containment.rs` (new); `src/client_runtime/daemon.rs`
(install at connect, remove at explicit disconnect, Exit removed from the bypass set);
`src/config.rs` (`containment`, default `true`, env `ZERO_CONTAINMENT`);
`tests/containment_survives_process_death_test.rs` (new);
`tests/regression_anchors.rs` (EDS-007-T01 re-pointed and closed);
`scripts/run_integration_tests.sh` (anchor added to the must-pass set).
**Does not affect:** any wire format, the key schedule, routing, or relay behaviour.
Containment is entirely client-local packet filtering.
**Spec sections:** architecture §14.2 ("the kill switch MUST cover [DNS] explicitly").
No normative text changed.

---

## 1. Context

What existed was not a kill switch. On Linux, `enable_kill_switch` copied the default
route to `/tmp/zero_gw_backup` and printed `[killswitch] enabled`; it installed no
filtering rule of any kind. It was also only reachable from a `#[cfg(target_os =
"windows")]` branch, so on Linux it never ran at all. The log line asserted protection
that did not exist.

The leak it was supposed to stop is specific and easy to trigger. The TUN device is
owned by the daemon process. When the process dies — crash, OOM, `kill -9`, or a
remotely-induced panic — the device disappears, the kernel withdraws the routes through
it, the default route falls back to the physical interface, and the next packet any
application sends leaves in the clear from the user's real address. Regression anchor
EDS-007-T01 (INV-IMPL-01, ZP-C-68) has tracked this since the audit.

Containment maintained *by* the process cannot survive the process. That is the whole
difficulty, and it rules out anything held in daemon state.

## 2. Decision

**Containment is kernel state, not process state.** A dedicated nftables table
(`inet zero_containment`) with `policy drop` on the output hook, installed at connect
and removed only by an explicit disconnect. A crash leaves it standing — by
construction, not by cleanup logic.

**The filter is the source of truth.** `is_active()` asks the kernel whether the table
exists. No marker file: a marker can be stale in the direction that matters, claiming
containment while the rules are gone.

**What may leave**, and nothing else:
- loopback, so the local SOCKS5 and DoH listeners keep working;
- the TUN interface, which is the tunnel;
- the **Guard** endpoints, explicitly.

**Mix and Exit are not allowlisted.** Under ADR 0028 the Guard is the client's only
direct peer. This ADR also removes a pre-existing bypass *route* for the Exit IP, left
over from the classical `connect_exit()`/ZERO_PROXY path deleted in P3-4/P3-5: it was a
standing hole for traffic addressed to the Exit to leave outside the tunnel, and
containment would otherwise have had to whitelist it to match.

**`inet` covers IPv4 and IPv6 in one table**, so the classic "the VPN only covered v4"
leak is closed by the same policy rather than by a second ruleset that can drift.

**DNS is closed by construction, not by rule.** §14.2 calls DNS leakage "the single most
common practical deanonymisation of VPN users". With a drop policy and only
loopback/TUN/Guard permitted, a resolver that is neither the Guard nor inside the tunnel
is simply unreachable. There is no DNS-specific rule to get wrong.

## 3. The contested part: failure to install refuses the connection

`containment = true` is the default, and when installation fails the daemon **returns an
error instead of connecting**.

This is the part worth arguing about, because it makes the client refuse to work in
situations where it previously would have run: no `nft`, no `CAP_NET_ADMIN`, and —
today — macOS and Windows, where pf and WFP are not implemented and `install` returns
`Unsupported`.

It is still right. The alternative is connecting while telling the user they are
contained when they are not, which is worse than refusing: it converts an honest failure
into a false belief the user will act on. CLAUDE.md's "never downgrade silently" is the
same principle one layer down.

The escape is explicit and loud: `containment = false`, or `ZERO_CONTAINMENT=0`. Taking
it prints an `ERROR`-level line stating that traffic will leave in the clear if the
daemon dies, every time. An operator can opt out; nobody can do it by accident.

**Consequence accepted:** macOS and Windows users must set the flag until pf and WFP
land. `install` returning `Unsupported` for them is deliberate — a stub returning `Ok`
would make every caller believe in protection that does not exist, which is precisely
the bug this ADR removes.

## 4. Alternatives rejected

**Keep the route-based approach and make it real.** Routes are the wrong primitive:
they are removed with the interface, which is exactly the event to defend against.

**A supervisor process that reinstalls on death.** Moves the problem — now the
supervisor's death is the hole — and adds a process to a client whose threat model
already assumes the local process can be killed.

**A marker file plus cleanup on next start.** Survives death but does not *contain*
anything in between; traffic leaks during the window, which is the entire leak.

**`iptables` instead of `nftables`.** nftables is the current interface on every
supported Linux, and one atomic `nft -f` transaction means there is never a moment where
the policy is `drop` with no accept rules yet loaded. An iptables fallback can be added
if a target platform needs it; nothing here depends on the choice.

## 5. Evidence

`tests/containment_survives_process_death_test.rs` is behavioural, not structural. Inside
a throwaway network namespace it: builds a routable egress path; probes a non-Guard
address and requires the send to **succeed** (without this control the test would pass on
an unroutable network and prove nothing); spawns a child that installs containment and
blocks; `kill -9`s it; then, from a different process, requires the table to still exist,
the same send to now fail with **EPERM specifically**, and traffic to flow again after an
explicit `remove()`.

The namespace is not incidental. These rules carry a default-drop policy; applying them
to the host would cut its networking. `unshare -n` makes a mistake in this test
unable to reach anything outside it.

Six unit tests cover the policy itself without root, including that an empty peer list
stays `drop` rather than degrading to allow-all, that an IPv6 Guard uses `ip6 daddr`, and
that an interface name which could close the quote and append rules is refused rather
than escaped.

EDS-007-T01 is re-pointed, not satisfied: it grepped for `persistent_containment` /
`containment_survives`, names the implementation does not use, and adding those strings
would have been gaming the anchor. It now looks for the real mechanism and joins the
must-pass set in CI.
