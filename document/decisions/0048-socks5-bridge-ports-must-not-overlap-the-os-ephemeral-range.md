# 0048 — The SOCKS5 Bridge's Synthetic Ports Must Not Overlap the OS Ephemeral Range

**Date:** 2026-12-12
**Status:** **Proposed** (found and fixed during the 2026-12-12 six-VM testnet; needs maintainer review)
**Affects:** `src/client_runtime/socks5.rs` (`V3_SOCKS5_PORT_BASE`, `try_deliver_backward_packet`,
a start-up warning), `src/client_runtime/daemon.rs` (one call), `zero_features/19-socks5-and-tcp-udp-bridging.md`.
**Does not affect:** the wire format, the handshake, the exit, or any relay.

## 1. Symptom

About one TUN TCP connection in seven timed out: `curl` through `zp0` to `1.1.1.1` waited its full
timeout while the client's kernel sent a SYN about once a second. Failure rates over three
60–80-fetch runs: 9/80, 5/60, 8/60. No log line, no discard counter that stood out, circuits
healthy, exit connected to the destination every time.

## 2. Findings

| Question | Answer | Evidence |
|---|---|---|
| Did the SYN leave the client and reach the exit? | Yes. The exit logged exactly one outbound SYN per fetch, 0.35–0.37 s after the client's, failed or not. | Exit SYN log, run 3b. |
| Did the SYN-ACK come back? | Never seen on `zp0`. A capture at the guard cannot tell a reply cell from padding, so it cannot show where the cell stopped; the code path below does, and the forced-port test in §4 checks it live. | `zp0` capture: 0 SYN-ACKs in 13 of 13 failed flows; guard capture: SYN retransmits forwarded. |
| What did the failed flows have in common? | **Every one** of the 13 failed fetches had a client source port in 55000–58999: 58768, 58466, 57390, 57600, 55206 (run 3a); 57954, 56172, 55586, 55444, 57344, 55622, 55138, 58994 (run 3b). | `zp0` captures. |
| Why that range? | `V3_SOCKS5_PORT_BASE = 55000`, `V3_SOCKS5_PORT_COUNT = 4000` reserve those ports for SOCKS5-originated flows. The comment says they are "disjoint from real OS-assigned TUN ephemeral ports". On Linux they are not: the default `ip_local_port_range` is 32768–60999. | `socks5.rs`, `/proc/sys/net/ipv4/ip_local_port_range`. |
| What did the bridge do with them? | `try_deliver_backward_packet` returned `true` for any packet addressed to a port in the range, even when no SOCKS5 flow owned it, so the daemon never injected it into the TUN device. A TUN flow whose kernel-chosen source port landed in the range lost every reply, for its whole life. | `socks5.rs`, `daemon.rs` backward path. |
| Does the arithmetic fit? | 4000 / 28232 ports = 14.2% expected; 22 of 200 fetches failed (11%). The chance that 13 of 13 failures all fall in the range if the cause were unrelated is about 10^-11. | |

## 3. Decision

1. **A backward packet is claimed only for a live SOCKS5 flow.** A packet for a port in the
   reserved range with no registered flow returns `false` and goes to the TUN device. The kernel
   delivers it to a real socket (a genuine TUN flow) or answers a late packet of a closed SOCKS5
   flow with a RST, which the exit should ignore for a flow it no longer has (not tested).
2. **The reserved range moves to 61000–64999**, above the Linux default ephemeral ceiling of
   60999, so on a default host a TUN flow can never share a port with a SOCKS5 flow.
3. **The daemon warns at start-up** if the kernel's `ip_local_port_range` overlaps the reserved range
   (a non-default sysctl), because a TUN flow sharing a port with a *live* SOCKS5 flow would still
   be mis-delivered to the SOCKS5 flow.

## 4. Consequences and what remains

- A TUN flow can no longer be blackholed by the bridge in the absence of a live SOCKS5 flow on the
  same port. Late packets for a closed SOCKS5 flow now cause a RST toward the exit instead of being
  silently absorbed; this is harmless but visible in a capture.
- **Residual:** on a host whose ephemeral range overlaps 61000–64999 (macOS, BSD and Windows use
  49152–65535, or a lowered Linux sysctl) a TUN flow and a live SOCKS5 flow can still pick the same
  port. The proper structural fix is to give SOCKS5 flows their own source address (for example
  `10.7.0.3`, never assigned to the kernel) so the two namespaces cannot meet. That touches the
  exit's flow key and the client's forward path and is not done here.
- Regression tests: `tun_flows_on_the_old_reserved_ports_are_not_swallowed` (all 4000 old ports),
  `packet_for_a_port_with_no_live_flow_is_not_claimed`,
  `reserved_range_is_above_the_linux_default_ephemeral_range`,
  `ephemeral_range_overlap_is_detected_from_the_sysctl_text`.
- The testnet client script gained a forced-source-port phase (`curl --local-port` inside the old
  range): before the fix every fetch in it should fail, after the fix none, so the regression is
  exercised on every run instead of being left to chance at 14%.
