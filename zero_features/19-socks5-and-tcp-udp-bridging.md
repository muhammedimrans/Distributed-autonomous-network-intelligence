# SOCKS5 Proxy and TCP/UDP-into-V3 Bridging

## What It Is

A SOCKS5 proxy (`src/socks5.rs`, port 1080) as a second application-ingress path alongside the TUN device, and the mechanism that makes both ingress paths converge on the *same* real V3 onion-routed pipeline rather than each having its own separate transport: SOCKS5 bytes and TUN-captured packets are both synthesized into real IP/TCP segments via one shared builder (`ip_pkt::build_tcp_segment`) and fed into the same forward-cell channel.

## Why Zero Protocol Uses It

Not every client environment can run a TUN device (e.g., restricted/managed environments, or specific per-application proxying needs), so a standard SOCKS5 proxy is offered as an alternative. Bridging SOCKS5 into the *same* V3 pipeline as TUN traffic — rather than giving SOCKS5 its own separate, weaker transport — closes what this repository's own migration docs call a critical bypass: an earlier design let TCP traffic reach the exit directly, unauthenticated and outside the onion-routed path.

## Why It Matters for Privacy

If SOCKS5 traffic used a different, direct-connect path to the exit instead of the real onion-routed pipeline, it would bypass every protection described in `06`-`10`, `14`-`17` of this documentation set — multi-hop routing, replay protection, mixing, all of it. `docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md` (referenced directly in the source) documents this as a real, previously-existing bypass that this bridging mechanism fixes.

## Advantages

- One shared IP/TCP segment builder (`ip_pkt::build_tcp_segment`) used by both SOCKS5 synthesis and the Exit's real reply synthesis — a single code path for "build a real TCP segment," reducing the chance the two ingress paths diverge in correctness or security behavior.
- A reserved synthetic port range (`61000-64999`, `V3_SOCKS5_PORT_BASE`/`V3_SOCKS5_PORT_COUNT`), placed above the Linux default ephemeral ceiling (60999) so a synthetic SOCKS5-V3 flow does not share a port with genuine TUN traffic (ADR 0048; the earlier `55000-58999` lay inside the default ephemeral range and swallowed the replies of about 14% of TUN connections). A backward packet is claimed only when a live SOCKS5 flow owns its port.
- Exit policy (SSRF/BitTorrent/SMTP/low-port blocking) is enforced identically for both ingress paths — no separate, weaker policy check for SOCKS5-originated traffic.

## Where It Is Used

Client (SOCKS5 proxy, port 1080), Exit (`ExitForwarder::forward_packet_v3`, the exit-side counterpart that opens the real destination connection and synthesizes replies).

## When It Is Used

For the lifetime of any application connection made through the SOCKS5 proxy, in parallel with (and using the same underlying mechanism as) any TUN-based traffic.

## Protocol Flow

```
Application -- SOCKS5 CONNECT --> handle_socks5() (port 1080)
        |
        v
handle_connect_v3(): resolve hostname CLIENT-SIDE (a disclosed DNS-leak tradeoff
                      vs. the classical path's exit-side resolution)
        |
        v
V3SocksFlowTable::register() -> allocate synthetic port in [61000,64999]
        |
        v
ip_pkt::build_tcp_segment(): real synthetic SYN, src=CLIENT_TUN_IP:synthetic_port
        |
        v
sent into the SAME sphinx_tx channel real TUN packets use
        |
        v
[travels through the real V3 onion-forward pipeline, exactly like TUN traffic]
        |
        v
Exit: ExitForwarder::forward_packet_v3() -- real TcpStream::connect, after ExitPolicy check
        |
        v
V3TcpFlow (per-flow seq/ack state, CID-scoped to prevent cross-circuit splicing)
        |
        v
build_v3_tcp_reply_ip() -- SAME shared ip_pkt::build_tcp_segment() builder
        |
        v
[travels back through the real V3 onion-backward pipeline]
        |
        v
Client: V3SocksFlowTable::try_deliver_backward_packet() -- shared dispatch point,
        checks destination port against the reserved synthetic range
        |
   in range? --yes--> deliver to the registered SOCKS5 flow's mpsc channel
        |
        no --> fall through to real TUN injection
```

## Traffic Lifecycle

Application ingress (forward) and return traffic (backward) — SOCKS5 is a second entry point into the same forward/backward traffic lifecycle `18-application-ingress-and-tun.md` and `10-return-traffic-and-reply-path.md` describe, not a parallel system.

## Cryptography

None specific to this bridging layer — it reuses the onion-routing/replay/mixing machinery documented in `06`-`10` unchanged; its own contribution is packet *synthesis*, not new cryptography.

## Security Properties

- **No separate, weaker transport for SOCKS5 traffic** — the fix for the documented TCP-V3-bypass class of issue.
- **Cross-circuit flow isolation**: `V3TcpFlow` state is CID-scoped, so a reused five-tuple on a different circuit cannot be confused with an existing flow (tested: `v3_tcp_flow_never_crosses_circuits_on_a_reused_five_tuple`).
- **Bounded flow-table capacity**: `MAX_V3_TCP_FLOWS` on the exit side, tested (`v3_tcp_flow_table_refuses_new_flows_at_capacity`).

## Failure Behavior

- SYN timeout waiting for SYN-ACK: SOCKS5 error returned, flow deregistered.
- Connection refused: `Refused` event, SOCKS5 error 0x05.
- Exit-side connect failure/timeout: a real RST is sent back through V3 (not silently dropped).
- Port exhaustion (`V3_SOCKS5_PORT_COUNT` reached): registration refused (tested: `register_allocates_distinct_ports_and_refuses_at_capacity`).
- A stray packet for an already-deregistered port is still claimed (never leaked to TUN) — tested (`packet_for_a_deregistered_port_is_still_claimed_not_leaked_to_tun`).
- IPv6 SOCKS5 destinations are explicitly rejected/unsupported (the synthetic source is fixed IPv4).

## Performance / Cost Considerations

No numerical data present; the synthetic-port mechanism itself adds no additional round trips beyond what the underlying V3 pipeline already costs.

## Configuration

`SOCKS5_PORT = 1080`, `V3_SOCKS5_PORT_BASE = 55000`, `V3_SOCKS5_PORT_COUNT = 4000`.

## Production Status

**Production implemented**, with one disclosed tradeoff (client-side DNS resolution for SOCKS5-V3 CONNECTs, vs. the classical path's exit-side resolution) documented directly in code comments as a deliberate, security-reviewed decision, not an oversight.

## Tests and Validation

- `socks5.rs` `v3_socks5_bridge_tests` module: `register_allocates_distinct_ports_and_refuses_at_capacity`, `deregister_frees_a_port_for_reuse`, `concurrent_flows_are_isolated_by_port`, `packet_outside_the_reserved_port_range_is_not_claimed`, `packet_for_a_deregistered_port_is_still_claimed_not_leaked_to_tun`, `rst_is_classified_as_refused`.
- `forwarder.rs` `v3_tcp_bridge_tests` module: `syn_opens_a_real_destination_connection_and_data_round_trips_as_v3_backward_cells`, `v3_tcp_flow_never_crosses_circuits_on_a_reused_five_tuple`, `v3_tcp_flow_table_refuses_new_flows_at_capacity`.

## Source Code

`src/socks5.rs` (`start_socks5_proxy`, `handle_connect_v3`, `V3SocksFlowTable`), `src/forwarder.rs` (`ExitForwarder::forward_packet_v3`, `V3TcpFlow`, `build_v3_tcp_reply_ip`), `src/ip_pkt.rs` (`build_tcp_segment`, shared by both directions).

## Related ADRs / Documentation

`docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md` (the authoritative source for why this bridging exists and what security review it underwent).

## Known Limitations / Gaps

- Client-side DNS resolution for the V3-bridge SOCKS5 path is a disclosed DNS-leak tradeoff versus the classical path's exit-side resolution — not a silent gap, but worth flagging to any reader evaluating this feature's privacy properties precisely.
- IPv6 SOCKS5-V3 destinations are unsupported (the synthetic source address is fixed IPv4).
- ICMP proxying is unsupported on Windows exit nodes (`"ERR icmp not supported on windows exit\r\n"`), vs. a full raw-ICMP-socket implementation on non-Windows.
