# V3 Testnet — TCP Persistence After Upstream Failure: Investigation

**Nature:** read-only trace + controlled live experiment. **No source file was modified.** Nothing committed or pushed.
**Trigger:** `DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md` §8 flagged that a TCP connection through the SOCKS5 proxy kept working after Guard, Mix1, and Mix2 were killed, and explicitly declined to claim a mechanism without further evidence. This report supplies that evidence.

**Headline finding, stated up front:** this is not a flow-teardown timing quirk. Source tracing and live, PID-confirmed socket evidence both show that **TCP CONNECT traffic (the SOCKS5 proxy and the TUN full-tunnel path) never traverses Guard, Mix1, or Mix2 at all.** It is a direct, unencrypted, two-hop path — Client → Exit → real destination — that only requires the Exit relay to be alive. The real 4-hop V3 handshake (proven live and genuine in the prior report) authenticates/builds a circuit that this specific data path never uses.

---

## 1. Exact reproduction

Same topology as the prior two reports: Guard `192.0.2.2:19001`, Mix1 `198.51.100.2:19002`, Mix2 `203.0.113.2:19003`, Exit `198.18.0.2:19004`, `dev-consensus-service` on `127.0.0.1:8080`, `require_v3=true`, `--directory=dht`.

| Process | PID | Start (UTC) |
|---|---|---|
| dev-consensus-service | 5049 | 13:39:37.499 |
| Guard | 5415 | 13:39:49.566 |
| Mix1 | 5417 | 13:39:49.569 |
| Mix2 | 5423 | 13:39:49.572 |
| Exit | 5429 | 13:39:49.575 |
| Client daemon | 6162 | 13:40:12.117 |

`daemon --connect 3` issued 13:40:23.458, returned `✓ Connected at L3` at 13:40:29.424 (5.97s — matches the circuit-build timing seen in the prior report). `status.json` confirmed:
```
circuit: "Client → 192.0.2.2:19001 → 198.51.100.2:19002 → 203.0.113.2:19003 → 198.18.0.2:19004 [r0]"
connected_at: 1787319629
```

A held-open TCP connection was established via a raw Python SOCKS5 client (PID 7273, not curl, specifically so the socket could be kept open indefinitely for inspection rather than closing after one response): `SOCKS5 connect resp: 05000001000000000000` (success) at `1787319650.271`, first response bytes received `236` bytes at `1787319650.279`.

## 2. Source trace — why this happens (read before the live evidence, because it predicts and explains it exactly)

`daemon.rs` wires up two TCP data-plane entry points, both fed the **exit's own address**, not the circuit:
```
daemon.rs:2546: eprintln!("[daemon] TUN stack started -> exit proxy {}", exit_addr);
daemon.rs:2894: crate::socks5::start_socks5_proxy(exit_addr, s5_dht, s5_cancel).await;
```
A comment at `daemon.rs:2273-2275` states the design intent plainly: *"Also add the last-hop (exit) IP so that `connect_exit()` in tun_stack reaches the ZERO_PROXY TCP listener directly and does not recurse back through the TUN."* — i.e., a **direct** connection to the exit is the documented intent of this code, not an accident.

Both `src/tun_stack.rs` (`proxy_conn_v4`/`proxy_conn_v6`) and `src/socks5.rs` (`handle_connect`, non-`.zero` branch) implement the same pattern:
```rust
// tun_stack.rs:372-382
async fn connect_exit(exit_proxy: SocketAddr) -> Result<TcpStream, String> {
    match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(exit_proxy)).await { ... }
}
// tun_stack.rs:168-169 / socks5.rs:190-207
let mut exit = connect_exit(exit_proxy).await?;
let req = format!("ZERO_PROXY {} {}\r\n", dst_ip, dst_port);
exit.write_all(req.as_bytes()).await ...
```
then, once the exit answers `OK`, both files simply pipe raw bytes bidirectionally (`tokio::io::copy` in `socks5.rs:232-233`; an explicit reader/writer split in `tun_stack.rs`). Neither file contains the string `WireCell` or `wire_cell::` anywhere — confirmed by direct grep. There is no reference to a circuit ID, a `V3SessionKeys`, an onion-encryption layer, or a per-hop relay step anywhere in this code path. `socks5.rs:185-186` has a comment on the *adjacent* `.zero`-domain branch — *"Full circuit integration is pending Release 4C (intro+rendezvous circuits)"* — but the ordinary (non-`.zero`) CONNECT branch immediately below it, which handles all normal TCP traffic, carries no such caveat and is presented as the normal, complete path.

**Prediction from source alone, before touching the live testnet again:** killing Guard, Mix1, or Mix2 should have zero effect on this data path, because none of their addresses or sockets appear anywhere in it. Only killing the Exit should matter, because `exit_addr`/`exit_proxy` is the only remote endpoint this code ever contacts.

## 3. Packet/socket-level evidence (live, PID-confirmed — not inferred from the client alone)

No `tcpdump`/`ss`/`netstat` binaries exist in this sandbox; `/proc/net/tcp` plus per-PID `/proc/<pid>/fd/socket:[inode]` resolution supplied equivalent, exact evidence.

While the held connection was open, `/proc/net/tcp` showed (irrelevant rows omitted):
```
local=198.18.0.2:60376  remote=198.18.0.2:20004  state=01  inode=8309
local=198.18.0.2:20004  remote=198.18.0.2:60376  state=01  inode=5786
local=192.0.2.2:43524   remote=1.1.1.1:80        state=01  inode=5788
```
Cross-referencing every relevant PID's open file descriptors:
- **inode 8309 → PID 6162 (the client daemon).** This is the client's own socket, local address `198.18.0.2:60376`, connected to `198.18.0.2:20004` — the Exit's `ZERO_PROXY` listener. The client is talking **directly** to the Exit.
- **inode 5786 → PID 5429 (the Exit relay).** This is the Exit's accept()-side of that same connection — confirms both ends: Client (6162) ↔ Exit (5429), directly, no intermediary.
- **inode 5788 → PID 5429 (the Exit relay, again).** This is the Exit's **own outbound** connection to the real destination, `192.0.2.2:43524 → 1.1.1.1:80` — made by the Exit process on the client's behalf, after receiving the `ZERO_PROXY 1.1.1.1 80` request line over the direct link above.
- **Guard (PID 5415), Mix1 (PID 5417), Mix2 (PID 5423) own none of these three sockets.** Their only open descriptors are their own DHT/gossip UDP sockets and listeners, entirely unrelated to this TCP flow.

This is airtight: the data path for this TCP request is exactly two hops — **Client → Exit → destination** — never Guard, never Mix1, never Mix2, confirmed by inode-to-PID ownership, not by log messages or inference.

## 4. Controlled failure matrix

All timestamps UTC, same run, same held connection (PID 7273) and fresh `curl --socks5` probes for "new connection" checks.

| Case | Action | Time | New TCP | Existing TCP (sockets 8309/5788) |
|---|---|---|---|---|
| A | kill Guard (5415) | 13:42:26.177 | ✅ `HTTP 403` (real round trip) | ✅ both sockets present |
| B | kill Mix1 (5417) | 13:42:37.574 | ✅ `HTTP 403` | ✅ both present |
| C | kill Mix2 (5423) — **A+B+C = Guard+Mix1+Mix2 all dead** | 13:42:46.989 | ✅ `HTTP 403` | ✅ both present |
| D/F | kill Exit (5429) — **all four relays dead** | 13:42:59.821 | ❌ `curl: (97) Can't complete SOCKS5 connection... (5)` | ❌ both sockets gone from `/proc/net/tcp` |

Case D's client log recorded the precise failure: `[socks5] 127.0.0.1:33514 failed: exit connect failed: Connection refused (os error 111)`.

**"Client write succeeded" was not equated with delivery** at any point: every "success" row above is backed by either a real HTTP status code returned over the wire (403, from the sandbox's own outbound network policy — see the prior report — which is itself proof the byte stream reached somewhere real and got a real reply) or direct `/proc/net/tcp` socket presence/ownership, not merely "the local write call didn't error."

## 5. Client state after upstream (but not exit) failure

After cases A/B/C (Guard+Mix1+Mix2 dead, Exit still alive), `status.json` continued reporting:
```
"state": "connected", "circuit": "Client → 192.0.2.2:19001 → 198.51.100.2:19002 → 203.0.113.2:19003 → 198.18.0.2:19004 [r0]"
```
— unchanged, still describing hops that no longer exist. In this run, no `[health] ... pong stale ...` or `DEAD after 3 misses` log lines appeared even after ~65 seconds of all three upstream hops being dead (contrast: a prior session's run detected and logged staleness within ~15-20s under what was intended to be the same "5s interval, 3 miss limit" configuration). This inconsistency was observed but not root-caused within this investigation's scope — flagged honestly as a secondary, unresolved observation rather than asserted as a second bug. It does not change the primary finding, which rests on direct socket/PID evidence, not on health-monitor log timing.

## 6. Exit-side and destination-side confirmation

Not inferred from the client alone, per the task's explicit instruction:
- **Exit-side:** PID 5429's own file descriptors directly show it holding both the accept()-side socket from the client (inode 5786) and its own dial-out socket to the real destination (inode 5788) — independently confirmed via `/proc/5429/fd/`, not the client's logs.
- **Destination-side:** the destination (`1.1.1.1:80`, intercepted by this sandbox's own outbound network policy — see the prior report) returned a real, structured HTTP/1.1 403 response with a `x-deny-reason: host_not_allowed` header and a body, proving the request byte stream actually reached and was processed by something on the other end of the Exit's outbound leg, not merely buffered locally.

## 7. Root-cause classification

**F — SECURITY/ISOLATION ISSUE**

Not A (this is not ordinary TCP/OS behavior — a correctly onion-routed connection would depend on every hop). Not B (reproduced identically via direct PID/socket inspection, not a testnet-harness artifact — the same `connect_exit()`/`TcpStream::connect(exit_addr)` code runs in a real deployment exactly as it ran here). Not C (this is not a timing race — the behavior is deterministic and independent of when the upstream hops die, from immediately after connect through indefinitely, until Exit itself dies). Not D (nothing needs "tearing down" — the flow was never routed through the intermediate hops in the first place, so there is no flow-table entry referencing them to fail to clean up). Not purely E (the health-monitor timing inconsistency in §5 is a candidate for E on its own, but it's secondary to and does not explain the primary finding, which holds regardless of health-monitor behavior).

It is F because the practical effect is a loss of the mixnet's core security property for this traffic class: TCP CONNECT data (what a normal user's browser, curl, or any TCP-based application sends through the "VPN") travels over a direct, single-hop, application-layer-plaintext-framed (the `ZERO_PROXY <ip> <port>\r\n`/`OK` control lines are unencrypted ASCII) connection straight from the client's real network location to the Exit relay, then straight from the Exit to the real destination. Guard and the two Mix hops — the entire point of which is traffic-analysis resistance and operator/AS diversity — never see or touch this traffic at all.

## 8. Security implications

- **User-visible impact:** none — this is invisible to the user. The VPN reports "connected," the SOCKS5/TUN proxy behaves exactly as expected, and traffic flows normally. There is no error, degradation, or indication that anonymity properties are not being provided.
- **Anonymity/security impact:** for TCP CONNECT traffic specifically, the Exit relay operator can directly observe the client's real source IP (it connects to the Exit directly), defeating the purpose of the Guard/Mix1/Mix2 hops for this traffic class entirely. This is architecturally the same defect class CLAUDE.md itself names as a cautionary precedent: *"A fast path that skips a security property is the defect class that produced TCP-bypasses-Sphinx."*
- **Scope:** confirmed in both the SOCKS5 proxy (`socks5.rs`) and the TUN full-tunnel path (`tun_stack.rs`) — i.e., both of this codebase's TCP data-plane entry points, not an edge case. The real 4-hop V3 handshake and WireCell UDP relay (proven genuine and correct in the prior reports) are unaffected and continue to work exactly as designed for whatever they are actually used for — this finding is specifically that TCP CONNECT traffic never uses them.

## 9. Whether a source fix is required

Per this task's explicit instruction, **no fix was attempted.** Documented instead, for a follow-up task to act on:

- **Root cause:** `tun_stack.rs::connect_exit`/`proxy_conn_v4`/`proxy_conn_v6` and `socks5.rs::handle_connect`'s non-`.zero` branch both call `TcpStream::connect(exit_addr)` directly against the resolved Exit's address, then plain-pipe bytes — with no WireCell/circuit involvement.
- **Expected behavior:** TCP CONNECT payload bytes should be carried through the already-established V3 circuit (the same `V3SessionKeys`/WireCell relay path the real 4-hop handshake already builds), hop-by-hop through Guard → Mix1 → Mix2 → Exit, with the Exit making the final outbound connection to the real destination on the circuit's behalf — analogous to how Tor's `RELAY_BEGIN`/`RELAY_DATA`/`RELAY_END` cells carry TCP stream data through an already-built circuit rather than opening a parallel direct connection.
- **Minimal safe fix (described, not implemented):** replace the direct `TcpStream::connect(exit_addr)` + plaintext `ZERO_PROXY` control line in both files with cells sent over the existing per-circuit WireCell channel — carrying stream-open/data/close semantics through the same encrypted, hop-relayed path the handshake already establishes — removing the direct network shortcut entirely rather than adding a second, parallel "correct" path (per CLAUDE.md's own "delete the path you replaced — no long-lived dual paths" rule).
- **Affected files:** `src/tun_stack.rs`, `src/socks5.rs` (both TCP data-plane entry points); likely also whatever WireCell relay-forwarding infrastructure already exists for the UDP path, extended to carry TCP-stream framing, plus corresponding Exit-side handling.
- **Test requirements for a future fix:** a live, multi-process test proving that TCP data-plane bytes are only observable at the Guard→Mix1, Mix1→Mix2, and Mix2→Exit links in the same WireCell-encrypted form the mixnet already uses for the handshake — and a regression test proving the fixed path breaks (rather than silently surviving) when any of the four hops, not just the Exit, is killed mid-connection.

**This report does not implement any of the above.** It documents root cause, impact, and a fix sketch only, per the task's explicit "do NOT immediately patch... then STOP" instruction.

## 10. UDP / mixing / replay / rotation — live-observation status

Re-assessed in light of this finding, without re-running a fresh multi-hour live testnet given this investigation's own scope and the prior report's already-honest treatment of these items:

- **UDP:** the finding does not change the previously-reported evidence — the WireCell hop-to-hop transport genuinely is UDP and was proven live via the real 4-hop handshakes (independent of the TCP-bypass finding, which is specific to the *application data* path, not the handshake/session-establishment path). Application-level arbitrary UDP relay through TUN remains unexercised in this sandbox (no `ip` binary — pre-existing, unrelated).
- **Poisson mixing:** unchanged from the prior report — cover-traffic process liveness was confirmed (`✓ Cover traffic task started (40ms interval)`), per-cell mixing behavior remains unobservable via logs by design (CLAUDE.md's forbidden-telemetry list). This finding raises a new question worth flagging: if TCP data never enters the mix queue at all (per §2-§3), then whatever Poisson mixing is happening is mixing cover traffic and/or non-TCP cell traffic only, not real user TCP payloads — genuinely mixing "nothing," for this traffic class, from a user-data perspective.
- **Backward replay protection:** not re-exercised live this session (unchanged from the prior report — still only covered by the existing, passing Runtime-5 regression suite, not a live attack simulation).
- **Circuit rotation:** not re-exercised live this session; the prior report's finding (blocked by the one-shot dev-consensus-service's non-advancing period, not by anything in production code) stands unchanged.

No claim beyond what was actually observed this session or in the prior, already-reported live runs is made for any of these four items.

## Final status

**SECURITY ISSUE — STOP**

A confirmed, source-and-socket-verified architectural defect: TCP CONNECT traffic (the primary VPN data path, both SOCKS5 and TUN full-tunnel modes) bypasses the onion-routed mixnet entirely, connecting directly from client to Exit and then Exit to destination, with zero involvement from Guard or either Mix hop. This is exactly the defect class CLAUDE.md itself names as a known prior incident pattern ("TCP-bypasses-Sphinx"). No fix was attempted per this task's explicit instructions. This finding should be treated as a blocking issue for any claim that this codebase's VPN mode currently provides onion-routing anonymity properties for TCP traffic, and warrants prioritized follow-up.
