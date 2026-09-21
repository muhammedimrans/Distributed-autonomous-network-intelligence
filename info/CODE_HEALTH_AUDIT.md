# Code Health Audit — Organization and Necessity

**Date:** 2026-09-20
**Status:** Report only. No code changes were made in this task. Every
proposal below (Phase 2) requires separate, explicit approval before any
implementation.

## Scope and methodology

This is a code-organization and necessity audit, not a line-count-reduction
task. No removal or shrink proposal in this report is justified by file size
alone — every Phase 1 finding cites a concrete usage-graph fact (a grep
command and its output showing zero callers, or a side-by-side comparison of
near-identical logic) and every Phase 2 proposal is a pure reorganization
(same functions, same logic, same tests, relocated only).

**Phase 0** inventories every `.rs` file in `src/` over 500 lines: line
count, one-paragraph responsibility summary, and a section-by-section
mapping against the architecture doc's layer diagram
(`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §1):
APPLICATION · CLIENT DAEMON · PRIVACY PROFILE · CIRCUIT LAYER · CELL LAYER ·
TRANSPORT ADAPTATION · DISCOVERY · ACCOUNTING. 67 files matched (66 plus
`daemon.rs`, tracked separately per the task's explicit focus on it).
`daemon.rs` was read and cited directly by line number. The other 66 were
split into five inventory passes (four parallel read-only agents covering 58
files in batches, plus 8 files — the ones this session's own diversity work
(ADR 0035) and the HS/classical-crypto hard protections cover — inventoried
directly). Every file was read in full; none were skimmed or inferred from
filename.

**Phase 1** searched for (a) logic duplicated across files with the same
shape as the `same_subnet` case fixed earlier this session, and (b)
functions/types with zero callers anywhere in `src/`, `tests/`, `examples/`,
and `tools/`, confirmed by an actual search command (shown inline) rather
than inferred.

**Phase 2** proposes one module split — `daemon.rs` — as a pure
reorganization with an estimated post-split line count per file, framed as a
byproduct of clearer boundaries, not the goal.

## Hard protections honored

Nothing in this report proposes removing, shrinking, or relocating logic in:
`reply.rs`, `mix_local.rs`; `sphinx::derive_relay_reply_key`/
`compute_reply_mac` (ADR 0036, Proposed/unimplemented); any hidden-service
file (`hs_circuit.rs`, `hs_relay.rs`, `hs_listener.rs`, `hs_vanguard.rs`,
`hidden_service.rs`, `rendezvous_circuit.rs`); `packet.rs`'s `HsMessage`/
`HS_MSG_*` types; any code path ADR 0035 or its tests touch
(`path_selection.rs`, `directory.rs`, `guard.rs`, `net_prefix.rs`); or
`sphinx.rs`, `pq_kdf.rs`, `crypto.rs`'s classical family. Where Phase 0 found
these files internally mixing layers or containing duplicate-shaped logic,
that is recorded for completeness (Phase 0 has no stated exception) but
carries no Phase 1/2 action item. See "Protected files" below.

---

# PHASE 0 — Per-file responsibility map

## src/daemon.rs (6,771 lines) — see dedicated section

`daemon.rs` is treated separately below (after the alphabetized batch
listing) because of its size and the task's explicit request for a detailed
responsibility enumeration.

## Batch 1 — the six largest non-daemon files, plus ten more

### src/payments_bprime/tests.rs (4,748 lines)
Pure `#[cfg(test)]` file for the B′ payments prototype's primitives (P1-P10
denomination/increment/binding/acceptance/retention/versioning/accounting/
quality/redemption/role-share logic), plus durable-persistence and
crash-recovery scenarios and credential-derivation vector checks. Single
layer: ACCOUNTING. No duplication found; its own module doc and
`bprime_bridge/tests.rs`'s module doc explicitly describe a deliberate
three-tier test split (primitives here / composition in
`bprime_bridge::tests` / live-wire dispatch in `node_loop::bprime_wire_tests`).

### src/dirauth/dev_pg5_process.rs (4,737 lines)
DEV_TEST_ONLY runnable-process wrappers around Admin-DA and Trust-Anchor
logic: config loading, an Admin-DA HTTP process, a Trust-Anchor process
(`run_trust_anchor_round`: fetch → `aggregate()` → `validate_candidate` →
`sign`), K-of-N partial-signing/merge, restart/chain-continuity state, and a
`keygen` CLI helper. Single layer: DISCOVERY.
**Duplication flags:** (1) `run_trust_anchor_round` (dev_pg5_process.rs:1347-1435)
vs. `run_pg5_round` (dev_pg5_service.rs:548-650) — both implement
"fetch votes → aggregate → validate → sign" for the PG-5 dev harness;
explicitly disclosed as intentionally separate in dev_pg5_process.rs:31-40
(one is real HTTP-facing orchestration, the other is an in-process
fixture-driven test harness) — flagged per instructions, not concluded to be
an accidental duplicate. (2) `PublicationState` (defined in
`dev_pg5_service.rs:370-432`) has its unit tests living in
`dev_pg5_process.rs:4452-4594` instead of alongside its own definition —
worth confirming this placement was deliberate.

### src/node_loop.rs (4,615 lines)
The relay/exit node's main packet-processing loop and startup sequence — the
single most layer-mixed file found in this audit. Its dominant function,
`run_node_typed_with_monitor` (815-3551, ~2,737 lines, containing one
`'packet: loop` spanning 1623-3551, ~1,928 lines), does node startup (key
loading, DHT bootstrap, gossip, directory registration — DISCOVERY) then
dispatches every inbound UDP datagram across transport demux (TRANSPORT
ADAPTATION), the V3 CREATE/EXTEND/EXTENDED handshake and Data-cell peeling
(CIRCUIT LAYER + CELL LAYER), four generations of legacy/classical
handshakes (CIRCUIT LAYER), MSG_CELL/MSG_RELAY forwarding (CELL LAYER),
MSG_DHT (DISCOVERY), legacy MSG_SPHINX/MSG_SPHINX_REPLY (CELL LAYER), and a
Guard-side B′ increment-close dispatcher (ACCOUNTING) — all as one
`if`-chain in one loop in one function. Full section map (line-cited) is
recorded in the underlying inventory pass; on request this can be expanded
into the report verbatim.
**Duplication flags:** `bprime_handle_increment_close` (node_loop.rs:95-255)
is an ACCOUNTING-layer wire handler placed inside a CELL/CIRCUIT-layer file
rather than in `bprime_bridge.rs` (which holds the client-side equivalent) —
a placement observation, not a logic duplicate (it correctly delegates the
actual accounting decision to `guard_bridge.accept_closed_increment`).
**Note:** `node_loop.rs` is flagged below (Phase 2) as a strong second
candidate for a module-split exercise, alongside `daemon.rs` — not designed
in this pass, out of the explicit scope the task set ("daemon.rs is the
likely candidate, but confirm rather than assume").

### src/main.rs (2,037 lines)
CLI entry point: one `match args.get(1)` across ~30 subcommands, followed by
~40 helper functions implementing several subcommands' logic directly
(`directory_status/publish/lookup`, `reputation_*`, `accounting_*`) rather
than delegating to a module. Not itself one of the 8 layers; every arm calls
into exactly one. **Duplication flag:** `directory_lookup` (main.rs:1433-1509)
independently constructs its own `DhtNode`/bootstrap sequence, structurally
similar to `node_loop.rs`'s own startup bootstrap and to `bootstrap.rs`'s
`bootstrap_network` — not confirmed identical, flagged for follow-up.

### src/forwarder.rs (2,033 lines)
Exit-node IP forwarding: 5-tuple NAT tracking, `ExitPolicy`
(SSRF/private-IP/BitTorrent/SMTP/low-port blocking), and two parallel data
planes — classical (`forward_packet`) and V3-native (`forward_packet_v3`,
real TCP handshake/seq/ack synthesis with CID-scoped flow isolation).
**Duplication flag:** the classical `build_udp_reply`/`build_tcp_reply`
(forwarder.rs:1385-1544, hand-rolled headers) do not call the shared
`ip_pkt::build_tcp_segment` that `build_v3_tcp_reply_ip`
(forwarder.rs:1555-1574) explicitly documents reusing (1547-1554) — a second,
independent IP/TCP header-construction path coexists with the shared one in
the same file.

### src/dirauth/dev_pg5_service.rs (1,881 lines)
PG-5 dev/test service layer: `POST /submit` (relay-descriptor intake) and
`GET /api/v1/consensus` (`PublicationState`/`start_publication_server`), plus
the `run_pg5_round` test topology. DISCOVERY layer. See duplication flags
under `dev_pg5_process.rs` above (same two findings, cross-referenced from
both sides).

### src/deep_tests.rs (1,881 lines)
Pure `#[cfg(test)]` grab-bag across 9 `mod`s (crypto, packet, replay,
reputation, directory/path-selection, Sphinx wire, config, privacy-level
invariants, STUN) — deliberately multi-layer by design (a general unit-test
file). **Duplication flag:** `mod packet_tests`/`mod sphinx_wire_tests` here
test the legacy `packet.rs`/`sphinx.rs` cell format, which coexists with
`wire_cell.rs`'s newer "spec-correct" format (`wire_cell.rs`'s own doc
comment: "Isolated from the legacy `packet.rs` MSG_*/Cell types. No daemon
wiring yet.") — two wire formats, two test suites, disclosed in-source, not
a hidden duplicate; worth confirming in a later phase which is still live.

### src/wire_cell.rs (1,796 lines)
The spec-correct 1320B cell format: header/routing structs, header-MAC,
`validate_cell`, KEEPALIVE, §6 fragmentation, CONSENSUS_REQ/RESP, and
BPRIME_INCREMENT_CLOSE/ACK codecs. CELL LAYER framing carrying DISCOVERY
(consensus) and ACCOUNTING (B′) payloads — by charter, not a violation (its
own doc explains keeping B′ fields as raw bytes so the file stays
unconditionally compiled). No duplication found — sole encode/decode
implementation for its wire types, confirmed via grep that `bprime_bridge.rs`/
`node_loop.rs` call into it rather than reimplementing.

### src/zero_dns.rs (1,607 lines)
Two subsystems in one file: decentralized `.zero` DNS-over-DHT
(`ZeroDnsRecord`, `DhtValueStore`, DNS wire helpers, `ResolverCache`) and
hidden-service descriptor/rendezvous material (`HiddenServiceDescriptor`
v1-v3, `RendezvousCookie`, `IntroductionPoint`, `DescriptorReplayCache`).
Primarily DISCOVERY, with the HS half CIRCUIT-LAYER-adjacent. No duplication
found — sole home for both subsystems, confirmed via grep that `socks5.rs`
and `dht.rs` call into these types rather than reimplementing.

### src/socks5.rs (1,376 lines)
CLIENT DAEMON's SOCKS5 proxy with three connect paths: classical
`ZERO_PROXY` handoff, a V3 synthetic-TCP bridge (`handle_connect_v3`), and
`.zero`-domain interception (`handle_zero_domain`, full rendezvous/intro
circuit build — CIRCUIT LAYER + DISCOVERY). **Duplication flag:**
`icmp_checksum` (socks5.rs:1205-1219) reimplements the same RFC-1071
Internet-checksum algorithm as `forwarder::internet_checksum`
(forwarder.rs:504-518) — two files, both doing IP-packet construction, two
independent copies of the identical checksum.

### src/node_ops.rs (1,263 lines)
Release 14/15 ops tooling: `zero doctor` (17 checks), metrics, node-upgrade
(rollback, atomic replace), plaintext + Argon2id/XChaCha20-encrypted
backup/restore, 5-step recovery. Outside the 8-layer stack (diagnostic/ops
tooling that reads other layers' state). **Duplication flag (in-file):**
`collect_backup_bytes` (node_ops.rs:710-767) is structurally identical to
`backup_to` (node_ops.rs:637-705) except the former returns bytes in memory
and the latter writes to a file — same candidate list, same manifest
construction, same JSON assembly, twice.

### src/tun_windows.rs (1,174 lines)
Windows TUN adapter via wintun: create/configure, split-default-route
install/verify/remove, IPv6-disabling kill switch, DNS redirect-to-DoH
snapshot/restore. CLIENT DAEMON, cleanly. **Duplication flag (in-file,
minor):** the interface-index PowerShell lookup one-liner appears near-verbatim
in both `create_tun` (~131-138) and `add_route` (~308-315).

### src/dirauth/dev_trust_anchor.rs (1,164 lines)
The load-bearing DirAuth security control: `validate_candidate` re-derives a
candidate consensus document from its own held admin-vote state and compares
byte-for-byte against the candidate before allowing `sign` (only reachable
via the private `ValidatedConsensusBody` newtype). DISCOVERY layer, no
mixing. No duplication found — `aggregate()` is called, not reimplemented;
`dev_pg5_process.rs` calls this same `validate_candidate`, not a copy of it.

### src/bprime_bridge/tests.rs (1,061 lines)
Focused tests for `bprime_bridge.rs`'s composition/adapter logic, explicitly
not re-testing the B′ primitives (`payments_bprime::tests`' job). ACCOUNTING
layer. **Duplication flag:** `extract_balanced_fn_body` (bprime_bridge/tests.rs:1044-1061)
is near-identical to the same-named helper in `dht.rs:961-978` and to
`extract_balanced_block`/`extract_log_call_args` in `node_loop.rs`'s
`hot_path_no_client_metadata_logging_tests` (node_loop.rs:3569-3618) — at
least three independent, near-identical brace-counting source-extraction
test helpers, each supporting a "grep this function's body for forbidden
calls" style test.

### src/dirauth/consensus.rs (1,056 lines)
Consensus document type + the pure `aggregate()` function (§2.3, ADR 0005).
DISCOVERY layer, entirely pure/deterministic. No duplication found — sole
aggregation implementation, called (not copied) by `dev_trust_anchor.rs`,
`dev_pg5_process.rs`, and `dev_pg5_service.rs`.

### src/dht.rs (1,050 lines)
Kademlia DHT: `NodeId`/`NodeDescriptor`, k-buckets/`RoutingTable`, `DhtNode`
(full RPC dispatch, iterative find/store, bootstrap, sweep). DISCOVERY
layer, clean. **Duplication flag:** `extract_balanced_fn_body`
(dht.rs:961-978) — see the bprime_bridge/tests.rs flag above; one of (at
least) three copies of this test helper.

## Batch 2 — 16 files (operational_monitor.rs through dev_measure.rs)

### src/operational_monitor.rs (1,022 lines)
"Release 18" runtime-evidence ops-validation harness (circuit/reputation/
accounting/HS/recovery/WAN/metrics readiness questions), exercising live
in-memory state. Ops tooling, outside the 8 layers. **Duplication flag
(strong):** structurally near-duplicate of `alpha_validation.rs`'s "R17"
framework — same subsystem set, parallel (not shared) per-subsystem
functions: `assess_accounting_runtime` (operational_monitor.rs:272) vs.
`assess_accounting` (alpha_validation.rs:500); `assess_reputation_runtime`
(166) vs. `assess_reputation` (456); `assess_hidden_service_runtime` (380)
vs. `assess_hidden_services` (338); `assess_recovery_capability` (490) vs.
`assess_failure_recovery` (556). Notably, `operational_monitor.rs` *does*
already reuse `alpha_validation.rs`'s `collect_deployment_inventory()` and
`probe_tcp_timed_pub`/`SEED_NODES` — these four pairs were apparently
reimplemented in parallel instead of reused the same way. Flagged, not
concluded (R17 vs. R18 may be deliberately separate generations — R18's
docstring stresses "in-memory only, never persists" vs. R17's "local state
inspection").

### src/cert.rs (1,005 lines)
`ZeroCert` v1 binary format: parse/serialize/build/sign/verify, 8-step
verification order. DISCOVERY layer, clean. No duplication found.

### src/hs_vanguard.rs (983 lines) — hidden-service, hard-protected
R12 HS vanguard manager: persistent L2 (4-node)/L3 (8-node) guard sets for
HS intro/rendezvous circuits, rotation, failure replacement. CIRCUIT LAYER.
Inventoried only; no findings/proposals per HARD PROTECTIONS.

### src/node_ads.rs (978 lines)
DHT-based node discovery: self-certified `NodeAd` v3 wire format
(guard/mix/exit/relay/bridge announcement) plus HS descriptor publish/lookup
DHT helpers. DISCOVERY, clean (two artifact types, one layer). No
duplication found.

### src/transport.rs (941 lines)
TRANSPORT ADAPTATION: `TransportConn`/`TransportListener`/`ZeroTransport`
traits, `RawUdpTransport`, `ObfsTransport` (current), plus a retained
"Legacy V2" block of standalone obfuscation/TLS-cover/HTTP-cover helpers
used only by a CLI self-test. **Duplication flag (in-file):** `obfs4_wrap`/
`obfs4_unwrap` (569-614, legacy, `#[doc(hidden)]`) reimplement the same
XChaCha20-keystream-masked-framing concept as the current
`ObfsTransport::wrap_cell`/`unwrap_frame` (346-410) — two obfuscation-wrap
implementations coexisting in one file.

### src/alpha_validation.rs (919 lines)
"Release 17" live-network-validation ops tool — see duplication flag under
`operational_monitor.rs` above (same finding, both sides).

### src/payments_bprime/persistence.rs (918 lines)
`DurableStore<T>` trait + in-memory/crash-simulating/file-backed
(`FileDurableStore<T>`) implementations, atomic temp-file+fsync+rename
writes, advisory lock file. ACCOUNTING layer, clean. No duplication found
(see Batch 4's `zdil/memory.rs` entry for a cross-file atomic-write-pattern
note referencing this file as the more defensive implementation).

### src/onion_bwd.rs (904 lines) — see also Phase 1 Finding D2
CELL LAYER backward onion (exit AEAD seal/open + per-hop ChaCha20 XOR
involution). Clean single layer. Defines `MAX_BWD_IP_LEN = 1220` — see
Finding D2 (duplicate frozen-constant source of truth with `mtu.rs`).

### src/bprime_bridge.rs (904 lines)
Thin integration bridge translating real runtime events (session
established, circuit rebuilt, forward cell, epoch tick) into
`payments_bprime` API calls; explicitly makes no financial decisions itself.
Deliberately spans CLIENT DAEMON + CELL LAYER + ACCOUNTING as an intentional
integration point (an internal software boundary, not a wire-protocol layer
violation). No duplication found.

### src/onion_fwd.rs (901 lines)
CELL LAYER forward onion (Adiantum wide-block cipher) + §9.4 redundancy
header. Clean single layer, companion to `onion_bwd.rs`. No duplication
found.

### src/handshake_engine.rs (858 lines)
CIRCUIT LAYER telescoping hybrid-PQ handshake core: `client_initiate`/
`client_complete`/`relay_process_create[_inner]`, 9-key HKDF derivation.
Clean single layer, exactly matches the architecture doc's CIRCUIT LAYER
description. No duplication found.

### src/dirauth/dev_admin_da.rs (853 lines)
Dev/test Admin-DA harness: descriptor admission (rate-limited), vote
production/dual-signing. DISCOVERY, clean. No duplication found.

### src/zdil/privacy_filter.rs (840 lines)
ZDIL privacy-preserving telemetry pipeline: field-stripping, k-anonymity
(k≥50) thresholding, Laplace DP noise (ε=0.5). Does not map to any of the 8
named layers — a cross-cutting analytics subsystem layered on top of the
protocol stack, ingesting signals whose origin is CELL/CIRCUIT/TRANSPORT
events but implementing a separate privacy-filtering concern. No duplication
found.

### src/node_install.rs (803 lines)
"Release 9" node-install framework: identity generation, `node.toml`,
systemd unit/timer generation, self-descriptor publish, feature-gated
B′-identity loading. Mostly ops tooling plus a DISCOVERY-layer identity
core. **Duplication flag (weak):** `LoadedNodeIdentity::sign()`/
`dual_public_key()` (150-167, self identity) sits conceptually adjacent to
`bprime_bridge::guard_id_from_hop()` (885-893, peer identity) — on
inspection these are complementary (self vs. peer), not true duplicates;
flagged only to confirm no third redundant implementation exists elsewhere.

### src/hs_listener.rs (786 lines) — hidden-service, hard-protected
Two parallel HS connection-handling implementations: an older direct-TCP
path (`handle_hs_connection`/`proxy_hs_data`) and a newer circuit-based path
(`handle_hs_connection_via_circuit`/`proxy_hs_via_circuit`, with L2/L3
vanguard selection). Inventoried only, per HARD PROTECTIONS. Noting for the
record (not as an action item): the session-key-derivation block is
near-identical between the two paths with literally matching
domain-separation strings (227-242 vs. 599-614), and only the direct-TCP
frame helpers have test coverage — a maintainer may want to confirm the
direct-TCP path is still a live entry point, but no removal is proposed
here.

### src/dirauth/dev_measure.rs (744 lines)
Dev/test capacity-measurement module: dual-signed `MeasurementRecord`, real
TCP-round-trip bandwidth probe against a dev echo server. DISCOVERY, clean.
No duplication found.

## Batch 3 — 16 files (handshake_runtime.rs through replay.rs)

### src/handshake_runtime.rs (743 lines)
Orchestration glue between `handshake_engine`/`handshake_codec` and the live
daemon: fingerprint/key extraction from `HopInfo`, per-link header-key
derivation (ADR 0028), the client-side UDP CREATE/CREATED exchange, relay-side
CREATE processing. CIRCUIT LAYER, with direct UDP socket I/O (no transport
abstraction indirection) touching TRANSPORT ADAPTATION/CLIENT DAEMON. No
duplication found.

### src/handshake_codec.rs (741 lines)
Pure wire-format codec for the 4 V3 handshake message types inside the
1280B handshake payload. No I/O, no crypto. CIRCUIT LAYER, sits at the
CIRCUIT/CELL boundary by definition (payload length relative to the cell)
without implementing cell framing itself. No duplication found — the
canonical codec `handshake_runtime.rs` calls into.

### src/mtu.rs (720 lines) — see also Phase 1 Finding D2
Three bundled facilities: TCP MSS clamping, ICMP "packet too big"
generation, inner segmentation/reassembly. CLIENT DAEMON, with the
segmentation sub-section touching the CELL LAYER boundary (chunk size
dimensioned against the 1280B cell payload). **Duplication flag:**
`compute_internet_checksum`/`compute_internet_checksum_accumulate`
(361-392) implement the same one's-complement algorithm as `ip_pkt.rs`'s
canonical `internet_checksum` — see Finding D3 below. **Resolved, status:
permanently not consolidated** — `mtu.rs` is compiled into the
`zero_protocol` library crate (`pub mod mtu;` in `lib.rs`) while `ip_pkt.rs`
is binary-only, so `mtu.rs` cannot reference it without breaking the
library build; see Finding D3 for the full reasoning. Also defines
`INNER_MTU_BYTES = 1220` — **resolved, per Finding D2:** now an alias
(`= crate::onion_bwd::MAX_BWD_IP_LEN`) rather than an independent literal,
keeping the name (needed by `tests/phase1h_zdil_canary_tests.rs`'s frozen-
constant assertion) while collapsing the two sources of truth into one.

### src/morphing.rs (713 lines)
TLS 1.3 cosmetic mimicry framing for hop-1 traffic. TRANSPORT ADAPTATION,
cleanly — exactly the "hop 1 only" cosmetic-transport-disguise layer named
in the architecture doc. No duplication found.

### src/bootstrap.rs (712 lines)
Tiered bootstrap cascade (cache → registry → hardcoded seeds) and
`PeerHealthTracker`. DISCOVERY, clean. **Note (not confirmed as a
duplicate):** `PeerHealthTracker` (469-569) tracks per-address health
conceptually adjacent to the `reputation` subsystem referenced elsewhere;
not cross-checked against `reputation.rs`'s actual contents in this pass.

### src/zdil/types.rs (702 lines)
Canonical JCS schemas for ZDIL telemetry/consensus/canary artifacts. Mixed
by necessity — a consensus-parameter-distribution schema collecting
TRANSPORT ADAPTATION and CIRCUIT-LAYER-adjacent tunables into one
DISCOVERY-layer signed artifact. No duplication found.

### src/obs.rs (702 lines)
The sanctioned node-local observability sink (Rule O-1: argument-free/closed-
enum counters only). Deliberately cross-cutting — CIRCUIT/CELL/TRANSPORT/
CLIENT-DAEMON/HS counters all in one file by design, not accidental mixing.
No duplication found.

### src/accounting.rs (674 lines)
Bandwidth-marketplace local usage tracking, earnings/contribution-score
calculation, JSON persistence. ACCOUNTING, clean. (Note: implements local
usage tracking, not the signed-receipt/epoch-settlement/payout protocol
itself, despite that being §1's example description of the ACCOUNTING
layer.) No duplication found.

### src/network_validation.rs (668 lines)
`zero network validate` offline+live diagnostics (bootstrap/DHT/DNS/
directory/HS/reputation). Explicitly mixed by job description (an ops/CLI
tool validating several unrelated subsystems' local config). **Note:**
`validate_circuit_topology` (171-200) does not exercise the CIRCUIT LAYER at
all despite its name — it only counts healthy bootstrap-registry entries; a
naming/behavior mismatch, not a code duplicate.

### src/client.rs (655 lines)
A self-contained legacy/demo client entry point spanning CLIENT DAEMON,
PRIVACY PROFILE, CIRCUIT LAYER, CELL LAYER, TRANSPORT ADAPTATION, and
DISCOVERY end-to-end. **Duplication flags (strongest non-daemon.rs
findings in the audit):**
1. `client.rs:78-208` implements a second, classical (non-PQ) per-hop
   handshake (`MSG_HANDSHAKE_WITH_CID`, raw X25519 via `crypto::client_session`)
   parallel to the canonical V3 hybrid-PQ handshake in
   `handshake_runtime.rs:208-346`/`handshake_codec.rs`. Needs verification
   of whether this path is live/reachable in production or legacy/demo-only.
2. `run_client_with_directory` (17-280) and `run_sphinx_demo` (454-531) are
   two largely parallel directory-fetch → build → send flows in the same
   file — one classical per-hop-encrypted, one Sphinx-packet-based.
3. `build_onion` (client.rs:436-450) is a near-exact, line-for-line
   duplicate of `build_onion` in `vpn.rs:324-337` (only an `assert_eq!` and
   parameter naming differ, verified by direct comparison of both bodies) —
   see Finding D4 below.

### src/zdil/canary.rs (651 lines)
Canary-rollout/rollback controller for ZDIL parameter changes. DISCOVERY-
adjacent governance logic consuming CIRCUIT LAYER and CELL LAYER health
metrics by design (a canary controller must watch the layers it might
destabilize). No duplication found.

### src/privacy.rs (650 lines)
The PRIVACY PROFILE layer exactly as named in the architecture doc — L1/L2/
L3 policy values. Cross-layer parametrization is its documented purpose, not
a violation. No duplication found.

### src/hidden_service.rs (643 lines) — hidden-service, hard-protected
HS lifecycle: identity, descriptor publish, INTRODUCE2 decrypt with an
inline replay-nonce window, RENDEZVOUS1/session-key derivation. Inventoried
only. **Note (not an action item, per HARD PROTECTIONS):** the inline
`nonce_seen: Mutex<(VecDeque<[u8;32]>, HashSet<[u8;32]>)>` replay structure
(159-165, 287-305, 320-334) implements the identical eviction algorithm and
the identical capacity constant (65,536) as `replay.rs`'s
`BoundedSequenceReplaySet` (replay.rs:286-314), which its own doc comment
already frames as "not a new primitive — a second field width for the
identical pattern" versus `ReplayWindow` — this would be a third field
width (`[u8;32]`) of the same pattern, reimplemented locally rather than in
`replay.rs`. Recorded for awareness only; no change proposed to
hidden-service code.

### src/release_manager.rs (640 lines)
Release-channel/signed-manifest/binary-verification upgrade flow. Outside
the 8-layer stack — ops-plane tooling. No duplication found.

### src/tun_stack.rs (626 lines) — see also Finding D3
Userspace TCP proxy for the TUN device, connecting to `exit_proxy` over a
bespoke line-based protocol and synthesizing IP/TCP packets by hand,
including manual checksum computation. CLIENT DAEMON. **Note:** talks to
`exit_proxy` over a separate bespoke protocol rather than the CIRCUIT/CELL
LAYER onion-routed path used elsewhere — may be an intentional local/legacy
fast path; not concluded either way. **Duplication flag (see Finding D3)
— partially resolved:** its checksum *primitive* (the standalone
`internet_checksum` function, 487-513/616-626) reimplemented the same
algorithm `ip_pkt.rs` already provides — **now consolidated**, this file's
copy deleted and repointed to `crate::ip_pkt::internet_checksum`. The
surrounding TCP/IP segment-*building* code (`fix_checksums`/`tcp_checksum`/
`fill_ip`/etc., the rest of 385-627) was outside that fix's scope and
remains a separate, lower-priority duplication note, unchanged.

### src/replay.rs (616 lines)
Three replay-window/dedup structures: legacy `ReplayWindow` (disk-persisted),
`SlidingReplayWindow` (§9.5 bitmap design, explicitly documented as not yet
wired into the daemon — "do not wire this into the daemon yet; live callers
still use `ReplayWindow`"), and `BoundedSequenceReplaySet` (ADR 0028,
explicitly documented as "not a new primitive — a second field width for the
identical pattern" as `ReplayWindow`). CIRCUIT LAYER, clean. The two
parallel implementations here are explicitly disclosed and justified in the
source, not hidden — see Finding D5 for the cross-file version of this
pattern (`hidden_service.rs`'s independent nonce window).

## Batch 4 — 10 files (descriptor.rs through packet.rs)

### src/descriptor.rs (616 lines)
Relay descriptor schema (§3.2): fingerprint derivation, JCS canonicalization,
dual-signing/verification. DISCOVERY, clean. No duplication found — the
canonical `fingerprint_from_ml_dsa65_pk` function, reused (not reimplemented)
by `consensus_index.rs`, `directory.rs`, `handshake_codec.rs`, `node_loop.rs`.

### src/payments_bprime/recovery.rs (602 lines)
Crash-consistency orchestration wrapping `acceptance`/`pipeline`/`retention`/
`version` with durable persistence, including the 5-step redemption-intent
crash protocol. ACCOUNTING, clean, single layer, a thin wrapper (does not
reimplement the logic it wraps). No duplication found.

### src/tls_transport.rs (585 lines)
TLS 1.3 hop-1 transport (primary, current `TlsTransport`/`TlsConn`) plus a
retained "Legacy Compatibility" implementation
(`GuardTlsListener`/`GuardTlsSession`) with a different wire framing.
**Duplication flag (in-file):** `TlsTransport::connect` (241-286) and
`connect_tls_guard` (448-479) implement the same TOFU-vs-pinned-cert branch
independently; `send_cell_to_stream`/`recv_cell_from_stream` (524-556, 4-byte
length prefix) duplicate the purpose of `TlsConn::send_cell`/`recv_cell`
(334-389, 2-byte prefix + fixed-size enforcement) with different framing.

### src/zdil/memory.rs (572 lines) — see also Finding D6
ZDIL Tier 2 local memory store: bounded (24-epoch), atomic-write JSON
persistence of knowledge/delta history. DISCOVERY layer. **Duplication flag:**
`save_to_disk` (367-388) reimplements a tmp-file+rename atomic-write pattern
structurally similar to, but separate from, `payments_bprime/persistence.rs`'s
`write_record_atomic` (824-869) — which additionally does `f.sync_all()`
before rename and directory fsync after; `zdil/memory.rs`'s copy does
neither. See Finding D6.

### src/key_protect.rs (550 lines)
Cross-cutting key-at-rest protection: Argon2id+XChaCha20-Poly1305 (Unix),
Windows DPAPI, ML-DSA-65 signing-key wrapper with zeroize-on-drop.
**Duplication flag (near-exact):** `src/ipc.rs`'s `mod dpapi` (49-100+) is
structurally near-identical to this file's `dpapi_inner::protect`/`unprotect`
(106-167) — same `CRYPT_INTEGER_BLOB` construction, same
`CryptProtectData`/`CryptUnprotectData` FFI shape, same cleanup pattern —
used for two different payloads (IPC auth token vs. private-key blob), so
functionally distinct call sites but an independently-reimplemented,
not-shared low-level DPAPI wrapper.

### src/zdil/delta.rs (534 lines)
Signed Knowledge-Delta pipeline: JCS canonicalize → ML-DSA-65 sign, plus
validation/anti-replay/admission on ingest. DISCOVERY, clean. No duplication
found — structurally similar in *shape* to `descriptor.rs`'s sign/verify but
a legitimate separate use of shared `crypto` primitives on a different
schema, not a logic duplicate.

### src/vpn.rs (520 lines) — see Finding D4
"VPN mode" bridge between TUN and a circuit: TUN capture → onion-encrypt →
UDP send, and the reverse path. Deliberately bridges CLIENT DAEMON + CIRCUIT
LAYER + CELL LAYER per its own module doc — stated design, not accidental
mixing. **Duplication flag:** `build_onion` (324-337) is a near-exact
duplicate of `client.rs`'s `build_onion` (436-450) — see Finding D4.
`build_onion_ratcheted` (304-322) is a third variant of the same
wrapping logic, parameterized on raw ratchet keys instead of `SessionKeys`.

### src/zdil/params.rs (502 lines)
Bounded-parameter application: Poisson mixing-delay clamping [25,75]ms,
transport-ranking sanitization, `ActiveZdilParameters` extraction (strict or
fail-open), lock-free-reader manager. DISCOVERY, with legitimate
DISCOVERY→TRANSPORT-ADAPTATION and DISCOVERY→CIRCUIT-LAYER data handoffs
(computing bounded parameters other layers consume, not reimplementing those
layers). No duplication found.

### src/reputation.rs (501 lines)
Per-node trust/reputation scoring, JSON persistence with legacy-key
migration. Clean, single-purpose. No duplication found — `payments_bprime/quality.rs`'s
similarly-named "relay evaluation" concept explicitly and deliberately
excludes `crate::reputation` per its own doc comment; not a duplicate.

### src/packet.rs (838 lines) — partially protected (see "Protected files")
CELL LAYER wire format: cell padding/framing, message-type-byte constants
(spanning CIRCUIT/CELL/DISCOVERY/TRANSPORT-ADAPTATION concerns in one flat
byte-namespace — a "no collision" design constraint, not necessarily a
layering defect, but the de facto single source of truth for message-type
bytes across four layers at once), `RelayPayload`/`Cell`/`RelayCell`.
`HsMessage`/`HS_MSG_*` (313-536) are HARD PROTECTED — no findings, no
proposals for that section under any circumstance. **Note (non-HS):**
`packet::Cell` (variable-length ciphertext) and `wire_cell.rs`'s fixed
`WireCell` are confirmed, by reading both definitions, to be two genuinely
different types for two different purposes, not a duplicate — flagged only
as a "two Cell-shaped types exist" inventory note.

## Protected files (inventoried, no Phase 1/2 findings or proposals)

### src/path_selection.rs (711 lines) — ADR 0035
`PathProfile`/`DiversityCandidate`, `DiversityValidator` (`check_diversity`,
`same_subnet` delegating to `net_prefix.rs`, the compile-time-feature-gated
test override), `SublinearWeightCalculator`, `GuardManager::get_or_create_guard_set`,
`PathSelector::select_path`. Single-layer (CIRCUIT LAYER), cleanly scoped.
This session's diversity work touches this file directly — excluded from
this audit's findings entirely.

### src/directory.rs (2,450 lines) — ADR 0035
`RemoteNode`/`NodeList`/`NetworkAttribution` schema, `DirectoryClient`
(consensus fetch/parse, gossip), `select_path[_require_v3]` wrappers, V3
eligibility reporting, `violates_diversity`/`diversity_narrow`/`same_subnet`
(chain #3 of ADR 0035's three subnet-comparison chains — deliberately
override-immune), signing helpers. Primarily DISCOVERY with a thin
CIRCUIT-LAYER-facing wrapper — noted for completeness, not flagged (ADR
0035 and its tests touch this file's diversity code directly).

### src/guard.rs (2,927 lines) — ADR 0035
Five sub-concepts: legacy single-guard pinning (`GuardRecord`, 14-63); the
diversity-checked `GuardSet` this session's work concerns (65-435,
`load_set` now re-validates diversity on every load per this session's PR);
rotation-trigger evaluation (536-1118); a **separate, single-record**
"Vanguard" — `VanguardRecord`, one pinned second hop, 1-3 day TTL
(1119-1248) — **not** the same concept as `hs_vanguard.rs`'s
`HsVanguardManager` (L2/L3 multi-node vanguard *sets* for hidden services);
confirmed by reading both: different data shapes, different call sites,
different purposes. Flagged only as a naming-collision-risk note (two files
both use the word "vanguard" for different things), not a duplicate. And a
legacy `load_or_pick`/`is_reachable` path (2827-2927) predating `GuardSet`.
All CIRCUIT LAYER. Per HARD PROTECTIONS, the entire file is treated as
protected — no findings or split proposals for any part of it.

### src/sphinx.rs (909 lines) — classical family / ADR 0036
Sphinx packet format, including `derive_relay_reply_key`/`compute_reply_mac`
(ADR 0036, Proposed/unimplemented — `hs_relay.rs:309,320` and
`daemon.rs:337` both call these). No findings, no proposals.

### src/crypto.rs (1,198 lines) — classical family
ML-KEM-768, confirmation-MAC, hybrid key derivation, ML-DSA-65, Ed25519,
dual-signature, classical X25519 session. Exactly CLAUDE.md's "classical
family... blocked on the require_v3 default decision, not in scope here."
No findings, no proposals.

### src/hs_relay.rs (1,260 lines), src/hs_circuit.rs (666 lines),
### src/rendezvous_circuit.rs (502 lines) — hidden-service code
Relay-side HS message handling (calls the ADR-0036-covered sphinx functions
at 309/320), Sphinx-circuit construction for HS, and rendezvous circuit
build/pool. No findings, no proposals — frozen per architecture §13.

---

## src/daemon.rs (6,771 lines) — detailed responsibility map

**The task's guessed responsibility list — TUN capture, DoH proxy, SOCKS5,
kill switch, circuit pool, V2 send path, V3 send path, health monitoring,
NAT traversal — confirmed against the actual code: all nine are present, but
this is not an exhaustive or accurate list of the file's responsibilities.**
At least 9 more distinct responsibilities exist, and "circuit pool" itself
turns out to be two very different things (a pool data structure, and a
~1,256-line circuit-*construction* subsystem) bundled under one label.

| # | Responsibility | Evidence (file:line) | Layer |
|---|---|---|---|
| 1 | Circuit pool (hot-swap core + multi-circuit) | `CircuitCore` 73-101, `MultiCircuit` 110-138 | CIRCUIT LAYER |
| 2 | TCP flow → circuit affinity map | `TcpFlowKey`/`tcp_flow_key` 185-234, `TcpFlowAffinity` 236-304 | CLIENT DAEMON (named in §1) |
| 3 | Anti-traffic-correlation / padding | `pad_payload` 313-315, `store_relay_reply_key` 328-350 | CELL LAYER — `store_relay_reply_key` calls the ADR-0036-**protected** `sphinx::derive_relay_reply_key` (337); not touched here |
| 4 | IPC peer auth (SO_PEERCRED) | `peer_uid` 361-412 | CLIENT DAEMON |
| 5 | Daemon process/state lifecycle | `DaemonState` 437-535, `kill_stale_daemon` 541-588 | CLIENT DAEMON |
| 6 | **Congestion control — absent from the guessed list** | `RttEstimator` 595-614, `CongestionController` 615-662 | CLIENT DAEMON |
| 7 | Circuit health monitoring | `spawn_health_monitor` 703-1117 (~415 lines) | CLIENT DAEMON (confirmed) |
| 8 | IPC server (listener + per-connection) | `run_daemon` 1118-1302, `handle_client` 1307-1377 | CLIENT DAEMON |
| 9 | **Command dispatch — mixes 4 concerns** | `handle_command` 1382-1999 (618 lines): `Connect`/`Disconnect`/`SetLevel`/`Status` (CLIENT DAEMON) + `DnsPublish`/`DnsRemove`/`DnsLookup` (DISCOVERY, belongs with `zero_dns.rs`) + `ServiceStart`/`ServiceStop`/`ServiceList` (HS lifecycle, belongs with `hidden_service.rs`/`hs_listener.rs`) + `DirectoryPublish` (DISCOVERY) | mixed |
| 10 | VPN lifecycle orchestration — **the monolith** | `start_vpn` 2004-4215 (**2,211 lines, one function**), see breakdown below | CLIENT DAEMON + DISCOVERY + CIRCUIT LAYER + CELL LAYER |
| 11 | Session-key rotation/rekey | `rekey_circuit_sessions` 4228-4344, `spawn_session_key_rotation` 4345-4397 | CIRCUIT LAYER (named in §1) |
| 12 | Classical-handshake verification helpers | `validate_server_key` 4398-4422, `verify_pq_confirm` 4423-4447, `verify_classical_confirm` 4448-4470, `verify_pq_auth_confirm` 6041-6074, `verify_cert_for_hop` 6075-6139 | CIRCUIT LAYER — logically belongs with `handshake_runtime.rs`/`handshake_codec.rs` (this is the classical/hybrid variant those files don't cover) |
| 13 | Circuit construction (3 handshake variants) | `build_one_circuit` 4471-4930 (460 lines, classical/hybrid), `build_one_circuit_v3` 4936-5210 (275 lines, correctly delegates to `handshake_engine`/`handshake_runtime`/`handshake_codec` — verified, not a duplicate), `build_one_circuit_tls` 5211-5732 (521 lines, TLS-guard variant) — **1,256 lines, the largest single chunk** | CIRCUIT LAYER |
| 14 | VPN teardown | `disconnect_vpn` 5733-5888 | CLIENT DAEMON |
| 15 | Status file writer | `write_status` 5893-5902 | CLIENT DAEMON |
| 16 | **Embedded CLI client — not daemon logic** | `send_command` 5907-5945, `print_status` 5946-6019 | the *client* half of the IPC protocol (what `zero status`/`zero connect` actually call), living in the same file as the *server* half (#8) |
| 17 | Misc helper grab-bag | `fmt_bytes` 6020-6033, `pq_auth_derive_circuit_key` 6034-6040, `generate_hs_nonce` 6140-6147, `node_id_from_hex_pk` 6148-6157, `unix_now` 6158-6165, `get_dir_pubkey` 6166-6181 | mixed |
| 18 | Tests | 6182-6771 | — |

**`start_vpn` (2004-4215) breakdown** — by direct line citation, within this
one `async fn`: TUN creation + full-tunnel routes + kill switch (2015,
2624-2650), DHT client bootstrap (2051-2062, DISCOVERY), directory/consensus
bootstrap (2066-2144, DISCOVERY), initial circuit construction dispatching
across all three `build_one_circuit*` variants (2415-2441), DNS-redirect-to-
local-DoH-proxy (2545-2561), split-route watchdog task (2721-2737), SOCKS5
proxy spawn (2923-2924, 3385-3386 — the SOCKS5 protocol logic itself lives
in `socks5.rs`; this only spawns it), DoH proxy + Windows port-53 relay
(3345-3349, 3355-3359), the TUN→circuit packet pump with three separate send-
path branches in the same capture loop — V2 (3027+), V3 (3103+), and Sphinx-
fallback (3193+) — and NAT keepalive (4146+). No single architecture layer
describes this function.

---

# PHASE 1 — Duplication and dead-code findings

## Duplication findings

### Finding D1 — handshake-response-parsing logic duplicated 5× (all within daemon.rs)

The closest analogue in the codebase to the `same_subnet` pattern this audit
was specifically asked to search for: the same non-trivial logic (parse a
handshake response → decapsulate the PQ ciphertext if present → derive
hybrid-or-classical session keys → verify the confirmation MAC)
reimplemented independently five times, all in `daemon.rs`:

1. `rekey_circuit_sessions`, daemon.rs:4280-4327
2. `build_one_circuit`'s guard-hop case, daemon.rs:~4742
3. `build_one_circuit`'s remaining-hops loop, daemon.rs:4808-4871
4. `build_one_circuit_tls`'s guard-hop case, daemon.rs:5345-5443
5. `build_one_circuit_tls`'s remaining-hops loop, daemon.rs:5642-5701

Confirmed via:
```
$ grep -n "ct_end = 1 + 32\|pq_decapsulate(&pq_kp.dk, pq_ct)\|full = 1 + 32 + 32" src/daemon.rs
4281:            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
4294:            let pq_ss = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
4314:            let full = 1 + 32 + 32;
4742:            let ss_pq = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
4810:            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE; // 1121
4830:                crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or("PQ decapsulation failed")?;
4850:            let full = 1 + 32 + 32; // 65
5345:            let ss_pq = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
5406:            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
5423:                crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or("PQ decapsulation failed")?;
5443:            let full = 1 + 32 + 32;
5583:            let ss_pq = crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct)
5644:            let ct_end = 1 + 32 + crate::crypto::MLKEM768_CT_SIZE;
5664:                crate::crypto::pq_decapsulate(&pq_kp.dk, pq_ct).ok_or("PQ decapsulation failed")?;
5684:            let full = 1 + 32 + 32;
```

Direct side-by-side read of sites #3 and #5 (daemon.rs:4795-4871 vs.
daemon.rs:5630-5701) confirms they are line-for-line identical except for
the `"[HANDSHAKE]"` vs. `"[HANDSHAKE-TLS]"` log tag and one tuple field the
TLS variant doesn't need. Roughly 50-70 duplicated lines at each of the 5
sites — on the order of 300 duplicated lines total. No hard protection
applies (calls `crate::crypto`, not `sphinx.rs` or ADR-0035 code).

### Finding D2 — Inner MTU (1220B) has two independent named-constant sources of truth

CLAUDE.md's frozen wire-constants table lists Inner MTU = 1220B as one
value. Two files independently define a constant for it:

- `src/mtu.rs:14` — `pub const INNER_MTU_BYTES: usize = 1220;`
- `src/onion_bwd.rs:56` — `pub const MAX_BWD_IP_LEN: usize = 1220;`

```
$ grep -rn "INNER_MTU_BYTES" src --include="*.rs"
src/mtu.rs:14:pub const INNER_MTU_BYTES: usize = 1220;
src/mtu.rs:676:        let icmp_res = generate_icmp_packet_too_big(&orig_pkt, INNER_MTU_BYTES as u16);
$ grep -rn "MAX_BWD_IP_LEN" src --include="*.rs"
src/onion_bwd.rs: (14 production + test uses)
src/node_loop.rs:2439
src/forwarder.rs:1144,1150,1314,1325
```

`INNER_MTU_BYTES` has exactly one use anywhere in the tree — its own test —
despite `mtu.rs`'s own module doc claiming `MtuManager` "Enforces inner MTU
(1220 bytes)"; the real backward-path enforcement that runs in production
(`node_loop.rs`, `forwarder.rs`) goes entirely through `onion_bwd::MAX_BWD_IP_LEN`.
Not a live bug (both equal 1220), but exactly the hazard CLAUDE.md's
wire-constants rule exists to prevent — a future revision to one constant
with no compiler-enforced link to the other.

### Finding D3 — Internet/TCP checksum algorithm implemented independently 5 times — STATUS: 4 of 5 consolidated, 1 permanently excluded

**Updated after implementation.** This finding's original title undercounted
the pattern as "3 times, with a fourth/fifth not yet fully cross-verified."
A follow-up implementation task re-confirmed the actual count as **5**
independent implementations, diffed all five bodies directly (not just by
name), and consolidated 4 of them. The fifth (`mtu.rs`) is **not** a
leftover cleanup item — it is permanently excluded by a hard crate-boundary
constraint, recorded here explicitly so a future pass does not re-flag it
as unfinished work.

The five sites, all confirmed byte-for-byte identical RFC 1071 logic (odd
trailing-byte handling, carry-fold loop, one's-complement finish — the only
differences were cosmetic: `x as u32` vs. `u32::from(x)`, `0xffff` vs.
`0xFFFF`, `!= 0` vs. `> 0`, all equivalent for `u32`):

- `src/ip_pkt.rs:253-267` — canonical `internet_checksum`, whose own doc
  comment (283-288) states it exists specifically because `forwarder.rs` and
  `socks5.rs` were previously "each hand-rolling its own checksum/header
  logic," per `docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md`
  — i.e. this exact duplication pattern was already identified and
  remediated once, for two other files. **Status: unchanged (canonical),
  now `pub(crate)` so the other bin-only modules below can call it.**
- `src/forwarder.rs:504-518` (`internet_checksum`) — **CONSOLIDATED.** Own
  copy deleted; now `use crate::ip_pkt::internet_checksum;`.
- `src/socks5.rs:1205-1219` (`icmp_checksum`) — **CONSOLIDATED.** Own copy
  deleted; now `use crate::ip_pkt::internet_checksum as icmp_checksum;`
  (Unix-only, matching its sole call site's existing `#[cfg(not(target_os =
  "windows"))]` gate).
- `src/tun_stack.rs:487-513` (+ IPv6 variant at 616-626) — **CONSOLIDATED.**
  Own copy deleted; now `use crate::ip_pkt::internet_checksum;`.
- `src/mtu.rs:369-383` (`compute_internet_checksum`) — **NOT consolidated,
  permanently.** `mtu` is declared `pub mod mtu;` in `lib.rs` (compiled into
  the `zero_protocol` *library* crate), while `ip_pkt` is declared only
  `mod ip_pkt;` in `main.rs` (present only in the *binary* crate — absent
  from `lib.rs` entirely). `mtu.rs` referencing `crate::ip_pkt::*` would fail
  to compile whenever the library target is built (`cargo build --lib`,
  `cargo test --lib`, and any external consumer of the `zero_protocol`
  crate). This is a hard compilation constraint, not a judgment call to
  revisit later — confirmed by directly inspecting both `mod`
  declarations, not inferred. Separately, `mtu.rs`'s companion
  `compute_internet_checksum_accumulate` (369-399, used to fold a pseudo-header's
  running sum together with payload bytes for IPv6 checksums) takes an
  extra pre-existing-sum parameter that `ip_pkt::internet_checksum`'s
  simpler `fn(data: &[u8]) -> u16` signature has no equivalent for, so it
  was never a 1:1 duplicate of the canonical function regardless of the
  crate-boundary issue. **If this dual-crate-compilation constraint on
  `mtu.rs` is ever lifted (e.g. `ip_pkt.rs` is promoted to `pub mod` in
  `lib.rs`, or `mtu.rs`'s checksum helpers are split out of the
  dual-compiled module), this becomes revisitable — until then, treat it as
  closed, not as remaining cleanup.**

This was the strongest cross-file duplication finding in the audit — the
prior remediation report `ip_pkt.rs` itself cites shows this class of
duplication was already fixed once (for `forwarder.rs`/`socks5.rs`'s TCP
segment *construction*), but the underlying checksum primitive had not been
consolidated to the same degree. `tun_stack.rs`'s equivalent TCP/IP
segment-building code (the surrounding `fix_checksums`/`tcp_checksum`/etc.
that *call* the checksum primitive) was not part of this consolidation and
remains a separate, lower-priority duplication note (see its own file entry
above) — only the checksum primitive itself was in scope for this fix.

### Finding D4 — `build_onion` duplicated between vpn.rs and client.rs

- `src/vpn.rs:324-337`
- `src/client.rs:436-450`

Confirmed by direct comparison of both bodies: line-for-line equivalent
onion-wrapping logic (serialize `RelayPayload::Data`, encrypt with the last
session's `circuit_key`, loop hops in reverse wrapping each in
`RelayPayload::Hop`) — the only differences are `client.rs`'s extra
`assert_eq!(n, sessions.len())` and parameter naming (`message` vs.
`ip_pkt`). `vpn.rs` additionally defines `build_onion_ratcheted`
(304-322), a third variant of the same wrapping logic parameterized on raw
ratchet keys instead of `SessionKeys`.

### Finding D5 — "seen-set + FIFO eviction" pattern reimplemented across files (noted, not actionable)

`replay.rs` already contains two intentional, source-disclosed instances of
this pattern (`ReplayWindow`, `BoundedSequenceReplaySet` — the latter's doc
comment explicitly calls itself "a second field width for the identical
pattern"). `hidden_service.rs` (a HARD-PROTECTED file) independently
reimplements the same algorithm a third time for `[u8;32]` nonces, with the
same capacity constant. No action proposed — recorded for awareness only,
since touching hidden-service code is out of scope for this audit.

### Finding D6 — atomic tmp-file+rename write pattern reimplemented per subsystem (noted)

`zdil/memory.rs:367-388` (no fsync), `payments_bprime/persistence.rs:824-869`
(fsync + directory fsync — the more defensive version), and
`node_ops.rs`'s binary-replacement logic each independently implement
"write to temp file, then rename" rather than sharing one helper. Flagged
for cross-reference; no consolidation proposed here.

### Other in-file duplications noted without cross-file evidence (lower priority)
- `tls_transport.rs`: `TlsTransport::connect` vs. `connect_tls_guard` (same
  TOFU-vs-pinned branch, independently implemented); two wire-framing
  schemes (2-byte vs. 4-byte length prefix) for the same purpose.
- `key_protect.rs`'s `dpapi_inner::protect`/`unprotect` vs. `ipc.rs`'s `mod dpapi`
  — near-identical low-level DPAPI FFI wrapper, two different payloads.
- `node_ops.rs`: `collect_backup_bytes` vs. `backup_to` — same manifest/JSON
  logic, one returns bytes, one writes a file.
- `operational_monitor.rs` (R18) vs. `alpha_validation.rs` (R17) — four
  pairs of parallel per-subsystem assessment functions.
- `hs_listener.rs` (HARD PROTECTED, noted only) — direct-TCP vs.
  circuit-based HS connection handling, with a literally-matching
  session-key-derivation block at two locations.
- At least three independent copies of a brace-counting
  "extract this function's body, grep it for forbidden calls" test helper:
  `bprime_bridge/tests.rs:1044-1061`, `dht.rs:961-978`,
  `node_loop.rs:3569-3618`.
- `transport.rs`: legacy `obfs4_wrap`/`obfs4_unwrap` vs. current
  `ObfsTransport::wrap_cell`/`unwrap_frame`, same file.
- `forwarder.rs`: classical `build_udp_reply`/`build_tcp_reply` (hand-rolled)
  vs. V3's `build_v3_tcp_reply_ip` (correctly delegates to the shared
  `ip_pkt::build_tcp_segment`) — the classical path was not migrated to the
  same shared builder.

## Dead-code findings

**Method:** extracted every top-level `pub fn` (419) and `pub struct`/
`pub enum` (427) definition in `src/**/*.rs`, then for each ran
`rg -w '<name>' . -g '*.rs'` across the whole repository (src/, tests/,
examples/, tools/) and counted total matches. A count of 1 means the only
match is the definition itself — zero callers anywhere. This method covers
free functions and top-level types only, not trait/impl methods (harder to
prove dead via text search given possible trait-object dispatch) — the list
below is a lower bound.

**Zero-caller free functions (9):**

| Function | Location | Note |
|---|---|---|
| `dev_test_denomination` | `src/bprime_bridge.rs:899` | Doc comment states it exists so `daemon.rs`/`node_loop.rs` "do not need to know `Denomination`'s internal shape" — but `node_loop.rs` reaches `Denomination::DEV_TEST_ONLY` directly at lines 4217, 4265, 4592 instead (confirmed via `grep -n "DEV_TEST_ONLY" src/node_loop.rs`). |
| `verify_certificate` | `src/cert.rs:542` | Convenience wrapper around `ZeroCert::verify`; apparently every real call site calls `.verify()` directly. |
| `compute_mlkem_ek_fp` | `src/cert.rs:555` | Zero callers. |
| `print_prometheus_metrics` | `src/node_monitor.rs:344` | "one-shot CLI use" per its own doc comment; no CLI subcommand calls it. |
| `durable_expire_grace` | `src/payments_bprime/recovery.rs:569` | Zero callers. |
| `durable_allocate_interior_pool` | `src/payments_bprime/recovery.rs:586` | Zero callers. |
| `known_versions` | `src/payments_bprime/version.rs:189` | "Convenience set for validators" per its own doc; no validator calls it yet. |
| `derive_transport_key` | `src/transport.rs:812` | `#[cfg(test)] #[doc(hidden)]` — different category: never compiles into production regardless; unused even within tests. |
| `normalize_domain_for_dns` | `src/zero_dns.rs:591` | Zero callers, including within `zero_dns.rs` itself. |

**Zero-caller types (1):**

| Type | Location | Note |
|---|---|---|
| `RedemptionBatch` struct | `src/payments_bprime/redemption.rs:31` | Rich doc comment ("ties into `accounting::PayoutIdempotency`") — never constructed or referenced anywhere in the tree. |

All 10 are outside every HARD PROTECTION area (confirmed by file path).

---

# PHASE 2 — Organizational proposal (daemon.rs)

**Proposal only — no code changes made. This is a pure reorganization: same
functions, same logic, same tests, relocated only, with clean module
boundaries. Requires separate approval before implementation.**

Given the responsibility map above, a module split into `src/daemon/` would
separate daemon.rs's current single file into:

| Proposed file | Contents (current line ranges) | Est. lines |
|---|---|---|
| `daemon/circuit_pool.rs` | `CircuitCore` 73-101, `MultiCircuit` 110-138, `TcpFlowKey`/`tcp_flow_key` 185-234, `TcpFlowAffinity` 236-304 | ~280 |
| `daemon/congestion.rs` | `RttEstimator`, `CongestionController` 595-662 | ~70 |
| `daemon/health.rs` | `spawn_health_monitor`, `is_verification_rejection_stopgap` 664-1117 | ~420 |
| `daemon/ipc_server.rs` | `DaemonState` 437-535, `kill_stale_daemon` 541-588, `peer_uid` 361-412, `run_daemon` 1118-1302, `handle_client` 1307-1377 | ~450 |
| `daemon/ipc_client.rs` | `send_command`, `print_status`, `fmt_bytes` 5907-6033 — the embedded CLI-client half (responsibility #16) | ~130 |
| `daemon/command.rs` | `handle_command` 1382-1999 | ~625 |
| `daemon/circuit_build.rs` | `build_one_circuit*` (all 3 variants) 4471-5732, `validate_server_key`/`verify_pq_confirm`/`verify_classical_confirm`/`verify_pq_auth_confirm`/`verify_cert_for_hop`, `rekey_circuit_sessions`, `spawn_session_key_rotation`, `pq_auth_derive_circuit_key` | ~1,900 |
| `daemon/vpn_lifecycle.rs` | `start_vpn` 2004-4215, `disconnect_vpn` 5733-5888, `write_status` 5893-5902 | ~2,500 |
| `daemon/helpers.rs` | `pad_payload`, `store_relay_reply_key`, `generate_hs_nonce`, `node_id_from_hex_pk`, `unix_now`, `get_dir_pubkey` | ~100 |
| `daemon/mod.rs` | re-exports, `#[cfg(test)]` wiring | small |

**Caution flagged, not a blocker:** `daemon/helpers.rs` would carry
`store_relay_reply_key`, which calls the ADR-0036-**protected**
`sphinx::derive_relay_reply_key`. Moving this function verbatim (identical
body, identical call) is consistent with the hard protection (nothing about
`sphinx.rs` or ADR 0036 changes), but it is called out explicitly here so
that any implementation of this split treats that one function with extra
care — move-only, zero logic change, and re-verify the call site is
byte-identical after the move.

**What this split does not resolve on its own:** `daemon/command.rs`
(~625 lines) and `daemon/vpn_lifecycle.rs` (~2,500 lines) remain internally
mixed — `handle_command`'s DNS/HS-lifecycle/directory-publish arms still sit
next to VPN-control arms, and `start_vpn`'s TUN/DHT-bootstrap/circuit-build/
SOCKS5-DoH-spawn/packet-pump/NAT-keepalive responsibilities still sit in one
function. A deeper split (e.g. extracting `start_vpn`'s TUN setup, its
SOCKS5/DoH spawn block, and its packet-pump loop into their own files, or
having `handle_command`'s DNS/HS arms delegate to dispatch functions living
in `zero_dns.rs`/`hidden_service.rs` instead) is a reasonable follow-up but
is not designed here — this proposal targets the clean, low-risk cut points
Phase 0 found with high confidence, not maximal decomposition.

**Total estimated line count after the split:** ~6,470 non-test lines across
9 files plus a `mod.rs`, versus ~6,182 non-test lines today (6,771 minus the
589-line test module) — the small increase is module-boilerplate overhead
(imports, `pub use`, doc-comment headers per file), not a reduction target.
**This line-count estimate is reported as a byproduct of the proposed
organization, not as the goal of the proposal** — see the explicit statement
below.

**Second candidate flagged, not designed:** `node_loop.rs` (4,615 lines) was
independently found to be "the single most layer-mixed file in the audit
set" (Batch 1 above) — its `run_node_typed_with_monitor`/`'packet: loop`
mixes DISCOVERY startup, TRANSPORT ADAPTATION demux, CIRCUIT LAYER handshake
(4 generations, classical + V3), CELL LAYER forwarding, and ACCOUNTING
dispatch in one ~2,737-line function. This is a strong second candidate for
the same kind of split exercise performed for `daemon.rs` above, but
designing it was out of the scope this task set ("daemon.rs is the likely
candidate, but confirm rather than assume" — the task named one file to
design a split for). Recommend a follow-up task scoped the same way this one
was for `daemon.rs`.

---

# Explicit statement on codebase size

**Total codebase size was not used as a target or metric anywhere in this
audit.** Every dead-code finding above is justified by a zero-caller count
from an actual search command shown in this report, not by file or function
size. Every duplication finding is justified by a direct comparison of two
or more code sites' logic (cited by file:line), not by a general sense that
"there's a lot of code." The one Phase 2 proposal (daemon.rs) is framed
explicitly as a reorganization for clarity of responsibility boundaries; its
estimated post-split line count is reported for completeness, not as a
success criterion, and the proposal does not reduce the total amount of code
— it relocates it.
