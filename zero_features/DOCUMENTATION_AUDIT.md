# Documentation Audit

This document records how `zero_features/` was produced and verified, so a future reader can judge how much to trust it and know where to look if something seems wrong.

## Methodology

Nine parallel research passes were run against the current repository state, each covering a coherent subsystem cluster and required to cite `file.rs:line` (or an ADR filename) for every factual claim, rather than write prose from memory. The passes covered: (1) core architecture/CLI/module layout, (2) cryptography and the V3 handshake, (3) wire format/circuits/onion routing/mixnet, (4) directory/consensus/PG-5 authority, (5) privacy levels/traffic shaping/path selection/transport, (6) SOCKS5/TUN/DNS application ingress, (7) hidden services and anonymous credentials, (8) B′ payments and accounting, (9) ZDIL telemetry. Every markdown document in this directory was then written directly from those findings, cross-referenced against the frozen constants and invariants stated in the repository's own `CLAUDE.md`.

## Feature Inventory (summary — see `README.md` for the categorized index)

30 numbered feature documents plus 9 cross-cutting documents (`README.md`, `TRAFFIC_LIFECYCLE.md`, `PRIVACY_ARCHITECTURE.md`, `NODE_ROLES.md`, `SECURITY_MODEL.md`, `PAYMENTS.md`, `BPRIME_PAYMENTS.md`, `AUTHORITY_AND_CONSENSUS.md`, this document).

## Source Files Checked

Across all nine research passes, source files read directly included (non-exhaustive, see each numbered document's "Source Code" section for the precise list per feature): `main.rs`, `lib.rs`, `Cargo.toml`, `node_install.rs`, `crypto.rs`, `kdf.rs`, `pq_kdf.rs`, `key_protect.rs`, `identity.rs`, `handshake_engine.rs`, `handshake_runtime.rs`, `handshake_codec.rs`, `transcript.rs`, `cert.rs`, `wire_cell.rs`, `packet.rs`, `circuit.rs`, `sphinx.rs`, `onion_fwd.rs`, `onion_bwd.rs`, `mix_local.rs`, `replay.rs`, `bwd_reassembly.rs`, `reply.rs`, `dirauth/*` (all 12 files), `directory.rs`, `descriptor.rs`, `consensus_fetch.rs`, `consensus_index.rs`, `consensus_params.rs`, `relay_publish.rs`, `privacy.rs`, `traffic_shaping.rs`, `morphing.rs`, `tls_transport.rs`, `quic_transport.rs`, `transport.rs`, `transport_selector.rs`, `stun.rs`, `nat.rs`, `mtu.rs`, `bridge.rs`, `path_selection.rs`, `guard.rs`, `reputation.rs`, `socks5.rs`, `tun.rs`, `tun_stack.rs`, `tun_windows.rs`, `forwarder.rs`, `ip_pkt.rs`, `dns.rs`, `zero_dns.rs`, `url_validation.rs`, `ipc.rs`, `hidden_service.rs`, `hs_circuit.rs`, `hs_client.rs`, `hs_listener.rs`, `hs_relay.rs`, `hs_v3.rs`, `hs_vanguard.rs`, `intro_circuit.rs`, `intro_point.rs`, `rendezvous.rs`, `rendezvous_circuit.rs`, `payments_bprime/*` (all 17 files), `bprime_bridge.rs` (+`tests.rs`), `accounting.rs`, `zdil/*` (all 9 files), `admission.rs`, `bootstrap.rs`, `bootstrap_registry.rs`, `release_manager.rs`, `release_signing.rs`, `node_ops.rs`, `node_ads.rs`, `node_monitor.rs`, `metrics.rs`, `obs.rs`, `operational_monitor.rs`, `node_loop.rs`, `daemon.rs`.

## ADRs Checked

0001 through 0028 (all 28 ADRs present in `document/decisions/`), plus `docs/migration/PAYMENTS_FINAL_ADR.md` and `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` (note: these two live under `docs/migration/`, not `document/migration/` — see Discrepancies below), plus `document/migration/INVENTORY.md`, `V3_COMPLETE_MIGRATION_AUDIT.md`, `SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md`, `ZDIL_PHASE1_IMPLEMENTATION_PLAN.md`, and `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`.

## Tests Checked

Every numbered document names specific test functions with their file locations, verified to exist via direct source reading during the research passes (not assumed from naming conventions). Notable coverage findings: 169 payments_bprime/bprime_bridge/wire_cell tests pass together; 17 additional live-wire B′ tests (real UDP sockets, real production dispatch functions) added in this repository's recent history run stably across 6 consecutive full executions.

## Discrepancies Found

| # | Discrepancy | Resolution |
|---|---|---|
| 1 | `document/migration/` (task-instruction path) vs. `docs/migration/` (actual path for `PAYMENTS_FINAL_ADR.md`, `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`, `CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md`) | Documented as `docs/migration/` throughout this doc set, matching the real repository layout |
| 2 | `document/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` recommends deleting `accounting.rs` and keeping `economics.rs`/`proof_of_relay.rs`; ADR 0017's 2026-08-27 status update says the opposite (retire `economics.rs`/`proof_of_relay.rs`, keep `accounting.rs` as active production) | ADR 0017's more recent status update is treated as authoritative throughout this documentation set (`PAYMENTS.md`, `25-local-accounting-and-reputation.md`); the catalog is flagged as stale on this specific point, not silently ignored |
| 3 | `privacy.rs`'s module summary table describes `L1Direct` as "Client → Exit" while the `L1Direct` variant's own doc comment says "2 hops: Guard → Exit" | Documented as-is in `15-privacy-levels-and-traffic-shaping.md`, with the concrete evidence (`hop_roles()`, `required_hops()`) cited as the authoritative behavior: L1 is 2 hops, never 1 |
| 4 | ADR 0016 states the `HsAddressV3` checksum uses "BLAKE2b-16"; the shipped `hs_v3.rs` code uses SHA-256 | Documented in `21-hidden-services.md` as a discrepancy in an unused/unwired module, not corrected in either direction (no source change made) |
| 5 | ADR 0025's stated canary rollback thresholds (Δsuccess ≥ −1.5%, drop ≤2.0%, latency ≤1.25×) don't match the actual `canary.rs` constants (3.0%, 2.5%, 1.35×) | Documented in `26-zdil-knowledge-and-telemetry.md` as an ADR-vs-code mismatch in a currently-unwired module |
| 6 | **Superseded, see "Correction Log" below (2026-09-02 entry).** ADR 0028 describes relay-mediated EXTEND/EXTENDED as the design, and explicitly states (§2, §16, §18) that dispatch is not implemented *as of the ADR's own commit* — the original documentation pass read this as describing current `HEAD` and missed that a same-day follow-up commit (`cd3ffaf`) implemented it | The original resolution (treating dispatch as absent, giving it prominent repeated treatment across the doc set) was itself the error being corrected. See the Correction Log entry for the real current status and the real, different gap found in its place |

## Intentionally Unresolved Discrepancies

Discrepancies #2, #4, and #5 above are left as-documented-but-unresolved by design — per the task's explicit instruction not to make architectural changes or "silently rewrite architectural history." Where an ADR and the shipped code disagree in a currently-dormant module (ZDIL, `hs_v3.rs`), correcting one to match the other is a code or ADR decision for the project maintainers, not something this documentation pass should decide unilaterally.

## Features Confirmed DEV/TEST Only

- The entire PG-5 authority harness (Admin DA, Trust Anchor, dev-consensus-service, descriptor-submission CLI) — `dev-fixtures` Cargo feature required.
- B′ payments (all P1-P10 components) — `payments_bprime` Cargo feature required, and disabled by default even when compiled in.
- `TrustedAuthoritySet::dev_fixture()` — `#[cfg(any(test, feature = "dev-fixtures"))]`.

## Features Confirmed Governance-Gated (not decided by any code)

- Production PG-5 authority headcount, key custody, rate-limit policy.
- B′ production numeric parameters and role-share economics (all ten P1-P10 components remain `OPEN` in the decision matrix).
- `CAP_BPRIME` capability-bit negotiation mandate (authorized by ADR 0027 but not required for v1).

## Features Confirmed Production-Ready

Core architecture/CLI, node installation/identity, post-quantum cryptography, V3 handshake, wire protocol, onion routing, mixing, replay protection, return-traffic path, relay descriptors/directory client, guard selection/path diversity, privacy levels/traffic shaping, transport adaptation/bridges, NAT/STUN/MTU handling, TUN/SOCKS5 application ingress, DNS/`.zero` domains, hidden services, vanguards, local accounting/reputation, persistence/backup/recovery, release signing/upgrades, admission control, operational monitoring/metrics.

## Features Confirmed Disabled by Default

`payments_bprime` and `dev-fixtures` are both absent from `Cargo.toml`'s `default = []` — neither compiles in without an explicit `--features` flag. `BPrimeConfig::enabled` defaults `false` even when `payments_bprime` is compiled in. `AdmissionConfig.enabled` defaults `false`.

## Features Confirmed NOT Live Despite Being Implemented

**ZDIL** — real, ADR-approved, cryptographically sound code with passing unit tests for its data/privacy layers, but grep-confirmed to have zero external call sites outside its own module tree, and its one designed integration point (consuming the consensus document's `merkle_knowledge_root`) can never succeed because no DirAuth code path ever populates that field. This is documented at length in `26-zdil-knowledge-and-telemetry.md` because describing ZDIL as "active" would be a materially misleading claim about the current system.

## Production Settlement Verification

`PRODUCTION_SETTLEMENT_ENABLED: bool = false` was directly read at `src/payments_bprime/config.rs:22`, confirmed to be a compile-time `const` (not a runtime-mutable value), and cross-checked against a repository-wide grep for any external payment-provider integration (Stripe, bank, crypto wallet) — none found. This gate remains untouched by this documentation task, as required.

## No Obsolete Feature Described as Active

The retired ADR 0015 anonymous-credential scheme is documented as fully deleted (code no longer present, confirmed via `git log --diff-filter=D`), not merely "retired" — a reader should not go looking for `credentials.rs`. `economics.rs`/`proof_of_relay.rs` are documented as retired-as-implementations with their files still physically present but not in the live payment path.

## No Active Feature Omitted

All modules declared in `src/lib.rs` and `src/main.rs` were accounted for in the research passes and mapped to a numbered document, a cross-cutting document, or an explicit note that a module is a low-level implementation detail folded into a higher-level feature's documentation (per the task's own guidance to use engineering judgment rather than documenting every Rust module as its own "feature").

## Correction Log

### 2026-09-02 — EXTEND/EXTENDED dispatch claim was wrong; a different, real gap found

**What was wrong**: this documentation set's first version (commit `8d8c113`) stated, in six places (`06-circuit-construction-and-extend.md`, `PRIVACY_ARCHITECTURE.md`, `SECURITY_MODEL.md`, `NODE_ROLES.md`, `README.md`, root `README.md`), that relay-mediated `EXTEND`/`EXTENDED` circuit-extension dispatch was not implemented, and that consequently every hop of a circuit saw the client's real IP address, not just the Guard.

**Why it was wrong**: the research pass supporting these claims read ADR 0028's own text, which explicitly and correctly describes itself (§2, §16, §18) as *not implementing* dispatch — "this ADR resolves the single open item [key format]... It does not implement it" — and states the day's remaining work is "listed for the next task." The research pass did not then check git history for a subsequent commit that performed that next task. One exists: commit `cd3ffaf`, landed the same day as the ADR, already present in `HEAD` before this documentation project began. It fully implements relay-mediated dispatch: `daemon.rs::build_one_circuit_v3` (`daemon.rs:4727-4995`) dials only the Guard directly and reaches every subsequent hop via `EXTEND`; `node_loop.rs`'s TRANSIT/TERMINAL EXTEND handler (`node_loop.rs:1935-2230`) has each relay resolve the next hop's address from its own verified consensus (via `ConsensusIndex::resolve_fingerprint`) and dial it itself, fail-closed on unknown/revoked fingerprints.

**How it was caught**: an explicit re-investigation task asked for the claim to be independently verified against current source (not the ADR text alone) and against a live re-run of existing tests, rather than trusted from the earlier documentation pass. Three independent checks confirmed the dispatch mechanism is real and working: (1) direct reading of `daemon.rs` and `node_loop.rs` showing genuine telescoping — the client's socket only ever sends handshake cells to the Guard's address, and each relay's own socket dials the next hop; (2) git archaeology (`git log <ADR-commit>..HEAD -- daemon.rs node_loop.rs`) showing `cd3ffaf` landed the implementation; (3) an actual re-run of `tests/adr0028_extend_fail_closed_tests.rs` — a real multi-process test (separate `zero` binary processes, real loopback IP aliases, real consensus documents) — passing 16/16 checks in 58.73 seconds.

**The real, different, currently-active gap found during this re-verification**: `daemon.rs::build_one_circuit_v3` (`daemon.rs:4765-4776`) calls `crate::nat::punch_circuit(&socket, &hop_addrs)` with `hop_addrs` built from every hop in `path.hops`, not just the Guard, whenever NAT/STUN punching is needed — which is whenever the circuit's privacy level is L3 (`needs_stun = level_u8 >= 3`). `punch_circuit` (`nat.rs:30-42`) sends raw `MSG_PUNCH` UDP packets from the client's own socket directly to every one of those addresses. The receiving relay's packet loop drops `MSG_PUNCH` without processing it (`node_loop.rs:1787-1789`), but the packet still physically reaches the relay's network stack, so at L3 the client's real IP is observable to every hop at the transport layer — an accidental leftover from before circuit telescoping existed, not something any ADR or design document acknowledges as an accepted tradeoff. This is a real, narrow, likely-easy-to-fix issue (scope `hop_addrs` to the Guard's address only), but it was intentionally **not fixed** in the investigating task, which was scoped to verification and documentation correction only — it is recommended as a dedicated, ADR-first follow-up task.

**What changed as a result**: all six files listed above were corrected to state that EXTEND/EXTENDED dispatch is implemented and tested, and to describe the L3 NAT-punch issue as the real, narrower, currently-active gap in its place. Discrepancy #6 in the table above (which described the original, now-superseded understanding) is superseded by this entry — it is left in place rather than deleted, per this document's own audit-trail purpose, since it accurately records what the first documentation pass believed and why.

### 2026-09-02 — L3 NAT-punch IP-exposure gap: root-caused, fixed, and re-validated

Following the EXTEND/EXTENDED correction above, a dedicated remediation task investigated and fixed the real gap that correction identified: at privacy level L3, `daemon.rs::build_one_circuit_v3`'s NAT hole-punch step sent UDP packets from the client's own socket directly to every hop in the circuit (Guard, Mix1, Mix2, Exit), not just the Guard it actually dials under ADR-0028 telescoping.

**Root cause**: `build_one_circuit_v3` copied its NAT-punch target-collection code from the legacy `build_one_circuit`/`build_one_circuit_tls` builders, where the client genuinely does dial every hop directly (a different, still-existing, out-of-scope code path used only when `require_v3` is off) — punching every hop is correct there. When ADR 0028's relay-mediated telescoping replaced direct-dial for the V3 path, the NAT-punch call site was not updated to match, since it is a functionally separate step (STUN/NAT-punch happens before, and independently of, the handshake loop that was rewritten).

**Fix**: a new pure helper, `daemon::nat_punch_targets_v3(path: &CircuitPath) -> Vec<SocketAddr>`, returns only the Guard's address regardless of circuit length; `build_one_circuit_v3`'s `needs_stun` branch now calls it instead of collecting every hop. No wire format, cryptographic primitive, ADR 0028 fingerprint format, or payment behavior changed. Diff is confined to `src/daemon.rs` (the fix plus a `#[cfg(test)]` test module) and one new integration test file.

**Process followed (CLAUDE.md rule 3, test vectors before implementation)**: the test module (`daemon::nat_punch_scope_tests`) was written and confirmed to fail to *compile* (the helper function did not yet exist) before the helper was implemented. Once implemented, all 4 tests passed: a pure test proving the target list is Guard-only for 2-4-hop paths; a defensive empty-path test; a real-UDP-socket test (real listener sockets standing in for Guard/Mix1/Mix2/Exit, real `nat::punch_circuit` calls) proving the Guard receives the punch traffic and Mix1/Mix2/Exit receive none; and a real-socket fail-closed test confirming an unreachable Guard still produces a hard error, not a silent fallback.

**Real multi-process validation**: a new test, `tests/l3_nat_punch_real_traffic_test.rs`, brings up a real 7-process topology (Admin DA, 2 Trust Anchors, real Guard/Mix1/Mix2/Exit `zero node` processes) and runs the client at **privacy level 3** (the level that actually triggers `needs_stun`/NAT-punch) with `ZERO_REQUIRE_V3=1`. Result: real 4-hop circuit build across all 3 multipath circuits, real VPN connect, and a real SOCKS5 round trip through the real Exit to a real local HTTP target with the response marker verified — PASS on every measure. This is also the first real, Exit-inclusive, 4-hop-at-L3 testnet evidence this project's task tracking had left open (previously tracked as a separate "final 4-node V3 testnet" item). The pre-existing 16-check `tests/adr0028_extend_fail_closed_tests.rs` suite and the pre-existing L2 `tests/pg5_v3_real_traffic_test.rs` (3/3 runs) were re-run after the fix and remained clean, as did the 17 B′ live-wire tests (`node_loop::bprime_wire_tests`, unrelated subsystem, confirmed unaffected) and `cargo clippy` (warning count unchanged, 324 before and after).

**What changed as a result**: `zero_features/06-circuit-construction-and-extend.md`, `17-nat-stun-and-mtu-handling.md`, `PRIVACY_ARCHITECTURE.md`, `SECURITY_MODEL.md`, `NODE_ROLES.md`, `zero_features/README.md`, and root `README.md` were all updated from "gap documented, not fixed" to "gap found and fixed," with the fix's file locations and test evidence cited. The 2026-09-02 Correction Log entry above (EXTEND/EXTENDED) is not altered — it is superseded only on the "not yet fixed" characterization of the NAT-punch gap it introduced, which this entry supersedes.

### 2026-09-02 — Final V3 closure audit: 12 hot-path client-metadata logging violations found and fixed; two real, narrow limitations documented

A repository-wide final closure audit (see `FINAL_V3_AUDIT_AND_CLOSURE.md`) searched every client-initiated network operation and every packet-handling hot path for violations of CLAUDE.md's forbidden-telemetry list (client IPs, destination addresses/ports, payload bytes, circuit IDs, session keys, per-packet timestamps, credential tokens, per-circuit byte counts). It found and fixed 12 real violations, all pre-existing (none introduced by prior sessions' own work, confirmed by checking each file's blame/history):

- `src/node_loop.rs` (7 sites, inside the per-datagram `'packet: loop` every relay runs): a `FWD reply` log printing a circuit ID and byte count; two TLS-morphing logs printing the peer's socket address; four `0x31` authenticated-handshake logs printing the peer's socket address on fallback/no-cert/wrong-node-id/expired-cert paths. Also removed two unconditional `[HANDSHAKE-PROBE]` debug-scaffolding `eprintln!`s that printed constant, non-identifying values on every PQ handshake — noise, not a privacy leak, but clearly leftover debug code.
- `src/dht.rs` (2 sites, inside `handle_packet`, the per-UDP-datagram DHT RPC dispatcher): PONG and STORE handlers both printed the sender's real socket address.
- `src/gossip.rs` (3 sites, inside `handle_gossip`, invoked per received `MSG_GOSSIP` packet): oversized-packet, malformed-packet, and new-peers-merged logs all printed the sender's real socket address (in addition to a byte count in the oversized-packet case).
- `src/vpn.rs` (1 site): the VPN session's circuit ID was printed to stdout once per connect.
- `src/socks5.rs` (1 site): the local SOCKS5 proxy's accept-loop logged the (always-loopback, but still technically a client) peer address on connection failure.

All fixes were minimal — the identifying field was removed from the log call; the informative part of the message (what happened) was kept where it didn't depend on the removed field. New invariant tests were added: `daemon::nat_punch_scope_tests` (already existed, unrelated), `node_loop::hot_path_no_client_metadata_logging_tests::packet_dispatch_loop_never_logs_peer_address_circuit_id_or_byte_counts` (parses the packet loop's actual log-macro calls and asserts none pass `from`/`cid`/`ip_pkt.len()` as a value argument), `dht::tests::handle_packet_never_logs` and `gossip::hot_path_no_client_metadata_logging_tests::handle_gossip_never_logs` (assert zero logging macros remain in those functions' bodies at all — same source-scanning technique as the pre-existing `bprime_bridge::tests::test_bprime_24_close_dispatch_never_logs`). All pre-existing real-multi-process suites (the 16-check ADR 0028 suite, the L2 and L3 real-traffic suites, the 17 B′ live-wire tests) were re-run against the fixed relay processes and passed unchanged.

Two further findings were real but **not** fixed in this pass, and are documented instead: (1) DHT bootstrap and gossip make direct, un-onion-routed UDP contact with many peers by protocol necessity (bootstrap precedes circuit construction) — a real, current, previously-undocumented tradeoff, now noted in `PRIVACY_ARCHITECTURE.md`; (2) hidden-service vanguard selection fails open (falls back to an ordinary Mix hop) rather than fail-closed when its candidate pool is too small — a real, narrow gap in an optional defense-in-depth feature, now noted in `SECURITY_MODEL.md` and `22-vanguards.md`. Neither is treated as a closure blocker: the first is an inherent bootstrap-sequencing property shared with comparable systems (Tor's own directory-fetch exposure), not a defect; the second is scoped to hidden-service vanguard protection specifically, not the core Guard-only client-IP-isolation property.

### 2026-09-02 — Closure: 15 failing unit tests, `hs_relay.rs` test gap, missing onion byte-difference proof, and pre-existing check/clippy failures all resolved

Follow-up to the final V3 closure audit above. That audit's own §15 listed three remaining testing/validation blockers (verdict: NOT READY on testing grounds only, no unresolved privacy/security defect); a prior session had also left `cargo check --all-targets` and `cargo clippy --lib -- -D warnings` failing. All five root-caused and fixed this session — see `FINAL_V3_AUDIT_AND_CLOSURE.md` §17 for the full per-item breakdown (root cause, fix, and file:line detail). Summary:

- The 15 failing tests broke down into 3 genuine production defects (an offline/revoked relay could be selected as a path hop; reputation blacklisting was silently defeated by a weight-floor bug; a second circuit's SYN on a reused 5-tuple could clobber a first circuit's still-live TCP flow-table entry; a self-deadlock in the V3 TCP exit bridge meant no request/response TCP protocol could ever complete a real round trip through it), 1 test-isolation defect (guard-set persistence leaking between unit tests via a shared `$HOME` path), 1 test-fixture defect (a backward-packet test helper built its packets with source/destination reversed), and 2 stale-assumption tests (L1's path shape was hardened from 1 hop to 2 hops at some point after the test was written; a port allocator's deliberate round-robin non-reuse was mistaken for a bug). All fixed at the root — production bugs fixed in production code, stale/broken tests corrected to test the real current behavior, none skipped or weakened.
- `src/hs_relay.rs` (the live per-cell hidden-service relay dispatcher) went from zero unit tests to 17, covering both of its functions with real UDP sockets and real onion encryption.
- CLAUDE.md's own stated proof requirement ("capture two consecutive links of one circuit, payload bytes MUST differ in >99% of positions") now has a literal automated test, using the real production forward-onion functions end to end, not a parallel reimplementation.
- `cargo check --all-targets --features dev-fixtures` and `cargo clippy --lib -- -D warnings` (CI's exact gate) are both now clean.

No wire format, cryptographic primitive, or dependency version changed; every production-code fix tightened an existing security/fail-closed property. Full regression (`cargo test --lib --all-features`: 933/933; `cargo test --bin zero --features dev-fixtures`: 977/977, up from 944 passed/15 failed) re-run 3 times with identical results.

## Limitations of This Audit Itself

This audit was performed by AI research agents reading source files and reporting findings with citations, followed by a synthesis pass writing the documentation from those findings. It was not independently re-verified line-by-line by a second human or automated pass beyond the internal consistency checks described above (cross-referencing `CLAUDE.md`'s frozen constants, cross-referencing ADR status against actual module gating). A reader relying on this documentation for a security-critical decision should still verify load-bearing claims against the cited source directly — every document in this set is written to make that verification easy (specific `file.rs:line` citations throughout), precisely because a documentation pass, however careful, is not a substitute for reading the code.
