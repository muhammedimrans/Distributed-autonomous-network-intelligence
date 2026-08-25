# Multi-Node V3 Testnet — Environment Unblock Report

**Base:** `9f03577`, plus the uncommitted DHT V3 capability advertisement fix (`src/node_ads.rs`, `src/node_loop.rs`, `tests/c3_5_6_7_v3_eligibility_tests.rs`) from `DHT_V3_CAPABILITY_ADVERTISEMENT_AND_TESTNET_COMPLETION_REPORT.md`.
**Objective:** unblock the real multi-process testnet using only existing, operator-facing environment/configuration mechanisms — no source code changes, no weakened validators. **No source file was modified in this task.**

---

## 1. Diversity failure — root cause

`DiversityValidator::same_subnet` (`src/path_selection.rs:209-221`) compares the first two octets of each candidate hop's `RemoteNode.address` (IPv4 `/16`, or the first two `u16` segments for IPv6 `/32`) against every already-chosen hop. It's invoked from `check_diversity`, called for every guard/middle/exit candidate during `PathSelector::select_path` (all three privacy-level branches, including L1's 2-hop guard+exit pair).

This sandbox has exactly one real, host-assigned IPv4 address (`192.0.2.2`) at session start — confirmed by attempting to bind `192.0.2.3-5`, `198.51.100.2`, `203.0.113.2`, and IPv6 `::1`, all of which failed with "Cannot assign requested address" / "Address family not supported" *before* any environment change. Every relay process was therefore forced onto the same address, and every two-hop-or-longer path collided on Rule 3, at every privacy level, regardless of the DHT capability fix.

Two other diversity rules (AS/hosting-provider isolation, guard-exit country isolation) were traced and confirmed **inert** for DHT-discovered nodes: `NodeAd::to_remote_node()` (`src/node_ads.rs:365`) always sets `network_attribution: None`, and `select_path_require_v3` always passes `client_asn: None` to the selector (`src/directory.rs`). Only the address-based `/16` rule was ever actually blocking this topology.

**This is real production security policy**, not a testnet artifact — it's the mechanism that stops a single operator/AS from controlling multiple hops of the same circuit (ADR 0010). It was left completely unmodified.

**No existing dev/test override exists.** Searched for any `#[cfg(feature = "dev-fixtures")]` or similar gate touching `DiversityValidator` — none found. Option B (an existing bypass config) does not exist in this codebase.

## 2. Safe environment solution — real, distinct virtual interfaces (Option A)

This container has `CAP_NET_ADMIN` in its own network namespace (confirmed via `/proc/self/status`), even though no `ip`/`ifconfig` binary is installed. Classic Linux IP-aliasing (`SIOCSIFADDR`/`SIOCSIFNETMASK`/`SIOCSIFFLAGS` via a raw ioctl, e.g. from Python's `fcntl`) was used to add three additional real, kernel-level addresses on `eth0`, alongside the existing `192.0.2.2`:

| Node | Address | `/16` prefix | Range |
|---|---|---|---|
| Guard | `192.0.2.2` (existing) | `192.0` | TEST-NET-1 (RFC 5737) |
| Mix1 | `198.51.100.2` | `198.51` | TEST-NET-2 (RFC 5737) |
| Mix2 | `203.0.113.2` | `203.0` | TEST-NET-3 (RFC 5737) |
| Exit | `198.18.0.2` | `198.18` | Benchmarking (RFC 2544) |

These four ranges were chosen deliberately: `src/zero_dns.rs::validate_announce_addr` (the same, unmodified production validator every relay's `announce_self` call already runs through) explicitly rejects unspecified, loopback, broadcast, multicast, link-local, and RFC1918-private addresses — but has no special case for RFC 5737 TEST-NET or RFC 2544 benchmarking ranges, so all four pass it exactly as `192.0.2.2` already did. Each address was verified independently bindable (`socket.bind`), and a real UDP packet was sent and received across two of the new addresses to confirm the kernel actually delivers between them on this host (it does, via local-route delivery — no external routing needed since both endpoints are locally owned addresses).

**This is a real environment fix, not a relabeling.** The same production `DiversityValidator` and `validate_announce_addr` code paths that would run against four genuinely different hosts in a real deployment now see four genuinely different `/16` prefixes here too — nothing in `path_selection.rs` or `zero_dns.rs` was touched or special-cased.

## 3. DHT timing failure — root cause

Traced end-to-end:

- **Publication** (`node_loop.rs`): each relay's first `NodeAd` announce fires exactly 5s after its own process start (`tokio::time::sleep(Duration::from_secs(5))`, `node_loop.rs:679`); renewal is every `NODE_AD_RENEWAL_SECS = 900` (15 min) — irrelevant on a short testnet run.
- **DHT storage/replication** (`dht.rs::replicate_value`): all `NodeAd`s for one role share a single domain-level DHT key (`guards.zero`/`mixes.zero`/`exits.zero` — `NodeAd::domain_for_role`), replicated to the `REPLICATION_K` nodes closest (in the DHT's XOR keyspace) to that key, as computed from the **publishing node's own routing table** at announce time.
- **Client lookup** (`dht.rs::iterative_find_value`): starts from the **querying node's own routing table**'s `ALPHA=3` closest known peers, then does up to 8 rounds of `FIND_VALUE`, merging returned records (`zero_dns::merge_find_value_records`).

The gap: in the original topology, every relay's own DHT bootstrap (`node_loop.rs:613-637`, `BootstrapRegistry::load()`) only knew about four **fake, unreachable external seed addresses** (`89.167.84.13:9001` etc. — the built-in `BootstrapRegistry::defaults()`), never each other and never the client. Mutual awareness had to build up entirely through incidental background gossip after the fact, which is why repeated `--connect` attempts non-deterministically saw anywhere from 0 to 4 of the 4 real relays within the daemon's fixed ~1.5-2s parallel discovery window (`daemon.rs:1822-1835`) before falling back to non-capable hardcoded seeds (`daemon.rs:1939-1944`, `filtered.len() < min_for_level`).

**Measured this session** (representative run, before the fix): relay startup → first announce at +5s; client `--connect` → DHT bootstrap finish at +2010-3714ms depending on run, discovery poll immediately after at +1-2007ms, sometimes returning `0 guards, 1-2 mixes, 1 exits` instead of the full `1/2/1`.

## 4. Safe bootstrap/discovery solution — pre-seeded `bootstrap.toml`

`src/bootstrap_registry.rs::BootstrapRegistry` is the codebase's own first-class, operator-configurable mechanism for exactly this: a `bootstrap.toml` under `$HOME/.zero_protocol/`, loaded by both the relay startup path (`node_loop.rs:622`) and the client's `bootstrap_network` (`bootstrap.rs`), listing `[[primary]]`/`[[fallback]]` peers to seed the DHT routing table from before any gossip has happened.

A `bootstrap.toml` was written under all five processes' `$HOME/.zero_protocol/` (Guard, Mix1, Mix2, Exit, client) listing the four real relay addresses as `[[primary]]` entries — no `pubkey` (optional field; identity is still established and verified through the DHT protocol itself once contacted, not from this file). The client's stale `peer_health.json`/`bootstrap.cache` from the prior session were also removed so its bootstrap tier logic wasn't shadowed by old fake-seed health records.

**Effect, observed live:** every relay's own startup bootstrap immediately found the other 3 real relays (`"[<addr>] DHT: 3 peers discovered"`, all four logs), instead of only the 4 unreachable fake seeds. The client's subsequent `--connect 3` then discovered `1 guards, 2 mixes, 1 exits` — the complete set — in **1ms** (served from local/cached records reached during the client's own bootstrap round-trip), reproducibly across two independent fresh-daemon runs.

This is a configuration change (`bootstrap.toml` content) using an existing, first-class, already-shipped mechanism — no DHT protocol logic, timing constant, or validation rule in `dht.rs`/`node_ads.rs`/`bootstrap.rs` was modified.

## 5. Real testnet results (live-observed, Section 3 checklist)

Setup: same release binary as the prior report (`cargo build --release --bin zero --features dev-fixtures`), same 4 persisted relay identities, new addresses per §2, pre-seeded `bootstrap.toml` per §4, `require_v3=true`, `--directory=dht`.

| # | Item | Result |
|---|---|---|
| 1 | All four nodes publish | **✅ Observed** — `[node_ads] NodeAd published: role=<role> addr=<addr>` from all four, ~5s after each process start |
| 2 | All four nodes are discoverable | **✅ Observed** — client discovery returned `1 guards, 2 mixes, 1 exits` (the complete set) in 1ms, reproducible across 2 independent fresh-client runs |
| 3 | All four are V3-capable | **✅ Observed (strong evidence)** — path selection proceeded past the capability pre-filter entirely (no `InsufficientV3Relays`) into real circuit-build attempts, which is only reachable once every required V3-capable pool is non-empty |
| 4 | Four-hop path selection succeeds | **✅ Observed** — `[TIMING][vpn] circuit build start n=3`; three parallel circuit-build attempts (`circuit0`/`circuit1`/`circuit2`) each reached the real per-hop V3 handshake code path, meaning `select_path_require_v3` returned a complete hop list each time |
| 5 | Real V3 handshake succeeds | **❌ Not observed** — blocked by a newly-surfaced third blocker, §6 |
| 6 | TCP succeeds | ❌ Not reached |
| 7 | UDP succeeds | ❌ Not reached (no application-carrying UDP; see §6 for what *was* real) |
| 8 | Health monitor succeeds | ❌ Not reached |
| 9 | Poisson mixing observed | ❌ Not reached |
| 10 | Backward replay protection observed | ❌ Not reached |
| 11 | Node failure/recovery succeeds | ❌ Not reached |
| 12 | Circuit rotation succeeds | ❌ Not reached |

Items 1-4 — precisely the two blockers this task was chartered to fix (diversity, DHT timing) — are now solidly, reproducibly validated live. Items 5-12 remain unobserved because circuit construction never gets past a single client-local precondition check before any hop-directed network I/O occurs (§6).

## 6. A third, previously-hidden blocker (found only because 1-4 now succeed)

Every circuit-build attempt failed identically and reproducibly:
```
V3 handshake fail-closed: no verified consensus available (live_consensus_tip is empty) — refusing to bind transcript to a placeholder hash
```
Traced to `src/daemon.rs:4304-4312` (and the equivalent per-hop check at `daemon.rs:3934-3941`): before constructing any hop's handshake message, the circuit builder requires `crate::dirauth::live_consensus_tip()` — a process-wide `Arc<RwLock<Option<(u64, [u8;32])>>>` (`src/dirauth/observation.rs:49-69`) — to already hold a value. This is a deliberate CLAUDE.md-mandated fail-closed guard (Runtime-2, "never downgrade silently"): the transcript must bind to a real verified consensus hash, never a placeholder.

**`live_consensus_tip` is written only by a successful, cryptographically-verified HTTP DirAuth consensus fetch** (`DirectoryClient::fetch_nodes()`). `--directory=dht` mode has no such fetch in its normal path, and no HTTP DirAuth server exists anywhere in this repository (confirmed by two prior audits this engagement, `FINAL_V3_MULTI_NODE_TESTNET_READINESS_AUDIT.md` and `FIRST_MULTI_NODE_V3_TESTNET_REPORT.md`). `ZERO_DEV_DIRAUTH=1`/`TrustedAuthoritySet::dev_fixture()` (`src/dirauth/trust.rs`) only substitutes the **trust roots** used to verify a consensus document's signature — it does not synthesize a consensus document or tip itself. No `dev-fixtures`-gated path populates `live_consensus_tip` for DHT-only operation; searched and confirmed absent.

**This check runs entirely client-side, before any hop is contacted** (`daemon.rs:4290-4312`: it fires immediately after binding a local UDP socket, before any per-hop address resolution or packet construction). Confirmed on the relay side too: none of the four relay logs show any incoming handshake/CREATE activity for these attempts — only their own startup lines — corroborating that no packet was ever sent.

This is a genuine, structural, pre-existing architectural gap between two features that were each built independently and never reconciled: the transcript-binding fail-closed guard assumes an HTTP DirAuth consensus source will always be present, and `--directory=dht` was built as a way to *avoid* needing that server, but nothing updated the transcript-binding check to accept a DHT-derived trust source instead. Closing it would require either (a) implementing a real HTTP DirAuth server (previously flagged as its own architectural decision point in `C3-3_C3-4_ARCHITECTURAL_DECISION.md`), or (b) extending `live_consensus_tip`'s population logic or the transcript-binding check to accept a DHT-native consensus source — both of which are source changes to a CLAUDE.md-mandated security property, explicitly outside this task's authorization ("Do NOT weaken production security policy"). No such change was made.

## 7. Remaining blockers

Exactly one, newly surfaced by this task's own success at clearing the first two: **no consensus source exists for `--directory=dht` mode to satisfy the V3 handshake's transcript-binding fail-closed requirement.** This is an architectural gap, not an environmental one — no combination of network namespaces, bootstrap config, or timing adjustment can close it, since the missing piece is a verified consensus document, not network reachability or peer discovery.

## 8. Confirmation: no production security policy was weakened

- `DiversityValidator` (`src/path_selection.rs`) — **unmodified**. Its `/16` same-subnet rule was satisfied with genuinely distinct real addresses, not bypassed.
- `validate_announce_addr` (`src/zero_dns.rs`) — **unmodified**. All four addresses used pass its existing checks on their own merits (not RFC1918-private, not loopback, etc.).
- DHT protocol logic (`src/dht.rs`: `iterative_find_value`, `replicate_value`, ALPHA/K constants) — **unmodified**. Discovery completeness was improved via seed configuration, not by relaxing any lookup/verification logic.
- The V3 handshake transcript-binding fail-closed guard (`src/daemon.rs`, `src/dirauth/observation.rs`) — **unmodified and still fail-closed**. It correctly continues to refuse to build a circuit without a verified consensus hash; this task did not attempt to satisfy or bypass it.
- **Regression matrix:** 181/181 (identical to the pre-existing baseline; no source touched this task).
- **Build:** `cargo check --lib` 0 errors/54 warnings, `cargo check --bin zero` 0 errors/411 warnings, `cargo build --release --bin zero` 0 errors — all baseline-identical.
- **`cargo test --all-targets`**: aborts at the same pre-existing 22 `zdil` compile errors (unrelated, untouched).
- **`cargo clippy --all-targets --all-features -- -D warnings`**: 143 (lib) + 71 (lib test) — identical to baseline.
- `git status` confirms zero source files touched by this task (same 3 modified files as the prior, already-reported DHT capability fix).

## Final status

**TESTNET PARTIALLY VALIDATED**

Both blockers this task was chartered to fix are now solidly, reproducibly resolved using only existing, operator-facing environment mechanisms — real distinct-subnet virtual interfaces (§2) and existing bootstrap configuration (§4) — with zero changes to `DiversityValidator`, DHT protocol logic, or any other production validator. Live evidence now shows all four nodes publishing, all four fully discoverable, real V3 capability recognized, and complete path selection succeeding on two independent fresh runs — items that were never previously observed live even once.

Full end-to-end validation (handshake through circuit rotation) remains blocked, but by a third, distinct, deeper architectural gap that was invisible until the first two were cleared: `--directory=dht` mode has no consensus source to satisfy the V3 handshake's (correct, CLAUDE.md-mandated) transcript-binding fail-closed requirement. That gap is out of this task's scope to close — it is not an environment or timing problem, and closing it would mean either building a real HTTP DirAuth server or modifying the fail-closed security check itself, both explicitly outside this task's authorization.
