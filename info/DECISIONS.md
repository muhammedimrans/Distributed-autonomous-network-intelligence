# DECISIONS — ADR Log

Two parts: **backfilled ADRs** for significant decisions visible in git history that have
no standalone ADR, and **open decisions** recorded as `Proposed`.

This file does **not** replace [`../document/decisions/`](../document/decisions/), which
holds 34 ADRs (`0001`–`0034`) and is the append-only decision record per `CLAUDE.md`.
Where a decision already has an ADR there, this file points at it rather than restating it.

Derived at commit `6b715ef`.

---

## Existing ADR series — orientation

| Range | Theme | Examples |
|---|---|---|
| 0001–0011 | Consensus, descriptors, transparency, measurement | `0001-network-id-domain-separation`, `0005-consensus-aggregation-determinism`, `0007-shared-randomness-commit-reveal` |
| 0012–0018 | Phased capability programme (transport, path selection, privacy profiles, credentials, MTU/HS, economics) | `0013-phase-5-path-selection-and-diversity`, `0016-phase-8-mtu-exit-hardening-and-hidden-services` |
| 0019–0026 | ZDIL (telemetry, local memory, knowledge deltas, parameter adaptation, canary rollout, threat model) | `0019-zdil-architecture-and-trust-boundary`, `0026-zdil-threat-model-and-model-poisoning-defense` |
| 0027–0028 | B′ payments wire messages; EXTEND next-hop identity | `0027-bprime-increment-closure-wire-messages` |
| 0029–0034 | Operator identity and node admission | `0034-authenticated-relay-descriptor-publication` |

**A second, older ADR series exists** at [`../version2/adr/`](../version2/adr/) —
29 files numbered `ADR-001`…, including `ADR-005-sphinx-packet-construction.md`. Its
numbering scheme, filenames, and subject matter (Sphinx packet construction, V2 wire
image) indicate a **V2-era design programme distinct from the live `document/decisions/`
series**. Its current authority is **UNKNOWN — needs human input**; see
[TASKS.md](./TASKS.md) task 17.

---

## Part A — Backfilled ADRs

These record decisions evidenced in git history or code that have no dedicated ADR.

### ADR-B01 — Single binary, single crate, no workspace

**Status:** Accepted (implicit, since repository inception)
**Evidence:** `Cargo.toml` — one `[package]`, one `[lib]`, three `[[bin]]` targets; no
`[workspace]`. 90 files directly under `src/` plus four module directories.

**Decision:** Ship every network role — Client, Guard, Mix, Exit, and the directory
authority processes — from one binary (`zero`) built from one crate.

**Consequence:** Operators deploy one artifact. But the crate has two targets with
divergent module sets (`src/lib.rs` 69 modules, `src/main.rs` 88), which is the root
cause of the CI test-coverage gap documented in [TEST_PLAN.md](./TEST_PLAN.md).

---

### ADR-B02 — Runtime flag, not build flag, selects V3 versus classical

**Status:** Accepted
**Evidence:** `src/config.rs:93` (`require_v3`, `#[serde(default = "default_true")]`,
since ADR 0037 — originally `default_false`), `:125` (default `true`, since ADR 0037 —
originally `false`), `:189-194` (`ZERO_REQUIRE_V3` env override, one-directional — only
`"1"`/`"true"` enable it, never disables a persisted `true`).

**Decision:** Select between the V3 and classical data planes at runtime per circuit,
not at compile time. No Cargo feature gates Sphinx or V3; both are unconditionally
compiled into every build.

**Consequence:** `require_v3=true` — the default since ADR 0037 — guarantees pure-V3
circuits and hard-fails rather than downgrading (`src/config.rs:87-90`).
`require_v3=false` remains fully supported as an explicit opt-out and still permits
classical and Sphinx paths. Both code paths ship in every binary, which stands in
tension with `CLAUDE.md` rule 5 ("Delete the path you replaced. No long-lived dual
paths"). Rejected alternative: a compile-time feature split, which would have prevented
one binary serving both modes.

---

### ADR-B03 — `require_v3` is client-side only; relays dispatch on wire bytes

**Status:** Accepted
**Evidence:** `require_v3` is read only in `src/daemon.rs` (nine sites: `:2314`, `:2395`,
`:2429`, `:2513`, `:2896`, `:2923`, `:2966`, `:3874`, plus the `spawn_health_monitor`
parameter at `:717`). `src/node_loop.rs` contains exactly one occurrence — a comment at
`:2501`, not a code read. Relay dispatch keys off `buf[0]` (`src/node_loop.rs:1750`) with
the V3 gate at `:1781` requiring exact length 1320 **and** version `0x30`.

**Decision:** Protocol selection is a client-side path/circuit-construction control.
Relays process whatever arrives, identified by wire bytes.

**Consequence:** A relay cannot make itself V3-only by configuration; the
`MSG_SPHINX`/`MSG_SPHINX_REPLY` branches (`src/node_loop.rs:3391`, `:3528`) are live on
any relay any client can reach. Retiring Sphinx relay-side requires a code change. See
[SECURITY.md](./SECURITY.md) §9.4.

---

### ADR-B04 — Fail closed on V3 forward-path failure

**Status:** Accepted
**Evidence:** `src/daemon.rs:3151-3155` — on forward-cell build error the packet is
discarded via `obs::event_discard(DiscardReason::Malformed)` with the inline comment
"FAIL CLOSED: V3 forward cell build failure MUST NOT fall back to legacy". Health-monitor
rebuild under `require_v3` skips the cycle rather than downgrading
(`src/daemon.rs:915-951`).

**Decision:** A V3 failure drops the packet or skips the cycle. It never silently
produces a classical packet.

**Consequence:** Implements `CLAUDE.md` invariant 6 ("Never downgrade silently"). Chosen
over a fallback-to-classical design that would have been a silent downgrade.

---

### ADR-B05 — Route TCP through V3 circuits rather than the direct-to-exit shortcut

**Status:** Accepted — PR #7 (2026-08-22), commit `6a1c9e1`, "fix(runtime): route TCP
traffic through V3 circuits"
**Evidence:** `src/daemon.rs:2945-2997` packet splitter. Under `require_v3`, TCP joins
ICMP/UDP on the V3 onion path (`sp_tx`); otherwise TCP still goes to `tun_stack_tx`.
The inline comment names the root-cause and remediation documents.

**Decision:** Under `require_v3`, all protocols including TCP traverse the real V3 onion
path.

**Consequence:** Closed a bypass where `tun_stack::run_tun_stack` opened a direct,
unauthenticated `TcpStream::connect(exit_addr)` — skipping Guard, Mix1, and Mix2 entirely
for every TCP flow. This is the concrete incident `CLAUDE.md` rule 5 alludes to as
"TCP-bypasses-Sphinx".

---

### ADR-B06 — No cover-traffic downgrade for V3 circuits

**Status:** Accepted with a known gap — PR #6 (2026-08-21), commit `9f03577`,
"fix(runtime): prevent legacy V3 cover traffic downgrade"
**Evidence:** `src/daemon.rs:3290-3303` — `if circ.is_v3_ready() { continue; }` guards
the classical cover-traffic task.

**Decision:** Rather than send classical Sphinx cover traffic on a V3 circuit (a
downgrade), send none.

**Consequence:** Correct per the no-downgrade invariant, but leaves V3 circuits with
**zero** cover traffic, because the V3-native alternative
(`traffic_shaping::ChaffGenerator`) is never called from the runtime. Tracked as
[TASKS.md](./TASKS.md) task 7 and [SECURITY.md](./SECURITY.md) T6.

---

### ADR-B07 — ICMP echo as the V3 health probe, deferring `WirePacketType::Loop`

**Status:** Accepted (interim)
**Evidence:** `src/daemon.rs:747-764` — extended comment stating the dedicated
`WirePacketType::Loop` relay/exit turn-around is unimplemented and that a bespoke
implementation "was judged out of this task's scope"; `:774-798` builds an ICMP echo via
`onion_fwd::build_client_forward_cell` using real session keys.

**Decision:** Probe V3 circuit health with an authenticated ICMP-echo loop cell over the
existing forward path instead of implementing the specified Loop cell type.

**Consequence:** Health probing works end-to-end with no new machinery, but the wire
format's `Loop` packet type remains unimplemented — [TASKS.md](./TASKS.md) task 8.

---

### ADR-B08 — Drop dev-fixture-only descriptor intake for a production authority path

**Status:** Accepted — PR-era commit `bc7ae76` (2026-09-13), implementing ADR 0034
**Evidence:** `Cargo.toml:35-44` (`authority-live` feature);
`src/dirauth/relay_admission.rs` (413 LoC); commit message documents that
`consensus.relays[]`/`families[]`/`bandwidth_weights` were empty in the live network
because the only relay→DirAuth intake path was compiled exclusively under
`--features dev-fixtures`.

**Decision:** Add `authority-live` to compile the authority stack without dev-fixture key
shortcuts, and gate `POST /submit` behind a fail-closed hashed-token allowlist. Refuse to
start on a non-loopback `submission_bind` unless admission is enabled
(`ProcessError::InsecureBinding`).

**Consequence:** Closes the "0.0.0.0:8091, self-signature only" exposure. No new wire
format introduced. See ADR 0034 for the full record.

---

### ADR-B09 — Chain-hash as a single source of truth for consensus continuity

**Status:** Accepted — commit `0034e3c` (2026-09-12)
**Evidence:** Commit message: `run_trust_anchor_round()` hardcoded `prev_hash=""` every
round, so any client that verified one document permanently rejected every later one with
`PrevHashMismatch`. Fix added `ConsensusDocument::chain_hash_bytes()`/`chain_hash_string()`
in `src/dirauth/consensus.rs`; `src/directory.rs` now calls it instead of duplicating the
BLAKE2b computation inline.

**Decision:** One canonical chain-hash implementation, shared by the authority side that
assigns `prev_hash` and the client side that checks it.

**Consequence:** `src/dirauth/verify.rs` was untouched — the check had always been
correct; only the producing side was broken. Duplicate crypto computations across a trust
boundary are now treated as a defect class.

---

### ADR-B10 — Re-check relay admission at vote time, not only at submission

**Status:** Accepted — commit `e0018c8` (2026-09-13)
**Evidence:** Commit message: a relay revoked after its descriptor was accepted "kept
flowing into every subsequent vote and published consensus forever — proven live". Fix
added `RelayAdmissionRoster::is_active()` (token-independent) so
`resolve_active_fingerprints()` recomputes the active set from disk on every `/vote`
fetch and measurement probe, failing closed to "exclude everyone" if the roster is
unreadable. Durable accepted history is never mutated.

**Decision:** Admission is a continuously-evaluated property, not a one-time gate.

**Consequence:** Also corrected ADR 0034's then-inaccurate claim that revocation was
already handled by the (never wired up) consensus `revocations[]` field — an example of
an ADR being amended by later evidence.

---

### ADR-B11 — Narrow, loud, temporary bypass of the `/16` diversity rule for testnet

**Status:** Accepted (temporary) — documented in `CLAUDE.md` § "TEMPORARY V3 TEST OVERRIDE"
**Evidence:** `CLAUDE.md`; `src/path_selection.rs`
(`DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV`, `same_subnet_test_override_enabled()`);
tests in `tests/phase5_path_selection_tests.rs`.

**Decision:** Add `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1`, bypassing **only** the IPv4 `/16` /
IPv6 `/32` same-subnet check, because the testnet's Mix1/Mix2/Exit all sit in
`204.168.0.0/16` and ADR 0013 §2 correctly rejects such a path.

**Consequence:** Explicitly client-side only; prints a loud warning whenever it takes
effect (per "never downgrade silently"); every other diversity rule stays enforced.
`CLAUDE.md` requires deletion once relays are re-homed — [TASKS.md](./TASKS.md) task 15.

---

### ADR-B12 — Remove unused direct dependencies; keep transitive ones

**Status:** Accepted — commit `6b715ef` (2026-09-20)
**Evidence:** `curve25519-dalek` and `rustls-pemfile` had zero references across `src/`,
`tests/`, `tools/`, `examples/`. `rustls-pemfile` carried RUSTSEC-2025-0134
(`SECURITY_AUDIT_LOG.md:58`).

**Decision:** Remove both direct declarations. `curve25519-dalek` remains in the resolved
graph transitively via `ed25519-dalek` and `x25519-dalek`, which are genuinely used;
`rustls-pemfile` leaves the graph entirely.

**Consequence:** Expected to clear the failing `cargo-audit` gate once the commit reaches
`main` — [TASKS.md](./TASKS.md) task 2.

---

### ADR-B13 — Remove the Strix security scan from CI

**Status:** Accepted — commit `ff14ab9` (2026-09-06), "Remove Strix security scan from CI"
**Evidence:** Commit exists; rationale is not recorded in the commit body.

**Decision:** Drop the Strix scanning job.

**Consequence:** Supply-chain and security scanning now rests on `cargo-audit` and
`cargo-deny` alone, both of which are currently failing on `main`. **Rationale for the
removal is `UNKNOWN — needs human input`.**

---

## Part B — Open decisions (status: Proposed)

### ADR-P01 — Is `require_v3=false` still a supported deployment mode?

**Status:** **Decided (partially) — see `document/decisions/0037-flip-require-v3-default.md`**

Option (a) was chosen, in part: the default is now `true` (`src/config.rs:125`), so a
default-configured client uses only V3-only paths unless it explicitly opts back into
`require_v3=false`. This does **not** by itself "begin retiring classical paths" — ADR
0037 is a default-value flip only, scoped away from `node_loop.rs`'s relay-side dispatch,
`client.rs`'s CLI commands, and any file deletion. [TASKS.md](./TASKS.md) task 13 (the
actual retirement) is unblocked by this decision but remains not started, now gated on
three specific items instead of this open question. `CLAUDE.md` rule 5's tension with the
dual-path state is unchanged — both paths still ship in every binary.

**Original options considered:** (a) flip the default to `true` and begin retiring
classical paths [chosen, default-flip half only]; (b) keep `false` and formally accept
the dual-path state, amending `CLAUDE.md` rule 5 [rejected]; (c) keep `false` until a
deprecation window elapses [rejected].

---

### ADR-P02 — What is ZDIL's status?

**Status:** Proposed

Eight ADRs (0019–0026) specify ZDIL. The code exists (`src/zdil/`, 8+ files). The runtime
references it **four times**, all type-signature parameters
(`src/traffic_shaping.rs:122,130`; `src/transport_selector.rs:132,160`), and the subsystem
generates ~115 dead-code warnings.

**Options:** (a) wire it into the runtime; (b) mark it explicitly dormant with a status
banner on ADRs 0019–0026; (c) remove it and supersede those ADRs.

**Contradiction to resolve:** eight accepted ADRs describe an unused subsystem. Either the
ADRs or the code is wrong.

---

### ADR-P03 — How do hidden services migrate to V3?

**Status:** Proposed — **blocks Sphinx removal**

`src/hs_circuit.rs` / `src/hs_relay.rs` implement a third classical onion mechanism
(`crypto::onion_encrypt`, `packet::RelayPayload`, hybrid handshake) that never consults
`require_v3`. They also call `sphinx::compute_reply_mac` and
`sphinx::derive_relay_reply_key` directly (`src/hs_relay.rs:309,320`), so `src/sphinx.rs`
cannot be deleted while HS depends on it.

**Needs:** an ADR before implementation, per `CLAUDE.md` rule 2. No V3-native HS design
exists in `spec/` or the current ADRs.

---

### ADR-P04 — Does `version2/` still carry authority?

**Status:** Proposed

~120 files across `version2/phase-01` … `phase-09`, plus a separate 29-file `ADR-00N`
series. Subject matter is V2-era (e.g. `ADR-005-sphinx-packet-construction.md`).

**Options:** (a) archive it with a status banner; (b) formally supersede its ADRs from the
`document/decisions/` series; (c) declare it live and reconcile it with current ADRs.

---

### ADR-P05 — Should CI test what the binary actually contains?

**Status:** Proposed

CI runs `cargo test --lib` (641 tests). The binary target has 854, and `tests/` holds
~1,780 more — neither runs in CI. The 22 binary-only modules include `daemon.rs` and
`node_loop.rs`.

**Options:** (a) add `--bin zero` and `--tests` CI steps; (b) move binary-only modules
into the library so `--lib` covers them; (c) accept the gap explicitly.

Option (b) is the larger refactor but would align the two targets permanently.

---

### ADR-P06 — Should `deny.toml` re-enable unmaintained and unsound checks?

**Status:** Proposed

`deny.toml` sets `unmaintained = "none"` and `unsound = "none"`, delegating entirely to
`cargo-audit` — which is currently failing on `main`. The `rustls-pemfile` advisory
(RUSTSEC-2025-0134) is precisely an unmaintained-crate finding.

---

## Part C — Real ADRs (not this pack's own analysis)

Unlike Parts A/B above (this pack's own backfilled/synthesized entries), the two below
are real, repo-native ADRs in `document/decisions/`, added in the same change as this
update. Indexed here for discoverability; read the actual files for full content.

### [0035 — Diversity Policy and Network Maturity](../document/decisions/0035-diversity-policy-and-network-maturity.md)

**Status:** Proposed

Retains ADR 0013's Rule 3 (IPv4 `/16`/IPv6 `/32` subnet isolation) unconditionally, in
every profile. Primary finding: Rules 4/5 (AS, hosting-provider isolation) are
**structurally vacuous today** — `src/dirauth/dev_pg5_process.rs:4438` and
`src/dirauth/vote.rs:215` hardcode `network_attribution: vec![]` in vote construction,
so ADR 0010 §3's DirAuth-side lookup mechanism was specified but never implemented.
Converts the `ZERO_V3_TEST_ALLOW_SAME_SUBNET` runtime env-var bypass into a compile-time
Cargo feature (`testnet-unsafe-diversity`, not in `default`) — a binary built without
it cannot bypass Rule 3 under any environment configuration. Documents three distinct
subnet-comparison call chains (not two, as an earlier pass assumed) and records why one
of them (the persisted `GuardSet`'s own construction/refill path) is deliberately never
wired to the override. Also fixes a found-in-drafting gap (§5): a guard set built while
the override was active could persist to disk and be reused by a later, non-override
build — `guard::load_set()` now re-validates diversity pairwise on every load and
discards a set that fails, which every existing caller already rebuilds from — see
[MEMORY.md](./MEMORY.md) and [TASKS.md](./TASKS.md).

### [0036 — Hidden-Service Reply-MAC Independence from `sphinx.rs`](../document/decisions/0036-hs-reply-mac-independence.md)

**Status:** **Implemented**

`src/hs_relay.rs:309,320` unconditionally called `sphinx::derive_relay_reply_key`/
`sphinx::compute_reply_mac`, independent of `require_v3`, blocking `sphinx.rs`'s
eventual deletion regardless of any decision about the classical data plane's fate.
Following explicit approval, both functions were relocated verbatim to a new
`src/hs_crypto.rs` module — a move, not a redesign, and explicitly not a step
toward making hidden services "V3-native." All six call sites (the five the ADR
named, plus `sphinx.rs`'s own `verify_reply_mac`, found during pre-implementation
re-verification) were repointed. Zero behavior change, proven by identical
before/after pass/fail results on every test exercising these functions (8
`tests/release10c_*.rs` files, `hs_relay.rs`'s 17 internal tests,
`tests/w2_crypto_fix_tests.rs`) plus a new golden-value test in `src/hs_crypto.rs`
covering what no prior test did: the real (non-mirrored) functions with a fixed
input and fixed expected output. `sphinx.rs` itself is untouched otherwise and
still fully load-bearing for the classical data plane.
