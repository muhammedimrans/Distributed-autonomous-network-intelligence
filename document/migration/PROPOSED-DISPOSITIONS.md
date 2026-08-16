# Zero Protocol v3 — Proposed Dispositions for Untriaged Files

**Status:** PROPOSED — awaiting review. Do not apply to `scripts/v3_inventory.py`
until the owner approves entries individually.

**Generated from:** v2 audit (`ZERO_PROTOCOL_PROTOCOL_AUDIT_V2_20260727.md`, commit
`33238d3`) + direct source inspection.

---

## Summary table

| File | LoC | Proposed | Phase | Confidence |
|---|---:|---|---:|---|
| `node.rs` | 2,422 | see below — not one disposition | 0→1→5 | N/A |
| `tun_windows.rs` | 864 | EXTEND | 7 | High |
| `operational_monitor.rs` | 843 | EXTEND | 9 | High |
| `network_validation.rs` | 538 | EXTEND | 9 | High |
| `morphing.rs` | 470 | REFACTOR | 4 | High |
| `tun.rs` | 412 | EXTEND | 7 | High |
| `node_monitor.rs` | 348 | KEEP | 9 | High |
| `metrics.rs` | 327 | EXTEND | 9 | Medium |
| `level_tests.rs` | 324 | REFACTOR | 0 | High |
| `vpn.rs` | 294 | REFACTOR | 7 | Medium |
| `network_status.rs` | 222 | EXTEND | 9 | High |
| `ip_pkt.rs` | 217 | EXTEND | 1 | Medium |
| `identity.rs` | 209 | EXTEND | 2 | High |
| `mixnet.rs` | 191 | DELETE | 0 | High |
| `stun.rs` | 133 | KEEP | 1 | High |
| `url_validation.rs` | 126 | KEEP | 2 | High |
| `router.rs` | 80 | DELETE | 0 | High |
| `types.rs` | 61 | DELETE | 0 | High |
| `lib.rs` | 51 | NEEDS DISCUSSION | — | — |

---

## Detailed entries

---

### `node.rs` (2,422 LoC) — CANNOT TAKE ONE DISPOSITION

**Audit findings:** C-01 (Critical), C-02 (Critical), M-03 (High)

**Why a single disposition is wrong:**

Finding **M-03** (audit §14.3) states directly:

> "`node.rs`'s receive loop dispatches on message type over ~1,000 lines with
> `continue`-based flow. No reviewer can hold the reply path, mix queue, session
> table and reverse-route table in view simultaneously — which is why the return
> path went unencrypted without anyone noticing."

`node.rs` is not one concern; it is at least six:

| Concern | Lines (approx) | Maps to |
|---|---|---|
| Key loading / node startup | ~100 | `node_install.rs` Phase 2 |
| Circuit / session table | ~300 | new `circuit.rs` Phase 1 |
| Mix queue (inline, separate from dead `mixnet.rs`) | ~100 | `shaper.rs` Phase 5 |
| Sphinx header processing + forwarding | ~400 | `onion_fwd.rs` / `onion_bwd.rs` Phase 1 |
| **Return path** (C-01 source: exit constructs plaintext `0x08` reply; relays forward unchanged) | ~200 | REWRITE in Phase 1 |
| Hidden-service relay state (`HsNodeState`, INTRODUCE/RENDEZVOUS dispatch) | ~300 | `hs_circuit.rs` Phase 7 |

**Proposed decomposition:**

1. **Phase 0 — M-03 decompose:** split `node.rs` along the six concern boundaries
   above into `node_loop.rs` (dispatcher skeleton only), `circuit.rs`, `reply.rs`,
   `mix_local.rs`, and move HS relay state back to `hs_circuit.rs`. The code does
   not change; the module boundaries do. This is a prerequisite for Phase 1
   correctness work — the audit explicitly names M-03 decomposition as step 3 of
   the fix sequence for C-01 (§15.1, final paragraph).

2. **Phase 1 — REWRITE `reply.rs` and `circuit.rs`:** the return path (C-01)
   and the unauthenticated `0x05` path (C-02) live in what becomes `reply.rs` after
   decomposition. Both require a full rewrite against the v3 onion-backward spec.
   This cannot be done safely while the logic is interleaved with 2,400 lines of
   forwarding code.

3. **Phase 5 — replace `mix_local.rs`:** the inline mix queue (currently
   `QueueEntry` + exponential delay at `node.rs:82-86`) is supplanted by the
   `shaper.rs` link-level scheduler. At Phase 5, `mix_local.rs` is deleted.

**Recommendation:** Enter `node.rs` in the DISPOSITION table as three sequential
rows with phases 0, 1, and 5, or as a single REWRITE/Phase 1 entry with a note
that Phase 0 decomposition is a hard prerequisite.

---

### `tun_windows.rs` (864 LoC) — EXTEND / Phase 7

**Audit flags:** IP-LOG? (heuristic), UNSAFE (29 wintun FFI blocks, all justified
per PC2 audit)

Windows-specific TUN implementation via wintun FFI. In v3, `tun_stack.rs` (already
in the DISPOSITION table as EXTEND/Phase 7) introduces inner MTU 1220 B, MSS clamp,
and inner-segment reassembly. `tun_windows.rs` needs to honour the new inner MTU and
MSS clamp — that is an extension of existing logic, not a rewrite.

The IP-LOG? flag requires a human review against §15.2 (prohibited metrics) before
Phase 7. Specifically: `snapshot_and_redirect_physical_dns` and
`set_adapter_dns` log interface names; confirm no client IPs appear in those paths.

**Proposed disposition:** EXTEND / Phase 7. Change required: adopt inner MTU 1220,
MSS clamp, verify IP-LOG? clean.

---

### `operational_monitor.rs` (843 LoC) — EXTEND / Phase 9

**Audit flags:** CELL-1600, PAYLOAD-1024, PERPKT-KEM (all blocking defects)

This is the PC5 extended metrics server (four HTTP endpoints: `/health`, `/metrics`,
`/stats`, `/version`). It hardcodes `1600` and `1024` as cell/payload sizes and
references per-packet ML-KEM constants that are redesigned in Phase 1. The module
cannot be wired correctly until Phase 1 cell constants are final. Extend at Phase 9
to pick up the new constants and add any v3-specific metrics.

**Proposed disposition:** EXTEND / Phase 9. Change required: replace CELL-1600 /
PAYLOAD-1024 / PERPKT-KEM references with Phase 1 constants.

---

### `network_validation.rs` (538 LoC) — EXTEND / Phase 9

No blocking-defect flags. Provides offline-safe network probe tools
(`run_live_network_validation`, `probe_tcp`). In v3, the directory and DHT endpoints
change (Phase 2). The probe logic stays valid; the addresses it validates against
change. Extend at Phase 9 alongside `alpha_validation.rs` to add v3 exit-criteria
probes.

**Proposed disposition:** EXTEND / Phase 9. Change required: update probe targets to
consensus-derived endpoints; add v3 exit criteria.

---

### `morphing.rs` (470 LoC) — REFACTOR / Phase 4

**Audit finding:** A-06 (High) — "TLS cover is TLS record framing over UDP — matches
no real protocol." The audit text at §13.3 says:

> "`morphing::record_wrap` emits `0x17 0x03 0x01 <len>` Application Data records
> (`src/morphing.rs:75-144`). No real TLS connection begins with Application Data;
> `transport.rs`'s `tls_wrap` does not encrypt the body at all. Critically, TLS over
> UDP does not exist — DTLS uses a different record layout with epoch and sequence
> fields. A stateful DPI therefore sees a record structure matching *no real protocol*,
> which is **more** anomalous than unobfuscated traffic, not less."

The audit then notes (same paragraph) that `morphing.rs` has "a substantially more
credible ClientHello mimic with a realistic SNI pool, TLS 1.3-only
`supported_versions`, and record-size jitter targeting the HTTPS MTU distribution.
This is genuinely good work — but it frames records over a datagram transport, which
negates it."

**Why Phase 4, not Phase 1 or earlier:**

A-06 is a transport-layer problem, not a protocol-correctness problem. The return path
(C-01) and unauthenticated reply (C-02) must be fixed in Phase 1 regardless of what
`morphing.rs` does — they are orthogonal. Fixing A-06 requires: (a) a formal
`ZeroTransport` trait defined in `transport.rs` (already REFACTOR/Phase 4 in the
DISPOSITION table), and (b) making `morphing.rs` implement that trait rather than
being called directly by `node.rs`. Doing this before the trait exists would produce
a second incompatible refactor. Additionally, the record-size jitter in `record_wrap`
targets a 1390-byte envelope that is calibrated for the current 1344-byte V1 cell;
the Phase 1 cell resize to 1320 B (inner 1280 B + 40 B headers) affects the envelope
size, so any morphing refactor before Phase 1 would be invalidated.

**Proposed disposition:** REFACTOR / Phase 4. Change required: implement
`ZeroTransport` trait; retain the ClientHello mimic; reframe over QUIC datagram
transport (`quic_transport.rs`) rather than raw UDP.

---

### `tun.rs` (412 LoC) — EXTEND / Phase 7

**Audit flags:** IP-LOG? (heuristic), UNSAFE

Platform dispatcher: re-exports either `unix_tun` (Linux/macOS) or `tun_windows.rs`
(Windows). Not a standalone implementation. In v3, inner MTU 1220 B propagates
through the TUN layer. Extend at Phase 7 alongside `tun_stack.rs` and
`tun_windows.rs`. IP-LOG? flag: `log_ip_packet` is exported here from `ip_pkt.rs` —
verify it does not emit client IPs before Phase 7.

**Proposed disposition:** EXTEND / Phase 7. Change required: propagate inner MTU
1220; verify IP-LOG? on `log_ip_packet`.

---

### `node_monitor.rs` (348 LoC) — KEEP / Phase 9

PC1-2 Prometheus metrics endpoint (12 gauges + counters, `/metrics` + `/health` over
raw TCP, binds `127.0.0.1`). No blocking flags. The metrics this exposes will change
as v3 phases land, but the endpoint infrastructure itself is correct. `metrics.rs`
extends this module (see below). Keep as-is; extend only when Phase 9 surface changes.

**Proposed disposition:** KEEP / Phase 9. Change required: none until Phase 9 CLI
and metrics surface changes.

---

### `metrics.rs` (327 LoC) — EXTEND / Phase 9

**Audit flag:** MLKEM

PC5-1 extended metrics server (4 endpoints). References ML-KEM cell-size constants
that change in Phase 1. Also provides `NetworkMetrics` counters used by the daemon
hot path — if those counter names change with v3 cell format, this module changes
too. Confidence is Medium because the exact scope of change depends on how Phase 1
redesigns the daemon hot path.

**Proposed disposition:** EXTEND / Phase 9. Change required: update ML-KEM /
cell-size references to Phase 1 constants; align counter names with v3 schema.

---

### `level_tests.rs` (324 LoC) — REFACTOR / Phase 0

**Audit flags:** PRIVACY-LVL

Inline `#[cfg(test)]` module compiled as part of the `main.rs` binary, same problem
as `deep_tests.rs` (REFACTOR/Phase 0 in the DISPOSITION table). Binary ships with
test code. The refactor is mechanical: move the module to `tests/level_tests.rs`;
update paths. Categorically identical to `deep_tests.rs` — same fix, same phase.

**Proposed disposition:** REFACTOR / Phase 0. Change required: `mv
src/level_tests.rs tests/level_tests.rs`; remove `mod level_tests;` from `main.rs`;
update any `use crate::` paths to `use zero::`.

---

### `vpn.rs` (294 LoC) — REFACTOR / Phase 7

**Audit flags:** ED25519, PRIVACY-LVL; `#![allow(dead_code)]` at top

High-level VPN mode (`run_vpn`) that wires TUN capture to circuit/onion encryption
and back. Uses `tun`, `crypto`, `directory`, `packet`, `privacy`. Each of those
changes in Phases 1–7; `vpn.rs` is the last layer to update because it depends on
all the others. Confidence is Medium: once Phase 7 TUN work is done the refactor may
be more extensive than expected if the circuit API changes significantly in Phase 1.

**Proposed disposition:** REFACTOR / Phase 7. Change required: rebuild on v3 circuit
primitives (Phase 1), v3 directory (Phase 2), v3 TUN stack (Phase 7).

---

### `network_status.rs` (222 LoC) — EXTEND / Phase 9

Offline-safe snapshot reader (`NetworkStatus::collect()`). Reads `peer_health.json`,
`reputation.db`, `accounting.db`, `hs/` directory. All of these file formats evolve
in Phases 2–8. In Phase 9, the snapshot reader needs updating to parse the new
schemas. No blocking flags; not on the critical path.

**Proposed disposition:** EXTEND / Phase 9. Change required: update file-format
parsers to match v3 on-disk schemas (accounting, reputation, peer-health).

---

### `ip_pkt.rs` (217 LoC) — EXTEND / Phase 1

**Audit flags:** PRIVACY-LVL; `#![allow(dead_code)]`

Provides two categories of code: (1) general IP packet helpers (`is_ipv4`, `is_ipv6`,
`ip_protocol`, `log_ip_packet`), and (2) the return-prefix encoding
(`RETURN_TAG_V4=0xF4`, `RETURN_TAG_V6=0xF6`, `encode_return_prefix`,
`decode_return_prefix`).

**`RETURN_TAG_V4=0xF4` / `RETURN_TAG_V6=0xF6` are the C-01 vulnerability
mechanism.** The exit node calls `encode_return_prefix` to embed the client's socket
address as a plaintext prefix immediately before the IP payload in every
`MSG_SPHINX_REPLY` (0x08) cell. Every relay on the return path receives this prefix
unencrypted and forwards it unchanged toward the client. A passive observer on any
relay-to-relay link can read the client's IP address and port directly from the wire.
The constants, the encoder, and the decoder are not a library abstraction that happens
to be misused elsewhere — they ARE the misuse. `tests/return_tag_tests.rs` inlines
the constants rather than importing them (comment: "Binary-only crate: inline the
constants rather than importing them. Any drift between these values and `src/ip_pkt.rs`
is a failing test") confirming the return-prefix scheme is deliberately tested as a
protocol feature, not an accident.

Category 1 (IP helpers) stays. Category 2 (return-prefix encoding) is deleted in
Phase 1 when the return path is redesigned as onion-encrypted backward cells via
`onion_bwd.rs`. The `RETURN_TAG_V4/V6` constants, `encode_return_prefix`, and
`decode_return_prefix` must not survive into v3.

**Proposed disposition:** EXTEND / Phase 1. Change required: retain IP helpers
(category 1); delete return-prefix encoding (category 2 — the C-01 mechanism) once
`onion_bwd.rs` backward-cell interface exists and the `MSG_SPHINX_REPLY` handler in
`reply.rs` is rewritten.

---

### `identity.rs` (209 LoC) — EXTEND / Phase 2

**Audit flags:** BLAKE2, ED25519, MLKEM, MLDSA

Implements `NodeIdentity` (NodeID = BLAKE2b-128(ed25519_pk)), `NodeKeyBundle`
(Ed25519 + X25519 + ML-KEM-768 bundle, signed by Ed25519), and `IdentityAlgorithm`
enum with a `MlDsa65` placeholder variant. The MLDSA placeholder is the right
skeleton. In Phase 2, node descriptors require ML-DSA-65 dual signatures alongside
Ed25519. `identity.rs` is the natural place to add ML-DSA-65 keygen and
`NodeKeyBundle` extension.

**Proposed disposition:** EXTEND / Phase 2. Change required: add ML-DSA-65 keygen
and signing; extend `NodeKeyBundle` to carry the ML-DSA-65 public key; update
`NodeID` derivation to use the ML-DSA-65 key or a combined hash (decision needed
before implementation — candidate for an ADR).

---

### `mixnet.rs` (191 LoC) — DELETE / Phase 0

**Audit findings:** M-02 (High), A-01 (High)

Finding **M-02** (audit §14.2) states verbatim:

> "`src/mixnet.rs` (286 lines) and `src/types.rs` (101 lines) are compiled by
> neither tree. `mixnet.rs` contains the batching mix engine the documentation
> describes. A reader — including an external auditor — would reasonably take it as
> the implementation. Three divergent copies of mixing parameters now exist (§4.1).
> **Recommendation:** delete both files before the architecture redesign begins, so
> the v2 specification is written against what actually runs."

Compilation status confirmed by grep: `mixnet.rs` appears in neither `main.rs` nor
`lib.rs` module trees. `mixnet.rs` also imports `crate::types::PrivacyLevel` — which
is itself dead code from the dead `types.rs` (see below). The module has never been
reachable from the test harness; finding A-01 confirms the live mixing in `node.rs`
is a different, simpler inline queue (`QueueEntry` with `batch_min=1` hardcoded via
`privacy.rs:208`) that provides no anonymity batching at any level.

**Proposed disposition:** DELETE / Phase 0.

---

### `stun.rs` (133 LoC) — KEEP / Phase 1

RFC 5389 STUN Binding Request / Response implementation for external-IP discovery.
Used at node connect time to discover the public address (referenced in CLAUDE.md
project overview: "STUN servers for external-address discovery, briefly used at
connect time"). No blocking flags. One `.unwrap()` (on an `Err` branch that should
not panic on packet-receive path — warrants review but does not block).

In v3, nodes still need external-IP discovery during registration. STUN's role is
narrow and correct. The implementation is RFC 5389-compliant.

**Proposed disposition:** KEEP / Phase 1. Change required: none functionally; replace
`.unwrap()` at line ~84 with an `Ok(None)` return to remove the panic.

---

### `url_validation.rs` (126 LoC) — KEEP / Phase 2

Enforces HTTPS for non-loopback directory URLs (AUTH-05 fix from `2d2a8c0`). Already
declared in `lib.rs` (line 39). Not truly absent from the module tree — this is a
DISPOSITION table gap only. In v3, directory URLs are consensus-derived (Phase 2);
the URL validation logic is still needed for any operator-supplied override URLs and
for the release server URL check. Correct and narrow.

**Proposed disposition:** KEEP / Phase 2. Change required: none; ensure it is called
at Phase 2 consensus-URL validation sites.

---

### `router.rs` (80 LoC) — DELETE / Phase 0

**Compilation status:** confirmed absent from both `main.rs` and `lib.rs` module
trees. Dead code.

`router.rs` defines `RouteBuilder::build_circuit()` and a `Circuit` type using
`crate::types::{NodeRole, PrivacyLevel}` — both of which come from the dead
`types.rs`. This is a second-generation dead code dependency chain: `router.rs` →
`types.rs` → never compiled. The live path-selection logic lives in `directory.rs`
(`pick_weighted`, `apply_rep_filter`, `select_path`). `router.rs` predates the
directory layer and was never wired in.

Finding M-02 (see `mixnet.rs` above) recommends deleting dead-code files before the
architecture redesign begins. `router.rs` meets the same criterion.

**Proposed disposition:** DELETE / Phase 0.

---

### `types.rs` (61 LoC) — DELETE / Phase 0

**Audit finding:** M-02 (High) — cited verbatim under `mixnet.rs` above.

**Compilation status:** confirmed absent from both `main.rs` and `lib.rs` module
trees. Dead code. Contains `PrivacyLevel` (duplicate of `privacy.rs`), `NodeRole`
(live version in `node_install.rs`), `CircuitId = u32`, `SessionId = u64`.

The live `PrivacyLevel` is in `privacy.rs` (REWRITE/Phase 5 in the DISPOSITION
table). `types.rs`'s `PrivacyLevel` diverges: it lacks `onion_layers()`,
`circuit_count()`, `lambda_ms()`, and other methods that `privacy.rs` carries. Its
`NodeRole` enum includes a `Mix` variant absent from `node_install.rs`'s `NodeRole`.

Deleting `types.rs` also unblocks the deletion of `mixnet.rs` and `router.rs`, which
both import from it.

**Proposed disposition:** DELETE / Phase 0.

---

### `lib.rs` (51 LoC) — NEEDS DISCUSSION

`lib.rs` is the library crate root, not a feature module. Its disposition is an
architectural question about crate shape that belongs in an ADR, not the DISPOSITION
table:

- **Option A (status quo):** Keep the dual binary/library structure. Tests import
  from the library crate; the binary crate re-declares modules. This causes the dual
  `mod` tree problem that hid C-01/C-02 from the test harness (audit §14.1).
- **Option B (workspace):** Split into a `zero-proto` library crate and a `zero` binary
  crate in a Cargo workspace. Tests import from `zero-proto`. Eliminates the dual
  tree. Significant `Cargo.toml` / `mod` path refactor.
- **Option C (binary-only):** Merge everything into a single binary crate and use
  `tests/` integration tests with `use zero::*` re-exports via `pub use` in
  `main.rs`. Simpler but may conflict with future library API.

This decision affects every other DISPOSITION entry (import paths, test structure).
It should be resolved in an ADR before Phase 0 work begins.

**Proposed disposition:** NEEDS DISCUSSION. Recommend ADR before Phase 0.

---

## Phase 0 summary — immediate actions if approved

### Commit 1 — dead code + test file cleanup

The following three DELETEs and one REFACTOR have no protocol dependency and no
internal ordering constraint. They can be combined in a single Phase 0 cleanup commit
before any spec is written:

| Action | File | Rationale |
|---|---|---|
| DELETE | `src/types.rs` | M-02; dead code; blocks other deletes |
| DELETE | `src/mixnet.rs` | M-02, A-01; dead code; misleads reviewers |
| DELETE | `src/router.rs` | M-02; dead code; imports from dead `types.rs` |
| REFACTOR | `src/level_tests.rs` → `tests/level_tests.rs` | M-03 family; test code in binary |

`lib.rs` crate-shape decision (NEEDS DISCUSSION) is also a Phase 0 prerequisite
because it determines whether the module paths in all other phases use `crate::` or
`zero_proto::`.

### Separate work order — `node.rs` decomposition

`node.rs` decomposition is **not part of Commit 1**. It has its own work order at
`document/migration/phase-0-node-decomposition.md`. It is a larger, higher-risk
operation (2,422 LoC moved across 5 new files) and must be reviewed independently.
See that document for the acceptance gate and the explicit Phase 0/Phase 1 boundary.
