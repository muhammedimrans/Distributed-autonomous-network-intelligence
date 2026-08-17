# R0 Build Restoration Checkpoint

Branch: `claude/zero-protocol-v3-audit-8kxac9`. Working tree currently **uncommitted**
(per explicit instruction). This checkpoint reports status only; no further code changes
were made while producing it.

---

## 1. Fixed Issues

All three originally-named blockers are resolved, plus a set of mechanical, zero-ambiguity
issues that were only discoverable once the named blockers stopped masking them (Rust/Cargo
stops at the first crate/module that fails to compile, so `zero_protocol`'s own source was
never actually type-checked before this session).

| # | Issue | Fix | File(s) |
|---|---|---|---|
| 1 | `ml-kem = "=0.3.0-pre"` (as published) itself depends on `kem = "0.3.0-pre.0"`; that requirement's caret range also matches the later, API-incompatible stable `kem 0.3.0`, and nothing pinned `kem` directly, so an unlocked resolve picked the broken one. | Added a direct, exact pin `kem = "=0.3.0-pre.0"` — the exact pre-release `ml-kem-0.3.0-pre` was written against (confirmed by reading `ml-kem`'s own `Cargo.toml.orig` and the crates.io index for `kem`). | `Cargo.toml` |
| 2 | `node_loop.rs:1465` called `sess.replay.check_and_update(...).is_err()` — no such method exists; the real API is `check_and_insert(&mut self, seq: u64) -> bool`, already used correctly at `wire_cell.rs:394` and two other `node_loop.rs` sites. | Changed the call to `!sess.replay.check_and_insert(cell.routing.sequence)`, matching the existing correct-usage pattern exactly. | `src/node_loop.rs` |
| 3 | `tls_transport.rs`/`quic_transport.rs`/`transport.rs` all `use crate::wire_cell::CELL_SIZE`, a symbol that was never defined or exported (only `CELL_TOTAL_LEN` exists, same value, 1320). | Mechanical rename `CELL_SIZE` → `CELL_TOTAL_LEN` in all three files (identical value, no behavior change). | `src/tls_transport.rs`, `src/quic_transport.rs`, `src/transport.rs` |
| 4 | `guard.rs` exists, is fully implemented, and is declared `mod guard;` in `main.rs` — but was **never declared in `lib.rs`**, so the *library* crate (which `path_selection.rs`/`directory.rs` are part of) couldn't see it. | Added `pub mod guard;` to `lib.rs`. | `src/lib.rs` |
| 5 | `main.rs` (binary crate root) never declared `mod onion_fwd;`/`mod onion_bwd;`, even though `daemon.rs`/`node_loop.rs` (both in `main.rs`'s tree) call `crate::onion_fwd::...`/`crate::onion_bwd::...` extensively — the entire V3 data-plane call sites the independent audit traced as "wired" have **never actually compiled in the `zero` binary**. | Added `mod onion_fwd;` and `mod onion_bwd;` to `main.rs`. | `src/main.rs` |
| 6 | `traffic_shaping.rs` (declared in `main.rs`) references `crate::zdil::params::{BoundedPoissonLambda, ActiveZdilParameters}` in two dead (zero-caller, per the independent audit) function signatures — `zdil` was never declared in `main.rs`, so these signatures didn't resolve. | Added `mod zdil;` to `main.rs`, with an inline comment recording that this is required only for existing dead code to type-check and adds no new call site. | `src/main.rs` |
| 7 | `handshake_runtime.rs::derive_relay_fingerprint` calls `h.update(...)` on a `Blake2bVar`, but only imports `digest::VariableOutput`, not `digest::Update` (the trait `.update()` belongs to). | Added `Update` to the existing `use blake2::{digest::{...}, Blake2bVar};` import. | `src/handshake_runtime.rs` |
| 8 | `WireError` (`wire_cell.rs`) derives `Debug` and implements `Display`, but not `std::error::Error` — needed by `TransportError::source()` returning `Some(w)` where `w: &WireError`. | Added `impl std::error::Error for WireError {}`. | `src/wire_cell.rs` |
| 9 | `bridge.rs::canonical_bytes` declared its return type as `Result<Vec<u8>, serde_json_canonicalizer::Error>` — no such type is exported by that crate (confirmed: `to_vec`'s real signature returns `serde_json::Result<Vec<u8>>`). | Changed the return type to `Result<Vec<u8>, serde_json::Error>`, matching the crate's actual signature. | `src/bridge.rs` |
| 10 | `dirauth::consensus::aggregate()`'s `ConsensusDocument` struct literal omitted the mandatory field `merkle_knowledge_root` — this is a **hard compile error** in Rust (no `Default`, no `..` fallback available), not a "soft" omission as read by static analysis. | Added `merkle_knowledge_root: None,` to the literal, with a comment citing the independent audit and explicitly noting ZDIL is *not* being wired in — this preserves the exact "never populated" behavior the audit already documented as current reality. | `src/dirauth/consensus.rs` |
| 11 | `path_selection.rs::reputation_factor(score: u8)` is called with an `f32` (`r.score(key)`) and itself calls `rep_weight(score: f32)` with a `u8` — a straight type mismatch on both ends. `directory.rs:676` already does the correct thing (`rep_weight(r.score(...)) as f64`, no intermediate `u8`). | Changed `reputation_factor`'s parameter from `u8` to `f32`, matching the established, already-correct pattern in `directory.rs` and the real signatures of `rep_weight`/`ReputationStore::score`. No change to the weighting formula itself. | `src/path_selection.rs` |
| 12 | `proof_of_relay.rs::BilateralReceipt.reporter_signature: [u8; 64]` fails to derive `Serialize`/`Deserialize` — this codebase's serde configuration only covers arrays up to length 32 via derive; `credentials.rs` already has a working, established `hex_sig` module for its own 256-byte field for exactly this reason. Also, a slice-vs-slice-reference comparison (`[u8] == &[u8]`) doesn't type-check. | Added an analogous `hex_sig64` module (same structure/logic as `credentials.rs`'s `hex_sig`, sized for 64 bytes) and annotated the field `#[serde(with = "hex_sig64")]`; fixed the comparison to `&self.reporter_signature[0..32] == expected_hash.as_slice()`. No change to what is compared or how. | `src/proof_of_relay.rs` |
| 13 | `zdil/aggregation.rs::compute_leaf0_hash` calls `to_vec(rankings)` where `rankings: &[AsnTransportRanking]` — `to_vec<S: Serialize>(value: &S)` has an implicit `S: Sized` bound, and `[AsnTransportRanking]` (unsized slice) doesn't satisfy it. | Changed to `to_vec(&rankings.to_vec())` — clones into an owned `Vec` (identical JSON array output) before serializing. `AsnTransportRanking` already derives `Clone`. | `src/zdil/aggregation.rs` |
| 14 | `zdil/types.rs::ZdilTransportId` doesn't implement `Default`, but `privacy_filter.rs::RawHandshakeObservation` (which has a `transport: ZdilTransportId` field) derives `Default`. | Added `Default` to the enum's derive list with `#[default]` on `RawUdp` — matching the codebase's own established convention that raw UDP is the primary/default transport (see `transport.rs::TransportId::RawUdp = 0x01`, listed first). | `src/zdil/types.rs` |
| 15 | `src/circuit.rs::V3RelaySession` derives `#[derive(Clone)]` but one of its fields, `replay: SlidingReplayWindow`, didn't implement `Clone`. | Added `#[derive(Clone)]` to `SlidingReplayWindow` — both its fields (`Option<u64>`, a fixed byte array) are trivially `Clone`. | `src/replay.rs` |

None of the above changes alter cryptographic logic, wire byte layouts, protocol message
formats, privacy-level topology, transport selection policy, or ZDIL runtime wiring. Every
fix either (a) restores a symbol/module reference to what other, already-correct code in the
same codebase already does, or (b) satisfies a Rust type-system requirement (derive bound,
Sized bound, trait impl) using existing, established patterns already present elsewhere in
the codebase, with no behavioral change to what value flows where.

---

## 2. Current Build State

### `cargo check` (default target set: lib + bin)

```
error: could not compile `zero_protocol` (bin "zero") due to 6 previous errors; 59 warnings emitted
```

The **library** target (`zero_protocol` lib) compiles with **zero errors** (55 warnings, all
pre-existing lint noise — unused imports, deprecated `from_slice` calls, dead code — not
touched, per "do not modify unrelated code"). The **binary** target (`zero`) fails with 6
errors, which collapse to the **3 distinct root causes** analyzed in §3 below (one of the
three cascades into a second, downstream type-inference error at the same call site).

### `cargo test --all-targets`

Fails earlier and more broadly than `cargo check`, because `--all-targets` also compiles
every file under `tests/` and the crate's own `#[cfg(test)]` modules — both of which were
**also** never reached by a successful build before this session, so this surfaces further
previously-hidden, pre-existing defects, distinct from the 3 root causes below:

- **`zero_protocol` (lib test)**: 22 errors, the overwhelming majority `E0509` "cannot move
  out of type `zdil::privacy_filter::RawHandshakeObservation`, which implements the `Drop`
  trait" — `RawHandshakeObservation` implements `Drop` (by design, for its zeroize-on-drop
  privacy property, per the independent audit §13/§19), and its own test module
  (`privacy_filter.rs` lines ~776, ~787, and others) tries to move it via
  `RawHandshakeObservation { field: value, ..Default::default() }` struct-update syntax,
  which Rust forbids for `Drop` types. This is a pre-existing test-code bug in ZDIL's own
  test module, unrelated to any fix in §1 and unrelated to the 3 root causes in §3.
- **`tests/phase6_traffic_shaping_tests.rs`**: 8 errors, all `use zero_protocol_web::...` —
  a crate that does not exist anywhere in this workspace (the real crate is `zero_protocol`).
  This is the same defect class the independent audit already found in
  `tests/phase1a_zdil_types_tests.rs` (§13, §21) — now confirmed to also affect this second,
  different test file.
- **`zero_protocol` (bin "zero")**: the same 6 errors as plain `cargo check`.

Per instruction ("do NOT run broad additional modifications"), none of the test-target
issues were touched. They are out of scope for this checkpoint and are listed under §6.

### `cargo clippy --all-targets --all-features -- -D warnings`

Fails for the same underlying reasons as `cargo test --all-targets`, plus additional
surface area unlocked by `--all-features` (which enables `dev-fixtures`):

```
error: could not compile `zero_protocol` (lib test) due to 72 previous errors
```

Not investigated further than confirming the failure mode is a superset of the
`cargo test --all-targets` failures (same `RawHandshakeObservation`/`Drop` pattern
recurs) — consistent with "do not run broad additional modifications."

---

## 3. Remaining Three Root Causes

### Root cause A — `tls_transport::connect_tls_guard` does not exist

1. **Exact compiler error:**
   ```
   error[E0425]: cannot find function `connect_tls_guard` in module `crate::tls_transport`
      --> src/daemon.rs:4251:44
   4251 |     let tls_stream = crate::tls_transport::connect_tls_guard(guard_tls_addr, guard_cert_der)
        |                                            ^^^^^^^^^^^^^^^^^ not found in `crate::tls_transport`
   ```
   (plus a downstream `E0282: type annotations needed` at `daemon.rs:4251:22`, since the
   `let` binding's type can no longer be inferred once the call itself fails to resolve —
   one root cause, two reported errors.)
2. **Exact file + line:** `src/daemon.rs:4251`.
3. **Current code path:** `daemon::build_one_circuit_tls` (the function the independent
   audit identified as the mechanism L3/L4 circuits — and any circuit with
   `use_real_tls = true` — are forced onto, `daemon.rs:1970,4208`). It calls
   `tls_transport::connect_tls_guard(addr, cert_der)`, expecting back a raw,
   `tokio::io::split`-able TLS stream, which it then drives with hand-written,
   variable-length framing via `tls_transport::send_cell_to_stream`/`recv_cell_from_stream`
   to run the **legacy** `MSG_HANDSHAKE_PQ`/`MSG_HANDSHAKE_PQ_AUTH` byte protocol over it
   (confirmed by reading `daemon.rs:4251-4330`: message lengths like `HS_AUTH_RESP_LEN`,
   byte-offset parsing such as `&buf[297..1385]`, `&buf[1385..1449]` — a 1449-byte
   variable-shaped response, not a 1320-byte fixed `WireCell`).
4. **Why this is a build defect rather than an intentional architecture boundary:** no
   version of `connect_tls_guard` exists anywhere in the repository (confirmed by
   whole-tree grep) — it is not a rename, not a relocated symbol, not something hidden
   behind a feature flag. `daemon.rs` was written assuming this function exists and calls
   it as a normal part of its control flow (with a `.map_err(...)?` immediately after,
   exactly like every other fallible step in the same function) — this is an unfinished
   piece of otherwise-complete-looking code, not a deliberate seam.
5. **Did this exist before R0?** Yes. This is not something introduced by any fix in §1.
   `daemon.rs:4251` has called a nonexistent function since at least the audited baseline
   commit (`4315007`) — confirmed by `git show 4315007:src/daemon.rs` containing the
   identical call.
6. **Why was it hidden previously?** `cargo check`/`cargo build` never got far enough to
   reach this file: the `ml-kem`/`kem` dependency-graph failure (the original blocker #1)
   stopped compilation before the `zero_protocol` library or `zero` binary's own source was
   type-checked at all. Once that was fixed, the binary target reached real source-level
   errors for the first time in this repository's history (as far as this session can
   determine — no `Cargo.lock` was ever committed, and CI's `build` job would have hit the
   identical `ml-kem` failure on every run).
7. **Existing implementation elsewhere that could serve as precedent:**
   `TlsTransport::connect()` (`src/tls_transport.rs:241-286`), implementing the
   `ZeroTransport` trait. It performs almost exactly the connection sequence
   `daemon.rs:4251` needs: branches on whether a pinned cert (`guard_cert_der`/
   `self.cert_der`) is present — TOFU verifier (`TofuVerifier::load_or_create`) if empty,
   pinned `RootCertStore` if not — builds a TLS-1.3-only `rustls::ClientConfig`, connects
   via `TcpStream::connect` + `TlsConnector`, and returns the established stream. The
   branching logic is a structural match for what `daemon.rs`'s call site expects.
8. **Smallest possible fix, if this were to be fixed:** *not* calling
   `TlsTransport::connect()` directly (see the TLS-specific analysis below for why) —
   instead, a small free function in `tls_transport.rs` that performs the same
   connect-and-branch sequence already implemented inside `TlsTransport::connect` (lines
   246-280) but returns the raw `tokio_rustls::client::TlsStream<TcpStream>` instead of
   boxing it into `Box<dyn TransportConn>`, so `daemon.rs`'s existing
   `tokio::io::split(tls_stream)` call continues to work unmodified. This reuses the
   existing TOFU/cert-pinning/ALPN/TLS-1.3-only logic verbatim; only the return shape
   differs from `TlsTransport::connect`.
9. **Would the fix:**
   - change runtime behavior? **Yes, in one sense** — this code path currently cannot run
     at all (compile failure); fixing it makes `build_one_circuit_tls` actually executable
     for the first time. It would not change *what* the TLS connection does once
     established (same TOFU/pinning logic, reused verbatim).
   - alter a V3 protocol invariant? No — this path is exclusively the **legacy**
     `MSG_HANDSHAKE_PQ`/`MSG_HANDSHAKE_PQ_AUTH` protocol, not the V3 `WireCell`/
     `handshake_engine` path.
   - change transport architecture? **See dedicated analysis below — no, but only if
     implemented as a free function bypassing `ZeroTransport`/`TransportConn` entirely.**
   - wire a previously unwired subsystem? No — `build_one_circuit_tls` is already called
     live from `daemon.rs:1982-1992` (per the independent audit, §7, §12); this fix would
     not add a new caller, only let an existing caller's target actually compile.
   - or merely make existing intended code compile? Yes, in the narrow sense that the call
     site and its surrounding ~80 lines of protocol logic already exist and are clearly
     structured as complete, working code apart from this one missing function — but
     writing the function body itself is new code, even though it would reuse an existing
     pattern rather than invent one.
10. **Recommended classification: DEFER TO LATER TRANSPORT INTEGRATION** (see dedicated
    analysis immediately below for the reasoning).

#### Dedicated TLS analysis (as requested)

**Can this be resolved with a narrow adapter over `TlsTransport::connect()`/`TransportConn`,
without changing the transport architecture? No.**

- `TransportConn`'s entire API surface is:
  ```rust
  async fn send_cell(&mut self, cell: &[u8; CELL_TOTAL_LEN]) -> Result<(), TransportError>;
  async fn recv_cell(&mut self) -> Result<[u8; CELL_TOTAL_LEN], TransportError>;
  async fn close(&mut self) -> Result<(), TransportError>;
  fn peer_addr(&self) -> SocketAddr;
  ```
  Every read/write on the connection is fixed at exactly `CELL_TOTAL_LEN` = 1320 bytes —
  this is the trait's entire reason for existing (per its own doc comment: "moving exact
  1320 B `WireCell` units"). It has no method exposing a raw byte stream, and no way to
  send or receive anything of a different length.
- `daemon.rs:4251`'s surrounding handshake code needs to send/receive **variable-length**
  legacy protocol messages (observed lengths in the existing code: a `HS_AUTH_REQ_LEN`-sized
  request, a `HS_AUTH_RESP_LEN` = 1449-byte response, parsed via raw byte-offset slicing —
  none of which is 1320 bytes). This is a hard, structural mismatch: no wrapper, adapter, or
  downcast over `TransportConn` can produce arbitrary-length reads/writes from an interface
  that is contractually fixed-width by design.
- The only way to reconcile them without touching the `TransportConn`/`ZeroTransport` trait
  definitions themselves (which **would** be a transport-architecture change, explicitly out
  of scope) is to bypass the trait entirely for this call site — i.e., write a free function
  that performs the raw TCP+TLS connect independently of `ZeroTransport`, returning a raw
  stream. That function would not be an "adapter" over the existing abstraction in any
  meaningful sense; it would be a second, parallel connection-establishment path that never
  touches `TransportConn`/`ZeroTransport` at all, existing purely to serve the legacy
  handshake's raw-byte-stream needs.
- Since (a) modifying the trait to expose raw stream access changes the Phase-4 transport
  architecture, and (b) writing a second, parallel non-trait connection path is new code
  whose only justification is bridging two protocol generations (V3's fixed-cell abstraction
  vs. the legacy handshake's raw framing) — a decision about the shape of that bridge is
  exactly the kind of thing that should not be made silently inside a build-restoration pass.

**Classification confirmed per the instruction's own fallback: DEFER TO LATER TRANSPORT
INTEGRATION.**

---

### Root cause B — `ReputationStore::record_handshake_err` does not exist

1. **Exact compiler error:**
   ```
   error[E0599]: no method named `record_handshake_err` found for mutable reference `&mut ReputationStore` in the current scope
      --> src/daemon.rs:3837:25
   3837 |                     rep.record_handshake_err(&hop_addr_str);
        |                         ^^^^^^^^^^^^^^^^^^^^
   ```
   (repeated identically at `src/daemon.rs:4180:21`.)
2. **Exact file + line:** `src/daemon.rs:3837` and `src/daemon.rs:4180`.
3. **Current code path:** both call sites are inside V3 handshake-attempt error branches —
   `daemon.rs:3837` is inside `build_one_circuit_v3` (`daemon.rs:4111`, the strict,
   fail-closed V3-only circuit builder the independent audit flagged as **dead code with
   zero callers**, §16, §20, §24, §28), directly next to the comment "FAIL CLOSED: V3
   handshake failure MUST NOT automatically fall back to V2." `daemon.rs:4180` is a second,
   structurally similar V3 handshake-failure branch.
4. **Why this is a build defect rather than an intentional architecture boundary:** the
   method is called consistently, by the same name, at 2 sites, immediately following a
   design comment explaining its purpose (penalize the node for a failed handshake) — this
   reads as a deliberate, intended API that was simply never added to `ReputationStore`,
   not a stale reference to something renamed or removed. Its exact success-case sibling,
   `record_handshake_ok`, exists and is called at 5 other sites in the same file
   (`daemon.rs:3815,4076,4166,4450,4679`).
5. **Did this exist before R0?** Yes — present in `daemon.rs` at the audited baseline
   commit `4315007`, unrelated to any fix in §1.
6. **Why was it hidden previously?** Same reason as Root Cause A — the binary target was
   never reached by a successful build before this session.
7. **Existing implementation elsewhere that could serve as precedent:**
   `ReputationStore::record_handshake_ok` (`src/reputation.rs:283-291`):
   ```rust
   pub fn record_handshake_ok(&mut self, node_id: &str) {
       self.adjust(node_id, DELTA_HANDSHAKE_OK);
       self.touch(node_id);
       eprintln!("[reputation] {} handshake_ok score={:.1}", node_id, self.score(node_id));
   }
   ```
   and the structurally similar failure-side methods `record_circuit_failure`
   (`DELTA_CIRCUIT_FAIL = -10.0`) and `record_timeout` (`DELTA_TIMEOUT = -5.0`) — but there
   is **no existing `DELTA_HANDSHAKE_FAIL`/`DELTA_HANDSHAKE_ERR` constant** anywhere in
   `reputation.rs`. The structural pattern is clear; the specific penalty magnitude is not
   documented anywhere and would have to be chosen.
8. **Smallest possible fix, if this were to be fixed:** two options exist, of different
   character:
   - **(i) Add a new `record_handshake_err` method** mirroring `record_handshake_ok`'s
     shape, using a new constant (e.g. `DELTA_HANDSHAKE_FAIL`) — requires picking a
     numeric penalty value not specified anywhere.
   - **(ii) Point the two call sites at an existing method** (`record_circuit_failure` or
     `record_timeout`) instead of inventing a new one — zero new lines in `reputation.rs`,
     but silently relabels what actually happened (a handshake error, not a circuit failure
     or a timeout) under an existing metric, and applies that existing metric's penalty
     magnitude (-10.0 or -5.0) instead of a value calibrated for this specific event.
     This is a *smaller* diff but is not obviously a *more correct* fix — it changes which
     existing behavior gets triggered, not just make-it-compile.
9. **Would the fix:**
   - change runtime behavior? Yes for either option — currently `build_one_circuit_v3`
     cannot compile at all (so this specific reputation-tracking effect has never run);
     either option would make it run, with different reputation-score consequences (i) a
     new, uncalibrated penalty, or (ii) an existing, differently-calibrated penalty applied
     under a different label.
   - alter a V3 protocol invariant? No — reputation scoring is advisory input to path
     selection weighting, not a protocol/wire-format invariant.
   - change transport architecture? No.
   - wire a previously unwired subsystem? Partially relevant: `build_one_circuit_v3`
     itself is the dead, zero-caller strict V3 builder the independent audit identified as
     the fix for the L3/L4 silent-downgrade problem (§20, §24) — fixing *this* compile
     error does not add a caller to `build_one_circuit_v3` and does not wire it in; it only
     lets that already-dead function's own body compile.
   - or merely make existing intended code compile? Option (i) is the closer of the two to
     "merely compile" in spirit (preserves the evident intent — a distinct handshake-failure
     signal) but requires a genuinely new, uncalibrated number. Option (ii) requires zero
     new code but changes which existing signal fires.
10. **Recommended classification: DEFER TO LATER RUNTIME PHASE.** Not because it is risky
    in the way the TLS issue is (no transport-architecture question here), but because
    picking a penalty value — or deciding to relabel an existing metric instead — is a
    reputation/scoring policy decision, and R0's mandate is build restoration via
    compatibility-preserving fixes, not new policy choices, however small.

---

### Root cause C — `transport::self_test` does not exist

1. **Exact compiler error:**
   ```
   error[E0425]: cannot find function `self_test` in module `transport`
      --> src/main.rs:222:27
   222 |             if transport::self_test() {
       |                           ^^^^^^^^^ not found in `transport`
   ```
   (repeated identically at `src/main.rs:247:27`.)
2. **Exact file + line:** `src/main.rs:222` and `src/main.rs:247`.
3. **Current code path:** the `zero transport` CLI subcommand (`main.rs`'s
   `Some("transport") => { ... }` match arm) — a manually-invoked diagnostic command,
   printing a "Pluggable Transport Self-Test" banner and, on success, a summary of the four
   transport modes (raw / obfs4-lite / tls-cover / http-cover). It is **not** part of any
   runtime circuit-building or handshake path; it only runs when an operator explicitly
   types `zero transport` at a shell.
4. **Why this is a build defect rather than an intentional architecture boundary:** the
   surrounding `println!` output already assumes a boolean self-test result exists
   ("✓ All transports PASSED" / "✗ Transport self-test FAILED") — this is scaffolding for a
   function that was apparently planned but never written, not a deliberately-absent
   feature (there is no `#[cfg(...)]` gate, no comment indicating "not yet implemented,"
   and the sibling `Some("sphinx")` arm two cases later does have a working
   `sphinx::self_test()` to call, at `main.rs:247`'s twin, `sphinx::self_test()` a few lines
   below — visually reinforcing that this is a parallel, intended-but-missing counterpart).
5. **Did this exist before R0?** Yes — present in `main.rs` at the audited baseline commit
   `4315007`, unrelated to any fix in §1.
6. **Why was it hidden previously?** Same reason as Root Causes A and B.
7. **Existing implementation elsewhere that could serve as precedent:** `transport.rs`
   already implements complete round-trip pairs for three of the four modes the CLI banner
   advertises: `obfs4_wrap`/`obfs4_unwrap` (`transport.rs:557,581`), `tls_wrap`/`tls_unwrap`
   (`:610,624`), `http_wrap`/`http_unwrap` (`:653,671`) — a self-test could exercise each
   pair with a synthetic payload and assert the round trip matches, entirely with existing
   functions, no new cryptographic or protocol logic. `sphinx::self_test()` (called two
   arms later in the same `main.rs` match) is the closest structural precedent for "a
   CLI-invoked self-test function living in the module it tests."
8. **Smallest possible fix, if this were to be fixed:** a small `pub fn self_test() -> bool`
   in `transport.rs` that calls the three existing wrap/unwrap pairs on a fixed test payload
   and returns whether all round trips succeeded — no new wrap/unwrap logic, purely
   composing already-implemented functions.
9. **Would the fix:**
   - change runtime behavior? Only for the manually-invoked `zero transport` diagnostic
     command itself — no daemon/node/client runtime path calls this function.
   - alter a V3 protocol invariant? No.
   - change transport architecture? No — it would only call existing `wrap`/`unwrap`
     functions, not add, remove, or restructure any transport type.
   - wire a previously unwired subsystem? No.
   - or merely make existing intended code compile? Closest of the three root causes to a
     pure "complete the obviously-intended scaffolding" fix — but it is still a function
     body I would be writing from scratch (composing existing primitives), not a symbol
     correction.
10. **Recommended classification: DEFER TO LATER RUNTIME PHASE**, for consistency with
    Root Causes A and B and with this checkpoint's explicit "do not fix" instruction — but
    noted as the lowest-risk of the three (diagnostic-only, no runtime circuit/handshake
    path touches it) if a future phase wants to triage by risk.

---

## 4. Classification

| Root cause | Classification |
|---|---|
| A — `tls_transport::connect_tls_guard` missing | **DEFER TO LATER TRANSPORT INTEGRATION** |
| B — `ReputationStore::record_handshake_err` missing | **DEFER TO LATER RUNTIME PHASE** |
| C — `transport::self_test` missing | **DEFER TO LATER RUNTIME PHASE** |

None of the three is classified **SAFE R0 MECHANICAL FIX** — each requires writing a new
function body (even where an existing pattern can be closely followed), which is
qualitatively different from every fix already applied in §1 (all of which were symbol
corrections, missing declarations, or trait/derive additions with no new logic). None is
classified **REQUIRES ARCHITECTURAL DECISION** in the big-picture sense (no fix here
touches V3 wire format, cryptography, or privacy-level topology) — Root Cause A comes
closest to that tier because of the transport-abstraction mismatch, which is why it gets
its own dedicated analysis above rather than a routine deferral.

---

## 5. Recommended Next Action

R0, strictly construed as "get `cargo check`/`cargo build` to pass for the whole
workspace," cannot be fully closed without a decision on at least Root Cause A (the other
two are lower-stakes and could plausibly be resolved inside a tightly-scoped R0 extension
if that is preferred). Suggested options, for the user to choose from:

1. Authorize small, precedent-following fixes for Root Causes B and C now (both are
   diagnostic/scoring-adjacent, touch no protocol/transport invariant), and formally defer
   Root Cause A to a dedicated transport-integration phase where the
   `TransportConn`/legacy-handshake mismatch can be resolved deliberately (either by adding
   a raw-stream accessor to the trait, or by a documented, reviewed parallel connect path).
2. Defer all three together, and let R0 close with the honest, current state: library
   compiles clean; binary blocked on 3 named, fully-diagnosed, non-mechanical items.
3. Treat this checkpoint as complete and stop here pending further instruction (no default
   action taken).

No further code changes have been made since the previous checkpoint pause; this report is
read-only analysis plus the three requested command results.

---

## 6. Explicitly Deferred Work

Out of scope for this checkpoint and untouched, discovered only because
`cargo test --all-targets`/`cargo clippy` reach further than plain `cargo check`:

- **`zdil/privacy_filter.rs`'s own test module** (22 errors under `cargo test`): tries to
  partially move fields out of `RawHandshakeObservation` via `{ ..Default::default() }`
  struct-update syntax, which Rust forbids because the type implements `Drop` (by design,
  for its zeroize-on-drop property). Pre-existing test-code bug, unrelated to §1's fixes.
- **`tests/phase6_traffic_shaping_tests.rs`** (8 errors): imports a nonexistent crate
  `zero_protocol_web` — the same defect class the independent audit already documented for
  `tests/phase1a_zdil_types_tests.rs` (§13, §21), now confirmed in a second file.
- **55 pre-existing compiler warnings** in the library target (unused imports, deprecated
  `chacha20::cipher::Array::from_slice` calls, dead code in `directory.rs` and
  `zdil/memory.rs`) — none touched, per "do not modify unrelated code."
- Everything already catalogued as unwired/not-runtime-verified in
  `docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md` remains exactly as that
  document describes; nothing in this checkpoint's fixes changes any runtime-wiring finding
  from that audit. In particular: ZDIL remains completely unwired from production (§13);
  L3/L4's forced legacy-TLS primary circuit (§12) is unchanged; the persisted-guard
  PQ-capability loss (§5) is unchanged; the silent 0x31→0x30 authentication downgrade
  (§18) is unchanged. This checkpoint is exclusively about *compiling*, not about any of
  the runtime-behavior findings in the independent audit.
