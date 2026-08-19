# Pre-Commit Scope Audit — C3-2 (ML-KEM-768 Relay Capability Lifecycle)

**Read-only audit. No source file was modified while producing this
document. Nothing committed, nothing pushed, no Critical 3 stage beyond
C3-2 begun.**

Baseline: `HEAD` = `0d2705987847a08785583893f3ff7f082a717d73`
("refactor(privacy): retire legacy L4 profile"). C3-2 is implemented in the
working tree but **not staged, not committed**. Governing documents
consulted: `docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` (the
task cited it as `CRITICAL3_RUNTIME_SELECTION_PLAN.md`; the file that
exists in the repository is `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` — read
under the assumption these name the same document, noted here rather than
silently substituted), `CRITICAL3_ARCHITECTURE_DECISIONS.md`,
`C3-2_MLKEM_RELAY_CAPABILITY_COMPLETION_REPORT.md`,
`V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`.

---

## 1. Files changed

```
$ git status --porcelain
 M src/crypto.rs
 M src/dirauth/mod.rs
 M src/directory.rs
 M src/lib.rs
 M src/main.rs
 M src/node_install.rs
?? docs/migration/C3-2_MLKEM_RELAY_CAPABILITY_COMPLETION_REPORT.md
?? docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
?? src/dirauth/intake.rs
?? src/relay_publish.rs
?? tests/c3_2_mlkem_relay_capability_tests.rs

$ git diff --stat
 src/crypto.rs       |   1 +
 src/dirauth/mod.rs  |   2 +
 src/directory.rs    | 165 +++++++++++++++++++++++++++++++++++++++++++++++++++-
 src/lib.rs          |   1 +
 src/main.rs         |   1 +
 src/node_install.rs |  83 ++++++++++++++++++++++++--
 6 files changed, 248 insertions(+), 5 deletions(-)
```

Two new source files (`src/relay_publish.rs` 270 lines, `src/dirauth/intake.rs`
108 lines), one new test file (`tests/c3_2_mlkem_relay_capability_tests.rs`
424 lines), one new doc (the C3-2 completion report itself).
`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` is a **pre-existing
untracked planning document that predates C3-2** (produced before C3-1's
planning phase, confirmed by its own header: "Baseline: working tree clean
at commit `cbf809adee...`" — a commit two revisions before C3-2's own
baseline). It is not a C3-2 artifact and was correctly excluded from the
C3-1 commit for the same reason; it remains untracked and is **not**
recommended for staging as part of a C3-2 commit either — see §3.

`git diff --check` — **clean, zero whitespace errors.**

## 2. Hunk-by-hunk classification

| File | Hunk | Classification |
|---|---|---|
| `src/crypto.rs` | `+pub const MLKEM768_DK_SIZE: usize = 2400;` | **1. C3-2 ML-KEM relay capability** — named constant for a pre-existing magic-number `2400` used at `node_loop.rs:248`; that call site itself was **not** touched. |
| `src/dirauth/mod.rs` | `+pub mod intake;` / `+pub use intake::{ingest_relay_descriptor, IntakeError};` | **1. C3-2** — module registration for the new DirAuth-intake module. |
| `src/lib.rs` | `+pub mod relay_publish;` | **1. C3-2** — module registration (lib crate). |
| `src/main.rs` | `+mod relay_publish;` | **1. C3-2** — module registration (bin crate; this repository compiles the lib and bin as two independent crates with parallel `mod` trees — confirmed necessary by a real `E0433 unresolved import` on `cargo check --bin zero` until this line was added). |
| `src/node_install.rs` | `NodeIdentity` gains `ml_kem_768_pk`/`ml_kem_768_sk` (`#[serde(default)]`) | **1. C3-2** — identity fields. |
| `src/node_install.rs` | `protect_or_plaintext`/`decode_node_secret_key_hex` refactored to delegate to new variable-length siblings `protect_or_plaintext_bytes`/`decode_node_secret_bytes_hex` | **1. C3-2** — additive generalization; the two original 32-byte functions keep their exact signature and behavior, now implemented via the new sibling. No call site of either original function changed behavior (verified: `legacy_ed25519_x25519_identity_shape_is_unaffected` test, §4 IDENTITY below). |
| `src/node_install.rs` | `generate_identity()` gains ML-KEM-768 generation + explicit zeroize of the raw `dk` buffer | **1. C3-2**. |
| `src/node_install.rs` | `print_install_summary()` gains an `ML-KEM-768 : ...` line | **1. C3-2** — cosmetic/informational, no behavior change. |
| `src/node_install.rs` | `install_node()`'s `NodeConfig` construction carries the two new fields through | **1. C3-2**. |
| `src/node_install.rs` | `install_node()` step 8 (new): calls `relay_publish::build_self_descriptor` + `write_self_descriptor`, step "8. Print summary" renumbered to "9." | **1. C3-2** — publication wiring. |
| `src/directory.rs` | `RemoteNode::is_v3_capable()` (new method) | **1. C3-2**. |
| `src/directory.rs` | `validated_ml_kem_768_hex()` (new fn) + its one call site inside `nodelist_from_consensus` (`r.onion_keys.ml_kem_768.clone()` → `validated_ml_kem_768_hex(&r.onion_keys.ml_kem_768)`) | **1. C3-2** — the only behavior-affecting production-code hunk in this file; scoped to §5/§6 below. |
| `src/directory.rs` | New `#[cfg(test)] mod c3_2_relay_publish_to_consensus_tests` (2 tests) | **2. C3-2 test**. |
| `src/relay_publish.rs` (whole file) | Module + 4 inline tests | **1. C3-2 ML-KEM relay capability** (production code) / **2. C3-2 test** (its `#[cfg(test)]` section). |
| `src/dirauth/intake.rs` (whole file) | Module + 3 inline tests | **1. C3-2** / **2. C3-2 test**. |
| `tests/c3_2_mlkem_relay_capability_tests.rs` (whole file) | 18 tests | **2. C3-2 test**. |
| `docs/migration/C3-2_MLKEM_RELAY_CAPABILITY_COMPLETION_REPORT.md` | New file | **3. C3-2 documentation**. |
| `docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` | Untracked, pre-existing | **4. R0/Critical 1/2/C3-1 carryover** (predates C3-2; not produced by this task). |

No hunk in the diff falls into class **5. UNEXPECTED / UNRELATED.**

## 3. Scope violations

**None found.**

Explicitly checked and confirmed empty (`git diff --stat` on each):
`src/daemon.rs`, `src/node_ads.rs`, `src/guard.rs`, `src/path_selection.rs`,
`src/privacy.rs`, `src/level_tests.rs`, `src/deep_tests.rs`, `src/zdil/`
(entire directory), `src/wire_cell.rs`, `src/onion_fwd.rs`,
`src/onion_bwd.rs`, `src/transport.rs`, `src/tls_transport.rs`,
`src/quic_transport.rs`, `src/transport_selector.rs`, `src/dirauth/vote.rs`,
`src/dirauth/consensus.rs`, `src/descriptor.rs`, `document/decisions/`.

`grep -c "require_v3"` over the full diff and over all three new files: **0
matches everywhere.**

The one item worth flagging as a **process note, not a scope violation**:
`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` remains untracked in the working
tree. It is not part of C3-2 and was intentionally excluded from the C3-1
commit for the identical reason (see `C3-1_L4_RETIREMENT_COMPLETION_REPORT.md`'s
own commit history). If/when C3-2 is committed, this file should again be
left out of the `git add`, exactly as it was for C3-1's commit.

## 4. Test evidence

All tests recompiled fresh (`cargo build --lib`) and run directly against
the built rlib (the established technique for this repository, since
`cargo test`/`cargo check --tests` remain blocked by the documented
pre-existing baseline):

| Suite | Result |
|---|---|
| C3-2 (`tests/c3_2_mlkem_relay_capability_tests.rs`) | **18/18 passing** |
| Critical-1 (`tests/sec_downgrade_01_handshake_tests.rs`) | **13/13 passing** |
| Critical-2 (`tests/sec_downgrade_02_privacy_log_tests.rs`) | **10/10 passing** |
| C3-1 (`tests/c3_1_l4_retirement_tests.rs`) | **9/9 passing** |
| **Total** | **50/50 passing, 0 failed** |

Inline `#[cfg(test)]` tests (`relay_publish.rs` ×4, `dirauth/intake.rs` ×3,
`directory.rs`'s new module ×2 — 9 additional tests, not independently
runnable outside the full crate build per the established methodology)
remain compile-verified via the error-count-delta method: identical
pre-existing error counts before and after, confirmed in §5.

### IDENTITY — specifically verified

- `NodeIdentity` has `ml_kem_768_pk`/`ml_kem_768_sk`, both `#[serde(default)]`
  → pre-C3-2 `node.toml` still loads (`pre_c3_2_node_toml_without_ml_kem_fields_still_loads`, passing).
- Key generation is real and fresh per call (`ml_kem_key_generation_produces_correct_length_real_keys`,
  `ml_kem_key_generation_is_fresh_every_call`, passing) — uses
  `crypto::pq_generate_keypair()`, the same primitive the V3 handshake
  itself uses.
- Persistence/reload is byte-exact (`key_persistence_and_reload_preserve_the_same_identity`, passing).
- Zeroization: `generate_identity()` explicitly calls `pq.dk.zeroize()` on
  the raw decapsulation-key buffer immediately after it is wrapped for
  storage (`node_install.rs`, confirmed in diff §2).
- Existing Ed25519/X25519 identity semantics unchanged: verified by
  `legacy_ed25519_x25519_identity_shape_is_unaffected` (passing) and by
  direct diff inspection — no existing field's generation, format, or
  loading logic line was modified, only new lines added around them.

### DESCRIPTOR — specifically verified

- `relay_publish.rs` builds a `RelayDescriptor` using the *existing*,
  unmodified `descriptor.rs` schema and `RelayDescriptor::sign`/`verify` —
  **no duplicate or competing descriptor format was introduced.**
  `git diff --stat -- src/descriptor.rs` is empty.
- Descriptor serialization: `descriptor_json_round_trip_preserves_ml_kem_768`
  (passing) — JSON round trip preserves the real key.
- Signature coverage: `descriptor_signature_covers_the_ml_kem_field` (passing)
  — swapping `onion_keys.ml_kem_768` post-signing invalidates `verify()`.
- No placeholder/test key in production construction:
  `build_self_descriptor` fails closed (`MissingMlKem768`) when
  `identity.ml_kem_768_pk` is empty rather than defaulting to zero bytes;
  `descriptor_contains_real_ml_kem_768_capability` explicitly asserts the
  published key is **not** `hex::encode(vec![0u8; 1184])`.

### PUBLICATION — specifically verified

- `install_node()` (the real `zero node install` implementation,
  `node_install.rs`) is the exact call site: step 8, immediately after
  timer-unit setup and before the install summary is printed (diff §2
  above, `git diff -- src/node_install.rs` lines ~538-561).
- **This is local descriptor creation only** — `write_self_descriptor`
  writes `descriptor.json` to the local config directory
  (`node_install::config_dir()`, same directory as `node.toml`). No socket,
  HTTP client, or any network call is made by `relay_publish.rs` — confirmed
  by direct inspection of the file (`grep -n "reqwest\|UdpSocket\|TcpStream\|connect(" src/relay_publish.rs` → no matches) and by the module's own doc
  comment, which states explicitly that no network channel is implemented.
- **No claim of network publication to a DirAuth exists anywhere in the
  code or its comments.** The module doc comment in `relay_publish.rs` and
  §"the one unavoidable scope finding" in the completion report both state
  the opposite explicitly: no such channel exists in this repository, and
  building one was out of scope. `grep -rn "DirAuth" src/relay_publish.rs`
  shows only prose describing what is *not* implemented.

### DIRAUTH — specifically verified

- `dirauth/intake.rs`'s `ingest_relay_descriptor` takes an already-built
  `RelayDescriptor` and only (a) calls its existing `verify()` method, (b)
  copies fields into the existing `RelayListing` struct
  (`dirauth::vote::RelayListing`, unmodified — `git diff --stat -- src/dirauth/vote.rs`
  empty). No new struct, no new signature scheme, no new serialization
  format.
- `git diff --stat -- src/dirauth/consensus.rs` is empty — the
  vote-aggregation logic that turns `RelayListing`s into a
  `ConsensusDocument` is completely untouched. **No new consensus protocol
  was introduced**, silently or otherwise — `intake.rs` produces exactly
  the same `RelayListing` shape `aggregate()` already consumed before C3-2.
- Ingestion refuses unverified input:
  `ingest_rejects_a_descriptor_whose_ml_kem_key_was_swapped_after_signing`
  and inline `ingest_rejects_unsigned_descriptor` both pass.

### CLIENT — specifically verified

- `directory.rs`'s `validated_ml_kem_768_hex()` only affects the
  `onion_keys.ml_kem_768` → `RemoteNode.ml_kem_768` hand-copy inside
  `nodelist_from_consensus`; every other field/line in that function is
  unchanged (diff §2, one-line substitution).
- `RemoteNode::is_v3_capable()` is a new, additive, unused-by-existing-code
  method — `grep -rn "is_v3_capable" src/*.rs` shows exactly two
  non-test call sites, both inside this task's own new test module
  (`directory.rs`'s `c3_2_relay_publish_to_consensus_tests`). `daemon.rs`'s
  actual eligibility check (`!hop.ml_kem_768.is_empty()`) is untouched.
- `grep -c "require_v3" src/directory.rs` → **0.** No `require_v3` logic
  was added anywhere in this file or any other.

## 5. Build baseline comparison

| Check | Result | vs. baseline |
|---|---|---|
| `cargo check --lib` | 0 errors | **Matches** (baseline: 0). |
| `cargo check --bin zero` | 6 errors — `connect_tls_guard` missing, `transport::self_test` missing ×2, `record_handshake_err` missing ×2, one `E0282` type-annotation cascade | **Matches exactly**, same categories, same count as the documented baseline (unchanged since before C3-1). |
| `cargo test --lib --no-run` | 22 errors | **Matches** the documented lib-test-cfg baseline exactly (3× `merkle_knowledge_root` missing-field in **pre-existing, untouched** `directory.rs` test helpers at lines 1108/1215/1318/1660 — none in this task's own new `doc_with` helper, which explicitly sets `merkle_knowledge_root: None`; 1× `E0369`; 4× `E0509`; 13× `E0560`; 1× `E0599 ForwardRelay`). |
| `cargo test --all-targets --no-run` | Sampled 15 errors in one run (cargo's error reporting under `--all-targets` is nondeterministic in *which* subset of the many broken `tests/*.rs` targets get reported per invocation — already noted as a known characteristic in the C3-1 report) | Every file:line observed (`daemon.rs`, `main.rs`, `tests/phase1c_zdil_privacy_tests.rs`) matches previously-documented pre-existing gaps (ZDIL test-file/API mismatches per `V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md` §13). **Zero errors reference `relay_publish.rs`, `dirauth/intake.rs`, or `c3_2_mlkem_relay_capability_tests.rs`.** |
| `cargo clippy --all-targets --all-features -- -D warnings` | 175 findings | **Matches exactly** the count already documented for this exact invocation in the C3-1 report. **Zero findings in `relay_publish.rs`, `dirauth/intake.rs`, or the new test file.** All `directory.rs`/`crypto.rs` findings individually confirmed pre-existing by line number (§2's dead-code warnings, the 4 `merkle_knowledge_root` sites, one unrelated `match`-vs-`if let` lint at `directory.rs:463`, unrelated deprecated-API lints in `crypto.rs`'s cipher functions far from the one new constant added at the top of that file). |

**No new failure of any kind, in any category, was introduced by C3-2.**

## 6. Security implications

- **No key material weakened or exposed.** The ML-KEM-768 secret
  (decapsulation) key follows the identical at-rest protection path as the
  three existing identity secrets (Argon2id/DPAPI via `key_protect`), and
  its raw in-memory buffer is explicitly zeroized after wrapping — a
  stronger guarantee than the pre-existing `PqKeyPair` type itself provides
  generically (that gap is pre-existing and outside this task's scope;
  `relay_publish.rs`'s own use of the ephemeral raw `Vec<u8>` is limited to
  the single `hex::encode` call needed to place it in the signed
  descriptor content — the public key — never the secret key).
- **No downgrade risk introduced.** `validated_ml_kem_768_hex`'s fail-closed
  behavior for malformed input (treat as absent) matches the *already
  accepted* behavior for a relay with no key at all — it does not create a
  new bypass, and it closes a previously-latent panic risk
  (`ml_kem::Encoded::clone_from_slice` on malformed length) rather than
  opening one. This is a defensive hardening, not a new attack surface.
- **No forged-capability risk.** `ingest_relay_descriptor` refuses any
  descriptor that does not pass `RelayDescriptor::verify()` — a
  DirAuth cannot be tricked into listing a fabricated `ml_kem_768` for a
  relay that never signed it (proven: the swap-after-signing test, §4).
- **No expanded network attack surface.** `relay_publish.rs` performs local
  file I/O only — confirmed by direct grep, no sockets/HTTP anywhere in the
  new module. The absence of a DirAuth submission channel means C3-2 cannot,
  by itself, cause any *new* relay's `ml_kem_768` to become live in a real
  consensus document — it remains inert until that channel is built, which
  is the correct, conservative posture for a capability that isn't yet
  authenticated end-to-end.
- **No `require_v3` enforcement means no availability risk either** — every
  change here is additive/informational; nothing in the existing circuit-
  build or path-selection decision path was altered, so C3-2 cannot cause
  an existing circuit to newly fail or newly downgrade.

## 7. Remaining C3-2 gap

Restated from the completion report, for this audit's own record: **the
network channel a relay would use to submit `descriptor.json` to a DirAuth
does not exist in this repository**, for any descriptor field, and was not
built by C3-2 (confirmed no such code exists anywhere: `grep -rn "submit.*descriptor\|descriptor.*submit" src/*.rs` → no matches outside prose
comments). This was a pre-existing, empirically-confirmed gap
(`CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 3 item 4), not something
C3-2 introduced or was expected to close under its own "do not redesign
V3 / do not invent a new ADR" scope constraint. Until it is built (in-repo
or via separate DirAuth-side tooling, per Decision 3's own open question),
C3-2's descriptor construction/signing/ingestion pipeline is real and
tested but **not yet reachable from a live network consensus round** —
it is proven-correct plumbing waiting on its one remaining, explicitly
out-of-scope link.

## 8. Final recommendation

# SAFE TO COMMIT

Every hunk in the diff classifies as C3-2 production code, C3-2 tests, or
C3-2 documentation (§2) — zero UNEXPECTED/UNRELATED hunks. Zero scope
violations against any protected file or mechanism (§3). 50/50 focused
tests passing across C3-2, Critical-1, Critical-2, and C3-1 (§4), with
identity/descriptor/publication/dirauth/client behavior individually
re-verified against this task's specific checklist. Build and clippy error
counts and categories are identical to the pre-C3-2 baseline in every
invocation (§5) — no new failure anywhere. Security review finds no
weakened key handling, no new downgrade path, no forgeable capability, and
no new network attack surface (§6). The one remaining gap (§7) is
pre-existing, already documented, and honestly restated rather than
concealed — it does not block committing correct, tested, honestly-scoped
code that stops exactly where its own instructions said to stop.

The only actionable note for whoever performs the commit: exclude
`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` from staging (§3) —
it is not a C3-2 artifact, consistent with its exclusion from the C3-1
commit.

---

Not committed. Not pushed. C3-3 not started.
