# 06 — Test Gap Analysis

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31

---

## 1. What exists

| Measure | Value | Evidence |
|---|---:|---|
| `#[test]` functions | 1,934 | Repository count across `src/` and `tests/` |
| `#[tokio::test]` functions | 58 | As above |
| **Total tests** | **1,992** | |
| Integration test files | 84 | `tests/*.rs` |
| Integration test lines | 26,250 | |
| In-`src` test scaffolds | 4 files, 3,470 LoC | `deep_tests.rs`, `level_tests.rs`, `alpha_validation.rs`, `network_validation.rs` |

**The suite is large.** Volume is not the problem.

---

## 2. The central finding

**The Phase 1 audit established that a 2,294-case suite failed to detect the three most severe defects
in the system, because no test asserted the invariant each violated.** The suite has not changed shape
since.

| Check | Result |
|---|---|
| Test files named for an EDS requirement | **0 of 84** |
| Tests named for a compliance test ID (`EDS-nnn·Tnn`) | **0** |
| Tests named for an invariant (`INV-*`) | **0** |
| Regression anchors present as an identifiable suite | **0 of 10** |
| Wire-length invariance assertion | **VERIFIED ABSENT** — this is why `ZP-C-01` survived |

Test file naming is release-phase oriented (`beta_phase1_tests.rs`, `release10b_*`, `pc2_hardening_*`).
That is a reasonable historical scheme and it is **not mappable to the frozen architecture**. Conformance
progress cannot be computed from it.

---

## 3. Gaps by test class

### 3.1 Unit testing — **adequate volume, wrong targets**

Present in most modules. **Gap:** no unit test asserts an invariant by name. Coverage is measured in
lines, which the Phase 1 audit showed does not detect the defect class that matters.

### 3.2 Integration testing — **present**

84 files, 26,250 lines. **Gap:** organised by release phase, not by subsystem or requirement.

### 3.3 Compliance testing — **VERIFIED ABSENT**

**0 of 125 compliance tests exist as identifiable, verdict-producing tests.**

| Suite | Required | Present |
|---|---:|---:|
| EDS-001 | 14 | 0 |
| EDS-002 | 11 | 0 |
| EDS-003 | 10 | 0 |
| EDS-004 | 12 | 0 |
| EDS-005 | 11 | 0 |
| EDS-006 | 13 | 0 |
| EDS-007 | 14 | 0 |
| EDS-008 | 12 | 0 |
| EDS-009 | 11 | 0 |
| OBS | 7 | 0 |
| INST | 10 | 0 |
| **Total** | **125** | **0** |

Some behaviour these tests would cover is likely exercised incidentally by existing tests. That is not
compliance evidence: a compliance test produces a **verdict against a named requirement**, and no
existing test does.

### 3.4 Regression anchors — **VERIFIED ABSENT**

| Anchor | Encodes | Present |
|---|---|---|
| EDS-001·T01 | Packet size varies by hop | **No** |
| EDS-002·T03 | Handshake falls back | **No** |
| EDS-003·T01 | Reply bytes identical per link | **No** |
| EDS-006·T01 | Emission depends on real traffic | **No** |
| EDS-006·T02 | Arrival→emission edge exists | **No** |
| EDS-007·T01 | Containment does not survive termination | **No** |
| EDS-008·T01 | Relay retains linkage state | **No** |
| EDS-008·T03 | Replay memory scales with sessions | **No** |
| EDS-009·T01 | Policy diverges between datapaths | **No** |
| EDS-009·T06 | Attribute allocation sequential | **No** |

**All ten confirmed defects are live in code and untested.** Nothing currently detects a regression, and
nothing will detect the fix.

### 3.5 Fuzzing — **VERIFIED ABSENT**

| Check | Result |
|---|---|
| `fuzz/` directory | **Absent** |
| `cargo-fuzz` / `arbitrary` in `Cargo.toml` | **Absent** |
| Fuzz job in CI | **Absent** |

Required targets, none of which exist: Sphinx processing, PQ Sphinx, four handshake parsers, DHT RPC,
gossip, `.zero` records, HS descriptors, morphing unwrap, obfs4 decode, SOCKS5, IP packet parser,
userspace TCP state machine, cert/CSR parse.

**This is the most consequential test gap.** The repository has 318 `unwrap()` calls and `sphinx.rs`
alone carries 30 asserts, 9 `panic!`, and 16 `expect` on a network-reachable path. Fuzzing is the
technique that finds this class, and it has never been run.

### 3.6 Property testing — **VERIFIED ABSENT**

No `proptest` or `quickcheck` dependency. Required properties: Sphinx build→process round-trip for
arbitrary paths; filler determinism; replay window semantics under arbitrary sequences; record
canonicalisation round-trip.

### 3.7 Performance testing — **VERIFIED ABSENT**

No `benches/`, no `criterion`. **Zero of nine benchmark families exist.** No baseline has been captured,
so regression cannot be detected and the ladder parameters (a Phase 5.5 gate) cannot be measured.

### 3.8 Security testing — **largely absent**

| Type | Status |
|---|---|
| Adversarial peer harness | **VERIFIED ABSENT** |
| Fuzzing | **VERIFIED ABSENT** |
| Constant-time / timing analysis | **VERIFIED ABSENT** |
| Endpoint exposure probing | **VERIFIED ABSENT** |
| KAT vectors for primitives | `kx_kat_tests.rs` present — **partial** |

`kx_kat_tests.rs` is the one positive: key-exchange known-answer tests exist.

### 3.9 Statistical testing — **VERIFIED ABSENT**

Six invariants can only be verified statistically (INV-COVER-01/02/03/04, INV-WIRE-01, INV-EXIT-02). No
statistical test with sample size and confidence bounds was found.

### 3.10 Interoperability — **partial**

CI runs tests on Linux and Windows. **Gap:** no version-floor enforcement test; no third platform.

---

## 4. Coverage summary

| Class | Volume | Conformance value |
|---|---|---|
| Unit | High (1,992) | **Low** — no invariant assertions |
| Integration | High (84 files) | **Low** — not requirement-mapped |
| Compliance | **0** | **None** |
| Regression anchors | **0** | **None** |
| Fuzzing | **0** | **None** |
| Property | **0** | **None** |
| Performance | **0** | **None** |
| Security | Minimal | **Very low** |
| Statistical | **0** | **None** |

**Testing coverage against the frozen architecture: ~5%.**

The gap between 1,992 tests and 5% conformance coverage is the finding. The suite tests the
implementation as built; it does not test the implementation against the architecture.

---

## 5. Recommended order

1. **Compliance harness** — 125 named tests with verdicts. Without it nothing else is measurable.
2. **Ten regression anchors** — must fail at entry, proving they detect the live defects.
3. **Fuzzing** — highest-yield security testing; addresses the 318-`unwrap` surface.
4. **Statistical tests** — the only way to verify the cover-traffic invariants.
5. **Benchmark harness** — baselines before any change, or regression is undetectable.
6. **Adversarial harness** — every register finding becomes a case.
7. **Property tests** — round-trip and determinism invariants.

Items 1 and 2 are prerequisites for measuring every other item in the programme.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial gap analysis. |
