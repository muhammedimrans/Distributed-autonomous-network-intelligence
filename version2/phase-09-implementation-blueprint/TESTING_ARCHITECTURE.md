# Testing Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** `phase-05-engineering-program/TESTING_STRATEGY.md`, `CICD_DESIGN.md`

---

## 1. The governing finding

The Phase 1 audit established that a **2,294-case suite failed to detect the three most severe
defects in the system**, because no test asserted the invariant each violated.

```mermaid
flowchart LR
    V["1,992 tests exist"] --> C["0 named an EDS requirement"]
    C --> R["0 named an invariant"]
    R --> O["Conformance was unmeasurable"]
    O --> W0["Wave 0 built the apparatus"]
    classDef bad fill:#fdecea,stroke:#b3261e
    class C,R,O bad
```

**Coverage is measured by invariant assertion, not by line count.** Line coverage is reported
for trend information and is deliberately **not gated** — gating on it would repeat the error
the audit identified.

## 2. Test classes

```mermaid
flowchart TB
    subgraph PM["Per merge"]
        U[Unit] & I[Integration] & CT["Compliance — subsystem subset"] & RA["Regression anchors"] & FZ[Fuzzing]
    end
    subgraph PP["Per phase"]
        S[System] & PF[Performance] & ST[Stress] & FI["Fault injection"] & IO[Interoperability]
    end
    subgraph NI["Nightly"]
        AD["Adversarial peers"] & SS["Statistical invariants"] & BM[Benchmarks]
    end
    PM --> PP --> NI
```

| # | Class | Gate | Status |
|---|---|---|---|
| 1 | Unit | Per merge | ✅ 1,992 tests |
| 2 | Integration | Per merge | ✅ 86 files |
| 3 | System | Per phase | ❌ |
| 4 | **Protocol compliance** | Per merge | ⚠️ 125 registered, **0 written** |
| 5 | **Regression anchors** | Per merge — **non-waivable** | ✅ 11 present, 1 passing |
| 6 | Performance | Per phase | ❌ no `benches/` |
| 7 | Stress | Per phase | ❌ |
| 8 | Fault injection | Per phase | ❌ |
| 9 | Security (fuzz, adversarial, side channel) | Mixed | ⚠️ scaffold only |
| 10 | Interoperability | Per phase | ⚠️ Linux + Windows; **no macOS** |
| 11 | Statistical | Nightly | ❌ |

## 3. Compliance testing

```mermaid
flowchart LR
    REG["Registry — 125 tests<br/>tests/conformance/mod.rs"] --> V{Verdict}
    V --> P[Pass]
    V --> F[Fail]
    V --> NI["NotImplemented<br/>NEVER reported as passing"]
    V --> SK[Skipped]
    V --> AUP["AnchorUnexpectedPass<br/>anchor is mis-specified"]

    N["A harness defaulting to green would make an<br/>unmeasured system look measured — worse than none"]
    NI -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

Verdicts are issued by the **Compliance Engineer**, who must not be the implementer of the
subsystem under test. **A test may not be modified to accommodate an implementation** — the
test derives from an invariant, so a discrepancy is an ARB escalation.

## 4. Regression anchors

```mermaid
stateDiagram-v2
    [*] --> FAILING: anchor written, defect present
    FAILING --> PASSING: remediation lands
    PASSING --> [*]: guard retained against recurrence
    FAILING --> MISSPECIFIED: passes before remediation
    MISSPECIFIED --> FAILING: anchor corrected

    note right of MISSPECIFIED
        An anchor passing early is a defect
        in the ANCHOR, not evidence the
        protocol defect is fixed.
    end note
```

| Anchor | Wave | Current |
|---|---|---|
| EDS-001·T01, 002·T03, 008·T03, 009·T06, 007·T01 | 1 | FAIL |
| EDS-006·T01, 006·T02 | 3 | FAIL |
| EDS-009·T01 | 4 | FAIL |
| EDS-003·T01, 008·T01 | 5 | FAIL |
| OBS-T01 | 0 | **PASS** |

**Rules:** must fail at entry · must pass at Wave 6 · **never** waived, deferred, disabled or
relabelled · all run on every merge once their subsystem's wave opens.

## 5. Fuzzing

```mermaid
flowchart LR
    subgraph T["Targets — fuzz/ (separate workspace, nightly)"]
        F1[sphinx_process] & F2[packet_parse] & F3[ip_packet_parse] & F4[morphing_unwrap] & F5[replay_window]
    end
    SHIM["*_fuzz_entry shims<br/>DO NOT EXIST YET"]
    T -.blocked by.-> SHIM
    CRASH[Any crash] --> RT["Becomes a PERMANENT regression test"]
    classDef warn fill:#fdecea,stroke:#b3261e
    class SHIM warn
```

**Against 318 `unwrap()` calls, fuzzing is the highest-yield security testing available and it
has never executed.** The shims must be thin wrappers over the real parse paths — not
reimplementations, or the fuzzer tests nothing.

**Note:** the Phase 7 claim that `sphinx.rs` carried a panic surface was **retracted** — all 39
constructs were in `#[cfg(test)]`. Verify per-module before assuming work is needed.

## 6. Adversarial harness

Every finding in the Verified Findings Register becomes a case.

| Behaviour | Verifies |
|---|---|
| Drop selectively | Fail-closed recovery; no protection reduction |
| Replay captured packets | INV-TIME-01, INV-TIME-02 |
| Tag payloads mid-path | INV-PKT-03 — detection at terminus only |
| Serve unsigned / stale / divergent membership | INV-TRUST-01, INV-TRUST-02, INV-TRUST-06 |
| Suppress the authenticated handshake | INV-AUTH-01 — no fallback |
| Send low-order key material | INV-IMPL-02 — no termination |
| Flood handshakes from spoofed sources | INV-AUTH-04 |
| Create many sessions | INV-TIME-02 |
| Suppress cover traffic | Suppression detection |
| Probe as an unauthenticated client | INV-AUTH-05 |

## 7. Statistical testing

Six invariants can only be verified statistically, with recorded sample size and confidence
bounds.

| Invariant | Method |
|---|---|
| INV-COVER-01 | Emission-rate distribution: idle vs saturating — must be indistinguishable |
| INV-COVER-02 | Autocorrelation of emission times — no significant peak |
| INV-COVER-03 | Rung occupancy across levels at equal volume — identical |
| INV-COVER-04 | Transition timestamps vs epoch boundaries; cross-client clustering |
| INV-WIRE-01 | Byte-length equality across hops, path lengths, categories |
| INV-EXIT-02 | Attribute allocation distribution — uniform, not sequential |

## 8. Benchmarks

| Family | Gate |
|---|---|
| B-3 relay per-packet CPU | No regression beyond threshold |
| **B-4 memory under session load** | **Must not scale with sessions — correctness gate** |
| B-7 rejection cost ratio | Invalid rejection orders of magnitude cheaper |
| **B-8 inbound processing** | **Must be O(1) in key count — correctness gate** |
| B-5 overhead ratio | Bounded and documented per rung |
| B-9 lowest-rung viability | Usable on a constrained connection |

**Not gated:** L3/L4 latency (mixing delay is the property), throughput ceiling (bounded by
the rung), circuit build time (bounded by authenticated handshakes). Measured and reported so
the cost is known, never optimised at the expense of the property causing it.

## 9. CI gates

```mermaid
flowchart LR
    S1["1 Hygiene<br/>fmt, clippy, audit, deny<br/>+ architecture-guard<br/>+ log-field-scan"] --> S2
    S2["2 Correctness<br/>unit, integration, panic lints"] --> S3
    S3["3 Conformance<br/>compliance, ANCHORS, invariant coverage"] --> S4
    S4["4 Assurance<br/>fuzz, adversarial, statistical, benchmarks"] --> S5
    S5["5 Artefact<br/>reproducible build, signing, SBOM"]

    classDef pend fill:#fff6e5,stroke:#c8a15a
    class S3,S4,S5 pend
```

**Amber stages are pending.** Five jobs exist in `phase-08-wave0/CI_ADDITIONS.yml` and are
unapplied — the token used lacked `workflow` scope. `architecture-guard` is the only technical
control against drift into the frozen architecture.

## 10. Coverage policy

| Measure | Requirement |
|---|---|
| **Invariant assertion coverage** | **43 / 43 — the binding measure** |
| Compliance test execution | 125 / 125 |
| Regression anchors | 11 / 11 |
| Fuzz crash count | 0 |
| Line coverage | Reported, **not gated** |

## 11. Current position

| Class | Volume | Conformance value |
|---|---|---|
| Unit, integration | High (1,992) | **Low** — no invariant assertions |
| Compliance | 0 written | **None** |
| Anchors | 11 present | **High** — 1 passing |
| Fuzzing, property, performance, statistical | 0 | **None** |

**Testing coverage against the frozen architecture: ~5%.** The gap between 1,992 tests and 5%
is the finding: the suite tests the implementation as built, not against the architecture.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial testing architecture. |
