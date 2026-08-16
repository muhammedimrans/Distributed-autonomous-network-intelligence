# Testing Strategy

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Principle

The Phase 1 audit established that a 2,294-test suite failed to detect the three most severe defects in
the system, because **no test asserted the invariant each violated**. The strategy below is built around
that finding: coverage is measured by *which invariants are asserted*, not by line count.

Every architecture invariant has a verification method stated in `ARCHITECTURE_INVARIANTS.md`. That
method is the test. A subsystem whose invariants have no executing assertion is untested regardless of
its coverage figure.

---

## 2. Test classes

| # | Class | Purpose | Gate |
|---|---|---|---|
| 1 | **Unit** | Component correctness in isolation | Per merge |
| 2 | **Integration** | Cross-component behaviour | Per merge |
| 3 | **System** | End-to-end datapath, all four levels | Per phase |
| 4 | **Protocol compliance** | The 108 EDS compliance tests | Per merge (subsystem subset), per phase (full) |
| 5 | **Regression anchors** | The 10 confirmed-defect tests | Per merge — **non-waivable** |
| 6 | **Performance** | Nine benchmark families | Per phase |
| 7 | **Stress** | Behaviour at and beyond capacity | Per phase |
| 8 | **Fault injection** | Failure paths and fail-closed behaviour | Per phase |
| 9 | **Security** | Fuzzing, adversarial peers, side channels | Per merge (fuzz), per phase (rest) |
| 10 | **Interoperability** | Version-floor enforcement, cross-platform | Per phase |
| 11 | **Benchmarking** | Trend tracking against baseline | Continuous |

---

## 3. Compliance testing

The 108 compliance tests in `CONFORMANCE_TEST_MATRIX.md` are the primary conformance evidence.

- Each test names the requirement it proves and the invariant it verifies.
- Verdicts are issued by the **Compliance Engineer**, who MUST NOT be the implementer of the subsystem
  under test.
- A test may not be modified to accommodate an implementation. Where a test appears wrong, the
  discrepancy is an ARB escalation — the test derives from an invariant.

## 4. Regression anchors

Ten tests encoding confirmed defects. Rules:

1. Each MUST fail at programme entry. An anchor passing at entry is mis-specified and is corrected before
   work begins — it is not evidence of a fixed defect.
2. Each MUST pass at Phase 5.9 exit.
3. None may be waived, deferred past its phase gate, disabled, or amended.
4. All ten run on every merge once their subsystem's phase opens.

## 5. Adversarial testing

A peer harness that behaves maliciously, exercising the threat model directly. Minimum behaviours:

| Behaviour | Verifies |
|---|---|
| Drop packets selectively | Fail-closed recovery; no protection reduction |
| Delay selectively | Mixing effectiveness; no timing-based degradation |
| Replay captured packets | INV-TIME-01, INV-TIME-02 |
| Tag payloads mid-path | INV-PKT-03 — detection at terminus only |
| Serve unsigned membership | INV-TRUST-01 |
| Serve stale or rolled-back membership | INV-TRUST-02 |
| Diverge from other authorities | INV-TRUST-06 — fail closed, no majority selection |
| Suppress the authenticated handshake | INV-AUTH-01 — no fallback |
| Send low-order key material | INV-IMPL-02 — no termination |
| Flood handshakes from spoofed sources | INV-AUTH-04 |
| Create many sessions | INV-TIME-02 — memory independent of session count |
| Suppress cover traffic | Suppression detection |
| Probe as an unauthenticated client | INV-AUTH-05 |

**Every finding in the Verified Findings Register becomes an adversarial test case.** The register is the
specification for this harness.

## 6. Fuzzing

Mandatory per-merge gate on every parser reachable from the network: packet processing, all handshake
messages, membership records, discovery records, reverse traffic, transport framing, and the local
interface.

- Persistent corpus retained across runs
- Structure-aware inputs where the format warrants
- **Every crash becomes a permanent regression test**
- Zero crashes is a merge condition, not a target

## 7. Statistical testing

Several invariants are statistical and cannot be asserted by a single execution.

| Invariant | Method |
|---|---|
| INV-COVER-01 | Emission-rate distribution under idle vs saturating load — must be indistinguishable |
| INV-COVER-02 | Autocorrelation of emission times — no significant periodicity |
| INV-COVER-03 | Rung occupancy across levels at equal volume — must be identical |
| INV-COVER-04 | Transition timestamps vs epoch boundaries; cross-client clustering |
| INV-WIRE-01 | Byte-length equality across hops, all path lengths, all categories |
| INV-EXIT-02 | Attribute allocation distribution — uniform, not sequential |

These require sample sizes and confidence bounds recorded with each verdict.

## 8. Coverage policy

| Measure | Requirement |
|---|---|
| Invariant assertion coverage | **43 / 43** — the binding measure |
| Compliance test execution | 108 / 108 |
| Regression anchors | 10 / 10 |
| Line coverage | Reported, **not gated** — it did not prevent the confirmed defects |
| Fuzz crash count | 0 |

Line coverage is tracked for trend information only. Gating on it would repeat the error the audit
identified.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Compliance Engineer | Initial strategy. |
