# Zero Protocol V2 — Architecture Risk Register

**Review type:** Independent architecture review
**Date:** 2026-07-28

---

## 1. Scope

Risks arising from the architecture *as designed*, distinct from the residual risks the architecture
already records in `THREAT_MODEL.md` §4. Those are accepted exposures. These are risks that the
architecture's own decisions create, that its assumptions conceal, or that its process may fail to
control.

Scored as Likelihood × Impact, each Low / Medium / High.

---

## 2. Risks created by architectural decisions

### R-01 — Statelessness removes congestion control and nothing replaces it
**Likelihood: High · Impact: High**

ADR-006 forbids relay state to eliminate linking oracles. Conventional congestion control depends on
that state. No replacement is specified.

The compounding factor is that a congestion mechanism necessarily modulates sending behaviour, and
INV-COVER-01 forbids sending behaviour from depending on traffic. These two requirements are in direct
tension and no document reconciles them. The likely failure mode is not an obvious break: it is an
implementation that responds to congestion, works acceptably, and quietly leaks the real traffic rate
through its response — defeating the protocol's flagship property while passing functional tests.

**Mitigation.** Resolve architecturally before Phase 3 (G-02). Any mechanism must be evaluated against
INV-COVER-01 explicitly, not incidentally.

---

### R-02 — Reply-block supply becomes the dominant operational failure mode
**Likelihood: High · Impact: Medium**

ADR-006 identifies supply management as "the most likely source of user-visible failure in Version 2."
Asymmetric traffic — a small request producing a large response — requires generation rates well above
naive expectation. Getting this wrong produces stalls that will be attributed to network faults.

The architectural risk is that pressure to fix stalls in the field produces an expedient signalling
mechanism, and signalling correlates with expected return volume (§7.4). A usability fix would become a
side channel.

**Mitigation.** Specify exhaustion behaviour now (G-04), including whether signalling is permitted and
how it is concealed.

---

### R-03 — The rate ladder becomes a fingerprint
**Likelihood: Medium · Impact: High**

The ladder exists to reconcile constant-rate emission with variable throughput. Its parameters are
unset. A ladder with distinctive rung ratios, dwell times, or transition patterns is a protocol
signature — replacing the periodicity signature ADR-013 removes with a coarser one.

`THREAT_MODEL.md` R8 records rung observability as residual. It does not record that the ladder's
*structure* is itself identifying, which is a different and larger exposure.

**Mitigation.** Specify structure normatively; validate against captured traffic before ratification.

---

### R-04 — Cover traffic cost excludes the population that provides cover
**Likelihood: Medium · Impact: High**

`THREAT_MODEL.md` R14 records this and the architecture states it plainly: excluding constrained
connections shrinks the indistinguishable set, which is self-defeating.

The risk is structural rather than incidental. ADR-001 extends the emission schedule to every level
specifically so that low-protection users provide cover for high-protection users. If the cost excludes
mobile users, that mechanism inverts: the design intended to enlarge the anonymity set instead
restricts it to users on unmetered connections — a demographically and geographically skewed
population, which is itself identifying.

**Mitigation.** Determine the lowest viable rung against real mobile constraints before ratifying
ADR-013. Treat mobile viability as a security requirement, not a product one.

---

### R-05 — Hidden services are architecturally weakest for the highest-risk users
**Likelihood: Medium · Impact: High**

§10.8 concedes location hiding cannot work at current scale. Six hidden-service findings, including two
Critical, reach no invariant (see `TRACEABILITY_VALIDATION.md` §4). ADR-011 sequences the bulk of the
work after all-user changes, and its own Risks section notes this "may be deferred indefinitely."

The population served is smallest and its exposure highest. A subsystem that is present, claimed, and
under-enforced is worse for those users than one that is absent, because it invites reliance.

**Mitigation.** Add invariants for address uniqueness and descriptor confidentiality. Consider whether
the subsystem should be disabled rather than shipped under-enforced until scale supports it.

---

## 3. Risks arising from assumptions

### R-06 — T9 is unfalsifiable, so the central precondition can never be declared met
**Likelihood: High · Impact: High**

Every anonymity property is conditional on "sufficient scale," which is nowhere defined. There is
therefore no state of the world in which the project can correctly say the condition is satisfied, and
no target for the governance work that would satisfy it.

The practical risk is drift in the opposite direction: with no threshold, informal judgement fills the
gap, and informal judgement under commercial or morale pressure trends optimistic. The architecture's
honesty on this point depends entirely on a discipline it does not encode.

**Mitigation.** Define a threshold or a derivation method (G-10). An approximate justified figure is
strictly better than none.

---

### R-07 — Authority independence is asserted, unverifiable, and has no process
**Likelihood: High · Impact: High**

ADR-009 correctly identifies that threshold signing among non-independent authorities is worse than an
honest single authority. It then requires independence without specifying how authorities are selected,
admitted, removed, or audited — and no governance ADR exists (AR-J-08).

Clients cannot verify independence. The Security Model classifies authenticity as Conditional on T4/T5,
both currently false, with no documented path to making them true. The risk is that the interim
single-authority posture becomes permanent while the documentation continues to describe a threshold
model.

**Mitigation.** A governance ADR is required. Until it exists, the interim posture should be stated at
every point the trust model is described, not only in §9.7.

---

### R-08 — Mutual dependency between handshake authentication and directory trust
**Likelihood: Low · Impact: High**

ADR-007's value depends on ADR-009 supplying correct identities; ADR-009's enforcement depends on nodes
authenticating correctly. Both documents state this. Neither can be validated alone.

The risk is sequencing: implementing one without the other yields no security benefit while appearing
to. An implementation with perfect handshake authentication against a compromised directory is
authenticated communication with the adversary.

**Mitigation.** Treat as a single work item in Phase 3 and Phase 5. Do not permit partial delivery.

---

## 4. Process and maintenance risks

### R-09 — Duplicated requirement sets will diverge
**Likelihood: High · Impact: Medium**

Three parallel expressions of overlapping requirements (Specification §15, §16, and the invariant
catalogue) with no cross-references (AR-J-01). The architecture prohibits exactly this pattern in code
(INV-IMPL-03) and identifies it as Version 1's root cause of policy divergence.

**Mitigation.** Collapse to references before Phase 3.

---

### R-10 — Provisional status may erode without a forcing function
**Likelihood: Medium · Impact: High**

25 of 39 invariants are Pending Ratification. No ADR is Accepted. The process requires ratification
before implementation, but nothing prevents Phase 3 from proceeding "provisionally" and Phase 5 from
inheriting that.

The eight blocking findings are small verification tasks (`ARCHITECTURE_FINDINGS.md` AR-I-02). Precisely
because they are small, there is a temptation to treat them as a formality and proceed. If that
happens, the architecture's marking discipline becomes decorative.

**Mitigation.** Make the eight verifications a hard gate with named owners, and record the result
against each invariant before any Phase 3 work opens.

---

### R-11 — Traceability document staleness is undetectable
**Likelihood: Medium · Impact: Low**

Generated from source, accurate at present, no provenance stamp (AR-E-03). Any subsequent change to an
ADR or invariant silently invalidates it.

**Mitigation.** Add a generation stamp and a regeneration step to the amendment procedure in
`version2/README.md` §6.

---

### R-12 — Review capacity is named as a security resource but not budgeted
**Likelihood: Medium · Impact: Medium**

Protocol philosophy P5 states review capacity is the binding constraint on assurance, and several ADRs
(005, 007, 011) choose adoption over bespoke construction explicitly to conserve it. Yet the document
set has grown to 30 documents and roughly 12,000 lines, and Phase 3 will add more.

No document estimates whether the project can review what it is producing. The architecture's own
premise implies that an unreviewable architecture is an insecure one.

**Mitigation.** Assess whether the current volume is reviewable by the available capacity before
expanding it further. Consider whether §15/§16 collapse (R-09) and hidden-service deferral (R-05) are
also volume-reduction opportunities.

---

## 5. Risk summary

| ID | Risk | L | I | Score |
|---|---|---|---|---|
| R-01 | Congestion control absent, tension with cover invariants | H | H | **High** |
| R-06 | T9 unfalsifiable | H | H | **High** |
| R-07 | Authority independence has no process | H | H | **High** |
| R-02 | Reply-block supply failures | H | M | **High** |
| R-09 | Duplicated requirements diverge | H | M | **High** |
| R-03 | Rate ladder becomes a fingerprint | M | H | Medium-High |
| R-04 | Cover cost excludes cover-providing population | M | H | Medium-High |
| R-05 | Hidden services under-enforced for highest-risk users | M | H | Medium-High |
| R-10 | Provisional status erodes | M | H | Medium-High |
| R-08 | Handshake/directory mutual dependency | L | H | Medium |
| R-12 | Review capacity unbudgeted | M | M | Medium |
| R-11 | Traceability staleness | M | L | Low |

Three High risks (R-01, R-06, R-07) are unaddressed by any current decision and require new
architectural work rather than verification.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial risk register. |
