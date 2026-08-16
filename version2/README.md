# Zero Protocol — Version 2

**Status:** Phase 1 in progress
**Scope of this directory:** Documentation only. No source code, build configuration, or test changes.
**Predecessor:** Zero Protocol v0.1.0-alpha.1 (branch `windows-native`)

---

## 1. Purpose of Version 2

Version 1 of Zero Protocol demonstrated that a post-quantum, decentralized, full-tunnel anonymity
network is implementable in memory-safe Rust. It assembled Sphinx onion routing, Poisson mixing,
hybrid post-quantum key exchange, a DHT-backed directory and naming layer, onion-style hidden
services, and an operator-accounting layer into a single daemon.

An independent adversarial audit of that system found that, while the cryptographic primitives are
correctly chosen and competently used, **the anonymity properties claimed by the specification are not
delivered by the deployed configuration.** The gap is not in the primitives; it is in their
composition, in the defaults, and in the operational reality of the network.

Version 2 exists to close that gap. Its objective is not to add features. It is to arrive at a system
whose claims are true — where every security property the documentation asserts is one the deployed
configuration actually provides, and where the evidence for that is written down and testable.

Three principles govern the work:

**Correctness before capability.** No new subsystem is added while an existing one fails to deliver
its stated property. The audit found that breadth was working against the project: several subsystems
exist because they were interesting rather than because they were on the critical path, and each is a
place for a critical defect. Version 2 reduces surface before it grows it.

**Claims must be earned.** Every security claim must name the configuration it holds under and the
assumption it requires. A claim that holds only at network sizes the project has not reached is stated
as such, in the documentation and in the product.

**Evidence over assertion.** A finding is not resolved because someone believes it is resolved. It is
resolved when a repeatable test, measurement, or formal model demonstrates it — and that artefact is
recorded against the finding.

---

## 2. Redesign workflow

Version 2 proceeds through six phases. Each phase has a defined input, a defined output, and a gate
that must be passed before the next phase begins.

```
Phase 1  Verified Findings ──► Phase 2  Architecture Design ──► Phase 3  Engineering Design
                                                                              │
                                                                              ▼
Phase 6  Validation ◄──── Phase 5  Implementation ◄──── Phase 4  Migration Planning
```

**No implementation work begins until the architecture has been approved.** This is the central
process rule of Version 2 and it is not negotiable. The audit's most consequential findings are
architectural — the mixnet/onion-router tension, the trust model, the traffic-analysis parameters — and
resolving them in code before resolving them in design would produce the same class of defect the
audit found. Phases 1 through 4 produce documents. Phase 5 is the first phase that touches source.

---

### Phase 1 — Verified Findings Register

**Directory:** `version2/phase-01-verified-findings/`
**Status:** In progress

Transform the narrative audit into a structured engineering record. Every finding becomes one
lifecycle-tracked entry with evidence, reasoning, a verification method, an architectural direction,
and a decision.

**Output:**
- `VERIFIED_FINDINGS_REGISTER.md` — 86 findings, the single source of truth
- `FINDING_STATUS_GUIDE.md` — normative status definitions and permitted transitions
- `FINDING_TEMPLATE.md` — the reusable standard for all future findings

**Gate:** Every audit finding is transcribed with no loss; every finding carries a status, a priority,
and a named verification method. Findings whose truth is contingent on code inspection are explicitly
marked `Needs Testing` rather than assumed true.

**Note on scope.** The source audit was conducted against the specification, not the repository.
Accordingly a substantial number of findings enter Phase 1 as `Needs Testing`. Resolving those through
code inspection and instrumentation is the first work of Phase 2, and no architectural decision that
depends on an unverified finding may be ratified before that finding is settled.

---

### Phase 2 — Architecture Design

**Directory:** `version2/phase-02-architecture/`
**Status:** Not started

Resolve the findings at the level of system design. This phase answers *what the system should be*,
not how it should be built.

**Principal decisions to be taken:**
- **The Mode question.** Whether Zero Protocol is a message-oriented mixnet, a high-throughput onion
  router, or an explicit split — and which claims each mode may make. This decision constrains almost
  every other decision in Version 2.
- **The trust model.** Directory authority structure, consensus signing threshold, freshness and
  rollback protection, and the governance that makes independent authorities possible.
- **Path selection.** Replacement of per-client reputation weighting; bandwidth measurement; diversity
  constraints; guard management.
- **The privacy-level architecture.** The user-facing L1–L4 model and its mapping onto wire images,
  per the L1–L4 architecture note.
- **Packet format.** Length invariance, routing-slot layout, `MAX_HOPS`, epoch carriage.
- **Subsystem scope.** Which V1 subsystems are retained, redesigned, or removed.

**Output:** Architecture decision records, a revised threat model with per-configuration claims, and a
target specification.

**Gate:** Architecture approved. All `Needs Testing` findings that bear on an architectural decision
are resolved to `Confirmed` or `False Positive` first.

---

### Phase 3 — Engineering Design

**Directory:** `version2/phase-03-engineering/`
**Status:** Not started

Translate approved architecture into buildable design: wire formats with byte-level layouts, key
schedules with explicit labels, state machines, module boundaries, resource bounds, and interface
contracts.

**Output:** Wire-format specifications with test vectors, key-schedule definitions, module decomposition
(addressing the file-size finding), a test strategy covering fuzzing, property-based, adversarial, and
KAT layers, and formal models of the handshake protocols.

**Gate:** Design reviewed; every P0 and P1 finding has a named design element that resolves it, and a
verification checklist that will demonstrate resolution.

---

### Phase 4 — Migration Planning

**Directory:** `version2/phase-04-migration/`
**Status:** Not started

Sequence the transition from V1 to V2. Several changes are breaking — the packet format, the onion
address format, and the privacy-level semantics among them — and the ordering determines whether they
can be shipped at acceptable cost.

**Output:** An ordered change sequence with per-step compatibility analysis, a versioning and
negotiation strategy that does not itself become a downgrade vector or an anonymity-set partition, a
network-side rollout plan, and a user-communication plan for the user-visible regressions (notably the
latency increase required to make mixing real).

**Gate:** Migration plan approved; no step leaves the network in a state weaker than the one before it.

---

### Phase 5 — Implementation

**Directory:** `version2/phase-05-implementation/`
**Status:** Not started — blocked on Phase 2 approval

The first phase in which source code changes. Work proceeds in the order established by Phase 4,
against the design produced in Phase 3.

**Output:** Implemented changes, each linked to the finding IDs it addresses, each accompanied by the
regression tests defined in that finding's verification checklist.

**Gate:** All P0 and P1 findings reach `Implemented`; CI enforces the new lint, fuzzing, and KAT gates.

---

### Phase 6 — Validation

**Directory:** `version2/phase-06-validation/`
**Status:** Not started

Prove that the implemented system delivers what the architecture claims. Implementation is a claim of
resolution; validation is the proof.

**Output:** Executed verification checklists for every finding; fuzzing and formal-model results;
network-scale anonymity simulation with published curves; leak-test results across all platforms; and
an external third-party audit — commissioned only after the module refactoring is complete, so that
the audit's yield is not limited by unreviewable source files.

**Gate:** Every finding reaches `Verified`, `False Positive`, `Rejected`, or a documented `Deferred`
with a named future phase. Claims in the published specification match validated behaviour.

---

## 3. Working rules

1. **Documentation-only phases are documentation-only.** Phases 1 through 4 do not modify Rust source,
   Cargo manifests, or tests.
2. **The register is the source of truth.** Any disagreement between a finding record and another
   document is resolved in favour of the register, or the register is amended with justification.
3. **Findings are never deleted.** Disproved findings become `False Positive` and remain, with their
   disproving evidence, so the same concern is not re-raised later.
4. **Identifiers are permanent.** A finding ID is never reused or renumbered, including its severity
   letter. Severity may change; the identifier may not.
5. **Every status change is attributable.** Date, author, and justification are recorded in the
   finding's `Notes`.
6. **No phase closes with unresolved dependencies.** A phase may not be declared complete while any
   finding assigned to it remains `Needs Testing`.

---

## 4. Directory layout

```
version2/
├── README.md                            ← this document
├── phase-01-verified-findings/
│   ├── VERIFIED_FINDINGS_REGISTER.md    ← 86 findings, single source of truth
│   ├── FINDING_STATUS_GUIDE.md          ← normative status definitions
│   └── FINDING_TEMPLATE.md              ← reusable standard for future findings
├── phase-02-architecture/               ← not yet created
├── phase-03-engineering/                ← not yet created
├── phase-04-migration/                  ← not yet created
├── phase-05-implementation/             ← not yet created
└── phase-06-validation/                 ← not yet created
```

---

## 5. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-27 | Principal Security Architect | Initial Version 2 framework; Phase 1 established. |

---

*Zero Protocol is pre-alpha research software. It is not suitable for production or high-stakes use,
and Version 2 does not change that status until Phase 6 validation is complete.*
