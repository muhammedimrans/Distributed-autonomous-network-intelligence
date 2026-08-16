# ADR-005 Amendment 01: Packet Construction Decision

**Status:** Accepted
**Date:** 2026-07-29
**Amends:** ADR-005 (Sphinx Packet Construction)
**Deciders:** Chief Protocol Architect
**Authority:** ARB-001 · Freeze criterion F-02
**Version:** 1.0

---

## Context

ADR-005 left open whether the packet construction is specified by this project or adopted from an
established, independently reviewed source, and assigned the burden of proof to retention. It required
the evaluation to complete before ratification.

The evaluation is now possible because Phase 2.5 supplied evidence that did not exist when ADR-005 was
written.

### Evidence from the Ratification Sprint

**RS-03 disproved `ZP-M-04`.** The forward construction authenticates the complete routing block
including the filler region, at both construction and processing, using an identical function and a
constant-time comparison. Filler is keystream-derived from downstream hop secrets, deterministic, and
sender-precomputable. This is a correct implementation of the published construction, verified rather
than assumed.

**RS-02 confirmed `ZP-C-07` at its severe branch.** The return direction applies no transform of any
kind: relays copy reply bytes verbatim. There is no return construction to evaluate, because none
exists.

These two results point in opposite directions and the decision must account for both.

---

## Decision

**The forward construction is retained. The return direction adopts single-use reply blocks from an
established specification.**

Specifically:

1. **Forward path — retain.** The existing construction is verified correct on the question that
   motivated the burden of proof. It is not replaced.
2. **Return path — adopt.** Single-use reply blocks are taken from an established, independently
   reviewed specification rather than designed here. The return direction acquires the same geometry,
   the same per-hop transform discipline, and the same statelessness as the forward direction
   (Specification §6.5, §7.4).
3. **One construction.** The two directions are not separate constructions. Reply blocks are the
   return-direction expression of the same construction, sharing key derivation, geometry, and epoch
   handling (INV-PKT-01).

---

## Why this decision was chosen

ADR-005 framed the question as bespoke *versus* adopted and placed the burden on retention. The
evidence resolves it as neither, and the split is not a compromise — it follows from what the evidence
actually says.

**Retaining the forward path.** The burden of proof on retention was justified by the absence of
review, and the specific unreviewed question was whether authentication covered the filler. That
question is now answered by inspection: it does, correctly. Replacing verified correct code with an
adopted equivalent would discard a demonstrated property to obtain an assumed one, at migration cost
and with adaptation risk. The burden has been discharged for this component.

**Adopting the return path.** The opposite reasoning applies with equal force. There is no return
construction to retain — the current behaviour is verbatim forwarding, which is not a weak construction
but the absence of one. Designing reply blocks here would be novel cryptographic design by a project
with no independent review capacity, in the subsystem that has just been shown to have the most severe
defect in the system. ADR-005's own reasoning — that review capacity is the scarce resource and that
adoption is the only affordable way to obtain review — applies without qualification.

**Why this is not two constructions.** INV-PKT-01 forbids alternative formats because alternatives are
downgrade targets and anonymity partitions. Reply blocks are not an alternative to the forward
construction; they are its return-direction counterpart, using the same geometry, key schedule, and
epoch. A packet is a packet in either direction, which is what Specification §6.5 already requires so
that direction is not observable.

---

## Consequences

**Benefits.** Verified forward-path work is preserved. The return direction gains per-hop unlinkability
and relay statelessness. Adoption supplies review the project cannot fund. Migration is confined to one
direction rather than the whole datapath.

**Tradeoffs.** Two provenances within one construction, requiring the interface between them to be
specified precisely. The reply-block supply problem enters the architecture (ADR-018). Return capacity
is consumed by reply blocks.

**Risks.** Adaptation at the seam between retained and adopted components is where defects of this
class historically appear. The forward path is verified on one question only; other aspects remain
unreviewed and this decision does not claim otherwise.

---

## Impact

**Security.** Closes the total return-path break confirmed by RS-02, contingent on implementation.
Removes relay reverse-route state (INV-ROUTE-02). No change to forward-path properties.

**Performance.** Return capacity reduced by reply-block carriage. Relay memory reduced by removal of
reverse-route tables.

**Migration.** Wire-breaking in the return direction. Bundles under ADR-015. The interim remediation
required by RS-02 precedes it (F-12).

---

## Related

**Findings.** Resolves `ZP-C-07`, `ZP-H-09`, `ZP-M-10`, `ZP-H-08`. Discharges `ZP-M-04` (disproved).
Constrained by `ZP-M-05`, `ZP-C-01`.
**ADRs.** Amends ADR-005. Depends on ADR-003, ADR-004. Depended on by ADR-006, ADR-018.
**Specification.** §6 status changes from `[Pending Decision]` to `[Ratified]`. §6.5, §7.4 unchanged —
already specify the adopted behaviour.
**Invariants.** INV-PKT-01 ratified. INV-ROUTE-02 ratified.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. Decision enabled by RS-02 and RS-03 evidence. |
