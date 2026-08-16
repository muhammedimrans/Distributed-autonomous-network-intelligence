# Phase 2.5 — Ratification Sprint

**Document type:** Governance record — work plan
**Board:** Zero Protocol Architecture Review Board (ARB)
**Date:** 2026-07-28
**Status:** Adopted
**Origin:** ARB-006 (R2 AR-003, R3 AR-C-06). Sprint framing adopted from the Gemini review.

---

## 1. Purpose

Twenty-five of thirty-nine invariants — 64% — cannot be enforced because eight findings remain
unverified. Nine specification sections carry `Pending Ratification` markers naming them. No ADR can be
`Accepted` while its blocking finding is open.

Phase 2.5 exists to close all eight. It is inserted between review and freeze because the architecture
cannot be frozen on unverified premises, and because the eight tasks are small enough that deferring
them into Phase 3 would be a false economy.

---

## 2. Nature of the work

**These are verification tasks against existing code, not research.** Each asks whether the current
implementation does something the architecture assumes. None requires new design, new cryptography, or
new measurement infrastructure beyond packet capture and code inspection.

The ARB records this because it bears on the readiness dispute: two reviews treated these as monitoring
items or minor changes. They are neither. They are cheap, and they gate 64% of the architecture. The
combination of low cost and high leverage makes them the highest-value work available in the project.

---

## 3. The eight findings

### RS-01 — `ZP-C-12` · Does primary-datapath traffic traverse the mixnet?

**Method.** Run the client at the default protection level, generate representative application traffic,
and capture at every node in the path. Determine whether onion cells for that traffic reach the exit.

**Blocks.** ADR-001 · Specification §3, §5 · INV-WIRE-03, INV-LEVEL-01

**If confirmed unfavourably.** The wire-image architecture rests on a false premise and ADR-001 requires
re-examination. **No document records this contingency** (ARB-005) — the contingency must be recorded
regardless of outcome.

---

### RS-02 — `ZP-C-07` · Are return packets re-randomised per hop?

**Method.** Inspect the return-path handler. Determine whether each hop applies its own transform, or
whether the originating node's output survives to the client.

**Blocks.** ADR-006 · Specification §6.5, §7 · INV-ROUTE-02

**If confirmed unfavourably.** Identical bytes traverse every return link and directional unlinkability
fails completely. This would be the most severe outcome of the eight and would make ARB-004's
reply-block work urgent rather than scheduled.

---

### RS-03 — `ZP-M-04` · Does routing authentication cover the filler region?

**Method.** Inspect the authentication scope over the routing block. Attempt modification of the filler
region and observe whether it is rejected at the next hop.

**Blocks.** ADR-003, ADR-005 · Specification §6 · INV-WIRE-01, INV-WIRE-02, INV-PKT-01/02/03,
INV-ROUTE-03, INV-ROUTE-04

**Highest invariant leverage of the eight** — nine invariants depend on it.

**If confirmed unfavourably.** Route manipulation is possible in the current implementation.

---

### RS-04 — `ZP-C-28` · Is cover traffic substituting or additive?

**Method.** Inspect the emission path: does the scheduler check for queued real traffic before emitting,
or emit unconditionally alongside real traffic? Corroborate by measuring emission rate under idle versus
saturating load.

**Blocks.** ADR-013 · Specification §12 · INV-COVER-01, INV-COVER-02, INV-COVER-03, INV-PKT-04

**If confirmed unfavourably.** The flagship traffic-analysis claim is unsupported, and Specification
§4.2's L3 guarantee (ARB-014) is not merely overstated but false.

---

### RS-05 — `ZP-C-15` · Does a handshake downgrade path exist?

**Method.** Inspect handshake selection for a retry or fallback following authenticated-handshake
failure. Corroborate by inducing failure and observing whether an alternative exchange is attempted.

**Blocks.** ADR-007 · Specification §5.6 · INV-AUTH-01, INV-AUTH-02, INV-AUTH-03, INV-AUTH-04,
INV-AUTH-05

---

### RS-06 — `ZP-C-36` · Is mimicry framing applied over the datagram transport?

**Method.** Capture datagram-transport traffic and inspect for the framing structure in question.

**Blocks.** ADR-008 · Specification §8 · INV-WIRE-04

---

### RS-07 — `ZP-H-26` · What is per-circuit replay memory relative to node limits?

**Method.** Measure per-circuit replay detection memory. Multiply by achievable circuit count. Compare
against the node memory limit.

**Blocks.** ADR-012 · Specification §13 · INV-TIME-01, INV-TIME-02

---

### RS-08 — `ZP-M-66` · Is flow attribute allocation uniformly random?

**Method.** Inspect allocation at the exit. Determine whether attributes are drawn uniformly from a
shared pool or assigned in a manner that groups one client's flows.

**Blocks.** ADR-014 · Specification §11 · INV-EXIT-01, INV-EXIT-02, INV-EXIT-03

---

## 4. Sequencing

The eight are independent and may run concurrently. Where capacity is limited, the ARB recommends this
order, by invariants unblocked and by severity of the unfavourable outcome:

| Order | Finding | Invariants unblocked | Rationale |
|---:|---|---:|---|
| 1 | `ZP-M-04` (RS-03) | 9 | Highest leverage; unfavourable outcome means live route manipulation |
| 2 | `ZP-C-07` (RS-02) | 1 | Most severe unfavourable outcome |
| 3 | `ZP-C-28` (RS-04) | 4 | Determines whether the flagship claim is false |
| 4 | `ZP-C-15` (RS-05) | 5 | Authentication chain |
| 5 | `ZP-C-12` (RS-01) | 2 | Foundational, but architecture-wide rather than invariant-dense |
| 6 | `ZP-H-26` (RS-07) | 2 | — |
| 7 | `ZP-M-66` (RS-08) | 3 | — |
| 8 | `ZP-C-36` (RS-06) | 1 | — |

---

## 5. Completion criteria

Phase 2.5 is complete when, for each of the eight findings:

1. The verification method has been executed and the method recorded.
2. The finding's status in the Verified Findings Register has changed to `Confirmed` or
   `False Positive`, with a date, an author, and the evidence.
3. Every invariant naming that finding has had its status re-evaluated.
4. Where a finding is `Confirmed`, the affected ADR has been re-examined and either re-affirmed or
   amended.
5. Where a finding is confirmed unfavourably, the contingency is recorded — not merely the remediation
   plan, but what the architecture becomes.

Point 5 is the one most likely to be skipped. A confirmed unfavourable finding is not closed by
scheduling a fix; it is closed by the architecture stating what it is in the meantime.

---

## 6. Outputs

| Output | Destination |
|---|---|
| Eight verification results with evidence | Verified Findings Register, per finding |
| Invariant status updates | `ARCHITECTURE_INVARIANTS.md` |
| ADR re-affirmations or amendments | `version2/adr/` |
| Specification status marker updates | `ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` |
| Regenerated traceability | `ARCHITECTURE_DECISION_TRACEABILITY.md` (with provenance stamp — ARB-033) |

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Architecture Review Board | Initial plan. Eight findings; sequencing by invariant leverage. |
