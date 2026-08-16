# Finding Template

**Document type:** Normative template
**Purpose:** The standard structure for every Zero Protocol finding record, in the Verified Findings
Register and in all future audits.
**Version:** 1.0

---

## 1. How to use this template

Copy the block in §3 for each new finding. Fill every field. A field that does not apply is set to
`—` (em dash) rather than left blank, so that a blank is always a signal of incomplete work rather
than of non-applicability.

**Finding IDs are permanent and never reused.** The ID format is:

```
ZP-<severity-letter>-<zero-padded-number>
```

- `ZP` — project prefix (Zero Protocol).
- `<severity-letter>` — the severity **at the time of first issue**: `C` Critical, `H` High,
  `M` Medium, `L` Low. The letter is part of the identity and does **not** change if severity is
  later re-assessed; a severity change is recorded in the `Severity` field and the `Notes`, while the
  ID stays fixed. This keeps every historical reference stable.
- `<number>` — a monotonically increasing integer, zero-padded to two digits (three once the count
  exceeds 99), assigned in order of first entry into the register.

Example: `ZP-C-01`, `ZP-H-45`, `ZP-M-86`.

The severity letter being frozen at issue means the register may contain, for example, a `ZP-M-04`
whose current severity is Critical. That is intentional and correct: the ID is a name, not a live
severity read-out. The live severity is always the `Severity` field.

---

## 2. Field definitions

| Field | Definition |
|---|---|
| **Finding ID** | Permanent identifier per §1. Never reused, never renumbered. |
| **Title** | A single declarative sentence naming the problem, not the fix. |
| **Category** | The subsystem and property affected (e.g. "Cryptography / Packet Format", "Directory / Trust", "Client / Leak Prevention"). |
| **Severity** | Current assessed severity: Critical / High / Medium / Low. May be conditional (e.g. "Medium; Critical if <condition>"). This field is live and may change; the ID does not. |
| **Audit Classification** | The evidentiary basis as recorded by the source review: `SPEC` (visible in the specification), `INFER` (follows necessarily from stated behaviour), or `CHECK` (a hypothesis requiring inspection). |
| **Current Status** | Exactly one status from the Finding Status Guide. |
| **Implementation Priority** | Roadmap tier: `P0` immediate / `P1` core redesign / `P2` deployability & censorship / `P3` research & long-term. |
| **Dependencies** | Finding IDs or work items that must be resolved before this one can be. `—` if none. |
| **Related Findings** | Finding IDs that share a mechanism, root cause, or fix, but are not strict dependencies. |
| **Evidence** | The concrete basis: relevant specification sections, code modules/files, and the source-audit section. |
| **Current Implementation Summary** | A neutral description of what the system does today, without judgement. |
| **Reasoning** | Why the current behaviour is a problem: the mechanism of the weakness and the adversary who exploits it. |
| **Recommended Verification Method** | The specific inspection, instrumentation, or measurement that would move this finding out of `Needs Testing`. |
| **Architecture Impact** | Whether and how resolving the finding changes the protocol or system design. |
| **Engineering Impact** | The implementation effort, blast radius, and surfaces touched by a fix. |
| **Recommended Architectural Direction** | The proposed shape of the fix, at design (not code) resolution. |
| **Verification Checklist** | Discrete, checkable items that together constitute proof of resolution. These become regression assertions. |
| **Final Decision** | The decision of record: pending / accept / defer / reject / design-choice, with the phase in which it is (to be) taken. |
| **Notes** | The audit trail: status-change log (date · author · justification) and any context that does not belong elsewhere. |

---

## 3. The template block

Copy from here.

---

#### ZP-<X>-<NN> · <Title as a declarative sentence>

- **Category:** <subsystem / property>
- **Severity:** <Critical | High | Medium | Low[; conditional clause]>
- **Audit Classification:** <SPEC | INFER | CHECK>
- **Current Status:** <one status from the Status Guide>
- **Implementation Priority:** <P0 | P1 | P2 | P3>
- **Dependencies:** <IDs | —>
- **Related Findings:** <IDs | —>

**Evidence.** <spec §; code modules; audit §>

**Current implementation summary.** <neutral description of present behaviour>

**Reasoning.** <mechanism of the weakness; the adversary and their cost>

**Recommended verification method.** <the exact test / inspection / measurement>

**Architecture impact.** <does the fix change the protocol/design, and how>

**Engineering impact.** <effort, blast radius, surfaces touched>

**Recommended architectural direction.** <design-resolution shape of the fix>

**Verification checklist.**
- [ ] <checkable item that becomes a regression assertion>
- [ ] <…>

**Final decision.** <pending (Phase N) | accept | defer to Phase N | reject | design-choice>

**Notes.** <YYYY-MM-DD · author · status-change justification; other context>

---

## 4. Worked example

The following is a fully populated record, provided as the reference standard for tone and depth.

---

#### ZP-C-01 · Sphinx payload grows by one AEAD tag per hop, so on-wire packet size discloses circuit position

- **Category:** Cryptography / Packet Format
- **Severity:** Critical
- **Audit Classification:** SPEC
- **Current Status:** Confirmed
- **Implementation Priority:** P0
- **Dependencies:** —
- **Related Findings:** ZP-H-02, ZP-C-07, ZP-C-28, ZP-M-05

**Evidence.** Specification §5.3 (Sphinx v1 format; "grows +16 B AEAD tag per layer"), §12.1
(unlinkability argument); code module `sphinx.rs`; source audit §3.1.

**Current implementation summary.** The 1024-byte payload is protected by one XChaCha20-Poly1305
layer per hop. Each layer contributes a 16-byte authentication tag, so a packet leaving the client on
a four-hop path measures ≈1408 bytes and shrinks by 16 bytes at each hop (1408 → 1392 → 1376 → 1360).

**Reasoning.** The Sphinx unlinkability proof assumes a fixed-length packet. A size that is a
monotone function of remaining hop count discloses circuit position to any single-link observer and
permits cross-link correlation by size alone, independent of timing. This voids the invariant on
which §12.1 rests and is the highest-certainty structural break in the packet format.

**Recommended verification method.** Instrument the datapath to emit cell lengths at each hop; assert
byte-for-byte length equality across all hops and across every supported path length, for real,
cover, and loop cells.

**Architecture impact.** High. Requires a length-preserving payload construction — per-hop stream-
cipher layers with a single end-to-end authentication tag carried in the innermost payload — replacing
per-hop AEAD expansion.

**Engineering impact.** Low to moderate and well-contained: localized to `sphinx.rs` and the reply
path, plus a new wire-length invariant test. No change to the header format.

**Recommended architectural direction.** Adopt a length-preserving per-hop transform (audit option A):
unauthenticated per-hop ChaCha20 over the payload with a deterministic per-key nonce, and one
Poly1305/keyed-BLAKE2b tag keyed end-to-end client↔exit, verified once at the exit.

**Verification checklist.**
- [ ] Packet length is byte-identical at every hop for every supported path length.
- [ ] Cover and loop cells are byte-identical to data cells at every hop.
- [ ] A regression test asserts the above and fails against the pre-fix build.

**Final decision.** Pending — architectural resolution scheduled for Phase 2; slated for Phase-0
remediation per the audit roadmap.

**Notes.** 2026-07-27 · Principal Security Architect · Entered as Confirmed; specification asserts the
per-layer expansion directly and is authoritative for the packet format.

---

*End of Finding Template.*
