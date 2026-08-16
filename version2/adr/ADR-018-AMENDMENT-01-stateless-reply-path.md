# ADR-018 Amendment 01: Stateless Reply Path (Final ARB Decision E-01)

**Amendment ID:** ADR-018-AM-01
**Status:** Accepted — Final
**Date:** 2026-07-30
**Amends:** ADR-018 (Reply Path Supply and Exhaustion)
**Authority:** Architecture Review Board, final decision **E-01** — *Stateless Relay Architecture and
Interactive Reply Path*
**Decision:** Unanimous
**Version:** 1.0

---

## 1. Reason for amendment

Engineering escalated **E-01** during Phase 3 (EDS-002 §10, EDS-003 §10, EDS-008 §10): ADR-018 §5
required relays to apply a per-hop transform to return traffic as an interim measure pending reply
blocks. Applying that transform requires a relay to associate a reply with an upstream peer — that is,
to retain a predecessor→successor association, which INV-ROUTE-02 forbids.

Engineering could not resolve the conflict locally: implementing the interim posture would violate a
ratified invariant, and omitting it would leave the confirmed total return-path defect (`ZP-C-07`,
RS-02) unremediated. The matter was returned to the Board.

---

## 2. Previous wording (superseded)

ADR-018 §Decision item 5:

> **Interim posture (F-12).** Until reply blocks are implemented, relays MUST apply a per-hop transform
> to return traffic so that bytes differ on every link. This does not deliver reply-block unlinkability
> and is not a substitute for it; it removes the total break confirmed by RS-02. The interim posture
> MUST be recorded in the Security Model as delivering per-hop return unlinkability only, with relay
> state still present.

Associated text in ADR-018 §Why This Decision Was Chosen (final paragraph) and §Impact (Migration)
describing a two-stage migration is superseded to the extent it depends on the interim posture.

---

## 3. Final ARB decision

The Board **unanimously preserves the stateless relay architecture**.

1. The protocol SHALL NOT introduce relay linkage state. Relays MUST NOT maintain predecessor→successor
   mappings or any equivalent traffic-linkage state.
2. Operational state that cannot associate incoming traffic with outgoing traffic **remains permitted**,
   including replay-protection caches, replay tags, sequence windows, metrics, and rate counters.
3. The temporary relay-state remediation described in ADR-018 §5 is **permanently rejected**. No
   temporary implementation based on relay linkage state will exist.
4. The protocol SHALL proceed directly to a stateless reply-path architecture.
5. For the interactive transport class, the protocol adopts a **session-scoped duplex reply-header
   architecture**. Reverse routing information travels inside the packet. Relays process reverse packets
   using the same stateless processing model used for forward packets, and never store
   predecessor→successor associations.
6. Interactive traffic SHALL preserve Tor-class anonymity expectations.
7. The protocol SHALL explicitly document that **low-latency interactive transport cannot achieve full
   mixnet unlinkability**, because latency requirements fundamentally permit timing correlation. This is
   a property of low-latency anonymous transport, not a weakness of the reply-path design.
8. If asynchronous messaging is introduced in future, it may define its own ADR without modifying the
   interactive transport architecture.

---

## 4. Engineering impact

| Area | Effect |
|---|---|
| **E-01 escalation** | **Resolved.** Removed from EDS-002, EDS-003, EDS-008 |
| **Freeze criterion F-12** | **Withdrawn.** The interim posture it required no longer exists |
| **Two-stage migration** | **Eliminated.** The return direction now migrates once, not twice |
| **EDS-003** | Reply-block framing replaced by session-scoped duplex reply header; reverse routing carried in-packet |
| **EDS-008** | Relay reverse-route tables removed outright rather than transformed; permitted operational state enumerated |
| **EDS-002** | Return-routing requirement restated; no interim element remains |
| **Sequencing** | Reply-path work is no longer gated on an interim step and may proceed directly |

Net effect on schedule is a reduction: one migration instead of two, one blocked edge removed from the
dependency graph.

---

## 5. Security impact

**Improved.** The interim posture would have introduced relay linkage state — a linking oracle — as a
transitional measure. Rejecting it means no window exists in which relays hold traffic-linkage state by
design.

**Unchanged risk in the interim period.** Until the duplex reply header is implemented, the confirmed
defect (`ZP-C-07`, RS-02) remains live: relays currently forward reply bytes verbatim and the return
direction has no unlinkability. The Board's decision removes a remediation step, not the underlying
exposure. The Security Model records this as an outstanding implementation defect rather than as an
architectural interim posture.

**Newly documented limitation.** Item 7 requires explicit documentation that low-latency interactive
transport cannot achieve full mixnet unlinkability. This is an accurate statement of the transport
class's properties and is recorded in the Security Model and Threat Model. It does not weaken any
guarantee previously claimed; it makes explicit a bound that was previously implicit.

---

## 6. Traceability updates

| Reference | Change |
|---|---|
| INV-ROUTE-02 | Clarified: permitted operational state enumerated; prohibition on traffic-linkage state absolute for relays |
| INV-ROUTE-06 | Restated for the duplex reply header; reverse routing in-packet, stateless processing |
| Specification §6.5 | Interim posture note removed; duplex reply header normative |
| Specification §7.4 | Return routing restated |
| Security Model §6.1 | Interim posture removed; low-latency limitation documented |
| Security Model §10 | Low-latency timing-correlation bound stated explicitly |
| Threat Model A-TWO | Residual updated to reflect the documented transport-class bound |
| Freeze criteria | F-12 withdrawn |
| `ZP-C-07`, `ZP-H-08`, `ZP-H-09`, `ZP-M-10` | Remediation now single-stage via the duplex reply header |

---

## 7. Superseded text

ADR-018 §Decision item 5 in its entirety, together with dependent passages in §Why This Decision Was
Chosen (interim-posture paragraph), §Consequences (interim references), §Impact (two-stage migration),
and §Future Work (interim retirement item).

**Historical ADR-018 content is preserved unaltered.** This amendment governs where the two differ.

---

## 8. Effective architecture

The return direction uses a **session-scoped duplex reply header**. Reverse routing information is
carried inside the packet. Relays process reverse packets with the same stateless model as forward
packets and hold no predecessor→successor association at any time.

Supply and exhaustion behaviour from ADR-018 §Decision items 1–4 remains in force unchanged: supply is
carried within scheduled emission at a rate determined by the occupied rung, no exhaustion signal
exists, stalling is silent, and no fallback is permitted.

Interactive transport preserves Tor-class anonymity expectations, and the protocol documents explicitly
that low-latency operation permits timing correlation and therefore cannot achieve full mixnet
unlinkability.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Architecture Secretary | Records final ARB decision E-01. |
