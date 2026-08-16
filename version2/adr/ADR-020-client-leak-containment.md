# ADR-020: Client Leak Containment

**Status:** Accepted
**Date:** 2026-07-29
**Deciders:** Chief Protocol Architect
**Authority:** ARB-019, ARB-005 · Freeze criterion F-08
**Version:** 1.0

---

## Context

### Problem Statement

Findings `ZP-C-68` (containment is ineffective on two of three platforms), `ZP-C-69` (address-family
leakage unverified), and `ZP-M-70` (route enforcement is polled rather than event-driven) reach
invariants INV-IMPL-01 and INV-LEVEL-03 but have no governing decision. The ARB classified this as a
chain break: whether the system fails closed is architectural, not an implementation technique
(ARB-005).

The consequence of failure here is direct and immediate. When containment fails, traffic leaves the
client from the user's real address, unprotected, with no indication to the user. Every other property
in the architecture is conditional on traffic entering the tunnel at all.

### Requirements

- **R1.** Containment must survive abnormal termination of the protocol software.
- **R2.** Containment must be established before the tunnel carries traffic and removed only on clean
  shutdown.
- **R3.** All address families must be contained, not only the primary one.
- **R4.** Enforcement must be event-driven, not polled — a polling interval is a leak window.
- **R5.** Containment must be identical at every protection level (INV-LEVEL-03).
- **R6.** Failure to establish containment must prevent the tunnel from operating, not merely warn.

### Threat Model

- **A-LOCAL** and ordinary software faults causing the protocol process to terminate while applications
  continue to send.
- **A-DOS** inducing termination remotely — `ZP-C-18` established that a single input could terminate a
  node, making this reachable rather than theoretical.
- **A-LINK** observing traffic that escapes containment, which discloses the user's address and defeats
  the entire protocol for that traffic.

---

## Alternatives Considered

### Alternative A — Containment enforced by the protocol software

The running process maintains containment and restores prior state on exit.

**Advantages.** Simple, portable, and requires no external mechanism or elevated persistent
configuration. Clean removal on exit is automatic. It is the current design.

**Disadvantages.** Fails R1 absolutely. Containment maintained by a process cannot survive that
process's death, and process death is precisely when containment is needed. `ZP-C-18` makes death
remotely inducible. This alternative provides containment exactly when it is not required and none when
it is.

### Alternative B — Containment enforced by the platform, outside the process lifetime

Containment is expressed as platform-level enforcement installed before the tunnel is established and
removed only on clean shutdown. It persists across process termination by construction.

**Advantages.** Satisfies R1 structurally — the enforcement does not depend on the process, so the
process cannot take it down by dying. Satisfies R2 and R6 through ordering: establishment precedes
traffic, and failure to establish prevents operation. Event-driven enforcement is available at this
layer, satisfying R4.

**Disadvantages.** Requires elevated privilege and platform-specific mechanisms. Failure to remove
containment on an unclean shutdown leaves the system unable to reach the network until remediated,
which users will experience as the software having broken their connectivity. Recovery must be
possible without the protocol software running.

### Alternative C — Containment at the network interface layer only

Routing is arranged so no path exists outside the tunnel; no separate enforcement is used.

**Advantages.** Simplest and requires no privileged enforcement machinery. No stuck-state risk.

**Disadvantages.** Routing state is modifiable by other software and by the platform itself — an
address change, an interface event, or another application can restore a path outside the tunnel
without the protocol software's involvement. Fails R1 and R4. This is the current mechanism on the
affected platforms and is the substance of `ZP-C-68`.

---

## Decision

Zero Protocol adopts **Alternative B**.

1. **Containment is enforced at the platform level, outside the protocol process's lifetime.** It MUST
   persist when the process terminates for any reason, including abnormal termination.
2. **Containment is established before the tunnel carries any traffic.** If it cannot be established,
   the tunnel MUST NOT operate. There is no warn-and-continue path.
3. **Containment is removed only on clean shutdown**, as an explicit final action.
4. **All address families are contained.** Where an address family cannot be contained, it MUST be
   disabled for the tunnel's lifetime rather than left uncontained.
5. **Enforcement is event-driven.** Changes to network configuration are reacted to on notification.
   Polling MUST NOT be the primary mechanism, because the interval is a leak window.
6. **Containment is identical at every protection level.** It is a correctness requirement, not a
   protection option (INV-LEVEL-03).
7. **A recovery path exists that does not require the protocol software.** Users MUST be able to
   restore connectivity after an unclean shutdown without the software running.

---

## Why This Decision Was Chosen

A and C were both rejected for the same structural reason, and it is the reason `ZP-C-68` exists: both
make containment depend on something that fails at the moment containment matters. A depends on the
process, and the process can die — remotely, per `ZP-C-18`. C depends on routing state, and routing state
is modifiable by parties other than the protocol software. In each case the mechanism is present during
normal operation, which is when it is not needed, and absent during failure, which is when it is.

B is chosen because its persistence is a property of where the enforcement lives rather than of how
carefully the software behaves. A reviewer establishes compliance by confirming that enforcement is
installed outside the process lifetime, not by reasoning about shutdown paths. This is the same
structural-compliance argument that decided ADR-016, and it is preferred for the same reason: properties
that hold by construction do not erode.

B's cost is real and is the reason this decision needs a recovery path. Enforcement that survives the
process also survives a crash, so a user whose software terminates uncleanly may find the network
unreachable. That is the correct trade — a user who cannot reach the network is inconvenienced, whereas
a user whose traffic escapes is exposed, and the second harm is not recoverable. But it is only
acceptable if the user can restore connectivity without the software that failed, which is why item 7 is
a requirement rather than a convenience.

Disabling an address family that cannot be contained, rather than leaving it uncontained, follows the
architecture's general prohibition on silent partial protection. An uncontained address family is a
complete bypass for any destination reachable over it, and on dual-stack networks that is most
destinations.

---

## Consequences

**Benefits.** Containment survives process death, which is the failure mode that matters. Establishment
ordering makes uncontained operation impossible rather than unlikely. Event-driven enforcement removes
the leak window. All address families are covered.

**Tradeoffs.** Requires elevated privilege. Platform-specific mechanisms increase implementation
surface. Unclean shutdown may leave connectivity blocked until remediated.

**Risks.** The recovery path is itself a bypass mechanism and must not be triggerable by software. A
platform whose enforcement mechanism can be removed by other privileged software provides weaker
containment than this decision assumes. Users encountering blocked connectivity after a crash may
disable containment permanently, defeating it.

---

## Impact

**Security.** Closes the most likely path to concrete user harm in the system. Removes a leak window
attributable to polling. Prevents an address family being a complete bypass.

**Performance.** Negligible.

**Implementation.** Affects client startup and shutdown ordering, and requires platform-level
enforcement on each supported platform. Requires a recovery mechanism independent of the software.

**Migration.** Not wire-breaking. Client-side only; may be deployed independently and should be, since
it addresses confirmed user-facing exposure.

---

## Related

**Findings.** Resolves `ZP-C-68`, `ZP-C-69`, `ZP-M-70`. Closes the ARB-005 chain break for two of the
three Critical findings that bypassed the decision layer. Related to `ZP-C-18`, which makes the failure
remotely inducible.
**ADRs.** Depends on ADR-002 (level-independence). Related to ADR-016 (structural compliance reasoning).
**Specification.** §3.4 gains containment ordering; §16 constraint C15 references this ADR.
**Invariants.** INV-IMPL-01 and INV-LEVEL-03 ratified with verification methods executable per platform.

## Future Work

- Determine per-platform enforcement mechanisms and their removal resistance.
- Design the recovery path so that it is available to users and not to software.
- Establish whether any supported platform cannot satisfy R1, and if so whether it remains supported.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. |
