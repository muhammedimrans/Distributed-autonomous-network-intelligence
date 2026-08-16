# Cryptographic Architecture

**Baseline:** Zero Protocol V1.0 (frozen) · **Date:** 2026-08-01
**Traces to:** Specification §5.6–§5.8, §6, §13 · ADR-005 (+Am.01), ADR-007, ADR-012

> **Scope.** This document specifies key hierarchy, lifetimes, derivation discipline and
> rotation. It does **not** select concrete algorithm parameters beyond what the frozen
> architecture names — that is Engineering Design.

---

## 1. Key hierarchy

```mermaid
flowchart TD
    subgraph AUTH["Authority"]
        AK["Authority signing keys<br/>SHIPPED WITH CLIENT · long-lived"]
    end
    subgraph NODE["Node"]
        NIK["Node identity key — Ed25519<br/>DURABLE. Reputation and eligibility attach here"]
        NEK["Epoch key material<br/>ROTATES. Used in per-hop agreement"]
        NIK -->|signs| CSR[ZeroCSR]
        CSR --> CERT[ZeroCert]
        AK -->|issues| CERT
        NIK -.publishes.-> NEK
    end
    subgraph SESSION["Per path, per hop"]
        EPH["Client ephemeral — X25519 + ML-KEM"]
        SS["Shared secret"]
        HK["Hop keys: routing, MAC, payload"]
        EPH --> SS --> HK
    end
    NEK --> SS

    R1["ONLY identity keys may be pinned in a client.<br/>Pinning packet-processing material makes rotation<br/>impossible without a client update — INV-TIME-03"]
    NEK -.-> R1
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class R1 note
```

## 2. Key classes

| Class | Lifetime | Rotates | Pinnable | Purpose |
|---|---|---|---|---|
| **Authority signing** | Long | On governance action | **Yes** — ships with client | Membership attestation |
| **Node identity (Ed25519)** | Durable | Never — compromise means revoke and replace | Yes | Identity, reputation anchor |
| **Node epoch material** | One epoch + grace | **Every epoch** | **No** | Per-hop key agreement |
| **Client ephemeral** | One handshake | Per handshake | No | Forward path agreement |
| **Hop session keys** | Path lifetime | Per path | No | Routing, MAC, payload |
| **Reply header keys** | Single use | Per header | No | Return path |

## 3. Primitives

| Primitive | Role | Notes |
|---|---|---|
| **X25519** | Classical ECDH component | One half of the hybrid |
| **ML-KEM** | Post-quantum KEM component | Other half. **Mandatory at the routing layer** |
| **HKDF** | Key derivation | Domain-separated, prefix-free labels |
| **BLAKE2** | Hashing, MAC construction | Used in routing MAC and filler |
| **ChaCha20** | Stream cipher | Length-preserving per-hop transform |
| **AEAD** | Authenticated encryption | **End-to-end payload only** — never per hop |
| **Ed25519** | Signatures | Identity, certificates, membership |

### 3.1 Hybrid construction

```mermaid
flowchart LR
    X["X25519 shared secret"] --> COMB["Combiner<br/>binds FULL transcript"]
    K["ML-KEM shared secret"] --> COMB
    T["Transcript: handshake type, all public values,<br/>node identity — LENGTH-DELIMITED"] --> COMB
    COMB --> HKDF[HKDF] --> KEYS[Hop keys]

    N["Secure unless BOTH components break.<br/>Transcript binding means the derived key<br/>depends on the exchange that produced it"]
    COMB -.-> N
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N note
```

**Post-quantum protection at the routing layer is mandatory and non-negotiable.** A negotiated
security property is not a security property: an adversary who influences negotiation selects
the weaker option, and one who merely observes learns which was selected. Capability
advertisement is also an anonymity-set partition (ADR-005, INV-PKT-01).

## 4. Derivation discipline

| Rule | Reason |
|---|---|
| Domain separation with prefix-free labels, one per purpose | Prevents key reuse across contexts |
| Transcript includes the handshake **type** identifier | Prevents cross-protocol confusion |
| All inputs length-delimited | Prevents ambiguity if a field later becomes variable-length |
| Node long-term identity is an input | Only the identity holder can complete the exchange — INV-AUTH-02 |

## 5. Per-hop transform vs end-to-end integrity

```mermaid
flowchart TD
    subgraph FORBIDDEN["FORBIDDEN — per-hop payload AEAD"]
        F1[Hop appends auth tag] --> F2["Packet shrinks per hop"]
        F2 --> F3["Wire length reveals position — ZP-C-01"]
        F1 --> F4["Node flips a bit, sees rejection at next hop"]
        F4 --> F5["TAGGING ORACLE: one-bit confirmation<br/>per packet, free — ZP-H-02"]
    end
    subgraph REQUIRED["REQUIRED — length-preserving + end-to-end"]
        R1["Stream transform, length preserved"] --> R2["Constant size everywhere"]
        R1 --> R3["Modification detected only at terminus"]
        R3 --> R4["Tagging attack requires ENDPOINT control"]
    end
    classDef bad fill:#fdecea,stroke:#b3261e
    classDef good fill:#eef7ee,stroke:#3b8c4f
    class F1,F2,F3,F4,F5 bad
    class R1,R2,R3,R4 good
```

**Accepted cost:** a corrupted payload traverses the full path before being discarded, so a
malicious relay can consume downstream resources. The architecture accepts this because
anonymity weaknesses outrank resource weaknesses in a system whose purpose is anonymity
(ADR-003 §Why).

## 6. Replay protection

```mermaid
flowchart LR
    P["Packet carries epoch"] --> W{Epoch current or previous?}
    W -->|no| R[Reject]
    W -->|yes| S{Seen this validity period?}
    S -->|yes| R
    S -->|no| A["Accept; record in NODE-GLOBAL structure"]
    RO["Epoch rollover"] --> WD["Discard detection state WHOLESALE"]

    N1["Bounded by TIME, never by intervening<br/>traffic volume — ZP-H-25"]
    N2["Node-global, never per circuit.<br/>Per-circuit state is an exhaustion vector — ZP-H-26"]
    N3["No dependence on state surviving restart;<br/>the epoch boundary closes the exposure"]
    W -.-> N1
    A -.-> N2
    WD -.-> N3
    classDef note fill:#fff6e5,stroke:#c8a15a,font-size:11px
    class N1,N2,N3 note
```

**Error-mode asymmetry:** where an approximate structure bounds memory, parameters must favour
accepting an occasional replay over rejecting legitimate traffic. A rejected packet is a
visible reproducible failure; an accepted replay is a security event whose consequence depends
on the adversary's other capabilities.

## 7. Signature verification

| Object | Signer | Verifier | Failure |
|---|---|---|---|
| Membership document | Authority set (threshold) | Client, node | Reject; remain ISOLATED |
| ZeroCert | Authority | Node, client | Reject node |
| Discovery record | Node identity | Peer | Discard; not selectable |
| Release artefact | Release trust root | Installer | Abort — **no override** |

**No unsigned path exists anywhere.** No warn-and-continue, no alternative unsigned endpoint.
This is INV-TRUST-01, and `directory.rs:258–264` already implements it correctly (`ZP-C-42`
closed).

## 8. Forward secrecy

```mermaid
flowchart TD
    N["Per-hop agreement uses the node's PUBLISHED key.<br/>There is NO ephemeral contribution from the node side."]
    N --> C["Therefore forward secrecy at this layer can come<br/>ONLY from that key ceasing to exist."]
    C --> R["Scheduled rotation + destruction after grace."]

    subgraph TL["Epoch timeline"]
        E1["Epoch N-1<br/>retained for in-flight"] --> E2["Epoch N — current"] --> E3["Epoch N+1 — published"]
        E1 -.destroyed after grace.-> X[(gone)]
    end
    R --> TL
```

**Exposure is bounded by the rotation period and the grace window, not eliminated.** There is
no post-compromise security: an adversary who compromises a node reads its traffic until keys
rotate. Path rotation, not a ratchet, is what bounds this.

## 9. Key destruction

| Event | Destroyed |
|---|---|
| Path rotation | Path key material |
| Level change | All path key material |
| Client shutdown | All path key material, then containment removed |
| Epoch grace elapsed | Previous-epoch node material |
| Node retirement | Identity key, then backups and provider snapshots |
| Reply header consumed | That header's key |

**Step "backups and provider snapshots" is the one operators skip.** A snapshot containing a
retired identity's keys is a live private key with no node behind it.

## 10. Construction provenance

ADR-005 Amendment 01 settles what was left open:

| Direction | Decision | Rationale |
|---|---|---|
| **Forward path** | **Retained** | RS-03 verified the MAC covers the full block including filler. Replacing verified-correct code with an adopted equivalent trades a demonstrated property for an assumed one |
| **Return path** | **Adopted** from an established specification | There is nothing to retain — verbatim forwarding is the *absence* of a construction. Designing reply headers here would be novel cryptographic design by a project with no standing independent review |

**These are not two constructions.** Reply headers share geometry, key schedule and epoch with
the forward direction — one construction, two directions (INV-PKT-01).

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Blueprint | Initial cryptographic architecture. |
