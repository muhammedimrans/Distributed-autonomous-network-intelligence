# Phase 2.5 — Ratification Sprint Results

**Document type:** Verification record
**Executed by:** Chief Protocol Architect
**Date:** 2026-07-29
**Method:** Direct inspection of the implementation on branch `windows-native` (67 source files, ≈44,800 LoC)
**Authority:** ARB-006 · `PHASE_2_5_RATIFICATION_PLAN.md`

---

## 1. Outcome

| # | Finding | Verdict | Invariants affected |
|---|---|---|---:|
| RS-03 | `ZP-M-04` | **FALSE POSITIVE** | 9 |
| RS-02 | `ZP-C-07` | **CONFIRMED — severe branch** | 1 |
| RS-04 | `ZP-C-28` | **CONFIRMED** | 4 |
| RS-05 | `ZP-C-15` | **CONFIRMED** | 5 |
| RS-01 | `ZP-C-12` | **CONFIRMED** | 2 |
| RS-06 | `ZP-C-36` | **CONFIRMED** | 1 |
| RS-07 | `ZP-H-26` | **CONFIRMED** | 2 |
| RS-08 | `ZP-M-66` | **CONFIRMED** | 3 |

**Seven confirmed, one disproved.** All 25 blocked invariants are now decided and may leave
`Pending Ratification`.

The architecture assumed favourable outcomes throughout. Seven of eight went the other way. Section 4
records the consequences.

---

## 2. Verification records

### RS-03 · `ZP-M-04` — Does routing authentication cover the filler region?

**Verdict: FALSE POSITIVE.** Closed.

**Evidence.** The MAC function accepts the complete routing block by type — a fixed-size array of the
full block length — and authenticates the ephemeral key concatenated with the entire block, filler
region included. Both the construction path and the processing path call the identical function with
the identical arguments; verification uses a constant-time comparison.

Filler is not zero padding. A dedicated filler-generation routine derives it from the keystreams of all
downstream hops, so it is deterministic, sender-precomputable, and reproduces exactly the block each
downstream hop's MAC was computed over.

**Assessment.** This is a correct implementation of the published construction. The concern that
motivated the finding does not exist. Route manipulation via the filler region is not possible.

**Invariants released:** INV-WIRE-01, INV-WIRE-02, INV-PKT-01, INV-PKT-02, INV-PKT-03, INV-PKT-04,
INV-ROUTE-03, INV-ROUTE-04 — and INV-ROUTE-03 is satisfied as written.

---

### RS-02 · `ZP-C-07` — Are return packets re-randomised per hop?

**Verdict: CONFIRMED at the severe branch.** This is the most serious result of the sprint.

**Evidence.** The relay's reply handler resolves an upstream address from a reverse-route table keyed
by the sending peer's address, then copies the received buffer verbatim and transmits it upstream. No
per-hop transform, no re-encryption, no re-MAC, no re-randomisation of any kind is applied.

**Consequence.** Identical bytes traverse every link of the return path. A passive observer on any two
return links associates them with certainty by content comparison alone. An observer on the client's
link and on the exit's link deanonymises the user directly, without timing analysis, without
cryptanalysis, and without operating any node.

The same code additionally confirms `ZP-H-09`: the reverse-route table is a predecessor-successor
association held at the relay for the flow's lifetime.

**Assessment.** ADR-006 identified this as the contingency under which the return path requires
immediate remediation ahead of the full redesign. That contingency has fired. The return direction of
Zero Protocol currently provides **no unlinkability whatsoever**.

**Invariants released:** INV-ROUTE-02 — status resolves to a confirmed violation in the current
implementation.

---

### RS-04 · `ZP-C-28` — Is cover traffic substituting or additive?

**Verdict: CONFIRMED.**

**Evidence.** The node-side cover task spawns a fixed-period timer and, on every tick, selects a random
live peer and transmits a cover packet. The loop body contains no reference to any queue, buffer, or
counter of real traffic. Emission is unconditional.

**Consequence.** Total emission is real traffic plus a constant. The real rate is recoverable by
subtracting a known quantity. Cover traffic in the current implementation hides absolute silence and
nothing else.

**Corroborating findings confirmed by the same evidence:**
- `ZP-H-29` — emission is on a fixed period, not a memoryless distribution.
- `ZP-H-30` — the mechanism is node-to-peer; there is no client-originated cover on the client's own
  access link, which is the link whose pattern correlates with the client's activity.
- `ZP-H-31` — cover is addressed to a random peer rather than routed through a circuit and returned.

**Assessment.** The protocol's flagship traffic-analysis property is not delivered by any mechanism
currently present. Specification §4.2's L3 guarantee is not merely overstated (ARB-014) — it is false.

**Invariants released:** INV-COVER-01, INV-COVER-02, INV-COVER-03, INV-PKT-04.

---

### RS-05 · `ZP-C-15` — Does a handshake downgrade path exist?

**Verdict: CONFIRMED.**

**Evidence.** Two independent downgrade routes exist.

The authenticated handshake is attempted only when a flag derived from the presence of a node identity
key in the directory record is set. A directory record lacking that key causes the client to use the
unauthenticated handshake without any failure being raised.

Separately, the response is dispatched by a conditional testing the response type byte, the response
length, and that flag. Any response failing those tests falls to the alternative branch, which
processes it as an unauthenticated exchange. An active adversary who suppresses or malforms the
authenticated response therefore induces the unauthenticated path.

**Assessment.** Authentication is optional in practice and can be removed by an on-path adversary at
will. INV-AUTH-01 and INV-AUTH-02 are violated in the current implementation.

**Invariants released:** INV-AUTH-01, INV-AUTH-02, INV-AUTH-03, INV-AUTH-04, INV-AUTH-05.

---

### RS-01 · `ZP-C-12` — Does primary-datapath traffic traverse the mixnet?

**Verdict: CONFIRMED.**

**Evidence.** The client establishes a splitter that routes packets by IP protocol number. Packets with
protocol 6 are dispatched to the userspace transport stack; all others are dispatched to the onion
path. The userspace stack is initialised with the exit node's address as a direct destination, and the
routing table is explicitly amended to make that address reachable outside the tunnel.

**Consequence.** All connection-oriented traffic — which is substantially all application traffic —
leaves the client on a direct path to the exit and does not traverse the onion construction. For that
traffic there is no onion routing, no mixing, and no per-hop unlinkability. The protections analysed
throughout the Version 2 specification apply, in the current implementation, to connectionless traffic
only.

**Assessment.** The finding is confirmed as stated. The Version 1 architecture diagram, which shows all
traffic entering the onion path, does not describe the implementation.

**Invariants released:** INV-WIRE-03, INV-LEVEL-01.

---

### RS-06 · `ZP-C-36` — Is protocol-mimicry framing applied over the datagram transport?

**Verdict: CONFIRMED.**

**Evidence.** The client's datagram receive path accepts inbound packets carrying transport-security
record headers and, failing a strict parse, retries with the mimicry unwrapper. The mimicry framing is
therefore present on the datagram datapath. The accepted record version is additionally the
non-conforming value identified in `ZP-C-35`.

**Assessment.** Record framing for a stream-oriented security protocol is being carried inside
datagrams, where that protocol does not occur. As recorded in ADR-008, this is a stronger signature
than unstructured traffic would produce. Both `ZP-C-36` and `ZP-C-35` are confirmed by the same
evidence.

**Invariants released:** INV-WIRE-04.

---

### RS-07 · `ZP-H-26` — Per-circuit replay memory versus node limits?

**Verdict: CONFIRMED.**

**Evidence.** The replay window is a set plus an ordering queue sized to 65,536 entries, allocated with
that capacity at construction. Instances are constructed per session in the node's session-establishment
paths, in addition to a single node-global instance.

**Consequence.** Replay detection memory scales linearly with the number of concurrent sessions an
adversary can induce, and sessions are inexpensive to create because the handshake is unauthenticated
(RS-05). The two findings compose into a remote memory-exhaustion vector.

**Invariants released:** INV-TIME-01, INV-TIME-02.

---

### RS-08 · `ZP-M-66` — Is exit flow-attribute allocation uniformly random?

**Verdict: CONFIRMED.**

**Evidence.** The forwarding table holds a single cursor initialised to the base of the ephemeral range.
The allocation routine reads the cursor, advances it, and returns the value. Allocation is sequential.
No randomness is consulted.

**Consequence.** Flows opened in succession by one client receive adjacent attribute values. An observer
of the exit's onward link groups a client's flows by proximity, defeating the separation that activity
isolation is intended to provide even once isolation exists.

**Invariants released:** INV-EXIT-01, INV-EXIT-02, INV-EXIT-03.

---

## 3. Findings incidentally confirmed

The sprint produced decisive evidence for findings outside its scope. Recorded for register update; no
new findings are raised.

| Finding | Confirmed by | Evidence |
|---|---|---|
| `ZP-H-09` | RS-02 | Reverse-route table is a predecessor-successor association held at the relay |
| `ZP-H-29` | RS-04 | Fixed-period timer, not a memoryless distribution |
| `ZP-H-30` | RS-04 | No client-originated cover exists |
| `ZP-H-31` | RS-04 | Cover is peer-addressed, not circuit-routed and returned |
| `ZP-C-35` | RS-06 | Non-conforming record version accepted on the datagram path |

---

## 4. Consequences for the architecture

### 4.1 The architecture's assumptions were optimistic

Every Pending Ratification marker was written on the assumption that the finding would be disproved.
Seven of eight were confirmed. No specification section requires redesign as a result — the
architecture already specifies the correct behaviour in each case — but the gap between the
architecture and the implementation is substantially wider than the markers implied.

### 4.2 `ZP-C-07` changes sequencing

ADR-006 anticipated this branch and required an interim remediation ahead of the full reply-block
redesign. The interim fix is now mandatory and is added to the freeze criteria as **F-12**.

### 4.3 The current implementation's honest security position

Stated so that no document overstates it while remediation is outstanding:

| Property | Current implementation |
|---|---|
| Confidentiality of connectionless traffic | Provided |
| Confidentiality of connection-oriented traffic | Provided point-to-point only; no onion layering |
| Per-hop unlinkability, forward direction | Provided for connectionless traffic |
| Per-hop unlinkability, return direction | **None** |
| Onion routing for application traffic | **None** |
| Traffic-analysis resistance | **None** |
| Hop authentication | **Optional; removable by an on-path adversary** |

The Security Model already classifies anonymity as Conditional and unachieved. That classification is
correct and is now supported by direct evidence rather than by inference from network scale alone.

---

## 5. Register updates required

| Finding | New status | Evidence |
|---|---|---|
| `ZP-M-04` | `False Positive` | RS-03 |
| `ZP-C-07` | `Confirmed` | RS-02 |
| `ZP-C-12` | `Confirmed` | RS-01 |
| `ZP-C-15` | `Confirmed` | RS-05 |
| `ZP-C-28` | `Confirmed` | RS-04 |
| `ZP-C-36` | `Confirmed` | RS-06 |
| `ZP-H-26` | `Confirmed` | RS-07 |
| `ZP-M-66` | `Confirmed` | RS-08 |
| `ZP-C-35`, `ZP-H-09`, `ZP-H-29`, `ZP-H-30`, `ZP-H-31` | `Confirmed` | §3 |

**All 25 previously blocked invariants leave `Pending Ratification`.** Twenty-four are ratified as
written; INV-ROUTE-03 is ratified and additionally verified as already satisfied by the implementation.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Sprint executed. 7 confirmed, 1 disproved. |
