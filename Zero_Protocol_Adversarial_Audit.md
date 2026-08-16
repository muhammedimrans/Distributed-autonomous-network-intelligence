# Zero Protocol — Adversarial Security & Architecture Audit

**Target:** Zero Protocol v0.1.0-alpha.1, branch `windows-native` (`706d45c`)
**Basis:** *Zero Protocol: A Decentralized, Post-Quantum Sphinx Mixnet VPN…* (regenerated-from-source specification)
**Posture:** Adversarial. The goal of this document is to break the system, not to validate it.
**Date:** 2026-07-27

---

## 0. Scope, Method, and Epistemic Status — read this first

You asked for a review of "every source file." I do not have the repository — I have the
specification document, which the project itself states was regenerated from the source tree and
treats the code as authoritative. That is a good document; it is unusually honest, and it is
detailed enough (wire formats, constants, KDF labels, module names) to support real cryptanalysis.
It is not a substitute for reading the code.

So every finding below is tagged:

| Tag | Meaning |
|---|---|
| **[SPEC]** | The flaw is visible in the specification itself. If the doc is accurate, the flaw is real. |
| **[INFER]** | Follows necessarily from stated constants/behaviour, but the code could contain a mitigation the doc omits. **Verify before acting.** |
| **[CHECK]** | A hypothesis with high prior probability given the described design. Listed so you can go look. |

I have included, at the end, a **verification checklist** (§10) of the exact greps and tests to run
to resolve every `[INFER]`/`[CHECK]` item. Do that before you triage. An auditor who guesses and
asserts is worse than useless.

One meta-point up front: the specification's own §12.6 "Open hardening gaps" list is good, and I am
not going to spend this document restating your own known issues. **Almost everything I rank as
critical below is *not* in that list.** The gaps you already know about are, with one exception
(unsigned consensus), less severe than the ones you don't.

---

## 1. Executive Summary — the verdict

Zero Protocol is an ambitious and unusually broad piece of systems engineering. The Rust is
presumably competent, the test count is real, the CI discipline is better than most academic
prototypes, and the documentation honesty is genuinely rare. None of that is the question. The
question is whether it delivers anonymity against a serious adversary, and the answer is **no, not
currently, and not for reasons that are fixed by closing the listed gaps.**

Five conclusions, in descending order of importance:

**1. The system is not a mixnet. It is a circuit-based onion router that pays a mixnet's costs.**
Sphinx's value proposition is *stateless, bitwise-unlinkable, fixed-size* packets. Zero Protocol
maintains per-hop session state, per-circuit reply-key windows, circuit IDs, circuit rotation
timers, and circuit health pings. Once a relay holds `(prev_hop → next_hop)` state for a circuit,
Sphinx's unlinkability theorem no longer describes the deployed system: the relay *knows* the flow.
You are paying a public-key operation per data packet (the mixnet cost) and receiving circuit-level
linkability (the onion-routing cost). This is the worst quadrant of the design space and it is the
root cause of both the poor throughput and several of the anonymity findings below.

**2. Packet size is not constant across hops, which breaks the central Sphinx invariant.** The spec
states the payload grows +16 B per AEAD layer at the client and shrinks 16 B per hop. That makes
wire size a monotone function of hop position (1408 → 1392 → 1376 → 1360). A passive observer reads
circuit position off the length field. This is a fatal, mechanical break of bitwise unlinkability,
and it is a five-line fix.

**3. TCP — i.e. essentially all user traffic — appears not to traverse the mixnet at all.** §11.1:
"The packet splitter routes TCP to the userspace stack and ICMP/UDP/other to the Sphinx path." If
that sentence is literally true, then web browsing is not onion-routed, and the anonymity properties
described in §12 apply only to ping and DNS. This must be resolved before any other work happens; it
either invalidates the threat model or the documentation.

**4. The default privacy level (L3) provides negligible traffic-analysis resistance.** One mix hop,
20 ms mean delay, no client cover traffic, no loop traffic, and cover emitted on a fixed 40 ms clock
that is additive to real traffic rather than replacing it. Against an entry+exit correlator with a
few thousand packets, this is decorative. §12.2's proof bounds *per-packet* advantage; real
correlators integrate over the flow, and the log-likelihood ratio grows linearly in packet count.
The security analysis is not wrong, it is answering the wrong question.

**5. Path-selection integrity — not cryptography — is the soft underbelly.** Per-client reputation
weighting, unsigned-consensus fallback, unauthenticated gossip, FIFO Kademlia bucket eviction, and
grindable node IDs together mean an adversary does not need to break X25519 or ML-KEM. They need to
make you *choose them*, which is cheap. Every hour of work on PQ Sphinx v2 is an hour not spent on
the thing that will actually deanonymize your users.

**Overall production readiness: 2/10.** The correct label is "research prototype," which the project
already uses. My concern is that the documentation's confident security analysis (§12) is written in
a register that will mislead a reader — and possibly the authors — about how much of the claimed
security is actually delivered by the deployed configuration.

---

## 2. The Core Architectural Critique

Before subsystems, the thing that should shape the roadmap.

### 2.1 You have to pick: message-oriented mixnet, or high-throughput onion router

These are different systems with different physics.

| | Mixnet (Loopix / Katzenpost / Nym) | Onion router (Tor) |
|---|---|---|
| Unit | Message / packet | Circuit |
| Per-packet crypto | Public-key (Sphinx) per hop | Symmetric only, after ntor setup |
| Relay state | None (stateless) | Per-circuit |
| Latency | Seconds (by design) | ~100–300 ms |
| Throughput | KB/s per client | MB/s per client |
| GPA resistance | Plausible, with cover + delay | None claimed |
| Fit for "full-tunnel VPN" | **No** | Marginal |

Zero Protocol takes the packet format and per-packet public-key cost from column A, the statefulness
and circuit lifecycle from column B, and the latency budget from column B, and then advertises the
anonymity of column A. The 195–576 KB/s throughput numbers are the physics asserting themselves.

**A full-tunnel IP VPN and a Loopix-class mixnet are not compatible goals.** Loopix's own paper is
explicit that its anonymity comes from delays measured in seconds and a sending process decoupled
from application timing. You cannot decouple sending from application timing and also carry TCP with
usable RTT. Nym reached the same wall and now positions the mixnet for messaging/mixnet-native apps,
with a separate low-latency "NymVPN wireguard mode" that makes *no* mixnet claims.

**Recommendation (architectural, highest impact):** split the product into two explicitly-labelled
modes with different, honest claims.

- **Mode A — "Onion VPN."** Circuit-based, ntor-style setup, symmetric AEAD per data cell, 3 hops,
  no per-packet public key ops. Claims: resistance to single malicious relays, ISP, and destination.
  **Explicitly does not claim GPA resistance.** This is Tor-with-PQ-and-IP-tunnelling, which is a
  genuinely valuable and honest product.
- **Mode B — "Mixnet."** True stateless Sphinx, SURB replies, sender-chosen Exp(λ) delays in the
  header, seconds of latency, message-oriented (or TCP-over-mixnet with a large window and the user
  told to expect it). Claims: GPA resistance *conditional on network size*.

Trying to be both is why the packet format is stateful, the mixing is 20 ms, and the cover traffic
is additive. Each of those is a compromise made to keep the other goal alive, and each compromise
individually destroys the property it was compromising for.

### 2.2 Four privacy levels is a design error

L1–L4 differ in hop count (1/3/4/4), transport framing (raw / obfs4-lite / TLS-morph), cover
interval (none / none / 40 ms / 200 ms), and loop traffic. **Every one of those differences is
visible on the wire.** An observer classifies each user into one of four buckets before doing any
other analysis, cutting the anonymity set by ~4× (more, in practice, because the distribution is not
uniform — the doc says L3 is the default, so L1/L2/L4 users are rare and therefore *highly*
distinguishable).

Tor has one mode. Signal has one mode. WireGuard has one mode. This is not an accident: **in an
anonymity system, user-visible configuration is an anonymity-set partition, and configuration that
changes the wire image is a direct fingerprint.**

Also: L1 (single hop, raw, no mixing) is not a privacy level. It is a proxy. Shipping it under a
"privacy level" label in a tool called Zero Protocol invites users to select it and be deanonymized
by their ISP. Delete it or rename it "no privacy — debug only."

**Recommendation:** collapse to one wire-visible profile per mode. If you must expose a
latency/throughput knob, ensure it changes *nothing* observable: same hop count, same cell size,
same transport, same cover schedule — only the queueing discipline inside the mix, which the network
already hides.

---

## 3. Subsystem Review

### 3.1 Sphinx v1 Packet Format — `sphinx.rs`

**What it does.** Fixed-size onion cell: `alpha`(32) ‖ `gamma`(32) ‖ `beta`(256) ‖ payload(1024).
Per-hop X25519 with the node's long-term key, BLAKE2b KDF tree into five prefix-free labelled keys,
ChaCha20 keystream over `beta`, XChaCha20-Poly1305 layer on the payload, alpha blinded per hop.

**Assessment.** The header construction is faithful to Danezis–Goldberg and the C04 fixes (prefix-free
labels, derived payload nonce, keyed MAC) are correct and well-reasoned. The payload construction
is not.

---

**ZP-C-01 — Packet size leaks hop position; bitwise unlinkability is broken. [SPEC] — CRITICAL**

The spec states the payload "grows +16 B AEAD tag per layer" and the wire packet is "growing to
~1408 B leaving the client … and shrinking by 16 B per hop."

Concretely, for a 4-hop L3/L4 path the on-wire sizes are:

```
client→entry  1408 B
entry→relay   1392 B
relay→mix     1376 B
mix→exit      1360 B
```

Consequences:

1. **Hop position is public.** Any passive observer on any link learns exactly how many hops remain.
2. **Cross-link correlation is trivial.** A GPA (or two-vantage adversary) links "1392 B egress from
   node X" to "1392 B ingress at node Y" with the size field alone, before touching timing.
3. **Path length is public**, which combined with the per-level hop counts (§2.2) reveals the user's
   privacy level.
4. **Cover cells must match**, and if cover cells are generated at a single size they are
   distinguishable from real cells at every hop but one.
5. The §12.1 unlinkability argument is void as stated. The Sphinx proof assumes a fixed-length
   packet; you have a variable-length one.

This is the single most mechanical, most certain break in the system, and it exists because
per-layer AEAD tags were used where Sphinx specifies a length-preserving transform.

**Fix — three options, in order of preference:**

- **(A) Length-preserving per-hop payload transform + one end-to-end tag (recommended).** Replace the
  per-hop AEAD with an unauthenticated per-hop stream cipher (ChaCha20 under `k_pay`, deterministic
  nonce as you already do). Put a *single* Poly1305/BLAKE2b-MAC tag inside the innermost payload,
  keyed end-to-end client↔exit. Payload size is then invariant. Integrity of the payload is checked
  once, at the exit — which is exactly Sphinx's model, and the accepted answer to tagging attacks is
  that the end-to-end check detects them.
- **(B) Pad-back.** Keep per-hop AEAD but after stripping a 16-byte tag, append 16 bytes of
  deterministic filler derived from the hop key — exactly the mechanism you already use for `beta`.
  The client precomputes the same filler when building. Works, but doubles the filler machinery and
  keeps the per-hop tagging oracle (see ZP-H-02).
- **(C) SPRP.** Use a wide-block cipher over the payload (LIONESS, as in original Sphinx and
  Katzenpost; or AEZ). Strongest theoretically, most implementation work, and LIONESS is
  4 passes over 1 KB per hop.

Take (A). Add a test that asserts **byte-for-byte equal packet length at every hop for every
supported path length**, including cover and loop cells. The absence of that test is why this
survived 2,294 cases.

---

**ZP-H-02 — Per-hop AEAD creates a tagging/confirmation oracle. [SPEC] — HIGH**

With option (B) or the current design, a malicious hop *i* can flip a payload bit and the packet is
dropped at hop *i+1* rather than at the exit. A colluding pair `(i, observer)` therefore has a
one-bit confirmation channel per packet with no false positives, at zero cost. Under option (A),
tagging is only detected end-to-end and the adversary must control the exit — the standard, accepted
tradeoff. Another reason to prefer (A).

---

**ZP-H-03 — No per-hop delay in the routing header; mixes choose their own delay. [SPEC] — HIGH**

The 64-byte routing slot is `addr(32) ‖ next-gamma(32)`. There is no delay field. §6.1 says the mix
node samples Exp(λ) locally.

This inverts Loopix. In Loopix (and Katzenpost, and Nym) the **sender** samples `d_i ~ Exp(λ)` for
each hop and encodes it in the routing slot, MAC-protected by `gamma`. Reasons this matters:

- **A malicious mix sets `d = 0`.** The client cannot detect it, cannot prove it, and cannot route
  around it. One adversarial mix in the path removes the mixing property for every packet crossing
  it — and at L3 there is exactly **one** mix hop, so a single compromised mix reduces L3 to plain
  onion routing.
- **The client cannot control its own latency budget** or reason about its end-to-end delay
  distribution, which is what the anonymity argument depends on.
- **Loss of the "delay is part of the packet" invariant** also blocks SURBs and sender-controlled
  loop scheduling later.

**Fix:** extend the routing slot to `addr ‖ delay(4, µs or ms) ‖ flags ‖ next-gamma`. `gamma` already
covers `beta`, so the delay is authenticated for free. Slot length must stay uniform. If 64 B is
tight, go to 96 B slots (`BETA_LEN` 384, `SPHINX_LEN` 1472 — still one frame with a 1500 MTU path,
but check your MTU story first, see ZP-M-15). Enforce a max delay server-side to bound queue memory.

---

**ZP-M-04 — `beta` filler derivation must be verified. [CHECK] — MEDIUM (CRITICAL if wrong)**

The spec says "shift `beta` left one slot, filler-padding the tail." For Sphinx to work, that filler
must be the *keystream continuation* beyond `BETA_LEN`, deterministic and precomputable by the
sender, and it must be inside the `gamma` MAC at every subsequent hop. If the implementation instead
(a) fills with random bytes, or (b) excludes the filler region from `gamma`, then you have a header
truncation vulnerability: an adversary can rewrite the tail of `beta` without invalidating the MAC,
enabling route manipulation and n-1 style attacks.

Given the system demonstrably forwards packets end-to-end, (a) is unlikely. (b) is possible and
would not break functionality. **Verify explicitly**: does `gamma` cover all 256 bytes of `beta`
including the filler region, at every hop?

---

**ZP-M-05 — `MAX_HOPS = 4` with 4-hop paths leaves zero slack. [SPEC] — MEDIUM**

At L3/L4 the path is exactly `MAX_HOPS`. That means: (i) no room for future per-hop commands
(delays, drop instructions, SURB markers) without a format break; (ii) path length is not variable,
so it cannot be used to hide anything; (iii) any future 5-hop or vanguard-extended path needs a wire
format change. Sphinx's whole point is that the header is *independent of actual path length* —
you should be padding shorter paths to `MAX_HOPS` and setting `MAX_HOPS` above your operating point
(Katzenpost uses 5; Nym uses 5). **Recommend `MAX_HOPS = 6–8` and always padding to it**, so that
path length is never observable and you have room for routing commands.

---

**ZP-L-06 — Deterministic nonce = key is fine, but fragile. [SPEC] — LOW**

`nonce = BLAKE2b-24(k_pay ‖ "…nonce")` means nonce-reuse ⟺ key-reuse, which holds as long as
`k_pay` is per-packet. Correct today. But it silently becomes catastrophic the moment anyone reuses a
Sphinx header (e.g. a "retransmit the same cell" optimisation). Add a comment and, better, mix a
per-packet counter or the `gamma` value into the nonce derivation so reuse requires two independent
mistakes.

---

### 3.2 Return Path, Circuit State, and the Statefulness Problem

**What it does.** `MSG_SPHINX_REPLY (0x08)` = `[0x08][payload 1024][MAC 32]`. The exit derives
`k_reply`; the client keeps a rolling 256-entry window of exit reply keys per circuit and verifies
constant-time before TUN injection.

---

**ZP-C-07 — The reply path may be bitwise-identical end-to-end. [INFER] — CRITICAL if confirmed**

The reply message as specified carries **no header** — no alpha, no beta, no per-hop routing
information. Therefore the return path must be routed by per-hop circuit state. Two possibilities:

- **(i) The exit encrypts once and relays forward verbatim.** Then the same 1057 bytes traverse
  every return link. A passive observer on *any two* return links links them with certainty. A
  passive observer on the client link and the exit link deanonymizes trivially. **This is a total
  break.** The phrase "the client keeps a rolling window of *exit* reply keys and verifies each reply"
  points at this reading: the client verifies the *exit's* MAC, which implies the exit's MAC survives
  intact to the client, which implies no per-hop re-MAC, which strongly implies no per-hop
  re-encryption.
- **(ii) Each hop adds a layer and re-MACs.** Then return packets are unlinkable per hop, and the
  client verifies only the innermost. This is correct, but the spec's phrasing does not describe it,
  and the fixed 1024 payload means the layers must be length-preserving (stream cipher) — which
  would be inconsistent with the forward path's expanding AEAD.

**Resolve this immediately.** If (i), it is the highest-severity finding in this document, above
ZP-C-01. Fix: onion-encrypt the reply per hop with a length-preserving stream cipher under the same
`k_reply` KDF tree, re-MAC at each hop with that hop's reply key, and have the client peel all layers.
Better: **implement real SURBs** (single-use reply blocks) as in Sphinx/Katzenpost/Nym, which give
the return path the same stateless unlinkability as the forward path and eliminate the need for
per-hop return state entirely.

---

**ZP-H-08 — Reply-key window search is a CPU-DoS amplifier and a timing oracle. [SPEC] — HIGH**

"Verify the reply MAC against every circuit's reply-key window (necessary under CGNAT, where sockets
share an external port)."

3 circuits × 256 keys = **768 BLAKE2b MACs over ~1056 bytes per inbound packet.** At ~1 µs per MAC
that is ~770 µs of CPU per packet.

- At the measured L3 throughput (576 KB/s ÷ 1408 B ≈ 409 pps) that is **~31% of a core spent
  verifying replies.**
- An attacker who can send UDP to the client's external port (trivial: the guard, anyone on-path,
  or anyone who has learned the 5-tuple) floods junk 1057-byte packets. **~1,300 pps saturates a
  core.** This is a remote, unauthenticated, single-packet-cost-asymmetry DoS against every client.
- The number of MACs computed before a match is a **timing side channel** revealing which circuit
  and which window position matched — i.e. leaking circuit identity and reply-key age to anyone who
  can measure the client's response latency.

**Fix:** put an opaque, rotating **key identifier** in the reply (like QUIC connection IDs or
WireGuard's receiver index): `[0x08][key_id 8][payload][MAC]`, where `key_id = truncate(BLAKE2b(k_reply ‖ "reply-kid"))`.
Lookup becomes an O(1) hash-map hit; one MAC per packet. Rotate `key_id` with the key so it is not a
long-term linkable tag. Add a token-bucket on failed verifications per source.

---

**ZP-H-09 — Per-hop circuit state nullifies the stateless-unlinkability claim. [SPEC] — HIGH (design)**

Relays hold sessions keyed by circuit ID (`0x04` "circuit-id hint", `0x03` relay forwarding, reply
routing state, health pings, 10-minute rotation). A relay with `(prev, next)` state *is* a linking
oracle for that circuit, for its lifetime, regardless of Sphinx. §12.1's `c ≤ k-2` argument is about
a single packet; with circuit state the adversary gets the whole flow.

This is the concrete manifestation of §2.1. Under the Mode A/Mode B split, Mode A accepts this
honestly (it's Tor's model); Mode B must eliminate it (stateless forwarding + SURBs).

---

**ZP-M-10 — Circuit IDs are a linkability tag. [CHECK] — MEDIUM**

If circuit IDs are stable for the circuit lifetime and visible in the outer message (they appear to
be, given `0x04`, `0x03`, and `HS_CIRCUIT_ID_FLAG = 0x8000_0000`), they are a cleartext flow
identifier on every link. QUIC solved this with rotating connection IDs; Tor uses per-hop-distinct
circ IDs so a relay cannot link its input and output circ ID by value. **Verify that circuit IDs are
per-hop-distinct and not carried unencrypted across a hop boundary.** If a single circuit ID is
visible on both sides of a relay, that alone links the circuit for a passive observer.

---

**ZP-H-11 — `HS_CIRCUIT_ID_FLAG` partitions the anonymity set by design. [SPEC] — HIGH**

Setting the high bit of the circuit ID for hidden-service circuits means any relay — and any
observer who can see circuit IDs — can classify traffic as "hidden service" vs "VPN exit." HS users
are a small minority; separating them is a large anonymity loss for exactly the users who need it
most. Tor deliberately makes onion-service circuits indistinguishable from exit circuits at the
relay level.

**Fix:** namespace internally (a separate map, or a type tag in local state), never on the wire.
Draw circuit IDs from one uniform random space.

---

### 3.3 The TCP Split Path — the elephant

**ZP-C-12 — TCP traffic appears to bypass the mixnet entirely. [SPEC/INFER] — CRITICAL**

§11.1: *"The packet splitter routes TCP to the userspace stack and ICMP/UDP/other to the Sphinx
path."*

Read literally, this says: HTTP, HTTPS, SSH, and every other TCP application — that is, effectively
100% of what a VPN user cares about — does **not** go through `build_sphinx_packet_with_exit_key`.
Meanwhile §4.1's architecture diagram claims `outbound: TUN → pad(1024) → Sphinx/onion → UDP/TLS`
for everything, and §12 analyses the anonymity of the Sphinx path as though it carried user traffic.

Three possibilities, all bad:

1. **TCP egresses via a direct exit proxy after the userspace stack terminates it.** Then whoever
   terminates that proxy connection sees client-associated traffic and destination simultaneously.
   Depending on where the proxy connection originates, this is anywhere between "the guard sees
   everything" and "there is no anonymity at all."
2. **TCP is re-injected into the Sphinx path after userspace-stack processing** and the sentence is
   just poorly worded. Then the finding reduces to a documentation defect — but a severe one,
   because it means the primary datapath's routing is not clearly specified anywhere.
3. **TCP goes over the real-TLS-to-guard channel only** (single hop). Same conclusion as (1).

**This must be resolved before any other work.** Instrument it empirically rather than by reading
code: run L3, `curl https://example.com` through the tunnel, and packet-capture on all four relays.
If the exit does not see a Sphinx cell arrive from the mix carrying that flow, the mixnet is not
carrying TCP.

If the answer is (1) or (3), the correct response is not a patch — it is to acknowledge that the
current shipping system provides *proxy-grade* privacy for TCP and to fix the documentation
immediately, because users making risk decisions on §12 would be making them on false information.

**Related:** a split-TCP design (terminate locally, re-originate at exit) is not inherently wrong —
it is what Tor does, and it has real benefits (no TCP-over-TCP meltdown, no end-to-end sequence
number correlation, RTT decoupling). The problem is exclusively whether the re-originated stream
traverses the mixnet.

---

**ZP-H-13 — Hand-rolled userspace TCP stack. [SPEC] — HIGH**

`tun_stack.rs` "answers SYNs with synthetic SYN-ACKs and tracks sequence/ack state." A bespoke TCP
implementation is:

- **A large memory-safety-adjacent attack surface** (Rust prevents UAF, not state-machine confusion,
  integer wraparound in sequence arithmetic, or reassembly-buffer exhaustion).
- **A fingerprint.** ISN generation, window scaling, MSS, SACK behaviour, RTO backoff, and
  TCP-option ordering are all observable *at the exit* and identify Zero Protocol users to any
  destination server. Tor avoids this by having the exit use the host OS stack; here the exit
  re-originates, so the exit's stack is what's seen — good — but the *client-side* synthetic stack
  can leak through in MSS/window choices propagated to the exit.
- **A DoS surface.** Half-open connection tables, out-of-order reassembly buffers, and zero-window
  handling are the classic exhaustion targets.

**Recommendation:** replace with `smoltcp` — mature, `no_std`, widely deployed, fuzzed, and designed
for exactly this. If you keep the bespoke stack, it needs its own fuzzing corpus and an explicit
resource-bound audit (max half-open, max reassembly bytes per flow, global cap).

---

### 3.4 Hop Handshakes and Hybrid PQ Key Exchange

**What it does.** Four types: `0x01` classical, `0x04` classical+circ-id, `0x30` PQ hybrid
unauthenticated, `0x31` PQ hybrid with ZeroCert.

---

**ZP-C-14 — The default hop handshake (`0x30`) is unauthenticated. [SPEC] — CRITICAL**

`0x31` is the only authenticated handshake, and §5.8 states the PKI "is not yet wired into the
running handshake" for general use; §9.6 states HS circuits use `0x30`. So in the deployed
configuration, the client performs an **anonymous, unauthenticated** key exchange with each hop and
binds it to a node identity only via whatever the directory/DHT told it — which is itself
unauthenticated in the fallback path (ZP-C-19).

Chain the primitives: unsigned consensus fallback → attacker supplies node list → attacker's X25519
keys → `0x30` completes happily → **full MITM of every hop, complete deanonymization, no crypto
broken.** This is the realistic attack on Zero Protocol today and it costs an adversary nothing but
a network position or a poisoned DHT.

**Fix:** there is no acceptable state in which an anonymity network performs an unauthenticated hop
handshake. Make node-key authentication mandatory:
- Bind the node's long-term Ed25519 identity into the handshake transcript and require a signature
  or a MAC that only the identity-key holder can produce (Tor's **ntor** does this with the node's
  long-term `B` in the KDF — no signature needed, and it is the right model here).
- Retire `0x01`/`0x04` entirely. Retire `0x30` as soon as `0x31` (or ntor-style binding) is
  universal. Every retained unauthenticated variant is a downgrade target.

---

**ZP-C-15 — Probable `0x31 → 0x30` downgrade. [CHECK] — CRITICAL if present**

If the client falls back to `0x30` when `0x31` fails (cert missing, cert expired, node advertises no
cert), an active attacker forces the downgrade by dropping or corrupting `0x31` responses.
**Verify there is no fallback path.** If there is, remove it and hard-fail. This is the single most
common way authenticated handshakes are defeated in practice.

---

**ZP-H-16 — Hybrid KEM combiner lacks transcript binding. [SPEC] — HIGH**

`hybrid_derive_keys = BLAKE2b("hybrid_key: " ‖ classical_circuit_key ‖ pq_ss)`.

The combiner ingests only the two shared secrets. It does not ingest the ML-KEM ciphertext, the
ML-KEM encapsulation key, or the X25519 public keys. Modern hybrid analysis (X-Wing, Barbosa–Gellert–
Hesse–et al. 2024; the TLS hybrid design; the ETSI/NIST guidance) requires binding the transcript
into the combiner to preserve IND-CCA of the composite. ML-KEM's own FO transform hashes the
ciphertext internally, which mitigates but does not substitute — in particular it does not bind the
*classical* half or the association between the two.

Note also: `0x31`'s `pq_auth_derive_circuit_key(ss_x, ss_pq) = BLAKE2b-256("zero-pq-v1-ck:" ‖ ss_x ‖ ss_pq)`
has the same shape, and the separate 2,632-byte confirmation transcript is a *different*
construction that does not feed the key schedule. Confirmation-after-the-fact is weaker than
binding-into-the-key.

**Fix — adopt X-Wing verbatim.** It is standardised, has a proof, and is a drop-in:
```
ss = SHA3-256( ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519 ‖ XWingLabel )
```
Or, if you want to stay in BLAKE2b: `BLAKE2b-256("zero-hybrid-v2" ‖ len‖ss_pq ‖ len‖ss_x ‖ len‖ct_mlkem ‖ len‖ek_mlkem ‖ len‖pk_c ‖ len‖pk_s ‖ len‖handshake_type)`.
**Length-prefix every field** — you currently rely on all fields being fixed-length, which is true
now and will silently stop being true the first time someone adds a variable-length extension.
**Include `handshake_type`** so `0x30` and `0x31` derive provably different keys and downgrade is
cryptographically detectable.

---

**ZP-H-17 — Unauthenticated handshakes are a CPU-exhaustion DoS with no cookie defence. [SPEC] — HIGH**

A `0x30` request costs the relay one X25519 (~50–100 µs in dalek) plus one ML-KEM-768 decapsulation
(~30–200 µs depending on the crate's backend) — call it ~150–300 µs — for a **1,217-byte
unauthenticated UDP packet from a spoofable source.** A single attacker at 10 kpps consumes 1.5–3
CPU-seconds per second. Your reference nodes are single-core 2 GHz Hetzner VPSes. **One attacker with
a 100 Mbit link takes the entire network offline**, and can do it with spoofed source addresses so
you cannot even blocklist.

Worse, if the relay allocates session state before the handshake completes, it is also a memory
exhaustion (SYN-flood analogue).

**Fix — implement WireGuard's cookie mechanism.** It is precisely designed for this and is the best
solution in the literature:
- **MAC1** = `MAC(HASH(label ‖ responder_static_pubkey), msg[0..])`. Proves the sender knows the
  responder's public key. Costs the responder one cheap MAC before any public-key op; junk is
  dropped for ~200 ns instead of 200 µs. **~1000× reduction in attack amplification.**
- **MAC2** = a cookie bound to the sender's source IP, issued under load, encrypted to the sender.
  Proves address ownership, killing spoofed floods.
- **Silence on failure.** Never respond to a packet that fails MAC1 — this simultaneously defeats
  active probing (§3.8).
- **No state until the handshake completes.**

Also add per-source-IP token buckets, and consider a client puzzle (see ZP-M-40) under sustained load.

---

**ZP-C-18 — `assert_ne!` on the all-zero shared secret is a remote unauthenticated panic. [SPEC] — CRITICAL**

§5.2 and §12.6: low-order DH outputs are rejected via `assert_ne!` "a panic path." Any peer that
sends a low-order X25519 point (there are exactly 8, all publicly known constants) triggers a panic.

- If `panic = "abort"` in the release profile (common for daemons), this is **a single-packet remote
  process kill**, unauthenticated, against every relay and client.
- If unwinding, it kills the Tokio task — which may leave the circuit table, replay window, or
  session map in an inconsistent state, and repeated triggering is still a DoS.
- Panics in async tasks are also frequently swallowed, meaning the failure is silent.

Your own §12.6 lists this as a "low-order key handling" gap. **It is not a low-severity hygiene item;
it is a one-packet remote DoS.** Escalate it.

**Fix:** return `Err(HandshakeError::LowOrderPoint)`, drop silently, increment a metric. Then do a
repo-wide sweep for `assert!`, `assert_eq!`, `assert_ne!`, `unwrap()`, `expect()`, `panic!()`,
`unreachable!()`, `todo!()`, and raw slice indexing **on any code path reachable from network
input** — and gate them with lints (§3.19).

---

**ZP-M-19 — `0x31` transcript appears to exclude ~2 bytes. [INFER] — MEDIUM**

Request 1249 B + response 1449 B = 2698 B; minus the 64-byte MAC = 2634 B. The spec says the
transcript is **2,632** bytes. Two bytes are unaccounted for — most plausibly the two `0x31`
message-type prefixes.

Excluding the message type from the transcript is exactly the omission that enables cross-protocol
and downgrade confusion. **Verify and include every byte, including type prefixes and any version
field.** TLS 1.3's transcript hash covers every handshake byte for this reason.

---

**ZP-M-20 — `ml-kem 0.3.0-pre`: pre-release crate carrying the entire PQ claim. [SPEC] — MEDIUM/HIGH**

Concerns, in order:
1. **Pre-release, meaning API and possibly behaviour are unstable and it has not had the scrutiny of
   a 1.0.** Your PQ security property rests entirely on it.
2. **KyberSlash-class side channels.** The 2023–24 KyberSlash family were secret-dependent division
   timings in Kyber implementations, exploitable for key recovery. Relays decapsulate
   **attacker-chosen ciphertexts** on every handshake — the ideal chosen-ciphertext timing oracle.
   Confirm the crate version post-dates the fixes and that it has no secret-dependent branches or
   divisions. Ideally benchmark decapsulation time against structured ciphertexts.
3. **No evidence of FIPS 203 KAT/ACVP testing.** Correctness of a lattice KEM is not something 2,294
   generic tests establish.

**Recommendation:** switch to `libcrux-ml-kem` (formally verified in F*/HACL, used in Firefox's
production PQ stack) or a binding to the reference/AVX2 implementation via `pqcrypto`. Add the NIST
ACVP vectors to CI as a hard gate. Add a constant-time test (e.g. `dudect`-style, or ctgrind under
Valgrind) for decapsulation.

---

**ZP-M-21 — Confirm ML-KEM decapsulation-key ephemerality and zeroization. [CHECK] — MEDIUM**

Forward secrecy of `0x30`/`0x31` requires the client's ML-KEM decapsulation key to be ephemeral,
used once, and zeroized. Verify: it is not cached across circuit builds, it is `Zeroizing`, and the
`ml-kem` type's `Drop` actually zeroizes (many RustCrypto pre-release types do not).

---

### 3.5 Key Management, Rotation, and Forward Secrecy

---

**ZP-C-22 — No Sphinx node-key rotation epoch; the PQ claim does not cover the default datapath. [SPEC] — CRITICAL**

Two findings that compound:

**(a) Sphinx uses the node's *long-term* X25519 key for every packet's per-hop ECDH.** That is
inherent to Sphinx. What is *not* inherent is having no rotation schedule. The spec documents no
mix-key epoch. Consequently:
- Compromise or seizure of a relay's X25519 key retroactively decrypts **every recorded packet ever
  sent through that hop**, revealing the next-hop address and the payload layer.
- The four reference seeds have **hardcoded pinned X25519 keys in `config.rs`**, so those keys
  cannot rotate without shipping a new binary. They are permanent.
- This is a total absence of forward secrecy on the primary datapath, which the document does not
  state anywhere.

Katzenpost and Nym both solve this with **epoch-scoped mix keys published in the PKI** (typically
hourly–daily, with overlapping validity so in-flight packets are not dropped). Tor rotates onion keys
monthly with a grace period.

**(b) PQ Sphinx v2 is optional and negotiated.** §5.4: capability is signalled by
`pq_routing_supported` in NodeAd v2, and it is not the default. So the *default* mixnet datapath is
**X25519-only, with non-rotating long-term keys.** A harvest-now-decrypt-later adversary who records
today and gets a CRQC later recovers the full routing path of every packet. The headline claim
"post-quantum" applies to the hop transport handshake, not to the onion layer that actually
determines routing. **This is a material overstatement in the abstract and §12.4 and should be
corrected in the documentation immediately, independent of the code fix.**

**Fix:**
- Introduce mix-key epochs. `NodeDescriptor` carries `{epoch, x25519_pk, mlkem_ek}` for the current
  and next epoch. Clients select keys by epoch. Relays retain the previous epoch's key for one
  grace period, then zeroize. Epoch length: start at 24 h, target 1 h.
- Put the **epoch number in the Sphinx header** — this also gives you free replay-window rotation
  (ZP-H-25) and rollback protection.
- Make PQ Sphinx v2 the *only* format once relays support it. A negotiated PQ mode where the
  fallback is classical is a downgrade oracle and an anonymity-set partition (PQ-capable vs not is
  visible).
- Remove hardcoded key pinning from `config.rs`; pin **Ed25519 identity keys** only (which sign the
  rotating X25519/ML-KEM keys), never the ephemeral-ish key material.

---

**ZP-M-23 — The forward-secrecy ratchet is dead code on the real datapath. [SPEC] — MEDIUM**

§5.5 admits: "classical fallback cells are sent with epoch 0, and the full ratchet loop is exercised
on the standalone `vpn.rs` path." So `RATCHET_INTERVAL = 100`, the lookahead cache, and the epoch
field contribute **zero security to the shipping system** while contributing complexity, test
surface, and a false impression of forward secrecy to readers of §5.5.

Also note it is a **symmetric ratchet only** — hash-chain forward secrecy, no DH re-keying, therefore
**no post-compromise security / break-in recovery** (unlike Signal's Double Ratchet). That is a
reasonable choice for a short-lived circuit, but it should be stated.

**Fix:** either wire it into the live datapath or delete it. Do not ship security machinery that is
not on the path. If you keep it, document that it provides FS-within-a-circuit only, and that PCS
comes from circuit rotation.

---

**ZP-M-24 — HS identity key in plaintext; vanguard set in plaintext JSON. [SPEC] — MEDIUM/HIGH**

Your §12.6 lists the HS key. Two things it does not say:
- **The code comment claims DPAPI/Argon2id wrapping and the code does not do it.** A false assurance
  in a comment is worse than no assurance, because it defeats review. Treat comment/behaviour
  divergence in security code as its own bug class and grep for others.
- **`hs_vanguards.json` is also plaintext**, and it is arguably as sensitive as the identity key: it
  names the exact set of L2/L3 relays a service depends on. Seizure of the host hands an adversary
  the precise targets for a guard-discovery attack. Encrypt it with the same wrapper, or better,
  derive it deterministically from the identity key + epoch so it need not be stored at all.
- **There is no key revocation for HS identities.** Compromise is permanent and unrecoverable, and
  the address is derived from the key so you cannot rotate without changing the address. Tor has the
  same limitation; note it and consider a signed "successor address" record.

---

### 3.6 Replay Protection — `replay.rs`

---

**ZP-H-25 — Replay window is flushable, and its stated coverage is computed against the wrong rate. [SPEC] — HIGH**

The spec computes coverage as 65,536 ÷ 25 pps ≈ 44 minutes, using the **cover-traffic** rate. Real
throughput at L3 is 576 KB/s ÷ 1408 B ≈ **409 pps**, giving **~2.6 minutes**. And that is the honest
case: an attacker who simply floods a relay with valid-looking cells deliberately evicts the window,
then replays a captured packet. **Replay protection is defeated by volume**, which is free.

Consequences of a successful replay: at a mix, an attacker who replays a captured cell and watches
which link produces a corresponding output has an **n-1 / flushing attack** on the mix — the
canonical mixnet attack, which is exactly what replay protection exists to stop.

**Fix — epoch-scoped replay detection (Katzenpost's model):**
- Put an **epoch identifier in the Sphinx header** (see ZP-C-22), tied to the mix-key epoch.
- Reject any packet outside the current or immediately-previous epoch. This bounds the replay window
  *in time*, not in count.
- Replace the `HashSet + VecDeque` with a **rotating Bloom filter or a per-epoch hash set that is
  dropped wholesale at epoch rollover.** Memory becomes O(traffic in one epoch), and correctness no
  longer depends on eviction order.

---

**ZP-H-26 — Per-circuit replay windows are a memory-exhaustion DoS. [INFER] — HIGH**

"both per-circuit and global." A 65,536-entry `HashSet<[u8;24]>` plus a parallel `VecDeque` is
roughly **3–4 MB** with hashbrown overhead. Multiply by circuit count. The systemd unit sets
`MemoryMax=512M`. **~130 circuits OOM-kills the relay**, and circuits are cheap to create (see
ZP-H-17 — and they're unauthenticated).

**Fix:** one global epoch-scoped filter (above). If you need per-circuit anti-replay for the
symmetric transport, use **WireGuard's sliding-window bitmap**: a 64-bit-word bitmask covering ~2048
sequence numbers, O(1) memory (a few hundred bytes), O(1) check. This is a solved problem with a
known-good implementation to copy.

---

**ZP-L-27 — Window persistence without durability guarantees. [CHECK] — LOW**

`replay_window_<port>.bin` written every 60 s. Verify atomic write (temp + rename) and consider that
a crash loses up to 60 s of window — which, combined with ZP-H-25, is exploitable by an attacker who
can induce a crash (see ZP-C-18) and then replay.

---

### 3.7 Mixing, Cover Traffic, and Traffic Analysis

This is where the anonymity claim lives or dies.

---

**ZP-C-28 — Cover traffic appears to be additive, not slot-substituting; therefore it hides almost nothing. [INFER] — CRITICAL**

§14: *"Cover traffic adds ~75 KB/s at L3."* The word "adds" is the tell.

There are two ways to do padding:
- **Additive:** a constant background stream, with real traffic layered on top. Total rate =
  cover + real. **The real rate is directly recoverable by subtracting a known constant.** This
  provides essentially zero correlation resistance; it only hides *absolute silence*.
- **Slot-substituting (correct):** the sender emits on a schedule; each slot is filled by a queued
  real packet if one exists, otherwise a dummy. Total rate is constant and independent of real
  traffic. This is Loopix's Poisson sending process and it is the only version that provides the
  claimed property.

§12.3's argument — "an idle window still carries ⌊W/Δ⌋ indistinguishable cells, so the indicator of
'idle' is independent of the observed trace" — proves only the weak property (silence hiding). It
does not address the strong property (rate hiding), which is what defeats correlation.

**Verify which one is implemented.** If additive, this is a critical finding and the abstract's claim
of "constant-rate cover traffic" is inaccurate — it is constant-rate *dummy* traffic, which is a
different thing.

**Fix:** implement a proper Loopix sending process. Client maintains a FIFO of real packets; a timer
fires at intervals drawn from `Exp(λ_send)`; on fire, dequeue a real packet or emit a dummy. Never
send off-schedule. This *is* the mechanism; everything else is decoration.

---

**ZP-H-29 — Cover traffic is emitted on a fixed clock, which is itself a fingerprint. [SPEC] — HIGH**

"every `cover_interval_ms` (L3 = 40 ms ≈ 25/s; L4 = 200 ms ≈ 5/s)."

A deterministic 40 ms period is one of the most detectable signals in network measurement. An
autocorrelation over a few seconds of capture identifies a Zero Protocol flow with near-certainty,
*through* the TLS morphing, regardless of what the payload looks like. It also identifies the
privacy level (40 vs 200 ms), partitioning the anonymity set.

Loopix uses **Poisson** emission specifically so there is no clock to lock onto and so that
superposition of flows remains Poisson (a property that makes the mix analysis tractable).

**Fix:** draw inter-send intervals from `Exp(λ)`, not a fixed period. Use the same λ at every privacy
level so the rate is not a level identifier. Add small OS-scheduler-independent timing (pre-compute
the schedule; do not let `tokio::time::interval` drift patterns leak).

---

**ZP-H-30 — L3, the default level, has no client cover and no loop traffic. [SPEC] — HIGH**

From the §4.2 table: L3 client cover = "—", loop = "—". Node cover exists (40 ms), but **node-emitted
link padding does not protect the client**: the client→guard link carries only real client traffic
plus whatever the *node* sends back. The client's own send pattern — the thing that correlates with
the destination — is unpadded.

Combined with 20 ms mean delay at exactly one mix hop, **L3 offers no meaningful resistance to an
entry+exit correlator.** This is the level the documentation calls "default and recommended."

**Fix:** client cover is mandatory at any level that claims traffic-analysis resistance. If the
throughput cost is unacceptable, that is the Mode A/Mode B question again — answer it honestly rather
than shipping a level that implies a property it lacks.

---

**ZP-H-31 — Cover cells are dropped at the exit rather than looping back; no active-attack detection. [SPEC] — HIGH**

"cover cells are dropped silently at the exit." Loopix's loop traffic returns to the sender, which
gives two properties Zero Protocol lacks:

1. **Indistinguishability from the mix's perspective.** A mix cannot tell a loop from a real packet,
   so it cannot selectively drop dummies to strip the padding. **A malicious mix that can identify
   cover cells can drop them and restore the correlation signal at zero cost.** If cover cells are
   distinguishable at any hop (e.g. by the `0x07` RELAY_COVER tag being visible to intermediate
   hops), this attack is trivial. **Verify whether `0x07`/`0x06` tags are visible to intermediate
   relays or only to the exit.** If visible in cleartext, this is a CRITICAL upgrade.
2. **Active-attack detection.** In Loopix, if your loops stop coming back, someone is dropping your
   traffic — an n-1 attack alarm. Zero Protocol has no such detector.

**Fix:** make cover indistinguishable from real at every hop (same message byte, same size, same
crypto shape; "dummy-ness" revealed only to the final recipient, inside the innermost layer). Emit
client loops at all levels and alarm on loop loss.

---

**ZP-H-32 — Mix delay is far too small to matter, and the §12.2 analysis measures the wrong quantity. [SPEC] — HIGH**

L3: λ⁻¹ = 20 ms, capped at 50 ms, one mix hop. L4: 200 ms, capped 400 ms, three hops.

The capping is itself a problem — a truncated exponential is no longer memoryless, and the cap is
observable (no packet is ever delayed more than 50 ms, which bounds the adversary's uncertainty
*hard* and makes a bounded-window correlator exact).

But the deeper issue is §12.2. It bounds `ε_corr(Δt) ≤ max_t |f_D(t+Δt)/f_D(t) − 1|` — a *per-packet*
likelihood ratio. A real correlator observes N packets and accumulates log-likelihood; the
distinguishing advantage grows as `1 − exp(−N·D_KL)`. With N in the thousands (a single page load),
even a tiny per-packet KL divergence saturates. **20 ms of jitter against a 4-hop path with
observable per-hop sizes and a 40 ms cover clock is not a defence against a correlator; it is a
rounding error.**

For calibration: Loopix's evaluated parameters use λ⁻¹ in the **hundreds of milliseconds to seconds
per hop**, and its anonymity results are stated for a *message* system where users tolerate that.
Katzenpost operates in the same regime.

**Fix:** (i) remove the cap or make it ≥ 10λ⁻¹ so truncation is negligible; (ii) restate §12.2 in
terms of accumulated KL divergence over a flow of N packets and publish the N at which advantage
exceeds 0.9 for each level — this is the honest number and it will be small; (iii) accept that
meaningful mixing requires Mode B latency.

---

**ZP-M-33 — Multipath (3 circuits, per-flow round-robin) gives almost no website-fingerprinting benefit. [SPEC] — MEDIUM**

Assigning each *flow* to one circuit means a single page load's dominant connection stays on one
path. TrafficSliver's WF benefit comes from splitting **within** a flow so no single observer sees the
complete burst pattern.

**However — you are unusually well-positioned to do this properly.** Because you terminate TCP in a
userspace stack, you control reassembly and can split at *packet* granularity across circuits without
the head-of-line problems that stop Tor from doing it. **Per-packet round-robin (or weighted-random)
splitting across 3+ circuits is a genuine WF defence and would be a real contribution.** The cost is
reordering, which your own stack absorbs.

Do this *and* keep flow-affinity as a fallback for latency-sensitive flows. Reference: TrafficSliver
(CCS 2020) reports large drops in WF accuracy from exactly this.

---

**ZP-H-34 — Website fingerprinting is entirely unaddressed. [SPEC] — HIGH**

Fixed 1024-byte cells (good, Tor-like) do not defeat modern WF; deep-learning attacks (Deep
Fingerprinting, Tik-Tok, Var-CNN) achieve >95% closed-world accuracy against undefended Tor and
remain effective against constant-rate padding when burst structure survives. Zero Protocol has:
no adaptive padding, no burst shaping, no defended-mode machines.

**Recommendation:** implement a **circuit padding framework** (Tor's is the reference design: a
negotiated state machine between client and a chosen relay, driven by histograms) and ship at
minimum a WTF-PAD/APE-style machine plus **FRONT** (cheap, front-loads dummies into the first N
seconds where WF signal is concentrated). RegulaTor and Tamaraw give stronger guarantees at higher
cost. Evaluate against a public WF dataset before claiming anything.

---

### 3.8 Transports, Obfuscation, and Censorship Resistance

---

**ZP-C-35 — TLS-1.3 record header uses `0x03 0x01` on application data: non-compliant and a hard DPI signature. [SPEC] — CRITICAL (for censorship resistance)**

`record_wrap` emits `[0x17 0x03 0x01][len]`.

RFC 8446 §5.1: `legacy_record_version` **MUST** be `0x0303` for all records generated by a TLS 1.3
implementation, with the sole exception of an initial ClientHello, where `0x0301` is permitted.
**No real TLS 1.3 stack emits `0x17 0x03 0x01`.** This is a one-byte, zero-false-positive signature
for any DPI box that bothers to check — and censors do check.

**Fix:** `0x17 0x03 0x03`. Then add a test that captures output and asserts byte equality against a
real rustls transcript.

---

**ZP-C-36 — TLS morphing over UDP is a *stronger* fingerprint than sending random bytes. [INFER] — CRITICAL (for censorship resistance)**

The datapath is UDP. If the morphing framing is applied to UDP payloads, the wire shows **TLS record
headers inside UDP datagrams**. TLS does not run over UDP; DTLS does, and DTLS records have a
completely different structure (content type, version, **16-bit epoch**, **48-bit sequence number**,
length). A dissector that sees `17 03 03 <len>` at the head of a UDP payload is looking at something
that is definitionally not a legitimate protocol.

Random-looking bytes over UDP (obfs4-style, or QUIC-shaped) blend with a large population. TLS-in-UDP
blends with nothing.

**Verify which transport the morphing is applied to.** If UDP: remove it there immediately. If you
want UDP obfuscation, the only sensible targets are **QUIC** (huge and growing population, and a
genuinely good fit — you can mimic Initial packets, use real connection IDs, and even carry traffic
in real QUIC) or **WebRTC/DTLS-SRTP** (Snowflake's approach; excellent blending, hard to block
because blocking WebRTC breaks video calls).

---

**ZP-C-37 — No active-probing resistance. [SPEC] — CRITICAL (for censorship resistance)**

The GFW's standard methodology since ~2012: observe a suspicious flow, then connect to the
server:port yourself and see how it responds. Zero Protocol:
- Responds to any `0x30` handshake from anyone (unauthenticated).
- Emits a ServerHello mimic to any TLS-shaped opener.
- Presents a **self-signed certificate** on the real-TLS guard port — a self-signed cert on a
  non-standard port is itself a strong censor heuristic.
- Runs on fixed ports 9001–9004 on four fixed IPs.

**Any of these individually identifies a Zero Protocol node in one probe.** The network is
enumerable and blockable in an afternoon.

**Fix — this is what obfs4 was designed for, and the design is worth copying closely:**
- Client's first message contains an **Elligator2-encoded** ephemeral X25519 key (indistinguishable
  from uniform random) plus an HMAC over it keyed by the **node's public identity key and an epoch
  timestamp**. A prober who does not know the node key cannot produce a valid MAC.
- Server **does not respond at all** to anything that fails the MAC — it reads and discards for a
  randomised duration, then closes as a normal server would. No probe distinguisher.
- Random-length padding on both sides; no fixed-length handshake messages.
- This composes perfectly with the WireGuard cookie mechanism (ZP-H-17): MAC1 *is* the anti-probe MAC.

**Also required for censorship resistance:**
- **Bridges + a distribution mechanism.** Four hardcoded IPs is not a censorship-resistant network;
  it is four IPs. You need unlisted bridges and a distributor (BridgeDB/rdsys model, or a
  PoW/CAPTCHA-gated one, or Salmon/Hyphae-style trust-based distribution).
- **A pluggable-transport interface** so transports can evolve without protocol changes.
- **A Snowflake-equivalent** as the last-resort transport. Snowflake is the most effective
  anti-blocking system deployed because it uses ephemeral volunteer WebRTC proxies with no stable
  IPs to block. There is no substitute at the "the censor blocks everything known" tier.

---

**ZP-H-38 — Real TLS: self-signed cert, TOFU, and rustls JA3S fingerprint. [SPEC] — HIGH**

- Self-signed "zero-guard" certificate → censor heuristic, and no meaningful authentication.
- **TOFU means the first connection is MITM-able, permanently.** Combined with `0x30`'s lack of
  authentication, an adversary present at first contact owns the client forever.
- rustls's ClientHello has a **distinctive JA3/JA4** that does not match any browser — the document
  admits this. That is the primary distinguisher and it is not a small one.

**Fix:** (i) real certificates via ACME on real domains for guards that can have them; (ii) bind the
guard's TLS identity to its Ed25519 node identity from the (signed!) consensus, eliminating TOFU;
(iii) implement a **uTLS-equivalent ClientHello template system** — Rust does not have a mature uTLS
equivalent, so this is real work, but rustls exposes enough to construct custom ClientHellos, and it
is the difference between "obviously not a browser" and "plausibly Chrome"; (iv) plan for **ECH**,
which is the strategic answer to SNI-based blocking.

---

**ZP-M-39 — The size-jitter distribution is its own fingerprint. [SPEC] — MEDIUM**

"~60% near-MTU ≈1390 B, ~30% mid, ~10% small" and 1–3 records per packet. That is a hand-chosen
trimodal distribution. Real HTTPS has a characteristic, *content-dependent* size distribution that
looks nothing like a fixed 60/30/10 mixture. Any DPI system doing statistical classification (and
the sophisticated ones do) separates these easily.

**Fix:** if you keep morphing, derive the distribution empirically from real captures of the traffic
you are mimicking, and make it *conditional* on flow state (handshake vs bulk vs idle), because real
protocols' size distributions are non-stationary.

---

**ZP-M-40 — STUN against `stun.l.google.com` leaks the entire network to Google and to censors. [SPEC] — MEDIUM**

Every node and client contacts a Google STUN server at startup. Therefore:
- **Google can enumerate the Zero Protocol population** (by correlating with the subsequent traffic
  pattern), including client IPs.
- **A censor blocks one hostname and NAT traversal dies network-wide.**
- The STUN request itself is a startup signature.

**Fix:** run STUN over your own nodes (you have a DHT full of them — an RFC 5389 responder is ~100
lines). Fall back to a rotating set of third-party servers only if self-hosted discovery fails, and
never to a single one.

---

**ZP-M-41 — Obfs4-Lite is not obfs4 and should not be named as if it were. [SPEC] — MEDIUM**

`[magic 4 ‖ nonce 24 ‖ len 4 ‖ scrambled]` with `magic = BLAKE2b(shared_key ‖ "obfs4-lite-magic")[..4]`.
The C03-2 per-packet nonce fix is correct. But:
- **A 4-byte constant magic at a fixed offset in every packet of a flow is a perfect DPI signature**
  for anyone who has observed the flow long enough to see it repeat — and it is *derived from the
  shared key*, so once a censor runs one node, it knows that node's magic and can identify every
  connection to it. obfs4 has **no plaintext framing at all**; every byte on the wire is
  indistinguishable from random.
- No length obfuscation, no random padding, no timing obfuscation.

**Fix:** delete the magic. Frame lengths must be encrypted (obfs4 encrypts the length field with a
separate NaCl secretbox-equivalent). Or, simply: delete Obfs4-Lite and use a real obfs4
implementation or the QUIC/WebRTC path.

---

### 3.9 Directory, DHT, Gossip, Bootstrap

This subsystem determines *who you route through*, which makes it the highest-leverage target in the
entire system. It is also the weakest.

---

**ZP-C-42 — Unsigned consensus fallback = total compromise. [SPEC — your own CRIT-03] — CRITICAL**

"When the consensus response omits signature headers, the client logs a warning and proceeds with the
unsigned list; a `/api/v1/nodes` fallback is also unsigned."

An attacker who can answer the directory request supplies an entirely attacker-controlled node list
with attacker-controlled X25519 keys. Combined with `0x30`'s lack of authentication (ZP-C-14), the
client builds a 4-hop circuit consisting entirely of the adversary. **Full deanonymization, zero
cryptography broken, one HTTP response.**

You have this listed. I am escalating it: it is not "a downgrade path," it is *the* break.

**Fix:** hard-fail on missing/invalid signature. No warning-and-continue. Ever. Delete the
`/api/v1/nodes` fallback.

---

**ZP-C-43 — Single TOFU'd directory key is the wrong trust model. [SPEC] — CRITICAL (design)**

One Ed25519 key, pinned on first contact. Therefore:
- **Single point of total compromise.** Whoever holds that key can deanonymize the entire network by
  publishing a malicious consensus.
- **TOFU means the adversary who is present at first launch wins permanently** — and "first launch"
  is exactly when a user in a hostile network is most likely to be observed.
- **No rotation or revocation story.**
- **No consensus freshness/rollback protection is documented.** Even with a valid signature, an
  attacker can replay an *old* consensus to reintroduce relays that have since been withdrawn or
  found malicious. Tor's consensus carries `valid-after` / `fresh-until` / `valid-until` for exactly
  this.

**Fix — adopt a threshold-signed directory authority model:**
- Ship *n* authority public keys **in the binary** (Tor ships 9). Require *m*-of-*n* signatures
  (Tor: a majority). No TOFU.
- Every consensus carries a monotonically increasing version and a validity window. Clients reject
  stale or future-dated consensuses and refuse to downgrade version.
- Authorities are operated by **distinct people in distinct jurisdictions**. This is a governance
  requirement, not a code one, and it is the actual security property.
- Long term: look at Katzenpost's voting PKI (closest analogue for a mixnet) and at **Walking Onions**
  (Tor proposal 323/376) which removes the need for clients to hold the full consensus at all —
  solving both scaling and the "your view of the network is a fingerprint" problem.

Note the default `directory_mode = "legacy"` points at `http://127.0.0.1:8080`, which does not exist
for a normal user, so the effective default is "DHT peers → 4 hardcoded seeds." **The decentralized
directory is currently aspirational; the real root of trust is 4 IPs and 4 pinned keys in
`config.rs`.**

---

**ZP-C-44 — Kademlia with FIFO bucket eviction + grindable node IDs = cheap eclipse. [SPEC] — CRITICAL**

Three compounding facts:
1. **FIFO bucket eviction.** Standard Kademlia specifies ping-the-oldest-and-keep-if-alive precisely
   because it makes buckets resistant to flooding. FIFO eviction means an attacker who sends traffic
   from many fresh node IDs **evicts every honest contact**, in minutes, at negligible cost.
2. **`NodeId = BLAKE2b-256(signing_pk ‖ "zero-dht-id")` is freely grindable.** Generating Ed25519
   keys until the ID lands in a chosen bucket (or close to a chosen target key) costs a few thousand
   hashes. **Targeted eclipse of any specific `.zero` name or HS descriptor is trivially cheap.**
3. **`sender_id` in the RPC framing is unauthenticated** (your own note), so an attacker need not
   even hold the keys.

Result: an adversary can eclipse a client's DHT view (controlling all discovered peers → all
circuit hops), censor or hijack any `.zero` name, and make any hidden service unreachable or
impersonated.

**Fix — S/Kademlia hardening, all of it:**
- **Ping-the-oldest eviction.** Non-negotiable.
- **Crypto-puzzle node IDs.** Require `NodeId = H(pk)` to have *k* leading zero bits (static puzzle,
  raises Sybil cost) plus a dynamic puzzle. Tune *k* to ~20–24 bits initially.
- **Authenticate `sender_id`** — sign the RPC, or at minimum bind it via a MAC derived from a prior
  handshake.
- **Sibling lists + disjoint-path lookups.** Route lookups over *d* node-disjoint paths and require
  agreement; this is S/Kademlia's core contribution and it is what actually defeats eclipse.
- **Bucket diversity constraints** by /16 and by AS, so one hoster cannot fill a bucket.

---

**ZP-H-45 — DHT over UDP is an unauthenticated reflection/amplification DDoS vector. [INFER] — HIGH**

A small `FIND_NODE` (~40 B) elicits a `FIND_RESP` containing up to K=8 (or REPLICATION_K=16) node
descriptors, each with a 32-byte signing key, X25519 key, address, role, timestamps, and a 64-byte
signature — call it ~160 B each. **8 × 160 = ~1,280 B from a 40 B request: ~30× amplification**, over
UDP, with a spoofable source, from every node in your network.

Your relays become a DDoS reflector pool. This gets your operators' VPSes terminated by their hosts
and makes running a node legally and commercially hazardous — which is an existential problem for a
volunteer network.

**Fix:** (i) **hard rule: response size ≤ request size** until source-address ownership is proven —
pad requests, or (ii) require a **QUIC-Retry-style address-validation token** (cheap: `MAC(k_server,
src_ip ‖ timestamp)`, echoed by the client) before sending large responses, (iii) per-source-IP rate
limits, (iv) consider running the DHT over the same authenticated transport as everything else.

---

**ZP-H-46 — Unauthenticated gossip enables key poisoning and partitioning. [SPEC — your own note] — HIGH**

Rate caps do not fix an authentication problem; they only slow it. An attacker within the cap
steadily injects peers until they dominate a victim's peer set.

**Fix:** sign gossip payloads with the sender's Ed25519 identity, verify before acceptance, and
apply per-identity (not per-IP) caps. Add diversity constraints on the peer set (max fraction per
/16 and per AS). Consider replacing the peer-exchange entirely with DHT-based discovery once the DHT
is hardened, to remove a whole subsystem.

---

**ZP-M-47 — DHT record replay + no revocation. [SPEC — your own note] — MEDIUM**

Add a per-record nonce and, more importantly, a **revocation mechanism**: a signed tombstone with a
version greater than any live record, honoured for a long TTL. Without revocation, a compromised key
publishes records you cannot retract.

---

**ZP-M-48 — Bootstrap is four IPs. [SPEC] — MEDIUM (CRITICAL for censorship)**

`bootstrap.toml` and the cache help operators but not new users behind a censor. See ZP-C-37 for the
bridge-distribution requirement. Also: the bootstrap cache (24 h, 100-peer LRU) written to disk is a
**forensic artefact** identifying the user as a Zero Protocol user and naming their peers — consider
encrypting it at rest.

---

### 3.10 `.zero` Naming and DNS

---

**ZP-H-49 — DHT lookups likely leak the client's IP and interest. [CHECK] — HIGH**

`dht_key_for_domain = SHA-256("zero-dns-v1:" ‖ normalize(domain))`. If the daemon's DHT client issues
these queries **directly from the client's IP** (the spec lists "the DHT client" as a background
daemon task alongside cover traffic and SOCKS5, with no mention of tunnelling), then:
- Every DHT node queried learns `(client IP, domain being resolved)`.
- For hidden services, this is a **direct deanonymization of the client→service relationship** — the
  exact thing the rendezvous protocol exists to prevent, defeated before the protocol starts.

**Verify urgently.** Tor fetches HS descriptors over a circuit for precisely this reason.

**Fix:** all DHT queries related to user activity must go over a circuit. Node-to-node DHT
maintenance can be direct.

---

**ZP-H-50 — No descriptor blinding: services are enumerable and hsdirs know what they host. [SPEC] — HIGH**

The DHT key is a **static** function of the domain/pubkey, and (see ZP-C-53) the descriptor
encryption key is derived from **public** data. Therefore:
- A DHT node hosting a descriptor knows exactly which service it is hosting → can **censor** it,
  **DoS** it, or report it.
- Anyone can **enumerate all `.zero` services** by crawling the DHT keyspace and decrypting.
- No client authorization is possible.

Tor v2 had exactly this problem and it is a principal reason v2 was deprecated. **Tor v3's blinded
keys** solve it: the descriptor is published under `blinded_pk = Ed25519-blind(service_pk, period ‖
secret)`, which changes every period and is computable only by someone who knows the onion address.
An hsdir stores an opaque blob under a rotating key it cannot link to a service.

**Fix:** adopt Tor v3 blinding. This is well-specified (rend-spec-v3), the Ed25519 blinding math is
standard, and `ed25519-dalek` can support it with the hazmat API or `curve25519-dalek` directly. Add
optional **client authorization** (x25519 client keys in the inner layer) at the same time.

---

**ZP-M-51 — First-come name ownership with no cost, revocation, or recovery. [SPEC] — MEDIUM**

Free, permanent, unrecoverable names invite mass squatting the moment the network is worth anything,
and key loss is unrecoverable. GNS avoids the problem by rejecting global names entirely (petnames);
Namecoin/ENS use economic cost. Pick a model deliberately:
- **Cheapest:** follow GNS — no global namespace, local petnames + zone delegation. Sidesteps
  squatting entirely.
- **Otherwise:** require a proof-of-work per registration scaled to name length/desirability, plus
  mandatory renewal (so abandoned names expire), plus a signed successor-key mechanism for recovery.

---

**ZP-M-52 — DoH design leaks and correlates. [SPEC] — MEDIUM**

- Three pinned resolvers (Cloudflare/Google/Quad9), **raced** — meaning all three see every query.
  You have replaced "the ISP sees DNS" with "three US companies see all DNS from your exit IPs,"
  aggregated across all users.
- **The cache is shared across circuits.** A shared DNS cache is a classic cross-circuit correlation
  channel: an adversary who can trigger lookups and measure response latency probes cache state to
  learn what the user resolved. It also links activity across circuits, defeating circuit rotation.
- The `[30, 300] s` TTL clamp is good for cache-poisoning hygiene but sharpens the timing oracle.

**Fix:** (i) per-circuit DNS cache isolation (or no cache at all — DoH at the exit is cheap);
(ii) resolve at the **exit**, not the client, so the resolver sees the exit IP and per-user
aggregation is destroyed; (iii) diversify the resolver set and choose randomly per-circuit rather
than racing all three.

---

**ZP-L-53 — Endianness split between signed canonical form and wire form. [SPEC] — LOW**

Self-consistent today, a re-implementation hazard tomorrow, and exactly the kind of thing that
becomes a signature-bypass when someone "fixes" one side. Unify on one encoding and add a
cross-implementation test vector file.

---

### 3.11 Hidden Services

---

**ZP-C-54 — 80-bit onion addresses. [SPEC] — CRITICAL**

`hex(BLAKE2b-80("zero-hs-v1-addr" ‖ verifying_key))` = 10 bytes = 20 hex chars.

- **Collision resistance: 2⁴⁰.** Minutes on a GPU. An attacker finds two keys mapping to the same
  address, which breaks any assumption that an address identifies a key.
- **Second-preimage: 2⁸⁰.** Expensive but *within reach of a nation-state adversary over time*, and
  well within reach of a determined attacker with a long horizon. Tor v2 used 80-bit addresses and
  was **deprecated specifically because of this** (plus the enumeration issue in ZP-H-50). Bitcoin
  mining hardware does ~2⁸⁰ hashes globally in well under a second — the comparison is not exact
  (different hash, no ASICs for BLAKE2b-80 preimages) but it should end the discussion.

**Fix:** use the **full 32-byte Ed25519 public key** in the address, base32-encoded, as Tor v3 does
(`<56 chars>.zero`, or with a checksum+version byte as Tor does: `base32(pubkey ‖ checksum ‖ version)`).
Longer addresses are the correct tradeoff; every serious system made it. **This is a breaking change,
so do it now, before anyone has an address they care about.**

---

**ZP-C-55 — Descriptor "encryption" key is derived entirely from public data. [SPEC] — CRITICAL**

`BLAKE2b("zero-hs-v1-desc-enc" ‖ service_pubkey ‖ period)`.

The service public key is public — it is in the onion address. **Anyone who knows the address can
derive the key and decrypt the intro-point list.** Since the descriptor is stored in a DHT under a
key that is also derived from public data (ZP-H-50), the hosting node can decrypt it too. This is not
encryption; it is obfuscation with extra steps, and the spec presents it as a security control.

Concretely, this means: any DHT node hosting a descriptor learns the service's **intro points**, and
can therefore attack them (DoS, or observe/correlate introductions).

**Fix:** Tor v3's two-layer scheme. Outer layer decryptable by anyone with the address (that is
by design — the address *is* the credential); inner layer encrypted to authorized clients' x25519
keys when client auth is enabled. Crucially, combine with **blinding** so the hsdir cannot derive
the address from what it stores.

---

**ZP-H-56 — HS circuits use unauthenticated `0x30`. [SPEC — your own note] — HIGH**

MITM of intro and rendezvous circuits. Combined with ZP-C-54/55, hidden services are the weakest part
of the system, which is the inverse of how it should be — HS users are the highest-risk population.

---

**ZP-H-57 — No introduction-point DoS defence worth the name. [SPEC] — HIGH**

5 INTRODUCE/min *per source circuit* is not a limit; circuits are cheap and unauthenticated
(ZP-H-17). Tor spent years being crippled by onion-service DoS and ultimately shipped a
**client-side proof-of-work** (EquiX/HashX, prop 327) with dynamic difficulty and a priority queue.
That is the state of the art and it is the right answer.

**Fix:** implement a PoW puzzle in INTRODUCE1, with difficulty advertised in the descriptor,
adjusted dynamically by the service, and a priority queue at the intro point ordering by effort. Do
not use a memory-hard function without care — the client may be a phone.

---

**ZP-M-58 — Bespoke rendezvous AKE with no formal analysis. [SPEC] — MEDIUM**

`master = BLAKE2b("zero-hs-v1-handshake" ‖ dh1 ‖ dh2 ‖ cookie)`, then directional keys. This is a
hand-rolled authenticated key exchange. It is *probably* fine, but "probably fine" is not the
standard for the component protecting the highest-risk users.

**Fix:** re-express it as a **Noise pattern** (`Noise_NK` or `Noise_XK` fits the "client knows the
service's static key, service doesn't know the client" shape exactly), with a PQ extension along
Rosenpass/PQXDH lines. Then you inherit Noise's analysis instead of needing your own. Additionally,
model it in **Verifpal or ProVerif** — see §3.20.

Also note: the INTRODUCE2 payload key `BLAKE2b(… ‖ X25519(client_eph, service_dh))` is a
**one-sided ephemeral-static DH with no service-side contribution**, so the encryption is only as
forward-secret as the service's long-term DH key. Tor's HS-NTOR includes the service's ephemeral
key. Fix by adding a service-side ephemeral in the rendezvous leg (which `dh1`/`dh2` may already do —
verify).

---

**ZP-M-59 — Per-service monotonic sequence leaks activity to the intro point. [SPEC] — MEDIUM**

A monotonically increasing counter visible to the intro point lets it measure the service's
introduction rate over time — a strong side channel for confirming "is this service the one that had
a traffic spike at time T." Replace with a random nonce + a bounded replay cache, or encrypt the
counter to the service.

---

**ZP-M-60 — Vanguard sets stored in plaintext JSON, and meaningless at n=4. [SPEC] — MEDIUM**

Covered in ZP-M-24. Additionally: with four nodes, "two vanguard layers" selects from a pool of
~2 eligible relays. The mechanism is correct and worth keeping for the future; it provides nothing
today, and the documentation should not imply otherwise.

---

### 3.12 Reputation and Path Selection

---

**ZP-C-61 — Per-client reputation-weighted path selection is an attack surface and a fingerprint. [SPEC] — CRITICAL (design)**

`apply_rep_filter` **overwrites each candidate's selection weight with `rep_weight(score)`** before
weighted-random selection, where score is derived from *this client's own* observations (handshake
success, circuit success, measured latency).

Four separate problems:

1. **Route capture via selective denial.** An adversary who can degrade honest relays — drop packets,
   add latency, kill circuits — drives their scores down (circuit fail = −10, timeout = −5, >300 ms
   = −2) and their own relays' scores up. Since selection probability is a direct function of score,
   **the adversary steers the client onto adversary relays**. This is cheap, undetectable, and
   compounding. It is the classic reason Tor does *not* use client-observed reputation.
2. **The reputation table is a client fingerprint.** Every client has a unique score vector, so path
   selection distributions differ per client. Over time, an adversarial relay observing which paths a
   client builds can **link sessions across IP changes and circuit rotations** — a persistent
   pseudonym derived from your own defence mechanism. (Compare: Tor's guard design is a deliberate,
   carefully-analysed *limited* version of this tradeoff; a full per-client weight vector over all
   relays is far more identifying than a guard set.)
3. **Bandwidth is ignored entirely.** Overwriting the weight means a 10 Mbit relay and a 10 Gbit
   relay have equal selection probability at equal reputation. This destroys load balancing *and*
   destroys the main Sybil economic barrier: in Tor, an adversary wanting 10% of paths must supply
   10% of the network's *bandwidth*. Here they need 10% of the *node count*, which is nearly free.
4. **The claimed Sybil deterrent does not exist.** "Changing identity forfeits reputation history" —
   but new nodes start at 25, and the blacklist threshold is 10, so **a brand-new Sybil is
   immediately eligible for selection**. Spinning up 1,000 identities costs nothing and yields 1,000
   selection weights. Meanwhile decay pulls all scores toward 50, which **automatically un-blacklists
   attackers** on an hourly sweep.

Also note the dynamics are simply bad: two transient circuit failures (25 − 10 − 10 = 5) blacklist an
honest new relay, which is a reliability bug that will drive away operators.

**Fix — this subsystem should be redesigned:**
- **Selection weight = f(consensus-measured bandwidth), computed network-wide, not per client.**
  Use Tor's model: dedicated bandwidth-measuring authorities (sbws) publish weights in the signed
  consensus. Every client sees the same weights → no per-client fingerprint, no selective-denial
  steering.
- **Local reputation becomes a *blocklist only***, and only for hard, unambiguous failures
  (signature verification failure, protocol violation, cert mismatch). Never a graded weight.
- **Add diversity constraints to path selection** — this is missing entirely and matters more than
  reputation: no two hops in the same /16, same AS, or same operator family. Consider AS-aware
  selection (Counter-RAPTOR, DeNASA) to resist AS-level correlation, which is the realistic GPA.
- **Guards:** the current design pins one guard for 24 h. Tor uses a *sampled set* with months-long
  rotation, because **frequent guard rotation increases the probability of eventually selecting a
  malicious guard** — over a year, 24 h rotation gives an adversary 365 chances instead of ~6. This
  is backwards; lengthen it and adopt Tor's guard-selection state machine (guard-spec).

---

### 3.13 Contribution Accounting

---

**ZP-M-62 — Counters are self-reported, unverifiable, and trivially inflatable. [SPEC] — MEDIUM (HIGH if it ever settles value)**

`units = MB×1 + circuits×10 + hours×100 + hs_conns×50`, from local `AtomicU64` counters.

- **Nothing verifies any of it.** A node reports whatever it likes. The moment this scaffold connects
  to money, it is free money.
- **The reward function is dominated by the term that costs nothing.** 100 units/hour of uptime vs
  1 unit/MB means a relay that forwards *zero bytes* earns 2,400 units/day, while forwarding 1 GB
  adds 1,024. **The dominant incentive is to exist, not to relay.** That is precisely the wrong
  incentive for an anonymity network, and it directly subsidises Sybils (see ZP-C-61: cheap
  identities + uptime-dominated rewards = a Sybil farm is the optimal strategy).
- **Guard-byte exclusion is a good instinct** but creates a perverse incentive: nodes will avoid
  advertising the guard role, and guards are what clients need most.

**Fix:** if this is to become real, the reference designs are (a) **bandwidth credentials** —
Nym's Coconut/zk-nym scheme, where clients issue blinded, unlinkable receipts for service actually
received; (b) **Tor's answer, which is to not do this at all** and rely on altruism plus
organisational funding. Option (b) is genuinely defensible and I would push you toward it unless you
have a strong reason: incentive layers in anonymity networks have a poor track record and they
introduce economic attackers who do not otherwise exist.

**Regardless:** rebalance so payment tracks *verified relayed bytes*, not uptime.

---

**ZP-M-63 — `accounting.db` on relays is a forensic liability. [SPEC] — MEDIUM**

Per-relay counters of circuits served and **HS connections** are evidence. A seized relay hands an
investigator a timeline of hidden-service activity through that node. Even aggregate counts help
confirmation attacks ("did node X serve an HS connection in the window when the target was active?").

**Fix:** coarse-grain aggressively (hourly buckets at most), add noise (differentially-private
counting, as Tor's PrivCount does), never store per-circuit or per-HS granularity, and make the whole
thing opt-in and off by default.

---

### 3.14 Exit Forwarder and Policy

---

**ZP-H-64 — Raw-IP exit path skips the port policy. [SPEC — your own note] — HIGH**

Your operators believe BitTorrent and SMTP are blocked. They are not, on the primary datapath.
Consequences are legal and reputational for volunteers, and abuse complaints are the single most
common reason exit operators shut down. **Fix before recruiting any operators.** Enforce policy in
*one* place — a single `check_egress(dst_ip, dst_port, proto)` called by every path — rather than
duplicating it per datapath, which is how this bug happened.

---

**ZP-H-65 — Global 4,096-flow NAT table is a one-client DoS. [SPEC] — HIGH**

One client fills the table; the exit stops serving everyone. Trivial, unauthenticated, and there is
no per-circuit quota mentioned.

**Fix:** per-circuit quota (e.g. 128 flows) with fair-share eviction under pressure, plus LRU
eviction of idle flows, plus a global cap sized to memory.

---

**ZP-M-66 — Ephemeral source-port allocation may correlate flows to circuits. [CHECK] — MEDIUM**

If ports in 40000–60000 are allocated sequentially or from a per-circuit sub-range, an observer at
the exit's uplink groups flows by circuit — reconstructing which destinations belong to the same
user. **Verify allocation is uniformly random over the whole range and that the pool is shared
across circuits.** Related: NAT-table timing (a flow appearing immediately after another) is a
correlation signal that random allocation does not fix; consider adding jitter to connection
establishment at the exit.

---

**ZP-C-67 — No stream isolation anywhere. [SPEC] — CRITICAL (design gap)**

All of a user's traffic shares 3 round-robin circuits. Therefore **the exit sees every destination
the user contacts, linked**. Your bank, your email, your political forum, and your medical searches
arrive from one exit, attributable to one circuit set, within one 10-minute rotation window. Tor
isolates streams by SOCKS credentials and destination *specifically* to prevent this, and Tor Browser
isolates by first-party domain.

This is arguably a bigger practical privacy loss for a normal user than anything in the crypto.

**Fix:** isolate circuits by destination domain (or by first-party context where the client can know
it, e.g. via the SOCKS5 path). Maintain a pool of circuits and map `destination → circuit`
deterministically with periodic re-mapping. Cost: more circuits, more setup latency. Worth it.

---

### 3.15 Client Datapath, TUN, Kill Switch, Leaks

---

**ZP-C-68 — Kill switch is a no-op on Linux/macOS. [SPEC — your own note] — CRITICAL (user-facing)**

"It only backs up/restores the default route." That is not a kill switch. If the daemon crashes (see
ZP-C-18: one packet can crash it), if a circuit fails, or if the route is restored for any reason,
**the user's traffic exits in the clear, from their real IP, with no warning.** For a privacy VPN
this is the failure that gets people hurt.

**Fix:** fail-closed firewall rules installed **before** the tunnel comes up and removed only on
clean shutdown:
- Linux: `nftables` table with default-drop on the physical interface, explicit allow for the guard
  IPs/ports and the TUN. **The point is that these rules survive daemon death** — that is the entire
  mechanism.
- macOS: `pf` anchor, same shape.
- Windows: WFP filters (you likely already have route manipulation; WFP is the correct layer).
- Add a "leak test" integration test: kill -9 the daemon mid-transfer and assert zero packets egress
  the physical interface.

---

**ZP-C-69 — IPv6 leak risk. [CHECK] — CRITICAL if present**

The TUN has `fd00::2` (a ULA), but the question is whether the **host's IPv6 default route is
captured**. On a dual-stack network, if `::/0` is not routed into the tunnel (or IPv6 disabled), then
**every IPv6-reachable destination — which is most large sites — is contacted directly from the
user's real IPv6 address.** This is the most common real-world VPN leak and it is a complete
deanonymization.

Related checks: DNS leak on Linux/macOS (the doc describes DNS redirection **only for Windows** —
what happens on Linux with `systemd-resolved`, or macOS with its per-interface resolvers?), and
LAN/link-local traffic.

**Fix:** capture `::/0` and `0.0.0.0/0` explicitly with high-priority routes plus firewall
enforcement; or disable IPv6 for the tunnel's lifetime and block it at the firewall. Test with
`test-ipv6.com` and a raw capture.

---

**ZP-M-70 — 30-second Windows route watchdog = a 30-second leak window. [SPEC] — MEDIUM**

Polling is the wrong mechanism for a security-critical invariant. Use `NotifyRouteChange2` /
`NotifyIpInterfaceChange` for event-driven reaction, and back it with the WFP fail-closed rules so
that a route change cannot leak in the first place.

---

**ZP-M-71 — MTU 1420 vs 1024-byte Sphinx payload. [SPEC] — MEDIUM**

A 1420-byte IP packet does not fit in a 1024-byte payload. Either the daemon fragments (and there is
a reassembly path not documented — reassembly buffers are a classic DoS and a correctness hazard), or
packets are dropped/truncated.

**Fix:** set the TUN MTU to the largest value that fits one Sphinx payload after all headers (≈1000),
accept the small efficiency loss, and add an assertion that no packet ever exceeds the payload
capacity. If you must fragment, bound reassembly memory per circuit and per client, and add a
fragment-overlap test (the Rose/teardrop class).

---

**ZP-M-72 — Padding-to-1024 wastes ~30% of capacity and pins throughput low. [SPEC] — MEDIUM**

Every packet costs a full 1408-byte cell regardless of size. Combined with 4 public-key ops per
packet network-wide, this is why you see 195–576 KB/s. Consider a larger cell geometry (Katzenpost's
geometry is configurable; Nym uses ~2 KB) — bigger cells amortise the per-packet asymmetric cost.
Note the tradeoff: larger cells worsen latency for small packets and coarsen the padding granularity.

---

### 3.16 IPC and Local Attack Surface

**ZP-M-73 — Windows loopback-TCP IPC with a DPAPI token is same-user-only protection. [SPEC] — MEDIUM**

Any local process can connect to `127.0.0.1:7891`. The only barrier is the token — and DPAPI-protected
data is decryptable **by any process running as the same user**. So any user-level process (including
anything the user runs from a browser download) can read the token and then: change the privacy
level to L1, disconnect the tunnel, publish DNS records, or start/stop hidden services. **A malicious
app can silently downgrade the user to no privacy.**

**Fix:** use a **named pipe with an explicit DACL** restricted to the intended client, plus
`GetNamedPipeClientProcessId` + image-path verification. And for the commands that matter (privacy
level, disconnect), require a UI-confirmation path rather than pure token auth. On Unix, `SO_PEERCRED`
is better but still UID-granular — consider the same reasoning.

**ZP-L-74 — SOCKS5 on 127.0.0.1:1080 with *optional* password auth. [SPEC] — LOW/MEDIUM**

Default-off auth means any local process proxies through the user's circuits, attributing its traffic
to them. Make auth mandatory with a per-session random credential handed to the UI, and use the same
credential for **stream isolation** (ZP-C-67) — Tor does exactly this and it solves two problems with
one mechanism.

---

### 3.17 NAT Traversal

**ZP-M-75 — 4-second keepalives are a strong client fingerprint and a battery/scaling cost. [SPEC] — MEDIUM**

A perfectly periodic 4 s packet is trivially detectable and, combined with the 40 ms cover clock,
gives an observer two independent periodicities to lock onto. Also: on mobile, a 4 s keepalive
prevents the radio from sleeping and will destroy battery life.

**Fix:** jitter the interval (uniform in [3.5, 4.5] s at minimum; better, fold keepalives into the
Poisson cover schedule so they are not separately observable). For mobile, prefer a TCP/TLS transport
where NAT timeouts are longer.

**ZP-L-76 — Hole punching without ICE is fragile.** Consider a real ICE implementation (`webrtc-rs`
components) if you pursue the WebRTC transport anyway — you get NAT traversal and censorship
resistance from the same investment.

---

### 3.18 DoS Resistance — cross-cutting summary

The system currently has **no coherent DoS story**, and DoS in an anonymity network is not just an
availability problem — **it is an anonymity attack**, because forcing circuit rebuilds until the
adversary is selected is a standard deanonymization technique (and it is amplified here by
reputation-weighted selection, ZP-C-61).

Consolidated vectors found:

| ID | Vector | Cost to attacker | Effect |
|---|---|---|---|
| ZP-C-18 | Low-order point → panic | 1 packet | Relay/client process death |
| ZP-H-17 | `0x30` handshake flood | ~10 kpps | Relay CPU saturation |
| ZP-H-08 | Fake reply flood | ~1.3 kpps | Client CPU saturation |
| ZP-H-26 | Circuit creation → replay windows | ~130 circuits | Relay OOM |
| ZP-H-45 | DHT reflection | spoofed | Third-party DDoS *from* your nodes |
| ZP-H-65 | Exit flow-table fill | 4,096 flows | Exit unusable for all users |
| ZP-H-57 | INTRODUCE flood | trivial | Hidden service offline |
| ZP-H-25 | Replay-window flush | volume | Defeats replay protection → n-1 attack |

**Unified fix set:** WireGuard-style MAC1/MAC2 cookies on every unauthenticated entry point; no state
allocation before authentication; strict per-source token buckets; response ≤ request until address
validation; per-circuit resource quotas everywhere; and never panic on network input.

---

### 3.19 Rust Implementation Quality

I cannot review code I do not have, so this is a set of requirements rather than findings.

**ZP-H-77 — Panic-freedom on network paths is not enforced. [SPEC, via ZP-C-18] — HIGH**

The existence of `assert_ne!` on a parsed value proves the discipline is not in place. Enforce it
mechanically:

```rust
// in every module that parses untrusted bytes
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::unreachable,
    clippy::todo,
)]
```
Plus: `overflow-checks = true` **in release** for the parsing crate (the perf cost is negligible next
to X25519 and it converts silent wraparound into a controlled abort — though see below), and
`panic = "unwind"` with `catch_unwind` at Tokio task boundaries so a bug degrades one circuit rather
than the daemon.

**ZP-H-78 — No fuzzing. [SPEC, by omission] — HIGH**

A daemon parsing untrusted bytes from the open internet with **zero fuzz targets** is not
production-ready, and Rust does not save you here: the bugs are panics, resource exhaustion, and
state-machine confusion, all of which fuzzing finds and unit tests do not.

**Required targets** (`cargo-fuzz` + `arbitrary` for structure-aware inputs):
`sphinx::process`, `pq_sphinx::process`, all four handshake parsers, `dht` RPC decode, `gossip`
decode, `zero_dns::ZeroDnsRecord::parse/verify`, `HiddenServiceDescriptor::open`, `morphing::record_unwrap`,
`transport::obfs4_lite` decode, `socks5`, `ip_pkt`, `tun_stack` (the TCP state machine — highest
priority), `cert`/`csr` parse. Run them in CI with a persistent corpus, and add every crash to the
regression suite.

**ZP-M-79 — Zeroization coverage. [CHECK] — MEDIUM**

`x25519-dalek::StaticSecret` zeroizes; bare `[u8; 32]` derived keys do not. Wrap every derived key in
`Zeroizing<[u8; 32]>` or a `#[derive(ZeroizeOnDrop)]` newtype. Pay attention to: the reply-key window
(256 keys × 3 circuits held in memory), ratchet epoch caches, and any `Vec<u8>` that transiently holds
plaintext (`Vec` reallocation leaves copies behind — use fixed arrays or `Zeroizing<Vec<u8>>` with
pre-allocated capacity).

**ZP-M-80 — Constant-time coverage. [CHECK] — MEDIUM**

`subtle` is used for the IPC token, reply MAC, and passwords. **Verify** it is also used for: `gamma`
comparison in Sphinx, confirmation MACs, descriptor MACs, and cookie comparison. Add a
`dudect`/`ctgrind` job for the ML-KEM decapsulation path specifically (ZP-M-20).

**ZP-M-81 — `daemon.rs` at 4.6k LoC and `node.rs` at 2.9k LoC are unauditable. [SPEC] — MEDIUM**

You have this in future work. I will sharpen it: a 4.6k-line file containing the client state
machine, circuit management, cover traffic, the packet splitter, and background tasks **cannot be
security-reviewed**, which means the external audit you plan to commission will cost more and find
less. Refactor before the audit, not after. Target: no file over ~800 lines; extract the datapath
into a state machine with explicit, testable transitions.

**ZP-M-82 — Supply chain: unpinned committed `wintun.dll`. [SPEC — your own note] — MEDIUM/HIGH**

A binary DLL in the repo with no hash pinning and no signature verification is a supply-chain
backdoor waiting to happen and will fail any enterprise review. **Fix:** do not commit it; download
at build time with a pinned SHA-256 and verify Microsoft/WireGuard's Authenticode signature at load
time. Same for any other vendored binary.

Also: `cargo-deny` should enforce a license allowlist and a **`bans` section forbidding duplicate
versions of crypto crates** (two versions of `curve25519-dalek` in one binary is a real and common
hazard).

---

### 3.20 Testing and Verification Strategy

2,294 tests is a good number and a weak signal. What matters is what classes of bug the suite can
catch, and this one demonstrably cannot catch:

- **ZP-C-01** (packet size varies by hop) — because there is no invariant test on wire size.
- **ZP-C-28/ZP-H-29** (cover traffic ineffective) — because there is no statistical test on the
  emitted traffic distribution.
- **ZP-C-42** (unsigned consensus accepted) — because there is no negative/adversarial test.

**ZP-H-83 — Missing: adversarial and property-based testing. [SPEC, by omission] — HIGH**

Add, in rough priority order:

1. **Wire invariant tests.** Assert byte-exact packet length at every hop, for every path length, for
   real/cover/loop cells. Assert cover and real cells are byte-indistinguishable at every hop.
2. **Malicious-peer integration tests.** A test harness with a relay that: drops packets, delays
   selectively, replays, tags payloads, returns unsigned consensus, serves a forged NodeAd, sends
   low-order points, floods the DHT. Assert the client detects or survives each. **Every finding in
   this document should become a regression test.**
3. **Property-based tests** (`proptest`): Sphinx build→process round-trips for arbitrary paths;
   `beta` filler determinism; replay window semantics under arbitrary insert/evict sequences;
   `.zero` record canonicalisation round-trip.
4. **KAT / test vectors.** NIST ACVP for ML-KEM. RFC 8439 vectors for ChaCha20-Poly1305. RFC 7748 for
   X25519. RFC 8032 for Ed25519. BLAKE2 vectors. And **publish your own Sphinx test vectors** so a
   second implementation can be validated against you — this is how you find format bugs.
5. **Differential testing** against Nym's or Katzenpost's Sphinx if you converge on a compatible
   format.
6. **Formal modelling of the handshakes.** `0x30`, `0x31`, and the HS rendezvous AKE should be
   modelled in **Verifpal** (fast, low barrier, good enough to find real flaws), and ideally
   **ProVerif** or **Tamarin** for the ones that matter. WireGuard, TLS 1.3, Signal, MLS, and
   Rosenpass all have machine-checked analyses. For a protocol claiming to be among the world's most
   secure, this is now table stakes, and Verifpal models of these three protocols are perhaps two
   days of work each.
7. **Anonymity simulation.** Build a discrete-event mixnet simulator and run **statistical disclosure
   attacks** and **timing correlation attacks** against your actual parameters at n = 4, 20, 50, 200
   nodes. Publish the curves. This is the only way to make a defensible claim, and it will tell you
   the honest λ and cover rate you need.
8. **Leak tests.** Automated: kill the daemon mid-transfer and assert no egress; dual-stack IPv6
   test; DNS leak test on all three platforms.

**ZP-L-84 — Reported test count (2,294) exceeds in-tree count (~1,990). [SPEC] — LOW**

Minor, but in a document whose central premise is "the code is the source of truth," an unexplained
15% discrepancy in the headline number undermines the premise. Reconcile or drop the larger figure.

---

### 3.21 Operations, Release, and Deployment

**ZP-H-85 — Release trust key is all zeros; release/directory URLs are placeholders. [SPEC — your own note] — HIGH**

An all-zero trusted key is worse than no key if any code path treats "signature verifies against the
configured key" as success without checking the key is real. **Verify the update path hard-fails when
the trust key is the zero key**, rather than accepting a signature from an attacker who also knows
the zero private key. This is a classic "empty key = accept everything" bug.

**ZP-M-86 — Four VPSes, one provider, one city, one jurisdiction. [SPEC] — MEDIUM (fundamental)**

The anonymity set is bounded by the number of **independent operators**, not nodes. Four Hetzner
boxes in Helsinki controlled by one person is an anonymity set of **one**: a single subpoena to a
single company in a single jurisdiction yields the entire network. Every claim in §12 that depends on
non-collusion is, today, false by construction.

This is the honest framing that should appear in the abstract: *Zero Protocol currently provides no
anonymity, because it has no independent operators.* Growing the operator set is not a "future work"
item — it is the precondition for the system existing at all, and it is a community/governance
problem, not an engineering one.

---

## 4. Comparison with the State of the Art

| Property | Zero Protocol | Best-in-class | Gap |
|---|---|---|---|
| Packet format | Sphinx variant, **size varies by hop** | Sphinx (Katzenpost/Nym), fixed size | Fatal, fixable |
| Hop handshake | `0x30` unauthenticated default | Tor **ntor**; WireGuard **Noise_IK**; Rosenpass (PQ) | Fatal, fixable |
| Hybrid PQ combiner | `H(ss_x ‖ ss_pq)`, no transcript | **X-Wing**; TLS hybrid | Moderate, easy fix |
| Mix key rotation | **None** | Katzenpost epoch keys; Tor monthly onion keys | Fatal, moderate work |
| Replay protection | 65k FIFO, flushable | Katzenpost per-epoch; WireGuard bitmap | Serious, easy fix |
| Delay selection | **Mix-chosen** | Loopix/Katzenpost: **sender-chosen, in header** | Serious, moderate |
| Cover traffic | Fixed-clock, likely additive, no loops at L3 | Loopix Poisson process + client & mix loops | Fatal to the claim |
| WF defence | None | Tor circuit padding; FRONT; RegulaTor; TrafficSliver | Missing |
| Directory trust | 1 TOFU'd key + unsigned fallback | Tor: 9 authorities, m-of-n, validity windows | Fatal, moderate |
| DHT hardening | FIFO eviction, grindable IDs, unauth RPC | S/Kademlia; Tor hsdir ring + shared randomness | Fatal, moderate |
| HS addresses | **80-bit** | Tor v3: full 256-bit key | Fatal, easy (breaking) |
| HS descriptors | Key from public data, no blinding | Tor v3 blinded keys + client auth | Fatal, moderate |
| HS DoS | Rate limits only | Tor v3 **PoW** (EquiX/HashX) | Serious |
| Relay selection | Per-client reputation | Tor: consensus bandwidth weights + guards | Fatal, moderate |
| Stream isolation | **None** | Tor: SOCKS-credential + first-party isolation | Serious |
| Anti-probing | **None** | obfs4 MAC'd handshake; silence-on-failure | Fatal for censorship |
| Obfuscation | TLS mimic (`0x0301`!) over UDP | obfs4; **Snowflake**; QUIC masquerade; ECH | Fatal for censorship |
| Bridges | 4 hardcoded IPs | BridgeDB/rdsys; Salmon; Snowflake | Missing |
| DoS defence | None | WireGuard MAC1/MAC2 cookies; QUIC Retry tokens | Missing |
| Kill switch | No-op on Linux/macOS | nftables/pf/WFP fail-closed | Fatal for users |
| Incentives | Self-reported counters, uptime-dominated | Nym zk-nym credentials; or Tor's "don't" | Redesign |
| Formal analysis | None | WireGuard, TLS 1.3, Signal, MLS, Rosenpass all verified | Missing |
| Fuzzing | None | Standard for any network daemon | Missing |
| Memory safety | Rust ✅ | Rust ✅ | **Genuine strength** |
| Scope/ambition | Very high | — | **Genuine strength** |
| Documentation honesty | High | Rare | **Genuine strength** |

**What Zero Protocol should NOT copy:**

- **Tor's directory scalability model** (full consensus download). It does not scale and it makes
  each client's network view a fingerprint. Skip straight to **Walking Onions** thinking.
- **Nym's token/blockchain incentive layer.** Your instinct to avoid a token is correct. Do not
  reverse it. Tokens attract economic attackers, create regulatory exposure, and have never been
  shown to improve anonymity.
- **I2P's full complexity.** But *do* consider one I2P idea: **unidirectional tunnels**. Bidirectional
  circuits mean one compromised path compromises both directions and makes RTT-based correlation
  easy. Separate forward and return paths raise the adversary's bar meaningfully. Cost: double the
  circuit-building work and a harder reply mechanism (which SURBs solve anyway).
- **Signal's Double Ratchet.** It solves a problem you do not have (long-lived asynchronous sessions
  with PCS). Circuit rotation is the right analogue here.
- **Tor's lack of mixing.** You are right to want more than Tor here. Just implement it at parameters
  that work.

---

## 5. Subsystem Scores (0–10)

Scored against "what a serious adversary would need to defeat," not against effort or ambition.

| # | Subsystem | Score | One-line justification |
|---|---|---:|---|
| 1 | Sphinx packet format | **3** | Header construction is faithful; variable size breaks the core invariant |
| 2 | Return path / SURBs | **2** | No header, likely no per-hop re-encryption, O(n) key search |
| 3 | Hop handshakes | **3** | `0x31` design is decent; unauthenticated `0x30` default negates it |
| 4 | Hybrid PQ / KEM combiner | **5** | Right primitives, wrong combiner, pre-release crate, no KATs |
| 5 | Key management & rotation | **2** | No mix-key epochs; hardcoded permanent keys; plaintext HS key |
| 6 | Forward secrecy | **2** | Long-term Sphinx keys, no rotation; ratchet is dead code |
| 7 | Post-quantum posture | **4** | PQ transport ✅, but the routing layer is classical by default |
| 8 | Replay protection | **4** | Correct mechanism, flushable, memory-DoS-prone |
| 9 | Mixing / Poisson | **3** | Mix-chosen delays; 20 ms at L3; truncated exponential |
| 10 | Cover traffic | **2** | Fixed clock, likely additive, no client cover at default level |
| 11 | Traffic-analysis resistance | **2** | Follows from 9+10; the flagship claim is unmet |
| 12 | Website fingerprinting | **1** | Not addressed at all |
| 13 | Transports / obfuscation | **2** | Non-compliant TLS bytes, TLS-in-UDP, plaintext obfs4-lite magic |
| 14 | Censorship resistance | **1** | No anti-probing, no bridges, 4 blockable IPs |
| 15 | Directory / consensus | **2** | Unsigned fallback + single TOFU key + no freshness |
| 16 | DHT | **2** | FIFO eviction, grindable IDs, unauth RPC, amplifier |
| 17 | Gossip | **2** | Unauthenticated |
| 18 | `.zero` naming | **4** | Clean record design; no blinding, no revocation, squattable |
| 19 | DNS / DoH | **5** | Good pinning discipline; shared cache and client-side resolution leak |
| 20 | Hidden services | **3** | Ambitious and complete in scope; 80-bit addresses and public-key "encryption" |
| 21 | Vanguards | **6** | Correctly designed, plaintext storage, meaningless at n=4 |
| 22 | Reputation / path selection | **2** | Steerable, fingerprinting, no bandwidth weighting, no Sybil cost |
| 23 | Accounting | **3** | Unverifiable, uptime-dominated, forensic liability |
| 24 | Exit forwarder / policy | **4** | Good policy content; bypassed on the main path; flow-table DoS |
| 25 | Client datapath / TUN | **3** | Bespoke TCP stack, MTU mismatch, no stream isolation |
| 26 | Kill switch / leak prevention | **1** | No-op on two of three platforms; IPv6 unverified |
| 27 | IPC / local security | **5** | Unix side reasonable; Windows loopback+DPAPI is same-user-only |
| 28 | NAT traversal | **5** | Works; Google STUN dependency; fingerprinting keepalives |
| 29 | DoS resistance | **1** | Eight distinct trivial vectors, no cookie mechanism anywhere |
| 30 | Rust implementation quality | **6** | Memory-safe and clippy-clean, but panics on network input |
| 31 | Testing strategy | **4** | High count, wrong shape: no fuzzing, no adversarial, no KATs |
| 32 | Formal verification | **0** | None |
| 33 | Ops / release / supply chain | **4** | Good systemd/CI hygiene; zero trust key, unpinned DLL |
| 34 | Documentation quality | **8** | Genuinely excellent, with an over-confident §12 |
| 35 | **Production readiness** | **2** | Correctly self-labelled pre-alpha |

**Weighted overall: 2.8 / 10** — with the important caveat that the *distance to 6/10 is smaller than
the score suggests.* Roughly a third of the critical findings are single-file fixes.

---

## 6. Top 20 Critical Issues (ranked by severity)

Severity = (probability an adversary exploits it) × (damage) × (ease).

| # | ID | Issue | Why it ranks here |
|---|---|---|---|
| 1 | ZP-C-12 | **TCP appears to bypass the mixnet entirely** | If true, the product does not do the thing it says. Everything else is moot. |
| 2 | ZP-C-07 | **Reply path may be bitwise-identical end-to-end** | If true, one passive observer on two links deanonymizes every user. |
| 3 | ZP-C-01 | **Packet size shrinks 16 B per hop** | Certain from the spec. Destroys bitwise unlinkability mechanically. |
| 4 | ZP-C-42 | **Unsigned consensus fallback accepted** | One HTTP response → attacker-chosen full path → total deanonymization. |
| 5 | ZP-C-14 | **Default hop handshake is unauthenticated** | Turns #4 (and #6, #7) from "influence" into "full MITM." |
| 6 | ZP-C-44 | **DHT eclipse: FIFO eviction + grindable IDs + unauth RPC** | Cheap, targeted, and controls path selection and HS reachability. |
| 7 | ZP-C-61 | **Per-client reputation drives path selection** | Adversary steers clients onto itself by degrading honest relays. |
| 8 | ZP-C-22 | **No mix-key rotation; default Sphinx layer is classical-only** | No forward secrecy on the primary path; PQ claim overstated. |
| 9 | ZP-C-68 | **Kill switch is a no-op on Linux/macOS** | Users' real IPs leak on any failure, including a crash they can be made to trigger. |
| 10 | ZP-C-18 | **`assert_ne!` on low-order point = one-packet remote panic** | Unauthenticated remote DoS on every node and client; enables #9. |
| 11 | ZP-C-54 | **80-bit hidden-service addresses** | 2⁴⁰ collisions; deprecated-for-cause in Tor v2. Breaking change — fix now. |
| 12 | ZP-C-55 | **HS descriptor key derived from public data** | Not encryption. hsdir learns intro points; services enumerable. |
| 13 | ZP-C-28 | **Cover traffic likely additive, not slot-substituting** | If so, the headline traffic-analysis defence provides ~nothing. |
| 14 | ZP-C-69 | **IPv6 leak risk unverified** | The single most common real-world VPN deanonymization. |
| 15 | ZP-C-67 | **No stream isolation** | Exit links every destination a user visits into one profile. |
| 16 | ZP-C-43 | **Single TOFU'd directory key, no freshness/rollback protection** | Single point of total compromise + stale-consensus replay. |
| 17 | ZP-C-36 | **TLS record framing over UDP** | Not obfuscation — an unambiguous, unique censorship signature. |
| 18 | ZP-C-37 | **No active-probing resistance** | Whole network enumerable and blockable in one afternoon. |
| 19 | ZP-C-35 | **`0x17 0x03 0x01` violates RFC 8446** | One-byte, zero-false-positive DPI signature. |
| 20 | ZP-C-15 | **Probable `0x31 → 0x30` downgrade** | If present, negates all authentication work with one dropped packet. |

*(Just outside: ZP-H-17 handshake-flood DoS, ZP-H-08 reply-window CPU DoS, ZP-H-30 L3 has no client
cover, ZP-H-45 DHT amplification, ZP-H-49 DHT queries leak client IP, ZP-H-64 exit policy bypass,
ZP-H-11 HS circuit-ID flag partitioning.)*

---

## 7. Top 20 Improvements (ranked by impact per unit of effort)

| # | Improvement | Effort | Impact |
|---|---|---|---|
| 1 | **Make Sphinx packets length-invariant** (stream-cipher layers + one end-to-end tag) | S | Restores the core anonymity invariant |
| 2 | **Remove every unsigned/unauthenticated fallback** (consensus, `0x30`, gossip) and hard-fail | S | Closes the realistic full-compromise path |
| 3 | **Never panic on network input**; sweep + clippy lints + `catch_unwind` | S | Removes a class of remote DoS |
| 4 | **WireGuard MAC1/MAC2 cookies on all unauthenticated entry points** | M | Removes ~4 DoS vectors *and* gives anti-probing for free |
| 5 | **Real fail-closed kill switch (nftables/pf/WFP) + IPv6 capture + leak tests** | M | Fixes the most likely real-world user harm |
| 6 | **Threshold-signed consensus, keys in the binary, validity windows, no TOFU** | M | Fixes the root of trust |
| 7 | **Epoch-scoped mix keys + epoch in the Sphinx header** | M | Forward secrecy + fixes replay protection in one change |
| 8 | **Adopt X-Wing (or full-transcript combiner) with length-prefixed inputs** | S | Correct hybrid PQ security, ~30 lines |
| 9 | **Sender-chosen per-hop delays in the routing slot** | M | Makes mixing an actual protocol guarantee, not a relay's promise |
| 10 | **Loopix sending process: Poisson schedule, slot-substituting, client loops at all levels** | M | Makes cover traffic actually work |
| 11 | **Consensus bandwidth weights replace per-client reputation for selection** | M | Removes steering attacks and the selection fingerprint |
| 12 | **Path diversity constraints (/16, AS, operator)** | S | Large real anonymity gain, small code |
| 13 | **Full 256-bit onion addresses + Tor-v3-style blinded descriptors + client auth** | M | Fixes HS enumeration, censorship, and impersonation together |
| 14 | **Stream isolation by destination (reuse SOCKS credentials)** | M | Large practical privacy gain for ordinary users |
| 15 | **Fuzz every wire parser in CI** | M | Finds the bugs unit tests structurally cannot |
| 16 | **S/Kademlia hardening: ping-oldest eviction, ID puzzles, disjoint lookups, signed RPCs** | M | Closes eclipse and amplification |
| 17 | **obfs4-style authenticated handshake + silence-on-failure; drop the TLS mimic** | M | Turns censorship resistance from 1/10 to plausible |
| 18 | **Collapse to one wire-visible profile; delete L1** | S | Stops partitioning your own anonymity set |
| 19 | **Verifpal/ProVerif models of `0x30`, `0x31`, HS rendezvous** | S | Cheap, and finds the flaws review misses |
| 20 | **Refactor `daemon.rs`/`node.rs` before the external audit** | M | Multiplies the value of every future review |

Items 1, 2, 3, 8, 12, 18, and 19 are all "small" — that is roughly two focused weeks for a
disproportionate share of the total risk reduction.

---

## 8. Missing Features That Would Materially Strengthen the Protocol

1. **SURBs (single-use reply blocks).** Eliminates return-path state, restores unlinkability in both
   directions, and enables true stateless mixing. This is the keystone missing primitive.
2. **Bridges and a bridge-distribution system.** Without it there is no censorship resistance,
   period. Model: rdsys/BridgeDB, or trust-based (Salmon/Hyphae) which resists enumeration better.
3. **A Snowflake-equivalent transport.** The only thing that works when the censor blocks everything
   known. Ephemeral WebRTC proxies have no stable IP to block.
4. **A circuit-padding framework.** Negotiated padding state machines between client and relay, so
   WF defences can be deployed and tuned without protocol changes.
5. **Client-side proof-of-work for hidden services.** Tor's hard-won lesson.
6. **AS-aware / Internet-topology-aware path selection.** The realistic "GPA" is a handful of ASes
   and IXPs. Counter-RAPTOR and DeNASA are the references.
7. **Guard-set management** (Tor's guard-spec state machine), replacing the single 24 h pin.
8. **Unidirectional circuits** (I2P's idea). Genuinely raises the correlation bar; enabled by SURBs.
9. **Per-epoch published mix keys in the PKI.** Prerequisite for forward secrecy.
10. **Reproducible builds + signed releases with a real trust root + transparency log.** For a
    privacy tool, "how do I know this binary matches the source" is a first-class security property.
    Tor Browser's reproducible builds are the reference.
11. **Mobile clients.** Not a nicety — the anonymity set is dominated by where users actually are,
    and desktop-only means a small, unusual, identifiable population.
12. **Bandwidth-measurement authorities** (sbws analogue). Prerequisite for improvement #11 in §7.
13. **A metrics/health portal** (Tor Metrics analogue) so the network's size, diversity, and health
    are publicly auditable. This also disciplines your own claims.
14. **Sybil-detection tooling** (Tor's `sybilhunter` analogue): cluster relays by fingerprint,
    uptime pattern, /16, AS, and TLS characteristics.
15. **A published, versioned protocol specification separate from the implementation**, with test
    vectors, so a second independent implementation is possible. Right now the code is the spec,
    which means there can only ever be one implementation and no interop testing.
16. **A vulnerability disclosure policy and a security contact.** You will need it before you have
    users, not after.

---

## 9. Roadmap

### Phase 0 — Stop the bleeding (weeks 1–2)

Nothing else matters until these are done. All are small.

1. **Resolve ZP-C-12** empirically. Capture on all four relays; determine where TCP goes. Publish the
   answer. If TCP bypasses the mixnet, correct the documentation *the same day*.
2. **Resolve ZP-C-07.** Read the reply path. If replies are not re-onioned per hop, stop all other
   work and fix it.
3. **Fix ZP-C-01.** Length-invariant payload. Add the wire-length invariant test.
4. **Fix ZP-C-18** and sweep all panics on network paths; add the clippy lints.
5. **Delete the unsigned-consensus fallback and `/api/v1/nodes`** (ZP-C-42). Hard-fail.
6. **Verify and eliminate any `0x31 → 0x30` fallback** (ZP-C-15).
7. **Fix the TLS record version byte** (ZP-C-35) or disable morphing over UDP entirely (ZP-C-36).
8. **Correct the documentation**: §12.4's PQ claim (routing layer is classical by default), §12.2's
   per-packet framing, §12.3's cover-traffic claim, and add an explicit "this network has one
   operator and therefore provides no anonymity today" statement.

### Phase 1 — Make the security properties real (months 1–3)

9. Epoch-scoped mix keys + epoch in the Sphinx header; epoch-scoped replay filter (ZP-C-22, ZP-H-25/26).
10. X-Wing combiner with length-prefixed, type-bound transcript (ZP-H-16).
11. Mandatory hop authentication — ntor-style identity binding or universal `0x31` (ZP-C-14).
12. WireGuard MAC1/MAC2 cookies + silence-on-failure everywhere (ZP-H-17, ZP-C-37 partial).
13. Real kill switch on all platforms + IPv6 capture + automated leak tests (ZP-C-68, ZP-C-69).
14. Threshold-signed consensus with in-binary authority keys and validity windows (ZP-C-43).
15. S/Kademlia hardening; signed gossip; DHT queries over circuits (ZP-C-44, ZP-H-46, ZP-H-49).
16. Consensus bandwidth weights + path diversity constraints; demote reputation to a blocklist
    (ZP-C-61).
17. Sender-chosen delays in the routing slot; raise `MAX_HOPS` to 6–8 (ZP-H-03, ZP-M-05).
18. Loopix sending process: Poisson schedule, slot substitution, client loops at every level
    (ZP-C-28, ZP-H-29, ZP-H-30, ZP-H-31).
19. Exit policy unified into one enforcement point; per-circuit flow quotas (ZP-H-64, ZP-H-65).
20. Fuzzing in CI for all parsers; adversarial-relay integration harness; ML-KEM ACVP vectors
    (ZP-H-78, ZP-H-83, ZP-M-20).
21. Verifpal models of the three handshakes (ZP-H-83.6).
22. Collapse to one wire-visible profile; delete L1 (§2.2).
23. Refactor `daemon.rs` / `node.rs` (ZP-M-81).

### Phase 2 — Make it deployable and unblockable (months 3–9)

24. **Decide Mode A vs Mode B** (§2.1) and restructure the product around the answer. This is the
    most important item in the entire roadmap and it is a decision, not a task.
25. SURBs, and stateless forwarding for Mode B (§8.1).
26. Hidden services v2: 256-bit addresses, Tor-v3 blinding, client auth, PoW DoS defence, encrypted
    vanguard/identity storage (ZP-C-54, ZP-C-55, ZP-H-57, ZP-M-24).
27. Stream isolation (ZP-C-67); SOCKS credential isolation.
28. Real transport strategy: obfs4-equivalent + QUIC masquerade + Snowflake-equivalent; pluggable
    transport interface; bridges + distribution.
29. Circuit padding framework + FRONT/WTF-PAD machine; per-packet multipath splitting (ZP-H-34,
    ZP-M-33).
30. Guard-set management (Tor guard-spec model).
31. Reproducible builds, real release trust root, transparency log; remove the vendored DLL
    (ZP-M-82, ZP-H-85).
32. **Recruit independent operators in distinct jurisdictions.** Target 30+ operators before making
    any anonymity claim (ZP-M-86).
33. Mobile clients.
34. Commission the external audit — *after* items 9–23 and 26, not before.

### Phase 3 — Research (9 months+)

35. Publish a discrete-event simulator and statistical-disclosure/timing-correlation evaluation of
    your actual parameters across network sizes. Publish the curves, including the bad ones.
36. Walking-Onions-style path selection to remove full-consensus download and the associated
    fingerprint.
37. Formal (Tamarin/ProVerif) analysis of the full handshake suite and the HS protocol.
38. PQ signatures: ML-DSA-65 for node identity, descriptors, and consensus (the `IdentityAlgorithm`
    placeholder is the right hook). Note the tradeoff: ML-DSA-65 signatures are ~3.3 KB, which will
    dominate your NodeAd and consensus sizes — plan for hybrid Ed25519+ML-DSA and measure before
    committing.
39. Intersection/statistical-disclosure resistance: this is the attack that actually beats small
    mixnets and nobody has solved it. If you want a research contribution, this is where it is.
40. Formally-verified implementations of the hot paths (hax/F*, following libcrux's model).

---

## 10. Verification Checklist — resolve these before triaging

Every `[INFER]`/`[CHECK]` above, as concrete actions:

| Finding | What to check |
|---|---|
| ZP-C-12 | Packet-capture on all 4 relays during a TCP transfer. Does the exit receive `0x05` cells for that flow? |
| ZP-C-07 | In `node.rs`, does the `0x08` handler re-encrypt and re-MAC, or forward verbatim? |
| ZP-M-04 | Does `gamma` cover all 256 B of `beta` including filler? Is filler keystream-derived? |
| ZP-C-15 | Grep for a `0x30` retry after a `0x31` failure in `daemon.rs`. |
| ZP-C-18 | `grep -rn "assert\|unwrap()\|expect(\|panic!\|\[[0-9]" src/` on parse paths. Check `panic` setting in `Cargo.toml` release profile. |
| ZP-M-19 | Does the `0x31` transcript include both message-type bytes and any version field? |
| ZP-M-20 | `cargo tree -p ml-kem`; confirm post-KyberSlash. Run ACVP vectors. |
| ZP-M-21 | Is the ML-KEM decapsulation key ephemeral per handshake and zeroized? |
| ZP-C-28 | Does the cover-traffic task check for pending real packets before emitting a dummy, or emit unconditionally? |
| ZP-H-31 | Are `0x06`/`0x07` tags visible to intermediate relays, or only inside the innermost layer? |
| ZP-M-10 | Are circuit IDs per-hop-distinct? Is the same value visible on both sides of a relay? |
| ZP-C-36 | Is `morphing::record_wrap` applied to UDP datagrams, TCP streams, or both? |
| ZP-H-49 | Does the DHT client issue user-triggered lookups over a circuit or directly? |
| ZP-M-66 | Is exit source-port allocation uniformly random across the full range and shared across circuits? |
| ZP-C-69 | Dual-stack test: is `::/0` routed into the TUN? Capture on the physical interface. |
| ZP-H-26 | `sizeof` the replay window; multiply by max circuits; compare to `MemoryMax=512M`. |
| ZP-M-79/80 | Grep for `Zeroizing`/`ZeroizeOnDrop` and `subtle::ConstantTimeEq` coverage on all key material and MAC comparisons. |
| ZP-H-85 | Does the update path reject an all-zero trust key, or accept signatures under it? |

---

## 11. Closing Assessment

The uncomfortable summary: **Zero Protocol has built a great deal of correct cryptographic machinery
and assembled it into a system whose anonymity properties are not delivered by the deployed
configuration.** The gap is not in the primitives — X25519, ML-KEM-768, XChaCha20-Poly1305, BLAKE2b,
Ed25519, Argon2id are all correct choices, competently selected. The gap is in the composition, the
defaults, and the operational reality.

Three things I want to say directly, because a useful audit is not just a list.

**First, the honesty in this documentation is a genuine asset and you should protect it.** The
Appendix B corrections, the §12.6 open-gaps list, and the "four nodes cannot provide anonymity"
admission are more than most funded projects manage. But §12 is written in a confident register that
undercuts it — a reader who reaches "no computationally bounded adversary links them with advantage
significantly above 1/2" will not carry the caveats forward. Rewrite §12 so each claim states the
configuration it holds under and the assumption it needs. The finding that packet size varies per hop
should appear *in* §12.1, not just in a changelog.

**Second, the breadth is working against you.** Seven subsystems, four privacy levels, a naming
system, hidden services, an accounting layer, a PKI, a release manager, and an ops toolchain — at
45k lines, with one developer, and no external audit. Every one of those is a place for a critical
bug, and the critical bugs found above are concentrated in the subsystems that were built *because
they were interesting* rather than because they were on the critical path. **The accounting layer,
the `.zero` naming system, and the dormant PKI could all be deleted tomorrow with no loss to the core
security claim, and their absence would make the remaining system meaningfully more reviewable.** I
would seriously consider it.

**Third, and most importantly: the hardest problem is not in the code.** Zero Protocol's anonymity
is bounded above by the number of independent operators, which is currently one. No amount of
cryptographic work changes that. A perfect implementation with four nodes owned by one person in one
city provides zero anonymity; a mediocre implementation with 500 nodes across 50 jurisdictions
provides real anonymity. Tor's security comes overwhelmingly from being a community with 8,000
relays, not from ntor. **If the goal is genuinely "one of the world's most secure anonymous
communication systems," then after Phase 0, the highest-leverage work is not cryptographic — it is
recruiting operators, publishing a spec that others can implement, and building the governance that
makes independent authorities possible.**

The engineering here is serious enough to deserve that.

---

*This audit is based on the specification document only. Findings tagged `[INFER]` and `[CHECK]` must
be verified against source before triage. No claim in this document should be treated as a code
review finding until the corresponding item in §10 has been checked.*
