# Hidden-Service V3 — Architecture Decision + Implementation Readiness

**Baseline audited:** `60c8b41` (`fix(hidden-service): harden replay and telemetry`)
**Scope:** read-only. No source, test, or implementation code was modified. Nothing committed, nothing pushed, no implementation started.
**Builds on:** `RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_AUDIT.md`, `HIDDEN_SERVICE_MASTER_SECURITY_AND_V3_COMPLETION_REPORT.md`, `HIDDEN_SERVICE_SECURITY_HARDENING_COMPLETION_REPORT.md` — re-verified against current source rather than assumed unchanged; extended where this task required a definitive answer those documents deliberately stopped short of.

---

## 1. Executive summary

Options A, B, C, and D were each tested against one question: **does a currently-existing, governing document affirmatively authorize it, today** — not "could it work," not "would it be good eventually." Only Option A passes that test. The architecture document explicitly moved hidden services from "deferred" to **frozen** (D-10) and states, in its own words, that freezing the existing implementation is "cheaper and safer than redesigning it" (§13). No document — not the architecture doc, not any of the 26 ADRs, not `spec/wire.md`, not `spec/handshake.md` — authorizes B, C, or D. `spec/wire.md` goes further: it already reserved the wire-level type bytes a V3 hidden-service profile would need (`0x0D INTRO`, `0x0E RENDEZVOUS`) but never defined their payload layout, and its own governing rule states plainly that completing a reserved type **"requires an ADR."** That is not ambiguous — it is the specification naming its own prerequisite, one that does not yet exist.

**Recommendation: Option A — hidden services remain on their current, frozen architecture.** This is not chosen for convenience; it is the only option with existing textual authorization. B and D remain legitimate future directions and this document roadmaps them, but neither is implementable without a new ADR first, and this task does not fabricate one. C is affirmatively not recommended, on evidence, independent of the ADR question — see §6.

**Final status: READY FOR IMPLEMENTATION** — for Option A specifically, because Option A requires no code change: it is the status quo, already fully realized, and this phase's own recent work (replay + telemetry hardening, `09f88d0`/`60c8b41`) has already closed the two security gaps that existed independently of the V3 question. There is nothing left to implement for Option A. B/C/D each carry their own status, given individually in §12–14.

---

## 2. Current hidden-service architecture

Re-traced against current source (`hs_circuit.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs`, `hs_relay.rs`, `intro_point.rs`, `hs_listener.rs`, `rendezvous.rs`) — unchanged from the Runtime-6 audit's trace except for this session's own two hardening commits, both reconfirmed and incorporated below.

**Circuit establishment**: `socks5.rs::handle_zero_domain` (client) / `hs_listener.rs::handle_hs_connection_via_circuit` (service) → `node_ads::discover_guards`/`discover_mixes` + `HsVanguardManager::pick_l2/pick_l3` (never `directory::select_path_require_v3`) → `hs_circuit::build_hs_circuit`, fixed `HS_CIRCUIT_HOPS = 3` (4 with vanguards).

**Handshake**: `0x30` (`MSG_HANDSHAKE_PQ`) — client generates an X25519 ephemeral keypair *and* an ML-KEM-768 keypair, server responds `[0x30][eph_pk:32][pq_ct:1088][confirm_mac:32]`, both sides merge via `crypto::hybrid_derive_keys`. Already post-quantum-hybrid, but a parallel implementation from the general V3 runtime's `handshake_engine`.

**Authentication**: `HsHopSpec::unauthenticated` universally — the authenticated variant (`0x31`, cert verification against a directory-certified key) exists in the struct but has zero callers anywhere in the hidden-service call graph. No hop is verified against the consensus.

**Key derivation**: `crypto::hybrid_derive_keys` → `crypto::SessionKeys` (3 fields: `transport_send`, `transport_recv`, `circuit_key`) — not `handshake_engine::V3SessionKeys` (9 fields).

**Onion format**: classical `packet::RelayCell`/`RelayPayload`, layered with `crypto::onion_encrypt`/`onion_decrypt` (fresh random 24-byte AEAD nonce per hop) — not `wire_cell::WireCell`.

**Circuit IDs**: 32-bit, namespaced via `HS_CIRCUIT_ID_FLAG` (bit 31) specifically to avoid colliding with the general path's random circuit-ID space — a different width and allocation scheme from V3's 8-byte `RoutingHeader.cid`.

**Replay protection** (updated this session, `60c8b41`): the rendezvous-splice data path now has real protection — `RendezvousTable::check_splice_and_replay` hashes each forwarded payload (BLAKE2b-24, domain-separated) into a per-splice-pair, bounded (`SPLICE_REPLAY_WINDOW_CAPACITY = 4096`), isolated `ReplayWindow` instance, rejecting exact-duplicate replay before forwarding. This reuses the existing classical `ReplayWindow` primitive (via its new `with_capacity` constructor) entirely within hidden-service-specific code — no wire-format change. It is **not** `SlidingReplayWindow` (no sequence field exists anywhere in `RelayCell` to key one on), and it detects duplicates only, not ordering/staleness (there is no ordering information available on this path to detect staleness with). Intro-registration and RENDEZVOUS2 already had separate, pre-existing nonce-based replay protection (`hidden_service.rs`'s `nonce_seen` cache).

**Introduction semantics**: `HsMessage::Introduce1`/`Introduce2` ride inside classical `RelayPayload::Data`/Sphinx-exit payloads (not `WireCell`); `IntroEntry.sequence` is a one-directional, per-service, application-scoped counter (rate-limiting and auth-tag input), not a transport-layer replay counter.

**Rendezvous splice semantics**: the RP terminates two independent circuits (client-side, service-side) and cross-connects them by `RendezvousCookie` — a single-use, rate-limited, state-machine-gated (`Waiting → Joined`) token, matched by an O(n) linear scan over table entries. This is structurally a two-sided fan-in/fan-out, not a single circuit's "peel and forward" — the model every V3 primitive (`WireCell`, `onion_bwd`, `mix_queue`) assumes.

**Vanguard selection**: `hs_vanguard::HsVanguardManager` sources candidates from `NodeAd` (DHT gossip), which has no `ml_kem_768`/capability field of any kind; selection filters only on reputation/blacklist, never version or capability. `VanguardEntry`/`VanguardStore` (in-memory-adjacent JSON) has no schema-versioning (`#[serde(default)]`) infrastructure.

**Return path**: `HsSphinxCircuit::send_hs_reply_to` — a flat, single-key `onion_encrypt`/blind-forward, not `onion_bwd`'s multi-hop backward peel.

**Transport**: `MSG_HANDSHAKE_PQ` (0x30), `MSG_RELAY`, one use of `MSG_SPHINX_REPLY` (ICMP echo over an HS circuit). No `WireCell`/`0x0D`/`0x0E` bytes are ever emitted despite `spec/wire.md` having reserved them (§8).

**Privacy/telemetry** (updated this session): the circuit-ID leak (`hs_relay.rs`, fixed `09f88d0`), the service-pubkey-prefix leak (`intro_point.rs`, fixed `60c8b41`), and the `HsMessage` Debug-dump / raw-pubkey-in-error leaks (`hs_listener.rs`, fixed `60c8b41`) are all closed. Ordinary hop-forwarding inside `hs_relay.rs` already shares the same `mix_queue`/`MixPolicy` Poisson-mixing infrastructure the general V3 runtime uses for relay-hop forwarding (a genuine point of compatibility); the RP-splice and control-reply paths still bypass it (unchanged finding from Runtime-6).

**Where it differs from the V3 VPN runtime — summary**: every layer except the raw KEM/DH primitives themselves (ML-KEM-768, X25519) and, as of this session, basic duplicate-replay detection. Authentication, session-key structure, onion format, circuit-ID scheme, transcript binding, and the splice-specific two-circuit model have no V3 analogue today.

---

## 3. V3 compatibility matrix

| Capability | Hidden Service Today | V3 Runtime | Compatible | Gap |
|---|---|---|---|---|
| ML-KEM-768 | Yes, `0x30` handshake | Yes, `handshake_engine` | Partial — same primitive, parallel implementation | Two independent codepaths, different session-key types |
| X25519 | Yes | Yes | Yes | None at the primitive level |
| Ed25519/ML-DSA authentication | Service *identity* only (address format); relay-hop auth absent (`0x31` unused) | Every hop, consensus-transcript-bound | No | Relays are never authenticated against the directory today |
| Transcript binding | Absent | Every hop, fail-closed on missing consensus | No | Same root cause as above |
| `V3SessionKeys` | No — `crypto::SessionKeys` (3 fields) | 9 fields (fwd/bwd/hdr/replay/keepalive/e2e/pad/loop/ratchet) | No | Structural type mismatch |
| CID semantics | 32-bit, flag-namespaced, process-local for intro circuits | 8-byte `RoutingHeader.cid`, on-wire, O(1) lookup | No | Width, scope, and lookup model all differ |
| Sequence numbers | None in `RelayCell`; one-directional `IntroEntry.sequence` only | `RoutingHeader.sequence`, bidirectional, per-cell | No | No wire-visible sequence anywhere for the splice/forward path |
| Replay windows | **Now present for splice** (content-hash `ReplayWindow`, this session); nonce-cache for INTRODUCE2 (pre-existing) | `SlidingReplayWindow`, seq-based | Partial — different mechanism, same *class* of protection now exists | No ordering/staleness detection possible (no sequence data) |
| `WireCell` 1320B | No — classical `RelayCell` | Yes | Numerically yes (byte budgets coincide), structurally no | No discriminator/flag convention defined for HS content inside `WireCell.payload` |
| `onion_fwd` | Custom per-hop `onion_encrypt` layering | `WireCell` forward-peel | No | Third, independent scheme |
| `onion_bwd` | Flat blind-forward (`send_hs_reply_to`) | Multi-hop backward peel, nonce derived from `(hop_index, epoch, sequence)` | No | No backward key schedule exists in HS circuits to plug into |
| Poisson mixing | **Partial, genuinely compatible** — ordinary hop-forwarding already shares `mix_queue`/`MixPolicy` | Full, all hops | Partial | RP-splice and control-reply paths bypass it |
| Health monitoring | Not present for HS circuits | Present, `V3RelaySession`-based | No | Not evaluated as urgent — HS circuits are short-lived relative to VPN circuits |
| TCP/UDP return handling | N/A — HS connections terminate at the service, not an open-Internet exit | Present for VPN exit traffic | N/A | Different trust boundary, not a gap |
| Safe Exit policy | Not applied (no HS file references `exit_policy`) | Applied to VPN exit traffic | N/A | Same reason as above |
| Capability-aware relay selection | Absent — `HsVanguardManager`'s only filter is reputation/blacklist | `is_v3_capable`/`select_path_require_v3` | No | `NodeAd` (the candidate source) has no capability field to filter on even if a filter were added |
| `require_v3` | Never referenced anywhere in the HS call graph | Hard-fails circuit build without it | No | Confirmed zero references, this session and Runtime-6 alike |
| Vanguard persistence | `VanguardEntry`/`VanguardStore`, no `#[serde(default)]`/versioning | N/A (no vanguard concept in general VPN) | N/A | Adding any new field risks silently discarding existing persisted state on load |

**16 rows evaluated; 2 compatible, 1 partial-and-newly-improved (replay), 1 partial-and-pre-existing (mixing), 3 not applicable (different trust boundary), 9 incompatible.** The ratio has not shifted meaningfully since Runtime-6 — this session's work closed two independent security gaps without closing any *architectural* gap, which is exactly what it was scoped to do.

---

## 4. Option A analysis — keep hidden services frozen

**Does the existing architecture explicitly support this? Yes — directly, in the architecture document's own words.**

- Architecture §0.3, D-10: *"Hidden services and .zero DNS moved from 'deferred' to **frozen**... They are already implemented. Freezing the formats you have is cheaper than redesigning them."*
- Architecture §13 (titled "Hidden services (.zero) — now frozen"): *"The v2.2 document deferred this. That was correct when nothing existed; it is wrong now, because a working implementation exists (intro circuits, rendezvous, vanguards, descriptor v3). Freezing what you have is cheaper and safer than redesigning it."*
- §0.2's freeze-tier table places "Hidden services" formats in the same **Frozen** tier ("breaking change requires v4") as cell geometry, handshake structure, and transcript construction — the same protection level as the V3 runtime's own core primitives.

**Security consequences**: none of this session's or Runtime-6's identified gaps (unauthenticated relay hops, absent transcript binding, RP-splice/control-reply mixing bypass) are closed by staying frozen — but none are *worsened* either, and the KEM-level PQ protection and the newly-closed replay/telemetry gaps stand regardless.

**Compatibility benefits**: total — zero risk of breaking any deployed `.zero` service, zero coordination required with relay operators, zero DirAuth/consensus dependency (a property of the current design, not an oversight — HS circuits work without any relay ever being certified).

**Operational impact**: none — this is the status quo.

**Does `require_v3` semantics remain coherent under A?** Only if its documentation is corrected to say so explicitly. `config.rs`'s doc comment for `require_v3` describes its effect purely in terms of general VPN path selection and never mentions hidden services — a user setting `require_v3=true` could reasonably believe it covers *all* their traffic, including `.zero` destinations, when it does not. This is a real, low-cost, immediately actionable documentation gap (already flagged by the prior hardening report) that Option A does not resolve on its own — it needs a one-line doc-comment fix, independent of which option is chosen.

**Does the protocol become permanently dual-stack under A?** Yes, by construction — general VPN traffic runs V3, hidden-service traffic runs the frozen classical-PQ-hybrid design, indefinitely, unless a later, separately-decided ADR changes this. The architecture document itself accepts this consequence explicitly (the whole point of "freezing what you have" is that it does *not* get unified with whatever comes later, absent a new decision).

**Does this violate any existing architecture statement? No** — it is the only option the architecture document affirmatively states as current policy.

---

## 5. Option B analysis — optional hidden-service V3

**What would be required**: a full, new protocol design — not an incremental change. Concretely:

- **Protocol negotiation**: nothing today lets a client or relay signal "I support HS-V3" — no descriptor field, no capability bit scoped to hidden services specifically exists (`CAP_PQ_V3` exists generically per §3.2 but is read nowhere in production code, confirmed by `CRITICAL3_ARCHITECTURE_DECISIONS.md`'s own prior finding).
- **Relay capability discovery**: `HsVanguardManager` sources candidates from `NodeAd` (DHT gossip), which has no capability field; wiring in V3-awareness would require either adding one to `NodeAd` (contingent on the still-unresolved DHT-authorization ADR `CRITICAL3_ARCHITECTURE_DECISIONS.md` already flagged as missing for the *general* case) or switching HS vanguard sourcing to the consensus/directory model entirely — a larger change than it sounds, since `HsVanguardManager`'s whole design assumes DHT-sourced candidates.
- **Intro/rendezvous changes**: `HsMessage` framing would need a `WireCell`-compatible discriminator convention (none exists — the reserved `0x0D`/`0x0E` type bytes have no payload layout defined, per `spec/wire.md`'s own explicit gap). The RP-splice two-circuit cross-connect has no analogue in any existing V3 primitive (`mix_queue`/`onion_bwd` both assume one circuit's own key schedule end to end) — this is new protocol design, not adaptation.
- **Vanguard changes**: the schema-migration risk identified in §2 and by the prior hardening report (`VanguardEntry`/`VanguardStore` have no `#[serde(default)]` — a naive field add would silently discard existing persisted vanguard sets on load).
- **Persisted-state changes**: as above, plus whatever new circuit/session-key state a V3-capable `RendezvousEntry` would need.
- **Downgrade prevention**: a mixed deployment (some relays V3-HS-capable, some not) creates a genuine negotiation surface an attacker could try to manipulate downward — no design for this exists.

**Is this already specified anywhere? No.** Zero mention in any of the 26 ADRs, the architecture document, or `spec/`.

**Test complexity**: high — every one of the above is a new subsystem requiring its own focused test suite, plus interop tests between legacy and V3 HS circuits during any transition window.

**Conclusion**: technically the most promising *future* direction (see §11), but entirely unspecified today. Not implementable without new ADR-level design work this task correctly does not perform.

---

## 6. Option C analysis — `require_v3` applies to hidden services

**Explicitly evaluated on the merits, not dismissed by analogy to the VPN default, per the task's own instruction.**

Tracing what would actually happen if `require_v3=true` were made to gate hidden-service circuit construction, using the current protocol exactly as it exists (§2):

- **`.zero` addresses**: would become **completely unreachable** the moment `require_v3=true` — the current `hs_circuit::build_hs_circuit` has no V3 code path to fall back to (fail-closed is the correct behavior per this project's own no-downgrade invariant, but the effect here is total service loss, not degraded service).
- **Intro points**: would need to speak `WireCell`-framed `INTRODUCE1`/`INTRODUCE2` — undefined payload layout (§5).
- **Rendezvous points**: would need the cross-circuit splice primitive that doesn't exist in any V3 module (§2, §5).
- **Vanguards**: would need capability-aware selection against a data source (`NodeAd`) that has no capability field (§5).
- **Service-side circuits**: would need `V3SessionKeys` and consensus-transcript-bound relay authentication the service side has never implemented.

**Explicit determination: the current protocol does not contain enough V3-compatible primitives to make this executable.** Every one of the five items above is a hard blocker, not a configuration flag. This is not a "we'd rather not" — it is "the code and the wire format to do this do not exist."

**This option is not recommended, on evidence, independent of whether B or D is ever pursued.** Making `require_v3` gate hidden services today would not be "requiring V3 for hidden services" — it would be turning hidden services off entirely for any user who also wants VPN-wide V3 assurance, which is a materially different (and almost certainly unintended) product decision than what `require_v3` was designed to express for the general VPN path.

---

## 7. Option D analysis — dedicated Hidden-Service-V3 protocol/profile

**Which existing primitives can be reused**: the KEM/DH primitives (ML-KEM-768, X25519) themselves; the `ReplayWindow` *algorithm* (already reused this session, just not via `SlidingReplayWindow`); the `mix_queue`/`MixPolicy` infrastructure for ordinary hop-forwarding (already shared, per §3); the HS address format, vanguard topology counts, and intro-point DoS defenses (ADR 0016, unaffected by any transport-layer decision).

**Which cannot**: `WireCell`'s payload framing (no HS discriminator convention defined), `V3SessionKeys` (structurally mismatched to HS's simpler 3-key model unless the HS handshake itself changes), `onion_bwd` (assumes a backward key schedule HS circuits don't have), the general `RoutingHeader.cid`/sequence scheme (different width/scope than HS's 32-bit circuit IDs).

**Is `WireCell` appropriate?** Numerically yes (1280B payload budget matches `FIXED_CELL_PAYLOAD` exactly), structurally undefined — this is precisely the gap `spec/wire.md`'s reserved-but-unfinished `0x0D`/`0x0E` types represent, and precisely why completing them "requires an ADR" per the spec's own rule.

**Does rendezvous splice require a distinct key model?** Yes — a splice is fundamentally a "decrypt under circuit A's key context, re-encrypt under circuit B's independent key context" operation. No existing V3 primitive (`onion_fwd`, `onion_bwd`, `mix_queue`) models this; all three assume one circuit's own key schedule end to end. A dedicated HS-V3 profile would need to define this explicitly, likely as new protocol machinery, not an adaptation of existing machinery.

**Can two-circuit semantics fit the existing model?** No, not without that new splice primitive — this is the single largest piece of net-new design work any V3 migration (B or D) requires.

**Is a separate circuit/session model necessary?** Very likely yes, given the CID-width/scope mismatch and the splice-key-model gap above — "dedicated protocol" in Option D's name is doing real work, not just branding.

**Is a new ADR/spec mandatory?** Yes, unambiguously — `spec/wire.md`'s own text: *"Adding a value to this table requires an ADR — this is the frozen tier."* The two type bytes this profile would need are already in that table, reserved, awaiting exactly this.

---

## 8. Security comparison

Scored 1 (worst) to 5 (best) per criterion, for each option **as it would exist if adopted today** — Option A as the working status quo; B/C/D as their *current, unbuilt* state, since none has a design to score on its final merits yet.

| Criterion | A (frozen) | B (optional V3, unbuilt) | C (require_v3, unbuilt) | D (dedicated V3, unbuilt) |
|---|---|---|---|---|
| Cryptographic strength | 4 (PQ-hybrid KEM, no relay auth) | N/A — undesigned | N/A — undesigned | N/A — undesigned |
| Downgrade resistance | 3 (no downgrade *exists* to resist — there's only one tier) | N/A | N/A | N/A |
| Replay resistance | 4 (duplicate detection now present; no ordering detection possible) | N/A | N/A | N/A |
| Metadata privacy | 3 (RP-splice/control-reply unmixed; ordinary hops mixed) | N/A | N/A | N/A |
| Timing privacy | 3 (same caveat) | N/A | N/A | N/A |
| Relay authenticity | 1 (no hop authentication at all) | N/A | N/A | N/A |
| Capability validation | 1 (none — reputation/blacklist only) | N/A | N/A | N/A |
| Compatibility (with today's deployed services) | 5 | Depends on design — unscoreable | 1 (breaks all `.zero` access under `require_v3=true`) | Depends on design — unscoreable |
| Operational complexity | 5 (none — status quo) | N/A — undesigned | N/A | N/A |
| Migration risk | 5 (zero — nothing changes) | N/A — undesigned | 5 (highest risk: total service outage for affected users) | N/A — undesigned |

**A is the only option with real scores today, because it is the only option that exists.** B and D's actual security profile depends entirely on a design that doesn't exist yet — scoring them now would be inventing numbers, which this task explicitly forbids ("do not guess"). C is the one exception: its migration-risk and compatibility scores are knowable *without* a design, because they follow directly from the current protocol's absence of the required primitives (§6) — and both are the worst in the table.

---

## 9. Existing ADR/spec evidence

| Option | Classification | Exact evidence |
|---|---|---|
| **A** | **SUPPORTED BY EXISTING SPEC** | Architecture §0.3 D-10, §13 (both quoted verbatim, §4 above); §0.2 freeze-tier table places HS formats in the Frozen tier |
| **B** | **NOT SPECIFIED** | Zero mentions in any of the 26 ADRs (`document/decisions/0001`–`0026`) or the architecture document of an "optional V3 hidden-service mode"; `spec/wire.md`'s `0x0D`/`0x0E` are reserved but their payload layout is undefined, and completing it "requires an ADR" per the spec's own text |
| **C** | **CONFLICTS WITH EXISTING ARCHITECTURE** | Not merely unspecified — actively in tension with §13's explicit freeze rationale ("freezing what you have is cheaper and safer than redesigning it") and, independently, with the practical fact established in §6 that the current protocol cannot execute it at all |
| **D** | **NOT SPECIFIED** | Same evidence as B — `spec/wire.md`'s reserved-but-unfinished type bytes are the only textual hint of intent, and the spec explicitly requires a new ADR to complete them |

No search of `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`, `document/decisions/0001`–`0026`, `spec/handshake.md`, or `spec/wire.md` found any passage authorizing B, C, or D. This is the same conclusion Runtime-6 reached; this task's contribution is applying the task's own four-way classification explicitly rather than leaving it as an open question.

---

## 10. Governance requirements

**ADRs that would be needed if the project later chooses B or D** (not created here, per instruction):

1. **Wire payload layout for `WireCell`-framed `INTRO`/`RENDEZVOUS`** — the specific ADR `spec/wire.md` itself says is required to complete `0x0D`/`0x0E`.
2. **RP-splice cross-circuit primitive** — a new protocol mechanism (§7), since none of `onion_fwd`/`onion_bwd`/`mix_queue` model a two-circuit cross-connect.
3. **HS CID/sequence scheme decision** — keep the 32-bit flag-namespaced scheme, adopt V3's 8-byte `cid`, or define a third scheme specific to HS-V3.
4. **Relay-authentication/trust-model for HS circuits** — whether and how intro/RP/vanguard relay identity gets resolved through the consensus/certificate path the general V3 runtime requires.
5. **Vanguard candidate-sourcing ADR** — the same DHT-authorization question `CRITICAL3_ARCHITECTURE_DECISIONS.md` already left open for the general case, now doubly relevant for vanguard-specific capability filtering.
6. **`require_v3` scope statement** — not a new ADR necessarily, but at minimum a documentation correction (§4) clarifying that `require_v3` today covers general VPN circuits only, not hidden services — closes a real "silent gap" in user-facing promises regardless of which of B/C/D (if any) is eventually pursued.

None of these six exists today. This document does not create them.

---

## 11. Recommended option

**A — KEEP HS FROZEN.**

Justified entirely on repository evidence, per §4 and §9: it is the only option with affirmative, current, unambiguous textual authorization in the architecture document (D-10, §13), the only option requiring zero new ADRs, and the only option that does not carry the total-service-outage risk Option C would (§6, §8). This is not a default reached by elimination alone — it is a genuinely positive finding: the architecture document does not merely fail to forbid this, it explicitly states it as the intended, current design.

This recommendation is **not** a statement that hidden services should never adopt the V3 runtime. It is a statement about what the *current* governing documents support, which is what this task asked for. §12 roadmaps how B (the most viable future direction, per §5's reuse analysis) could be pursued later, gated on the ADRs in §10.

---

## 12. Exact reasons

1. Architecture §0.3 D-10 and §13 explicitly, currently, in force, state hidden services are frozen and that this is the deliberate, reasoned choice ("cheaper and safer than redesigning it") — not silence, not an oversight.
2. `spec/wire.md` explicitly requires a new ADR to complete the one piece of textual runway (`0x0D`/`0x0E`) that exists toward any V3 hidden-service transport — meaning B and D are, by the specification's own rule, presently un-actionable regardless of engineering willingness.
3. Option C is demonstrated, mechanically, to break every current `.zero` access path (§6) — not a policy judgment, a direct consequence of tracing the current code.
4. This session's own work (replay + telemetry hardening) already closed the two security gaps that existed *independently* of the V3 question, meaning Option A's residual security profile is better today than it was at the start of this multi-phase engagement, without needing any V3 decision to get there.
5. No ADR, no architecture passage, and no spec section authorizes B, C, or D today — confirmed by direct search, not inferred from absence alone.

---

## 13. Implementation readiness

**Option A: READY FOR IMPLEMENTATION** (trivially — it requires no implementation; it is the current, already-realized state).

**Prerequisites**: none for the architecture itself. One small, independent, low-risk documentation fix is recommended regardless of this decision: correct `config.rs`'s `require_v3` doc comment to state explicitly that it does not cover hidden-service circuits (§4) — this closes a real user-facing "silent gap" concern and requires no protocol change.

**Files likely to change**: none, for Option A itself. `src/config.rs` (doc comment only) for the recommended-but-separate documentation fix.

**Protocol changes**: none.

**Persistence changes**: none.

**Consensus/discovery implications**: none.

**Tests required**: none new — this session's 153/153 test suite (replay + telemetry hardening) already covers everything currently in scope.

**Security review requirements**: none beyond what this document and the prior two reports already performed.

**For Option B (the roadmapped future direction, not adopted now)**: **REQUIRES ADR** — specifically ADRs 1–5 in §10, in the dependency order given in §14, before any code can be written.

**For Option C**: **REQUIRES PROTOCOL REDESIGN** — not merely an ADR, since the current protocol has no executable path to the required behavior at all (§6); would in practice require completing Option B or D first, then deciding separately whether to fold the result into `require_v3`'s scope.

**For Option D**: **REQUIRES ADR** — same six ADRs as B, since D's prerequisites are a superset of B's (D additionally needs the "separate protocol" scoping decision itself).

---

## 14. Dead-code / dual-stack consequences

Nothing is deleted by this decision (Option A is the status quo). Consequences **if** a future decision later adopts B or D:

| Current code | Under Option A (chosen) | Under a future B/D | Migration gate before any removal |
|---|---|---|---|
| `hs_circuit.rs`'s `0x30`/`hybrid_derive_keys` handshake | Remains fully required, permanently | Becomes compatibility-only, dual-stack, until a deprecation decision | Full parity/security test suite + a production observation period (this engagement's own established bar) — not merely "B works," but "B works at least as well as A, observed live" |
| Classical `RelayCell`/`RelayPayload` HS framing | Remains fully required | Same — compatibility-only during any transition | Same, plus the wire-format ADR itself must exist and be implemented first |
| `hs_v3::VanguardManager`/`IntroPointPow` | **Already dead** (Runtime-6 finding, unaffected by this decision) — zero callers outside their own tests | Same | None — already a standalone cleanup candidate, independent of this decision |
| `rendezvous::get_other_circuit` | **Already dead** (this session's finding, `60c8b41`) — zero callers, superseded by `check_splice_and_replay` | Same | None — already a standalone cleanup candidate |
| `HsVanguardManager`'s reputation-only filter | Remains exactly as-is | Would need a capability-aware variant added *alongside* it, not replacing it, until legacy vanguard selection is fully retired | The DHT-authorization ADR (§10, item 5) |

**No migration gates are triggered by this decision** — Option A requires none, since nothing changes. The table above is provided for roadmap completeness (§16 asks for dependency-ordered planning), not because any action is due now.

---

## 15. Implementation roadmap (for a future B/D decision — not adopted now, not started)

Dependency-ordered, single master phase preferred wherever the dependency graph allows it, per instruction:

```
Decision (a human/product decision to pursue B or D — not made by this document)
  → ADR 1: WireCell payload layout for INTRO/RENDEZVOUS (0x0D/0x0E)
  → ADR 2: RP-splice cross-circuit primitive design
  → ADR 3: HS CID/sequence scheme
  → ADR 4: Relay-authentication/trust-model for HS circuits
  → ADR 5: Vanguard candidate-sourcing (DHT-authorization)
      [ADRs 1-5 can be drafted in parallel once the Decision is made — they
       are independent of each other, only jointly a prerequisite for
       implementation]
  → Capability model (vanguard + relay descriptor capability filtering,
     gated on ADR 5)
  → Handshake (adopt V3SessionKeys for HS circuits, gated on ADR 4)
  → Circuit model (new CID scheme + WireCell framing, gated on ADRs 1 and 3)
  → Data plane (forward onion via WireCell, gated on the above)
  → Splice primitive (backward onion + cross-circuit model, gated on ADR 2 —
     almost certainly the longest single-item dependency)
  → Replay (extend to SlidingReplayWindow once a real sequence field exists
     in the new wire format — supersedes, doesn't duplicate, this session's
     content-hash mechanism)
  → Testnet (parity + security test suite, dual-stack interop tests)
  → Migration (production observation period, per this engagement's
     established bar — see §14)
  → Cleanup (retire classical HS code only after the migration gate closes)
```

No step in this roadmap is started, designed in detail, or implemented by this document.

---

## 16. Final decision

**Recommended option: A — hidden services remain on their current, frozen architecture**, per §11–§12.

**Final status: READY FOR IMPLEMENTATION** (Option A requires none; it is the current state). The independently-recommended documentation fix (§4, §13) is small, optional, and does not gate this status — it can be done at any time, by anyone, without an ADR, since it changes no behavior.

B and D are legitimate future directions with a concrete roadmap (§15), each requiring the ADRs in §10 before implementation could begin — their status is **REQUIRES ADR**, not "architectural decision required" in the sense of "we don't know" but in the literal sense of "a specific, named ADR does not yet exist and must be written by the project before this becomes actionable."

C is **REQUIRES PROTOCOL REDESIGN** and is not recommended even after that redesign exists, without a separate, explicit decision at that later time — closing the technical gap (via B or D) does not by itself answer whether `require_v3` *should* then apply to hidden services; that remains its own product question.
