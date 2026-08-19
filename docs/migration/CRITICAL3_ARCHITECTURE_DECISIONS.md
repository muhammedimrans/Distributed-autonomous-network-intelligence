# Critical 3 — Architecture Decisions

Resolving the four open architectural questions identified in
`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §14.

**Planning only. No source file was modified while producing this document. Nothing
committed, nothing pushed, no implementation change made.**

Baseline: working tree clean at commit `cbf809adee15782311c33d437cb3c348fd51c183`, plus
the untracked, uncommitted `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` from the prior
planning pass. Governing sources consulted: `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`
(the "Design Freeze" v3.0 architecture — per CLAUDE.md, explanatory/rationale, but the
only architecture-level document that exists and the one both prior plans and this task
point to), all 26 files in `document/decisions/` (ADRs 0001–0026), and `spec/handshake.md`
/ `spec/wire.md` (normative, per CLAUDE.md). Where these are silent, this document says
so explicitly rather than filling the gap with a decision — per this task's own
instruction.

---

## Question 1 — Universal V3

**Question:** Is V3 required for all circuits, L3 only, L3/L4, or gated by an explicit
`require_v3` flag/configuration?

### Governing ADR/spec section

- `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §0.2 "Freeze tiers": the
  **handshake structure** is listed under **Frozen** — "Breaking change requires v4."
  Only one handshake structure is described anywhere in the document.
- §7 "Handshake" (§7.1–§7.7): describes exactly one handshake — the hybrid
  X25519 + ML-KEM-768 design ("the `ntor` pattern extended to a hybrid KEM," §7.3,
  line 431) — with no alternative, legacy, or "classical" handshake described as a
  parallel, permanent, intentional option for any privacy level.
- §7.6 "Fail-closed" and architecture line 739 ("6. Never downgrade silently") state
  the invariant CLAUDE.md's own cryptographic-invariants list mirrors verbatim.
- §0.3 D-06: "Three profiles L1/L2/L3, all multi-hop... Every profile is onion-routed"
  — describes hop count and topology per profile, but says nothing about which
  handshake generation each profile must use.
- §1 front matter: **"Target horizon: 2026 → 2031, no breaking redesign. Implementation
  baseline: existing Rust codebase at `0.1.0-alpha.1`"** — the document explicitly
  frames itself as a target design frozen against an *existing* codebase baseline, not
  as a from-scratch build; it does not, anywhere, describe how that existing codebase's
  pre-V3 handshake code is expected to be retired, gated, or coexist during the
  2026→2031 horizon.
- `spec/handshake.md` describes the V3 wire format and cryptographic construction only;
  it contains no statement about which privacy levels must, may, or must not use it.

### Exact source-code evidence

- `src/daemon.rs:1970`: `let use_tls = (zero_cfg.use_real_tls || level_u8 >= 3) && idx == 0;`
  — the only place a privacy level currently influences handshake-generation selection
  at all, and even this only ever *disables* V3 (routes to `build_one_circuit_tls`,
  which never attempts V3), never requires or guarantees it.
- `src/daemon.rs:3675`: `let use_v3 = !hop.ml_kem_768.is_empty();` — inside
  `build_one_circuit`, V3 use is opportunistic and per-hop, independent of privacy
  level; L1, L2, L3, and L4 all reach this identical check.
- `src/daemon.rs:4016-4108`: `build_one_circuit_v3` — the one function that would
  actually enforce "V3 or fail," unconditionally, for any level — has zero callers
  (re-confirmed at the time of writing this document).
- No `PrivacyLevel` method, `PathProfile` variant, or `daemon.rs` decision point
  anywhere in the current source contains the string `require_v3` or any equivalent
  concept.

### Current runtime behavior

Identical across all four levels except for the one `idx==0 && level_u8>=3` TLS-forced
branch (§4/§5 of the prior plan): every circuit build is opportunistic-per-hop, V3 is
attempted wherever a hop happens to advertise `ml_kem_768`, and falls through to legacy
handshake tiers otherwise. No level, including L3 or L4, ever guarantees a fully-V3
circuit today.

### Unresolved ambiguity

The architecture's Frozen-tier handshake structure and its complete silence on any
legacy/classical alternative are consistent with an intended end-state where V3 is
universal — but **no document states this as an explicit requirement, states a
migration timeline for getting there, or states that any privacy level may permanently
retain a non-V3 handshake tier.** The "no breaking redesign, 2026→2031" framing
positively suggests a *gradual* transition is expected, but no document specifies its
shape (a percentage-of-network threshold? a calendar date? a capability-negotiation
flag?). This is a genuine architectural silence, not an oversight this plan can safely
fill in on the architecture's behalf — the direction (V3 universal, eventually) is
clear; the mechanism and timing are not written anywhere.

### Recommended decision

Given the direction is clear but the mechanism is not, the narrowest recommendation
consistent with not inventing policy is: **introduce an explicit `require_v3: bool`
signal** (as the prior plan's §9 already proposed mechanically) **and set its default
value the same way `use_real_tls` is currently handled — as an explicit, operator/user
opt-in, not implied by privacy level.** This is the option that adds the
frozen-architecture-compliant capability (a circuit that is guaranteed V3 or fails
closed) without asserting a level-to-requirement mapping that no document actually
states. It does not resolve *whether* L3/L4 should eventually default to
`require_v3=true` — that remains an open product decision requiring the
network-readiness prerequisite in Question 3 to be closed first, and requiring an ADR
of its own before any level's default changes.

**This recommendation should not be read as "L3/L4 require V3" or "V3 is universal"** —
neither is stated by governing documents, and this plan does not assert either as
current policy. It is a recommendation for the *mechanism* to build, deliberately
decoupled from the *default* it should ship with.

### Migration impact

- Adding an inert, default-off `require_v3` flag has zero behavioral impact on any
  existing circuit — this is the "RUNTIME INTEGRATION" step already scoped in the prior
  plan §9/§15 step 8, unchanged by this decision.
- Deferred: any decision to make `require_v3` the default for any level is explicitly
  out of scope here and gated on Question 3's prerequisite being satisfied.

---

## Question 2 — Relay Eligibility

**Question:** What is the authoritative source of V3/PQ relay capability — consensus
descriptor, DHT NodeAd, local relay configuration, or another source?

### Governing ADR/spec section

- §2 "Trust architecture — federated Directory Authorities" and §4 "Path selection —
  the security core": the *only* relay-discovery and path-selection mechanism the
  architecture describes anywhere. §4's diversity, weighting, and guard-selection
  subsections (§4.1–§4.4) discuss consensus-sourced candidates exclusively.
- §3.2 "Relay descriptor (frozen schema)": defines `onion_keys.ml_kem_768` as a
  standard field of the frozen relay descriptor — "Self-published, signed by the
  relay, measured and included by DirAuths."
- §3.2 also defines a `capabilities: ["CAP_GUARD","CAP_MIX","CAP_EXIT","CAP_HSDIR",
  "CAP_IPV6","CAP_PQ_V3","CAP_LOOP","CAP_BRIDGE"]` bitmap — i.e. the architecture's
  own designed signal for "this relay supports V3" is (at least in part) a
  `CAP_PQ_V3` capability string, distinct from bare key-material presence.
- §3.3 "Admission pipeline": `generate ML-DSA-65 + Ed25519 + X25519 + ML-KEM-768 keys`
  → `publish descriptor to DirAuths + DHT` — the architecture describes descriptor
  publication going to **both** DirAuths and the DHT from the same key material, as one
  combined step.
- §14 ".zero namespace and DHT" — the architecture's **only** description of the DHT's
  purpose: `*.zero` hidden-service name→pubkey→descriptor resolution (§14.2's DNS
  resolution diagram). **Nothing in §14, or anywhere else in the document, describes a
  DHT-based general relay/node discovery mechanism** (i.e. a client looking up
  "available guards" or "available exits" via DHT, independent of consensus).
  `grep -n "guards\.zero\|mixes\.zero\|exits\.zero\|relays\.zero\|bridges\.zero\|
  infrastructure domain\|NodeAd\|node discovery" document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`
  returns zero matches.
- All 26 ADRs in `document/decisions/` were grepped for the same terms
  (`NodeAd|guards\.zero|node discovery|infrastructure domain`) — **zero matches in any
  ADR.** ADR 0013 (phase-5 path selection, the ADR that most directly governs this
  question) does not mention DHT-based node discovery either.
- ADR 0008 (in-network consensus fetch) describes a *transport* alternative for
  fetching the same DirAuth-authored consensus document (via `CONSENSUS_REQ`/`RESP`
  cells relayed peer-to-peer) — still consensus-sourced, not a separate discovery
  mechanism, and not related to `NodeAd`.

### Exact source-code evidence

- `src/node_ads.rs:36-40`: `DOMAIN_GUARDS = "guards.zero"`, `DOMAIN_MIXES`,
  `DOMAIN_EXITS`, `DOMAIN_RELAYS`, `DOMAIN_BRIDGES` — a DHT-based node-discovery
  mechanism, implemented, with no corresponding description in any governing document
  found by this search.
- `src/node_ads.rs:44-55`: `NodeAd` — a much smaller schema than the architecture's
  §3.2 frozen relay descriptor (no `bandwidth`, `stake`, `capabilities`, `exit_policy`,
  `endpoints`, `family`, or `contact`; only `signing_pk`, `x25519_pk`, `address`,
  `role`, `timestamp`, `ttl`, `signature`, `pq_routing_supported`). It is not the same
  object §3.2/§3.3 describe being published to "DirAuths + DHT" — it is a distinct,
  narrower, implementation-only schema.
- `src/directory.rs:534,554`: `RemoteNode.ml_kem_768` is populated correctly from a
  consensus-fetched `RelayListing.onion_keys.ml_kem_768`, confirmed by the existing
  regression test `ml_kem_768_and_fingerprint_round_trip_consensus_to_hop_info`
  (`directory.rs:1299`).
- `src/descriptor.rs:106,124`: `capabilities: Vec<String>` exists in the schema exactly
  as the architecture describes, and `"CAP_PQ_V3"` appears as a literal string — but
  only inside `descriptor.rs`'s own test fixture (`descriptor.rs:374`,
  `sample_unsigned()`). `grep -rn "CAP_PQ_V3" src/*.rs` outside `descriptor.rs` returns
  nothing — **no production code anywhere reads or checks the `capabilities` bitmap for
  V3/PQ support.** The runtime's actual V3-eligibility check
  (`daemon.rs:3675`, `!hop.ml_kem_768.is_empty()`) bypasses the architecture's own
  designed capability-bitmap signal entirely and uses raw key-material presence
  instead.
- `src/node_ads.rs:288-308`, `to_remote_node()`: comment at line 303-304, "DHT-sourced
  NodeAd, no verified consensus descriptor to check against" — self-documenting that
  DHT-sourced candidates are, in the current implementation's own understanding,
  categorically less verified than consensus-sourced ones.

### Current runtime behavior

`daemon.rs:3675`'s `hop.ml_kem_768.is_empty()` check is the sole runtime signal for V3
eligibility, applied uniformly regardless of whether the `HopInfo` originated from a
consensus fetch (works correctly, tested) or a DHT `NodeAd` (always empty, §Q3's own
publication gap notwithstanding — even if `NodeAd` gained the field, it is a
self-certified, DirAuth-unverified record by the current code's own description).

### Unresolved ambiguity

Two independent, compounding ambiguities:

1. **Whether DHT-based node discovery (`node_ads.rs`) is part of the v3.0 design at
   all.** The architecture describes the DHT for exactly one purpose (hidden-service
   name resolution) and never mentions relay/guard/exit discovery via DHT. No ADR
   authorizes it either. This plan cannot determine whether `node_ads.rs`'s
   infrastructure-domain mechanism is (a) a legitimate but undocumented v3.0 feature
   that simply lacks its own ADR, (b) v2.x-era code that predates the freeze and was
   never explicitly retired, or (c) something the freeze silently intended to keep as
   an implementation detail below ADR-level. The three readings have materially
   different implications for whether extending `NodeAd` with `ml_kem_768` (Critical
   3's original proposal) is even the right layer to fix.
2. **Whether `ml_kem_768` (raw key material) or `CAP_PQ_V3` (capability bitmap) is the
   intended authoritative signal**, even for the consensus-descriptor path where both
   exist in schema. The architecture presents `capabilities` as the discovery/filtering
   signal and `onion_keys` as the actual cryptographic material — a client could
   plausibly be expected to filter on `CAP_PQ_V3` first and only then read
   `onion_keys.ml_kem_768` for the handshake itself, rather than using key-material
   presence as an implicit boolean capability flag (today's actual behavior). No
   document states this two-step design is required, but no document endorses
   collapsing it into one field check either.

### Recommended decision

**The consensus descriptor (DirAuth-published, measured, included) is the authoritative
source for V3/PQ relay capability — this is not ambiguous and requires no invented
policy; it is the only mechanism the architecture describes for path-selection-grade
relay discovery at all.** `RemoteNode.ml_kem_768`, sourced from a consensus fetch, is
already correct and tested (§Q2 evidence above) and needs no schema change.

**DHT `NodeAd` should not be treated as an authoritative source for a V3-required
circuit** until Question 2's ambiguity #1 above is resolved by an explicit ADR — not
because DHT discovery is necessarily wrong, but because no governing document currently
authorizes using it for relay/path discovery at all, V3 or otherwise. Extending
`NodeAd` with `ml_kem_768` for the specific purpose of enabling V3-required circuits
would be building on a foundation this plan cannot confirm is architecturally
sanctioned. This materially changes the prior plan's proposed schema-change scope
(§11 of `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`): the `NodeAd` schema addition should
be **deferred**, not merely sequenced after `GuardSetMember`, pending the ADR in
ambiguity #1.

**Local relay configuration** (an operator manually declaring "my relay supports V3")
is not described anywhere as a trust source for *other* nodes' path-selection
decisions — only for the declaring node's own descriptor content, which then flows
through the same consensus pipeline. This plan finds no basis for treating local config
as an independent authoritative source for eligibility decisions made by other clients.

**The `capabilities`/`CAP_PQ_V3` vs. raw-key-presence question (ambiguity #2)** is left
unresolved — this plan recommends **not** changing today's `ml_kem_768.is_empty()`
check as part of Critical 3, since it already works correctly for the consensus path
and changing the eligibility signal is a separate, non-blocking refinement that the
governing documents do not clearly mandate either way.

### Migration impact

- No consensus-path schema change needed (§Q2 evidence: already correct).
- `GuardSetMember`/`VanguardRecord` schema additions (prior plan §11) are **unaffected**
  by this decision — they carry a value already sourced from consensus through to
  persisted state; this is a pure "don't drop it" fix regardless of how the DHT
  question resolves.
- `NodeAd` schema addition is **deferred, not merely re-sequenced** — this narrows
  Critical 3's implementable scope relative to the prior plan until a separate ADR
  either authorizes DHT-based relay discovery for V3 purposes or formally retires
  `node_ads.rs`'s infrastructure-domain mechanism.

---

## Question 3 — Relay Publication

**Question:** Does the repository currently have production code that publishes a live
relay descriptor containing `ml_kem_768`, `ed25519_pk`, and `x25519_pk`? If not,
document the exact missing publisher path.

### Governing ADR/spec section

- §3.3 "Admission pipeline" (architecture, quoted in full above): `zero node install`
  → generate all four key types including ML-KEM-768 → lock stake → **publish
  descriptor to DirAuths + DHT** → DirAuth checks → probation → consensus inclusion.
  This is the specific, named CLI command (`zero node install`) the architecture
  describes as performing this pipeline.

### Exact source-code evidence

This plan traced both the **consensus/DirAuth publication path** and the **DHT
publication path** independently; both have gaps, at different points.

**Consensus/DirAuth path — no production publisher exists at all:**
- `grep -rn "RelayDescriptorContent" src/*.rs` and `grep -rn "OnionKeys\s*{" src/*.rs`:
  every construction site is inside `descriptor.rs`'s own `#[cfg(test)]` module
  (`descriptor.rs:359` `sample_unsigned()`, `descriptor.rs:567` inside
  `vector_file_jcs_and_dual_verify()`). No file outside `descriptor.rs` constructs one.
- `grep -rn "submit.*descriptor\|descriptor.*submit\|dirauth.*submit" src/*.rs`: zero
  matches anywhere in the repository.
- Conclusion: the descriptor **schema**, its **signing/canonicalization** (JCS, ADR
  0003), and the **client-side parsing** of one fetched from a consensus document are
  all real, implemented, and tested. **The step that would create and submit one — a
  running relay's own self-publication — does not exist anywhere in `src/`.**

**DHT path — the publisher call site exists and runs periodically, but omits the field
because its inputs never contain it:**
- `src/node_loop.rs:675` and `src/node_loop.rs:722`: `crate::node_ads::announce_self(&ann_dht, ann_spk, ann_xpk, ann_addr.clone(), ann_role.clone(), &sk, admission_token.as_deref())`
  — a **real, running, periodic** call (initial announce at startup, `node_loop.rs:675`;
  re-announced every `NODE_AD_RENEWAL_SECS` = 900s inside the loop at
  `node_loop.rs:722`, per `node_ads.rs:32`), using the node's **real, persistent**
  identity keys (`ann_spk`/`ann_xpk`, decoded from the node's own `signing_pk`/x25519
  public key loaded at startup — not throwaway/ephemeral keys).
- `src/node_ads.rs:322-330` (`announce_self`'s own signature): accepts `signing_pk`,
  `x25519_pk`, `address`, `role`, `sk`, `admission_token` — **no `ml_kem_768`
  parameter exists to pass, because `NodeAd` (§Q2 evidence) has no such field.**
- Root cause, traced one layer further back: `src/node_install.rs:40-55`,
  `struct NodeIdentity` — the node's own persisted identity record (`~/.zero/node.toml`
  via `write_node_config`) has fields for `signing_pk/sk` (Ed25519), `ml_dsa65_pk/sk`
  (ML-DSA-65), and `x25519_pk/sk` — **no `ml_kem_768` field exists in this struct at
  all.** `src/node_install.rs:102-122`, `generate_identity()`: generates exactly those
  three key pairs (`SigningKey::generate`, `ml_dsa65_generate_keypair()`,
  `StaticSecret::random_from_rng`) and **never generates an ML-KEM-768 keypair.**
  `install_node()` (`node_install.rs:440-496`, the actual implementation of the
  architecture's named `zero node install` command) calls `generate_identity()`,
  writes config, sets up systemd units/timers, and **at no point calls anything that
  publishes a descriptor to a DirAuth or the DHT** — publication only happens later,
  separately, at node *runtime* (the `announce_self` calls above), not at install time
  as §3.3 describes.

**`ed25519_pk`/`x25519_pk` — these two, unlike `ml_kem_768`, are correctly generated
and correctly published** via the same `NodeIdentity`/`announce_self` path (confirmed:
`ann_spk`/`ann_xpk` above are real, not empty). The gap in this repository's production
code is **specific to `ml_kem_768`**, not the whole triad the question asks about.

### Current runtime behavior

A running node today publishes a real Ed25519 signing key and a real X25519 key to the
DHT every 15 minutes via `announce_self`. It never generates, stores, or publishes an
ML-KEM-768 keypair anywhere — not to the DHT (no field to carry it), and not to a
DirAuth/consensus (no publication code exists for that channel at all, for any field).

### Unresolved ambiguity

Whether the DirAuth-submission gap (no code exists to submit *any* self-published
descriptor to a DirAuth) is intentionally out of this repository's scope — e.g.
handled by separate operator/dirauth-side tooling not present here — or is itself an
unimplemented piece of the architecture's admission pipeline, **cannot be determined
from the source tree.** No document states DirAuth-submission tooling lives elsewhere;
none of the 26 ADRs describe a separate submission tool or process either.

### Recommended decision

This question is empirical, not a policy choice, and the evidence above answers it
directly: **no, the repository does not currently have production code publishing a
live relay descriptor containing `ml_kem_768`, on either the consensus or the DHT
channel** — with `ed25519_pk`/`x25519_pk` correctly published via the DHT channel only.
The exact missing publisher path is:

1. Add an `ml_kem_768` (encapsulation-key/decapsulation-key pair, or at minimum the
   public encapsulation key persisted alongside a securely-stored secret) to
   `node_install::NodeIdentity` (`node_install.rs:40-55`).
2. Generate it inside `generate_identity()` (`node_install.rs:102+`), alongside the
   existing three key-generation calls.
3. Thread it through `node_ads::announce_self()`'s signature and into the `NodeAd`
   struct it constructs — contingent on Question 2's DHT-authorization ambiguity being
   resolved first, since without that resolution this step builds on an unauthorized
   discovery channel.
4. Separately — and not currently scoped by this plan, since it requires its own
   investigation into whether DirAuth-submission tooling exists outside this
   repository — implement or locate the consensus/DirAuth-submission publisher that
   §3.3 describes, so that `RelayDescriptorContent.onion_keys.ml_kem_768` is ever
   populated by a real relay for the consensus channel specifically.

### Migration impact

This is the most consequential finding across all four questions for scheduling
purposes: **implementing Critical 3's client-side propagation fixes (`GuardSetMember`,
and contingently `NodeAd`) produces zero real-world V3-eligible candidates until this
publisher gap is closed**, independent of how well those fixes are built. This directly
confirms and sharpens the "open question" already flagged in
`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §6 and §15 step 2 — it is now a confirmed gap
with an exact code location, not an open question. **Item 4 above (DirAuth-submission
tooling) must be verified — found elsewhere, or built — before enabling any
`require_v3` default for real users; items 1-3 are necessary but not sufficient on
their own.**

---

## Question 4 — Privacy Profiles

**Question:** From ADR-0014 and the architecture, are L1/L2/L3 the only supported V3
profiles, is `L4FullMix` formally retired, and should code supporting L4 be removed?

### Governing ADR/spec section

- `document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md`, line 8:
  **"Zero Protocol v3.0 architecture strictly mandates three canonical privacy profiles
  (L1, L2, L3)."**
- Same document, line 14 (a direct quote block): *"Earlier legacy drafts (v2.x)
  contained an insecure 1-hop mode and an ad-hoc 4-tier model (L1-Direct 1-hop, L2
  3-hop, L3 3-hop mix, L4 4-hop mix). Architecture v3 explicitly rejects 1-hop paths
  because a single relay seeing both client IP and destination is indefensible in a
  community network."*
- Same document, line 96 (explicit migration item under "Dead Code & Migration"):
  **"Remove legacy `L4FullMix` and 1-hop `L1Direct` definitions."**
- Same document, lines 26-28 (canonical profile table): only three rows — L1, L2, L3 —
  each mapped to exactly one canonical type name (`L1Fast`, `L2Standard`,
  `L3Maximum`), not to the current code's `L1Direct`/`L2MultiHop`/`L3SelectiveMix`/
  `L4FullMix` names.
- `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §0.3 D-06: **"Three profiles
  L1/L2/L3, all multi-hop, fixed at 2/3/4 hops... the 1-hop mode is removed."**
- Architecture §12.2 (profile table, lines 863-897): three rows only — L1, L2, L3 — with
  canonical names `l1-2hop`, `l2-3hop`, `l3-4hop`. No L4 row, column, or mention
  anywhere in §12.
- Architecture, Open Questions appendix, item B-3, marked **RESOLVED**: *"Is L1 shipped
  as a product — the 1-hop mode is removed entirely; L1 is now 2-hop onion routing
  (§12.2)."*

These are unambiguous and consistent across both the ADR and the architecture document:
**there is no disagreement between them, and no hedging language, on this question.**

### Exact source-code evidence

- `src/privacy.rs:28-38`: `enum PrivacyLevel { L1Direct = 1, L2MultiHop = 2,
  L3SelectiveMix = 3, L4FullMix = 4 }` — the current code retains all four of the
  legacy v2.x names ADR 0014 line 96 says to remove, including `L4FullMix` verbatim.
- `src/privacy.rs:71-77`, `to_path_profile()`: `L3SelectiveMix | L4FullMix =>
  PathProfile::L3HighPrivacy` — L3 and L4 already collapse to the identical
  `PathProfile` variant; nothing downstream of this call can distinguish them.
- `src/path_selection.rs:33-40`, `PathProfile`: only **three** variants exist —
  `L1LowLatency`, `L2Standard`, `L3HighPrivacy` — matching ADR 0014's canonical
  three-profile model exactly. `PathProfile::from_level()` (`path_selection.rs:51-58`)
  independently confirms this: `3 | 4 => Some(Self::L3HighPrivacy)`.
- `src/privacy.rs:99-105`, `hop_roles()`: `L4FullMix => &[HopRole::Mix, HopRole::Mix,
  HopRole::Mix, HopRole::Exit]` — a structurally distinct role list from L3's, but with
  no caller anywhere in `PathSelector::select_path` (confirmed: the guard-hop
  assignment there always comes from `guard_set`, never from `PrivacyLevel::hop_roles()`)
  — **dead with respect to actual circuit construction**, independent of ADR 0014's
  retirement instruction.
- `src/privacy.rs:250-255`, `cover_ratio()`: `L4FullMix => 3, _ => 0` — the one
  parameter where L4 still has a live, reachable effect distinct from L3 (dummy/cover
  traffic ratio; `max_mix_delay`/`lambda_ms` also differ numerically but represent the
  same *kind* of mixing L3 already has, just more aggressive).
- `src/privacy.rs:47-52`, `from_str()`: still parses `"4"`, `"l4"`, `"full"` as valid
  CLI input, mapping to `L4FullMix`.

### Current runtime behavior

`PathProfile` (the type everything downstream of `to_path_profile()`/`select_path`
actually operates on) already has only three variants — matching ADR 0014's target
state exactly, for path selection, diversity enforcement, guard selection, and hop
count. `PrivacyLevel` (the type CLI parsing and local traffic-shaping parameters
operate on) still has four, and the fourth (`L4FullMix`) retains exactly one live
behavioral effect not shared with L3 (`cover_ratio` — dummy traffic) plus quantitative
differences in mixing aggressiveness (delay/lambda) that are differences of degree, not
of kind, from L3's own mixing.

### Unresolved ambiguity

None, on the core question. ADR 0014 and the architecture agree, explicitly and without
qualification, that the v3.0-canonical model is three profiles and that `L4FullMix` (and
`L1Direct`'s 1-hop legacy meaning) is retired legacy nomenclature scheduled for removal.
The only genuine remaining ambiguity is narrow and purely mechanical: **whether L4's one
surviving distinct behavior (`cover_ratio` = dummy/cover traffic) should be (a) dropped
entirely along with the rest of `L4FullMix`, (b) folded into L3 as an additional,
always-on parameter (making L3 itself carry both loop cells and dummy traffic), or (c)
preserved as a versioned parameter *within* L3 (per the architecture's own §0.2
"Versioned" tier — "cover parameters" is explicitly listed there as a Versioned-tier
item, meaning changing cover-traffic behavior inside L3 does not itself require a v4
bump). ADR 0014 does not specify which of these three the removal should produce — it
only says the `L4FullMix` *definition* should be removed, not what should become of the
one parameter value it uniquely carried.

### Recommended decision

**L1/L2/L3 are the only V3-supported privacy profiles, and `L4FullMix` is formally
retired — this is not this plan's policy recommendation, it is what ADR 0014 and the
architecture document already, explicitly, unambiguously state.** No invented policy is
needed here; the governing documents already resolved this question, and the current
source code has simply not yet been brought into compliance with a decision the project
already made.

**Code supporting `L4FullMix` should be removed** — again, directly per ADR 0014's own
explicit migration item ("Remove legacy `L4FullMix` and 1-hop `L1Direct` definitions"),
not a new recommendation. Given `PathProfile` (the type actually driving path selection,
guard selection, and diversity) already has no fourth variant, **this removal is
narrower and lower-risk than it might first appear** — it is confined to `privacy.rs`'s
`PrivacyLevel` enum, its CLI-parsing (`from_str`/`from_u8`), and its policy-accessor
methods (`hop_roles`, `cover_ratio`, `max_mix_delay`, `lambda_ms`, `circuit_count`), not
to any part of the circuit-building or path-selection pipeline traced in the prior
plan's §1.

The one item this plan does not resolve on the ADR's behalf (per the "unresolved
ambiguity" above) is **what happens to L4's `cover_ratio` = 3 behavior** — that is a
genuine design choice (drop it, fold it into L3 unconditionally, or make it an L3
sub-parameter) with no stated answer, and should be made explicitly, in the same change
that removes `L4FullMix`, rather than silently dropped as a side effect of deleting the
enum variant.

**This decision directly resolves `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §14 item 1**,
and by extension simplifies that plan's own §12 test-matrix item 2 ("L4 selects only
V3-capable paths") and §15 step-1 dependency: those items should be read as targeting
whatever `L1_FAST`/`L2_STANDARD`/`L3_MAXIMUM` become once `L4FullMix` is removed, not as
implying L4 needs its own independent V3-selection test written before removal.

### Migration impact

- **Sequencing relative to Critical 3's other work**: the `L4FullMix` removal is
  independent of, and should land **before**, any `require_v3`/schema work — wiring
  V3-required selection logic against a privacy-level enum that the project's own ADR
  already says should not exist creates avoidable rework (any L4-specific test or
  branch written now would need to be deleted once the ADR-mandated removal happens
  anyway).
- **Blast radius**: confined to `src/privacy.rs` (enum, CLI parsing, policy accessors)
  and any direct caller of `PrivacyLevel::L4FullMix`/`from_str("4"|"l4"|"full")`/
  `from_u8(4)` — a `grep -rn "L4FullMix\|L4_FULL\|\"l4\"\|\"full\"" src/` sweep should
  be run at implementation time to enumerate exact call sites; not performed as part of
  this planning document per the "do not modify code" instruction, but flagged as the
  concrete next step.
- **User-facing**: any operator or config currently passing `level=4`/`"l4"`/`"full"`
  would need either an explicit deprecation period (accept the input, log a warning,
  treat it as L3) or a hard removal (reject the input) — ADR 0014 does not specify
  which, and this plan does not invent that choice either; it is a small, separate
  product decision that should accompany the removal PR.

---

## DECISION STATUS

- **Decision 1 (Universal V3):** **Partially resolved.** Direction (V3 intended
  universal, eventually) is clear from the Frozen-tier handshake structure and the
  absence of any described legacy tier; the mechanism and timing are not specified by
  any governing document. Recommendation: build `require_v3` as an explicit,
  default-off opt-in signal; do not default any privacy level to `require_v3=true`
  without a separate ADR, and not before Decision 3's prerequisite is satisfied.

- **Decision 2 (Relay Eligibility):** **Resolved for the consensus channel; deferred
  for the DHT channel.** The consensus descriptor is the sole authoritative source the
  architecture describes for relay/path-selection discovery — confirmed, already
  correctly implemented and tested for `ml_kem_768`. DHT-based `NodeAd` discovery has
  no authorization in any governing document found; extending `NodeAd` with
  `ml_kem_768` is deferred pending a dedicated ADR that either authorizes DHT-based
  relay discovery for V3 purposes or formally retires `node_ads.rs`'s infrastructure-
  domain mechanism.

- **Decision 3 (Relay Publication):** **Resolved — confirmed gap, not a policy
  question.** No production code publishes `ml_kem_768` on either the DirAuth/consensus
  channel (no publisher exists at all for any field) or the DHT channel
  (`announce_self` runs correctly for `ed25519_pk`/`x25519_pk` but has no `ml_kem_768`
  to pass, traced to a missing field in `NodeIdentity` and a missing keypair-generation
  call in `generate_identity()`). This is the hard blocker for Critical 3 producing any
  real-world effect and must close before enabling any `require_v3` default.

- **Decision 4 (Privacy Profiles):** **Resolved — no ambiguity on the core question.**
  ADR 0014 and the architecture explicitly and consistently mandate L1/L2/L3 as the
  only v3.0 profiles and explicitly direct removal of `L4FullMix`. `PathProfile` (the
  type that actually drives path selection) already complies; `PrivacyLevel` does not.
  Only the disposition of L4's one surviving unique parameter (`cover_ratio`) is left
  as a genuinely open, narrow design choice to be made explicitly alongside the
  removal.

---

## Implementation prerequisite list for Critical 3

In dependency order. None of these has been implemented as part of producing this
document.

1. **Remove `L4FullMix`/legacy `L1Direct` from `PrivacyLevel`** per Decision 4, deciding
   explicitly what happens to `cover_ratio`'s L4-only value as part of the same change.
   Lowest risk, no dependency on anything else in this list, and removes a source of
   confusion (the requesting task's own "L3, and L4" framing) for every step after it.
2. **Verify or build the DirAuth/consensus-side descriptor publisher** (Decision 3, item
   4) — determine whether this exists in separate, out-of-repo tooling; if not, it must
   be built before any consensus-sourced `ml_kem_768` can ever be real in production.
3. **Add `ml_kem_768` to `node_install::NodeIdentity`, generate it in
   `generate_identity()`** (Decision 3, items 1-2) — closes the identity-layer gap
   regardless of how items 2/4 (below) resolve, since both the consensus and DHT
   publication paths need the key to exist on the node before either can carry it.
4. **Draft the ADR resolving Decision 2's DHT-authorization ambiguity** — either
   formally brings `node_ads.rs`'s infrastructure-domain discovery into the governed
   architecture (at which point extending `NodeAd` with `ml_kem_768` and threading it
   through `announce_self` becomes appropriate) or formally deprecates it. Blocks any
   `NodeAd` schema work either way.
5. **Add `ml_kem_768` to `GuardSetMember` (and, if scoped in, `VanguardRecord`)**, fix
   `path_selection.rs::guard_member_to_remote_node` — unblocked independently of items
   2 and 4 above, since it only concerns carrying an already-consensus-sourced value
   through persisted state (per Decision 2's confirmation that the consensus channel
   itself needs no schema change).
6. **Observe items 2/3/5 in production for at least one guard-rotation/DHT-refresh
   cycle** before proceeding, per the prior plan's §13 sequencing note — otherwise
   `require_v3` fails closed for nearly everyone on day one.
7. **Wire `require_v3` into the three circuit-builder call sites** (prior plan §9),
   defaulted off, per Decision 1.
8. **Write the full test matrix** (prior plan §12), incrementally as each prerequisite
   above becomes testable.
9. **A separate, later, explicit decision** — not part of this prerequisite list, and
   requiring its own ADR — on whether/when any privacy level's `require_v3` default
   should change from off to on for real users.

No source file was changed in the course of producing this document.
