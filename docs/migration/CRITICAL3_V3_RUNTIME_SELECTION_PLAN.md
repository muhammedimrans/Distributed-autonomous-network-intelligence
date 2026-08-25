# Critical 3 — V3 Runtime Selection / L3-L4 Cutover: Planning Document

**Planning only. No source file was modified while producing this document. Nothing
committed, nothing pushed, Critical 3 not implemented.**

Baseline: working tree clean at commit `cbf809adee15782311c33d437cb3c348fd51c183`
("fix(security): remediate privacy log leakage"), itself on top of
`3d554e5aa1dfc6e610e0ed674ce59145f464a5ee` ("fix(security): restore build and block
handshake downgrade"). This document supersedes and substantially deepens the "Critical
3 — V3 Runtime Selection" section of `docs/migration/SECURITY_RUNTIME_REMEDIATION_PLAN.md`
(§Critical 3, lines 387–632) — that section's five-gate analysis is re-verified below
against the current source tree (line numbers shifted slightly from the Critical 1/2
logging edits; the underlying findings are unchanged) and extended with three findings
that section did not surface: a second persisted-schema victim (`VanguardRecord`), an
open question about whether any relay in this codebase's own runtime actually
*publishes* `ml_kem_768`, and the ADR-level ambiguity about whether "L4" is even a
concept the current architecture recognizes.

---

## 1. Current runtime-selection graph

```
CLI/config
    │  PrivacyLevel::from_str / from_u8   (src/privacy.rs:47-68)
    ▼
PrivacyLevel  (L1Direct | L2MultiHop | L3SelectiveMix | L4FullMix — src/privacy.rs:29-38)
    │  .to_path_profile()                 (src/privacy.rs:71-77)
    │      L1Direct                → PathProfile::L1LowLatency
    │      L2MultiHop              → PathProfile::L2Standard
    │      L3SelectiveMix          → PathProfile::L3HighPrivacy   ┐
    │      L4FullMix               → PathProfile::L3HighPrivacy   ┘ SAME variant — see §5, §14
    ▼
PathProfile  (src/path_selection.rs:33-40, required_hops(): 2/3/4)
    │
    │  daemon.rs:1946  let n_circuits = level.circuit_count();     — L1/L2: 1, L3/L4: 3
    │  daemon.rs:1960  crate::directory::select_path(&node_list, level_u8, true, Some(&rep))
    ▼
directory::select_path(nodes, level: u8, _use_local, rep)          (src/directory.rs:607-642)
    │  let profile = PathProfile::from_level(level)?;              (level 3|4 → L3HighPrivacy, §5)
    │  let guard_set = if level >= 2 { guard::load_set().or_else(construct fresh) } else { None };
    ▼
guard::load_set()  →  persisted GuardSet (~/.zero/guard_set.json)  — the steady-state
    │                  path for any L2+ user after their first successful circuit
    │  (fresh-bootstrap fallback: GuardManager::get_or_create_guard_set from nodes.guards)
    ▼
PathSelector::select_path(profile, guards, relays, mixes, exits,
                           guard_set, rep_store, client_asn, now_ts)  (src/path_selection.rs:378-...)
    │  5-point diversity + stake/bandwidth weighting (ADR 0013 §4) — NO capability
    │  filter of any kind exists in this function's signature or body: it is entirely
    │  agnostic to whether a candidate has ml_kem_768, ed25519_pk, or anything else
    │  handshake-related. Guard hop specifically comes from guard_set when present:
    │      GuardSetMember::to_hop()              (src/guard.rs:134-148)  — LOSSY, §7
    │  Non-guard hops come from nodes.{relays,mixes,exits}, sourced from either:
    │      (a) directory.rs's consensus-fetch path → RemoteNode (carries real
    │          ml_kem_768 when the relay published one — §6, with an open question)
    │      (b) DHT-mode discovery → node_ads::NodeAd::to_remote_node()  — LOSSY, §8
    ▼
Vec<HopInfo>  (src/directory.rs:591-603 — carries ml_kem_768: String, possibly empty)
    ▼
daemon.rs:1970  let use_tls = (zero_cfg.use_real_tls || level_u8 >= 3) && idx == 0;
    │
    ├─ true  (idx==0 AND (real-TLS configured OR level>=3))
    │        → build_one_circuit_tls(...)          (src/daemon.rs:4113)
    │          zero references to handshake_runtime/client_handshake_v3/ml_kem_768/
    │          WirePacketType anywhere in the function; unconditionally constructs
    │          CircuitCore { v3_sessions: None, v3_ready: false }
    │
    └─ false → build_one_circuit(...)                (src/daemon.rs:3628)
               per-hop: let use_v3 = !hop.ml_kem_768.is_empty();  (src/daemon.rs:3675)
                   true  → handshake_runtime::client_handshake_v3(...) — fails closed
                           on error (daemon.rs:3726-3730, "FAIL CLOSED: V3 handshake
                           failure MUST NOT automatically fall back to V2"), but a
                           circuit can still end up with SOME V3 hops and SOME legacy
                           hops, since this check runs independently per hop
                   false → falls through to the 0x31/0x30/0x01 legacy handshake ladder
                           (Critical 1's territory — daemon.rs:3737 onward)

build_one_circuit_v3(...)   (src/daemon.rs:4016-4108)  — fully implemented, always
    attempts client_handshake_v3 for EVERY hop unconditionally (no ml_kem_768 pre-check
    at all — see §9), returns Err with no fallback on the first hop failure, sets
    v3_ready: true unconditionally on success.
    ZERO CALLERS — confirmed by `grep -rn "build_one_circuit_v3" src/ tests/ tools/
    fuzz/ examples/` returning only its own definition (re-verified at the time of
    writing this document, after Critical 1/2 landed — unchanged from the prior plan).
```

Two more call sites reach `build_one_circuit`/`_tls` besides the one traced above and
were re-confirmed present and unchanged: the health-monitor circuit-rebuild path
(`daemon.rs`, still calling the same `use_tls`-gated pair) and the rotation task (§9 in
`SECURITY_RUNTIME_REMEDIATION_PLAN.md`, unchanged). Every one of them funnels into the
identical `use_tls` / per-hop-`use_v3` decision — there is exactly one decision *shape*
in the codebase, repeated at a few call sites, not several independent policies.

---

## 2. L1 behavior (`L1Direct`, `l1-2hop`)

- `to_path_profile()` → `L1LowLatency` (2 required hops: Guard, Exit).
- `circuit_count()` = 1 — single circuit, no multipath.
- `mixing_enabled()` = false; `max_mix_delay()` = 0; `loop_rate_per_min()` = 0;
  `cover_ratio()` = 0 — no mixing, no loops, no cover traffic of any kind.
- Guard set: `select_path` only consults `guard::load_set()` when `level >= 2` — **L1
  never uses a persisted guard set at all**; every L1 circuit is built from a
  freshly-selected path each time.
- `daemon.rs:1970`: `use_tls` is `(use_real_tls || level_u8 >= 3) && idx == 0` — for L1
  (`level_u8 == 1`), `use_tls` is `true` only if the operator explicitly set
  `zero_cfg.use_real_tls`; otherwise **L1 always goes through `build_one_circuit`**
  (the per-hop-opportunistic path), never `build_one_circuit_tls`.
- Net effect: L1 gets V3 per-hop, opportunistically, exactly like L2 — see §3. Nothing
  in the current codebase makes L1's runtime-selection *policy* different from L2's;
  the only real differences between L1 and L2 today are hop count and the guard-set
  skip.

## 3. L2 behavior (`L2MultiHop`, `l2-3hop`, default)

- `to_path_profile()` → `L2Standard` (3 required hops: Guard, Relay, Exit).
- `circuit_count()` = 1.
- `mixing_enabled()` = false; no loops, no cover traffic — matches architecture §12.1's
  description of L2 ("the guard knows only the mix; the exit knows only the mix").
- Guard set: **used** (`level >= 2`) — this is the steady-state path described in Gate 3
  of the original plan: after a user's first successful circuit, every subsequent L2
  circuit's guard hop comes from the persisted, `ml_kem_768`-lossy `GuardSetMember`.
- `use_tls` at `daemon.rs:1970`: `level_u8 == 2` is `< 3`, so `use_tls` is `true` only
  if `zero_cfg.use_real_tls` is explicitly set. Absent that, **L2 always uses
  `build_one_circuit`** — same opportunistic per-hop V3 behavior as L1, except the
  guard hop is now realistically persisted (and therefore realistically
  `ml_kem_768`-empty after the first circuit) rather than freshly selected every time.

## 4. L3 behavior (`L3SelectiveMix`, `l3-4hop`)

- `to_path_profile()` → `L3HighPrivacy` (4 required hops: Guard, Mix 1, Mix 2, Exit).
- `circuit_count()` = 3 — three parallel multipath circuits per connection, round-robin.
- `mixing_enabled()` = true; `max_mix_delay()` = 50ms; `lambda_ms()` = 1/20 (mean 20ms);
  `loop_rate_per_min()` = 4; `cover_ratio()` = 0 (no dummy/cover traffic — only loops).
- Guard set: used, same lossy persisted path as L2.
- `use_tls` at `daemon.rs:1970`: `level_u8 >= 3` is now **unconditionally true**
  regardless of `zero_cfg.use_real_tls` — **but only for `idx == 0`**, i.e. exactly one
  of the three round-robin circuits. That one circuit goes through
  `build_one_circuit_tls`, which — as re-confirmed by re-reading the current function
  body — contains zero references to `handshake_runtime`, `client_handshake_v3`,
  `ml_kem_768`, or `WirePacketType`, and unconditionally constructs
  `CircuitCore { v3_sessions: None, v3_ready: false }`. **This is Gate 1**: an L3 user's
  circuit index 0 — one of the three real-traffic destinations, not a rare edge case —
  can never be V3 under any circumstance today, independent of whether every hop in its
  path is genuinely V3-capable. Circuits `idx == 1` and `idx == 2` fall through to
  `build_one_circuit`'s per-hop opportunistic path, same as L1/L2.

## 5. L4 behavior (`L4FullMix`, `l4`/`full`) — see also §14

- `to_path_profile()` → `L3HighPrivacy` — **identical to L3's `PathProfile` value.**
  `PathProfile::from_level()` (`path_selection.rs:51-58`) independently confirms this:
  `3 | 4 => Some(Self::L3HighPrivacy)`. From `select_path` onward, **an L4 request and
  an L3 request draw from the exact same candidate pool, the exact same guard set, and
  the exact same diversity/stake/reputation weighting** — there is no code path anywhere
  downstream of `to_path_profile()`/`from_level()` that can distinguish "this circuit is
  for an L4 request" from "this circuit is for an L3 request."
- `circuit_count()` = 3 (same as L3). `use_tls` computation is identical (`level_u8 >= 3`
  is true for L4's `level_u8 == 4` too) — L4's circuit index 0 hits the exact same
  `build_one_circuit_tls` legacy-only path as L3's.
- The *only* runtime differences between L3 and L4 today are local, client-side
  traffic-shaping intensity parameters that never leave the client: `max_mix_delay`
  (50ms vs 400ms), `lambda_ms` (1/20 vs 1/200), and `cover_ratio` (0 vs 3 — L4 adds
  dummy/cover traffic on top of L3's loop cells). `loop_rate_per_min` is identical (4)
  for both.
- `PrivacyLevel::hop_roles()` (`privacy.rs:99-105`) *does* give L4 a structurally
  different role list — `[Mix, Mix, Mix, Exit]` (no distinguished Guard/Entry role) vs
  L3's `[Entry, Relay, Mix, Exit]` — but `hop_roles()` has no caller inside
  `PathSelector::select_path` or anywhere in the actual path-construction code traced in
  §1: path selection always designates hop 0 as the guard role via `guard_set`,
  regardless of what `hop_roles()` would say for the requested level. **`hop_roles()`
  for L4 is dead with respect to actual circuit construction** — a further, independent
  piece of evidence (beyond the ADR/architecture-doc conflict in §14) that L4's distinct
  identity has already substantially eroded in this codebase, whatever its documented
  status.

---

## 6. V3 capability propagation (`ml_kem_768`)

Tracing every point `ml_kem_768` is produced, threaded, or lost, from a relay's own key
material to a client's circuit-build decision:

```
Relay's own ML-KEM-768 keypair
    │  (no production code found — see the open question in this section)
    ▼
descriptor.rs::OnionKeys { x25519, ml_kem_768 }       (src/descriptor.rs:45-50)
    inside RelayDescriptorContent.onion_keys           (src/descriptor.rs:100-112)
    inside RelayDescriptor (signed, JCS-canonicalized, ADR 0003)
    ▼  [consensus fetch / directory.rs parsing — WORKS, TESTED]
directory.rs:534  let mlkem = r.onion_keys.ml_kem_768.clone();
directory.rs:554  RemoteNode { ..., ml_kem_768: mlkem, ... }
    │  Regression test `ml_kem_768_and_fingerprint_round_trip_consensus_to_hop_info`
    │  (directory.rs:1299) confirms this leg round-trips correctly end to end,
    │  RelayListing → RemoteNode → HopInfo. A second test,
    │  `no_ml_kem_768_in_consensus_yields_empty_not_garbage` (directory.rs:1324),
    │  confirms an absent field is treated as a clean empty string, not garbage —
    │  i.e. the "no V3 key published" case is already a deliberately tested, normal
    │  state for this leg, not an oversight.
    ▼
RemoteNode.ml_kem_768  (src/directory.rs:598)
    │
    ├─ node_to_hop() (path_selection.rs:570+) — carries ml_kem_768 through correctly
    │  when the source RemoteNode already has it. WORKS.
    │
    ├─ guard_member_to_remote_node() (path_selection.rs:550-568) — hardcodes
    │  ml_kem_768: String::new() even when constructing from a GuardSetMember whose
    │  original RemoteNode (at guard-set-construction time) may have had a real one.
    │  LOSSY — Gate 3, §7.
    │
    └─ node_ads::NodeAd::to_remote_node() (node_ads.rs:288-308) — hardcodes
       ml_kem_768: String::new() because NodeAd (the DHT wire struct) has no such
       field to read from in the first place. LOSSY — Gate 2, §8.
    ▼
HopInfo.ml_kem_768  (src/directory.rs:598, via GuardSetMember::to_hop() /
    path_selection.rs's own node_to_hop())
    ▼
daemon.rs:3675  let use_v3 = !hop.ml_kem_768.is_empty();
    ▼
handshake_runtime::extract_hop_v3_keys(hop)  (src/handshake_runtime.rs:53-80) — decodes
    hop.ml_kem_768 if non-empty and exactly 1184 bytes after hex-decode; otherwise
    leaves the 1184-byte buffer all-zero. Does not panic, does not error — silently
    degrades to a garbage key. See §9 for why this is still safe (fails closed at the
    handshake-confirmation step, just after a wasted round trip, rather than being
    rejected up front).
```

**Open question this plan surfaces but cannot resolve from the source tree alone**: no
production code path was found anywhere in `src/` that *constructs and publishes* a
live relay's own `RelayDescriptorContent`/`OnionKeys` with a real `ml_kem_768` value —
`RelayDescriptorContent { .. }` and `OnionKeys { .. }` are only ever constructed inside
`descriptor.rs`'s own `#[cfg(test)]` module (verified: `grep -rn
"RelayDescriptorContent" src/*.rs` returns matches only inside `descriptor.rs`
itself). The schema, signing, canonicalization (JCS, ADR 0003), and client-side
round-trip parsing are all real and tested; whether any relay in *this repository's own
runtime* ever actually generates an ML-KEM-768 keypair and puts it in a descriptor it
submits is not evidenced anywhere this plan looked. This matters materially: if the
answer is "no, that happens in separate operator/dirauth tooling outside this repo,"
the propagation-gap fixes below (§7, §8) are still the right minimal fix. If the answer
is "no, it doesn't happen anywhere, period," then even a fully-wired `require_v3` mode
would fail closed for essentially every user indefinitely, regardless of how correctly
`NodeAd`/`GuardSetMember` are extended — because there would be no real V3-capable
relay for a freshly-fetched consensus to ever describe in the first place. **This must
be verified against the actual relay/dirauth deployment process (likely outside this
repository) before implementation is scheduled**, not assumed either way.

---

## 7. Persisted-guard implications

Two independent persisted, disk-backed structures share the identical shape of gap —
`SECURITY_RUNTIME_REMEDIATION_PLAN.md` documented only the first:

**`GuardSetMember`** (`src/guard.rs:95-131`, persisted at `~/.zero/guard_set.json`,
`GUARD_SET_SIZE = 4`, `GUARD_SET_PRIMARY_COUNT = 2`) — has no `ml_kem_768` field
(confirmed in-source, self-documented at `guard.rs:142-144`: *"GuardSetMember has no
ml_kem_768 field (F-032 didn't extend it — only RemoteNode/HopInfo)"*). Its `to_hop()`
hardcodes `ml_kem_768: String::new()`. It **also** hardcodes `ed25519_pk: String::new()`
and `x25519_pk: String::new()` — meaning a persisted guard loses not only V3 eligibility
but also the 0x31-authenticated-tier legacy handshake opt-in (`daemon.rs:3738`,
`!hop.ed25519_pk.is_empty()`); it retains only the base classical (0x01/0x30) tier via
the separately-carried `public_key` field. **This is a closely-related but distinct
finding from Critical 3's own scope** — it means a persisted guard is already
double-downgraded (V3 → authenticated-classical → unauthenticated-classical) at the
exact same conversion point, connecting directly to Critical 1's own unresolved
"minimum handshake tier policy" question. Flagged here for visibility; **not treated as
in-scope to fix under this Critical 3 plan**, since the requesting task's objective is
specifically the V3/ml_kem_768 gap. A fully correct persisted-guard schema fix would
naturally carry `ed25519_pk` through in the same pass, for the same well-precedented
reason (§11).

**`VanguardRecord`** (`src/guard.rs:1039-1046`, hidden-service vanguards, per ADR 0016 /
architecture §"Service → Guard → L2-vanguard → L3-vanguard → Intro/RP") — structurally
identical gap: its `to_hop()` (`guard.rs:1049-1060`) hardcodes all three of
`ed25519_pk`, `x25519_pk`, and `ml_kem_768` empty. Not mentioned in
`SECURITY_RUNTIME_REMEDIATION_PLAN.md` at all. If Critical 3's schema fix is scoped to
`GuardSetMember` only, hidden-service vanguard hops remain permanently V3-ineligible
even after the fix — worth an explicit scope decision (§14) rather than an oversight.

**Precedent for how to fix this safely already exists in the same struct**:
`GuardSetMember.family` and `.network_attribution` were both added after the struct's
original design, and both use `#[serde(default)]` with an explicit code comment
explaining exactly why (`guard.rs:100-116`) — "carried through from the source
`RemoteNode`... `#[serde(default)]` for the same backward-compat reason." Adding
`ml_kem_768` (and, if scoped in, `ed25519_pk`) the same way is not a novel pattern for
this codebase; it is the third application of an established one.

## 8. DHT/NodeAd implications

`NodeAd` (`src/node_ads.rs:44-55`) is a **self-certified, signed-but-unverified**
announcement — its own doc comment (`node_ads.rs:303-304`, inside `to_remote_node()`)
says so explicitly: *"DHT-sourced NodeAd, no verified consensus descriptor to check
against."* This is a materially different trust level from a consensus-fetched
`RemoteNode`: `spec/handshake.md`'s single most emphasized rule (line 125, "the single
most important rule in this document") is that relay keys used in the V3 transcript
hash **MUST** come from "the client's verified, loaded consensus document" — "code that
reads a peer's claimed identity off the wire and verifies against *that* has verified
nothing." A DHT `NodeAd` is, by construction, exactly the kind of self-declared,
unverified identity this rule is warning against for the *x25519/fingerprint* fields it
already carries — and would be equally true of any `ml_kem_768` field added to it.
**Whether DHT-discovered relays should ever be eligible for a V3-required circuit at
all — independent of whether the field exists — is an open architectural question this
plan cannot resolve from source alone**, distinct from (and prior to) the mechanical
question of adding the field.

If DHT-sourced hops *are* judged acceptable for V3 (e.g. because DHT-mode itself is
already a reduced-trust bootstrap fallback, not the primary discovery mechanism — this
plan did not find a document stating that either way), the mechanical schema addition
has a direct precedent already exercised once in this exact struct: **R13's breaking
`NodeAd` wire-format bump**, documented in-source (`node_ads.rs:10-21`): the canonical-bytes
prefix changed from `"zero-node-ad-v1"` to `"zero-node-ad-v2"` specifically to append
`pq_routing_supported` after `ttl` — an explicitly **breaking** change ("old V1 ads fail
`verify()` with the new canonical bytes. Deployments must re-create NodeAds after
upgrading"). Adding `ml_kem_768` the same way (a `"zero-node-ad-v3"` bump, appending the
new field to both the wire layout and the canonical/signed bytes) is the same shape of
change this codebase has already made once, successfully, with a known operational
consequence (relays must re-announce after upgrade) that was accepted rather than
mitigated with a compatibility shim.

## 9. Circuit-builder selection policy

The three circuit-builder functions today:

| Function | V3 behavior | Fail mode |
|---|---|---|
| `build_one_circuit_tls` | Never attempts V3 for any hop, unconditionally. | N/A — always legacy. |
| `build_one_circuit` | Per-hop opportunistic: `!hop.ml_kem_768.is_empty()` gates each hop independently; a single circuit can mix V3 and legacy hops. | Per-hop V3 attempt fails closed (`Err`, no downgrade to legacy *for that hop*) — but a hop that simply wasn't offered V3 (empty `ml_kem_768`) silently proceeds on the legacy ladder; this is by design, not a bug (§10). |
| `build_one_circuit_v3` | Unconditional: attempts V3 for every hop regardless of whether `ml_kem_768` was present (§6 — an empty field degrades to an all-zero key, not a skip). | Whole-circuit fail closed: first hop failure aborts the entire circuit build, `Err`, zero fallback (`daemon.rs:4084-4087`). Safe even against an unpopulated `ml_kem_768`, because `client_handshake_v3` cannot produce matching session keys against a garbage/zero ML-KEM public key — the relay-side confirmation-MAC check fails naturally, the handshake errors, and `build_one_circuit_v3` returns `Err` exactly as it would for any other handshake failure. This is a wasted round-trip (up to the 5s timeout), not a security gap. |

**Minimal safe selection rule** (unchanged conclusion from the prior plan, re-verified
against current line numbers): introduce one new boolean decision, `require_v3`,
evaluated once per circuit build at the same point `use_tls` is currently computed
(`daemon.rs:1970` and its twin inside the retry loop), with exactly this shape:

```
if require_v3 {
    build_one_circuit_v3(path, &mut r, needs_stun).await   // fail closed, no exceptions
} else if use_tls {
    build_one_circuit_tls(path, &mut r, needs_stun, &cfg_clone, tls_tx.clone()).await
} else {
    build_one_circuit(path, &mut r, needs_stun).await       // unchanged, existing hybrid behavior
}
```

`build_one_circuit`'s own per-hop hybrid behavior is **not** changed by this proposal —
per §5 of the original plan, a mixed V3/legacy circuit is a reasonable design when V3
was not specifically demanded, and altering that behavior is out of scope here.

**What produces `require_v3` is not inferable from source or any ADR** — see §14.

## 10. No-downgrade behavior

Already satisfied, today, by two independent mechanisms, neither of which this plan
proposes changing:

1. `build_one_circuit`'s per-hop V3 attempt fails closed *for that hop* — if a hop
   offers `ml_kem_768` and the V3 handshake against it fails, the code does **not**
   retry that specific hop on the legacy ladder (`daemon.rs:3726-3730`). It only ever
   uses the legacy ladder for a hop that never offered V3 in the first place. This is
   "no downgrade," correctly, at the per-hop granularity `build_one_circuit` operates
   at.
2. `build_one_circuit_v3` fails closed for the *entire circuit* on the first hop
   failure, with zero fallback to any other builder (§9's table).

The gap Critical 3 closes is not an existing downgrade inside either builder — it is
that **no caller ever chooses `build_one_circuit_v3` in the first place**, so a
V3-required circuit ends up in `build_one_circuit`'s opportunistic-per-hop world
(where a hop simply *lacking* an advertised `ml_kem_768` is treated as a legitimate
reason to use the legacy ladder, not a failure) instead of a world where every hop
either proves V3 capability or the whole circuit build fails. §9's wiring closes this
gap without touching either builder's own already-correct fail-closed logic.

## 11. Required schema changes

| Struct | File | Change | Backward-compat approach | Precedent in this codebase |
|---|---|---|---|---|
| `NodeAd` | `src/node_ads.rs:44-55` | Add `pub ml_kem_768: [u8; 1184]` (or hex `String`, matching `RemoteNode`/`HopInfo`'s convention), threaded through `canonical_bytes()` (signed) and `to_remote_node()`. | **Breaking** wire-format bump, `"zero-node-ad-v2"` → `"zero-node-ad-v3"` — same shape as the v1→v2 bump already done for `pq_routing_supported` (R13). No `#[serde(default)]`-style shim is possible here because the field is part of the *signed* canonical bytes, not a passively-deserialized struct — an old-format ad's signature simply won't verify against new canonical bytes, by design (this is exactly what happened to V1 ads after the v2 bump). | R13's v1→v2 bump, documented in-source. |
| `GuardSetMember` | `src/guard.rs:95-131` | Add `pub ml_kem_768: String` (mirroring `HopInfo`'s hex-string convention), populated at guard-set-construction time from the source `RemoteNode`, threaded through `to_hop()`. | `#[serde(default)]` — additive, non-breaking; an old-format persisted guard set simply loads with `ml_kem_768: String::new()` for every member, identical to today's behavior. | `family`/`network_attribution`/`settle_until` on this exact struct (`guard.rs:100-130`). |
| `VanguardRecord` | `src/guard.rs:1039-1046` | Same shape as `GuardSetMember`, if hidden-service vanguards are scoped in (§7, §14). | Same `#[serde(default)]` approach. | Same precedent, once established on `GuardSetMember`. |
| `path_selection.rs::guard_member_to_remote_node` | `src/path_selection.rs:550-568` | Carry the new `GuardSetMember.ml_kem_768` field through instead of hardcoding empty. | N/A — pure code fix, no schema of its own. | `node_to_hop()` two functions below it already does this correctly for the fields it has. |
| `daemon.rs` new decision point | `src/daemon.rs:1970` and its twin | Introduce `require_v3: bool`, branch per §9. | N/A — new code path, not a schema. | N/A. |

**No change to `RemoteNode`, `HopInfo`, `RelayDescriptor`/`OnionKeys`, or the consensus
schema itself is required** — all four already correctly carry `ml_kem_768` when the
underlying data has it (§6), confirmed by existing regression tests. The propagation
gap is entirely confined to the two *conversion* points listed above plus their
`VanguardRecord` sibling; this is a narrower schema footprint than the original plan's
§6 "Files likely to change" implied, now that `directory.rs` has been re-confirmed
already correct rather than merely assumed correct.

## 12. Required tests

Beyond the four already listed in `SECURITY_RUNTIME_REMEDIATION_PLAN.md` §7 (V3-required
success via real `ml_kem_768`; V3-required hard-fail against a hop lacking it;
guard-set persistence round-trip for an old-format record; `NodeAd` round-trip with
signature verification), this plan adds, matching the requesting task's explicit test
matrix:

1. **L3 selects only V3-capable paths** (once `require_v3` exists and is wired to L3) —
   build a candidate pool with a mix of V3-capable and non-V3-capable relays, assert an
   L3 `require_v3=true` circuit only ever selects from the capable subset, or fails
   closed if the capable subset can't satisfy diversity.
2. **L4 selects only V3-capable paths** — same test, run against L4, to explicitly
   verify whatever decision is made about L4's identity (§14) is actually implemented,
   not just documented.
3. **Non-V3 hop in a V3-required path → hard failure**: extend the existing
   two-outcome test (item 2 in the original plan) to explicitly cover *each* hop
   position (guard, mix 1, mix 2, exit) failing individually, not just "some hop"
   generically — the current `build_one_circuit_v3` fails on the *first* hop it
   processes, so a test suite that only ever puts the bad hop first would not catch a
   regression that broke fail-closed behavior for hop 2, 3, or 4 specifically.
4. **No V3→V2 fallback** — a black-box test asserting that after a `require_v3=true`
   circuit build returns `Err`, no legacy handshake message (`0x01`/`0x04`/`0x30`/`0x31`)
   was ever sent on the wire for that attempt. This is the test that would have caught
   today's actual gap (a V3-requested circuit silently ending up on
   `build_one_circuit`'s legacy ladder) — none of the existing tests check "what wasn't
   sent," only "what handshake succeeded."
5. **Persisted guard without V3 capability** — already covered by item 3 above (original
   plan), extended to also assert the stale guard is excluded from *selection* for a
   `require_v3=true` circuit specifically (not just that loading doesn't crash).
6. **DHT `NodeAd` without V3 capability** — a pre-R13-bump-shaped ad (or, post-bump, an
   ad that legitimately omits the field) is either rejected outright at parse time or
   accepted-but-excluded from V3-required selection, whichever §14's ADR decides;
   assert whichever behavior is chosen actually holds.
7. **Mixed-capability directory** — a consensus/DHT snapshot where some relays have
   `ml_kem_768` and some don't; assert non-`require_v3` circuits (existing behavior)
   still opportunistically mix V3 and legacy hops per-circuit exactly as today, and
   `require_v3=true` circuits only ever draw from the capable subset.
8. **All-V3 directory** — every candidate has `ml_kem_768`; assert `require_v3=true`
   circuits succeed with `v3_ready: true` and zero legacy handshake bytes sent, for all
   of L1/L2/L3/L4 once each level's `require_v3` default is decided (§14).
9. **Circuit rotation** — the periodic rotation task (`ROTATE_SECS`/`ROTATE_BYTES`,
   `daemon.rs`) must re-evaluate `require_v3` and re-select a compliant path on every
   rotation, not just at initial connect — a test building an initial `require_v3=true`
   circuit then forcing a rotation, asserting the rotated circuit is still
   `require_v3`-compliant (or that the whole VPN session fails closed, per whatever §14
   decides "no compliant path available mid-session" should do).
10. **Guard persistence/reload** — save a guard set containing a real `ml_kem_768`,
    reload it in a fresh process, assert the field survives the round-trip byte-for-byte
    (extends the existing `family`/`network_attribution` round-trip test pattern to the
    new field).
11. **Bootstrap/restart** — first-ever run (no persisted guard set, no cached consensus)
    with `require_v3=true` requested: assert the fresh-bootstrap `GuardManager::get_or_create_guard_set`
    path (§1) also correctly carries `ml_kem_768` through (this path bypasses
    `GuardSetMember` entirely on the very first circuit, so it needs its own,
    independent check rather than being assumed covered by the guard-set round-trip
    test).
12. **Old descriptor compatibility** — a consensus document containing a mix of
    pre-`ml_kem_768` and post-`ml_kem_768` relay descriptors (this already has partial
    coverage via `no_ml_kem_768_in_consensus_yields_empty_not_garbage`, §6) parses
    without error and produces the expected split between V3-eligible and
    V3-ineligible candidates.

## 13. Rollback strategy

- **The `require_v3` wiring itself** (§9) is independently, cleanly revertible: delete
  the new branch and its decision-point plumbing; `build_one_circuit_v3` returns to its
  current zero-caller, fully-dormant state; `build_one_circuit`/`_tls`'s behavior is
  completely unaffected (per §9's explicit "not changed" note) so there is nothing to
  un-revert on that side.
- **`GuardSetMember`/`VanguardRecord` schema additions** (§11): additive and
  `#[serde(default)]`-guarded by design specifically so a rollback is safe —
  reverting the code that *populates* the field leaves already-persisted guard sets
  readable (the field is just ignored again, exactly like today), not corrupted.
  Already-written `ml_kem_768` values in existing files are harmless dead data after a
  rollback, not a migration hazard.
- **`NodeAd` schema addition** (§11) is the one genuinely hard-to-roll-back piece,
  identical in kind to R13's v1→v2 bump: once relays in the wild have re-announced
  under a `"zero-node-ad-v3"` prefix, a client running rolled-back (v2-only-aware) code
  cannot verify v3-format ads, and a relay rolled back to v2 announcement code stops
  being discoverable by not-yet-rolled-back clients until it re-announces again. This
  is the same operational cost R13 already paid once and explicitly accepted rather
  than mitigating — not a new risk category for this codebase, but it is real and
  should be planned around (a deploy window, not an instant flag-flip) rather than
  assumed away.
- **Sequencing implication carried over from the original plan, still correct**: land
  and observe the schema additions for at least one guard-rotation/DHT-refresh cycle
  *before* enabling any `require_v3=true` default for real users — otherwise a
  freshly-enabled V3-required mode fails closed for nearly everyone on day one (safe,
  per §10, but operationally unusable).

## 14. Architecture ambiguities

Per the requesting task's Step 2 instruction ("Do NOT invent a policy... If the
existing specification is ambiguous, identify the ambiguity and STOP"), the following
could **not** be resolved from `spec/`, `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`,
or `document/decisions/` alone, and no policy is proposed for them here:

1. **Does "L4" exist in the current architecture at all?** `document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md`
   states, unambiguously: *"Zero Protocol v3.0 architecture strictly mandates three
   canonical privacy profiles (L1, L2, L3)"* and explicitly rejects "an ad-hoc 4-tier
   model (L1-Direct 1-hop, L2 3-hop, L3 3-hop mix, L4 4-hop mix)" as a *legacy v2.x*
   design, with an explicit migration item: *"Remove legacy `L4FullMix` and 1-hop
   `L1Direct` definitions."* `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`
   independently confirms the same three-profile model throughout (§4.1's D-06 row,
   §12's tables, §Open Questions item B-3 marked RESOLVED: *"the 1-hop mode is removed
   entirely; L1 is now 2-hop onion routing"*). **The current source code
   (`src/privacy.rs`) has not been migrated to match** — it still defines all four of
   `L1Direct` (1-hop-named but actually 2-hop per its own `hop_roles()`, itself a sign
   of partial, incomplete migration), `L2MultiHop`, `L3SelectiveMix`, and `L4FullMix`.
   Whether Critical 3 should (a) treat `L4FullMix` as a real, supported target for a
   V3-required policy (as the requesting task's own Step 1/Step 7 framing, which lists
   "L1, L2, L3, and L4," implicitly assumes), (b) treat it as already-decided dead code
   whose removal is a *separate*, prior migration task that should land before Critical
   3 touches it at all, or (c) something in between, is **not decided by any document
   this plan found** — the requesting task's own framing and the project's own ADR
   directly disagree on whether L4 is in scope for anything going forward. This plan
   documents both L3 and L4's current behavior (§4, §5) for completeness, but does not
   assume either resolution.
2. **Does the architecture intend V3 to be universal, or is a permanent legacy tier for
   L1/L2 acceptable?** `spec/handshake.md` and the architecture document describe
   exactly one handshake (hybrid X25519 + ML-KEM-768, "the `ntor` pattern extended to a
   hybrid KEM") as *the* protocol handshake — neither document describes a "classical"
   or "legacy" handshake as an intentional, permanent, alternative tier for any privacy
   level. Read literally, the architecture's end-state has no legacy path for any
   level. But no document states a transition/migration policy either (no "legacy
   handshake permitted for L1/L2 until date X" or "until network-wide V3 adoption
   reaches Y%" clause was found). This plan therefore cannot determine whether "L3/L4
   must require V3" is even the right framing — the architecture's own silence on
   migration policy leaves open whether L1/L2 *should* eventually require it too, on
   some timeline this plan has no basis to propose.
3. **Should DHT-discovered relays ever be eligible for a V3-required circuit?** (§8) —
   `spec/handshake.md`'s consensus-only-key-source rule is unambiguous for keys used in
   the V3 transcript hash, but does not explicitly say whether that rule is meant to
   exclude DHT-mode bootstrap entirely from V3 eligibility, or whether DHT-mode is
   understood as an inherently-reduced-trust fallback that simply never satisfies
   `require_v3` by construction (in which case adding `ml_kem_768` to `NodeAd` at all
   might be pointless for this specific goal, independent of whether it's useful for
   other reasons like V2 PQ Sphinx routing, which `pq_routing_supported` already
   serves). No document states this either way.
4. **Are hidden-service vanguards (`VanguardRecord`) in scope for this fix?** (§7) — not
   addressed by any document; a pure scoping decision, not a security question, but one
   this plan flags rather than assumes.
5. **What produces the `require_v3` signal?** (§9, carried over unchanged from the
   original plan) — a redefinition of what L3/L4 *mean*, a new CLI flag, a new
   consensus-wide parameter, or something else, is a product/protocol decision with no
   basis in existing code or ADRs.
6. **Whether any relay in this repository's own runtime ever publishes a real
   `ml_kem_768`** (§6) is not strictly an *architecture* ambiguity (it's an empirical
   question about the current deployment/operator tooling), but it gates whether
   Critical 3's fix is useful in practice on day one and should be resolved before
   scheduling implementation.

## 15. Exact implementation sequence

Presented as a dependency-ordered sequence; each step names its own classification.
**No step in this sequence has been implemented as part of producing this plan.**

1. **Resolve the ambiguities in §14**, specifically items 1, 2, 3, and 5 — these gate
   what "V3 required" even means before any code is written. — **ARCHITECTURAL DECISION
   REQUIRED**.
2. **Verify §6's open question** (does any relay actually publish `ml_kem_768` today,
   and if not, whose responsibility is it to start) — a research/operational
   verification step, not a code change, but a hard prerequisite: implementing steps
   3-6 below without this answer risks shipping a feature with zero real-world
   candidates. — **ARCHITECTURAL DECISION REQUIRED** (or, if answered "yes, elsewhere,"
   this step simply confirms readiness and unblocks the rest).
3. **Draft the ADR** required by CLAUDE.md Rule 2 for the `NodeAd` wire-format bump
   (§8, §11) and the `GuardSetMember`/`VanguardRecord` persisted-schema changes (§11) —
   cannot be written until step 1 resolves what the schema needs to actually represent
   (a plain presence bit? the actual key? does `VanguardRecord` need it?). —
   **ARCHITECTURAL DECISION REQUIRED**.
4. **Add `ml_kem_768` to `GuardSetMember`** (`guard.rs`), populate it at
   construction-time from the source `RemoteNode`, thread it through `to_hop()`. Fix
   `path_selection.rs::guard_member_to_remote_node` to carry it through instead of
   hardcoding empty. `#[serde(default)]`, additive, no wire/consensus change. —
   **SCHEMA CHANGE** (persisted state), with the actual code edit itself being
   **SAFE MECHANICAL** once the ADR from step 3 exists (mirrors the `family`/
   `network_attribution` precedent exactly).
5. **(If step 1/§14 item 4 scopes it in) add `ml_kem_768` to `VanguardRecord`** — same
   shape and classification as step 4.
6. **Add `ml_kem_768` to `NodeAd`**, bump the canonical-bytes prefix
   (`"zero-node-ad-v2"` → `"zero-node-ad-v3"`), thread through `to_remote_node()`. —
   **SCHEMA CHANGE** (DHT wire format, breaking), requires the step-3 ADR and an
   explicit operational rollout plan (§13) before merging, not just before enabling.
7. **Observe** steps 4-6 in production for at least one guard-rotation/DHT-refresh cycle
   (§13's sequencing note, carried over from the original plan) before proceeding — an
   operational gate, not a code step.
8. **Introduce `require_v3: bool`** at the `daemon.rs:1970` decision point and its twin,
   wired per §9's three-way branch, sourced from whatever step 1 decided produces the
   signal. `build_one_circuit`/`_tls` are not modified. — **RUNTIME INTEGRATION**
   (the function being wired in, `build_one_circuit_v3`, is already correct and
   complete — this step is "flip the switch," not "build the mechanism").
9. **Write the tests in §12**, in parallel with steps 4-8 as each becomes testable
   (guard-set tests after step 4, `NodeAd` tests after step 6, selection/no-fallback/
   rotation/bootstrap tests after step 8) rather than all at the end. — **SAFE
   MECHANICAL** (test-only, no production behavior change).
10. **Enable `require_v3`** for whatever levels/signal step 1 decided, for real users —
    the actual behavior-visible cutover. — **SECURITY FIX** in effect (this is the step
    that actually closes the "L3/L4 user cannot get a real V3 circuit" finding), but
    only safe to flip after every step above, especially step 7's observation window.

No step in this sequence is classified **SAFE MECHANICAL** in isolation at the point of
first landing — every one of them either changes a wire/persisted format, changes what
a peer can negotiate, or (step 10) changes default runtime behavior for real traffic.
This mirrors the original plan's own closing observation about Critical 3's summary
table and remains true after this deeper trace.

---

## Summary classification table

| Item | Classification |
|---|---|
| Resolve §14 ambiguities (L4 identity, universal-V3 intent, DHT eligibility, `require_v3` source) | ARCHITECTURAL DECISION REQUIRED |
| Verify whether any relay publishes real `ml_kem_768` today (§6) | ARCHITECTURAL DECISION REQUIRED (operational verification) |
| ADR for `NodeAd` v3 bump and persisted-schema additions | ARCHITECTURAL DECISION REQUIRED |
| Add `ml_kem_768` to `GuardSetMember` (+ fix `guard_member_to_remote_node`) | SCHEMA CHANGE (mechanical once ADR exists) |
| Add `ml_kem_768` to `VanguardRecord` (if scoped in) | SCHEMA CHANGE (mechanical once ADR exists) |
| Add `ml_kem_768` to `NodeAd`, bump wire version | SCHEMA CHANGE (breaking, DHT wire format) |
| Wire `require_v3` into the three circuit-builder call sites | RUNTIME INTEGRATION |
| Write §12's test matrix | SAFE MECHANICAL |
| Enable `require_v3` for real users | SECURITY FIX (effective closure of the finding) |

No source file was changed in the course of producing this document.
