# Runtime-6 — Hidden-Service V3 Architecture Audit

**Baseline audited:** `66c3210` (`feat(runtime): add V3 mixing and backward replay protection`)
**Scope:** read-only. No source file was modified, nothing committed, nothing pushed, Runtime-6 was not implemented.

**A note on documentation paths before anything else:** CLAUDE.md names `docs/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` and `docs/decisions/` as this repository's normative/rationale sources. Neither exists. The real architecture document and all 26 ADRs live at `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` and `document/decisions/0001…0026` (singular `document/`, not `docs/`). `docs/` contains only `docs/migration/`, this engagement's own working reports. This audit cites `document/…` throughout because that is where the actual governing content is. `docs/migration/INVENTORY.md` (which CLAUDE.md calls "generated; do not hand-edit") also does not exist. These are pre-existing discrepancies, not something introduced by this audit, and are flagged here because §8 depends on knowing where "the ADR" actually lives.

---

## 1. Current hidden-service architecture

Four independent research passes (one direct, three dispatched read-only agents, all with file:line citations, cross-checked against each other) traced the full path. It is **entirely separate** from the V3 runtime built in Runtime-2 through Runtime-5 — not a variant of it, not calling into it anywhere.

**Call chain**, client side (`src/socks5.rs::handle_zero_domain`, triggered by any `.zero` destination):

```
.zero domain detected (socks5.rs:186-188)
 → node_ads::lookup_descriptor (DHT lookup)                         socks5.rs:275
 → node_ads::discover_nodes_with_fallback("guard"/"mix"/"exit")     socks5.rs:297-299
 → RP relay picked by .find()/.first(), no scoring                  socks5.rs:308-319
 → HsHopSpec::unauthenticated(...) hand-packed per hop               socks5.rs:329-339
 → rendezvous_circuit::RendezvousCircuitPool::build_circuit(...)    socks5.rs:341-364
     → hs_circuit::build_hs_circuit(params, id)                     rendezvous_circuit.rs:296
 → intro_circuit::IntroCircuitManager::build_circuit(...)            socks5.rs:379-413
     → hs_circuit::build_hs_circuit(params, id)                     intro_circuit.rs:284
```

Service side (`src/hs_listener.rs::handle_hs_connection_via_circuit`, lines 448-566): `node_ads::discover_guards`/`discover_mixes`, then `HsVanguardManager::pick_l2()`/`pick_l3()` when populated (else first-element fallback), then the same `RendezvousCircuitPool::build_circuit` → `build_hs_circuit`.

**Circuit establishment.** `build_hs_circuit()` (`src/hs_circuit.rs:340-483`) builds a fixed `HS_CIRCUIT_HOPS = 3` circuit (4 with vanguards spliced in) using circuit IDs with `HS_CIRCUIT_ID_FLAG` (bit 31 of a `u32`) set, specifically to avoid colliding with VPN circuit IDs in the same address space — this is the code's own stated reason for not reusing the general circuit-ID scheme (`hs_circuit.rs:1-22` doc comment).

**Handshake.** Per hop: client generates an X25519 ephemeral keypair *and* an ML-KEM-768 keypair (`crypto::generate_keypair`/`crypto::pq_generate_keypair`, `hs_circuit.rs:373-374`), sends a `0x30` (`MSG_HANDSHAKE_PQ`) request, receives `[0x30][server_eph_pk:32][pq_ct:1088][confirm_mac:32]`, decapsulates ML-KEM, does classical X25519 DH, and merges both via `crypto::hybrid_derive_keys` (`hs_circuit.rs:379-458`). **This is already a post-quantum hybrid handshake** — it is not pre-quantum classical crypto — but it is a separate, parallel implementation from the V3 runtime's handshake. The code's own comment states it plainly: *"R10B uses the existing 0x30 PQ hybrid handshake for each hop. The 0x31 authenticated handshake (cert verification against directory key) is deferred to Release 11"* (`hs_circuit.rs:14-17`). Every call site in the codebase constructs `HsHopSpec::unauthenticated(...)` — `HsHopSpec::authenticated` (the variant that would carry a directory-certified key) exists in the struct but has zero callers.

**Key derivation.** `crypto::hybrid_derive_keys(classical.transport_send, classical.transport_recv, pq_ss)` produces `crypto::SessionKeys { transport_send, transport_recv, circuit_key }` (`hs_circuit.rs:158`, 3 fields) — not `handshake_engine::V3SessionKeys` (9 fields: fwd/bwd/hdr/replay/keepalive/e2e/pad/loop/ratchet, `handshake_engine.rs:66-76`).

**Onion/routing format.** Neither classical `sphinx::SphinxPacket` nor V3 `wire_cell::WireCell` — a *third*, independent scheme. `HsSphinxCircuit::send_hs_message` (`hs_circuit.rs:169-202`) layers `packet::RelayPayload::Data`/`Hop` and calls `crypto::onion_encrypt` (plain XChaCha20-Poly1305, fresh random 24-byte nonce per hop, per-hop symmetric — not Sphinx header math, despite the struct being named `HsSphinxCircuit`) hop by hop, then wraps the outermost layer in a transport cell via `crypto::encrypt_cell_with_nonce` and sends `packet::RelayCell{circuit_id, blob}.serialize()` over UDP (`MSG_RELAY` framing).

**Transport / message types.** `MSG_HANDSHAKE_PQ` (0x30, handshake), `MSG_RELAY` (onion-wrapped forwarding), `MSG_SPHINX_REPLY` (one use, `hs_relay.rs:310`, for ICMP-echo replies over an HS circuit). Plain `MSG_SPHINX` does not appear in the HS files.

**Return path.** No `onion_bwd` (V3's multi-hop backward-peel module) anywhere in the HS code — zero references, confirmed by all four passes. Instead, `HsSphinxCircuit::send_hs_reply_to` (`hs_circuit.rs:246-261`, doc-commented as the "blind-forward mechanism") does a single `onion_encrypt` under the stored innermost-hop `circuit_key` and sends one `RelayCell` UDP datagram directly to the registered upstream address — a flat, one-shot re-encrypt, not a per-hop cryptographic peel. Application-level HS session data additionally uses a bespoke `hs_client::encrypt_cs`/`decrypt_sc` (XChaCha20-Poly1305, BLAKE2b-derived nonce) layer on top, unrelated to either Sphinx reply keys or `onion_bwd`.

**Replay protection.** No `replay::ReplayWindow` and no `replay::SlidingReplayWindow` anywhere in the HS subsystem. `hidden_service.rs:146-337` implements a bespoke value-based nonce cache (`VecDeque<[u8;32]> + HashSet<[u8;32]>`, `INTRODUCE2_NONCE_WINDOW = 65,536`) that checks INTRODUCE2 nonces specifically. `packet::RelayCell` itself carries no sequence field at all — there is nothing for a `SlidingReplayWindow`-style seq-based check to consume on the general HS forwarding/splice path. **The rendezvous-splice data path (client↔service traffic after RP join) has no replay protection of any kind** (see §6, §7).

**Path selection.** `node_ads::discover_guards`/`discover_mixes`/`discover_nodes_with_fallback` (DHT-gossip pool discovery, `node_ads.rs`) plus manual first/last-element picks — never `directory::select_path` or `directory::select_path_require_v3` (the consensus-driven, diversity-enforcing selector the general VPN path uses, `src/client.rs:296,470`, `src/daemon.rs:748,2021,2100`).

**Vanguard selection.** `hs_vanguard::HsVanguardManager` (983 lines) is the live implementation — see §4. A second, structurally similar `hs_v3::VanguardManager`/`VanguardNode` (`src/hs_v3.rs:142-232`) also exists but is dead code (§10).

**Components that remain classical** (in the sense of "not the V3 runtime," though several are already post-quantum via their own independent mechanism): circuit-ID scheme, onion/cell format, key-derivation function, backward/reply mechanism, replay protection, path selection, relay authentication (none — see §7). **Components already post-quantum, independently of V3:** the per-hop handshake itself (X25519 + ML-KEM-768 hybrid), and the HS address format (ML-DSA-65 hash + Ed25519, §13.1 of the architecture doc).

### Naming collision — flagged explicitly to prevent confusion in any future Runtime-6 work

`src/hs_v3.rs`'s "v3" refers to the **Tor-style self-authenticating hidden-service *address* format** (`HsAddressV3`, base32, `.zero` suffix) — a completely different, unrelated "v3" from Zero Protocol's runtime "V3" (WireCell, ML-KEM-768 handshake via `handshake_engine`, `V3SessionKeys`, `require_v3`). ADR 0016 (`document/decisions/0016-…`) confirms this: `hs_v3.rs` was built for "Hidden Services v3 Addressing, Vanguard L2/L3 Topologies, and Intro Point PoW" — an address-format version number, not the protocol-runtime generation this whole engagement has been auditing. Anyone picking up Runtime-6 later should not assume `hs_v3.rs` is "the V3 hidden-service module" — it isn't, and most of what it defines (`VanguardManager`, `IntroPointPow`) is unused dead code today (§10).

---

## 2. `require_v3` bypass — proof

Grep across all eleven hidden-service-related source files (`hidden_service.rs`, `hs_circuit.rs`, `hs_client.rs`, `hs_listener.rs`, `hs_relay.rs`, `hs_v3.rs`, `hs_vanguard.rs`, `intro_circuit.rs`, `intro_point.rs`, `rendezvous.rs`, `rendezvous_circuit.rs`) for `require_v3`, `is_v3_capable`, `select_path_require_v3`, `build_one_circuit_v3`:

**Zero matches, in every file.** Confirmed independently by the direct grep run at the start of this audit and by all four dispatched agents re-confirming zero hits within their assigned files.

These four symbols exist only in `src/directory.rs` (definitions: `is_v3_capable` at lines 107 and 661, `select_path_require_v3` at line ~668) and `src/daemon.rs` (call sites: lines 748, 2021, 2100, 2131 — all inside `start_vpn`'s general circuit-building path) and one comment reference in `src/node_loop.rs:1447`. None of that machinery is reachable from, or referenced by, any hidden-service entry point.

**Entry points that bypass it:** every one identified in §1 — `socks5.rs::handle_zero_domain` (client-initiated `.zero` connection) and `hs_listener.rs::handle_hs_connection_via_circuit` (service-side circuit build) both go straight to `node_ads`-based discovery and `hs_circuit::build_hs_circuit`, never touching `start_vpn`, `directory::select_path`, or `directory::select_path_require_v3` at any point.

**Classification: architectural, with a legacy-compatibility component — not accidental, and not explicit-and-documented either.**

- **Architectural:** the hidden-service subsystem (`hs_circuit.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs`, etc.) is a structurally separate call graph from the general VPN circuit builder (`daemon.rs::start_vpn`/`build_one_circuit*`). It has its own hop-selection functions, its own handshake, its own circuit-ID namespace, chosen specifically (per `hs_circuit.rs`'s own doc comment) to avoid interfering with the general path. `require_v3` was wired into exactly three call sites inside `daemon.rs`'s general path (per the C3-5/6/7 phase of this engagement) and the hidden-service call graph was never one of them — not because it was overlooked in that phase (C3-5/6/7's own scope, confirmed by that phase's completion report, was specifically the three VPN circuit-builder call sites), but because it sits entirely outside that call graph by construction.
- **Legacy-compatibility component:** `build_hs_circuit` predates `require_v3`'s introduction (C3-5/6/7, later in this engagement) and was itself built to mirror an even older function, `daemon::build_one_circuit()` (classical, non-V3) — per `hs_circuit.rs:1-22`'s own comment, contrasting itself with `build_one_circuit()`, not `build_one_circuit_v3()`. The hidden-service implementation is frozen by explicit architectural decision (§1 above, §8 below) as a **known-working legacy artifact**, not a work-in-progress that forgot to pick up `require_v3`.
- **Not accidental:** there is no evidence anywhere (comment, TODO, test, ADR) suggesting `require_v3` support for hidden services was ever attempted, planned as a near-term follow-up, or omitted by mistake in a single overlooked call site the way a true accident would look. It's a structural absence across an entire, independently-evolved subsystem.
- **Not explicitly documented as intentional either:** `config.rs:74-89`'s doc comment for `require_v3` describes its effect entirely in terms of `start_vpn`/general path selection and never mentions hidden services, `.zero` addresses, or any scoping statement. A user reading that doc comment could reasonably — and incorrectly — assume `require_v3=true` means *all* traffic from this client is V3-only. See §7 for why this matters concretely.

---

## 3. Compatibility matrix

| Property | Hidden Service Current | V3 Requirement | Compatible? | Gap |
|---|---|---|---|---|
| ML-KEM-768 | Used per-hop, via the `0x30` handshake (`crypto::pq_generate_keypair`/`pq_decapsulate`) | Used per-hop, via `handshake_engine::client_handshake_v3` → `V3SessionKeys` | **Partially** — same primitive, parallel/incompatible implementation | Two independent ML-KEM code paths producing structurally different session-key types (3-field `SessionKeys` vs. 9-field `V3SessionKeys`) |
| X25519 | Used per-hop (classical DH, merged via `hybrid_derive_keys`) | Used per-hop (part of the hybrid `ntor`-extended handshake) | **Yes**, same primitive | None at the primitive level; still two separate code paths |
| ML-DSA / Ed25519 authentication | HS address format uses ML-DSA-65 hash + Ed25519 for **service identity**; per-hop **relay** authentication is `HsHopSpec::unauthenticated` universally — the `0x31` cert-verification handshake is explicitly deferred (code comment: "Release 11") | Every V3 circuit hop's transcript is bound to a live, fail-closed consensus fetch and directory-certified key (`daemon.rs:4288-4296,4315`) | **No** | Hidden-service circuit *relays* (guard/L2/L3/intro/RP) are never authenticated against the directory today — a materially larger gap than "not V3," since it means any node self-asserting the right key is trusted for the whole circuit |
| `V3SessionKeys` | Not used; `crypto::SessionKeys` (3 fields) | 9-field session-key bundle (fwd/bwd/hdr/replay/keepalive/e2e/pad/loop/ratchet) | **No**, structurally different type | Adopting `V3SessionKeys` for HS is a handshake-engine swap, not a field rename |
| 1320B WireCell | Not used; classical `packet::RelayCell`/`RelayPayload`, size-budgeted to `FIXED_CELL_PAYLOAD` = 1280 B (same numeric constant as `CELL_PAYLOAD_LEN`) | `WireCell` fixed `payload: [u8; 1280]`, 1320 B total, with `RoutingHeader`/flags | **Numerically yes, structurally no** | Byte budgets coincide, but `WireCell` has no defined discriminator/flag convention for HS control messages (`HsMessage` framing is coupled to `RelayPayload`/Sphinx-exit-padding conventions instead) |
| Forward onion | Custom per-hop `onion_encrypt` layering (fresh random nonce per hop) — neither Sphinx header math nor `WireCell` peel | `WireCell` forward-peel via per-hop derived keys | **No** | A third, independent onion scheme; not a drop-in swap |
| Backward onion | Flat, single-key `onion_encrypt`/"blind forward" (`send_hs_reply_to`) — no per-hop backward peel | `onion_bwd`: multi-hop backward peel with per-hop nonce derived from `(hop_index, epoch, sequence)` | **No** | HS reply delivery assumes only the outermost relay authenticates the blob; adopting `onion_bwd` requires HS circuits to carry `V3SessionKeys`-derived backward keys at every hop, which they don't have |
| Replay protection | Ad-hoc value-based nonce cache for INTRODUCE2 only (`hidden_service.rs`); **zero** replay protection on the rendezvous-splice data path (`RelayCell` has no sequence field at all) | `SlidingReplayWindow`, seq-based, per-circuit-per-direction, checked on every cell before decryption | **No** | Structural, not cosmetic: there is no sequence counter anywhere in `RelayCell`/`RendezvousCircuit`/`CircuitRef` to check against; one would have to be introduced into the wire format first |
| Poisson mixing | **Partially wired**: ordinary intermediate-hop forwarding in `hs_relay.rs`'s `RelayPayload::Hop` branch *does* call `forward()` → the same shared `mix_queue`/`MixPolicy` V3 relay-hop forwarding now uses (`hs_relay.rs:199-200,244`). The rendezvous-splice branch (`RelayPayload::Data`, matched-cookie case) explicitly bypasses `forward()` and calls `socket.send_to` directly (`hs_relay.rs:263-277`), as does the intro/rendezvous control-message reply path (`send_hs_reply_to`) | Every V3 relay hop mixes via `mix_queue`/`MixPolicy` (Runtime-5) | **Partially** | Ordinary HS hop-forwarding is already mixed (shared infra, genuinely compatible); the RP-splice and control-reply paths are not, and RP-splice specifically is a two-sided fan-in the current `mix_queue` model (built for one circuit's single-hop forward) doesn't naturally cover |
| CID / session model | `HsSphinxCircuit`/`IntroCircuit`: 32-bit `circuit_id` (flag-bit-namespaced, process-local for `IntroCircuit`); rendezvous splicing keyed by a separate `RendezvousCookie`, resolved on the data path by an O(n) linear scan over table entries, not an index | `WireCell.routing.cid: [u8; 8]`, resolved by direct `lookup(cid) → K_hdr` before decryption | **No** | Different width (32-bit vs. 8-byte), different scope (process-local vs. on-wire), and a fundamentally different matching primitive (cookie-based one-time handshake vs. stable per-circuit CID) |
| Safe Exit policy | Not applied to HS traffic at all (zero references to `exit_policy`/`ExitPolicy` in any HS file) | Applies to Internet-bound VPN exit traffic | **N/A** | Different trust boundary — HS connections terminate at the service, not an open-Internet exit, so Safe Exit's port-blocking policy has no natural analogue here; not a gap so much as an out-of-scope comparison |
| Transcript binding | Absent (0x31 deferred, per §above) | Every hop's handshake transcript bound to a live consensus hash, fail-closed if unavailable | **No** | Same root cause as the authentication row above |
| `require_v3` | Never referenced (§2) | Hard-fails circuit build if any hop can't be proven V3-capable | **No** | See §2 for full analysis |

---

## 4. Vanguard analysis

Two vanguard implementations exist in the repository; only one is live.

- **`hs_vanguard::HsVanguardManager`** (983 lines) — the implementation actually wired into `daemon.rs` (`vanguard_manager: Arc<HsVanguardManager>`, constructed via `load_or_new()`, `daemon.rs:293,308`) and consulted by `hs_listener.rs` (`pick_l2()`/`pick_l3()`, lines 384,454,499-501) when building rendezvous circuits.
- **`hs_v3::VanguardManager`** (`hs_v3.rs:142-232`) — structurally similar but never constructed outside its own `#[cfg(test)]` module. Dead code (§10).

**Selection mechanism** (live implementation): `ensure_populated`/`fill_from`/`rotate_expired`/`replace_failed` (`hs_vanguard.rs:262-557`), sourcing candidates via `NodeCandidate::from_node_ads(&all_nodes, rep)` — i.e. from **DHT gossip** (`node_ads::NodeAd`), not from the consensus/directory data model (`directory::RemoteNode`/`NodeList`) that carries `ml_kem_768`. Actual pick is `pool.shuffle(&mut rng).take(need)` — uniform random over the eligible pool, no bandwidth/consensus weighting.

**Relay metadata consulted:** exactly `address`, `signing_pk`, `x25519_pk`, `rep_score`, `is_blacklisted` (`NodeCandidate`, `hs_vanguard.rs:117-124`). Filter is `!is_blacklisted && rep_score >= 25.0` (`hs_vanguard.rs:251-256`). No bandwidth, no consensus flags, no fingerprint, no capability/version field of any kind.

**ML-KEM availability:** absent entirely — zero matches for `ml_kem`/`MlKem`/`ML-KEM`/`mlkem`/`pq_public_key` in `hs_vanguard.rs`. `NodeAd` (the DHT record `NodeCandidate` is built from) does carry one loosely-related flag, `pq_routing_supported: bool` (`node_ads.rs:45-55`) — but this is a **V2-era PQ-Sphinx-routing** flag, not a V3/ML-KEM-768 capability signal, and `NodeCandidate::from_node_ads` doesn't read it anyway.

**Persisted `VanguardEntry`/`VanguardStore`** (`hs_vanguard.rs:78-90,170-174`):
```rust
pub struct VanguardEntry { address: String, signing_pk_hex: String, x25519_pk_hex: String, selected_at: u64, rotate_at: u64 }
struct VanguardStore { l2: Vec<VanguardEntry>, l3: Vec<VanguardEntry> }
```
No field represents V3/ML-KEM capability. **No versioning/migration infrastructure exists for this struct** — no `#[serde(default)]`, no `schema_version` tag, unlike `RemoteNode.ml_kem_768` elsewhere in the codebase which *is* `#[serde(default)]` for exactly this forward-compat reason (`directory.rs:47-48`). The load path (`serde_json::from_str(&s).ok().unwrap_or_default()`, `hs_vanguard.rs:196-204`) means a naive non-optional new required field would silently discard all existing persisted vanguard sets on next load (parse failure → empty default) rather than erroring — a real, if narrow, regression risk that must be designed around (`Option<...>` or `#[serde(default)]`, matching the `RemoteNode.ml_kem_768` precedent) if this struct is ever extended.

**Can vanguard selection produce a non-V3 relay?** Yes, unconditionally — there is no capability filter of any kind, V3 or otherwise, only the reputation/blacklist filter above.

**Would adding V3 capability require a schema migration?** Yes, in two layers: (1) `VanguardEntry`/`VanguardStore` need the field added defensively per the pattern above, and (2) more fundamentally, the *candidate source* (`NodeAd`/DHT gossip) has no `ml_kem_768` field to read from in the first place — this is the same DHT-authorization/schema gap this engagement's own `CRITICAL3_ARCHITECTURE_DECISIONS.md` already identified and explicitly deferred pending a separate ADR (Decision 2 there: *"DHT `NodeAd` should not be treated as an authoritative source for a V3-required circuit… pending the ADR"*). Vanguard selection inherits that exact same open question, unresolved, and this audit does not resolve it either.

---

## 5. Introduction circuit analysis

**Message structure.** `packet::HsMessage::Introduce1`/`Introduce2` (`packet.rs:328-367`), variable-length, self-describing (length-prefixed): `Introduce1 = [0x40][32B service_pubkey][4B len][payload]`, `Introduce2 = [0x41][8B seq][32B auth_tag][4B len][payload]`. These ride *inside* a classical `RelayPayload::Data`/Sphinx-exit payload, padded to `FIXED_CELL_PAYLOAD` — the same 1280 B constant `WireCell.payload` uses, so byte budgets coincide, but there is no discriminator/flag convention today for embedding `HsMessage` inside a `WireCell` payload (would need to be designed).

**Session keys.** Not `V3SessionKeys` — `crypto::SessionKeys` (3 fields) from the same `0x30`/`hybrid_derive_keys` handshake described in §1. `intro_point.rs` itself uses only raw `[u8;32]` keys and a BLAKE2b-256 auth tag — no session-key type at all on the relay side.

**Handshake reuse.** Not a mechanical swap. Concrete, cited differences: (a) `build_one_circuit_v3` binds every hop's transcript to a live consensus hash and fails closed if unavailable (`daemon.rs:4288-4296`); `build_hs_circuit`'s `0x30` handshake has no such binding and defers relay-certificate verification entirely. (b) Circuit-ID schemes differ in width and scope (§3, §6). (c) `build_one_circuit_v3` performs STUN/NAT hole-punching for a client return address; HS circuits deliberately skip this (`hs_circuit.rs:8`, they don't need one — reply delivery works differently, §1). (d) Intro-point protocol semantics (rate limiting, BLAKE2b auth tags, INTRODUCE1/2 ordering) are layered on top of whichever transport handshake is used and are orthogonal to which handshake that is — but no PoW challenge-response exists anywhere in the live intro-point path today (only rate limiting; `hs_v3::IntroPointPow` exists but is unwired, §10).

**Circuit ID / sequence mapping.** No clean mapping exists. `IntroCircuit.circuit_id: u32` is explicitly documented as "not shared on wire" (process-local only); the wire-visible ID is `HsSphinxCircuit.circuit_id: u32` (namespaced via `HS_CIRCUIT_ID_FLAG`). `IntroEntry.sequence: u64` is a **per-service, one-directional, INTRODUCE2-forward-only** counter baked into an application-layer auth tag — not a per-cell, bidirectional, transport-layer counter the way `WireCell.routing.sequence` is. There is no intro-circuit analogue of a persistent bidirectional sequence counter at all.

**Return traffic.** Intro circuits are functionally one-shot/forward-only: INTRODUCE1 → intro point → INTRODUCE2 → service, via the flat blind-forward mechanism in §1 (`send_hs_reply_to`), not `onion_bwd`. The client never receives a reply over the intro circuit itself — the service subsequently opens an independent rendezvous circuit to actually talk to the client (§6). This split (intro point ≠ rendezvous point, intro circuit forward-only) is itself a structural property that any V3 migration has to preserve or deliberately change, not something a generic "add a return path" fix touches.

**Structural incompatibilities (not just unimplemented):** circuit-ID width/scope mismatch; no bidirectional per-cell sequence/replay counter (only a one-directional, application-scoped one exists); two incompatible session-key models (3-field vs. 9-field, and no `onion_bwd`-equivalent backward key material at all); no frozen `WireCell`-payload framing convention for `HsMessage`; and transcript/consensus binding is entirely absent from the HS handshake trust model, which is a trust-model change, not a code change, if adopted.

---

## 6. Rendezvous circuit analysis

**Forward traffic.** Neither `SphinxPacket` nor `WireCell` — the same third, bespoke `hs_circuit.rs` onion-layering scheme as intro circuits (§1, §5), reused via `RendezvousCircuit.hs_circuit: Option<Arc<HsSphinxCircuit>>` and `RendezvousCircuitPool::build_circuit` → `build_hs_circuit`.

**Backward traffic (replies).** No `onion_bwd`. Two distinct backward mechanisms, both flat/single-layer: (1) control messages (RENDEZVOUS2/JOINED) use the same `send_hs_reply_to` blind-forward as intro circuits; (2) spliced **application data** (the actual client↔service tunnel, once RP has joined the two circuits) uses a different code path — `hs_relay.rs::handle_relay_payload`'s `RelayPayload::Data` arm, which does one `onion_encrypt(other_circuit.circuit_key, raw, None)` and a direct `socket.send_to` to the other side's address (`hs_relay.rs:263-277`) — a single symmetric re-encryption under the *other* circuit's key, not a cryptographic backward peel.

**Replay protection mapping.** None exists on the rendezvous/splice path today, and the structural gap is severe, not cosmetic: `packet::RelayCell` (the actual wire struct here) carries **only** `circuit_id: u32` and `blob: Vec<u8>` — no sequence field of any kind — and `onion_encrypt`'s nonce is freshly randomized per call (`rand::random()`), not derived/monotonic. There is nothing for `SlidingReplayWindow::check_and_insert(seq: u64)` to consume without first introducing a sequence counter into the wire format itself. `CircuitRef`/`RendezvousCircuit` similarly have no sequence state. **This means the actual client↔service data tunnel through a rendezvous point has zero replay protection today, independent of any V3 decision** — worth flagging as a live security property, not just a migration gap (§7).

**Mixing applicability.** Confirmed structurally split (see matrix, §3): ordinary intermediate-hop forwarding inside the same `hs_relay.rs` (`RelayPayload::Hop` branch, not the splice branch) already routes through the shared `mix_queue`/`MixPolicy`/`forward()` infrastructure Runtime-5 extended to V3 relay-hop forwarding — genuine, already-compatible shared infra. The RP-splice branch explicitly bypasses `forward()` with a direct `socket.send_to`. This is not simply "not yet wired up" — RP splicing is a **two-sided fan-in/fan-out** (the RP terminates two independent circuits and cross-connects them by cookie), structurally different from the single-circuit "peel this hop, forward to the next one" model `mix_queue`/`MixPolicy` was built for. A naive "route it through `forward()` too" fix doesn't obviously work without first deciding how a two-circuit splice should batch/delay (per pair? per direction? shared with ordinary single-circuit traffic?).

**Session identity / CID semantics.** Splicing is keyed by `RendezvousCookie` (`rendezvous.rs`), a single-use, rate-limited, state-machine-gated (`Waiting → Joined`, single-consumption enforced) handshake token — structurally nothing like a stable per-circuit CID. Once joined, the actual per-cell forwarding resolves by `circuit_id: u32` via `get_other_circuit()`, an **O(n) linear scan** over table entries (no index by circuit ID, only by cookie) — a scalability note as well as a structural one, since `WireCell`'s CID lookup is O(1) by design.

**Missing protocol semantics a naive "just route through the V3 pipe" plan would miss** (concrete, not merely "unimplemented"):
1. No sequence-number concept exists yet to seed either `onion_bwd`'s nonce derivation or `SlidingReplayWindow` — must be *introduced* into the wire format, not just checked.
2. RP splicing is a two-sided operation; `WireCell`/`onion_bwd`/`mix_queue` all assume one circuit's own key schedule end to end. Splicing needs an explicit "decrypt under circuit A's keys, re-encrypt under circuit B's independent keys" primitive that doesn't exist in any V3 module today.
3. Cookie-based one-time matching (rate-limited, single-consumption) has no V3 analogue — that logic has to keep living outside whatever V3 primitives get adopted.
4. Because client-side and service-side rendezvous circuits are built independently, a real deployment could splice a V3-capable circuit to a classical-only one at the same RP with no negotiation mechanism today — a genuine protocol-negotiation gap a "just swap the crypto calls" plan would silently paper over.
5. No reply-key/backward-onion derivation is tied into the splice — `onion_bwd` assumes a backward key schedule established during the forward handshake; the rendezvous flow has no such schedule to plug into without first adopting `V3SessionKeys` for HS circuit construction.

---

## 7. Security differences vs. normal V3 VPN

- **Downgrade possibility:** not a downgrade in the sense of "was V3, became classical" — hidden services were never on the V3 runtime to begin with. The real risk is a **misleading guarantee**: `config.rs:74-89`'s `require_v3` doc comment describes its effect purely in terms of `start_vpn`/general path selection and never scopes itself to exclude hidden-service traffic. A user who sets `require_v3=true` expecting "all my traffic through this client is provably post-quantum and V3-authenticated" gets that guarantee for ordinary Internet-bound VPN traffic but **not** for any `.zero` destination they visit in the same session — with nothing in the client's observable behavior (no error, no warning) that would tell them so. This is close in spirit to CLAUDE.md's invariant #6 ("never downgrade silently") even though it isn't technically a downgrade of an established connection — it's an undocumented scope gap in what a security-relevant flag promises.
- **Classical cryptography remaining:** narrower than "HS is all classical." The per-hop *encryption/KEM* is already PQ-hybrid (X25519 + ML-KEM-768). What's genuinely absent is **authentication**: relay hops are never verified against the directory/consensus (`0x31` deferred), and there is no transcript binding at all. This is arguably the more serious of the two, since it means a hidden-service circuit today trusts whichever key a peer self-asserts during the handshake, with zero certificate-style binding to a vetted relay identity — a materially different (and more open) trust model than the general V3 path's fail-closed consensus-transcript binding.
- **Metadata / timing leakage:** the RP-splice and intro/rendezvous control-reply paths bypass Poisson mixing entirely (§6), while ordinary hop-forwarding in the same subsystem is mixed. This is a genuine, structural timing side-channel specifically at the two points where forward/reply traffic pivots (intro-point reply, RP splice) — not present in the general V3 path where every relay hop mixes uniformly.
- **Replay exposure:** the rendezvous-splice data path (the actual client↔service tunnel) has no replay protection whatsoever (§6) — a live gap today, independent of any V3 decision.
- **Missing transcript binding / missing capability validation:** both confirmed absent (§3, §5). Vanguard selection specifically has no capability filter of any kind, V3 or otherwise (§4) — any relay meeting only the reputation/blacklist bar can be selected as a guard/L2/L3 vanguard.
- **Unauthenticated relay selection:** confirmed — `HsHopSpec::unauthenticated` is used at every call site found in this audit; the authenticated variant has zero callers.
- **Logging/privacy issue found (concrete, live, independent of V3):** `hs_relay.rs:73-78` logs a circuit ID directly to stderr —
  ```rust
  eprintln!("[{}] [hs] IntroduceRegister service={} circuit={}", bind, hex::encode(&service_pubkey[..4]), cid);
  ```
  Circuit IDs are explicitly on CLAUDE.md's forbidden-telemetry list ("client IPs… destination addresses or ports… circuit IDs… session keys"). This is a genuine, present-day CLAUDE.md violation, unrelated to any migration decision — flagged here per this audit's brief but **not fixed**, per the read-only instruction. `hidden_service.rs` also logs the service's own `.zero` domain name on identity load/save/publish (lines 100-102, 127, 216-219) — not on CLAUDE.md's explicit forbidden list, but worth noting as service-identity metadata reaching stderr.

---

## 8. ADR / specification support

**Can hidden-service V3 migration be implemented entirely from existing ADR/spec material? No.**

**What exists and what it actually authorizes:**

- **ADR 0016** (`document/decisions/0016-phase-8-mtu-exit-hardening-and-hidden-services.md`) and **architecture §13/§14** (`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`) govern: the `.zero` self-authenticating address format (§13.1), the descriptor format including blinding/HSDir placement (§13.2), the connection-flow *protocol steps* (§13.3 — INTRODUCE1/2, RENDEZVOUS1/2, cookie splicing), vanguard topology and pool sizes/rotation (§13.4), intro-point DoS defenses including PoW and credential-gating (§13.5), and the DHT namespace (§14). **None of this specifies, mandates, or forbids which transport/cell format, handshake engine, or session-key type carries that traffic.** It's a protocol-semantics and topology spec, not a transport-layer one.
- **Architecture D-10** (§0.3): *"Hidden services and .zero DNS moved from 'deferred' to frozen… They are already implemented. Freezing the formats you have is cheaper than redesigning them."* Architecture §13's own header: *"a working implementation exists (intro circuits, rendezvous, vanguards, descriptor v3). Freezing what you have is cheaper and safer than redesigning it."* This is real, explicit, textual backing for treating the *existing* implementation (as audited in §1, including its own independent PQ-hybrid handshake) as an intentional, sanctioned architectural decision — not an oversight. It places hidden-service formats in the same **Frozen tier** (§0.2: "breaking change requires v4") as cell geometry, handshake structure, and transcript construction.
- **Critical tension the architecture does not resolve:** D-10/§13 was written to freeze *what existed at the time* — the classical-onion, `0x30`-hybrid-handshake, `RelayCell`-framed implementation this audit traced in §1. The `require_v3`/`WireCell`/`V3SessionKeys`/`mix_queue`-for-V3/`SlidingReplayWindow`-for-V3 runtime layer was built **afterward**, across this engagement's own Runtime-2 through Runtime-5 phases. No document — not the architecture doc, not any of the 26 ADRs, not `spec/wire.md`, not `spec/handshake.md` — states whether "hidden services are frozen" was meant to freeze them *against ever adopting* the later V3 runtime layer, or simply meant "the protocol-level design (address format, vanguard counts, connection-flow steps) is settled" while leaving the transport underneath open to a later, additive upgrade. Both readings are textually defensible; nothing resolves which one is intended.
- **`spec/wire.md` §5** (the frozen packet-type registry) already reserves `0x0D INTRO` / `0x0E RENDEZVOUS` inside the `WireCell` type registry — meaning the frozen wire-constants layer *anticipated* V3-native hidden-service cells at some point. But unlike `KEEPALIVE` (§5.1) or `CONSENSUS_REQ`/`CONSENSUS_RESP` (§5.2/§5.3), **no payload-layout subsection was ever written for `INTRO`/`RENDEZVOUS`** — the type bytes exist, the framing doesn't. `spec/vectors/` (the normative test-vector directory) has no `intro`/`rendezvous`-named vector file, confirming this was never carried to completion. Per `spec/wire.md`'s own rule — *"Adding a value to this table requires an ADR"* — the two type bytes are already reserved, but actually defining their payload layout still needs one.
- **No ADR addresses:** (a) whether `require_v3=true`'s guarantee scope includes or excludes hidden-service traffic; (b) how RP splicing (a two-circuit cross-connect) should be handled by primitives (`mix_queue`, `onion_bwd`, `SlidingReplayWindow`) that assume a single circuit's own key schedule end to end; (c) what CID scheme hidden-service circuits should use if migrated (keep the 32-bit flag-namespaced scheme, adopt V3's 8-byte `cid`, or something else); (d) whether/how relay authentication (`0x31`, deferred to an unspecified "Release 11") should be wired into the HS handshake, and whether that requires HS circuits to resolve intro/RP relay identity through the same consensus/certificate path the general V3 path requires — a trust-model change, not just a code change; (e) whether `VanguardEntry`/`VanguardStore` should gain a V3-capability field, and if so, whether vanguard candidate sourcing needs to move off `NodeAd`/DHT-gossip onto the consensus/directory model first (the same DHT-authorization question `CRITICAL3_ARCHITECTURE_DECISIONS.md` already left open for the general case, §4 above).

**Classification of each unresolved item:**

| Item | Classification |
|---|---|
| Wire payload layout for `WireCell`-framed `INTRO`/`RENDEZVOUS` (discriminator/flag convention inside `WireCell.payload`) | **ARCHITECTURAL DECISION REQUIRED** — `spec/wire.md` itself requires an ADR to complete a reserved-but-undefined type |
| Whether HS circuits adopt `V3SessionKeys`/`handshake_engine` in place of the existing `0x30` hybrid handshake | **ARCHITECTURAL DECISION REQUIRED** — a genuine policy call between "keep the already-PQ frozen HS handshake" and "unify under the general V3 runtime" |
| Relay authentication (`0x31` cert verification) for HS hops | **RUNTIME INTEGRATION**, contingent on the item above — the `0x31` mechanism already exists in the general runtime; wiring it into HS's flow is mechanical once the handshake-unification decision is made, but the decision itself is separate |
| RP-splice handling under `mix_queue`/`onion_bwd` (two-circuit cross-connect primitive) | **ARCHITECTURAL DECISION REQUIRED** — no existing V3 module models cross-circuit splicing; this needs new design, not adaptation |
| Introducing a sequence counter into `RelayCell`/`RendezvousCircuit` (prerequisite for any replay protection on the splice path) | **SECURITY FIX** — this is arguably needed independent of any V3 decision, since the splice path has zero replay protection today (§6, §7); it should not wait on the broader migration question |
| CID scheme for HS circuits if migrated (keep 32-bit flagged, adopt V3's 8-byte `cid`, or new) | **ARCHITECTURAL DECISION REQUIRED** |
| `VanguardEntry`/`VanguardStore` gaining a V3-capability field | **MECHANICAL**, once the field-addition pattern is followed (`Option<...>`/`#[serde(default)]`, matching `RemoteNode.ml_kem_768`'s precedent) — but contingent on the candidate-sourcing question below |
| Vanguard candidate sourcing moving from `NodeAd`/DHT to consensus/directory data | **ARCHITECTURAL DECISION REQUIRED** — this is the same open DHT-authorization question this engagement already deferred for the general case; it is not this audit's place to resolve it either |
| Explicitly scoping `require_v3`'s documented guarantee (does it cover HS traffic or not) | **ARCHITECTURAL DECISION REQUIRED**, with a low-cost **SECURITY FIX** component available immediately regardless of the larger decision: the doc comment in `config.rs` could be corrected today to state explicitly that it does not cover hidden-service circuits, closing the "silent" gap in user expectations without waiting on anything else |
| Intro-point PoW / credential-gating (already authorized by ADR 0016, unimplemented in the live path) | **RUNTIME INTEGRATION** — no new ADR needed, `hs_v3::IntroPointPow` already exists and just needs wiring into `hs_relay.rs`'s live INTRODUCE1 handling, if/when prioritized |
| `hs_relay.rs:73` circuit-ID logging (CLAUDE.md violation) | **SECURITY FIX**, immediately actionable, unrelated to any V3 decision |

---

## 9. Migration options

Evaluated on: security, compatibility, complexity, backward compatibility, persisted state, wire compatibility, deployment impact, DirAuth dependency, testing burden.

**Option A — keep hidden services classical permanently.**
- Security: no improvement to the gaps in §7 (unauthenticated relays, no transcript binding, unmixed splice path, no splice replay protection) — but none of those gaps are *worsened* by staying classical, and the existing PQ-hybrid handshake already provides KEM-level post-quantum protection.
- Compatibility: trivially compatible — this is the status quo, and it has explicit architectural backing (D-10, §13's freeze).
- Complexity/testing burden: zero, nothing changes.
- Backward/persisted-state/wire compatibility: unaffected.
- Deployment impact: none.
- DirAuth dependency: none (this is precisely because HS hops are never authenticated against DirAuth-issued certificates today — a security gap and a deployment-simplicity property at the same time).
- **Caveat:** does not close the `require_v3` scope-honesty gap (§7, §8) unless paired with the low-cost doc-comment fix noted in §8.

**Option B — add optional V3 hidden-service operation (additive, non-breaking).**
- Security: closes the authentication/transcript-binding/mixing/replay gaps for users who opt in, without forcing every deployment through an untested new path immediately.
- Compatibility: high — old and new HS circuits could coexist during a transition, consistent with the architecture's own "no breaking redesign, 2026→2031" framing (§1 front matter, quoted in `CRITICAL3_ARCHITECTURE_DECISIONS.md`).
- Complexity: substantial — every structural gap in §3/§5/§6 (session-key type, CID scheme, splice primitive, sequence counters, `WireCell` HS-message framing) needs a real design, not a flag flip.
- Backward compatibility: preserved by construction (additive).
- Persisted state: `VanguardEntry`/`VanguardStore` need the defensive-field-addition pattern from §4.
- Wire compatibility: needs the `spec/wire.md` §5 payload-layout ADR for `0x0D`/`0x0E` (§8).
- Deployment impact: moderate — requires V3-capable relays to also serve as intro/rendezvous/vanguard nodes, which circles back to the same relay-publication gap `CRITICAL3_ARCHITECTURE_DECISIONS.md` already found for the general case (no production code publishes `ml_kem_768` on the consensus channel at all, Decision 3 there).
- DirAuth dependency: yes, if relay authentication is adopted (§8) — a new dependency HS didn't have before.
- Testing burden: high — this engagement's own established bar ("capture two consecutive links, payload bytes must differ in >99% of positions," CLAUDE.md) plus new splice-specific tests for the two-circuit cross-connect primitive.

**Option C — make hidden services require V3 when `require_v3=true`.**
- Security: strongest option on paper — closes every gap in §7 for any user who has already opted into `require_v3`.
- Compatibility: **poor**, directly on the evidence gathered here — this would mean *no* `.zero` address is reachable at all under `require_v3=true` until every structural gap in §3/§5/§6 is closed (splice primitive, sequence counters, CID scheme, relay authentication, wire framing), none of which exist today. Given `require_v3` already hard-fails circuit construction rather than falling back (by design, per C3-5/6/7), this would be a hard, user-visible feature removal for any current `require_v3=true` user who also uses hidden services, until the full migration lands.
- Complexity: highest of the four — it presupposes Option B's entire design is done, tested, and correct, then additionally requires deciding whether `require_v3` should fail closed on `.zero` traffic specifically or be split into two independently-settable flags (general-VPN V3 requirement vs. HS V3 requirement).
- Backward compatibility: breaks existing `require_v3=true` + hidden-service users at the moment of cutover, unless carefully staged.
- Persisted/wire/DirAuth/testing: same or greater burden than Option B, plus a hard cutover risk CLAUDE.md's own governing principles caution against ("delete the path you replaced" is about *replacing*, not about breaking users mid-flight without a transition).
- **This option is not supported by current evidence as a near-term move** — it requires Option B's design work to exist first, tested and observed in production, before it could be safely adopted as a `require_v3` behavior.

**Option D — define a separate V3 hidden-service protocol/profile.**
- Security: comparable to Option B if done well; the "separate profile" framing makes the two-circuit splice primitive and the HS-specific CID/sequence scheme easier to design cleanly (not constrained to reuse the exact general-VPN primitives verbatim) at the cost of more new code overall.
- Compatibility: the reserved-but-unfinished `0x0D`/`0x0E` wire types (§8) are the one piece of textual runway that points specifically toward this option — the spec's own frozen registry already carved out space for it.
- Complexity: comparable to or greater than Option B, since a "separate profile" still needs all the same primitives (splice, sequence counters, session keys, relay auth) — it's a scoping choice about how much gets shared with the general V3 runtime vs. built fresh for HS, not a shortcut around the underlying design work.
- Backward/persisted/wire/DirAuth/testing burden: comparable to Option B.

**Recommendation.**

The evidence supports a clear split verdict rather than a single number:

- **Option A is already the architecturally-sanctioned status quo** (D-10, §13's explicit freeze) — this is not a policy recommendation invented by this audit, it is what the governing architecture document already states, mirroring exactly how `CRITICAL3_ARCHITECTURE_DECISIONS.md` handled its own Question 4 (L4FullMix retirement: "not this plan's policy recommendation, it is what ADR 0014 and the architecture already state"). No implementation work is required to keep Option A; the one low-cost action available immediately is correcting `require_v3`'s doc comment to state its actual scope (§8), which is a documentation fix, not an architectural one.
- **Options B/C/D all require new ADR-level decisions this audit cannot make on the architecture's behalf** — specifically the wire-payload layout for `0x0D`/`0x0E`, the RP-splice cross-circuit primitive, the CID scheme choice, and the relay-authentication/trust-model question. None of the 26 existing ADRs, the architecture document, or `spec/` resolves any of these. Recommending B over D (or vice versa) without that groundwork would be choosing based on convenience, which this audit was explicitly told not to do.
- Given the freeze language in §13/D-10 explicitly praises *not* redesigning what already works, and given Option C's compatibility cost is severe until B's or D's design work is complete, **if and when the project decides to close the `require_v3` scope gap, Option B (additive, non-breaking) is the shape most consistent with the architecture's stated "no breaking redesign" philosophy** — but this audit stops short of recommending B outright as the final answer, because the specific primitives it would need (see complexity row) are exactly the ones no ADR currently defines.

**Final verdict for this section: ARCHITECTURAL DECISION REQUIRED.** The architecture does not provide enough evidence to choose definitively among B, C, and D — only to rule out C as a near-term move and to confirm A is already sanctioned as a valid baseline.

---

## 10. Dead-code implications

No deletion is recommended or performed here (read-only audit). Mapping:

| Current code | Migration decision it depends on | Proof requirement before deletion | Eventual deletion candidate? |
|---|---|---|---|
| `hs_v3::VanguardManager`/`VanguardNode` (`hs_v3.rs:142-232`) | **None** — already fully superseded by `hs_vanguard::HsVanguardManager`, independent of any Runtime-6 decision | Confirm zero call sites outside its own `#[cfg(test)]` module (already done by this audit's agent) | **Yes, now** — this is a pre-existing dual-path violation of CLAUDE.md's own "delete the path you replaced" rule, unrelated to hidden-service V3 migration |
| `hs_v3::IntroPointPow` (`hs_v3.rs:238-289`) | Product decision: is intro-point PoW being adopted, per ADR 0016 §13.5's authorization? | Either wire it into `hs_relay.rs`'s live INTRODUCE1 path with tests, or record an explicit decision to drop PoW defense | Not yet — ADR 0016 already authorizes this, it's simply unimplemented in the live path, not obsolete |
| `hs_circuit.rs`'s `0x30`/`hybrid_derive_keys` handshake, `crypto::SessionKeys` | Whether HS circuits migrate to `V3SessionKeys`/`handshake_engine` (§8, Options B/D) | A full parity/security test suite (this engagement's own established bar: two-link capture, >99% differing payload bytes) demonstrating the replacement is at least as strong, plus a production observation period — mirroring `CRITICAL3_ARCHITECTURE_DECISIONS.md`'s own "observe for at least one rotation cycle" pattern for its analogous recommendation | Only after a V3 HS path exists, is tested, and has run in production — not before, and not as part of Runtime-6 itself |
| Classical `RelayCell`/`RelayPayload` HS framing | Whether `0x0D`/`0x0E` gets a real `WireCell` payload layout (§8) | Spec ADR + `spec/vectors/` test vectors + interop tests | Only after full cutover, same caveat as above |
| `hs_relay.rs`'s rendezvous-splice `socket.send_to` bypass of `mix_queue` | **Independent of V3 migration** — a live security-property question (should splice traffic be mixed/replay-protected at all?), not itself dead code | A security review determining whether cookie-based splice traffic needs the same timing/replay protection as ordinary hop traffic | N/A — not dead code, a live gap (§6, §7) |

---

## 11. Summary and recommended next phase

Hidden-service circuits run on a self-contained, independently-evolved subsystem with its own already-post-quantum (but not V3-runtime) handshake, its own onion format, its own circuit-ID scheme, and its own replay/mixing story that is *partially* — not accidentally, but by genuine shared-code-reuse in the ordinary-hop-forwarding case — aligned with the V3 runtime's mixing infrastructure. The `require_v3` bypass is architectural and rooted in the architecture document's own explicit decision to freeze the existing implementation (D-10, §13) rather than an oversight, but that freeze predates the `require_v3`/`WireCell`/`V3SessionKeys` runtime layer this engagement built afterward, and no document reconciles the two. Genuine, protocol-level (not merely implementation-level) structural incompatibilities exist at every layer this audit checked: session-key type, CID width/scope, onion format, backward-path mechanism, and — most acutely — the RP-splice two-circuit cross-connect, for which no existing V3 primitive has an analogue.

Two findings stand apart from the broader migration question and are actionable **independent of any architectural decision**: (1) the rendezvous-splice data path has zero replay protection today, a live security gap; (2) `hs_relay.rs:73` logs a circuit ID in violation of CLAUDE.md's forbidden-telemetry list. Neither requires resolving Options A–D first.

**Recommended next implementation phase (contingent on the architectural decisions in §8, not something this audit authorizes on its own):**
1. Draft the ADR(s) this audit identifies as missing — most urgently the `require_v3` scope statement (cheapest, most valuable, resolves the "silent gap" concern immediately) and the RP-splice cross-circuit primitive design (hardest, blocks everything else in Options B/C/D).
2. Independent of that ADR work, consider the two live gaps above (splice replay protection, circuit-ID logging) as their own, much smaller, self-contained follow-up — they don't require any V3-migration decision to fix.
3. Do not begin Runtime-6 implementation until at minimum the `require_v3`-scope and RP-splice-primitive ADRs exist — implementing against undefined primitives here would repeat the exact failure mode CLAUDE.md's own governing rules warn against ("a fast path that skips a security property is the defect class that produced TCP-bypasses-Sphinx").

---

## FINAL VERDICT

**ARCHITECTURAL DECISION REQUIRED**

Not READY FOR IMPLEMENTATION: the RP-splice cross-circuit primitive, the `WireCell` payload layout for `0x0D`/`0x0E`, the HS CID scheme, and the `require_v3` scope statement are all genuinely undefined, not merely unimplemented, and none of the 26 existing ADRs, the architecture document, or `spec/` resolves them.

Not INCOMPATIBLE WITH V3 — REQUIRES REDESIGN: too strong a verdict on the evidence — ordinary hop-forwarding already shares real, working infrastructure with the V3 runtime (`mix_queue`/`MixPolicy`), and the per-hop crypto is already post-quantum. The gaps are specific and enumerable (§3, §8), not evidence of fundamental incompatibility.
