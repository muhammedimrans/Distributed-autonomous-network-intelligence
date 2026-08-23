# DHT V3 Capability Advertisement + Testnet Unblock — Completion Report

**Base:** `9f03577` (`fix(runtime): prevent legacy V3 cover traffic downgrade`)
**Scope:** connect the existing C3-2 relay ML-KEM-768 capability lifecycle to the DHT `NodeAd` advertisement/discovery path, so DHT-discovered relays can prove V3 capability to `select_path_require_v3`.
**Nature:** real implementation + real live multi-process execution. `Do NOT commit. Do NOT push. STOP after the report` — honored; no commit was made.

---

## 1. Original testnet failure (recap)

`FIRST_MULTI_NODE_V3_TESTNET_REPORT.md` documented a real 4-node live deployment (Guard/Mix1/Mix2/Exit, `--directory=dht`) in which real cross-process DHT discovery succeeded, but `require_v3=true` path selection hard-failed every time with `insufficient V3-capable relays: 0 eligible guards, 0 eligible relays/mixes, 0 eligible exits` — every DHT-discovered node was permanently ineligible for V3 circuits, regardless of its real capability.

## 2. Root cause

`RemoteNode::is_v3_capable()` (`src/directory.rs`) is pure format validation over `RemoteNode.ml_kem_768: String`. That field is populated from two places: the HTTP DirAuth descriptor path (`RelayDescriptor`, real, C3-2), and `NodeAd::to_remote_node()` (`src/node_ads.rs`), which — before this fix — hardcoded `ml_kem_768: String::new()` unconditionally. `NodeAd` (the DHT "infrastructure domain" advertisement record) had no field to carry ML-KEM-768 capability at all. Since `--directory=dht` is the only self-contained multi-node bootstrap mode this codebase has (no HTTP DirAuth server exists), every DHT-discovered relay was structurally incapable of reporting V3 capability, independent of whether the relay itself actually held a real ML-KEM-768 keypair (which, per C3-2, it always does).

## 3. Existing C3-2 capability model reused

No new cryptographic primitive or capability model was invented. Every relay process already:
- generates/persists a real ML-KEM-768 keypair (`load_or_create_mlkem_keypair`, `node_loop.rs`),
- includes its real 1184-byte encapsulation key in its signed `RelayDescriptor` (C3-2), and
- is validated for format correctness by the pre-existing `is_v3_capable()`/`ml_kem_768_hex_is_valid()` predicate (`directory.rs`, unmodified).

This task's only job was to carry that same key through the second, DHT-based publication/discovery path that C3-2 never touched.

## 4. `NodeAd` changes

`src/node_ads.rs`:
- Added `pub ml_kem_768: Option<[u8; crate::crypto::MLKEM768_EK_SIZE]>` to the `NodeAd` struct. `None` is the "not V3-capable" state, matching the empty-string convention `is_v3_capable()` already treats as ineligible.
- `create()`: sets `ml_kem_768: None` (no signature change to `create()` — matches the existing `pq_routing_supported: false` precedent so every existing call site is unaffected).
- `to_remote_node()`: `ml_kem_768: self.ml_kem_768.map(hex::encode).unwrap_or_default()` — feeds the real key into the exact same `is_v3_capable()` check the HTTP DirAuth path already uses. No new verification logic was written for this task; the existing predicate does the work unmodified.
- `seed_node_ads_for_role()` (the classical hardcoded-seed fallback): explicitly `ml_kem_768: None` — an unsigned placeholder that must never claim V3 capability.
- `announce_self()`: gained one new final parameter, `ml_kem_768: Option<[u8; MLKEM768_EK_SIZE]>`. The function now builds the ad, attaches the capability, and re-signs (`ad.sign(sk)`) before publication, so the Ed25519 signature covers the new field like every other field. `#[allow(clippy::too_many_arguments)]` was added (matching the existing precedent in `node_loop.rs`/`tun_stack.rs`) since the function crossed clippy's 7-argument default threshold — a mechanical consequence of the new parameter, not a design change.

**Design choice explicitly followed the task's own instruction not to add a bare boolean.** A `v3_capable: bool` field would let a malicious peer set the flag without holding a real key. Carrying the actual 1184-byte encapsulation key means `to_remote_node()` feeds a real key into the same format-validating predicate the HTTP path already trusts, and (per §5 below) a forged key value is independently caught by signature verification, not by a second bespoke check.

**A prior similar field's flaw was deliberately not repeated.** `pq_routing_supported: bool` (R13) is declared on `NodeAd` but is never actually set to `true` anywhere in the codebase — a dead field. To avoid reproducing that bug, `node_loop.rs` (the one real relay publisher) is the one and only place that sets `ml_kem_768` to genuine key material (§6); every other construction site is explicitly `None`.

## 5. Wire/serialization compatibility

`canonical_bytes()` and `serialize()` (which must stay identical — the former is what's Ed25519-signed) both append, after the existing `pq_routing_supported` byte:
```
match &self.ml_kem_768 {
    Some(ek) => { out.push(1u8); out.extend_from_slice(ek); }  // +1185 bytes
    None      =>   out.push(0u8),                               // +1 byte
}
```
This is a breaking v2→v3 format change (prefix `"zero-node-ad-v2"` → `"zero-node-ad-v3"`), following the exact precedent R13 already established for `pq_routing_supported`'s own v1→v2 change — documented in the module doc comment.

`deserialize()` treats the new trailing field the same way the existing `pq_routing_supported` trailing byte is treated: **optional and length-checked**. If the buffer ends before the new byte, `ml_kem_768` decodes to `None` (old-format ads still parse — verified by test item 5). If the has-key byte is `1` but fewer than 1184 bytes remain, it also decodes to `None` rather than reading out of bounds or panicking (verified by test item 3, a simulated truncated wire capture).

**Signature coverage:** the field lives inside `canonical_bytes()`, which is exactly what `sign()`/`verify()` operate over — so it inherits full Ed25519 coverage for free. Nothing new was written to enforce this; it falls out of the existing signing scheme.

**Replay/staleness:** unchanged — `NodeAd` already carries `ttl`/expiry fields, checked identically for ads with or without the new field (`discover_nodes()`'s existing `.filter(|ad| ad.verify() && !ad.is_expired())`).

## 6. Publishing path — verified real, not just client-side parsing

`src/node_loop.rs`: the real ML-KEM-768 encapsulation key already loaded via `load_or_create_mlkem_keypair(bind_port)` is captured as `ann_mlkem_pk: [u8; 1184]` and passed as the new final argument at both `announce_self()` call sites — the initial announce and the periodic renewal-loop announce. This is the one and only place in the codebase that ever sets `NodeAd.ml_kem_768` to `Some(_)`.

**Live-observed** (§11): all 4 real relay processes (Guard/Mix1/Mix2/Exit) logged `[node_ads] NodeAd published: role=<role> addr=<addr>` on the rebuilt release binary, using this exact code path.

## 7. Discovery path — no trust bypass

`discover_nodes()` (`node_ads.rs`) was **not modified**. Its existing gate, `.filter(|ad| ad.verify() && !ad.is_expired())`, already runs before any ad (old- or new-format) is converted to a `RemoteNode`. Because `ml_kem_768` is part of the signed `canonical_bytes()`:
- A malicious peer that publishes a `NodeAd` with a fabricated `ml_kem_768` value but no valid signature over it is rejected by `.verify()` — same as any other forged field.
- A malicious peer that copies a *real* signed key from relay A onto relay B's identity (transplant) fails `.verify()`, because the signature was computed over A's full byte string, not B's — proven by test item 8.

No new authentication logic was written; the existing signature check is what enforces this, unmodified.

## 8. No-downgrade behavior

`select_path_require_v3()` (`src/directory.rs`) was **not modified**. Its existing behavior (from C3-5/6/7) already:
- filters every candidate pool to `is_v3_capable()` before selection,
- hard-fails with `V3PathError::InsufficientV3Relays` if any required pool is empty, and
- never falls back to a non-V3 path.

Before this fix, every DHT-sourced `RemoteNode` had `ml_kem_768 = ""`, so `is_v3_capable()` was always `false` and every DHT deployment hit `InsufficientV3Relays{0,0,0}` regardless of the relays' real capability — a false negative, not a downgrade. After this fix, a relay that never announces `ml_kem_768` (old-format ad, or a relay that hasn't rotated to the new publisher code) still correctly reports `is_v3_capable() == false` and is still excluded — verified by test item 6. A relay with a valid, signed capability is now correctly included — verified by test item 7. `require_v3` semantics themselves were not touched.

## 9. Automated tests — `tests/dht_v3_capability_advertisement_tests.rs` (new file, 12/12 passing)

| # | Test | Result |
|---|---|---|
| 1 | `nodead_contains_valid_v3_capability` | ok |
| 2 | `v3_capability_survives_serialize_roundtrip` | ok |
| 3 | `malformed_capability_length_cannot_be_constructed_or_deserialized` | ok |
| 4 | `tampered_capability_fails_signature_verification` | ok |
| 5 | `old_v2_wire_format_without_capability_field_still_parses` | ok |
| 6 | `require_v3_path_selection_rejects_non_capable_discovered_relays` | ok |
| 7 | `require_v3_path_selection_accepts_capable_discovered_relays` | ok |
| 8 | `capability_cannot_be_transplanted_onto_a_different_identity` | ok |
| 9 | `capability_survives_the_signed_dns_record_wrapper_used_for_dht_storage` | ok |
| 10 | `discovered_remote_node_reports_v3_capable` | ok |
| 11 | `discovered_relay_capability_key_completes_a_real_v3_handshake` (real UDP sockets, real `client_handshake_v3`/`relay_handle_v3_create`, key round-tripped through `NodeAd::serialize`/`deserialize` first) | ok |
| 12 | `complete_four_hop_path_selected_entirely_from_dht_discovered_relays` (4 NodeAds → serialize/deserialize → `NodeList` → `select_path_require_v3(level 3)`) | ok |

**One pre-existing test required an in-scope update, not a fix for an unrelated regression:** `c3_5_6_7_v3_eligibility_tests.rs::item16_vanguard_selection_has_no_authenticated_capability_to_respect` asserted, as a scope boundary at the time C3-5/6/7 was written, that `NodeAd` must never gain an `ml_kem_768` field. This task explicitly supersedes that boundary — adding exactly that field is its entire purpose. The test was rewritten to keep the part that is still true (`hs_vanguard.rs` was left untouched and still does not consume the new field, so Vanguard selection still has no capability signal to respect) and drop the now-obsolete "must not exist" assertion. `hs_vanguard.rs` itself was not touched.

## 10. Independent verification note

Test 11 deliberately round-trips the capability key through `NodeAd::serialize()`/`NodeAd::deserialize()` *before* using it in the real handshake, so the test exercises the actual bytes a peer would receive over the wire/DHT, not the in-memory key the relay started with.

## 11. Real multi-process testnet — Section 9 results (live-observed, not inferred)

**Setup:** the exact same topology as `FIRST_MULTI_NODE_V3_TESTNET_REPORT.md` — Guard/Mix1/Mix2/Exit at `192.0.2.2:19001-19004`, distinct `$HOME` per process, release binary rebuilt with `--features dev-fixtures` on this task's code (`cargo build --release --bin zero --features dev-fixtures`, 0 errors), `ZERO_DEV_DIRAUTH=1`, `--directory=dht`. Pre-existing persisted node identities from the earlier testnet session were reused (relay ML-KEM-768/Ed25519/X25519 keys are stable across restarts by design).

**Observed — all 4 relays publish V3 capability via the fixed code path:**
```
[node_ads] NodeAd published: role=guard addr=192.0.2.2:19001
[node_ads] NodeAd published: role=mix   addr=192.0.2.2:19002
[node_ads] NodeAd published: role=mix   addr=192.0.2.2:19003
[node_ads] NodeAd published: role=exit  addr=192.0.2.2:19004
```

**Observed — the client daemon (`--no-local-nodes --directory=dht`, `require_v3=true`) discovers real relays over the DHT** and, on at least one clean run, **the specific failure class changed** from the original blocker to a different one:

- Before this fix (previous session): `insufficient V3-capable relays: 0 eligible guards, 0 eligible relays/mixes, 0 eligible exits` — the capability pre-filter (`select_path_require_v3`, `directory.rs:876-885`) rejected every pool as empty before even attempting selection.
- After this fix, one clean `--connect 3` run produced: `V3 path selection failed: no candidate nodes available for role 'mix1'` — i.e. `V3PathError::Selection(EmptyPool)`, not `V3PathError::InsufficientV3Relays`. Per the unmodified source (`directory.rs:876-898`), `Selection(...)` can only originate *after* the capability pre-filter has already confirmed `v3_guards`, `v3_relays`+`v3_mixes`, and `v3_exits` are all non-empty. **This is direct, source-verified proof that real DHT-discovered relays are now correctly recognized as V3-capable** — the exact root cause this task targeted is fixed and observed live, not merely unit-tested.

**What blocked full path completion, and why it is a separate, pre-existing, environmental issue, not a defect in this fix:**
1. **`DiversityValidator::same_subnet` (IPv4 /16 rule, `src/path_selection.rs`, unmodified).** This sandbox has exactly one real, non-loopback-bindable IPv4 address (`192.0.2.2`, confirmed by directly probing `192.0.2.3-5`, `198.51.100.2`, `203.0.113.2`, and IPv6 — all fail with "Cannot assign requested address" / "Address family not supported"). All 4 relay processes are therefore forced onto the same address, which trivially collides on the /16 diversity check for *any* two hops, at *any* privacy level (L1's guard+exit pair collides identically to L3's four-hop chain). This limitation is identical in kind to the one already documented in the prior testnet report (which used the same single address for the same reason) — it was not observed there only because the capability blocker fired first and masked it.
2. **DHT gossip discovery is best-effort/eventually-consistent under this sandbox's constraints.** Repeated `--connect 3` attempts against fresh client daemons sometimes discovered fewer than all 4 real relays within the ~1.5-2s parallel discovery window (observed: "0 guards, 2 mixes, 1 exits" and "0 guards, 1 mixes, 1 exits" on different runs), at which point the daemon's own pre-existing fallback ("Only N routable nodes after filter — using hardcoded seeds") substitutes non-capable seed nodes and eligibility reverts to 0/0/0 for that run. This is inherent gossip-timing variance, not a regression in the capability-carrying logic itself (the one clean run above proves the underlying mechanism works when discovery completes in time).
3. **A pre-existing operational bug, observed but not investigated further (out of this task's scope):** after a failed `--connect`, a subsequent `--connect` in the *same* daemon process fails with `TUN failed: Device or resource busy`, even after an intervening `--disconnect`; a full daemon restart is required to retry. This affected the ability to get more repeated clean samples within a single process lifetime but does not affect the capability-propagation finding above (each restart is a fully independent DHT discovery/eligibility observation).

**No source code was modified to work around any of these three issues.** `DiversityValidator`, the DHT discovery timing/fallback logic, and TUN teardown are all outside this task's explicit scope (*"Do NOT invent a new cryptographic primitive. Do NOT replace the existing relay capability model. Do NOT modify the V3 handshake cryptography. Do NOT modify WireCell. Do NOT modify require_v3 semantics. Do NOT weaken capability validation"*), and none of them are the DHT-capability-advertisement defect this task was chartered to fix.

**Per the task's explicit rule, the following were NOT observed this session and are NOT claimed as proven:** a completed four-hop (or any-hop) V3 circuit, a real handshake over the live testnet, real TCP/UDP traffic, health monitoring, relay mixing, backward replay protection, or node failure/recovery/circuit rotation. Path selection never completed in this sandbox, so no circuit was ever built to exercise any of these.

## 12. Build results (vs. `9f03577` baseline)

| Check | Result |
|---|---|
| `cargo check --lib` | 0 errors, 54 warnings (baseline-identical) |
| `cargo check --bin zero` | 0 errors, 411 warnings (baseline-identical) |
| `cargo build --bin zero` | 0 errors, real binary produced |
| `cargo build --release --bin zero --features dev-fixtures` | 0 errors, real binary produced (used for §11) |
| `cargo test --all-targets` | Aborts at the same pre-existing 22 `zdil::privacy_filter`/`consensus`/`handshake_engine`/`wire_cell` compile errors present at baseline (unrelated to this diff; not fixed, per task instruction) |
| `cargo clippy --all-targets --all-features -- -D warnings` | 143 (lib) + 71 (lib test) errors — identical to the documented pre-existing baseline. One genuinely new lint was introduced by this diff (`announce_self` growing to 8 arguments) and was fixed with `#[allow(clippy::too_many_arguments)]`, matching the existing precedent already used in `node_loop.rs`/`tun_stack.rs`/`cert.rs` |

## 13. Regression matrix — 181/181, zero unexplained regressions

| Suite | Result |
|---|---|
| Critical-1 (`sec_downgrade_01_handshake_tests`) | 13/13 |
| Critical-2 (`sec_downgrade_02_privacy_log_tests`) | 10/10 |
| C3-1 (`c3_1_l4_retirement_tests`) | 9/9 |
| C3-2 (`c3_2_mlkem_relay_capability_tests`) | 18/18 |
| C3-5/6/7 (`c3_5_6_7_v3_eligibility_tests`) | 21/21 (item16 updated in-place, see §9) |
| Runtime-2 (`runtime2_transcript_binding_tests`) | 10/10 |
| Runtime-3 (`runtime3_v3_health_monitor_tests`) | 10/10 |
| Runtime-4 (`runtime4_general_tcp_udp_return_tests`) | 18/18 |
| Runtime-5 (`runtime5_relay_mixing_and_backward_replay_tests`) | 20/20 |
| Hidden-service security (`hidden_service_security_hardening_tests`) | 9/9 |
| Hidden-service master (`hidden_service_master_phase_tests`) | 15/15 |
| Handshake reputation policy (`handshake_reputation_policy_tests`) | 10/10 |
| V3 cover-traffic no-downgrade (`v3_cover_traffic_no_downgrade_tests`, prior established baseline addition) | 6/6 |
| **DHT V3 capability advertisement (new, this task)** | **12/12** |
| **Total** | **181/181** |

(163 pre-existing + 6 from the immediately-prior task + 12 new = 181. All suites run with `--test-threads=1` per-binary; the one apparent flake found — `c3_2_mlkem_relay_capability_tests::write_then_read_self_descriptor_round_trips_the_real_key` failing only under cross-binary parallel execution due to a shared fixed file path — is a pre-existing test-isolation artifact unrelated to this diff, confirmed by isolating that single binary, which passes 18/18 cleanly.)

## Final status

**IMPLEMENTATION COMPLETE — TESTNET STILL BLOCKED**

The DHT V3 capability advertisement defect identified in `FIRST_MULTI_NODE_V3_TESTNET_REPORT.md` is fixed, tested (12/12 new focused tests plus 169/169 unmodified pre-existing suites, zero unexplained regressions), and verified live: the specific failure class observed on the real multi-process testnet changed from `InsufficientV3Relays{0,0,0}` (capability layer, unconditional failure) to `Selection(EmptyPool)` (diversity/selection layer, conditional on pool contents) — which the unmodified source code can only produce once every required V3-capable pool is non-empty. This is direct proof the fix works end-to-end over the real DHT, not just in unit tests.

The testnet itself remains blocked from completing a live circuit, but for two reasons entirely outside this task's chartered defect and explicit scope: (1) `DiversityValidator`'s IPv4 /16 same-subnet rule, triggered because this sandbox provides exactly one real bindable address, forcing all 4 relay processes onto the same subnet at every privacy level; and (2) best-effort DHT gossip discovery occasionally missing 1-2 of 4 real relays within its fixed discovery window before falling back to non-capable hardcoded seeds. Neither is a capability-model defect, and fixing either would require modifying code (`DiversityValidator`, discovery timing/fallback) explicitly outside this task's authorization to touch. No source modification was made to work around them, per the task's own instruction to stop and report rather than silently change architecture.
