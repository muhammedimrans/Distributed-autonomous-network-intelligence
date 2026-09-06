# Zero Protocol v3 — Master tracker

Living record of open findings, deferred defects, and phase gates that must
survive ephemeral agent environments. Append-only for findings; strike through
only when the cited code path is deleted or fixed and the fix is on `origin/v2`.

If this file and `spec/` disagree, `spec/` wins.

---

## Status at a glance

**F-052 — OPEN, live production limitation, read this first.** Any relay authenticated via `MSG_HANDSHAKE_PQ_AUTH` (0x31, "ZeroCert") in the current deployed build relies on a single classical Ed25519 signature from a locally-provisioned key file with no relationship to DirAuth consensus, no PQ signature, and no revocation mechanism. This is real and live today, not a future gap — anyone relying on this project's PQ/DirAuth trust guarantees should understand that relay authentication itself does not yet benefit from either property. This project's own generated migration inventory already documents `cert.rs`/ZeroCert as legacy, slated for retirement. See F-052 for full detail.

**F-033 — CLOSED (2026-08-11).** The most serious finding of the whole audit: every real `DirectoryClient` consumer silently downgraded to unverified seed/localhost/DHT nodes on ANY `fetch_nodes()` failure, including a rejected consensus — defeating every Phase 2 trust mechanism in currently-shipped code. All five originally-scoped sites (`daemon.rs` ×3, `client.rs`, `vpn.rs`) now fixed with a typed `DirectoryFetchError` + `is_verification_failure()` discrimination, verified individually and in combination, zero regressions against the known 11-failure `regression_anchors` baseline. This is real, live-security-relevant work now shipped, not just documented — see F-033 for full detail on what shipped and how.

**F-017/F-029/F-032 chain:** still PAUSED pending decision on priority relative to other phases — F-033 was the piece of this chain blocking F-029 from being safe to ship, and closing F-033 first (ahead of F-029, as required) removes that specific blocker, but F-029 itself (`tip`/`observations` persistence) and F-032 (handshake engine data plumbing) remain unresolved. Do not resume implementation without re-reading this chain first — F-029's fix still has its own write-semantics trap (`tip` vs `observations` need different persistence patterns). See F-029/F-032 for full detail.

**F-036 — stopgap shipped, real fix still open.** `start_vpn`'s verification-class error is only distinguishable by a fragile string match at its auto-reconnect caller, not a real type — the stopgap (`is_verification_rejection_stopgap()`) is in and unit-tested, but the structural fix (widening `start_vpn`'s return type) is not done.

**F-037 — new, not urgent, needs its own Step 0.** Found while investigating F-036: the health-monitor's auto-reconnect is a one-shot, unsupervised recovery attempt — its own monitoring loop `break`s before the reconnect even starts, and a failed reconnect (for ANY reason, not just F-033/F-036's verification case) leaves the daemon with zero circuits and zero monitoring, permanently. Bigger than F-036, independent of it, deliberately not fixed alongside the F-036 stopgap.

---

## Open findings

### F-001 — `pad_to_cell` pads to 1024; spec requires 1280

**Status:** Open — deferred to Tier 5 (Phase B cell-geometry unification).  
**Recorded:** 2026-08-07 (re-recorded after prior session output was lost with the ephemeral environment; never landed on `origin/v2`).  
**Cite:** `src/packet.rs` — `FIXED_CELL_PAYLOAD = 1024`, `pad_to_cell` / `unpad_cell`.  
**Normative:** `spec/wire.md` + CLAUDE.md wire constants — cell payload **1280 B**, cell total **1320 B**.  
**Also:** `src/handshake_codec.rs` already defines `CELL_PAYLOAD_LEN = 1280` (used by `wire_cell`); the two constants must not coexist once the daemon is wired to the v3 cell path.

**Defect class:** Silent geometry divergence. Daemon / forwarder / cover / loop still size payloads via `pad_to_cell` → 1024 B. Spec-correct `wire_cell` uses 1280 B. Anything that mixes the two paths will mis-size cells on the wire.

**Why deferred (not fixed in the `wire_cell` land):**
- `wire_cell` is intentionally isolated — no daemon wiring yet.
- Changing `FIXED_CELL_PAYLOAD` / `pad_to_cell` alone without replacing the MSG_* / legacy `packet.rs` consumers is a dual-path footgun (CLAUDE.md: delete the path you replaced).
- Unification belongs with Tier 5 / Phase B when the hot path switches to `wire_cell` and the 1024 pad path is **deleted**, not left as a “temporary” alternate.

**Required close-out (Tier 5):**
1. All producers/consumers of fixed cell payloads use `CELL_PAYLOAD_LEN` (1280) / `CELL_TOTAL_LEN` (1320) only.
2. `FIXED_CELL_PAYLOAD` and the 1024-byte `pad_to_cell` path are removed (not aliased).
3. Cover/loop/reply builders and regression anchors updated; no code path remains that computes a payload size other than 1280.

### F-002 — legacy `RelayPayload::Data` peel sites

**Status:** Open — deferred until/if `RelayPayload`'s own wire format is redesigned.  
**Recorded:** 2026-08-07.  
**Cite (sibling peel sites — same deferred migration, same delete-not-alias rule):**
- `src/hs_listener.rs::proxy_hs_via_circuit` (approx. lines 650–657) — unwraps `RelayPayload::Data` via `RelayPayload::deserialize` to peel relay-cell framing before extracting inner ciphertext.
- `src/socks5.rs::socks5_circuit_proxy` (approx. lines 551–558) — identical peel pattern on the client `.zero` proxy path (service→browser).

**Defect class / note:** This is legacy `packet.rs` relay-payload framing. It is **independent of the cell-geometry migration (F-001)** — a **separate** future migration target when/if `RelayPayload`'s own wire format is redesigned.

**Required close-out:** Delete-not-alias when that lands: no dual-path should exist once the new peel logic replaces these sites.

### F-003 — `socks5.rs` HsMessage / RelayPayload path has no end-to-end tests

**Status:** Open — pre-existing coverage gap (not introduced by this migration).  
**Recorded:** 2026-08-07.  
**Cite:** `src/socks5.rs` — `HsMessage` construction (`RendezvousEstablish`, `Introduce1`, `Rendezvous2` matching) and `RelayPayload::Data` peel in `socks5_circuit_proxy` (~551–558).

**Finding:** These paths have **no** end-to-end test coverage. Existing tests (`release9_hardening_tests.rs`, `release11_zero_proxy_removal_tests.rs`, `release8a_runtime_tests.rs`) exercise adjacent source text or unrelated types, but no test calls `socks5::start_socks5_proxy` / `handle_socks5` / `handle_zero_domain` / `socks5_circuit_proxy` directly. Production callers only: `daemon.rs`, `node_loop.rs`.

**Why flagged now:** So this is not mistaken for migration-covered when Tier 5 eventually touches the `RelayPayload` framing this file depends on (see F-002).

### F-004 — `reply.rs` untested; legacy `Cell`/`RelayCell` emit path

**Status:** SUPERSEDED — crypto-relevant portion tracked under **F-017** (legacy `onion_encrypt` cutover). Residual coverage / `lib.rs` visibility gaps remain historical context only.  
**Recorded:** 2026-08-07.  
**Cite:** `src/reply.rs` — `send_reply`, `RelayCell` construction (~104–108); also `onion_encrypt` at ~101.

**Coverage:** `send_reply` / `RelayCell` construction has **NO** test coverage — not in-file, not via any test importing `reply::`, not via `regression_anchors` (which mentions "reply" only in unrelated prose). Structurally untestable from the lib crate today: `reply` is declared only in `main.rs` (`mod reply`), not `lib.rs`, so `zero_protocol::reply` does not exist for the test harness to import even if a test were written.

**Legacy framing coupling:** `send_reply` constructs a legacy `packet::Cell` via `crypto::encrypt_cell_with_nonce`, then wraps it in `packet::RelayCell`. Both serialize as variable-length (no `FIXED_CELL_PAYLOAD` dependency — independent of F-001's 1024-vs-1280 pad bug), but both are the legacy `wire_cell`-superseded types. When Tier 5 wires `wire_cell.rs` into the daemon, `send_reply` must stop emitting legacy `Cell`/`RelayCell` — delete-not-alias, same rule as F-001/F-002.

**Production callers today:** `node_loop.rs`, `hs_relay.rs`.

**Supersession:** The `onion_encrypt` call and variable-blob onion crypto are part of **F-017**'s coordinated cutover, not a standalone reply-only fix.

### F-005 — `hs_relay.rs`: F-001 pad consumer + legacy framing; binary-only, untested

**Status:** SUPERSEDED — crypto-relevant portion (`onion_encrypt` + legacy RelayCell blob nesting) tracked under **F-017**. F-001 geometry consumers and coverage gaps remain historical context.  
**Recorded:** 2026-08-07.  
**Cite:** `src/hs_relay.rs` — `handle_relay_payload` / `dispatch_hs_message`; `onion_encrypt` at ~298.

**Geometry (not independent of F-001):** live `pad_to_cell` (~355, ICMP echo reply body) and `unpad_cell` (~308, exit Data path). These are direct consumers of `FIXED_CELL_PAYLOAD = 1024`; Tier 5 F-001 close-out must rewrite or delete these call sites — delete-not-alias.

**Legacy framing (also F-002/F-004 class):** constructs `RelayCell` (~268, ~299); deserializes/matches full `RelayPayload` (Hop/Ping/Pong/Data/Cover/Loop); dispatches live `HsMessage`; calls `reply::send_reply` / `forward` (F-004 emit path).

**Coverage:** no in-file tests. Declared only in `main.rs` (`mod hs_relay`), not `lib.rs` — structurally untestable as `zero_protocol::hs_relay`. No `tests/` import; `regression_anchors` silent. Production caller: `node_loop.rs` only.

**Step 0 decision:** finding only — no code edit in Tier 4; cutover deferred with F-001/F-002/F-004 → crypto half now **F-017**.

### F-006 — `hs_circuit.rs`: legacy Cell/RelayCell/RelayPayload + `unpad_cell`; partial coverage only

**Status:** SUPERSEDED — crypto-relevant portion (`onion_encrypt`/`onion_decrypt` layering) tracked under **F-017**. F-001 `unpad_cell` / coverage notes remain historical context.  
**Recorded:** 2026-08-07.  
**Cite:** `src/hs_circuit.rs` — `HsSphinxCircuit::{send_hs_message, recv_hs_message, send_hs_reply_to}`; onion calls ~178–254.

**Geometry:** live `unpad_cell` in `recv_hs_message` (~236). No `pad_to_cell` / `FIXED_CELL*` identifier in-file, but `unpad_cell` interprets the 1024-byte length-prefix scheme — F-001 consumer on the receive path. Tier 5 must delete-not-alias this peel when geometry unifies.

**Legacy framing:** `send_hs_message` builds `RelayPayload::Data` / `Hop` layers, then `crypto::encrypt_cell_with_nonce` → legacy `packet::Cell::serialize` to the guard; `recv_hs_message` / `send_hs_reply_to` construct or deserialize `RelayCell` (`MSG_RELAY`). Same wire_cell-superseded types as F-004 — delete-not-alias when Tier 5 wires `wire_cell`.

**Coverage (not zero, not sufficient for the coupling):**
- In `lib.rs` (`pub mod hs_circuit`) — importable from tests.
- In-file tests cover constants / build-params / error Display / unreachable-addr build fail — **none** reference `RelayCell`, `unpad_cell`, `encrypt_cell`, or `RelayPayload`.
- External runtime tests (`release10c_introduce1_runtime_tests`, `release10c_rendezvous2_runtime_tests`, `release11_hs_circuit_runtime_tests`) do call `send_hs_message` / `send_hs_reply_to` / `recv_hs_message` (often against unreachable peers or timeout paths) — callable-not-stub evidence, not a full pad/geometry round-trip proof.
- `regression_anchors`: silent on `hs_circuit`.

**Step 0 decision:** finding only — no code edit in Tier 4. Crypto half of this coupling is now **F-017**.

### F-007 — `vpn.rs` unpad failure silently keeps padded bytes

**Status:** FIXED — fail-closed `continue` on `unpad_cell` None (batch with F-011/F-013).  
**Recorded:** 2026-08-07.  
**Fixed:** 2026-08-07 — commit `17e0924`.  
**Cite:** `src/vpn.rs` inbound path — was `unpad_cell(&ip_pkt).unwrap_or(ip_pkt)`.

**Finding:** On `unpad_cell` failure, the path silently fell back to the still-padded raw bytes rather than treating it as an error. A malformed or corrupted reply was then processed as if it were valid payload.

**Close-out:** `let Some(ip_pkt) = unpad_cell(...) else { continue; }` — silent discard, no TUN inject.

### F-008 — `vpn.rs` still on toy X25519 handshake, not `handshake_engine`

**Status:** Open — Tier 5 integration task for `vpn.rs` (replace shim, do not patch).  
**Recorded:** 2026-08-07.  
**Cite:** `src/vpn.rs` session-establishment path — `client_session`, `circuit_key`, `ms_from_circuit_key` (approx. lines 71–126).

**Finding:** This path is the pre-v3 toy X25519 handshake, not the real `handshake_engine.rs` (`transcript.rs` + `kdf.rs` + real ML-KEM). `ms_from_circuit_key` pads a 32-byte legacy `circuit_key` into a fake 64-byte MS specifically to satisfy `RatchetState`'s constructor (see the ratchet-fix session's stub `TH = [0u8; 32]` workaround). That is why `vpn.rs` cannot yet produce a real TH for the ratchet, redundancy header, or any spec-correct derivation — it is not running the v3 handshake at all.

**Required close-out:** Wire `vpn.rs` onto `handshake_engine.rs` (real `client_initiate` / `client_complete`, real transcript, real 9-key session schedule) — replace this shim, do not patch it.

#### F-008a — relay identity / consensus keys (BLOCKED on Phase 2)

**Status:** Open — BLOCKED on Phase 2 (directory/consensus) or an explicit test-only stopgap.  
**Recorded:** 2026-08-07.

**Finding:** `vpn.rs` and `client.rs` cannot obtain real relay static X25519/ML-KEM keys, fingerprint, or `consensus_hash` today — `HopInfo` only has a placeholder string and trusts wire-supplied keys, violating CLAUDE.md's consensus-sourced-keys rule. Structurally requires Phase 2 (directory/consensus) OR an explicit, clearly-labeled test-only stopgap that hardcodes a single test relay's real static keys for local development, with a loud comment that this MUST be removed before any multi-relay or production use.

#### F-008b — onion layer vs 9-key `V3SessionKeys` → see **F-017**

**Status:** Open — scope clarified; tracked as **F-017** (legacy onion crypto cutover). Label mapping is already in `spec/handshake.md` §6 (`fwd`/`bwd`/`e2e`); work is delete-old-path + wire `onion_fwd`/`onion_bwd`, not invent a scheme.  
**Recorded:** 2026-08-07.

**Finding (historical):** Originally framed as an open architectural decision on which of 9 keys `onion_encrypt` should use. Enumeration showed that is wrong: PURPOSE is specified; callers must retire `crypto::onion_encrypt`/`onion_decrypt` in favor of `onion_fwd`/`onion_bwd` with fixed 1280 B cells. **Actual scope = F-017.**

### F-009 — `client.rs` handshake timeout panics instead of returning an error

**Status:** Open — Tier 5 integration task for `client.rs` (same handshake-engine wiring as F-008).  
**Recorded:** 2026-08-07.  
**Cite:** `src/client.rs:128` — `.unwrap_or_else(|_| panic!(...))` on handshake timeout.

**Finding:** A hop that simply does not respond in time crashes the client process via an explicit `panic!`, rather than returning an error. This violates CLAUDE.md's hot-path rule against panics in packet-handling code.

**Independent of F-007:** `client.rs` does not call `unpad_cell` at all, so F-007's silent-fallback pattern does not apply here.

**Required close-out:** Convert to a proper `Result`-returning error path when `client.rs` is wired to the real handshake engine (same Tier 5 integration as F-008).

**Superseded tracking:** F-009 is subsumed by **F-015** (whole-function panic surface). Keep F-009 open; track the real fix under F-015 rather than as a standalone one-liner.

### F-010 — MSG_SPHINX / MSG_SPHINX_REPLY cross-cutting sub-protocol surface

**Status:** Open — map only; no fix in isolation. Any Tier 5 change touching this path must account for all nine files' consistency.  
**Recorded:** 2026-08-07.

**Finding:** `MSG_SPHINX` (0x05) / `MSG_SPHINX_REPLY` (0x08) form a coherent sub-protocol (the Sphinx L3/L4 forward/reply path) spanning nine files: `packet.rs` (definition), `forwarder.rs`, `hs_relay.rs`, `node_loop.rs`, `daemon.rs`, `client.rs`, `circuit.rs`, `deep_tests.rs`, `sphinx.rs`. Traced entry points: receive at `node_loop.rs:2034`, relay at `node_loop.rs:2230`, client receive at `daemon.rs:2724`. This confirms `forwarder.rs`'s Tier 2 deferral (no standalone change) was correct — the protocol's head and tail are both in Tier 5 files. Any Tier 5 change touching this path must account for all nine files' consistency, not just the two currently being edited.

### F-011 — `node_loop.rs` exit unpad failure silently keeps padded bytes

**Status:** FIXED — fail-closed `continue` on `unpad_cell` None (batch with F-007/F-013).  
**Recorded:** 2026-08-07.  
**Fixed:** 2026-08-07 — commit `17e0924`.  
**Cite:** `src/node_loop.rs` MSG_SPHINX Exit arm — was `unpad_cell(&payload).unwrap_or(payload.clone())`.

**Finding:** On the MSG_SPHINX exit hop, `unpad_cell` failure silently fell back to the still-padded payload; malformed pad proceeded into IP/exit handling.

**Close-out:** `let Some(ip_pkt) = unpad_cell(...) else { continue; }` — silent discard before ICMP/TCP/UDP exit handling.

**Also (comment only, not a separate finding):** lines near Exit still say `padded_1024B` after F-001 — stale comment hygiene when this path is next touched.

### F-012 — `daemon.rs` legacy MSG_SPHINX (0x05) receive bypasses MAC (elevated)

**Status:** RESOLVED — Deleted in commit . Confirmed via sender-side grep (no in-tree code sends `MSG_SPHINX` as a *reply*; all reply builders emit `MSG_SPHINX_REPLY` only — forward `MSG_SPHINX` senders in `client.rs`/`daemon.rs`/`node_loop.rs` intentionally kept) and full arm review (the legacy branch set `authenticated = true` with no MAC, then shared the same TUN-inject path with `reply_body = &raw[1..]`; default fail-closed fallthrough `_ => continue` already existed and now correctly handles type byte `0x05`).  
**Recorded:** 2026-08-07.  
**Resolved:** 2026-08-07.  
**Cite (historical):** `src/daemon.rs` — former `true // MSG_SPHINX legacy — no MAC` arm on inbound Sphinx receive.  
**SEVERITY:** Higher than F-007 / F-011-class findings.

**Finding:** The legacy `MSG_SPHINX` (0x05) receive path explicitly bypassed MAC verification, accepting packets on this path with no authentication. Dual-auth path violated CLAUDE.md ("delete the path you replaced").

**Scoping answer (answered before removal):**
- `MSG_SPHINX` (0x05) as a **forward** tag remains live (client/daemon/node_loop senders) — constant and forward path kept.
- All current **reply** builders emit `MSG_SPHINX_REPLY` (0x08) only. Nothing in-tree sent replies as 0x05.
- Close-out: inbound Sphinx→TUN path accepts `MSG_SPHINX_REPLY` only. Datagrams with type byte 0x05 fall through to the MSG_CELL/MSG_RELAY dispatch and are silently dropped via `_ => continue`.

**Bare `0x05` audit:** other literals are unrelated (`cert::EXIT`, DHT `RPC_STORE`, `RELAY_PONG`, `wire_cell::Destroy`, test vectors) — not a second inbound Sphinx alias.

### F-013 — `daemon.rs` manual Sphinx-reply unpad fail-open

**Status:** FIXED — fail-closed skip on bad `real_len` (batch with F-007/F-011).  
**Recorded:** 2026-08-07.  
**Fixed:** 2026-08-07 — commit `17e0924`.  
**Cite:** `src/daemon.rs` MSG_SPHINX_REPLY inject — was manual peel falling back to `reply_body.to_vec()`.

**Finding:** MSG_SPHINX_REPLY inject path peels `[real_len][payload]` by hand and on failure kept the full still-padded body.

**Close-out:** only inject when `real_len` is in range; otherwise silent discard (no `reply_body.to_vec()` fallback). Note: separate `unpad_cell(...).unwrap_or_else` on classical MSG_CELL inbound (~2894) remains — not in this finding's cite.

### F-014 — `daemon.rs` still on toy `client_session` (×9), F-008 sibling

**Status:** Open — standard severity; Tier 5 integration (replace shim, do not patch).  
**Recorded:** 2026-08-07.  
**Cite:** `src/daemon.rs` — `crypto::client_session` at approx. `3048`, `3242`, `3271`, `3645`, `3675`, `3918`, `3948`, `4147`, `4177`.

**Finding:** Nine call sites still run the pre-v3 toy X25519 `client_session` path (handshake / rotation), not `handshake_engine.rs`. Same class as F-008 (`vpn.rs`); daemon is the largest remaining surface. Findings-only — wire to real handshake engine when Tier 5 daemon work is scoped after F-012 close-out.

#### F-014a — relay identity / consensus keys (BLOCKED on Phase 2)

**Status:** Open — BLOCKED on Phase 2 (directory/consensus) or an explicit test-only stopgap. Same structural block as F-008a.  
**Recorded:** 2026-08-07.

**Finding:** `vpn.rs` and `client.rs` cannot obtain real relay static X25519/ML-KEM keys, fingerprint, or `consensus_hash` today — `HopInfo` only has a placeholder string and trusts wire-supplied keys, violating CLAUDE.md's consensus-sourced-keys rule. Structurally requires Phase 2 (directory/consensus) OR an explicit, clearly-labeled test-only stopgap that hardcodes a single test relay's real static keys for local development, with a loud comment that this MUST be removed before any multi-relay or production use. Daemon's ×9 `client_session` call sites inherit the same identity gap.

#### F-014b — onion layer vs 9-key `V3SessionKeys` → see **F-017**

**Status:** Open — same work item as F-008b; tracked as **F-017**.  
**Recorded:** 2026-08-07.

**Finding (historical):** Same mis-framing as F-008b. Daemon is one of F-017's seven production callers. **Actual scope = F-017.**

### F-015 — `run_client_with_directory` is panic-heavy by design (subsumes F-009)

**Status:** Open — full-function `Result` conversion required; not a one-liner.  
**Recorded:** 2026-08-07.  
**Cite:** `src/client.rs` — `pub async fn run_client_with_directory(...)` (returns `()`).

**Finding:** `run_client_with_directory` is a panic-heavy function by design — returns `()`, uses `.unwrap()` / `.expect()` / `panic!()` at multiple sites (128, 152, 156, 159, and more). Initial audit count inside this function alone: `.unwrap()` ×4, `.expect(` ×3, `panic!` ×3. This violates CLAUDE.md's hot-path rule broadly, not just at the one line originally flagged as F-009. F-009 is subsumed by this: fixing timeout alone while leaving sibling panics in the same loop is inconsistent — a relay that fails for any OTHER reason still crashes the client.

**Required close-out:** Convert the whole function to `Result<_, ClientError>` and update every call site. Scope: full function audit (`grep` / count of `.unwrap()` / `.expect(` / `panic!` on this function specifically) before estimating effort. F-009 stays open, tracked under this broader finding rather than as a standalone one-liner.

### F-017 — Legacy onion crypto cutover (supersedes F-004/F-005/F-006 crypto; is F-008b/F-014b)

**Status:** Open — coordinated multi-file cutover; dedicated multi-session effort; client-facing half still blocked on F-008a.  
**Recorded:** 2026-08-07.

**Finding:** `crypto::onion_encrypt` / `onion_decrypt` (variable-length, legacy) must be retired in favor of `onion_fwd.rs` / `onion_bwd.rs` (fixed 1280 B cell, spec-verified) across 7 production callers: `client.rs`, `vpn.rs`, `daemon.rs`, `node_loop.rs`, `reply.rs`, `hs_relay.rs`, `hs_circuit.rs`, plus deletion in `crypto.rs` and rewrite of its test suite in `deep_tests.rs`.

This is a coordinated multi-file cutover, not independent file-by-file work — every caller must move together because the wire geometry itself changes (variable blob → fixed 1280 B cell with §9.4 redundancy-header layout), so a partial migration leaves mismatched geometry live on the wire simultaneously.

**Supersedes:** crypto-relevant portion of **F-004**, **F-005**, **F-006**. **Is** the actual scope of **F-008b** / **F-014b** (label PURPOSE already in `spec/handshake.md` §6: `fwd`/`bwd`/`e2e`).

**Blocking:**
- STILL BLOCKED on **F-008a** (no real relay identity source yet) for the client-facing callers (`vpn.rs`, `client.rs`) specifically — a real onion layer is only meaningful once real session keys exist from a real handshake.
- The relay-side / relay-relay callers (`daemon.rs`, `node_loop.rs`, `reply.rs`, `hs_relay.rs`, `hs_circuit.rs`) may be less tightly coupled to F-008a — worth a follow-up check on whether any of those can move independently of client-side handshake wiring, or whether they all share one `circuit_key` end to end and are equally blocked.

**Effort:** comparable to `wire_cell.rs`'s original build (Tier 5's largest completed task), not a quick follow-up. Should be scoped and executed as its own dedicated multi-session effort, not squeezed into a session alongside everything else.

### F-019 — Silent fallback to DirAuth `dev_fixture` when trust-root config absent

**Status:** Closed — `TrustedAuthoritySet::load()` fail-closed; `dev_fixture` gated behind `cfg(any(test, feature = "dev-fixtures"))`.  
**Recorded:** 2026-08-07.  
**Cite (pre-fix):** `src/dirauth/trust.rs` — `load()` returned `Self::dev_fixture()` when `~/.zero_protocol/dirauth_roots.toml` was missing/unusable; `DirectoryClient::new` called that unconditionally.

**Finding:** Production-shaped code path (`DirectoryClient` → `TrustedAuthoritySet::load`) silently trusted deterministic public test DirAuth keys whenever the operator had not installed a roots file. Same defect class as shipping test credentials into a release binary / the daemon.rs MAC bypass severity class: absence of production config must **fail closed**, not degrade into a known-weak trust set. Pattern to grep for elsewhere: any trust-root, credential, or pinning loader that "falls back" to fixture/demo/hardcoded material when config is absent.

**Close-out:**
1. `load() -> Result<…, TrustRootsError::MissingConfig>` — no fixture fallback.
2. `dev_fixture()` / `fixture_seeds()` behind `#[cfg(any(test, feature = "dev-fixtures"))]`.
3. Runtime opt-in only with `--features dev-fixtures` **and** `ZERO_DEV_DIRAUTH=1` (never silent).
4. Feature `dev-fixtures` is not in `default`.

**Check in future PRs:** credential/trust loaders must not silently substitute test material for missing production config.

### F-020 — Public append-only consensus transparency log (Part B of ADR 0006)

**Status:** Open — deferred; does **not** block Phase 2 Part 2 completion.  
**Recorded:** 2026-08-08.  
**Cite:** architecture §2.4; ADR 0006 Part B; inventory `dirauth/log.rs` (NEW, not landed).  

**Finding:** §2.4 requires every consensus be appended to a public, hash-chained transparency log. Schema, authorised writers, fetch/discovery transport, retention, and inclusion proofs are unspecified. ADR 0006 splits this from client-side equivocation detection (Part A, implemented via `observation.rs` + `0x04` KEEPALIVE).

**Why deferred:** Same treatment class as F-017 — scoped and explicit, but depends on DirAuth publishing infrastructure that is not yet real. Building a fixture-only `log.rs` would pretend to satisfy §2.4.

**Required close-out (future ADR):** log entry schema + hash chaining; who appends; fetch/discovery; retention; inclusion proofs (if any); clients may `observe()` log entries as an additional source. Module: `src/dirauth/log.rs`.

**Not this finding:** same-period multi-hash fail-closed on the client (ADR 0006 Part A / §2.5).

### F-021 — Live DirAuth bandwidth probe construction

**Status:** Open — deferred; does **not** block Phase 2 completion.  
**Recorded:** 2026-08-08.  
**Cite:** architecture §16.4 layer 2; ADR 0009; inventory `dirauth/measure.rs` (live probes).  

**Finding:** §16.4 asserts DirAuths build probe circuits indistinguishable from user traffic and that consensus `measured_mbps` comes only from that. No probe construction exists (circuit path, cover/padding interaction, indistinguishability). ADR 0009 freezes only a `MeasurementRecord` scaffold and explicitly does not implement probes.

**Why deferred:** Indistinguishability from user traffic needs its own careful design pass (likely a future ADR). Out of scope for what makes Phase 2 “done.” Shipping a pretend probe path would overclaim against §16.4’s own “No scheme fully solves this.”

**Required close-out (future ADR):** live probe construction; cover-traffic interaction; honest indistinguishability framing. Feeds records shaped per ADR 0009; does not by itself close fabrication (see F-022).

**Not this finding:** `MeasurementRecord` schema (ADR 0009); Aggregate median-of-integers (ADR 0005).

### F-022 — Binding measurement records into votes with fraud resistance

**Status:** Open — deferred; does **not** block Phase 2 completion.  
**Recorded:** 2026-08-08.  
**Cite:** architecture §16.4; ADR 0009 §3; ADR 0005 §4.1.  

**Finding:** Today `measured_mbps` enters consensus as a naked voter-supplied integer (lower median). No attestation, challenge-response, or other binding proves a probe occurred. This is where real bandwidth fraud-resistance work lives; it is not designed yet.

**Why deferred:** Mechanism choice (attestation / challenge-response / cross-DirAuth correlation / …) is undecided. Binding ADR 0009 records into votes without that design would pretend verification.

**Required close-out (future ADR):** choose and specify a binding/fraud-resistance mechanism; vote/Aggregate changes if any; residual risk honesty (faucet not fully solvable per §16.4).

**Not this finding:** live probe path (F-021); record shape alone (ADR 0009).

### Inventory 2F — gossip cross-check

2F (gossip cross-check) is satisfied by ADR 0006 Part A's keepalive `(period, consensus_hash)` advertise/observe wiring — the same mechanism serves both purposes. No separate 2F implementation needed.

### F-028 — `mix_delay_max_ms` wiring is inert on the real forwarding path

**Status:** Open — not wired this round; blocks claiming `mix_delay_max_ms` is live.  
**Recorded:** 2026-08-09.  
**Cite:** architecture §12.5 (delay formula); `privacy.rs::max_mix_delay()` / `lambda_ms()`; `reply.rs::forward()` (delay sampler); `dirauth/consensus.rs::PARAM_DEFAULTS`.  

**Finding:** `PrivacyLevel::max_mix_delay()` / `MixPolicy.max_delay` is read only in `reply.rs::forward()`'s `lambda_ms == 0.0` fallback branch, which is unreachable for L3/L4 — `lambda_ms()` is hardcoded positive for both. The actual sampled delay is `min(Exp(lambda_ms).sample(), 1.5 / lambda_ms)`, a function of `lambda_ms` alone, independent of `max_delay`, and does not match §12.5's stated "resampled until delay < L" formula. Wiring `mix_delay_max_ms` to the live consensus value (as done in this commit for `rekey_interval_s` and `path_len_l2`/`path_len_l3`) would make the policy API correctly report 0 while leaving `forward()`'s actual sampled delay completely unchanged — worse than not wiring it, since it would look fixed. This also means today's hardcoded 50 ms / 400 ms in `max_mix_delay()` are already dead code on the real path, independent of consensus wiring — a pre-existing gap this investigation surfaced, not one it introduced.

**Required close-out:** choose between (a) rejection-resampling per the spec's literal formula, or (b) an additional `min()` clamp of the sampled delay against the live `L` value — a design decision, not implementation wiring. Then wire `mix_delay_max_ms` through `MixPolicy` into whichever mechanism is chosen, and add a test against `forward()`'s actual sampled output (not just the `PrivacyLevel` accessor) confirming L3/L4 delay is genuinely bounded by the live value.

**Not this finding:** `rekey_interval_s` / `path_len_l2` / `path_len_l3` live-wiring (this commit, clean); the `consensus_params.rs` store itself (works correctly — the gap is entirely inside `reply.rs::forward()`'s pre-existing sampler).

### F-029 — `DirectoryClient.tip` / `.observations` do not persist across calls in practice

**Status:** Open — equivocation detection is structurally non-functional, not degraded.  
**Recorded:** 2026-08-09.  
**Revised:** 2026-08-10 — tightened from "likely far less effective" to "cannot execute," after tracing `observation.rs`'s actual mechanism; added a tip/observations fix-scope split and a newly-exposed open question.  
**Cite:** `directory.rs` — `struct DirectoryClient` (`tip`, `observations` fields), `fetch_nodes()`; `dirauth/observation.rs` — `ObservedConsensusHashes::observe()` (lines 82-121), `entry.is_empty()` check (line 94); ADR 0006.  

**Finding:** `tip` and `observations` are `Arc<RwLock<...>>` / `Arc<Mutex<...>>` fields on `DirectoryClient`, the same shape `ConsensusTip` uses — but `DirectoryClient` is constructed fresh-and-dropped at all 8 call sites in the codebase (`daemon.rs:582,1564,2975`; `client.rs:308,477`; `node_loop.rs:442,819`; `vpn.rs:336`). Only `daemon.rs:1564`'s instance reads its own `tip` back, and only within the same function's scope (`daemon.rs:1683`); every other site's update is written and then discarded within lines, never read by anyone.

This is not "less effective than intended" — it is structurally non-functional. `ObservedConsensusHashes::observe()` only flags a conflict when a period's hash set is already non-empty and the newly-observed hash differs from what's stored (`observation.rs:100-120`). Every `DirectoryClient` construction site hands `observe()` a freshly-empty `ObservedConsensusHashes`, so `entry.is_empty()` (`observation.rs:94`) is `true` on every single call across the entire codebase. The conflict-detection branch has never executed in production and cannot execute under the current construction pattern, regardless of how many times a real equivocation attempt occurs. ADR 0006 Part A's core security property — detecting two different valid consensuses at the same period — does not currently exist as working code, despite the type and its `.observe()` logic being individually correct.

**Why not fixed here:** discovered while designing `consensus_params.rs`'s storage lifetime, which deliberately does *not* mirror this per-instance shape for exactly this reason (see the module doc comment in `consensus_params.rs`). Fixing `tip`/`observations` themselves means either changing `DirectoryClient`'s construction pattern across 8 unrelated call sites, or moving them to their own process-wide store analogous to `consensus_params.rs` — out of scope for "wire three consensus params."

**Required close-out — two sub-problems, not one fix:**

- **`tip`:** small. Same `OnceLock`-singleton shape as `consensus_params.rs`'s `LiveConsensusParams`, wholesale-replace write on each verified fetch — correctly the *same infrastructure pattern* as `consensus_params.rs`, but explicitly **not** the same write semantics as `observations` below. Don't let the shared pattern blur the two.

- **`observations`:** needs a persistent home too, but the write must remain `.observe()` — accumulate-and-compare, never a field replace. Flag this explicitly in the fix itself, in code comments, not just here: copy-pasting `apply_verified_params`'s replace-semantics onto `observations` by analogy would be a regression dressed as a fix, and it's an easy mistake to make specifically because the `tip` fix sitting right next to it *is* correctly a replace.

- **Open question, deliberately not resolved here:** now that `observe()` could finally return a real `Err(EquivocationDetected)`, what actually happens at each `fetch_nodes()` call site? Needs its own check *before* the persistence fix ships, not after — shipping working detection that a nearby fallback then silently swallows would be the fourth instance of "looks fixed but isn't" surfaced this session (after F-028, F-030's latent case, F-031). Tracked as a separate Step 0 investigation, in progress.

**Update — 2026-08-13 (tip half CLOSED; observations half still fully open):** the `tip` sub-problem is fixed, exactly via the `OnceLock`-singleton shape this entry already called for: `dirauth/observation.rs`'s `live_consensus_tip()` (a `static LIVE_TIP: OnceLock<ConsensusTip>`) replaces `DirectoryClient::new()`'s previous `new_consensus_tip()` call (which allocated a fresh, disconnected `Arc` every construction). Every `DirectoryClient` instance — across all 9 construction sites, re-confirmed fresh at this fix's own Step 0 (one more site than this entry's original count of 8: `daemon.rs:608` also constructs one) — now shares the same tip. Verified by a real test, not just a compiling accessor: `directory.rs::consensus_hash_singleton_tests::two_separately_constructed_clients_share_the_tip_after_one_fetches` constructs two independent `DirectoryClient`s, performs a real, fully verified fetch (a genuinely k=3-signed `ConsensusDocument`, signed with `fixture_seeds()`, served over a real local HTTP responder) through one of them, and confirms the *other* — which never touched the network — observes the identical, independently-recomputed hash via the new `consensus_hash()` accessor.

Also discovered and fixed in the same pass, not originally anticipated by this entry: `last_hash` (a private `Mutex<Option<[u8;32]>>`, redundant with `tip`'s hash component — both were always written together in the same success-path block) is deleted, per CLAUDE.md's "delete the path you replaced." Its removal forced a second, coupled discovery: `last_period` (equally private and redundant, always read/written in lockstep with `last_hash` for the internal `prev_hash`-continuity check `verify_consensus`'s step 4/5 rely on) had to be deleted *together* with `last_hash`, not separately — sharing only the hash half while leaving `current_period` derived from a private, always-0-on-construction field would have decoupled the pair, making a freshly-constructed instance's `current_period` diverge from an already-advanced shared `prev_hash` and spuriously trip the `PeriodJump` check. Both `current_period` and `prev_hash` now derive from one shared `self.tip.read()`, preserving the pairing invariant that existed before, just now shared instead of per-instance.

**`observations` remains fully open, untouched, and NOT implied closed by this update.** This fix does not touch `ObservedConsensusHashes`, does not give `observe()` a persistent home, and does not resolve the "what happens at each `fetch_nodes()` call site once `observe()` can return a real `Err`" open question above — that sub-problem has its own harder accumulate-and-compare semantics (explicitly not a wholesale-replace like `tip`) and is not part of this fix's scope.

**Not this finding:** the new `consensus_params.rs` store (uses a process-wide singleton specifically to avoid this failure mode).

### F-030 — `select_path()` hop-building arms are structurally fixed under a now-live `required` check

**Status:** Partially landed this commit — `required` table wired to live `path_len_l2`/`path_len_l3`, `debug_assert_eq!` drift guards added at each hop-building arm's return. Structural fix (variable-length hop construction) remains open — the already-agreed range-support follow-on work.  
**Recorded:** 2026-08-09.  
**Cite:** `directory.rs::select_path()` — `required` table (~line 524) and hop-building match arms (~lines 430-513).  

**Finding:** The hop-building arms are structurally fixed: always exactly 3 `make_hop()` calls for L2, always 4 for L3/L4, with no literal to parameterize. If a future consensus vote ever moves `path_len_l2` **up** to 4 (in-range: 2-4), `required` becomes 4 while the build still only ever produces 3 hops, so `select_path()` returns `None` for every L2 attempt — breaking L2 path selection entirely until hop-building is made variable-length. Any other in-range vote (`path_len_l3` down to 3, `path_len_l2` down to 2) is silently under-enforced: no crash, the vote just doesn't take effect. At today's default values (`path_len_l2=3`, `path_len_l3=4`) this commit is a no-op; the break is latent, triggered only by a future vote outside the current default.

**Mitigation landed this commit:** `debug_assert_eq!` at each of the three live-sourced arms' returns, comparing the built hop count against the corresponding live accessor — makes drift loud in debug builds. Does **not** fire in release builds, and does not prevent the L2-to-4 break; it only makes it visible during development/testing before it reaches production.

**Required close-out:** variable-length hop construction in `select_path()`'s L2/L3/L4 arms, driven by the live `path_len_l2`/`path_len_l3` values instead of hardcoded hop counts.

**Not this finding:** `rekey_interval_s` wiring (no structural counterpart — a scalar interval, not a hop count); F-028 (`mix_delay_max_ms`, unrelated mechanism).

### F-025 — `circuit_max_lifetime_s` not wired: 6x lifetime change needs sign-off, volume-trigger has no schema equivalent

**Status:** Open — not wired this round.  
**Recorded:** 2026-08-09 (freshly authored this session from a restated description — the original prior-round F-025 text was lost to context summarization and is not recovered; do not treat this as a verbatim reproduction).  
**Cite:** `daemon.rs` ~line 2940 (`ROTATE_SECS = 600`, path-rotation task); `dirauth/consensus.rs::PARAM_DEFAULTS` (`circuit_max_lifetime_s` = 3600).  

**Finding:** `daemon.rs`'s path-rotation task hardcodes `ROTATE_SECS = 600`, rebuilding the full circuit path on that timer or 10 MB transferred, whichever comes first. §2.6's `circuit_max_lifetime_s` default is 3600s — a 6x mismatch. The 10 MB volume-trigger has no equivalent in the consensus schema at all. Wiring the time value alone would extend circuit lifetime 6x by default — a real anonymity/exposure tradeoff (longer-lived circuits are watched longer by any observing relay on the path) requiring deliberate sign-off, not included in this landing. Volume-trigger handling remains entirely unaddressed regardless of which time value is used.

**Required close-out:** explicit sign-off on the 6x lifetime-extension tradeoff before wiring `circuit_max_lifetime_s` live; separately, decide whether/how to represent a volume-based rotation trigger in the consensus schema (currently absent entirely) or keep it as a local-only heuristic layered on top of the live time value.

**Not this finding:** `rekey_interval_s` (session-key rotation within a circuit, already wired this commit — distinct from `circuit_max_lifetime_s`'s full-path-rebuild timer).

### F-026 — `link_pad_rate` has no consumer to wire

**Status:** Open — new-feature work, not wiring.  
**Recorded:** 2026-08-09 (freshly authored this session from a restated description — the original prior-round F-026 text was lost to context summarization and is not recovered; do not treat this as a verbatim reproduction).  
**Cite:** `dirauth/consensus.rs::PARAM_DEFAULTS` (`link_pad_rate` = 200), `LINK_PAD_LADDER`.  

**Finding:** No link-level padding scheduler exists anywhere in this codebase under any name. Wiring this consensus parameter has no consumer to feed — it is new-feature work (building the scheduler), not implementation wiring of an existing knob.

**Required close-out:** design and build a link-level padding scheduler (rate-governed cover traffic at the link layer) before `link_pad_rate` has anything to wire into. Out of scope for a wiring-only pass.

**Not this finding:** `loop_rate_l3` (F-027) — that one has a real consumer, just structurally unreachable at L3.

### F-027 — `loop_rate_l3` consumer exists but is structurally unreachable at L3

**Status:** Open — not wired this round.  
**Recorded:** 2026-08-09 (freshly authored this session from a restated description — the original prior-round F-027 text was lost to context summarization and is not recovered; do not treat this as a verbatim reproduction).  
**Cite:** `node_loop.rs` (loop-cell send gate); `privacy.rs::loop_traffic_enabled()`.  

**Finding:** A real consumer exists (`node_loop.rs`'s loop-cell send gate), but `privacy.rs::loop_traffic_enabled()` hardcodes `false` unconditionally for L3, making the gate structurally unreachable at L3 regardless of what rate value is wired in. Wiring the rate alone changes nothing observable; the L3 branch is dead code independent of this parameter.

**Required close-out:** decide whether `loop_traffic_enabled()` hardcoding `false` for L3 is itself a bug (loop traffic was intended at L3 and isn't firing) or intentional (L3 doesn't get loop traffic by design, and `loop_rate_l3` as a named consensus param is premature). That decision determines whether this is "flip the hardcode, then wire the rate" or "the param doesn't belong in `PARAM_DEFAULTS` yet." Wiring `loop_rate_l3` without resolving this would be the same category of error as F-028 — the API would report a live value while nothing observable changes.

**Not this finding:** `link_pad_rate` (F-026) — that one has no consumer at all, not even a disabled one.

### F-031 — `guard_lifetime_days` cannot be meaningfully wired without a guard-management redesign

**Status:** Partially addressed — the guard-set/rotation-trigger subsystem this finding called for now exists and, as of 2026-08-11, includes a confirmed guard re-eligibility rule. `guard_lifetime_days` itself — the specific parameter this finding named — still has no consumer anywhere in the new code. Not closed.  
**Recorded:** 2026-08-10.  
**Cite:** `guard.rs` — `GUARD_TTL_SECS`, `GuardRecord::is_expired()`, `load_or_pick()` (line 346 `last_seen` refresh); architecture §4.3 (guard selection).  

**Finding:** `guard.rs`'s `GUARD_TTL_SECS` gates `GuardRecord::is_expired()`, a staleness timeout that resets on every successful `load_or_pick()` call (`guard.rs:346`) — a continuously healthy guard never expires regardless of the configured value. Architecture §4.3 specifies `guard_lifetime_days` as a hard tenure cap (60d default, rotate regardless of health) within a broader guard-management design: 2 primary guards (one active, one warm) from a 4-guard set, with five distinct rotation triggers (unreachable > 3h, removed from consensus, revoked, reputation < 25, user request). `guard.rs` implements none of this — a single pinned `GuardRecord`, no set, no primary/warm split, zero of the five triggers. Wiring `guard_lifetime_days` into `GUARD_TTL_SECS`'s slot would misreport a staleness detector as spec-conformant tenure enforcement while leaving actual behavior completely unchanged — same "looks fixed but isn't" shape as F-028, one level deeper: F-028's gap was an unconnected consumer, this is a consumer answering a different question than the parameter asks.

**Update (2026-08-11) — guard re-eligibility confirmed and implemented:** the guard-set/rotation-trigger subsystem this finding's Required close-out called for was built in an earlier session (commit `2d322a4` — `GuardSet`, 2 primary/2 warm, all five §4.3 triggers, warm→primary promotion with a settle-window). The one open design question left over from that work — does a dropped guard ever become re-eligible? — is now confirmed and implemented: guards dropped for `Revoked`/`RemovedFromConsensus` are PERMANENTLY excluded from this client's future guard selection (new `ExcludedGuards`, persisted to `~/.zero/guard_excluded.json`, keyed by fingerprint — not address, which can change; consulted by both `construct_set()` and `refill_warm_slot()` so a permanently-excluded fingerprint can never be re-selected by either path). Guards dropped for `Unreachable`/`LowReputation` are NOT specially excluded — they return to the general candidate pool, since those are transient, client-local signals that don't imply lasting compromise. `RotationEvent` gained `old_fingerprint` and `warrants_permanent_exclusion()` (true only for `Revoked`/`RemovedFromConsensus`) so callers can decide what to persist without re-deriving the classification — `check_and_rotate` itself does no I/O, same explicit-snapshot contract as its `inputs`/`candidates` parameters.

**Update (2026-08-11, same day) — `UserRequested` confirmed:** the gap flagged above (this rule's original text named only the two trust-relevant triggers, leaving `UserRequested` unaddressed) is now closed. Confirmed: `UserRequested` is treated the same as `Unreachable`/`LowReputation` — returns to the general candidate pool, no special exclusion. Rationale: a user-initiated removal is not evidence the relay is untrustworthy, unlike `Revoked`/`RemovedFromConsensus` — it may be a subjective reason (the user could reconsider later), so permanently barring it would remove a choice that was never based on untrustworthiness in the first place. No code change was needed — `warrants_permanent_exclusion()`'s `matches!` already fell through to `false` for `UserRequested` via the same uniform mechanism as the two gated triggers, with no special-casing to begin with; only the module doc comment (which had hedged this as "pending a future decision") needed updating to state it as confirmed rather than deferred.

Two things this update does NOT change, still open: (1) `guard_lifetime_days` itself remains unwired — none of the five triggers is a tenure cap independent of health/trust signals, so the parameter this finding originally named still has no consumer; (2) the whole subsystem, re-eligibility included, is still not wired into any live call site — `daemon.rs`'s `load_or_pick()` remains what's actually used in production, per `guard.rs`'s own module doc. Scheduling `check_and_rotate` and switching a real call site over is its own follow-up, not done here.

**Required close-out:** (from original recording) build §4.3's guard-set/rotation-trigger subsystem — done (2026-08-10/11), see Update above. Remaining: wire `guard_lifetime_days` itself into a real trigger (a sixth check, tenure-based, independent of the existing five), and wire the whole subsystem into a live call site in place of `load_or_pick()`.

**Not this finding:** F-028 (`mix_delay_max_ms`) — related failure shape (wiring would misreport, not fix) but a shallower gap: F-028's consumer exists and is simply never reached; this finding's consumer exists, runs, and answers a different question than the parameter poses.

### F-032 — F-017 "blocked on Phase 2" is half-resolved: data plumbing gap, not full readiness

**Status:** Open — blocked on F-029 (shared dependency); F-017 itself not started.  
**Recorded:** 2026-08-10.  
**Cite:** `directory.rs::nodelist_from_consensus()` (~lines 339-392); `directory.rs::HopInfo` (405-411); `handshake_engine::client_complete()` (187-194); `daemon.rs` (9 `client_session()` sites), `client.rs`, `vpn.rs`.  

**Finding:** F-017's "blocked on Phase 2" framing (F-008a/F-014a) is now half-resolved, not fully. Phase 2 genuinely produces and verifies the required relay identity data (`fingerprint`, `onion_keys.ml_kem_768`) — but it does not reach the handshake call site, via three independent, sequential gaps:

**Layer A:** `directory.rs::nodelist_from_consensus()` reads only `onion_keys.x25519` and the `ed25519` identity entry from each verified `RelayListing`; `fingerprint` and `onion_keys.ml_kem_768` are read from the verified document but never copied into `RemoteNode`, which has no fields for them.

**Layer B:** `HopInfo` (`directory.rs:405-411`) has no `relay_fingerprint` or `relay_static_mlkem_ek` fields even if Layer A were fixed. Its surviving `x25519_pk` is a hex `String`, not the `[u8; 32]` `client_complete()` requires — a type conversion gap on top of the missing-fields gap.

**Layer C:** zero call sites for `handshake_engine::client_initiate`/`client_complete` exist anywhere in the codebase outside `handshake_engine.rs` itself. `daemon.rs` (9 sites, matching F-014), `client.rs`, and `vpn.rs` all call the legacy `crypto::client_session()` exclusively. Fully resolving Layers A and B would still leave zero consumers — the built, verified handshake engine has never been wired to any real call path.

**Cross-cutting dependency:** `client_complete()`'s fourth required argument, `consensus_hash`, is not one of the three originally assumed inputs and routes through `DirectoryClient.last_hash`/`tip` — the exact mechanism F-029 already found is written and discarded at 7 of 8 call sites. Fixing Layers A-C does not fix this; F-032 depends on F-029 being resolved first, or being resolved together.

**Required close-out:** real scope for "complete F-017" is fix Layers A+B (data plumbing, small, mechanical once F-029's persistence question is settled), THEN implement Layer C for real (replace at least one of the 9+ `client_session()` call sites with `client_initiate`/`client_complete` — this is F-017's actual substance, not a byproduct of plumbing fixes). Sequence: F-029 first (shared dependency), then A+B, then C.

**Not this finding:** F-029 (`DirectoryClient.tip`/`.observations` persistence) — a hard dependency, not folded in, since it's a distinct pre-existing gap with its own scope; F-008a/F-014a (superseded by this finding's more precise layer breakdown); F-017 itself (the handshake cutover this finding is a precondition for, not a substitute for).

**Update — 2026-08-12 (status re-confirmed, still open):** `ml_kem_768` confirmed still absent from `RemoteNode`/`HopInfo` as of Phase 3's `network_attribution` investigation — checked fresh via grep of both structs while assessing whether "carry the whole `RelayListing` through `RemoteNode`" would be worth doing now, and Layer A's gap is exactly as described above, unchanged. This directly blocks F-017's handshake-engine wiring (`client_complete()` requires `relay_static_mlkem_ek`). Not part of Phase 3 scope — recorded here only because this investigation is what re-confirmed it's still open, and it should not be allowed to go quiet again.

**Update — 2026-08-13 (Layer A's `fingerprint` half is now stale — corrected):** re-verified fresh during this gap-closure task's Step 0. Layer A's original text above ("`fingerprint` and `onion_keys.ml_kem_768`... never copied into `RemoteNode`") is no longer accurate for `fingerprint`. `fingerprint` is now present on `RemoteNode` as of Phase 3 (`network_attribution`/`revoked` field-carry work), populated by `nodelist_from_consensus()` (`directory.rs:531`: `fingerprint: r.fingerprint.clone()`). `HopInfo` still lacks `fingerprint` (`make_hop()` doesn't copy it) — so Layer B's fingerprint gap survives even though Layer A's does not. `ml_kem_768` remains absent from both `RemoteNode` and `HopInfo` — this is the only piece Layer A/B still needs, alongside `HopInfo`'s still-missing `fingerprint`. Neither the 2026-08-12 update above nor Layer A/B's original text called this split out explicitly; flagging it here so a future session doesn't re-read "fingerprint never copied" as still true.

### F-033 — every real `DirectoryClient` consumer silently downgrades on any `fetch_nodes()` failure, not just unreachability

**Status:** CLOSED — all five originally-scoped sites fixed, verified individually and in combination, zero regressions against the known baseline.  
**Recorded:** 2026-08-10.  
**Fixed:** 2026-08-11 — commits `61c55ac`, `45901b8` (Layer A: `DirectoryFetchError` type + `fetch_nodes()` signature/body), `129dcab` (site 1: `client.rs`), `6eba848` (site 2: `vpn.rs`), `6fba55d` (sites 3–4: `daemon.rs::start_vpn`), `4dd7651` (sites 5–6: `daemon.rs` background tasks). All on `v2`, `claude/zero-protocol-v2-audit-jwnv8f`, `claude/zero-protocol-v3-handoff-qxw0gq` in lockstep.  
**Cite:** `daemon.rs:582` (`.ok()`), `daemon.rs:1564` flow (`Err(_) => vec![]`, and a second `let _ = dir.fetch_nodes().await;`), `daemon.rs:2975` (`if let Ok(...) { .. } else { localhost_fallback(..) }`); `client.rs:308` (`Err(e) => println!(...)` then falls through to `localhost_fallback` regardless); `vpn.rs:336` (`if let Ok(...)` with no `Err` arm at all); `directory.rs::fetch_nodes()`'s `verify_consensus_raw()` call and its `Err(format!("consensus rejected: {e}"))` path; CLAUDE.md "never downgrade silently — any failure is teardown plus zeroize."  

**Finding:** All five real `DirectoryClient` consumer sites (`daemon.rs:582,1564,2975`; `client.rs:308`; `vpn.rs:336`) discard `fetch_nodes()`'s `Err` indiscriminately and fall back to seed/localhost nodes, regardless of failure cause. This is not new to F-029's fix — `verify_consensus_raw()` can already reject a consensus today for bad DirAuth signatures, below-threshold agreement, clock skew, or rollback/period-jump, and every one of those already downgrades silently to an unverified fallback path at all five sites. This directly violates CLAUDE.md's "never downgrade silently — any failure is teardown plus zeroize" — in current shipped code, independent of F-029/observations. Once F-029 makes equivocation detection functional, an actual equivocation attempt would be silently absorbed by this same pattern. Severity: higher than routine findings — this defeats the verification mechanisms Phase 2 built, not just one of them.

**Required close-out (original scoping):** each of the five sites needs to distinguish "directory unreachable" (fine to fall back) from "consensus verification failed" — bad signature, below-threshold, clock skew, rollback, or equivocation — which must teardown/refuse rather than silently substitute an unverified node list. Likely needs a typed error out of `fetch_nodes()` (not a bare `String`) so call sites can match on failure kind instead of parsing error text. Must land before or alongside F-029's persistence fix — shipping working equivocation detection while this stands would have it silently defeated the moment it starts firing.

**Close-out (what actually shipped):** `directory.rs::DirectoryFetchError` — an enum wrapping the already-computed `ConsensusVerifyError`/`EquivocationDetected` (no re-stringifying) plus `Unreachable`/`ServerError`/`ReadFailure` for the three network-class shapes the old `_ => Err(...)` catch-all had collapsed into one indistinct string. `is_verification_failure()` is the single thing every call site checks. Two treatments, not one, since the five sites split into genuinely different categories:
- **Initial-connect** (`client.rs::fetch_circuit_path`, `vpn.rs::fetch_path`, `daemon.rs::start_vpn`'s `circuit_nodes` fetch): hard failure. The first two return `Result` and hard-exit at the caller (`eprintln!` + `std::process::exit(1)`, matching this codebase's own pre-existing TUN-failure precedent). `start_vpn` already returned `Result<(), String>` — its fix is `return Err(...)` through that existing mechanism, explicitly **not** `exit(1)`, which would have killed the whole background daemon process over one failed connection attempt. Its two IPC callers already turn any `Err` into `VpnState::Error` + a `DaemonResponse::err` — that's this architecture's own "reaches the user" path.
- **Background/retry** (`daemon.rs` health-monitor rebuild, `daemon.rs`'s `ROTATE_SECS` rotation task): skip-this-cycle-and-log via `continue`, reusing each loop's own pre-existing `continue` idiom rather than a new pattern. Not a hard exit — both are recurring tasks with a natural next attempt already built into their own interval.
- **One supplementary site** (`start_vpn`'s consensus-tip-only fetch, ADR 0006 Part A) got a third, lighter treatment: log the verification failure distinctly, don't fail the connection — it doesn't feed `circuit_nodes` at all, and `fetch_nodes()` verifies before writing `self.tip`, so a rejected consensus here never reaches trusted state regardless.

Tests: real local `TcpListener`-based HTTP responders (this repo's existing `tests/release4c_e2e_tests.rs` convention — no server-side `/api/v1/consensus` implementation or mock-HTTP crate exists anywhere in this repo) proving a `Rejected`-class response never reaches `localhost_fallback`, a control case proving `Unreachable` still does, and a classifier-only `Equivocation` test (honest scope: real equivocation can't fire through a single-fetch call site while F-029 stands). `daemon.rs`'s four sites have no equivalent test — no existing infrastructure in this codebase exercises `start_vpn` or its background tasks at that level (real TUN device, real DHT bootstrap); verified via build + full suite + regression-anchor diff instead. `cargo test --bin zero` 643/643, `--features dev-fixtures` 647/647, `--lib` 433/433, `regression_anchors` same known 11 baseline, 0 new, at every step.

**Not this finding:** F-029 (`tip`/`observations` persistence — separate, already-tracked gap this finding depends on being sequenced with, not a substitute for); `ObservedConsensusHashes`'s own detection logic (correct once reachable — this finding is about what happens to its output, not its internals); `node_loop.rs`'s two `DirectoryClient` sites (`442`,`819` — relay-side registration/heartbeat, not among the five client consumer sites, per F-029's investigation); **F-036** (`daemon.rs:658`'s auto-reconnect path discarding `start_vpn`'s `Result` entirely — same defect class, one level up the call stack, found while closing this finding but explicitly out of scope for it).

### F-034 — `nodelist_from_consensus()` hand-copies a fixed field subset; this is the second field drop found here, not two isolated bugs

**Status:** Open — structural, not a missing-field patch each time.  
**Recorded:** 2026-08-10.  
**Cite:** `directory.rs::nodelist_from_consensus()` (lines 339-392); `RelayListing` / `RelayDescriptorContent` (`dirauth/vote.rs`, `descriptor.rs`); F-032 (`fingerprint`/`ml_kem_768`); Phase 3 Step 0 (`family`/`stake`).  

**Finding:** `nodelist_from_consensus()` has now been found dropping verified consensus data on the floor twice in separate investigations — `fingerprint`/`ml_kem_768` (F-032) and now `family`/`stake` (this Step 0). This is a structural pattern, not isolated missing fields: the function reads a fixed, hand-picked subset of `RelayListing` regardless of what the descriptor schema actually contains, so every schema field added after this function was last touched silently fails to reach `RemoteNode`/`HopInfo`.

**Required close-out:** the eventual fix should carry ALL of `RelayListing`'s fields into `RemoteNode` (or restructure `RemoteNode` to simply hold the verified `RelayListing` directly, converting only at the point of actual use) rather than continuing to hand-copy a growing field list one gap-report at a time.

**Not this finding:** F-032 (fingerprint/`ml_kem_768` — the first instance of this pattern, folded into this finding's framing but tracked separately for its own handshake-specific consequences); the Phase 3 family/stake carry-through itself (the specific fix, once decided, is separate from this finding's structural observation).

### F-035 — `position_weight`'s `Wgg`/`Wmg`/`Wed` consensus parameters have zero implementation and zero schema presence

**Status:** Open — Part 2 bucket (needs design), separate from `stake_weight`'s narrower gap.  
**Recorded:** 2026-08-10.  
**Cite:** architecture §4.2 weighting formula (`position_weight(role, position)` term); `dirauth/consensus.rs::PARAM_DEFAULTS`.  

**Finding:** §4.2's weighting formula is a product of four factors: `measured_bandwidth × rep_weight(reputation_score) × stake_weight(stake) × position_weight(role, position)`, the last driven by named parameters `Wgg`/`Wmg`/`Wed` "from consensus." Grepped `src/` for `Wgg`, `Wmg`, `Wed`, `position_weight`, and `min_stake` — zero matches for any of them, anywhere. Unlike `stake_weight` (F-023's gap, but the *formula* itself — `min(1.0, (s/s_min)^0.5)` — is fully specified in §4.2, and `min_stake_*` at least appears as a named row in the architecture's §2.6 params table even though absent from `PARAM_DEFAULTS`), `position_weight` has no formula implementation, no `Wgg`/`Wmg`/`Wed` entries in `PARAM_DEFAULTS`, and no reference anywhere else in the codebase. This is the least-built of the four weighting factors.

**Also found in the same pass, noted but not filed separately:** `crate::reputation::rep_weight()` — the one weighting factor that IS wired into path selection today — doesn't match §4.2's own stated spec either. Spec: a value normalized to `0.0` at score `<10`, `1.0` at score `≥75`. Actual (`reputation.rs:112-117`): `if score < SCORE_BLACKLIST { return 0; } score.round() as u32` — an unnormalized rounded score gated on a differently-named/valued threshold. Flagging here for visibility; not scoped as its own finding since it's adjacent context discovered while chasing `position_weight`, not the subject of this investigation.

**Required close-out:** design `Wgg`/`Wmg`/`Wed` — what they represent (Tor-style bandwidth-weight-by-position naming convention, per the letters), how DirAuths compute/vote them into consensus, add to `PARAM_DEFAULTS` or wherever `min_stake_*` ends up living. Real design work, not wiring.

**Not this finding:** `stake_weight`'s gap (formula exists, needs `s_min` sourcing + `stake.amount` string-to-number interpretation — smaller, arguably Part-1-adjacent once those two pieces are resolved); `rep_weight()`'s spec mismatch (noted above, not filed).

### F-036 — `daemon.rs`'s auto-reconnect trigger discards `start_vpn`'s `Result`; verification-class info is only string-matchable, not typed, at this call site

**Status:** Open — stopgap shipped, real close-out (widening `start_vpn`'s return type) not done.  
**Recorded:** 2026-08-11 — found while closing F-033.  
**Revised:** 2026-08-11 — narrowed to the string-matching/type-narrowing question specifically. Step 0 found the original framing ("should not silently retry into untrusted-fallback territory") didn't match the actual code: this call site is a one-shot delayed attempt, not a retry loop — there is no repeated retry to guard here, of any kind, for any failure cause. The genuinely bigger problem that investigation surfaced (no supervision at all after a failed one-shot reconnect) is split out as **F-037**, since it's independent of this finding's classification question and would exist even if `start_vpn` never failed on verification grounds.  
**Fixed (stopgap only):** 2026-08-11 — `daemon.rs::is_verification_rejection_stopgap()`, a substring match against `start_vpn`'s F-033 site-3 error text (`"network identity could not be verified"`), applied at the auto-reconnect closure (`spawn_health_monitor`, "ALL circuits dead" branch, ~line 678). Extracted to its own function specifically so the match itself is unit-testable (`f036_stopgap_tests`, 3 tests) without needing the real closure, which no test harness in this codebase can reach (same real-TUN/real-DHT blocker as F-033 sites 3–6).  
**Cite:** `daemon.rs` ~line 678 (`if let Err(e) = crate::daemon::start_vpn(...).await { ... }`, inside `spawn_health_monitor`'s "ALL circuits dead — auto-reconnect" branch); `daemon.rs::is_verification_rejection_stopgap()`; `start_vpn`'s F-033 site-3 fix (~line 1695, `format!("network identity could not be verified: {e}")`); F-033 (sites 3–4, `start_vpn` now correctly returns `Err` on a verification-class `fetch_nodes()` failure, but only as flattened text).  

**Finding:** `start_vpn`'s verification-class error IS distinguishable today only by exact string match against `"network identity could not be verified"` (confirmed via full enumeration of `start_vpn`'s ~15 other error-construction points — none collide) — fragile, no compiler-enforced link to the classification 700+ lines away in `directory.rs::DirectoryFetchError::is_verification_failure()`. Real fix requires either (a) accept the string-match fragility as a stopgap, clearly commented as such, or (b) widen `start_vpn`'s return type beyond `Result<(), String>` to preserve the typed `DirectoryFetchError` classification through to this call site — a real signature change touching `start_vpn`'s ~15 error-construction points and all 3 of its callers, not a single-site fix like F-033's original 5 sites.

**Required close-out:** (a) is done — see Fixed above. (b), the actual structural fix, is not: widen `start_vpn`'s `Result<(), String>` so the verification-class distinction survives as a real type rather than a string an unrelated caller has to pattern-match, then delete the stopgap in the same change (delete-not-alias, per CLAUDE.md).

**Not this finding:** F-033 (fully closed — this is the one thing F-033's own fix newly exposed at one layer up, not a gap in F-033's fix); F-037 (the one-shot/no-supervision problem this investigation also surfaced — bigger, independent of this finding's classification question, deliberately not fixed alongside this stopgap); `directory.rs::DirectoryFetchError` (already correctly typed — this finding is entirely about it not surviving `start_vpn`'s own return type, not about the type itself).

### F-037 — health-monitor's auto-reconnect is a one-shot, unsupervised recovery attempt with no retry and no follow-up monitoring on failure

**Status:** Open — newly discovered during F-036's Step 0, deliberately not fixed alongside F-036's stopgap. Real severity, needs its own Step 0 before any implementation.  
**Recorded:** 2026-08-11 — found while investigating F-036.  
**Cite:** `daemon.rs` ~lines 668-681 (`spawn_health_monitor`'s "ALL circuits dead" branch: `break`s the health-monitor's own interval loop, then `tokio::spawn`s a separate one-shot task that sleeps 3s and calls `start_vpn` exactly once); `start_vpn` ~line 2279 (`spawn_health_monitor(...)` call, reached only after circuits are successfully built — the only place monitoring gets re-established).  

**Finding:** The health-monitor's auto-reconnect is a one-shot, unsupervised recovery attempt with no retry and no follow-up health monitoring on failure. The monitoring loop that would detect further problems `break`s and exits BEFORE the reconnect attempt even starts; a successful reconnect re-spawns monitoring (`start_vpn` ~line 2279) but a FAILED reconnect — for ANY reason, not just F-033/F-036's verification case — leaves the daemon with zero active circuits, zero health monitoring, and zero visibility, permanently, until a human manually intervenes. This is independent of F-033/F-036's verification-classification question and would exist even if `start_vpn` never failed on verification grounds at all. Real severity: a transient failure (a brief network blip during the 3-second sleep, one bad handshake attempt) has the same permanent-dead-state outcome as a serious one, with nothing distinguishing them and nothing retrying either.

**Required close-out:** a real design decision, not implementation wiring — does a failed auto-reconnect need its own retry loop? Exponential backoff? A max-attempts count before the daemon gives up and surfaces the failure to a human (vs. retrying forever)? Should the *existing* health-monitor loop keep running instead of `break`-ing, so a failed reconnect gets re-evaluated on the next interval tick rather than needing its own bespoke retry mechanism? Needs its own Step 0 given the design surface, same treatment as 2G/§4.4 got before ADR 0007.

**Not this finding:** F-036 (the verification-classification question at the same call site — narrower, already stopgapped, independent of this finding's supervision-gap question); F-033 (fully closed — the pattern this finding's "for ANY reason" framing generalizes beyond, not a re-opening of it).

### F-038 — AS/provider/country diversity data must come from trusted consensus, never relay self-declaration (decision, not a bug)

**Status:** Decided — blocks implementation of §4.1's remaining 2 diversity rules, §3.1, §3.3's remaining 2 rules, and §3.4 (stake weighting) until the verification source/update mechanism is designed.  
**Recorded:** 2026-08-11.  

**Decision:** AS/provider/country attributes used for security-critical relay diversity (§4.1's remaining 2 of 5 rules, plus §3.1) MUST originate from trusted, signed directory/consensus metadata — never from relay self-declaration. Relay self-declarations MAY be retained as informational data but MUST NOT satisfy diversity constraints, consistent with this project's existing rule that relay identity/keys come from the verified consensus, never from the wire (same principle as `handshake.md` §5's relay-key rule, now extended to geo/network metadata). The specific verification source and update mechanism (DirAuth-side lookup? operator-attested with spot-checking? something else) is NOT YET DECIDED and needs its own scoped design pass, same treatment as ADR 0007/0009 got. §3.1, §3.3's remaining 2 rules, and §3.4 (stake weighting) are all BLOCKED on this decision — do not implement against self-declared data as a stopgap, that would ship something that looks like diversity enforcement while providing none.

**Required close-out:** scoped design pass on the verification source/update mechanism for AS/provider/country data, same treatment 2G/2H (ADR 0007/0009) got before implementation. Only after that lands can §3.1, §3.3's remaining 2 rules, and §3.4 be implemented for real.

**Not this finding:** the 2 of 5 §4.1 diversity rules already enforced (fingerprint/family, subnet — `directory::diversity_narrow`, unaffected by this decision, already sourced from verified consensus); F-034 (`nodelist_from_consensus()` dropping verified fields — a plumbing bug, not a trust-source decision).

### F-039 — `revocations` (§2.3) is an untyped mixed array (fingerprints + DirAuth key_ids), disjoint by format convention only, documented only in the non-normative tier

**Status:** Open — spec gap, not urgent, not blocking current implementation.  
**Recorded:** 2026-08-11 — found while closing F-031/guard-set wiring Step A.  
**Cite:** `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §2.3 schema comment (`"revocations": [ /* fingerprints, dirauth key ids */ ]`); `spec/` — grepped every `spec/*.md` file for "revocation", zero matches; `directory.rs::nodelist_from_consensus()` (F-031 Step A's implementation, commit `7c00062`) and its `f031_revocation_wiring_tests` module.  

**Finding:** `ConsensusDocument.revocations` (§2.3) is a single untyped `Vec<String>` mixing two unrelated identity kinds — relay fingerprints and DirAuth key IDs — with no discriminator field. The two ID spaces are currently structurally disjoint by FORMAT convention only (fingerprint: `"b2:"` + 64 hex chars; DirAuth key_id: short slugs like `"da-01"`), not by schema enforcement — nothing prevents a future change from breaking this disjointness. This field's actual meaning is documented ONLY in `document/architecture/` (explanatory tier), with zero mention anywhere in `spec/` (normative tier) — grepped, confirmed empty. Per this project's own precedence rule (`spec/` wins when documents disagree, and `spec/` is supposed to be authoritative for anything wire/schema-relevant), this is a real spec gap.

**Required close-out:** either split `revocations` into two typed fields (`revoked_relay_fingerprints`, `revoked_dirauth_key_ids`) in a future schema revision, or formally document the shared-array convention in `spec/wire.md` or `spec/handshake.md` with the discriminator rule stated explicitly (e.g., "entries starting with `b2:` are relay fingerprints, all others are DirAuth key_ids") so it's normative, not just an architecture-doc comment.

**Not this finding:** F-031's guard-set revocation wiring itself (`directory.rs`, Step A) — correctly relies on the format-disjointness and has a test (`dirauth_key_id_in_revocations_does_not_falsely_revoke_a_relay`) proving no false-positive match today; this finding is that the reliance rests on convention, not enforced schema, and should be tightened before more consumers depend on the same untyped array — not that today's implementation is wrong.

### F-040 — `load_or_construct_set()`'s persisted-set reachability check probes sequentially, not in parallel

**Status:** Open — low severity, no correctness issue, real measured latency cost. Fix whenever `guard.rs` gets touched next.  
**Recorded:** 2026-08-11 — found while adding Step B's `..._rebuilds_when_persisted_primary_is_unreachable` test (commit `2dd5426`).  
**Cite:** `guard.rs::load_or_construct_set()` — the `for member in set.connection_order(now) { if is_reachable(&member.address).await { ... } }` loop; contrast with `probe_reachable()`'s `tokio::task::JoinSet`-based parallel batch used for fresh set construction, a few lines below in the same function.  

**Finding:** `load_or_construct_set()`'s persisted-set reachability check probes `connection_order()`'s entries SEQUENTIALLY, unlike `probe_reachable()`'s parallel batch used for fresh set construction. Measured: 6.01s when both checked primaries were unreachable (~3s timeout each, sequential). This only affects the "persisted set exists but its primary/warm members are dead" path — cold start and healthy-persisted-set paths are unaffected (a healthy primary is found on the first, immediate probe; cold start never reaches this loop at all, since `load_set()` returns `None`).

**Required close-out:** low severity (rare path, no correctness issue, just latency), but a real, measured cost worth fixing by reusing the same `JoinSet`-based parallel probing pattern already built for fresh construction, whenever this file gets touched next.

**Not this finding:** `probe_reachable()` itself — already correctly parallel, this is what the fix should be modeled on, not a second instance of the same gap.

### F-041 — check_and_rotate's scheduled task (Step C) updates bookkeeping on its own cadence, independent of any live circuit using the now-excluded guard

**Status:** Open — deliberately not closed in Step C. Needs its own design pass before any fix.  
**Recorded:** 2026-08-11 — recorded ahead of Step C's implementation, per explicit scope confirmation that this task must not touch live circuits.  
**Cite:** `guard.rs::check_and_rotate()` (pure, zero I/O, mutates `GuardSet` in memory only); Step C's new dedicated scheduled task (`daemon.rs`, 10-minute cadence matching `ROTATE_SECS`) that calls it and persists the result; the separate `ROTATE_SECS`/`ROTATE_BYTES` circuit-rebuild task (`daemon.rs`) and `start_vpn`'s initial connect — both independent of Step C's task.  

**Finding:** check_and_rotate's scheduled task (Step C) updates guard_set.json and excluded-guards persistence on its own 10-minute cadence, independent of start_vpn's initial connect and the ROTATE_SECS circuit-rebuild task. If a guard-set rotation excludes the guard currently used by an ACTIVE circuit, that circuit continues routing through the now-excluded guard until the next unrelated event (user reconnect, or the rotation task's own ROTATE_SECS/ROTATE_BYTES trigger) happens to rebuild it. This is a real gap between bookkeeping correctness and live-traffic correctness, deliberately not closed in Step C — rebuilding an active circuit from a background task is a disruptive, user-visible action that deserves its own design pass (should it happen only for Revoked/RemovedFromConsensus, the two unconditional triggers, since those are the security-relevant ones? should there be user-visible notice? what's the UX for a mid-session forced reconnect?) rather than being decided as a byproduct of scheduling.

**Required close-out:** a scoped design pass on whether/how Step C's task should be allowed to affect live circuits — likely restricted to the two unconditional/security-relevant triggers (Revoked, RemovedFromConsensus) if implemented at all, with an explicit answer on user-visible notice and reconnect UX, before any code changes a live circuit from a background bookkeeping task.

**Not this finding:** Step C's persistence correctness itself (`save_set()`/`save_excluded()` both firing correctly for exclusion-worthy rotations — that's the task's actual scope, verified separately); F-037 (health-monitor's unsupervised one-shot reconnect — a different task, different failure mode, not about bookkeeping-vs-live-traffic staleness).

### F-042 — `check_and_rotate()`'s refill could immediately re-select a guard the same call had just excluded

**Status:** CLOSED — found and fixed in the same pass, during Step C's live-wiring and test-writing.  
**Recorded:** 2026-08-12 — found while writing Step C's dual-persistence test; the caller-supplied `excluded` set's staleness made the gap visible for the first time since `check_and_rotate()` had no real caller before Step C.  
**Cite:** `guard.rs::check_and_rotate()` (the `refill_warm_slot(set, candidates, excluded, now)` call inside the rotation loop, now `refill_warm_slot(set, candidates, &in_cycle_excluded, now)`); `guard.rs::refill_warm_slot()` (its exclusion filter, unchanged — the bug was in what it was handed, not in the filter itself); `RotationTrigger::warrants_permanent_exclusion()`; the new regression test `guard::tests::revoked_guard_cannot_refill_its_own_vacated_slot_same_cycle`.  

**Finding:** `check_and_rotate()`'s `refill_warm_slot()` call used the caller-supplied `excluded` set unmodified, with no awareness of fingerprints evicted earlier in the SAME `check_and_rotate()` call. This meant a guard evicted this cycle for an unconditional trigger — confirmed **Revoked**, not RemovedFromConsensus — could be immediately re-selected to fill its own vacated slot, before the persisted `ExcludedGuards` file was ever written, defeating F-031's no-re-eligibility guarantee at the exact moment it was supposed to apply. `RemovedFromConsensus` was investigated and confirmed NOT vulnerable in practice: a relay missing from consensus is, by construction, missing from the same `candidates` slice `refill_warm_slot` draws from (both `in_consensus` and the refill pool are derived from one fresh fetch in `probe_and_rotate`), so it structurally cannot be redrawn. `Revoked` has no such protection — revocation is a flag on an otherwise-still-listed relay (§2.3), not delisting, so a just-revoked relay remains present in the fresh candidate array with `revoked: true` and was the single most likely candidate for immediate re-selection. Pre-existing since `check_and_rotate()` was built in Phase 3 Part 1 (F-031's rotation-trigger work); never exercised until Step C's live wiring and test-writing surfaced it, since nothing called `check_and_rotate()` for real before Step C.

**Fixed:** `check_and_rotate()` now accumulates its own in-cycle exclusion set (`in_cycle_excluded`, seeded from the caller's `excluded` snapshot), adding `old_fingerprint` to it the instant a trigger with `warrants_permanent_exclusion() == true` fires for a member — before that same iteration's `refill_warm_slot()` call, and carried forward to every later iteration in the same `check_and_rotate()` call. This closes the general case (any current or future exclusion-worthy trigger), not a Revoked-specific patch — deliberately not fixed by having `refill_warm_slot()` check `RemoteNode.revoked` directly, since that would leave the identical gap open for any future unconditional-and-exclusion-worthy trigger this project adds later. Verified by temporarily reverting the fix (`refill_warm_slot(set, candidates, excluded, now)`) and confirming both the new regression test and Step C's dual-persistence test fail without it, then restoring the fix and confirming both pass.

**Required close-out:** none — closed.

**Not this finding:** F-031's exclusion rule itself (correct — this was a gap in *when* the rule took effect, not in what the rule says); the persisted `ExcludedGuards` file's own correctness (F-041/Step C — unaffected, this fix is entirely in-memory, same-call scope); `RemovedFromConsensus`'s handling (investigated, confirmed structurally safe under `probe_and_rotate`'s current wiring — not a second instance of this gap, though the general fix protects it too if that invariant ever changes).

### F-043 — `network_attribution`'s lookup step has no defined behavior for a relay with more than one endpoint

**Status:** Open — scoped to Step B (the real dataset lookup implementation), does not block Step A (schema/aggregation).  
**Recorded:** 2026-08-12 — surfaced during `network_attribution` implementation Step 0, deliberately deferred rather than decided inline.  
**Cite:** ADR 0010 §1 ("the relay's own already-verified endpoint IP" — phrased as if singular); `descriptor.rs::RelayDescriptorContent.endpoints: Vec<Endpoint>` / `dirauth/vote.rs::RelayListing.endpoints: Vec<Endpoint>` (both plural — a relay can legitimately advertise more than one transport/IP).  

**Finding:** ADR 0010's mechanism (§1) describes the DirAuth lookup as operating on "the relay's own already-verified endpoint IP," but `endpoints` is `Vec<Endpoint>` throughout this codebase's schema — a relay can advertise multiple endpoints (different transports, potentially different IPs). ADR 0010 does not say which endpoint(s) a DirAuth's AS/provider/country lookup should use: the first one, all of them requiring agreement, or something else. This is purely a **lookup-side** question — it does not affect the `network_attribution` schema (§2, already landed) or the aggregation logic (§4, per-fingerprint k-agreement over whatever tuple each DirAuth's vote proposes), since aggregation is indifferent to how any individual DirAuth arrived at its proposed tuple.

**Required close-out:** when Step B (the real dataset-backed lookup mechanism, deliberately deferred per ADR 0010 §3/the Step 0 lookup-vs-aggregation boundary) is scoped, decide explicitly: single canonical endpoint (which one, and by what rule), or multi-endpoint agreement (and what happens on intra-relay disagreement across its own endpoints — a different question from ADR 0010 §5's cross-DirAuth disagreement).

**Not this finding:** ADR 0010 §5's cross-DirAuth disagreement handling (settled, orthogonal — that's disagreement between DirAuths about one relay's classification; this is ambiguity within a single relay's own multiple advertised endpoints, upstream of any DirAuth's lookup even running); the schema/aggregation work already landed (unaffected either way this is resolved).

### F-044 — ADR 0005 §4.1's identity-field agreement prose is ambiguous between two readings; code + vector already settle it, prose doesn't say so

**Status:** Open — documentation-clarity only, no code change, not urgent.  
**Recorded:** 2026-08-12 — surfaced while correcting ADR 0010 §4's false claim of reusing this exact rule (see that correction, same date).  
**Cite:** `document/decisions/0005-consensus-aggregation-determinism.md` §4.1's table row for `identity`/`onion_keys`/`endpoints`/`exit_policy`/`contact`/`stake`/`version`/`published`: "Require byte-identical agreement among the ≥ k including votes... If disagreement → omit the relay"; `dirauth/consensus.rs::aggregate()`'s actual implementation (`let mut locks: HashSet<...> = ...; if locks.len() != 1 { continue; }`); `spec/vectors/consensus_aggregate.json`'s `identity_disagreement_omit` case (3-of-5 voters agree, 2 disagree → relay omitted entirely).  

**Finding:** ADR 0005 §4.1's prose — "byte-identical agreement among the ≥k including votes" — is genuinely ambiguous between two readings: (a) *unanimous* agreement among every vote that includes the relay at all (what the code actually does: `locks.len() != 1` fires on ANY disagreement, regardless of how large the agreeing majority is), or (b) agreement among *any* k-sized subset of the including votes (a more permissive reading that would tolerate a minority of disagreeing votes). This is the exact same phrasing ambiguity that produced ADR 0010's own now-corrected false claim of reusing this rule (recorded the same date) — the words alone don't disambiguate, and it's easy to read them as (b). The ambiguity is not live in practice: `consensus_aggregate.json`'s existing `identity_disagreement_omit` vector (3 of 5 voters agree on one identity, 2 disagree on another — the exact shape that distinguishes (a) from (b)) is tested and expects the relay to be **omitted entirely**, confirming reading (a) is the intended, tested behavior, matching the code. There is no code-vs-spec mismatch here — the code and the vector agree with each other; only the prose fails to state which of the two readings it means.

**Required close-out:** tighten ADR 0005 §4.1's table-row wording to explicitly state the rule is unanimous agreement among all including votes (not "any k-subset agrees"), removing the ambiguity rather than leaving it to be re-derived from the vector each time. Low urgency — no behavior is wrong today, this is purely making already-correct, already-tested behavior harder to misread from the document alone.

**Not this finding:** ADR 0010 §4 (the network_attribution aggregation rule) — already corrected to explicitly choose and justify reading (b)'s k-subset behavior for that specific field, a deliberate divergence from ADR 0005's reading (a), not a repeat of this ambiguity; `dirauth/consensus.rs`'s actual relay-identity aggregation logic (correct and vector-confirmed, not in question).

### F-045 — §4.1's guard/exit same-country and same-client-AS rule is positional and has no home yet

**Status:** Open — deliberately deferred out of Phase 3's AS/provider/country diversity wiring; needs its own scoped implementation pass.  
**Recorded:** 2026-08-12 — surfaced while extending `violates_diversity` with the general AS/provider rules (§4.1 rules 4/5, ADR 0010).  
**Cite:** architecture §4.1's trailing sentence: "guard and exit MUST NOT be in the same country, and MUST NOT be in the same AS as each other or as the client's own AS where the client can determine it"; `directory.rs::violates_diversity()` (the general no-two-hops-in-a-path check this rule does NOT fit); `directory.rs::select_path()` (where hop position/role is actually known).  

**Finding:** Unlike §4.1's other four rules (fingerprint/family, subnet, AS, provider — all now wired into `violates_diversity`, a general "no two hops in this path may share X" pairwise check with no concept of hop position), the guard/exit country-and-AS rule is positional: it applies specifically to the guard and exit roles, not to any two arbitrary hops, and additionally references "the client's own AS where the client can determine it" — a third comparison point `violates_diversity`'s two-argument shape has no way to express. `violates_diversity`/`diversity_narrow` structurally cannot host this rule without changing what they mean. It needs its own check, most likely inside `select_path()` after guard/exit roles are assigned, once it has both hops' `NetworkAttribution` (now available via `RemoteNode`, landed this session) and — separately — a way to determine the client's own AS, which does not exist anywhere in this codebase yet.

**Required close-out:** a scoped implementation pass covering: where in `select_path()` this check runs (after both guard and exit are chosen, presumably fail-closed like every other §4.1 rule); how "the client's own AS" is determined (this client has no AS/geoip lookup capability of any kind today — ADR 0010's mechanism is entirely DirAuth-side); and what happens when the client's own AS can't be determined (§4.1's own wording — "where the client can determine it" — already anticipates this as a real, expected case, not an error).

**Not this finding:** §4.1 rules 4/5 (general same-AS/same-provider, any two hops) — fully wired into `violates_diversity` this session, not part of this gap; `NetworkAttribution` on `RemoteNode`/`GuardSetMember` — already landed and sufficient for this rule's guard/exit comparison once written, the missing piece is the client's-own-AS determination and the positional wiring, not the underlying data.

### F-046 — §4.1's guard/exit-vs-client-own-AS rule (clause c) has no settled trust model, unlike the DirAuth-side network_attribution work

**Status:** Open — split out of F-045 during its Step 0; deliberately not blocking F-045's closure on clauses (a)/(b) (guard/exit same-country, guard/exit same-AS-as-each-other), which are independent and fully implementable now.  
**Recorded:** 2026-08-13 — surfaced while scoping F-045's implementation: architecture §4.1's trailing sentence bundles three separate comparisons, and only two of them (guard-vs-exit country, guard-vs-exit AS-as-each-other) are relay-to-relay. The third — guard/exit vs the client's own AS — requires the client to determine its own AS number, and no mechanism for this exists anywhere in this codebase (confirmed by full-codebase search: zero AS/geoip/ASN concept client-side, only `stun.rs`'s raw external-IP discovery for NAT hole-punching, with no enrichment of any kind attached to the discovered address; no GeoIP/ASN crate in `Cargo.toml`).  
**Cite:** architecture §4.1: "...or as the client's own AS where the client can determine it"; `src/stun.rs` (the only existing client-side network-position mechanism, and it stops at a raw `SocketAddr`); `document/decisions/0010-network-attribution.md` (the precedent this is NOT the same as — see Finding).  

**Finding:** Unlike the DirAuth-side `network_attribution` work (ADR 0010), which had its trust model settled before implementation began (Option 2: DirAuth-computed from consensus, no relay/client input — decided and Accepted), clause (c) has no settled trust model at all. The options carry a real privacy tradeoff that §4.1's own "where the client can determine it" hedge already anticipates as a live possibility, not an edge case to paper over:
- **Local-only lookup** (a bundled GeoIP/ASN dataset the client queries against its own STUN-discovered IP): never touches the network, but adds a new client-side dataset dependency that needs its own update/staleness story.
- **Live third-party or DirAuth query**: would leak the client's real IP to a network party as a side effect of a diversity check — this directly conflicts with CLAUDE.md's forbidden-logging stance that client IP is radioactive, even hashed or truncated. Almost certainly disqualified on its face, but recorded here rather than silently assumed, since the alternative needs to be a deliberate choice, not a default nobody decided.
- **Treat "cannot determine" as the permanent default**: fully spec-compliant as written (the clause is explicitly conditional), but means this specific sub-clause is never enforced, ever, in the current design.

**Required close-out:** a dedicated design pass — likely its own ADR, same weight as 0007 (shared randomness) or 0010 (network_attribution) — that picks one of the above (or another option not listed here) and states the reasoning, before any implementation is scoped.  
**Not this finding:** clauses (a) and (b) of the same §4.1 sentence (guard/exit same-country, guard/exit same-AS-as-each-other) — both relay-to-relay only, no client-side data needed, fully implementable now, tracked to closure under F-045 instead.

### F-047 — three `tests/` integration files' `RemoteNode` literals were left behind when `network_attribution` landed; the session's routine verification set never runs them

**Status:** CLOSED — fixed as a tiny prerequisite step ahead of the F-032 ml_kem_768/fingerprint gap closure, confirmed via actual build before being trusted as real (not assumed from a grep).  
**Recorded:** 2026-08-13 — surfaced while scoping the F-032 gap-closure task: `RemoteNode` gained an 18th... 14th field, `network_attribution`, in commit `3289388` ("Phase 3: wire network_attribution into diversity checks"), which mechanically updated 15 of 18 known `RemoteNode {...}` construction sites, but not the 3 under `tests/`: `tests/release19_remediation_tests.rs:43`, `tests/beta_phase1_tests.rs:23`, `tests/release6_reputation_tests.rs:21`.  
**Cite:** the three files above; commit `3289388`.  

**Finding:** `cargo build --no-run --test release19_remediation_tests --test beta_phase1_tests --test release6_reputation_tests` failed with `error[E0063]: missing field 'network_attribution' in initializer of 'RemoteNode'` at all three sites — confirmed broken by an actual build, not inferred. This had been broken since `3289388` landed (2026-08-13) and was not caught because this session's routine "full verification standard" (`cargo build --bin zero`, `cargo test --bin zero`, `cargo test --bin zero --features dev-fixtures`, `cargo test --lib`, `cargo test --test regression_anchors`) never compiles or runs standalone `tests/*.rs` integration test binaries — each is its own separate Cargo test target, and none of the five routine commands touches them. This is a real blind spot in the verification ritual itself, not just a one-off missed edit: the same class of miss will recur on the next `RemoteNode`/`HopInfo` field addition unless the routine set is widened, or these three targets are folded into a broader `cargo test --workspace` / explicit per-target pass.  

**Required close-out:** fixed here (added `network_attribution: None,` to all three literals, matching every other test-helper site's convention). Not fixed here, and worth a future decision: whether to widen the routine verification set to include `tests/*.rs` targets going forward, so this class of gap surfaces immediately rather than at the next unrelated field-carry task.  
**Not this finding:** F-034 (production code, `nodelist_from_consensus()`, hand-copying and silently dropping consensus fields) — a different bug shape; this is compile-time-caught test-helper drift, not a silent runtime data drop.

### F-048 — `release19_remediation_tests.rs::r19_1_select_path_none_vs_some_produces_different_weights` has been silently failing since `d0fac3d` (Phase 3 Part 1's subnet-diversity check)

**Status:** Open — discovered as a side effect of fixing F-047's compile error in the same file; deliberately NOT fixed here, out of scope for the F-032 ml_kem_768/fingerprint task in progress.  
**Recorded:** 2026-08-13 — surfaced immediately after F-047's fix made this file compilable again for the first time since `network_attribution` landed; the file had been failing to even compile, which masked this separate, older runtime assertion failure underneath.  
**Cite:** `tests/release19_remediation_tests.rs:38-76` (`r19_1_select_path_none_vs_some_produces_different_weights`, `make_node()` helper); commit `d0fac3d` ("Phase 3 Part 1 — diversity, bandwidth weight, guard-set core"), which added the same-/16 subnet-diversity check to `violates_diversity`/`select_path`.  

**Finding:** All 4 fixture nodes in this test (`make_node("127.0.0.1:9001", ...)` etc.) share the address `127.0.0.1` — same exact IP, therefore same IPv4 /16. Once `d0fac3d` added the same-/16 exclusion rule (§4.1 rule 3), `select_path(&nodes, 3, true, None)` correctly fails closed for this fixture (`None`), but the test asserts `path_no_rep.is_some()`, "path must be selectable without rep" — so the assertion has been wrong since `d0fac3d`, not because path selection is broken, but because the fixture predates the diversity rule and was never updated to match it. `deep_tests.rs`'s own `full_nodelist()` helper (same commit) was updated with distinct-/16 addresses and carries an explicit comment about exactly this: "Distinct /16 per node (F-034/Phase 3 Part 1 subnet-diversity check) — same-/16 nodes used to be fine to combine into one path; that's exactly what this phase makes fail closed." This `tests/` file's fixture was not given the same treatment.  

**Required close-out:** diversify the 4 fixture addresses to distinct /16s, same pattern `deep_tests.rs::full_nodelist()` already uses — small, mechanical, no production code change. Not done here; this task's scope is F-032's ml_kem_768/fingerprint plumbing only.  
**Not this finding:** F-047 (the compile error that was masking this) — a different bug, already closed; this finding is what F-047's fix uncovered underneath, not the same defect.

### F-049 — `release6_reputation_tests.rs::select_path_l3_with_rep_returns_four_hops` has the same same-/16-fixture bug as F-048, different file

**Status:** Open — discovered by a full, unfiltered `cargo test` sweep across every `tests/*.rs` target, done specifically to check for more instances of F-048's bug class before proceeding with the F-032 gap-closure task. Deliberately NOT fixed here.  
**Recorded:** 2026-08-13.  
**Cite:** `tests/release6_reputation_tests.rs:45-54` (`node_list_l3()` helper), `tests/release6_reputation_tests.rs:613-618` (`select_path_l3_with_rep_returns_four_hops`); same root cause as F-048, commit `d0fac3d`.  

**Finding:** `node_list_l3()` builds guard/relay/mix/exit all on `127.0.0.1` (`"127.0.0.1:9001"` through `"127.0.0.1:9004"`) — same IPv4 /16 across all 4 roles. `select_path(&node_list_l3(), 3, true, Some(&rep))` now correctly fails closed (`None`) per the same-/16 diversity rule from `d0fac3d`, but the test asserts `path.is_some()`, "L3 path must build with 4 distinct nodes." Confirmed by direct build: `test result: FAILED. 68 passed; 1 failed`. This is the identical bug shape as F-048 — a same-IP fixture written before the subnet-diversity rule existed, never updated — just a second, independent instance in a different file, not a regression from anything done in this session's own work.  

**Required close-out:** diversify `node_list_l3()`'s 4 addresses to distinct /16s, identical fix shape to F-048's required close-out. Not done here.  
**Not this finding:** F-048 (the same bug class, `release19_remediation_tests.rs`) — same root cause, different file/fixture, tracked separately since they're independent test files that each need their own fixture edit.

### F-050 — `release18_operations_tests.rs::r18_full_ops_assessment_no_fail_subsystems` fails on live network reachability, not a code or fixture bug

**Status:** Open — discovered by the same full sweep as F-049. Deliberately NOT fixed/investigated further here; flagged as likely environmental, not asserted as such without more evidence.  
**Recorded:** 2026-08-13.  
**Cite:** `tests/release18_operations_tests.rs:313-326` (`r18_full_ops_assessment_no_fail_subsystems`); `src/operational_monitor.rs:930-956` (`run_ops_assessment()`), `src/operational_monitor.rs:80-160` (`assess_circuit_traffic`, "Real Circuit Traffic" subsystem name).  

**Finding:** `run_ops_assessment()` calls `crate::alpha_validation::collect_deployment_inventory().await`, which performs a live reachability probe of real relay nodes over the actual network, then feeds the resulting `reachable_count`/`total_count` into `assess_circuit_traffic()`. In this sandboxed session environment, the probe failure surfaced as `"Real Circuit Traffic"` reporting `OpsStatus::Fail`, which `r18_full_ops_assessment_no_fail_subsystems`'s strict "zero FAIL subsystems" assertion catches. Notably, the sibling test `r18_full_ops_assessment_overall_ready` (same file, also calls `run_ops_assessment()`) PASSED in the same run — `overall_ready` is computed from `r18_8`'s (the meta "alpha readiness") status only, not from whether any individual subsystem reports FAIL, so the two tests aren't actually contradictory, just different strictness levels over the same live-network-dependent data. This looks like a test that requires real network connectivity to a live deployment to pass, and is not expected to pass in an isolated/offline build environment — but this has NOT been confirmed by tracing `collect_deployment_inventory()`'s actual node list or by testing in a known-connected environment, so it is reported here as the most likely explanation, not a settled conclusion.  

**Required close-out:** confirm whether this test is genuinely environment-dependent (and if so, whether it should be `#[ignore]`d by default, or gated behind a feature/env var for CI vs. live runs) or whether it reveals a real regression in `collect_deployment_inventory()`/`assess_circuit_traffic()`. Not investigated further here — out of scope for F-032's ml_kem_768/fingerprint task.  
**Not this finding:** F-048/F-049 (same-/16 fixture bugs) — a different failure shape (live network dependency, not a static fixture issue).

### F-051 — this session's routine verification standard does not exercise `tests/*.rs` as a group; every prior "full verification standard passed" claim should be read as scoped accordingly

**Status:** Open — process/discipline finding, not a code defect. Recorded after F-047/F-048 were found as accidental side effects of unrelated work, and F-049/F-050 were found only because a full sweep was run specifically to check for more of the same.  
**Recorded:** 2026-08-13.  
**Cite:** F-047, F-048, F-049, F-050 (all four found via `tests/*.rs` paths this session's routine checks never touch); the routine verification standard itself: `cargo build --bin zero`, `cargo test --bin zero`, `cargo test --bin zero --features dev-fixtures`, `cargo test --lib`, `cargo test --test regression_anchors`.  

**Finding:** This session's routine verification standard does not exercise `tests/*.rs` integration test files as a group — those are separate compiled targets only checked when a specific task happens to touch one by name. F-047 and F-048 were both discovered as accidental side effects of unrelated work, not by routine verification. A full, unfiltered `cargo test` sweep run specifically to check for more of the same then surfaced two more, independent, previously-unknown failures (F-049, F-050) — confirming the blind spot is real and not merely theoretical: 4 of the repo's ~80 `tests/*.rs` targets currently fail, and none of that was visible through this session's routine checks alone. This means every prior "full verification standard passed" claim in this session's history should be understood as scoped to the routine four (now five, including this sweep) commands, NOT as a genuine full-repository sweep — a real, if narrow, gap in this session's own verification discipline.  

**Required close-out:** recommend adding a full `cargo test` (or explicit `tests/*.rs` enumeration) to the routine verification set going forward, at minimum periodically, not just when a task happens to touch a specific integration file. Not decided or implemented here — a process recommendation, not a code change.  
**Not this finding:** the four underlying test failures themselves (F-047 closed; F-048/F-049/F-050 open) — this finding is about the verification process that failed to surface them promptly, not about the failures' individual root causes.

### F-052 — ZeroCert / 0x31 (already deployed in production) is a non-consensus, classical-only, single-key trust root, and is the project's own documented legacy mechanism

**Status:** Open — HIGH PRIORITY. Surfaced as a prerequisite investigation before scoping Layer C (handshake_engine wiring); reframes F-017's "blocked, waiting on relay identity" framing — the gap is not just that the good mechanism isn't wired yet, it's that the mechanism currently live in production is structurally weaker than this project's own stated threat model and already documented as slated for retirement.  
**Recorded:** 2026-08-13.  
**Cite:** `src/cert.rs` (`ZeroCert`, `verify()`, 264-byte format, single Ed25519 `dir_signature`); `src/daemon.rs:4687` (`verify_cert_for_hop`), `src/daemon.rs:4778` (`get_dir_pubkey`, reads `~/.zero_protocol/dir_pubkey`); `src/node_loop.rs:228` (`load_cert_for_port`, reads `~/.zero_protocol/node_{port}_cert.bin`); `document/migration/INVENTORY.md:85` (generated, Phase 2 row: `cert.rs | REWRITE | ... | Subsumed by descriptor + consensus; ZeroCert format retired`).  

**Finding:** `MSG_HANDSHAKE_PQ_AUTH` (0x31, "ZeroCert-authenticated") is already wired into real production circuit-building code (`daemon.rs`'s `build_one_circuit`/`build_one_circuit_tls`, `node_loop.rs`'s relay-side response handling) — it is not a stub. But its authentication does not root in the DirAuth consensus trust model at all:
- `dir_pk` (the key `ZeroCert::verify()` checks the cert's signature against) comes from `get_dir_pubkey()`, which reads 32 raw bytes from a local file. Grepped the whole repo: nothing writes, publishes, rotates, or ties this file to `TrustedAuthoritySet`/the DirAuth k-of-n consensus in any way — it is self-provisioned, out-of-band, trust-on-read.
- The relay side is symmetric: `load_cert_for_port()` reads a raw cert blob from a local file with no visible issuance protocol anywhere in `src/`.
- The cert's `ed25519_pk` (its core identity claim) is never cross-checked against verified consensus data at all. `x25519_pk` is cross-checked against `HopInfo.x25519_pk` only when that field happens to be non-empty — for any node sourced outside verified consensus, this check is silently skipped, and the single-key cert signature is the entire authentication.
- The signature itself is classical-only (Ed25519), not the ML-DSA65 dual-signature scheme used everywhere else in this project for exactly this reason (post-quantum forgery resistance) — a structural gap relative to this project's own stated threat model, not a hypothetical one.
- A single compromised `dir_sk_seed` forges valid certs for any relay identity — no k-of-n threshold, no visible rotation or revocation mechanism, the same "silently trust whatever config is present" anti-pattern F-019 already found and fixed for `TrustedAuthoritySet::load()`, except here it was apparently never addressed.
- `document/migration/INVENTORY.md` (this project's own generated, do-not-hand-edit module-state tracker) already documents `cert.rs` as `REWRITE`, "Subsumed by descriptor + consensus; ZeroCert format retired" — this is not a novel judgment call, the project already decided this.

One thing checked and confirmed sound: the `None`-dir_pubkey failure path (`daemon.rs:3800-3814`, `RES-01`) correctly hard-fails rather than silently treating an unverifiable cert as verified.

**Deployment impact — stated plainly, for anyone outside this working session, not just future implementation planning:** this is a live limitation of the CURRENT production authentication path, not a future gap. Any relay authenticated via `MSG_HANDSHAKE_PQ_AUTH` (0x31) in the current deployed build relies on a single classical Ed25519 signature from a locally-provisioned key file with no relationship to DirAuth consensus, no PQ signature, and no revocation mechanism. Anyone relying on this project's PQ/DirAuth trust guarantees today should understand that relay authentication itself does not yet benefit from either property.

**Required close-out:** a deliberate decision — not made here — on what happens to 0x31/ZeroCert once Layer C's consensus-authenticated handshake lands: retire it outright (matching the inventory's own stated plan), or something else. This decision should happen before, not during, any Layer C implementation, since Layer C's design already assumes consensus-sourced relay authentication is the answer — building it without addressing the currently-deployed alternative leaves two live authentication mechanisms with different (and unequal) security properties running concurrently.  
**Not this finding:** F-017 (the onion-layer/handshake cutover itself) — this finding is about what's *already deployed* and its weaknesses, not about the plan to replace it, which F-017 already covers at the architecture level without having examined 0x31's specific trust root until now.

### F-008a re-verification follow-up (not resolved here)

`F-008a`'s status (`document/V3_MASTER.md:134-139`) still reads "Open — BLOCKED on Phase 2 (directory/consensus)," recorded 2026-08-07, citing `HopInfo` having "only a placeholder string" for relay identity data. This session's own Phase 2/Phase 3 work (network_attribution, F-032 Layer A/B) has since landed real, verified-consensus-sourced `fingerprint`, `x25519_pk`, and `ml_kem_768` on `RemoteNode`/`HopInfo`. Whether this actually closes F-008a's original blocker has **not been verified** — flagging this explicitly as its own small follow-up rather than asserting resolution: confirm whether F-008a's original blocker (no real relay identity source) is now actually closed, given fingerprint/x25519/ml_kem_768 all now flow from verified consensus to `RemoteNode`/`HopInfo`. If closed, update F-008a's tracker status explicitly rather than leaving it reading as still-blocked when it may not be. Not done in this pass — this is a note that the check is needed, not the check itself.

### F-023 — `min_stake_guard/mix/exit` and `s_min` absent from `PARAM_DEFAULTS`, blocking §4.2 `stake_weight` implementation

**Status:** Open — plumbing gap, not a trust-model question (see reasoning below).  
**Recorded:** 2026-08-13 (freshly authored this session from fresh investigation — no original F-023 entry exists anywhere in this document's history; the number was referenced by F-035's text as if an entry existed, but a direct grep for `### F-023` returns nothing. This is a reconstruction from fresh code/doc reading, not a recovered original — do not treat it as a verbatim reproduction of whatever the original F-023 investigation found, same honesty standard as F-025/F-026/F-027's post-branch-loss entries).  
**Cite:** `dirauth/consensus.rs::PARAM_DEFAULTS` (9 entries, confirmed fresh: `path_len_l2, path_len_l3, link_pad_rate, loop_rate_l3, mix_delay_max_ms, guard_lifetime_days, circuit_max_lifetime_s, rekey_interval_s, replay_window` — none of `min_stake_guard`, `min_stake_mix`, `min_stake_exit`, `s_min`); `consensus_params.rs` (no stake accessor either); `descriptor.rs::Stake` (`amount: String, locked_until: String, proof: String` — opaque, unparsed); architecture §2.6 (`min_stake_guard/mix/exit` row, "see §16.3"), §4.2 (`stake_weight(stake) = min(1.0, (s/s_min)^0.5)`), §16.3 (stake tiers: Mix 1×, Guard 3×, Exit 5× "base"), §20 (`B-2` — stake denomination, an explicitly open business decision).  

**Finding:** `min_stake_guard`, `min_stake_mix`, `min_stake_exit`, and `s_min` are confirmed absent from `PARAM_DEFAULTS` today — Phase 3 Part 1's wiring pass covered §2.6's first 9 param rows exactly and stopped before row 10 (stake) and row 11 (`min_rep_for_role`, a separate gap, not this finding). `descriptor.rs::Stake.amount` remains an opaque, unparsed string. The weighting formula itself (§4.2) and the threshold values (§16.3) are both fully specified — this is a wiring gap, not a missing design, matching the `mix_delay_max_ms`/`rekey_interval_s` Phase 3 Part 1 pattern rather than needing an ADR: no new trust-model decision is required, the existing precedent (`bandwidth_factor()`/`rep_weight()`, both computed client-side in `directory.rs::apply_rep_filter()` from consensus-supplied or client-local inputs) directly supports `stake_weight()` following the same shape — a client-side function, not a DirAuth-computed vote output. One real plumbing wrinkle: §2.6's row is three separate per-role minimums (`min_stake_guard/mix/exit`), not a single shared `s_min` despite §4.2's formula notation — the calling code needs to select the right `PARAM_DEFAULTS` entry by the candidate's role.  

**Caveat, checked explicitly rather than assumed — genuinely unpinned unit convention:** searched the whole repo (`spec/`, architecture doc, `src/`) for any numeric anchor on what "base" (§16.3's unit) concretely means — found nothing. No `STAKE_BASE` constant, no numeric definition anywhere, only the 1×/3×/5× multiplier table. The ratio `amount/s_min` is unit-agnostic in formula terms (both numerator and threshold are meant to be expressed in the same "base" unit, whatever it turns out to be), so this does not block the plumbing work — but it requires DirAuths and relay operators to share an *implicit* convention for what "base" numerically means, and that convention is not specified anywhere yet. A mismatch here would silently produce a meaningless (not erroneous) weight — no error, no panic, just a number that doesn't mean what it's assumed to mean. Recording this precisely now, the same way ADR 0010 §9 stated its own honesty limits, so this isn't later mistaken for a fully-closed unit question just because the arithmetic compiles and runs.  

**Required close-out:** add `min_stake_guard`/`min_stake_mix`/`min_stake_exit` to `PARAM_DEFAULTS` (values per §16.3: role-relative multiples of an as-yet-unpinned base unit — B-2 doesn't need to resolve first, since the ratio is unit-agnostic); parse `Stake.amount` as a number; implement `stake_weight()` alongside `bandwidth_factor()` in `directory.rs`; wire it into `apply_rep_filter()`'s weight product, selecting the per-role minimum by the candidate's `node_type`. Separately, and NOT blocking this: see F-055 for the unverified-`Stake.proof` gap this plumbing would inherit as-is.  
**Not this finding:** F-035 (`position_weight` — zero implementation, a materially bigger gap, its own entry); F-055 (whether the `amount` being weighted was ever actually verified as real/locked stake — a different question from whether the arithmetic is wired).

### F-054 — F-023 and F-024 were referenced by later findings but never given standalone tracker entries

**Status:** Open — process/discipline finding, same category as F-051.  
**Recorded:** 2026-08-13. Caught only when this session's Step 0 for F-023 tried to re-read its original text and found no entry existed.  
**Cite:** F-035's text ("Unlike `stake_weight` (F-023's gap...)"); this document's own numbering sequence (`### F-021`, `### F-022`, then directly `### F-028` — F-023 through F-027 have no entries at that point in the file; F-025/F-026/F-027 were later added out of numeric order, but F-023/F-024 never were).  

**Finding:** F-023 was referenced by name in F-035's finding text as though it had its own entry, but no `### F-023` (or any other heading form) exists anywhere in this document's history. F-024 is referenced nowhere and also has no entry — unknown whether it was ever meant to exist, or the number was simply skipped. This is a gap in this session's own findings-ledger discipline: a finding number got used in prose before (or instead of) ever being written up standalone, and nothing caught it until an unrelated Step 0 investigation needed to read it back.  

**Required close-out:** a periodic audit of the full findings list for other dangling references (a finding number mentioned in another entry's text with no corresponding standalone heading) — not just this one instance, since the same gap could exist elsewhere in this ~50-entry document and wouldn't be caught by anything short of a deliberate sweep. Not done here — recording the need, not performing the sweep.  
**Not this finding:** F-023 itself (now has a real entry, written this session); F-051 (the `tests/*.rs` verification-coverage gap — a different process gap, same general category of "this session's own discipline had a blind spot").

### F-055 — `Stake.proof` has no verification logic anywhere; `stake_weight()` would trust `amount` as an unverified self-report

**Status:** Open — not blocking F-023's plumbing implementation, but the resulting weight's real-world meaning depends on this being addressed.  
**Recorded:** 2026-08-13.  
**Cite:** `descriptor.rs::Stake` (`proof: String`, never read/verified anywhere in `src/` — grepped); F-021/F-022 (the analogous bandwidth-measurement-fabrication gap: self-reported bandwidth without DirAuth verification); ADR 0009 (the precedent for stating an honest "this weights by X, does not verify X occurred" framing rather than implying more assurance than exists).  

**Finding:** Even once F-023's plumbing lands, `stake_weight()` would be pure arithmetic over whatever value is present in `Stake.amount` — nothing in this codebase verifies that `Stake.proof` actually attests a real, DirAuth-confirmed, locked stake. This is the same unsolved-fabrication shape §16.4 already names for bandwidth ("self-reported bandwidth is a faucet... measured_mbps comes only from DirAuth active measurement, never from the operator") — except no equivalent DirAuth-side verification step exists for stake anywhere in this codebase today. Wiring `stake_weight()` without addressing this makes the resulting weight only as trustworthy as an unverified self-report, even though the arithmetic itself will be correct.  

**Required close-out:** once `stake_weight()` lands (F-023), give it the same honest framing ADR 0009 established for its own honesty-limits case: state plainly, in the code and in this tracker, "this weights by claimed stake, does not verify staking occurred" — not implying more assurance than exists. Longer-term close-out is a real DirAuth-side stake-verification mechanism, analogous to §16.4's bandwidth-measurement layers; out of scope for F-023's plumbing pass.  
**Not this finding:** F-023 (the arithmetic/wiring gap — purely mechanical, independent of whether the input is trustworthy); F-021/F-022 (the bandwidth-side analogue of this exact problem, already tracked separately).

### F-056 — §3.3 probation mechanism has no prior investigation, no implementation, and needs its own ADR-weight design decision before any code

**Status:** Open — Step 0 only. Explicitly NOT plumbing-scoped like F-023 (stake weighting); needs a design decision before implementation starts, not a wiring pass.  
**Recorded:** 2026-08-13.  
**Cite:** architecture §3.3 "Admission pipeline" (7-day "Untrusted weight" probation gate; separate reputation×age role-eligibility gates: mix ≥25 rep/≥3 days, guard ≥40 rep/≥14 days/≥95% uptime, exit ≥50 rep/≥14 days/signed exit-operator agreement); `directory.rs::apply_rep_filter()` (the existing multiplicative weight chain and its `.max(1.0)` floor); `descriptor.rs::RelayListing.published`/`dirauth/vote.rs::RelayListing.published` (unwritten in production, semantics unspecified); ADR 0010 (the precedent for this class of decision — DirAuth-independent attestation vs. self-reported data).  

**Finding:** §3.3's probation mechanism (7-day Untrusted-weight gate, plus separate reputation×age role-eligibility gates for mix/guard/exit) has no prior investigation, no implementation, and needs its own ADR-weight design decision before any code — not plumbing, unlike stake weighting (F-023). Two structural findings from Step 0:

1. Probation is a binary EXCLUSION gate, not a continuous weight factor — it must NOT be implemented inside `apply_rep_filter()`'s existing multiplicative chain, since that chain's deliberate `.max(1.0)` floor (preventing full exclusion for bandwidth/reputation/stake) would silently defeat probation's entire purpose if reused naively; it belongs as a pre-weighting filter step, matching the existing `.filter(online)`/`.filter(!blacklisted)` pattern.

2. "When did this relay first appear" cannot be self-reported the way stake's `amount` can be — `RelayListing.published` is unwritten in production, has unclear republish-vs-first-seen semantics, and a relay backdating it would trivially defeat Sybil-resistance, the mechanism's whole stated purpose. This needs a DirAuth-independently-observed first-seen concept, schema-represented in consensus, not a client-side timestamp parse — same class of decision as ADR 0010's AS/provider/country trust model.

**Required close-out:** its own ADR before implementation starts, resolving: how DirAuths independently observe and agree on a relay's first-seen date (and whether/how that's schema-represented in the consensus document); confirmation that the exclusion-gate shape (not a weight factor) is correct before any code is written. Not decided or implemented here.  
**Not this finding:** F-023 (stake weighting — genuinely plumbing-scoped, formula and thresholds fully specified, no new trust-model question); F-055 (stake's unverified-self-report gap — a related but distinct shape, since stake_weight's arithmetic can safely proceed over an unverified value without itself creating a new exploitable bypass, unlike probation where an unverified age claim directly defeats the mechanism).

---

## Session summary — 2026-08-14 through 2026-08-28

This file went untouched for two weeks while work continued on branch
`claude/zero-protocol-v3-audit-8kxac9`. Nothing above this line was
re-verified or edited — appended per this repo's own append-only
convention. This section is a catch-up index, not a replacement for the
individual PR/commit history or the full reports it summarizes (all still
live under `docs/migration/` and `document/decisions/`).

### B′ payments — implemented and shipped

- **B′ selected and implemented** as Zero Protocol's payments architecture:
  non-transferable, per-Guard, self-derived client credentials (root secret
  + Guard fingerprint → HKDF → `DualKeyPair::derive_guard_scoped`), no
  issuer, no blind-signature step. `src/payments_bprime/*`,
  `src/bprime_bridge.rs`.
- **ADR 0027** (`document/decisions/0027-bprime-increment-closure-wire-messages.md`)
  — `BPRIME_INCREMENT_CLOSE`/`BPRIME_INCREMENT_ACK` wire messages
  (`WirePacketType` 0x10/0x11), full client↔Guard increment-closure
  protocol, encode/decode in `wire_cell.rs`, test vectors in
  `spec/vectors/`.
- Guard-side (`node_loop.rs`) and client-side (`bprime_bridge.rs`, `daemon.rs`)
  wiring complete: increment observation/acceptance, health-monitor/P10
  circuit-rebuild integration, `FileDurableStore` persistence, redemption/
  epoch-tick integration, crash-consistency (`persistence.rs`/`recovery.rs`
  with intent records, write-boundary regression tests).
- **Governance decisions recorded, not yet legally cleared:**
  `docs/migration/PAYMENTS_FINAL_ADR.md` (Rev 2), `PAYMENTS_FINAL_ARCHITECTURE_DECISION.md`
  — B′ selected pending legal/finance approval; PG-5 Option B adopted for
  DirAuth governance (administrative/trust-anchor split); commercial model
  = Zero as principal VPN service provider. **Primary legal gate L1**
  (service-credit vs. regulated stored-value characterization) is the one
  blocker that reverses B′ if it fails — **not resolved, counsel
  confirmation required.**
- **Status line, current and accurate as of this session** (also recorded
  in `docs/migration/PAYMENTS_FINAL_ADR.md` and
  `PAYMENTS_GOVERNANCE_DECISION_BRIEF.md`):
  Payments architecture/design: **finished**. Payments prototype:
  **finished**. Payments live integration validation: **pending**.
  Production Payments: **still gated by legal/finance/security/PG-5.**

### Legacy payment code — retired (governance), then deleted (code)

Full audit trail: `docs/migration/FINAL_LEGACY_CODE_RETIREMENT_AUDIT.md`,
`SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` (flagged unreliable — do not trust),
`document/decisions/0015-*.md` §6, `document/decisions/0017-*.md` §4.

- **Retired and deleted from source** (governance-approved, then code
  removed): `src/credentials.rs` (blind-RSA anonymous credentials),
  `src/double_spend.rs`, `src/link_handshake.rs` (pre-V3 handshake,
  superseded by `handshake_engine.rs`/`handshake_runtime.rs`),
  `src/economics.rs` (50/50 revenue split — superseded by
  `payments_bprime::treasury::RoleShares`; its sublinear reward curve
  conflicted with a frozen B′ anti-Sybil rule, "no volume-proportional
  subsidy, ever"), `src/proof_of_relay.rs` **implementation** (its
  `sign_dummy`/`verify_dummy` were never real signatures).
- **Concept retained**, code deleted: the adjacent-relay bilateral
  min-reconciliation receipt model (`proof_of_relay.rs`'s design, not its
  code) — canonical home is now `docs/migration/PAYMENTS_FINAL_ADR.md` §14,
  the only existing design for interior Mix/Exit compensation (a problem
  B′ itself doesn't address). Any future implementation must use real
  signatures (`crypto::dual_sign`/`ed25519_sign`), never the deleted
  dummy scheme.
- **`src/accounting.rs` explicitly retained, unaffected** — active
  production bandwidth/contribution tracking, unrelated to the retired
  reward-model code or to B′'s ledger.
- Two dedicated test files + their vector fixtures deleted alongside
  (`tests/phase7_anonymous_credentials_*`, `tests/phase9_economics_accounting_*`) —
  no independent regression coverage lost (B′ has its own
  `BilateralReceipt`/`reconcile_receipts` coverage in
  `payments_bprime::quality`).
- Commits: `257cc7d` (governance docs), `e3cc483` (code deletion).

### Authoritative node / DirAuth dependency — audited, then fixed

Full report: `docs/migration/V3_AUTHORITATIVE_NODE_DIRAUTH_DEPENDENCY_AUDIT.md`.

- **Verdict: production V3 requires authoritative consensus — DHT cannot
  replace it.** Every V3 handshake call site (client, and Guard/Mix/Exit
  alike via the shared `node_loop.rs` receive path) fails closed on an
  empty `live_consensus_tip`, regardless of `--directory=dht` mode. DHT
  supplies relay *discovery* only — no consensus-shaped record type
  exists in it at all.
- **Gap found and fixed this session:** the cached consensus tip was
  validated at fetch time but never re-checked for expiry on read.
  **Fixed** (commit `f9724d4`): new `dirauth::observation::ConsensusFreshness`
  cache `(period, hash, valid_until_unix)`, written atomically alongside
  the existing tip on every successful fetch, reusing the document's own
  already-computed `valid_until + MAX_CLOCK_SKEW_SECS` boundary (no new
  duration invented). New single authoritative helper
  `dirauth::fresh_consensus_hash(now_unix)` now gates all three V3
  handshake call sites (`daemon.rs` ×2 client-side, `node_loop.rs`
  relay-side). 12 new tests, full validation matrix green (one
  pre-existing, unrelated `transport.rs` entropy-test failure, unchanged).
- `dev_consensus_service.rs` reconfirmed development-only (compile-feature
  + runtime-env double-gated, absent from production binaries).

### PG-5 (DirAuth administrative/trust-anchor split) — designed, not built

Full reports: this session's "PG-5 Implementation Size Analysis" and
"PG-5 Administrative DA ↔ Trust-Anchor Contract" turns (not yet written to
a standalone `docs/migration/` file — summarized here; re-run/re-request
if the full text is needed and not found elsewhere).

- **Headline finding:** `src/dirauth/` is a verification-and-schema
  library, not a monolithic authority to split. No DirAuth-producing code
  path (`aggregate()`, `ConsensusVote` construction, production consensus
  signing) has any production caller anywhere in this repository. PG-5 is
  "build the authority from reusable primitives," not "split an existing
  service."
- **Contract defined (read-only, not implemented):** administrative DA
  produces `relays[]`/`network_attribution[]`/`revocations[]`/`params{}`/
  commit-reveal-carrying votes; trust-anchor's core new obligation is to
  **independently re-run `aggregate()` on the received vote set and refuse
  to sign on any mismatch** — the one security mechanism this whole split
  depends on, currently unimplemented anywhere, including in
  `dev_consensus_service.rs` (which signs a document it built directly,
  not one it re-derived).
- **No wire/schema change required** — `ConsensusDocument`/`ConsensusVote`
  already sufficient. `ADMIN_K`/`TRUST_K` already separable via existing
  `AggregateContext.k`/`TrustedAuthoritySet.k` fields, just not yet
  assigned values.
- **Open governance questions, unresolved by any existing document:**
  `ADMIN_K` value, `TRUST_K` value/cardinality, which "transparency log"
  concept PG-5 means (ADR-0023's `merkle_knowledge_root` vs. ADR 0006 Part
  B's public consensus history — F-020 above, still open), a
  revocation-consistency rule (no-silent-un-revocation, unspecified
  anywhere), relay-submission replay/rate-limit policy.
- **Classification: B — specific governance questions remain**, not a
  reopened architecture and not yet implementation-ready.

### What is still pending / not started

- **L1 legal characterization of B′'s increment** — the one blocker that
  reverses the payments architecture decision if it fails. Not this
  project's to resolve in code.
- **PG-5 governance values** (`ADMIN_K`, `TRUST_K`, transparency-log scope,
  revocation-consistency rule, relay-submission policy) — listed above.
- **PG-5 actual implementation** (administrative DA service, trust-anchor
  service, relay→DirAuth submission channel) — none exist; explicitly not
  built this session (read-only design only, per each task's own
  instruction).
- **Consensus-fetch.rs** (ADR 0008 in-network `CONSENSUS_REQ`/`RESP`) —
  still dead code, mid-flight per an Accepted ADR, not legacy; not
  finished, not removed.
- **F-020** (public transparency log, ADR 0006 Part B) — still open, now
  additionally entangled with the PG-5 transparency-log naming ambiguity
  above.
- **F-021/F-022** (bandwidth-measurement fraud-resistance) — still open,
  directly inherited by PG-5's "administrative capacity measurement"
  function with no new mitigation proposed this session.
- Everything else already tracked as Open above this line in this
  document (F-001, F-002, F-003, F-008/F-008a, F-009/F-015, F-014/F-014a,
  F-017, F-020–F-028, F-031 remainder, F-035, F-036(b), F-037, F-039, F-052,
  F-054's sweep, F-056) — **not touched, not re-verified, this session**.

### Housekeeping note for future sessions

Going forward, this file should be updated alongside each commit/push in
this line of work, per explicit user instruction — not left for another
multi-week gap. Treat this section as the catch-up baseline; append new
dated entries below it rather than editing it.

---

## 2026-08-28 — PG-5 dev/test Administrative-DA + Trust-Anchor harness implemented

Follow-on to the PG-5 governance decision package above (classification
**B — implementation can start with explicit dev-test placeholders**).
Builds the smallest runnable dev/test PG-5 Option B network: real
Administrative DA + Trust Anchor services, with the load-bearing security
property — trust anchor independently re-derives and byte-compares before
signing — actually implemented and tested (previously only designed).

**NOT production PG-5.** Every headcount/threshold is `DEV_TEST_ONLY`;
production values remain governance-gated exactly as this document's PG-5
entries above already record. No `spec/` change, no ADR, no wire-format
addition beyond reusing two already-specified shapes verbatim (see below).

### What was built

- **`src/dirauth/dev_admin_da.rs`** (new) — 5 admin-DA identities
  (`ADMIN_DA_COUNT_DEV_TEST_ONLY=5`, `ADMIN_K_DEV_TEST_ONLY=3` = `floor(n/2)+1`,
  ADR 0005's formula reused unchanged), domain-separated dev key derivation
  (`zero-pg5-dev-admin-da-v1`), `DevAdminDaState::submit_descriptor()` with
  freshness/replay rejection and DEV_TEST_ONLY per-fingerprint + global
  rate limits (checked before signature verification, deliberately), and
  `produce_vote()`. 11 tests.
- **`src/dirauth/dev_trust_anchor.rs`** (new) — 5 trust-anchor identities
  (`TRUST_ANCHOR_COUNT_DEV_TEST_ONLY=5`, `TRUST_K_DEV_TEST_ONLY=3`),
  independently domain-separated dev keys (`zero-pg5-dev-trust-anchor-v1`
  — distinctness proven by test, not just asserted). `validate_candidate()`
  implements the full pre-sign contract: verifies every admin vote
  signature against a roster, rebuilds `AggregateContext` **only from the
  trust anchor's own held chain state** (never from the candidate/caller —
  this is what makes "cannot reduce ADMIN_K" structurally true, not just
  policy), re-runs `aggregate()` on the original vote set, and
  byte-for-byte JCS-compares the result against the candidate — refusing
  to sign (`AggregationMismatch`) on any tamper, proven directly by test.
  `ValidatedConsensusBody` is a newtype with a private field; `sign()`
  accepts only that type — the trust-anchor-cannot-sign-a-raw-candidate
  property is enforced by the type system, not convention. 16 tests.
- **`src/dirauth/dev_pg5_service.rs`** (new) — the network-facing layer:
  - `AdminDaSubmissionServer` — real `POST /submit` HTTP endpoint per
    admin DA, reusing the existing `RelayDescriptor` JSON shape verbatim
    (no new wire format).
  - `start_publication_server` — real `GET /api/v1/consensus` HTTP
    endpoint, byte-identical URL/response shape to `dev_consensus_service.rs`,
    serving an already trust-anchor-signed document (never builds or signs
    one itself).
  - The admin-DA→trust-anchor vote handoff and inter-trust-anchor signing
    coordination are deliberately **not** put on any wire — no such
    protocol exists in `spec/`, so `run_pg5_round()` (test-only
    orchestration) performs both as in-process calls, per CLAUDE.md rule 1.
  - 19 tests: publication/submission endpoint behavior (items 27–30),
    real end-to-end client verification through the **unmodified**
    `DirectoryClient::fetch_nodes() → verify_consensus_raw() →
    fresh_consensus_hash()` path using a `dirauth_roots.toml` built from
    the harness's own trust-anchor roster — not `TrustedAuthoritySet::dev_fixture()`
    (item 31), tamper rejection (item 32), admin/trust-anchor roster
    non-overlap (item 33), threshold fail-closed behavior (items 34–35),
    DHT-cannot-become-authoritative structural check (item 36), round
    determinism for replay detection (item 37), and a direct proof that a
    malicious candidate builder cannot smuggle a lowered `ADMIN_K` past a
    trust anchor whose held state says otherwise (item 38) — plus a full
    5-of-5 end-to-end scenario and six failure-mode variations (1/2/3
    admin DAs offline, 1/2/3 trust anchors offline), each asserting the
    correct threshold behavior.
- **`src/dirauth/consensus.rs`** — added `AggregateContext.previous_revocations:
  Vec<String>`, folded into the revocation set union in `aggregate()` —
  closes the "silent un-revocation" gap identified in this document's
  governance decision package (a revocation no longer vanishes just
  because no admin DA re-votes it in a later period). No un-revocation
  mechanism is introduced; that remains open and governance-gated.
  4 pre-existing tests updated for the new field; all still pass unchanged.

### Explicitly NOT done (per this task's own constraints, matching this
### document's existing PG-5 entries)

- No production-readiness claim; no production authority keys deployed;
  no unresolved governance decision (headcounts, transparency-log scope,
  key custody) implemented as final policy.
- No installation/operator document written yet.
- B′, V3 WireCell/handshake, DHT semantics, hidden services: untouched
  (verified via `git diff --stat` — only `consensus.rs`/`mod.rs` modified,
  three new files added).
- Transparency logging: not implemented, not faked — the trust anchor's
  `validate_candidate` has an explicit `policy` extension point (step 19)
  documented as the boundary where a real transparency-log check would
  attach, deliberately left as always-accept in the dev harness.
- Randomness: reuses `sr.rs`'s existing commit/reveal primitives
  unchanged (item 22 test) — no new beacon.

### Validation run this session

- `cargo check --lib` and `--features dev-fixtures`: both clean.
- `cargo test --lib`: 596 passed pre-existing baseline / 648 passed with
  this task's additions (52 new: 11 + 16 + 19 in the three new modules,
  plus updated `consensus.rs` tests) — **one pre-existing failure**,
  `transport::tests::test_obfs_v3_entropy_guarantee`, confirmed via
  `git stash` to fail identically on the pre-task baseline — unrelated to
  this work, not a regression.
- `cargo test --lib --features dev-fixtures`: 648 passed, same one
  pre-existing unrelated failure.
- `cargo clippy --lib` and `--features dev-fixtures`: no errors.
- `dirauth::dev_pg5_service` module (the one touching the process-wide
  `LIVE_TIP`/`LIVE_FRESHNESS` singletons) re-run 3× to confirm no flake
  from shared test state, guarded with the same reset-at-boundaries
  convention `directory.rs`'s own singleton tests established.

### What is still pending / not started (from here)

- Real multi-process bring-up of the 10-role dev topology (this session's
  topology is one Tokio runtime standing up real sockets for each role,
  not 10 separate OS processes) — sufficient to prove the wire contracts
  and the security property, not a deployment rehearsal.
- The operator-facing installation/runbook document (explicitly deferred
  per this task's own constraint).
- Every governance value this document's PG-5 entries already list as
  OPEN or DEFAULT-RECOMMENDATION-ONLY remains exactly that — nothing in
  this session's code changes or resolves a governance question, by
  design.

---

## 2026-08-28 (2) — PG-5 correction: gradual authority growth (n=1→5), not a fixed n=5

The prior entry's dev harness had implicitly hardcoded a 5-member pool for
both admin-DAs and trust-anchors. **Correction**: the intended dev/test
program is a growth curve — `n = 1 → 2 → 3 → 4 → 5` — with `5` as this
program's MAXIMUM testnet population, never a starting default and never a
production decision either way. Refactored the harness to be
n-parameterized so the SAME code supports every population size in that
range without duplication.

### What changed

- **`src/dirauth/dev_pg5_config.rs`** (new): `DEV_TEST_ONLY_MAX_AUTHORITY_COUNT=5`,
  `DEV_TEST_ONLY_INITIAL_AUTHORITY_COUNT=1`, `derive_threshold(n) = n/2+1`
  (single source both pools use), `AuthorityPoolConfig{n,k}` (validated
  constructor, `is_below_bft_safe_minimum()` for `n<3`). 5 tests.
- **`src/dirauth/dev_admin_da.rs`** / **`dev_trust_anchor.rs`**: removed
  the fixed `..._COUNT_DEV_TEST_ONLY=5` / `..._K_DEV_TEST_ONLY=3`
  constants (CLAUDE.md rule 5 — delete the path replaced, no dual paths);
  identity fixtures (`dev_fixture(i)`) were already pool-size-agnostic
  (pure function of `i`), so no change was needed there.
- **`src/dirauth/dev_pg5_service.rs`**: `run_pg5_round()` now takes
  `admin_n`/`trust_n` explicitly (each validated via `AuthorityPoolConfig`,
  each roster spanning exactly `1..=n`) instead of assuming a fixed 5;
  `trust_anchor_roster(trust_n)` replaces the old fixed-5
  `full_trust_anchor_roster()`. All 19 existing tests updated to the new
  signature; ~28 new tests added covering: the exact threshold matrix
  (n=1→k=1, n=2→k=2, n=3→k=2, n=4→k=3, n=5→k=3) via REAL rounds, not just
  arithmetic; the full per-stage failure matrix from the task
  specification (online-count succeed/fail boundary for every n,
  admin/trust pools checked independently); pool independence (mismatched
  admin/trust sizes, roster non-overlap); scale-up 1→2→3→4→5 (existing
  key material provably unchanged across growth, via a real
  `dev_fixture(1)` byte-comparison at every stage); an unadmitted
  authority (valid key, but index outside the current roster) proven
  unable to sign, distinct from a merely-offline one; authority removal
  with three explicitly distinguished mechanisms (temporary offline vs.
  permanent roster shrink vs. `TrustedAuthority.revoked` key revocation —
  no new removal/revocation semantics invented); n<3 production
  guardrails; n=5 full end-to-end operation through a real
  `DirectoryClient`; cross-pool key isolation at matching indices; the
  task's named mixed-population matrix (3/1, 3/2, 5/3, 3/5); and a mixed
  Guard/Mix/Exit round proving both "V3 client" and "V3 relay" consume
  the published document correctly (this codebase has one
  `DirectoryClient`-based fetch path used by both roles — there is no
  separate relay-side consensus consumer to test independently).

### Documentation facts collected (installation document NOT written — per this task's explicit instruction)

- **Configuring n=1..5**: `run_pg5_round(relay_descs, admin_n, online_admin, trust_n, online_trust_anchor, period, now_unix)` in `dev_pg5_service::topology` — pass `admin_n`/`trust_n` directly; `online_admin`/`online_trust_anchor` are 1-based fixture indices, a subset of `1..=n`.
- **Adding an authority**: increase `n` and include its index in the `online_*` slice; its key material (`DevAdminDaIdentity::dev_fixture(i)` / `DevTrustAnchorIdentity::dev_fixture(i)`) is deterministic and pre-existing — no key generation step, no restart needed within this harness (it's an in-process function call, not a running daemon). A real deployment would need a restart/reconfiguration step; this harness doesn't model that operational cost.
- **Removing an authority**: decrease `n` (permanent) or simply omit its index from `online_*` for one round (temporary); key revocation is the separate, already-existing `TrustedAuthority.revoked` flag.
- **Threshold derivation**: `k = floor(n/2)+1`, single implementation in `dev_pg5_config::derive_threshold`, ADR 0005's formula, reused unchanged.
- **Files touched**: `src/dirauth/{dev_pg5_config.rs (new), dev_admin_da.rs, dev_trust_anchor.rs, dev_pg5_service.rs, mod.rs}`.
- **Ports/endpoints**: `AdminDaSubmissionServer` binds an ephemeral `POST /submit` per admin DA; `start_publication_server` binds an ephemeral `GET /api/v1/consensus` — both bind `127.0.0.1:0` in tests (real port assigned by the OS, returned to the caller).
- **Key locations**: none on disk — all dev keys are derived in-memory, deterministically, from a domain-separated BLAKE2b seed (`zero-pg5-dev-admin-da-v1` / `zero-pg5-dev-trust-anchor-v1`) plus the 1-based fixture index. No key file, no key store, in this dev harness.
- **State locations**: `DevAdminDaState` (in-memory, per admin-DA, holds accepted descriptors + rate-limit bookkeeping) and `dirauth_roots.toml` (only written by tests, to a temp `$HOME`, to exercise the real `TrustedAuthoritySet::load()` path).
- **Startup order**: admin DAs accept descriptors → produce votes → an untrusted candidate-builder step calls `aggregate()` → trust anchors independently re-derive/validate/sign → publication server serves the result. All in-process function calls in this harness; a real topology would need admin DAs and trust anchors to actually run as separate processes/services with a real (yet-to-be-specified) transport between them.
- **Restart/reconfiguration**: this harness has no persistent process to restart — each `run_pg5_round()` call is a fresh, self-contained round. A real service would need an explicit restart to pick up a roster change (no hot-rotation semantics exist or are implied here, per this task's own instruction not to invent any).
- **Health/status**: none implemented — out of scope for this dev/test harness; `RoundOutcome`'s `admin_pool`/`trust_pool` fields are the closest analogue (post-hoc round result, not a live health check).

## 2026-08-31 — ADR 0028 implemented: relay-mediated EXTEND/EXTENDED telescoping

Client now dials only the Guard directly; hops 2+ are reached via
EXTEND/EXTENDED (spec/handshake.md §3), the relay resolving each next-hop
address from its own verified consensus (never a client-supplied address,
never the DHT). Real 4-role PG-5 testnet (Guard/Mix1/Mix2/Exit): circuit
build + real SOCKS5/HTTP request-and-response confirmed end-to-end over 9
consecutive full traffic passes.

### What changed

- **Wire**: `next_hop_fingerprint [u8;32]` at CREATE/EXTEND payload offset
  1241 (spec/handshake.md §3; CREATE requires all-zero there, EXTEND
  requires non-zero) — raw BLAKE2b-256 digest, same identity as
  `fingerprint_from_ml_dsa65_pk()`. New vectors: `spec/vectors/handshake_codec.json`
  (`extend`, `extended` entries).
- **`consensus_index.rs`** (new): relay-local index over the verified
  `NodeList` (fingerprint → node, address → node), built once at startup
  and refreshed on a 60s interval; the sole authority EXTEND resolves a
  next hop against.
- **`node_loop.rs`**: EXTEND dispatch (TRANSIT peel-and-forward; TERMINAL
  dumb-proxies the client's own unmodified ephemeral keys to the resolved
  next hop as a real CREATE, so session secrets stay end-to-end
  client↔hop — the extending relay never learns them); new EXTENDED
  dispatch (backward-transit only — apply this hop's own bwd layer,
  remap to this hop's own cid, forward upstream); static-ECDH
  `derive_link_hdr_key` (`handshake_runtime.rs`) authenticates hop-to-hop
  header_mac on both.
- **`daemon.rs`**: `build_one_circuit_v3` no longer dials hops 2+ directly;
  builds EXTEND, sends only to the Guard, peels EXTENDED through the
  already-established hops (excluding the hop just added).
- **Three latent bugs found only by real multi-hop traffic** (none
  reachable pre-ADR-0028, since `sess.downstream` was always `None` when
  the client dialed every hop itself): (1) a relay's downstream-leg wire
  cid was never mapped back to its own upstream-facing session key —
  fixed via a reverse index (`resolve_relay_session_cid`); (2) independent
  relays' backward sequence counters both defaulting to a fixed `1`
  produced genuine `(key, tweak)` reuse in `apply_relay_backward_layer`
  once two sessions' cells shared a link — fixed by seeding
  `bwd_sequence` from the CSPRNG already used for `downstream_cid`, plus
  splitting EXTENDED's replay window from Data's (they're independent
  origins and a `SlidingReplayWindow` anchors to whichever it sees
  first); (3) the TCP/UDP return path and the ICMP-echo return path both
  had leftover single-hop-era assumptions (client-shared `hdr` key;
  reusing the forward sequence number) invalid once `sess.upstream` is a
  relay peer instead of the real client.
- **Not touched**: B′ (`payments_bprime`/`bprime_bridge`), PG-5 authority
  implementation, DHT, hidden services — confirmed via `git diff --stat`
  showing no changes to those paths.

## 2026-08-31 — CI finalized: main-only trigger, Cargo cache, release binary artifact, Strix scan, cargo fmt fixed for real

`.github/workflows/ci.yml` is now the single main-only CI gate. No protocol,
crypto, B′, PG-5, or DHT code changed — only the workflow file and a
repo-wide `cargo fmt` (whitespace/wrapping only, verified below).

- **Trigger**: `push: branches: [main]` with a `paths:` filter
  (`src/**`, `Cargo.{toml,lock}`, `tests/**`, `tools/**`, `examples/**`,
  `build.rs`, `rust-toolchain*`, `.github/workflows/**`); `pull_request` and
  the old `windows-native` branch trigger removed — no branch-protection
  policy in this repo required them.
- **Cargo cache**: explicit `actions/cache@v5` on `~/.cargo/registry`,
  `~/.cargo/git`, `target`, keyed
  `rust-${{ runner.os }}-${{ runner.arch }}-${{ steps.toolchain.outputs.cachekey }}-${{ hashFiles('**/Cargo.lock') }}`
  (`cachekey` from `dtolnay/rust-toolchain`'s own output, so a `stable`
  toolchain bump busts the cache too). `CARGO_INCREMENTAL: 0` — no benefit
  in a fresh-checkout CI run, only cache bloat and fragility.
- **cargo fmt root cause**: genuine repo-wide formatting drift, not a
  toolchain/config problem — 126 files had never been run through
  `cargo fmt` (default settings, no `rustfmt.toml` exists). Fixed by
  running `cargo fmt` once, repo-wide. Verified whitespace-only: every
  affected file's non-whitespace token stream is otherwise identical, and
  `cargo check`/`cargo test --lib` (default, `dev-fixtures`,
  `payments_bprime`) pass counts are byte-identical to the pre-format
  baseline (only the pre-existing, unrelated `transport::tests::
  test_obfs_v3_entropy_guarantee` failure persists, before and after).
- **Release binary artifact**: `release-artifact` job builds
  `cargo build --release --bin zero`, generates `SHA256SUMS.txt`
  (self-verified), writes `BUILD_INFO.txt`, uploads all three as
  `zero-binary-${{ github.sha }}` — download-and-verify only, never
  committed to git, never auto-deployed to any node.
- **Strix**: `security` job installs and runs Strix (`-n -t . --scan-mode
  standard`) against the full checkout (`fetch-depth: 0`), `permissions:
  contents: read` throughout — never write access. Fails closed if
  `strix_runs/` is missing/empty or a result file reports a non-completed
  status; fails the gate on any non-zero Strix exit (validated findings).
  Full `strix_runs/**` + a generated `strix-report.md` are uploaded as
  `strix-results-${{ github.run_number }}-${{ github.sha }}`, filtered for
  obvious secret-bearing filenames first. Not run against a live Strix
  backend in this environment (no Docker daemon / `STRIX_LLM` credential
  available, and `strix.ai` is unreachable from this sandbox) — the step
  is written from the current public Strix docs, untested end-to-end
  locally; the repo owner must supply `STRIX_LLM`/`LLM_API_KEY` secrets
  before this job can run for real.
- **Known, pre-existing, out-of-scope finding**: `tests/
  c3_5_6_7_v3_eligibility_tests.rs` does not compile against the current
  `RemoteNode`/`HopInfo` definitions (missing `ml_dsa65_pk` field) —
  predates this task (last touched at `581a8ff`, untouched here beyond
  whitespace). This is why `clippy`/`build`/`test-linux` are scoped to
  `--lib`/`--bin zero` (matching this CI task's own prescribed validation
  commands) rather than `--all-targets`: the old `ci.yml` already used
  `--all-targets` but its `test-linux`/`test-windows` jobs both depended
  on `fmt`, which was always red, so this breakage — and the large
  pre-existing `-D warnings` debt across `tests/`/`examples/`/`tools/` —
  has silently never actually run to completion in CI. Not fixed here
  (out of scope: not a formatting or workflow-file change).

## 2026-08-31 — CI final verification pass

Re-inspected `ci.yml`/`release.yml`/`project-tracker.yml`/`Cargo.{toml,lock}`
against the questions raised after the first CI finalization pass. Two gaps
found and closed; everything else confirmed already correct. No protocol,
crypto, B′, PG-5, or DHT behavior changed.

- **Dependency report was missing.** Added to the existing `audit` job
  (not a new job — reuses its already-installed `cargo-audit`/cache/
  toolchain): installs `cargo-outdated`, runs `if: always()` so it's
  produced even when the audit step above just failed, writes
  `dependency-report.md` (audit output + outdated output, both allow-listed
  advisories still named), uploads as
  `dependency-report-${{ github.run_number }}-${{ github.sha }}`.
- **`cargo audit` result** (run locally): CLEAN of un-tracked advisories.
  `RUSTSEC-2025-0134` (rustls-pemfile, already allow-listed) is the only
  advisory hit. `RUSTSEC-2026-0097` (the other allow-listed entry) no
  longer appears at all — `rand` in the current lock is `0.8.7` direct +
  `0.10.2` transitive, not the vulnerable `0.9` line; the ignore entry is
  now vestigial, left in place (harmless, not required to remove). One
  non-advisory **warning**: `chacha20 0.10.1` (the locked version) is
  **yanked** upstream; `0.10.2` is not and already satisfies Cargo.toml's
  `"0.10"` constraint. `cargo audit` treats "yanked" as a warning, not an
  error (exit 0 either way) — CI is not currently broken by this. Not
  fixed here: chacha20 is a crypto-sensitive dependency and this task's
  scope is verification/reporting, not dependency remediation, even for a
  `Cargo.lock`-only patch bump.
- **`cargo outdated` result** (run locally, direct deps only): SAFE
  PATCH — `aes` 0.9.2→0.9.3, `chacha20` 0.10.1→0.10.2 (the yanked-version
  fix above), `rand` 0.8.7→0.8.8. MAJOR, all crypto-sensitive, none
  touched — `argon2` 0.5→0.6, `blake2` 0.10→0.11, `curve25519-dalek`
  4→5, `ed25519-dalek` 2→3, `hmac` 0.12→0.13, `sha2` 0.10→0.11,
  `x25519-dalek` 2→3, `rand_core` 0.6→0.10, `rand_distr` 0.4→0.6.
  **Deliberately pinned, most sensitive**: `ml-kem` (exact `=0.3.0-pre`)
  and `kem` (exact `=0.3.0-pre.0`) — both untouched, exactly as before.
  Noteworthy for a future, separately-reviewed decision: a stable `kem
  0.3.0` and `ml-kem 0.3.2` now exist upstream (the pre-release pin's own
  existing comment already anticipated re-evaluating this once true).
  MAJOR, non-crypto: `rcgen`, `reqwest`, `toml`, `tun2`, `windows-sys`,
  `wintun`. Duplicate major versions already in the tree (expected
  ecosystem-transition debt, not actionable): `rand_core` 0.6/0.10,
  `digest` 0.10/0.11, `crypto-common` 0.1/0.2, `hybrid-array` 0.2/0.4,
  `signature` 2/3, `syn` 2/3, `getrandom` 0.2/0.4, `keccak` 0.1/0.2.
- **`cargo fmt --check`**: still clean (exit 0) — confirmed unchanged
  since the first pass.
- **`--all-targets` investigated further.** Two of the six previously-
  unlisted `--all-targets` compile failures turned out to be the exact
  same trivial, safe class as the already-authorized
  `c3_5_6_7_v3_eligibility_tests.rs` fix (a struct literal missing the
  `ml_dsa65_pk` field `RemoteNode`/`HopInfo` gained later) —
  `tests/phase5_path_selection_tests.rs` had the identical gap and got the
  identical one-line fix (`ml_dsa65_pk: String::new()`). Both files now
  compile clean under `--features dev-fixtures`. Five failures remain,
  all pre-existing and out of scope (not formatting, would require
  editing production code or substantially rewriting stale tests against
  a since-changed API — not authorized here):
  - `src/socks5.rs`'s `V3Socks5Event` enum has no `#[derive(Debug)]`,
    needed only by one `zero` binary unit test's `panic!("{other:?}")` —
    a production-file change, not attempted.
  - `tests/phase1d_zdil_signed_delta_tests.rs` (2 errors),
    `tests/phase1f_zdil_sync_tests.rs` (6), `tests/phase1h_zdil_canary_tests.rs`
    (9), `tests/phase1i_zdil_adversarial_simulation_tests.rs` (27) — all
    stale against a substantial, already-shipped `zdil`/`dirauth::trust`/
    wire-constant API evolution (renamed `DeltaError` variants, removed
    `DirAuthKnowledgeAggregator::new`/`KnowledgeDeltaVerifier::new`/
    `InMemoryNodeRegistry::admit_node`/`BoundedPoissonLambda::value`,
    removed `AuthorityIdentity`/`AuthorityPks`/`VerifiedKnowledgeDelta`
    types, renamed wire-size constants, `ConsensusDocument` field
    removals, private-field/struct visibility changes) — a real,
    coordinated rewrite each, not a "smallest fix."
  - First attempt at this hit `Caused by: No space left on device` on
    the `zero` binary's own test target — a sandbox disk-allowance
    artifact (this session's writable quota, not a real compile error);
    resolved by clearing `target/debug/deps` and re-running with
    `cargo check` (lighter than `build`) instead.
  - `clippy`/`build`/`test-linux`/`test-windows` remain scoped to
    `--lib`/`--bin zero` for this reason — enabling `--all-targets` in CI
    now would immediately fail on these five, unrelated to any change in
    this task.
- **Everything else reconfirmed unchanged from the first pass**: main-only
  + path-filtered trigger, `actions/cache@v5` key, Strix job
  (`permissions: contents: read`, fail-closed completion check, no
  secrets uploaded — still not run against a live backend: no Docker
  daemon and `strix.ai` itself is unreachable from this sandbox, confirmed
  again this pass), release-artifact job (`target/release/zero` builds,
  checksum self-verifies, `BUILD_INFO.txt` written, uploaded — never
  committed to git, never auto-deployed).

---

## 2026-09-06 — Strix removed from CI

The `security` job (Strix Security Scan) documented in the 2026-08-31 entry
above has been removed from `.github/workflows/ci.yml` — the job, its
install/run/completion-check/report/upload steps, the `STRIX_LLM`/
`LLM_API_KEY` env vars (both were Strix-only in this workflow), and the
Strix-specific mention in the top-level `permissions:` comment are all gone.
This is a deliberate removal, not a replacement — no other scanner was
substituted. The 2026-08-31 entries above are left unchanged as an accurate
record of what was integrated and why, at the time.

Remaining CI security/quality gates, unchanged: `fmt` (rustfmt), `clippy`
(`--lib -- -D warnings` + `--bin zero`), `build` (`cargo check` across
lib/bin × default/dev-fixtures), `test-linux`, `test-windows`,
`privacy-log-scan` (`scripts/check_privacy_log_fields.sh`), `audit`
(`cargo audit` + dependency-report artifact), `deny` (`cargo-deny`), and
`release-artifact`. No `needs:` relationship referenced the `security` job,
so nothing else in the workflow required updating. No Rust source,
`Cargo.toml`/`Cargo.lock`, or runtime behavior changed.
