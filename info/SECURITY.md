# SECURITY — Current Implementation

Derived at commit `6b715ef`. This describes what the code does today. It does not
replace the root [`../SECURITY.md`](../SECURITY.md) (vulnerability-reporting policy) or
[`../SECURITY_AUDIT_LOG.md`](../SECURITY_AUDIT_LOG.md) (tracked advisories).

Normative cryptographic invariants live in `CLAUDE.md`; normative wire and handshake
definitions live in [`../spec/`](../spec/).

---

## 1. Assets

| Asset | Where it lives | Consequence of compromise |
|---|---|---|
| Client identity / IP | Known to the Guard by design; must never reach Mix or Exit | Deanonymisation |
| Circuit session keys (`V3SessionKeys`: fwd, bwd, hdr, e2e) | Client + each relay, per hop, per epoch | Traffic decryption for that circuit |
| Master secret (HKDF PRK) | Transient, inside `HKDF-Expand` only | All derived keys for the circuit |
| Relay long-term identity keys (ML-DSA-65 + Ed25519) | Relay disk, `key_protect`-wrapped | Relay impersonation |
| Directory-authority signing keys | Authority hosts, outside this repo | Forged consensus ⇒ full network compromise |
| Relay-admission bearer tokens | Hashed in the admission roster | Unauthorised descriptor publication |
| Consensus document | Fetched, verified client-side | Path-selection manipulation |
| User payload | In the tunnel; plaintext at the Exit by design | Content disclosure |

## 2. Trust boundaries

| Boundary | Enforcement | Evidence |
|---|---|---|
| **Relay identity comes from consensus, never the wire** | Dual-signature (ML-DSA-65 + Ed25519) k-of-n verification before any relay key is used | `src/dirauth/verify.rs` — `verify_consensus_raw`, `count_dual_valid_authorities`. `CLAUDE.md` § "Relay key handling": "Code that reads a peer key off the wire and then verifies against it has verified nothing." |
| Client ↔ Guard | Hybrid X25519 + ML-KEM-768 handshake; Guard learns client IP by design | `src/handshake_engine.rs`, `src/handshake_runtime.rs` |
| Relay ↔ relay | Per-hop onion layers; intermediate hops see ciphertext only | `src/onion_fwd.rs`, `src/onion_bwd.rs` |
| Exit ↔ Internet | Exit sees destination + plaintext, never client identity | `src/node_loop.rs` `forward_packet_v3`; exit policy checks |
| Relay admission | Fail-closed allowlist with hashed bearer tokens, constant-time comparison, gates `POST /submit` before signature/freshness/rate-limit pipeline | `src/dirauth/relay_admission.rs` (413 LoC); ADR 0034; commit `bc7ae76` |
| Directory URL | HTTPS required for non-loopback hosts; plain `http://` accepted only for `127.0.0.1`/`localhost`/`::1` | `src/url_validation.rs` (rule "AUTH-05") |
| Local IPC | Token-authenticated; DPAPI-wrapped at rest on Windows | `src/ipc.rs`, `src/key_protect.rs` (AUTH-02) |

## 3. Untrusted-input surfaces

Every one of these accepts bytes from a party that may be hostile.

| Surface | Location | Notes |
|---|---|---|
| Relay UDP/TLS datagram loop | `src/node_loop.rs` — dispatch from `buf[0]` at `:1750` | Primary attack surface. V3 gate at `:1781` requires exact length 1320 **and** version `0x30` |
| Classical `MSG_SPHINX` / `MSG_SPHINX_REPLY` | `src/node_loop.rs:3391`, `:3528` | Reached by wire-byte match alone; a relay cannot disable this by config |
| Classical `MSG_CELL` / `MSG_RELAY` | `src/node_loop.rs:3030`, `:3128` | Also feeds `hs_relay::handle_relay_payload` |
| DHT messages | `src/node_loop.rs:3385` (`MSG_DHT`), `src/dht.rs` | Kademlia; 1,050 LoC |
| Consensus document fetch | `src/directory.rs` `fetch_nodes()`, `src/consensus_fetch.rs` | Verified before use |
| Descriptor submission | `src/dirauth/dev_pg5_service.rs` `POST /submit` | Admission-gated per ADR 0034 |
| SOCKS5 client requests | `src/socks5.rs` (1,376 LoC) | Local-origin but untrusted |
| TUN device packets | `src/tun.rs`, `src/ip_pkt.rs` | Multicast/broadcast dropped at `src/daemon.rs:2973-2990` |
| Config / node.toml parsing | `src/config.rs`, `src/node_ops.rs` | Operator-supplied |
| Hidden-service protocol messages | `src/hs_relay.rs`, `src/hs_listener.rs`, `src/hs_client.rs` | |

Whether each surface validates adequately was **not** individually audited during
derivation — `UNKNOWN — needs human input`. Fuzz targets exist under `fuzz/` but are not
wired into CI ([TEST_PLAN.md](./TEST_PLAN.md) §5).

## 4. Crypto inventory

Resolved versions read from `Cargo.lock` at `6b715ef`.

| Primitive | Crate @ version | Used by |
|---|---|---|
| ML-KEM-768 (PQ KEM) | `ml-kem` 0.3.0-pre (pinned `=0.3.0-pre`) | `src/crypto.rs` (`pq_encapsulate`/`pq_decapsulate`) → `src/handshake_engine.rs` |
| KEM traits | `kem` 0.3.0-pre.0 (pinned exactly — see `Cargo.toml:49-56`) | transitive contract for `ml-kem` |
| ML-DSA-65 (PQ signature) | `ml-dsa` 0.1.1 (`zeroize` feature) | `src/crypto.rs`, `src/descriptor.rs`, `src/key_protect.rs`, `src/dirauth/{trust,verify,dev_admin_da,dev_trust_anchor}.rs` |
| X25519 (classical DH) | `x25519-dalek` 2.0.1 (`static_secrets`) | `src/handshake_engine.rs`, `src/handshake_runtime.rs`, `src/crypto.rs`, `src/sphinx.rs` |
| Ed25519 (classical signature) | `ed25519-dalek` 2.2.0 | `src/directory.rs`, `src/identity.rs`, `src/dht.rs`, `src/dirauth/*` |
| Adiantum (wide-block, V3 forward layer) | `adiantum` 0.2.0 | `src/onion_fwd.rs` **only** — see ADR 0002 (crate provenance) |
| AES-256 (Adiantum component) | `aes` 0.9.2 | `src/onion_fwd.rs` **only** |
| XChaCha12 / ChaCha20 | `chacha20` 0.10.1 (`xchacha`) | `src/onion_fwd.rs`, `src/onion_bwd.rs`, `src/crypto.rs`, `src/transport.rs`, `src/sphinx.rs` |
| XChaCha20-Poly1305 (AEAD) | `chacha20poly1305` 0.11.0 | `src/onion_bwd.rs` (exit AEAD), `src/crypto.rs`, `src/hidden_service.rs`, `src/hs_client.rs` |
| BLAKE2b | `blake2` 0.10.6 | `src/wire_cell.rs`, `src/onion_fwd.rs`, `src/handshake_runtime.rs`, `src/crypto.rs`, `src/directory.rs`, `src/sphinx.rs` |
| HMAC-SHA-512 (HKDF) | `hmac` 0.12.1 + `sha2` 0.10.9 | `src/kdf.rs` — `hkdf_extract`/`hkdf_expand` per RFC 5869 |
| Constant-time comparison | `subtle` 2.6.1 | `src/onion_fwd.rs`, `src/onion_bwd.rs`, `src/handshake_engine.rs`, `src/wire_cell.rs`, `src/crypto.rs`, `src/sphinx.rs` |
| Memory zeroization | `zeroize` 1.9.0 (`zeroize_derive`) | `src/handshake_engine.rs`, `src/crypto.rs`, `src/kdf.rs`, `src/key_protect.rs`, `src/daemon.rs` |
| Password KDF (key-at-rest) | `argon2` 0.5.3 | `src/key_protect.rs`, `src/node_ops.rs` |

Test vectors for these live in `spec/vectors/` (24 JSON files, including
`adiantum_reference.json`, `adiantum_onion_fwd.json`, `kdf.json`, `session_keys.json`,
`onion_bwd.json`, `ml_dsa65_keygen_acvp_tc26.json`). `CLAUDE.md` rule 3 requires a vector
to exist before an implementation does.

## 5. Cryptographic invariants (normative — from `CLAUDE.md`)

1. Never reuse a key across labels, hops, directions, or epochs.
2. Never reuse a `(key, nonce)` or `(key, tweak)` pair.
3. Never reuse a Circuit ID on a link.
4. Never authenticate with an encryption key, or encrypt with an identity key.
5. Never expose the master secret outside `HKDF-Expand`.
6. Never downgrade silently — any failure is teardown plus zeroize.
7. Never let a cryptographic failure produce an observable response: no error cell, no
   ICMP, no timing difference.

Key separation is implemented via domain-separated HKDF info strings —
`src/kdf.rs::make_info` builds `"zero/v3.0/" ‖ label ‖ 0x00 ‖ u8(hop_index) ‖
u16(epoch, BE) ‖ TH`, with ten distinct labels (`auth`, `fwd`, `bwd`, `hdr`, `replay`,
`keepalive`, `e2e`, `pad`, `loop`, `ratchet`) and a cross-hop non-collision test at
`src/kdf.rs:206-225`.

Fail-closed behaviour is implemented at the V3 data path: `src/daemon.rs:3151-3155`
discards on forward-cell build failure with the comment "FAIL CLOSED: V3 forward cell
build failure MUST NOT fall back to legacy".

## 6. Secrets handling

| Mechanism | Implementation |
|---|---|
| Key encryption at rest | `src/key_protect.rs` — Argon2id-derived passphrase wrapping; DPAPI on Windows (AUTH-02) |
| Zeroization | `zeroize` 1.9.0 with `Zeroizing<>` wrappers in `src/kdf.rs`, `src/crypto.rs`, `src/handshake_engine.rs` |
| Admission tokens | Hashed at rest in the roster; constant-time comparison; shown once at issuance (`src/dirauth/relay_admission.rs`) |
| Installer default | `install.sh` / `install.ps1` default to a randomly generated key-encryption passphrase rather than plaintext key storage (commit `42a033b`) |
| Env-var overrides | `ZERO_REQUIRE_V3`, `ZERO_DIRECTORY_MODE`, `ZERO_DEV_DIRAUTH`, `ZERO_V3_TEST_ALLOW_SAME_SUBNET` — `src/config.rs:178-191`, `src/path_selection.rs` |

`.env.example` contains only `PORT` and `NODE_ENV` — it belongs to the Node visualiser
(`server.js`), not the Rust binary.

## 7. Privacy-by-construction controls

`CLAUDE.md` forbids in logs, metrics, and telemetry: client IPs in any form (including
hashed or truncated), destination addresses or ports, payload bytes, circuit IDs, session
keys, per-packet timestamps, credential tokens, per-circuit byte counts.

Enforced by `scripts/check_privacy_log_fields.sh`, run as the CI job "Privacy Log Field
Scan". It greps `src/` for `\b(from|peer|dest|dst|cid|circuit_id|upstream|downstream)=\{`
— the label plus a Rust format placeholder — and fails the build on a match. Argument-free
observability helpers live in `src/obs.rs`. **This gate is currently passing.**

## 8. Threat table

| # | Threat | Control | Status |
|---|---|---|---|
| T1 | Harvest-now-decrypt-later on circuit handshakes | Hybrid X25519 + ML-KEM-768 | **Mitigated** — `src/handshake_engine.rs` |
| T2 | Malicious relay forging its own identity | Consensus-sourced keys, dual-signature k-of-n | **Mitigated** — `src/dirauth/verify.rs` |
| T3 | Rogue relay joining the network | Fail-closed admission allowlist | **Mitigated** — ADR 0034, `src/dirauth/relay_admission.rs` |
| T4 | Silent downgrade V3 → classical | Fail-closed forward path; `require_v3` hard-fails rather than falling back | **Mitigated when `require_v3=true`** — `src/daemon.rs:3151-3155`, `src/config.rs:87-89` |
| T5 | Path correlation via co-located relays | `DiversityValidator` `/16`/`/32` isolation (Rule 3), + AS/provider separation (Rules 4/5, ADR 0013) | **Rule 3 mitigated, compile-time gated (ADR 0035).** The `/16`/`/32` bypass now requires the `testnet-unsafe-diversity` Cargo feature (not in `default`) plus the env var — a normal build cannot bypass it under any runtime configuration. **Rules 4/5 (AS, hosting-provider) are NOT mitigating anything today** — see risk below. |
| T6 | Traffic-analysis via volume/timing on V3 circuits | Cover traffic | **NOT mitigated for V3.** `src/daemon.rs:3290-3303` skips cover for `is_v3_ready()` circuits; `ChaffGenerator` unwired |
| T7 | Deanonymisation via logs | Forbidden-field CI scan | **Mitigated** — `scripts/check_privacy_log_fields.sh` |
| T8 | Panic-induced DoS in a relay forward loop | `CLAUDE.md` hot-path ban on `.unwrap()`/`.expect()` | **Partially verified** — production regions are near-clean except `src/sphinx.rs` (11) |
| T9 | Guard discovery for hidden services | Vanguards | **Implemented** — `src/hs_vanguard.rs`; real-path test coverage thin |
| T10 | Supply-chain compromise | `cargo-audit`, `cargo-deny`, licence allowlist | **Degraded** — both gates failing on `main`; `deny.toml` disables unmaintained/unsound checks |

## 9. Unmitigated risks

1. **V3 circuits receive no cover traffic.** Sphinx cover explicitly skips V3 circuits
   (`src/daemon.rs:3290-3303`) and the V3-native replacement (`ChaffGenerator`) is never
   called from the runtime. Any traffic-analysis resistance attributed to cover traffic
   does not currently apply to V3.
2. **Supply-chain gates are red.** `cargo-audit` and `cargo-deny` both fail on `main` as
   of CI run #55 (`7424903`). Commit `6b715ef` removes `rustls-pemfile`
   (RUSTSEC-2025-0134) but has not reached `main`.
3. **`deny.toml` disables unmaintained and unsound checks**, delegating entirely to
   `cargo-audit` — which is the gate currently failing.
4. **A relay cannot refuse classical Sphinx traffic by configuration.** `require_v3` is
   read only in `src/daemon.rs` (client role); `src/node_loop.rs` never reads it.
   Relay-side Sphinx acceptance is a code property, not a config one.
5. **The largest runtime files are untested in CI** — `daemon.rs` and `node_loop.rs` are
   binary-only, and CI runs `cargo test --lib`.
6. **`authority-live` is never built in CI**, yet it is the intended production authority
   path.
7. **Fuzz targets are not run** in any workflow, leaving parser hardening unverified
   continuously.
8. **The repository's own stated proof-of-correctness may be unexecuted** — see
   [TASKS.md](./TASKS.md) task 20.
9. **AS-number and hosting-provider path diversity (ADR 0013 Rules 4/5) are
   structurally vacuous — no relay in this network is currently protected by them,
   regardless of consensus content.** `src/dirauth/dev_pg5_process.rs:4438` and
   `src/dirauth/vote.rs:215` hardcode `network_attribution: vec![]` in vote
   construction; no code anywhere implements ADR 0010 §3's specified DirAuth-side
   AS/geoip lookup. Per the "absent = unknown, never matches" rule (ADR 0010 §5),
   a missing attribution can never trigger a Rule 4/5 rejection — so these two
   rules pass vacuously against every vote this codebase's own tooling can produce.
   **IPv4 `/16`/IPv6 `/32` isolation (Rule 3) is the sole diversity property
   structurally enforcing anything against real consensus data today.** Recorded
   as this codebase's primary diversity finding in ADR 0035
   (`document/decisions/0035-diversity-policy-and-network-maturity.md`).
   Highest-priority follow-up: implement the ADR 0010 §3 population mechanism —
   see [TASKS.md](./TASKS.md).
10. **FIXED — a guard set built under the `testnet-unsafe-diversity` override could
    outlive the override's own compile-time scope, via disk persistence.**
    `path_selection::GuardManager::get_or_create_guard_set` (reached as a fallback
    inside `directory::select_path` when no persisted guard set exists) evaluates
    diversity through the override-sensitive `DiversityValidator::check_diversity`,
    then unconditionally calls `guard::save_set()`. `guard::load_set()` previously
    performed pure deserialization with **zero diversity re-validation**, so a
    same-subnet-inclusive guard set persisted while the override was active could
    be silently reused by a later run of a binary built *without*
    `testnet-unsafe-diversity` at all. Found in ADR 0035's drafting and fixed in
    the same change (ADR 0035 §5): `guard::load_set()` now re-runs
    `DiversityValidator::check_diversity` pairwise across the loaded set on every
    load and returns `None` (discarding the stale set) on any violation; every
    existing caller already treats `None` as "build a fresh set," so this both
    discards and triggers a rebuild with no other code change. Tested by
    `guard::tests::load_set_discards_and_rebuilds_a_persisted_same_subnet_set`.
11. **A relay cannot narrow itself out of MSG_SPHINX/MSG_SPHINX_REPLY handling
    (confirms/extends risk 4)** — this remains true regardless of the diversity
    work above; unrelated code paths, noted here only to avoid a reader concluding
    ADR 0035 addressed it.

## 10. Reporting

Vulnerability-reporting policy is in the root [`../SECURITY.md`](../SECURITY.md). Tracked
advisories and prior findings are logged in
[`../SECURITY_AUDIT_LOG.md`](../SECURITY_AUDIT_LOG.md).
