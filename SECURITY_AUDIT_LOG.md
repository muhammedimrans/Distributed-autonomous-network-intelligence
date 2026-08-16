# Zero Protocol — Security Audit Log

Append-only. Each run adds a dated section. Findings matched by file:line+issue to
avoid duplicates across runs. `still open` = carried from prior run, no code change.

---

## Audit — 2026-07-15

Tools: cargo-audit (supply chain), manual constant-time / zeroize review,
static analysis of panics/unsafe, differential review of main..HEAD.
Note: Trail of Bits marketplace plugin was not available (installation failed);
analysis performed using direct code review and cargo audit.

---

### constant-time-analysis

Scope: `src/sphinx.rs`, `src/crypto.rs`, `src/pq_sphinx.rs`, `src/daemon.rs`, `src/ipc.rs`

| SEV | path:line | issue | fix | status |
|-----|-----------|-------|-----|--------|
| MED | src/crypto.rs:110 | `hybrid_derive_keys` uses `"hybrid_key: "` (trailing space) as domain separator — non-prefix-free, inconsistent with other `"zero-*-v1"` labels across the codebase | Replace with `b"zero-hybrid-v1:"` matching the established convention | OPEN |

*Positive findings (no action needed):*
- `sphinx.rs:131` — `verify_reply_mac` uses `subtle::ct_eq` ✓
- `crypto.rs:79` — `verify_confirmation_mac` uses `subtle::ct_eq` ✓
- `daemon.rs:905` — IPC token comparison uses `ct_eq` ✓ (AUTH-01 fixed)
- `daemon.rs:4546` — 0x31 handshake confirm MAC uses `ct_eq` ✓
- `pq_sphinx.rs` trial decapsulation — ML-KEM implicit rejection is designed CT; MAC check is the discriminator

---

### zeroize-audit

Scope: `src/crypto.rs`, `src/key_protect.rs`

| SEV | path:line | issue | fix | status |
|-----|-----------|-------|-----|--------|
| HIGH | src/crypto.rs:499–503 | `RatchetState::ratchet()` zeroes old key with `for b in key.iter_mut() { *b = 0; }` — no `zeroize` crate; LLVM may elide dead stores before key overwrite | Add `zeroize` crate; derive `Zeroize` on `RatchetState` or call `key.zeroize()` | OPEN |
| HIGH | src/crypto.rs:523–536 | `RatchetState::drop()` manually zeroes `self.key` and lookahead keys using plain loops — same compiler-elision risk as above | Use `zeroize::Zeroize` trait; annotate struct with `#[zeroize(drop)]` | OPEN |
| HIGH | src/crypto.rs:130–134 | `SessionKeys` struct (`transport_send`, `transport_recv`, `circuit_key` — three `[u8;32]` fields) has no `ZeroizeOnDrop`; key material lingers on heap after every circuit teardown | Add `zeroize` dep; derive `ZeroizeOnDrop` on `SessionKeys` | OPEN |
| HIGH | src/crypto.rs:15–18 | `PqKeyPair::dk` (Vec<u8>, 2400 B ML-KEM-768 decapsulation key) has no `Drop` impl; key persists on heap after keypair goes out of scope | Wrap in `zeroize::Zeroizing<Vec<u8>>` or implement `ZeroizeOnDrop` | OPEN |
| MED | src/key_protect.rs:57 | `argon2id_derive` writes derived key into `let mut key = [0u8;32]` and returns by value — compiler may leave copy on stack after return | Use `Zeroizing<[u8;32]>` return type | OPEN |

*No `zeroize` crate present in `Cargo.toml` — all five findings are additive.*

---

### supply-chain-risk-auditor

Scope: `Cargo.toml`, `Cargo.lock`

| SEV | path:line | issue | fix | status |
|-----|-----------|-------|-----|--------|
| HIGH | Cargo.lock (quinn-proto 0.11.14) | RUSTSEC-2026-0185 — remote memory exhaustion via unbounded out-of-order stream reassembly; CVSS 7.5 | Upgrade to `quinn-proto >=0.11.15` via `cargo update -p quinn-proto` | FP — http3 feature not enabled in reqwest; `cargo tree` confirms quinn-proto not compiled into the current binary; stale Cargo.lock entry. Upgrade still recommended to clean lock file. |
| MED | Cargo.toml:16 | `ml-kem = "=0.3.0-pre"` — pre-release crate pinned to exact unstable version; upstream may alter API or wire format before 1.0 stabilisation | Monitor ml-kem releases; plan migration to stable `ml-kem 0.3.0` when released | OPEN |
| LOW | Cargo.lock (rustls-pemfile 2.2.0) | RUSTSEC-2025-0134 — unmaintained crate | Replace with `pem-rfc7468` or equivalent | still open (tracked, CI-allowed per PC2 audit) |
| LOW | Cargo.lock (rand 0.8.5) | RUSTSEC-2026-0097 — unsound via custom global logger; `rand::rng()` path only | Not affected: Zero Protocol uses `thread_rng()` exclusively | FP — confirmed not affected by code review |

---

### static-analysis

Scope: `src/` — unsafe blocks, panics on network input, integer overflow

| SEV | path:line | issue | fix | status |
|-----|-----------|-------|-----|--------|
| HIGH | src/client.rs:128 | `panic!("Handshake timeout …")` triggered by network timeout — malicious relay can crash the client process by not responding | Return `Err(...)` and propagate; caller disconnects gracefully | OPEN |
| HIGH | src/client.rs:152 | `panic!("Handshake reply too short …")` triggered on short UDP reply from remote node | Return `Err(...)` | OPEN |
| HIGH | src/client.rs:175 | `panic!("Key confirmation FAILED …")` on MitM/bad MAC — attacker can crash the client | Return `Err(...)` and log; allow caller to retry or fail gracefully | OPEN |
| LOW | src/daemon.rs:2960 | `.sessions.last().unwrap()` — panics if circuit has zero sessions; invariant holds currently but fragile on refactor | Use `.sessions.last().ok_or("empty sessions")?` | OPEN |
| FP | src/node.rs:1326 | `.try_into().unwrap()` on `buf[33..37]` | Guarded by exact-length check at line 1315 (`len != 1+32+4`) | FP |
| FP | src/node.rs:1671 | `.circuits.get_mut(&cid).unwrap()` | Guarded by `contains_key` check and insert at lines 1641–1662 | FP |

*Unsafe blocks (29 total per PC2 audit): all in DPAPI/libc/wintun FFI at system boundaries — no crypto/protocol unsafe.*

---

### differential-review

Scope: `git diff main..HEAD -- src/`

| SEV | path:line | issue | fix | status |
|-----|-----------|-------|-----|--------|
| MED | src/crypto.rs:110 | Same as constant-time-analysis finding — `"hybrid_key: "` domain separator introduced in this branch | See above | OPEN |
| LOW | src/pq_sphinx.rs (trial decap loop) | Trial decapsulation iterates all `MAX_HOPS=4` slots regardless of which validates; if ML-KEM decap is variable-time across different invalid inputs, timing leaks hop position. Mitigated by ML-KEM implicit rejection spec (CT failure path), but worth verifying with concrete timing measurements | Measure decap timing across 1000 random invalid CTs on target hardware | OPEN |
| INFO | Cargo.lock | `quinn-proto 0.11.14` appeared in lock file (transitive via reqwest); http3 feature absent — not compiled | Run `cargo update -p quinn-proto` to pull in 0.11.15 and close RUSTSEC-2026-0185 from the lock file | FP (not compiled) — still clean up |

---

### FP-check results (CRIT/HIGH rows)

| Row | FP verdict |
|-----|-----------|
| quinn-proto HIGH | **FP** — `reqwest` has `features = ["rustls-tls","json"]`, no `http3`; `cargo tree` outputs nothing for quinn-proto on either target; not in compiled binary |
| client.rs:128 panic | **confirmed OPEN** — panic! call site present; no error return path |
| client.rs:152 panic | **confirmed OPEN** — panic! call site present |
| client.rs:175 panic | **confirmed OPEN** — panic! call site present |
| RatchetState zeroize (2×) | **confirmed OPEN** — no `zeroize` in Cargo.toml; manual `*b = 0` loops confirmed |
| SessionKeys no ZeroizeOnDrop | **confirmed OPEN** — struct confirmed, no Drop impl, no zeroize dep |
| PqKeyPair::dk no zeroize | **confirmed OPEN** — `dk: Vec<u8>` confirmed, no zeroize |

---

### Run summary

| Severity | New | Still-open | FP |
|----------|-----|------------|-----|
| HIGH | 7 | 0 | 1 (quinn-proto) |
| MED | 3 | 0 | 0 |
| LOW | 3 | 1 (rustls-pemfile) | 1 (rand) |
| INFO | 1 | 0 | 0 |

**Top 3 blockers:**
1. `src/client.rs:128/152/175` — three `panic!` on network input; any malicious relay node can crash the VPN client process (denial of service / forced reconnect exposing metadata)
2. Missing `zeroize` crate — `SessionKeys`, `PqKeyPair::dk`, and `RatchetState` key material can persist in heap/stack memory after use; relevant if process memory is ever accessible (swap, crash dumps, cold-boot)
3. `src/crypto.rs:110` — `"hybrid_key: "` KDF domain separator inconsistent with the codebase's established `"zero-*-v1-*"` convention; potential confusion label if a second hybrid context is added later

Full log: SECURITY_AUDIT_LOG.md
