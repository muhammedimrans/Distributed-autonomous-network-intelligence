# Security Policy

## Status

Zero Protocol is **pre-alpha** (`v0.1.0-alpha.1`). It has received one internal
security audit (2026-06-03, 30 findings) plus targeted reviews of the handshake,
certificate, and IPC subsystems. It has **not** been reviewed by an independent
third party and is **not** ready for high-stakes use.

**Do not deploy in production.** Two HIGH findings remain deferred pending
DPAPI/Argon2id key-wrapping work (CRYPTO-06: hardcoded seed-node keys;
CRYPTO-07: node private keys plaintext on disk). Full finding status is in
`Security/MERGE_READINESS_AUDIT.md`.

### Closed findings (this branch)

All findings below were fixed on branch `windows-native` with test coverage.
The sole CRITICAL finding (CRYPTO-01) and all original P0 HIGH findings are closed.

| Finding | Severity | Summary | Commit |
|---|---|---|---|
| CRYPTO-01 | CRITICAL | `MSG_SPHINX_REPLY` forwarded without MAC | `60543ca` |
| CRYPTO-02 | HIGH | Cross-circuit session reuse on `MSG_RELAY` | `60543ca` |
| CRYPTO-05 | HIGH | Replay window 1 024 entries (≈42 s at L3) | `41668c5` |
| AUTH-02 | HIGH | IPC token plaintext on disk (Windows) | `4c65eb9` |
| AUTH-03 | HIGH | Unix socket `chmod 0666` | `4c65eb9` |
| API-01 / NEW-01 | HIGH | Listeners unconditionally bound to `0.0.0.0` | `2010c09` / `HEAD` |
| API-03 | HIGH | IPv6 link-local SSRF filter wrong bitmask | `2010c09` |
| API-10 | HIGH | UDP reflection via `MSG_SPHINX_REPLY` | `60543ca` |
| HS-VULN-01 | HIGH | Handshake MAC not verified at all circuit-build sites | `6190dcc` |
| HS-VULN-03 | HIGH | Server X25519 key not pinned against directory | `6190dcc` |
| AUTH-01 | MEDIUM | Non-constant-time IPC token comparison | `2010c09` |
| CRYPTO-13 | MEDIUM | Legacy return-prefix tags `0x04`/`0x06` accepted | `ca99081` |
| HS-VULN-08 | MEDIUM | Classical handshake parser wrong slice length | `6190dcc` |

### Deferred findings (pre-alpha)

Accepted as deferred for the pre-alpha milestone with explicit operator
acknowledgement. Full justification in `Security/MERGE_READINESS_AUDIT.md` §4.

| Finding | Severity | Summary | Target milestone |
|---|---|---|---|
| CRYPTO-06 | HIGH | Hardcoded seed-node keys, no revocation path | v0.2-alpha |
| CRYPTO-07 | HIGH | Node private keys plaintext on disk | v0.2-alpha |
| CRYPTO-03 | MEDIUM | Roll-your-own BLAKE2b-CTR keystream in Sphinx | Month 2 |
| CRYPTO-04 | MEDIUM | Fixed zero AEAD nonce in Sphinx payload layers | Month 2 |
| CRYPTO-08 | MEDIUM | `pending` HashMap never evicted | This sprint |
| AUTH-05 | MEDIUM | Directory default URL is `http://` | This sprint |
| AUTH-06 | MEDIUM | DHT descriptors lack replay protection | Mid-term |
| AUTH-07 | MEDIUM | SOCKS5 listener has no local auth | Short-term |
| INFRA | MEDIUM | `sodiumoxide 0.2` unmaintained | Month 2 |
| INFRA | MEDIUM | `ml-kem 0.3.0-pre` pre-release crate | Stable release |

### Open LOW findings

AUTH-04, AUTH-08, API-02, API-05, API-07, API-08, CRYPTO-09, CRYPTO-11, CRYPTO-12.
These do not block the pre-alpha milestone. See `Security/SECURITY_AUDIT.md`.

## Supported Versions

Only the latest commit on the `windows-native` branch receives security fixes.
No backport policy exists yet.

## Reporting a Vulnerability

**Email:** aleimran03@gmail.com  
**Response SLA:** We aim to acknowledge within 48 hours and issue a fix or
advisory within 90 days.

Please include:
- A clear description of the vulnerability and its impact.
- Steps to reproduce or a proof-of-concept (without live exploits against
  third parties).
- Any suggested mitigations.

We will credit reporters in the commit message and CHANGELOG unless you
request anonymity.

**Please do not open a public GitHub issue for security vulnerabilities.**
Use the email above so we can coordinate a fix before public disclosure.

## Scope

In-scope for vulnerability reports:
- `src/` — Rust daemon, node, Sphinx, crypto
- `Security/` — specification documents
- Protocol-level weaknesses in the Sphinx / handshake design

Out-of-scope:
- Denial-of-service attacks against public relays (we have no live relay network)
- Vulnerabilities in third-party dependencies (report upstream; we track with `cargo audit`)
- Issues already listed as open in `Security/SECURITY_AUDIT.md`

## Cryptographic Primitives

| Primitive | Use | Library |
|-----------|-----|---------|
| X25519 | ECDH key exchange | `curve25519-dalek` |
| ML-KEM-768 | Post-quantum KEM | `ml-kem` (pre-release) |
| XChaCha20-Poly1305 | AEAD | `sodiumoxide` |
| BLAKE2b | PRF / NodeID | `sodiumoxide` |
| Ed25519 | Signatures | `ed25519-dalek` |
| SHA-256 | Fingerprints | `sha2` |

**Note:** `sodiumoxide 0.2` is unmaintained. Migration to `RustCrypto` is
planned for Month 2 (see `Security/NEXTPLAN.md`).
