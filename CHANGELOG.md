# Changelog

All notable changes to Zero Protocol are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Security

- **The client told the exit which relays its circuit has.** Its keepalive, every 4 s, went to all hops and not only to the guard. Those
  for the middle relays came out of the tunnel at the exit, in step with the client's line. They go to the guard alone now
  (ADR 0028), and a test on the wire checks it. All earlier versions are affected.
- **Connecting again and changing the level left the machine open for 2 to 3 s**: other programs used the network from the real address.
  The firewall now stays up in between (ADR 0057).

### Changed

- **Steady circuits (ADRs 0055, 0056), on by default at level 3.** The client and the exit send the same number of cells around the
  clock, so nobody on the way can see when or how much is used. **This uses 3.5 GB an hour and limits the speed: at level 3
  to about 180 KB/s for one download and 80 KB/s for one upload.**
  `steady_rate = 0` turns it off, `1` to `4` sets the speed for every level. The client does not connect if an exit
  does not know it, so exits must be updated first. Replaces `emission_scheduler` and `emission_step`.
- **Containment follows ADR 0041 now.** It stays when the daemon is stopped or finds its routes changed; before, both took it
  down. `--disconnect` also removes it after a failed connect, which used to leave the machine cut off.
- **The client connects again by itself** when all circuits are dead, and goes on until it works. The one attempt before always failed
  (ADR 0057).
- Relays compute the key of a link once for each relay list and not for every cell: less than half the processor time.
- A relay waits up to 5 s before it passes on that a circuit was closed.
- The documentation gave the cost of link padding 30 times too low. It is 0.5 GB an hour per circuit.
- **Faster at every level (ADR 0054).** Connections open at once and send data behind the SYN; all connections over a
  circuit share what is known about it; order is told apart from loss; uploads no longer depend on the operating
  system's TCP. Relays must be updated before clients. `instant_connect = false` turns the first part off.
- **At level 3 a connection stays on its circuit to the end**. Before, a program that
  finished sending before it read the answer usually lost the connection.
- **DNS** over one warm HTTP/2 connection; names in regular use are renewed before they run out.
- The client copies the machine's real way to the internet for the Guard, also where the default route is `onlink`, and
  does not connect when it cannot. On macOS connecting now fails with a clear message.
- `scripts/lab` measures the real binaries over the delays of a real network, on one Linux machine.
- **Consolidation (ADR 0051).** One module tree, no unreachable code, and the documentation cut to what is true
  now. The table of removed parts and the 16 defects found on the way are in the ADR.
- Crypto libraries: ml-kem 0.3.8 (was a pre-release), curve25519-dalek 5.1.0 (RUSTSEC-2026-0620), rustls 0.23.49.
  Relays must run `zero node install` again: the ML-KEM secret is now stored as its 64-byte seed.
- A client retries a hop once, on a new circuit, when the relay still holds the previous hour's consensus
  (ADR 0050).
- **TCP that survives mixing (ADR 0053).** The exit runs a real TCP stack (smoltcp). SOCKS5 accepts IPv6
  addresses.
- **Mixes delay replies too (ADR 0053).**
- **Each consensus chains to the published one (ADR 0052).** A relay joining during an hour no longer makes the
  next hour's document unacceptable. Trust Anchors need `reconstruct_from_url`; a published period is final.
- The client's short random hold before sending no longer limits its speed, and it writes no log line per packet.
- **DNS:** one resolver is asked at a time instead of three at once, and only a real answer to the question counts.
- A failed connect removes its TUN device. Relay scores are kept across restarts.
- New command `zero roster` prints the public half of authority keys.

### Security

- **NEW-01 (HIGH):** Obfs4-Lite morphing listener and TLS 1.3 guard listener now
  bind to the configured `bind_ip` address rather than unconditionally `0.0.0.0`;
  relay ports are no longer exposed on all interfaces regardless of operator intent
- **CRYPTO-05 (HIGH):** Replay window expanded from 1 024 to 65 536 entries;
  window lifetime at L3/L4 cover-traffic rate rises from 41 s to ~44 min, exceeding
  the ratchet key lifetime (~4 s at full rate) by over 600× (`41668c5`)
- **AUTH-02 (HIGH):** IPC token is now DPAPI-sealed on Windows under the current
  user's logon key before being written to `%LOCALAPPDATA%`; 8-hour expiry
  enforced; plaintext token on disk eliminated (`4c65eb9`)
- **AUTH-03 (HIGH):** Unix daemon socket mode changed `0o666` → `0o600`;
  `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS) peer-UID check enforced in
  `handle_client` before `stream.into_split()` (`4c65eb9`)
- **CRYPTO-01 (CRITICAL):** `MSG_SPHINX_REPLY` now carries a 32-byte BLAKE2b MAC
  keyed by `k_reply` (derived per Sphinx hop via ECDH shared secret); unauthenticated
  or tampered replies are dropped before TUN injection (`60543ca`)
- **CRYPTO-02 (HIGH):** `pending` session lookup enforces strict source-address
  match; cross-circuit session hijacking via `MSG_RELAY` address confusion closed
  (`60543ca`)
- **HS-VULN-01 (HIGH):** `verify_confirmation_mac` is now called at all five
  circuit-build sites; unauthenticated handshake completions abort with `Err`
  (`6190dcc`)
- **HS-VULN-03 (HIGH):** Received server X25519 key is validated against the
  directory-pinned hex value before key exchange; silent key override removed
  (`6190dcc`)
- **HS-VULN-08 (MEDIUM):** Classical handshake parser corrected from
  `buf[1..len]` (64 B, always `None`) to `buf[1..33]` (32 B); confirm tag now
  read at correct offset `buf[33..65]` (`6190dcc`)
- **SA-01 / Phase 1A hardening:** ZeroCert signed-body boundary fixed
  (`CERT_SIGNED_BODY_END = 140`), role allowlist enforced, bundle/cert
  exact-length parsing hardened (`62d438f`)
- **API-01 (HIGH):** ZERO_PROXY TCP listener bound to `127.0.0.1` — was
  `0.0.0.0` (`2010c09`)
- **API-03 (HIGH):** IPv6 link-local SSRF mask corrected (`0xffc0`/`0xfe80`);
  CGNAT, link-local, TEST-NET, and 6to4-anycast blocks added to IPv4 SSRF filter
  (`2010c09`)
- **AUTH-01 (MEDIUM):** IPC session-token comparison now constant-time via
  `subtle` (`2010c09`)

### Added

- `src/identity.rs` — `NodeIdentity`, `NodeKeyBundle`, `IdentityAlgorithm`
  (`Ed25519`, `MlDsa65`, `Reserved(u8)`) (`5c97aa9`)
- `src/cert.rs` — ZeroCert v1 (264-byte binary certificate) with full
  parse / build / sign / verify pipeline (`5c97aa9`)
- `src/csr.rs` — ZeroCSR 193-byte self-signed certificate signing request
  (`5c97aa9`)
- `tests/phase1a_cert_tests.rs` — 16 Phase 1A integration tests (`5c97aa9`)
- `tests/handshake_auth_fixes.rs` — 13 handshake authentication tests (`6190dcc`)
- `tests/w2_crypto_fix_tests.rs` — 9 reply-auth and session-ownership tests
  (`60543ca`)
- `tests/ipc_auth_tests.rs` — 9 IPC hardening tests (`4c65eb9`)
- `tests/return_tag_tests.rs` — 24 return-tag phase 2 tests (`ca99081`)
- `tests/replay_hardening_tests.rs` — 17 replay-window tests (`41668c5`)
- `Security/CERT_SPEC_AUDIT.md`, `CERT_TEST_VECTORS.md`,
  `PHASE1A_IMPLEMENTATION_REPORT.md`, `PHASE1A_TEST_RESULTS.md` (`5c97aa9`)
- `Security/PHASE1A_HARDENING_REPORT.md`, `PHASE1A_HARDENING_TEST_RESULTS.md`
  (`62d438f`)
- `Security/MERGE_READINESS_AUDIT.md`, `Security/FINAL_REPO_CONSISTENCY_CHECK.md`
- `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `.gitattributes` (`2010c09`)
- `subtle = "2"` dependency for constant-time operations (`2010c09`)

### Changed

- **CRYPTO-13 — wire-format breaking change:** Return-prefix tags promoted
  `0x04`/`0x06` → `0xF4`/`0xF6`; encoder writes new tags; decoder drops all legacy
  tags and no-tag fallback entirely (`ca99081`). Tags `0xF4`/`0xF6` are outside the
  unicast IPv4 first-octet range (1–223), eliminating the Vuln-3 collision with
  addresses in `4.x.x.x` / `6.x.x.x`. **Fleet upgrade order:** all relay/exit
  decoders must be on Phase 1 (`ea9f1bf`) or later before any Phase-2 encoder
  (`ca99081`) is deployed.
- **MSG_SPHINX_REPLY — wire-format breaking change:** Wire format extended from
  `[0x08][1024 B]` to `[0x08][1024 B][32 B MAC]` (`60543ca`). **Fleet upgrade
  order:** exit nodes → relay nodes → client. New clients receiving old-format
  replies will fail MAC verification and drop all replies; old clients receiving
  new-format replies will silently misparse the trailing MAC bytes.
- `Cargo.toml` version bumped `0.1.0` → `0.1.0-alpha.1` (`2010c09`)
- `src/directory.rs` — `RemoteNode` / `HopInfo` carry `ed25519_pk` field
  (serde default for backward-compatible deserialization) (`2010c09`)

---

## [v0.2-leak-proof] — 2026-05-11

### Fixed
- Route upper-half leak (split-route + ifindex) on Windows
- Physical-adapter DNS leak (218 plaintext DNS queries to 8.8.8.8 eliminated)
- Return-prefix tag collision (Vuln 3) — phase 1 migration to `0xF4`/`0xF6`

### Added
- Native Windows TUN via wintun
- IPC auth token on Windows (TCP loopback transport)
- IPv6 support + DoH bypass (IP-pinned resolvers)
- CGNAT keepalive 4 s (Jio CGNAT mapping maintenance)

---

*Older history: see `git log` and commit messages.*
