# Zero Protocol — Project Knowledge Base

> **This file is the permanent source of truth for this repository.**
> Read this document first for every task. Only read source files when this
> document is insufficient — and when you do, update the relevant section
> here afterward rather than re-deriving the same knowledge next time.
>
> A full repository re-scan is only warranted when explicitly requested
> ("perform a full repository audit", "rebuild project knowledge", "rescan
> the entire repository"). Otherwise, treat the repository as already
> analyzed.

| | |
|---|---|
| **Branch analyzed** | `windows-native` |
| **Commit at analysis time** | `c622ee4` |
| **Package version** | `0.1.0-alpha.1` (pre-alpha) |
| **Analysis date** | 2026-07-14 |
| **Total source** | ≈45,000 lines of Rust across ~65 `src/*.rs` modules |
| **Test suite** | ~1,990 in-tree `#[test]`/`#[tokio::test]` functions across 84 `tests/*.rs` files + inline module tests; project changelog reports **2,294 passing** at tag PC2 |
| **Binary** | `zero` (`src/main.rs`), library crate `zero_protocol` (`src/lib.rs`) |

---

## Feature → File Index

**Use this table first.** For any request naming a feature or subsystem, find
its row here to get the 1–4 files that almost certainly need to change —
before reading anything or searching the repository. This table is derived
from §2.1 (Repository Structure) and is kept in sync with it; if a feature
is missing here, check §2.1 next, and only search the repository if neither
covers it.

| Feature / Task Area | Primary Files |
|---|---|
| Sphinx v1 packet (build/process, KDF, MAC, wire format) | `src/sphinx.rs`, `src/packet.rs` |
| Post-quantum Sphinx v2 (per-hop ML-KEM header) | `src/pq_sphinx.rs`, `src/pq_kdf.rs`, `src/sphinx.rs` |
| Hop handshakes (`0x01`/`0x04`/`0x30`/`0x31`) | `src/crypto.rs`, `src/pq_kdf.rs`, `src/cert.rs` (0x31 only) |
| Forward-secrecy ratchet | `src/crypto.rs` |
| Replay protection | `src/replay.rs` |
| Key-at-rest protection (Argon2id / DPAPI) | `src/key_protect.rs` |
| Certificates / node identity (ZeroCert, ZeroCSR) | `src/cert.rs`, `src/csr.rs`, `src/identity.rs` |
| Privacy levels (L1–L4 policy: hops, delay, cover, transport) | `src/privacy.rs` |
| Poisson mixing / mix scheduling | `src/mixnet.rs`, `src/privacy.rs` |
| Transport obfuscation (Raw / Obfs4-Lite / TLS-cover / HTTP-cover) | `src/transport.rs` |
| TLS-1.3 cosmetic morphing (ClientHello/ServerHello mimic) | `src/morphing.rs` |
| Real TLS 1.3 to guard (circuit[0] at L3/L4) | `src/tls_transport.rs` |
| NAT traversal / STUN / keepalive | `src/nat.rs`, `src/stun.rs` |
| Kademlia DHT (routing table, RPCs, lookup/store) | `src/dht.rs` |
| Gossip peer exchange | `src/gossip.rs` |
| Bootstrap cascade (cache → registry → seeds) | `src/bootstrap.rs`, `src/bootstrap_registry.rs` |
| Legacy centralized directory client (signed consensus, TOFU) | `src/directory.rs` |
| Node advertisements (NodeAd v2, DHT publish) | `src/node_ads.rs` |
| Admission control (token allowlist) | `src/admission.rs` |
| `.zero` DNS records / naming / DHT key derivation | `src/zero_dns.rs` |
| DoH DNS proxy (leak protection) | `src/dns.rs` |
| Hidden services — identity & descriptor (v3, seal/verify) | `src/hidden_service.rs`, `src/zero_dns.rs` |
| Hidden services — dedicated circuit builder | `src/hs_circuit.rs` |
| Hidden services — client-side INTRODUCE/RENDEZVOUS build | `src/hs_client.rs` |
| Hidden services — service-side listener/proxy | `src/hs_listener.rs` |
| Hidden services — vanguard pinning | `src/hs_vanguard.rs` |
| Hidden services — introduction circuits/registry | `src/intro_circuit.rs`, `src/intro_point.rs` |
| Hidden services — rendezvous circuits/table | `src/rendezvous_circuit.rs`, `src/rendezvous.rs` |
| Reputation scoring / decay / path-selection weight | `src/reputation.rs` |
| Bandwidth / contribution accounting | `src/accounting.rs` |
| Client daemon (circuit pool, kill switch, health monitor) | `src/daemon.rs` |
| Relay/node event loop (message dispatch, cover/loop traffic) | `src/node.rs` |
| Standalone VPN pipeline (full ratchet loop) | `src/vpn.rs` |
| Test client (`zero client`/`zero sphinx`) | `src/client.rs` |
| Exit NAT forwarder / exit policy | `src/forwarder.rs` |
| TUN interface (cross-platform + userspace TCP stack) | `src/tun.rs`, `src/tun_stack.rs`, `src/tun_windows.rs` |
| IPC (daemon control transport) | `src/ipc.rs` |
| SOCKS5 proxy / `.zero` interception | `src/socks5.rs` |
| Return-address tagging (classical path) | `src/ip_pkt.rs` |
| CLI entry point / subcommand dispatch | `src/main.rs` |
| Wire message-type constants / cell structs | `src/packet.rs` |
| Node install / systemd units / timers | `src/node_install.rs` |
| Doctor / backup / recovery / upgrade-rollback | `src/node_ops.rs` |
| Prometheus metrics — node-level (`:9090`) | `src/node_monitor.rs` |
| Prometheus metrics — network-level (`:9091`) | `src/metrics.rs` |
| Operational readiness assessments (R16/R17/R18) | `src/operational_monitor.rs`, `src/alpha_validation.rs`, `src/network_validation.rs` |
| Release channels / signed manifests / auto-update | `src/release_manager.rs`, `src/release_signing.rs` |
| Static config (seed nodes, TLS, DoH servers, `directory_mode`) | `src/config.rs` |
| Guard pinning (24h TTL) | `src/guard.rs` |
| Network status printer | `src/network_status.rs` |
| Library public API surface (re-exports for tests) | `src/lib.rs` |

---

## 1. Executive Summary

**What Zero Protocol is.** A decentralized, post-quantum anonymity network
implemented as a single Rust daemon (`zero`) that is simultaneously a
full-tunnel VPN, a Sphinx mixnet relay, a Kademlia DHT peer, a hidden-service
host, and (optionally) a certificate-issuing directory client. It intercepts
IP traffic via a TUN interface, onion-routes it through 1–4 hops with
optional Poisson mixing, and exposes SOCKS5 + DoH-DNS endpoints locally. It
also implements Tor-style hidden services under a self-hosted `.zero`
naming system, and tracks per-node reputation and bandwidth contribution
without any blockchain or token.

**High-level architecture.** One binary, many roles:
- **Client role** (`daemon.rs`): builds circuits, tunnels the OS's IP traffic.
- **Relay role** (`node.rs`): runs as Guard, Relay, Mix, or Exit for other
  clients' circuits; also participates in the DHT/gossip mesh.
- **Directory role** (`directory.rs`, external out-of-repo server): supplies
  signed node lists (legacy centralized fallback) alongside the DHT.
- Both client and relay share the same crypto (`crypto.rs`, `sphinx.rs`),
  packet format (`packet.rs`), and privacy-level policy (`privacy.rs`).

**Primary goals** (from `CLAUDE.md` / `SECURITY.md` / design docs):
1. Traffic-correlation resistance against a global passive adversary (GPA) —
   explicitly **not yet claimed** at the current 4-node deployment scale.
2. Post-quantum confidentiality via hybrid X25519 + ML-KEM-768 on every hop.
3. Decentralization — no single directory/authority is trusted for privacy
   (only for liveness), via DHT + gossip + self-certified records.
4. Practical usability — a real full-tunnel VPN (arbitrary TCP/UDP/ICMP/DNS),
   not just a SOCKS proxy.

**Design philosophy.**
- **Layered defense, not a silver bullet**: encryption hides content, onion
  routing hides routing, Poisson mixing hides timing, cover traffic hides
  silence, Sphinx hides packet size, PQ crypto hides against harvest-now.
  Each layer is independently valuable; combined, an adversary must defeat
  all of them.
- **Honesty about limitations**: the project's own docs (CLAUDE.md,
  SECURITY.md, README.md) explicitly state non-goals (full GPA resistance,
  Sybil resistance) and track open findings rather than hiding them. Preserve
  this tone in any future user-facing docs.
- **Code is the source of truth over prose docs.** Several long-standing
  docs (root `README.md`, `SECURITY.md`, inline code comments in
  `sphinx.rs`) contain stale numbers that disagree with the compiled
  constants and passing tests. Always trust `cargo test`-asserted constants
  over comments/docs. Known drifts are catalogued in §14 "Documentation
  Drift Corrections."
- **No traits, mostly free functions + plain structs/enums.** The codebase
  intentionally avoids trait-based abstraction (see §6). This is a
  deliberate simplicity choice, not an oversight.

---

## 2. Repository Structure

```
Zero_VPN/
├── src/                  Rust source — one flat crate, ~65 files (§2.1)
├── tests/                84 integration-test files (§12)
├── docs/                 Point-in-time validation/status reports (mostly historical)
│   └── archive/          Older security/design docs, incl. Security/*.md audit trail
├── deploy/               Ops shell scripts: backup-verify, key-rotation, release-publish
├── scripts/              update_claude_md.sh — CI hook that appends to CLAUDE.md
├── visualization/        Single static HTML file — marketing "3D network" page (§9)
├── paper/                Academic paper (README.md, .tex, .bib) — written 2026-07-14,
│                         code-grounded, treats source as source-of-truth
├── .github/workflows/    ci.yml (fmt/clippy/build/test/audit/deny), project-tracker.yml
├── Cargo.toml / Cargo.lock  Single-crate manifest (dual lib+bin), 249-package lockfile
├── CLAUDE.md             Engineering log — audit findings, daily progress, roadmap
│                         (98 KB; append-only; auto-updated by scripts/update_claude_md.sh)
├── SECURITY.md           Security policy — PARTIALLY STALE, see §14
├── CHANGELOG.md          Keep-a-Changelog style; tracks security fixes with commit hashes
├── README.md / README1.md  Identical 1191-line code-derived reference (generated 2026-06-24)
├── deny.toml             cargo-deny config (advisories, license policy)
├── wintun.dll            Committed binary (Windows TUN driver) — unpinned, known debt
├── release.json/.sig     Sample signed release manifest (placeholder keys)
└── ZeroProtocol_InvestorPitch.pptx / ZeroProtocol_Investor_Deck_2026.pptx  Pitch decks
```

### 2.1 `src/` module map (by functional area)

**Crypto & packet core**
| File | Responsibility |
|---|---|
| `crypto.rs` | ML-KEM-768 wrappers, X25519 session derivation, hybrid KDF, confirmation MACs, forward-secrecy ratchet (`RATCHET_INTERVAL`, `RATCHET_LOOKAHEAD`) |
| `sphinx.rs` | Sphinx v1 packet build/process, BLAKE2b KDF tree, ChaCha20 keystream, reply MACs. **Authoritative wire-size constants** (see §14) |
| `pq_sphinx.rs` | Sphinx v2 — optional per-hop ML-KEM-768 ciphertext array in the onion header |
| `pq_kdf.rs` | `pq_auth_derive_circuit_key` for the `0x31` cert-authenticated handshake |
| `packet.rs` | All wire message-type constants, `Cell`/`RelayPayload`/`HsMessage` structs, padding |
| `replay.rs` | 65,536-entry sliding-window replay protection (per-circuit + global) |
| `key_protect.rs` | At-rest key wrapping: Argon2id+XChaCha20 (Unix) / DPAPI (Windows) |

**Privacy policy & mixing**
| File | Responsibility |
|---|---|
| `privacy.rs` | `PrivacyLevel` L1–L4 enum — **the single source of truth** for hop counts, mix delay, cover rate, transport type per level |
| `mixnet.rs` | Poisson delay scheduling helpers |
| `transport.rs` | Pluggable transport: Raw / Obfs4-Lite / TLS-Cover / HTTP-Cover framings |
| `morphing.rs` | TLS-1.3 *cosmetic* record framing (ClientHello/ServerHello mimic) |
| `tls_transport.rs` | *Real* TLS-1.3 channel (tokio-rustls) for circuit[0]→guard at L3/L4, TOFU-pinned |
| `nat.rs` / `stun.rs` | UDP hole-punching, keepalive, RFC-5389 STUN |

**Decentralized infrastructure**
| File | Responsibility |
|---|---|
| `dht.rs` | Kademlia DHT: routing table, RPCs, iterative lookup/store |
| `gossip.rs` | Unauthenticated UDP peer-exchange with Sybil rate caps |
| `bootstrap.rs` | 3-tier bootstrap cascade + `PeerHealthTracker` + `BootstrapCache` |
| `bootstrap_registry.rs` | Operator-editable primary/fallback node list (`bootstrap.toml`) |
| `directory.rs` | Legacy centralized directory client; Ed25519-signed consensus + TOFU |
| `node_ads.rs` | NodeAd v2 — self-certified relay advertisements published to DHT |
| `admission.rs` | Opt-in token allowlist gating NodeAd publication (off by default) |

**Naming & hidden services**
| File | Responsibility |
|---|---|
| `zero_dns.rs` | `.zero` DNS records, `HiddenServiceDescriptor` v3, `DescriptorReplayCache` |
| `dns.rs` | DoH proxy (127.0.0.1:5354), IP-pinned resolvers, `.zero` interception |
| `hidden_service.rs` | `HsIdentity`, descriptor publish, INTRODUCE2 decrypt, session-key derivation |
| `hs_circuit.rs` | 3-hop telescoped-onion circuit builder dedicated to HS traffic |
| `hs_client.rs` | Client-side INTRODUCE1 payload build, RENDEZVOUS2 verify |
| `hs_listener.rs` | Service-side TCP + circuit-based connection handling |
| `hs_vanguard.rs` | Two-layer vanguard node pinning for HS circuits |
| `intro_circuit.rs` / `intro_point.rs` | Introduction-circuit lifecycle / IP-relay-side registry |
| `rendezvous.rs` / `rendezvous_circuit.rs` | Rendezvous-point cookie table+splice / client+service circuit lifecycle |

**Economics**
| File | Responsibility |
|---|---|
| `reputation.rs` | Per-pubkey score, decay, blacklist, weighted path selection input |
| `accounting.rs` | Local deterministic bandwidth/uptime/HS-connection "unit" accounting — **no blockchain, no token** |

**Client / relay runtime**
| File | Responsibility |
|---|---|
| `daemon.rs` | Client daemon — largest file (~4.6k LoC): circuit pool, IPC server, kill switch, health monitor |
| `node.rs` | Relay event loop (~2.9k LoC): message dispatch, cover/loop traffic, DHT bootstrap |
| `vpn.rs` | Standalone VPN-mode pipeline (TUN + circuit + onion encrypt/decrypt); exercises the full ratchet loop |
| `client.rs` | Test client — sends one Sphinx cell and validates the reply (used by `zero client`/`zero sphinx`) |
| `forwarder.rs` | Exit-node NAT forwarder, `ExitPolicy`, TCP/UDP connection tracking |
| `tun.rs` / `tun_stack.rs` / `tun_windows.rs` | TUN abstraction, userspace TCP stack (SYN-ACK injection), Windows wintun integration |
| `ipc.rs` | Unix socket (`0600`+PEERCRED) / Windows TCP+DPAPI-token IPC transport |
| `socks5.rs` | SOCKS5 proxy (RFC 1928/1929), `.zero` two-step DHT lookup interception |
| `ip_pkt.rs` | IPv4/IPv6 helpers, `RETURN_TAG_V4/V6` return-address encoding |

**Identity & certificates (built, not yet wired into general handshakes)**
| File | Responsibility |
|---|---|
| `cert.rs` | `ZeroCert` — 264-byte self-signed node certificate, directory-signed |
| `csr.rs` | `ZeroCSR` — 193-byte certificate signing request |
| `identity.rs` | `NodeIdentity`/`NodeKeyBundle`/`IdentityAlgorithm` (incl. `MlDsa65` future placeholder) |

**Operations, monitoring, release**
| File | Responsibility |
|---|---|
| `node_install.rs` | `zero node install` — identity gen + hardened systemd units + timers |
| `node_ops.rs` | 17-check `doctor`, backup/restore/recover, upgrade/rollback |
| `node_monitor.rs` | Prometheus metrics server on `:9090` (5 hot counters + `/health`) |
| `metrics.rs` | Extended Prometheus server on `:9091` (network-level counters) |
| `operational_monitor.rs` | R18 graded operational assessment (`OpsAssessment`) |
| `alpha_validation.rs` / `network_validation.rs` | Live TCP-probe readiness assessments (R17/R16) |
| `release_manager.rs` | Release channels (stable/beta/dev), signed manifests, HTTPS-enforced auto-update |
| `release_signing.rs` | Ed25519-signed `release.json`/`release.sig` file manifest |
| `config.rs` | `ZeroConfig` — seed nodes, TLS config, DoH servers, `directory_mode` |
| `guard.rs` | 24 h guard-pinning record |
| `network_status.rs` | `zero network status` summary printer |

**Misc / shared**
| File | Responsibility |
|---|---|
| `lib.rs` | Public crate API — re-exports the modules other tests/tools consume |
| `main.rs` | CLI entry point — full subcommand dispatch (~1400 lines, see §8.3) |
| `router.rs`, `types.rs`, `relay.rs` | Small shared helper modules |
| `level_tests.rs`, `deep_tests.rs` | Inline test modules **living in `src/` instead of `tests/`** — acknowledged tech debt (inflates release binary) |

### 2.2 Module interaction (informal)

- `main.rs` parses the CLI and dispatches into `daemon.rs` (client), `node.rs`
  (relay), or one-shot helper commands (`node_ops`, `release_manager`, etc.).
- `daemon.rs` and `node.rs` both depend on `sphinx.rs`/`pq_sphinx.rs`/`crypto.rs`
  (packet crypto), `packet.rs` (wire format), `privacy.rs` (per-level policy),
  `replay.rs` (anti-replay), and `transport.rs`/`morphing.rs`/`tls_transport.rs`
  (framing).
- `node.rs` additionally owns the DHT (`dht.rs`), gossip (`gossip.rs`), and
  announces itself via `node_ads.rs`; `daemon.rs` consumes DHT/gossip/directory
  output through `bootstrap.rs` to discover peers.
- Hidden-service modules (`hidden_service.rs` → `hs_circuit.rs`/`intro_circuit.rs`/
  `rendezvous_circuit.rs` → `intro_point.rs`/`rendezvous.rs`) sit on top of the
  same Sphinx/telescoped-onion primitives but maintain their own circuit-id
  namespace (`HS_CIRCUIT_ID_FLAG = 0x8000_0000`) so they never collide with VPN
  circuits managed by `daemon.rs`.
- `forwarder.rs` is only invoked by `node.rs` when a Sphinx packet's `Exit`
  variant is reached.
- `reputation.rs` and `accounting.rs` are consumed by `directory.rs`
  (`apply_rep_filter`) and `daemon.rs` (background flush/decay tasks)
  respectively; neither is a hard dependency of the datapath.

---

## 3. System Architecture

### 3.1 Node roles

| Role | Position | Knows | Key file |
|---|---|---|---|
| **Guard/Entry** | hop 1 | client's real IP, not destination | `node.rs`, pinned via `guard.rs` (24 h TTL) |
| **Relay** | middle | neither endpoint | `node.rs` |
| **Mix** | middle (L3/L4) | neither endpoint; adds Poisson delay | `node.rs` + `mixnet.rs` |
| **Exit** | last | destination, not client | `node.rs` → `forwarder.rs` |
| **Client** | origin | runs locally, builds circuits | `daemon.rs` |

A single relay binary can serve any of Guard/Relay/Mix/Exit roles depending
on its position in a given circuit — there is no compiled-in role
specialization except the exit-only `ExitPolicy` enforcement.

### 3.2 Privacy levels (from `privacy.rs` — authoritative)

| Level | Route | Hops | Circuits | Mix λ⁻¹ / cap | Node cover | Client cover | Loop | Transport |
|---|---|---|---|---|---|---|---|---|
| L1 Direct | Client→Exit | 1 | 1 | — | — | — | — | Raw |
| L2 MultiHop | Client→Entry→Relay→Exit | 3 | 1 | — | — | — | — | Obfs4-Lite |
| L3 SelectiveMix (default) | Client→Entry→Relay→Mix→Exit | 4 | 3 | 20 ms / 50 ms | 40 ms | — | — | TLS-morph |
| L4 FullMix | Client→Mix→Mix→Mix→Exit | 4 | 3 | 200 ms / 400 ms | 200 ms | 3:1 ratio | 200 ms | TLS-morph |

Client-side pre-send jitter: 0–20 ms (L3), 0–60 ms (L4). Multipath (L3/L4)
builds 3 parallel circuits; flows assigned round-robin, individual flows
pinned to one circuit to avoid TCP reordering.

### 3.3 Packet flow (data plane) — architecture diagram

```mermaid
flowchart LR
    subgraph Client["Client Daemon (daemon.rs)"]
        TUN["TUN 10.7.0.2 / fd00::2"] --> SPLIT["Packet splitter"]
        SPLIT -->|TCP| STACK["Userspace TCP stack\n(tun_stack.rs)"]
        SPLIT -->|ICMP/UDP/other| PAD["Pad to 1024B cell"]
        PAD --> ENC["Sphinx build\n(L3/L4) or\nclassical onion (L1/L2)"]
    end
    ENC -->|UDP or real TLS 1.3| GUARD["Guard\n(node.rs)"]
    GUARD -->|Sphinx forward| RELAY["Relay"]
    RELAY -->|Poisson delay| MIX["Mix"]
    MIX --> EXIT["Exit\n(forwarder.rs)"]
    EXIT -->|NAT| INTERNET[("Real Internet")]
    INTERNET --> EXIT
    EXIT -->|MSG_SPHINX_REPLY + MAC| MIX
    MIX --> RELAY --> GUARD -->|reply MAC verify| Client
```

### 3.4 Circuit lifecycle

1. **Path selection** (`directory.rs::select_path`) — reputation-weighted
   pick of Guard/Relay/Mix/Exit from DHT-discovered or directory-supplied
   node lists; guard for circuit[0] overridden by the 24h-pinned guard
   (`guard.rs`) when hop count > 1.
2. **Parallel build** — `circuit_count()` circuits built concurrently
   (3 attempts each, 300 ms backoff). Circuit[0] failure is fatal to
   `start_vpn`; other circuit failures are tolerated.
3. **Per-hop handshake** — one of four message types (`0x01`/`0x04`/`0x30`/
   `0x31`, see §4.2) establishes `SessionKeys{transport_send, transport_recv,
   circuit_key}` per hop.
4. **Steady state** — outbound Sphinx/classical onion cells flow round-robin
   across circuits; inbound replies verified via per-circuit reply-key
   windows.
5. **Health monitoring** — 5 s `RELAY_PING`/`RELAY_PONG`; 3 missed pings →
   rebuild that circuit (penalizing the exit hop in reputation).
6. **Rotation** — every 10 min or 10 MB transferred, whichever first;
   session-key rotation additionally every random 10–20 min.
7. **Teardown** — on disconnect: cancel tasks → 500 ms drain → `destroy_tun`
   (avoids `EBUSY` on reconnect) → DNS/kill-switch restore.

### 3.5 Control plane vs. data plane

- **Data plane**: Sphinx/classical onion cells over UDP (or real TLS to the
  guard at L3/L4); this is the majority of `daemon.rs`/`node.rs`/
  `forwarder.rs` logic.
- **Control plane**: (a) **local IPC** between the CLI/UI and the daemon
  (`ipc.rs` — Unix socket or Windows TCP+token); (b) **network control** —
  DHT RPCs (`MSG_DHT=0x50`), gossip (`MSG_GOSSIP=0x20`), NAT punch/keepalive
  (`0x10`/`0x11`), directory HTTP consensus fetch, and hidden-service
  signaling messages (`0x40`–`0x47`) which ride inside relay-payload data
  cells rather than as top-level wire types.

### 3.6 Hidden-service architecture (separate overlay)

```mermaid
sequenceDiagram
    participant Svc as Service (hidden_service.rs)
    participant DHT
    participant IP as Intro Point (intro_point.rs)
    participant Client as Client (socks5.rs)
    participant RP as Rendezvous Point (rendezvous.rs)

    Svc->>DHT: publish descriptor v3 (XChaCha20-Poly1305 intro-points, Ed25519 sig)
    Svc->>DHT: publish name pointer (domain -> hex(service_pubkey))
    Client->>DHT: two-step lookup (name -> pubkey -> descriptor)
    Client->>RP: build rendezvous circuit, RENDEZVOUS_ESTABLISH(cookie)
    Client->>IP: build intro circuit, INTRODUCE1(encrypted RP+cookie+eph_key)
    IP->>Svc: forward INTRODUCE1 (rate-limited, monotonic sequence)
    Svc->>RP: build own circuit, RENDEZVOUS1(cookie, svc_eph, auth_tag)
    RP->>RP: match cookie, splice client+service circuits
    RP->>Client: RENDEZVOUS2(svc_eph, auth_tag)
    Client->>Client: derive k_cs/k_sc, verify auth_tag
    Client-->>Svc: encrypted app data over spliced circuit
```

Vanguards (`hs_vanguard.rs`) insert two pinned long-lived hops
(`Service → Guard → L2-vanguard → L3-vanguard → Intro/RP`) to reduce
guard-discovery and circuit-correlation risk on HS circuits specifically.

---

## 4. Cryptography

### 4.1 Primitive stack (RustCrypto / dalek — no `sodiumoxide`)

| Primitive | Crate | Purpose | Why chosen |
|---|---|---|---|
| ML-KEM-768 | `ml-kem 0.3.0-pre` | Post-quantum KEM (FIPS 203) | NIST-standardized lattice KEM; hybridized so a classical-only break isn't sufficient |
| X25519 | `x25519-dalek 2` | Classical ECDH | Fast, well-audited, constant-time reference implementation |
| Ed25519 | `ed25519-dalek 2` | Signatures (node ads, DHT records, `.zero` records, HS identity, directory consensus, release manifests) | Deterministic, fast verify, no nonce-reuse footguns |
| ChaCha20 | `chacha20 0.9` | Sphinx routing-block keystream | Simple stream cipher; safe with an all-zero nonce because the key is per-packet unique |
| XChaCha20-Poly1305 | `chacha20poly1305 0.10` | AEAD everywhere (Sphinx payload, transport cells, key/backup encryption, HS sessions) | Extended 24-byte nonce avoids birthday-bound nonce collision at scale |
| BLAKE2b | `blake2 0.10` | KDF trees, keyed MACs, DHT NodeId, confirmation MACs | Fast, keyed-mode built in (no HMAC construction needed), used everywhere for domain separation via distinct labels |
| SHA-256 | `sha2 0.10` | `.zero` DHT key derivation, cert/manifest hashes, TLS fingerprints | Ubiquitous, simple, non-keyed use cases |
| Argon2id | `argon2 0.5` | Node-key + backup encryption-key derivation (m=64 MiB, t=3, p=1) | OWASP-recommended password-hardening KDF |
| DPAPI | `windows-sys 0.52` | Windows IPC token + node-key wrapping | Native OS-backed secret protection, no passphrase management needed |
| `subtle 2` | constant-time comparisons | IPC token, reply-MAC, password comparisons | Prevents timing side-channels on secret comparison |

**Historical note**: the crate was originally built on `sodiumoxide`; a
multi-phase migration (CLAUDE.md "Release 9", commits `f604b9d`…`c5aa9ba`)
replaced it entirely with RustCrypto/dalek. `SECURITY.md` still lists
`sodiumoxide` as in-use — this is stale (see §14).

### 4.2 Hop handshakes (four coexisting types)

All establish per-hop `SessionKeys{transport_send, transport_recv, circuit_key}`.

| Type | Byte | Request/response | Key derivation |
|---|---|---|---|
| Classical | `0x01` | resp `[0x01][pk 32][confirm 32]` | `BLAKE2b-512(dh‖client_pk‖server_pk)` split tx/rx; `circuit_key = BLAKE2b("circuit_key:" ‖ min(tx,rx) ‖ max(tx,rx))` (lexicographic sort so both sides agree) |
| Classical+CID | `0x04` | as `0x01` + relay stores session under circuit-id too | same |
| PQ hybrid (no cert) | `0x30` | req `[0x30][X25519 32][ML-KEM EK 1184]`; resp `[0x30][X25519 32][ML-KEM CT 1088][confirm 32]` | `K = BLAKE2b("hybrid_key: " ‖ classical_ck ‖ pq_ss)` |
| PQ hybrid, cert-authed | `0x31` | req 1249 B `[0x31][eph 32][EK 1184][nonce 16][expected_node_id 16]`; resp 1449 B `[0x31][ZeroCert 264][server_eph 32][CT 1088][mac 64]` | `K = BLAKE2b-256("zero-pq-v1-ck:" ‖ ss_x ‖ ss_pq)`; 64-byte confirm MAC over a 2632-byte transcript; ZeroCert verified against the directory's Ed25519 key (hard-fails the circuit if unavailable) |

Low-order (all-zero) DH shared secrets are rejected via `assert_ne!` in
`crypto.rs::client_session`/`server_session` — **this is a panic path, not a
graceful error** (documented as an open item, §15).

### 4.3 Sphinx v1 wire format — authoritative constants

```
Offset  Size   Field
0       32     alpha   — ephemeral X25519 public key, re-randomised per hop
32      32     gamma   — header MAC: BLAKE2b-keyed(k_mac) over (alpha‖beta)
64      256    beta    — routing block: MAX_HOPS(4) × SLOT_LEN(64)
320     1024   payload — XChaCha20-Poly1305 onion, +16B AEAD tag per layer
────────────────────────────────────────────────────────────────────
Base wire size: HEADER_LEN(320) + PAYLOAD_LEN(1024) = SPHINX_LEN(1344)
```
This is asserted by the test `sphinx_packet_size_constants` in `sphinx.rs`.
**Do not trust the inline comments in `sphinx.rs` itself** — they say
576/1600, which is wrong (see §14).

Per-hop keys: a BLAKE2b KDF tree of five independent 32-byte outputs with
prefix-free labels `zero-sphinx-v1-{enc,mac,blind,pay,reply}` (the C04-4
fix — replaced an earlier output-splitting construction).

**Per-hop processing** (`process_sphinx_packet`): ECDH → derive keys →
verify keyed MAC (drop on mismatch) → ChaCha20-decrypt `beta` → read
next-hop slot → shift+filler-pad `beta` → blind `alpha' = X25519(k_blind,
alpha)` → XChaCha20-Poly1305-decrypt one payload layer with a **deterministic
domain-separated nonce** `BLAKE2b-24(k_pay ‖ "sphinx-v1-payload-nonce")`
(the C04-1 fix — no more fixed-zero nonce) → forward or exit.

**Authenticated replies**: `MSG_SPHINX_REPLY (0x08)` = `[0x08][payload
1024][MAC 32]`, MAC = `BLAKE2b(k_reply ‖ "sphinx-v1-reply-mac" ‖ body)`.
Client keeps a rolling 256-entry window of exit reply keys and verifies
constant-time before TUN injection (the CRYPTO-01 fix — this was the sole
CRITICAL finding in the original audit).

### 4.4 Post-quantum Sphinx v2 (optional per-hop layer)

`pq_sphinx.rs` adds a versioned header (`PQ_SPHINX_VERSION_V2 = 0x02`)
carrying a per-hop ML-KEM-768 ciphertext array:
`PQ_CT_ARRAY_LEN = 4×1088 = 4352`; `PQ_SPHINX_V2_HEADER_LEN =
1+32+32+256+4352 = 4673` (test-asserted). Hybrid routing secret:
`BLAKE2b(x25519_ss ‖ mlkem_ss)` under label `zero-pq-sphinx-v2-routing`.
Capability negotiated via the `pq_routing_supported` flag in NodeAd v2.
Not yet the default datapath.

### 4.5 Forward secrecy, replay, key-at-rest

- **Ratchet** (`crypto.rs`): `RATCHET_INTERVAL = 100` packets,
  `RATCHET_LOOKAHEAD = 8` epochs cached for desync recovery; old keys
  zeroed on advance. The full ratchet loop is exercised on the standalone
  `vpn.rs` path; the main daemon's classical-fallback cells currently send
  with epoch hardcoded to 0.
- **Replay** (`replay.rs`): `WINDOW_SIZE = 65_536` 24-byte nonces,
  `HashSet + VecDeque` FIFO, per-circuit AND global, persisted to
  `replay_window_<port>.bin`. At L3 cover rate (~25 pkt/s) this covers
  ~44 minutes.
- **Key-at-rest** (`key_protect.rs`): on-disk format `ZKP\x01 ‖ method ‖ …`.
  Method `0x01` = Argon2id (64 MiB/t=3/p=1) + XChaCha20-Poly1305, keyed from
  `ZERO_KEY_PASSPHRASE`. Method `0x02` = Windows DPAPI. Protects
  `node_<port>.key`, `node_<port>_x25519.key`, `node_<port>_tls_key.der`.
  Plaintext legacy keys auto-migrate on first load.

### 4.6 Certificate/identity PKI (built, dormant)

`cert.rs` (264-byte `ZeroCert`, `ZCRT` magic, signed body `[0..140]` plus
extensions), `csr.rs` (193-byte `ZeroCSR`), `identity.rs`
(`NodeId = BLAKE2b-128(ed25519_pk)`, `IdentityAlgorithm::{Ed25519,
MlDsa65-placeholder, Reserved}`). Fully implemented and unit-tested; **not
yet wired into general (non-`0x31`) handshakes** — a known gap, not a bug.

---

## 5. Networking

### 5.1 Transport per privacy level

| Level | Transport | Mechanism |
|---|---|---|
| L1 | Raw | identity passthrough |
| L2 | Obfs4-Lite | `[magic 4‖nonce 24‖len 4‖scrambled]`; XChaCha20-keystream XOR keyed by `(shared_key, per-packet nonce)`; magic = `BLAKE2b(shared_key‖"obfs4-lite-magic")[..4]` |
| L3/L4 | TLS-morph (`morphing.rs`) | Cosmetic TLS-1.3 record framing over UDP; **not real crypto** — Sphinx underneath does the actual encryption |

### 5.2 TLS-1.3 morphing details

`record_wrap` emits `[0x17 0x03 0x01][len]` AppData records around an inner
envelope `[real_len 4][payload][random pad]`, with size jitter (~60%
near-MTU ≈1390B, ~30% mid, ~10% small) and 1–3 record splitting. Handshake
mimic: ClientHello (`supported_versions=0x0304` only, SNI from a 10-entry CDN
pool, TLS-1.3 cipher suites) + ServerHello. **Only these two messages are
emitted in production** — `EncryptedExtensions`/`KeyUpdate` exist only under
`#[cfg(test)]`, despite module-doc claims of a full 4-message mimic (see
§14). Inbound replies must be run through `record_unwrap` before first-byte
inspection (the `0x17` record-type byte would otherwise be mistaken for
something else).

### 5.3 Real TLS 1.3 (separate from morphing)

`tls_transport.rs` — genuine `tokio-rustls` channel used for **circuit[0] to
the guard at L3/L4** (opt-in at L1/L2). TLS-1.3-only (rejects 1.2),
self-signed `zero-guard` cert, TOFU-pinned by SHA-256 fingerprint under
`~/.zero_protocol/tls_pins/`. First connection is unauthenticated (self-
warned in code). Plain 4-byte length-prefix framing (not the morphing
envelope).

### 5.4 Packet format (wire message types)

See Appendix-style table in §8.4 (kept there to avoid duplication — this is
also the API surface for anything speaking the protocol).

### 5.5 Cover and loop traffic

- **Cover** (`RELAY_COVER = 0x07`): constant-rate dummy cells at L3 (40 ms,
  ~25/s) and L4 (200 ms, ~5/s); dropped silently at the exit.
- **Loop** (`RELAY_LOOP = 0x06`): L4-only, 200 ms interval, full-circuit
  dummy flows tagged with a `0xDE` circuit-id sentinel high byte.
- Client-side L4 also injects a 3:1 dummy-to-real cover ratio.

### 5.6 NAT traversal

`nat.rs`/`stun.rs`: 4 s keepalive (tuned down from 25 s specifically for
CGNAT networks like Jio), 5-packet UDP hole-punch at 50 ms spacing
(`MSG_PUNCH=0x10`, `MSG_KEEPALIVE=0x11`), RFC-5389 STUN against
`stun.l.google.com:19302` with 3 attempts / exponential backoff, falling
back to the local socket address.

### 5.7 Connection management / multiplexing

- Client builds `circuit_count()` UDP sockets (1 or 3), one per circuit;
  circuit[0] may additionally carry a TLS stream.
- Inbound fan-in: the daemon polls all circuit sockets plus the TLS inbound
  channel each tick (`try_recv_from`, 2 ms idle sleep).
- Multiplexing of user flows onto circuits is round-robin at flow-creation
  time (`MultiCircuit::next()`, `AtomicUsize` counter), not per-packet — this
  avoids TCP reordering for a given app-level flow.

### 5.8 DNS

DoH proxy `dns.rs` on `127.0.0.1:5354`: IP-pinned resolvers (Cloudflare
`1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`, all HTTPS/443), `.zero` queries
routed to the DHT resolver instead of upstream, `MAX_INFLIGHT=20` semaphore,
response caching with `[30,300]`s TTL clamp.

---

## 6. Rust Architecture

### 6.1 Crate layout

Single crate, dual-target: library `zero_protocol` (`src/lib.rs`) + binary
`zero` (`src/main.rs`). `lib.rs` re-exports a curated subset of modules
(mostly `zero_dns`/`packet` types) for use by `tests/*.rs`; most modules are
`pub mod` at crate root and accessed as `zero_protocol::<module>::...` in
integration tests, or directly via `crate::<module>` internally.

### 6.2 Traits and interfaces

**There are effectively zero hand-written `trait` definitions in `src/`.**
The codebase is deliberately structured around plain `struct`/`enum` types
(141 `pub struct`, 34 `pub enum` across `src/*.rs`) and free functions rather
than trait-object polymorphism. This is a simplicity choice — do not
introduce trait abstractions speculatively; follow the existing idiom of
direct function calls and explicit match arms (e.g. `PrivacyLevel`'s methods
are all inherent `impl` blocks, not a trait).

### 6.3 Important structs (representative, not exhaustive — see §2.1 for file map)

- `SphinxPacket`/`SphinxHeader` (`sphinx.rs`) — wire packet.
- `SessionKeys` (`crypto.rs`) — per-hop transport/circuit keys.
- `CircuitCore`/`MultiCircuit`/`DaemonState`/`VpnState::Connected`
  (`daemon.rs`) — client circuit pool and connection state.
- `NodeDescriptor` (`dht.rs`), `NodeAd` (`node_ads.rs`), `ZeroDnsRecord`
  (`zero_dns.rs`) — the three self-certified record types stored in the DHT.
- `ReputationStore`/`ReputationEntry` (`reputation.rs`).
- `AccountingStore`/`BandwidthUsage`/`NodeEarnings`/`ContributionScore`
  (`accounting.rs`).
- `ZeroCert`/`ZeroCSR`/`NodeIdentity`/`NodeKeyBundle` (`cert.rs`/`csr.rs`/
  `identity.rs`).
- `ForwardTable`/`ExitForwarder`/`ExitPolicy`/`FlowEntry` (`forwarder.rs`).
- `HsIdentity`/`HiddenServiceDescriptor`/`IntroductionPoint`/
  `RendezvousCookie` (`hidden_service.rs`/`zero_dns.rs`).

### 6.4 Ownership / concurrency model

- **Async runtime**: Tokio, single `#[tokio::main]` entry in `main.rs`.
- Shared mutable state uses `Arc<Mutex<_>>` / `Arc<RwLock<_>>` (e.g.
  `MultiCircuit` behind `Arc<RwLock<_>>` to allow safe circuit hot-swap
  during health-monitor rebuilds) and `Arc<AtomicU64>`/`AtomicUsize` for
  counters and round-robin indices.
- `daemon.rs` spawns ~29 distinct `tokio::spawn` call sites; `node.rs`
  spawns ~14. Background tasks include: health monitor (5s), circuit
  rotation (10 min/10 MB), session-key rotation (10–20 min random),
  accounting flush (300s), reputation decay (3600s), DHT bootstrap/announce,
  cover/loop-traffic emitters, gossip, DNS/SOCKS5 servers, Windows route
  watchdog (30s).
- **`unsafe` usage**: 32 blocks across 7 files (`daemon.rs`, `ipc.rs`,
  `key_protect.rs`, `node.rs`, `socks5.rs`, `tun.rs`, `tun_windows.rs`) — all
  at FFI/OS boundaries (libc raw-fd TUN I/O, Windows DPAPI, SO_PEERCRED/
  LOCAL_PEERCRED). The PC2 changelog entry states all 29 (as of that audit)
  were reviewed and justified as FFI-boundary-only; the current 32 likely
  reflects incremental additions since — re-audit if doing security work
  here, but do not assume unaudited.
- No custom `unsafe` in crypto, protocol, or DHT code — confirmed by the
  PC2 audit.

---

## 7. Configuration

### 7.1 Config files (all under `~/.zero_protocol/` unless noted)

| File | Purpose | Format |
|---|---|---|
| `config.toml` | `ZeroConfig` — seed addresses/keys, TLS config, DoH servers, `directory_mode` | TOML |
| `node.toml` | Node identity (Ed25519+X25519 keys, role, bind addr) written by `zero node install` | TOML |
| `bootstrap.toml` | Operator-editable primary/fallback bootstrap node list | TOML |
| `bootstrap.cache` | 24h-TTL, 100-peer LRU peer cache | JSON |
| `peer_health.json` | `PeerHealthTracker` liveness state | JSON |
| `admission.toml` | Token allowlist (opt-in, off by default) | TOML |
| `exit_policy.toml` | Exit NAT policy overrides (defaults all permissive-of-blocking) | TOML |
| `reputation.db` | Reputation store (legacy path `~/.zero/reputation.json` auto-migrated) | JSON |
| `accounting.db` | Accounting snapshot, schema v1 | JSON |
| `hs_vanguards.json` | Vanguard node assignments | JSON |
| `hs/<domain>.key` | 64-byte raw HS identity (Ed25519 seed + X25519 secret) | binary |
| `dir_pubkey` | TOFU-pinned directory Ed25519 pubkey | raw hex |
| `release.toml` | Release channel + trusted key config | TOML |
| `release_signing.key` | Persistent Ed25519 release-signing seed | binary |
| `tls_pins/<ip>_<port>.pin` | TOFU TLS cert fingerprints | binary (32B SHA-256) |
| `replay_window_<port>.bin` | Persisted replay window | binary |

### 7.2 Environment variables

| Variable | Purpose |
|---|---|
| `ZERO_KEY_PASSPHRASE` | Unix Argon2id passphrase for node-key wrapping at rest |
| `ZERO_BACKUP_PASSWORD` | Encrypted backup/restore password |
| `ZERO_SOCKS5_PASSWORD` | RFC-1929 SOCKS5 auth password |
| `ZERO_RELEASE_PUBKEY` | Trusted Ed25519 pubkey (hex) for release verification |
| `ZERO_RELEASE_URL` | Override release server URL |
| `ZERO_RELEASE_ROTATION_PUBKEY` | Secondary/rotation release-verification key |
| `ZERO_DIRECTORY_MODE` | Session-only override: `"dht"` or `"legacy"` (not persisted) |
| `ZERO_PROD` | When set, gossip enforces stricter address validation (rejects loopback/private/link-local peers) |

### 7.3 Node identity & certificates

Every node has an Ed25519 signing keypair + an X25519 DH keypair, generated
by `node_install::generate_identity` (OsRng) and optionally wrapped by
`key_protect.rs`. A `ZeroCert` (264 B, directory-signed) can additionally
authenticate the node for the `0x31` handshake — this is optional and not
required for basic operation.

### 7.4 Startup process (`zero node install` → `systemctl start`)

1. Validate bind address (`validate_announce_addr`).
2. Generate identity, write `node.toml`.
3. Write a hardened systemd unit (`After=network-online.target`,
   `MemoryMax=512M`, `LimitNOFILE=65536`, restart backoff/burst limits,
   dedicated `zero` user).
4. Write + enable 3 systemd timers: daily backup, hourly `doctor`, 15-min
   `metrics`.
5. `systemctl daemon-reload && systemctl enable zero-<role>.service`.
6. Print install summary.

---

## 8. APIs

### 8.1 IPC (`ipc.rs`) — local control-plane API

Transport: Unix domain socket `/var/run/zero/daemon.sock` (mode `0600`,
`SO_PEERCRED`/`LOCAL_PEERCRED` UID check) **or** Windows TCP
`127.0.0.1:7891` gated by a DPAPI-sealed 128-bit token (8h expiry,
constant-time compare, sent as the first line by the client).

`DaemonCommand` enum (newline-delimited JSON, `{"cmd": "...", ...}`):
- `Connect{level}` / `Disconnect` / `Status` / `SetLevel{level}`
- `DnsPublish{signed_record}` / `DnsRemove{signed_tombstone}` /
  `DnsLookup{domain, record_type?}`
- `ServiceStart{domain, local_port}` / `ServiceStop{domain}` /
  `ServiceList`
- `DirectoryPublish`

Response: `DaemonResponse{ok, error?, status?, records?, services?}`.

### 8.2 Prometheus HTTP endpoints (no auth — loopback-only by default)

| Port | Module | Endpoints |
|---|---|---|
| `9090` | `node_monitor.rs` | `/metrics` (5 counters: `relay_cells_forwarded`, `sphinx_packets_built`, `circuits_active`, `bytes_relayed`, `replay_window_hits`), `/health` |
| `9091` | `metrics.rs` | `/metrics` (extends 9090's series + network-level: active circuits/HS/DHT peers/packets fwd/dropped/replay-drops), `/health`, `/version`, `/stats` |

### 8.3 CLI surface (`main.rs`) — the primary "API" for operators

```
zero node <addr> [level] [--type guard|mix|exit] [--monitor-port N]
zero node install --type <role> --bind <addr>
zero node upgrade [--check|--rollback]
zero node register
zero client [level] | zero demo <level> | zero sphinx <level> | zero transport | zero vpn <level>
zero daemon [--status|--connect N|--disconnect|--no-local-nodes]
zero dns register|lookup|remove
zero service start|stop|list
zero directory status|publish|lookup <guards|mixes|exits|directory>
zero reputation status|top|reset
zero accounting status|usage|earnings|top|export
zero admission add|remove|list
zero doctor
zero metrics [serve [--port N]]
zero monitor [--port N]
zero backup [--output PATH] [--encrypt]
zero restore <file> | zero recover <file>
zero release keygen|sign|configure|verify|check|channel|status
zero network validate|metrics|status
zero ops validate
zero validate alpha
```
Global flags: `--dir <URL>` (HTTPS-enforced for non-loopback),
`--directory=dht|legacy`.

### 8.4 Wire message-type "API" (protocol-level, for any client implementation)

| Byte | Name | Meaning |
|---|---|---|
| `0x01` | `MSG_HANDSHAKE` | classical X25519 handshake |
| `0x02` | `MSG_CELL` | classical transport cell |
| `0x03` | `MSG_RELAY` | hop-to-hop classical forward |
| `0x04` | `MSG_HANDSHAKE_WITH_CID` | classical handshake + circuit-id hint |
| `0x05` | `MSG_SPHINX` | Sphinx onion cell (forward) |
| `0x06` | `RELAY_LOOP` | loop traffic |
| `0x07` | `RELAY_COVER` | cover traffic |
| `0x08` | `MSG_SPHINX_REPLY` | authenticated backward reply |
| `0x10`/`0x11` | `MSG_PUNCH`/`MSG_KEEPALIVE` | NAT hole-punch/keepalive |
| `0x20` | `MSG_GOSSIP` | gossip peer-exchange |
| `0x30`/`0x31` | `MSG_HANDSHAKE_PQ`/`_PQ_AUTH` | PQ hybrid / cert-authenticated handshake |
| `0x40`–`0x47` | `HS_MSG_*` | Introduce1/2, RendezvousEstablish/1/2/Joined, IntroduceRegister(/Ack) |
| `0x50` | `MSG_DHT` | Kademlia DHT RPC |

DHT wire framing: `[0x50][msg_id 4B][rpc 1B][sender_id 32B][payload]`.
RPC codes: PING/PONG/FIND_NODE/FIND_RESP/STORE/STORE_ACK/STORE_VALUE/
FIND_VALUE/FIND_VALUE_RESP = `0x01`–`0x09`.

---

## 9. Monitoring

### 9.1 What exists

- **Prometheus text-format metrics** on `:9090` and `:9091` (see §8.2) —
  raw tokio TCP, no HTTP framework dependency.
- **`zero doctor`** — 17-check health diagnostic with a 0–100 readiness
  score (`node_ops.rs`); scheduled hourly via systemd timer.
- **`zero metrics`** — one-shot local snapshot from on-disk files
  (reputation entry count, accounting earned units, DHT peer count, HS key
  count); scheduled every 15 min via systemd timer.
- **`zero network validate` / `zero validate alpha` / `zero ops validate`**
  — three graded, increasingly live readiness assessments
  (`network_validation.rs` R16, `alpha_validation.rs` R17,
  `operational_monitor.rs` R18) that TCP-probe bootstrap/DHT/DNS/directory
  reachability and report Pass/Partial/Fail per subsystem.
- **`visualization/index.html`** — a single **static** HTML file
  (three.js-based "3D network" visual, page title "Zero Protocol — Private
  Internet Infrastructure"). This is a **marketing/landing visualization**,
  not a live operational dashboard wired to real metrics.

### 9.2 What does NOT exist (do not assume otherwise)

- **No SQLite anywhere in the repository.** There is no SQLite metrics
  collector, despite this being a common pattern in similar projects —
  confirmed by repo-wide search. If a future task requires historical
  metrics persistence, it does not currently exist and would be new work.
- **No Grafana/Prometheus-server integration** — the daemon exposes
  Prometheus-format text; scraping/storage/dashboarding infrastructure is
  out of scope of this repo.
- **No live dashboard** consuming `:9090`/`:9091` — `visualization/index.html`
  is static and disconnected from the metrics endpoints.

---

## 10. Security

### 10.1 Threat model (formal, from the paper/design docs)

Adversary classes: Passive Observer ($\mathcal{A}_{PO}$), Traffic Correlator
($\mathcal{A}_{TC}$), Compromised Node ($\mathcal{A}_{CN}$, $c<k$), Quantum
Adversary ($\mathcal{A}_Q$), Active MITM ($\mathcal{A}_{MITM}$), Global
Passive Adversary ($\mathcal{A}_{GPA}$), Sybil Adversary ($\mathcal{A}_{Syb}$).

**Goals**: confidentiality (G1), routing unlinkability for $c \le k-2$ (G2),
timing-correlation resistance (G3), silence elimination (G4), post-quantum
confidentiality (G5), integrity/replay resistance (G6), directory integrity
(G7), partial Sybil-dilution (G8).

**Explicit non-goals**: full GPA resistance at current scale (N1), formal
intersection-attack resistance (N2), guard-anonymity without sufficient
vanguard rotation (N3), strong Sybil resistance (N4 — admission control is
opt-in/off by default, gossip is unauthenticated).

### 10.2 Assumptions

Standard cryptographic assumptions hold for all primitives in §4.1. The
directory server is trusted for liveness, not privacy. Node ads, DHT
records, and HS descriptors are self-certified — no storage node can forge
them, only refuse to store/serve them.

### 10.3 Audit history

One internal audit at HEAD `ea9f1bf` (2026-06-03), 30 findings: 1 CRITICAL,
10 HIGH, 11 MEDIUM, 7 LOW, 1 INFO. All CRITICAL and originally-HIGH findings
are now closed on `windows-native` (see CHANGELOG.md / CLAUDE.md "Open
Vulnerabilities" checklist for the full closure trail with commit hashes).
No independent third-party audit has occurred.

### 10.4 Mitigations landed (representative, see CHANGELOG.md for full list)

CRYPTO-01 (reply MAC), CRYPTO-02 (strict session lookup), CRYPTO-03/04
(ChaCha20 keystream + derived nonce + keyed MAC), CRYPTO-05 (65,536-entry
replay window), CRYPTO-06/07 (keys wrapped at rest), CRYPTO-13 (return-tag
migration), AUTH-02/03 (DPAPI token + socket 0600/PEERCRED), AUTH-05
(directory HTTPS enforcement), AUTH-07 (SOCKS5 auth), API-01/03 (loopback
bind + IPv6 SSRF mask fix), INFRA (CI + cargo-audit/cargo-deny + SBOM).

### 10.5 Remaining open risks (verified against code, not just docs)

- **Directory downgrade**: unsigned `/consensus` response (missing
  signature headers) is accepted with only a warning; `/api/v1/nodes`
  fallback is unsigned. (Matches audit finding referenced as CRIT-03 in
  session history.)
- **Unauthenticated gossip**: no signature/MAC on gossip peer records;
  bounded only by rate caps.
- **DHT replay**: records have no per-record nonce; replayable within their
  2h freshness window. Bucket eviction is FIFO with no liveness check.
- **Exit raw-IP policy bypass**: the Sphinx raw-IP exit datapath applies the
  SSRF IP filter but skips port/BitTorrent policy rules (only the
  SOCKS5/ZERO_PROXY path enforces the full `ExitPolicy`).
- **Kill switch is a no-op on Linux/macOS** (only backs up/restores the
  default route); Windows kill switch is real (adapter disable + IPv6
  binding removal).
- **Low-order key handling** panics (`assert_ne!`) rather than erroring
  gracefully (§4.2).
- **HS identity stored in plaintext** despite a code comment claiming
  DPAPI/Argon2id wrapping (`hidden_service.rs`).
- **Dormant PKI** — ZeroCert/CSR system implemented/tested but not wired
  into general (non-`0x31`) handshakes.
- **Placeholders**: release trust key is all-zeros, release/directory URLs
  are not deployed, committed `wintun.dll` is SHA-unpinned.

---

## 11. Performance

**No formal benchmark suite exists** — no `benches/` directory, no criterion
dependency in `Cargo.toml`. Performance figures in project docs are
measured, ad-hoc, on a specific 4-node co-located Hetzner (Helsinki)
deployment, not steady-state guarantees:

| Level | Hops | Overhead RTT | Throughput |
|---|---|---|---|
| L1 | 1 | ~5 ms | ~482 KB/s |
| L2 | 3 | ~96 ms | ~195 KB/s |
| L3 | 4 | ~76 ms | ~576 KB/s |
| L4 | 4 | ~43 ms | ~566 KB/s |

L4's lower overhead than L3 is an artifact of node co-location (the 200 ms
Poisson mean rarely dominates a near-zero network RTT on the same cloud
region) — not a general result.

**Known optimizations already in code**: fixed 1024-byte cell padding
(prevents length-based traffic analysis at a fixed CPU/bandwidth cost),
O(1) replay-window insert/evict (HashSet+VecDeque), round-robin circuit
assignment (avoids per-packet lock contention), `std::sync::Mutex` used in
the exit forwarder specifically because it is never held across an `.await`
(documented as intentional, API-07).

**Known bottlenecks / debt** (from CLAUDE.md technical debt list):
`daemon.rs` (~4.6k LoC) and `node.rs` (~2.9k LoC) are large single files
pending a split into smaller modules; profuse `eprintln!`/`println!` in hot
paths (every Sphinx forward) instead of a filterable `tracing` subscriber.

---

## 12. Testing

### 12.1 Suite composition

- **84 files** under `tests/` (integration tests, compiled as separate test
  binaries against the `zero_protocol` library).
- **Inline `#[cfg(test)] mod tests`** in most `src/*.rs` files, plus two
  files that are entirely test code but live in `src/` rather than `tests/`
  as acknowledged debt: `src/level_tests.rs`, `src/deep_tests.rs`.
- Total: ~1,990 `#[test]`/`#[tokio::test]` functions counted directly in
  the tree; the project's own changelog reports **2,294 passing** at tag
  PC2 (2026-06-21) — the discrepancy is likely due to counting
  methodology across releases; treat 2,294 as the currently-claimed
  figure and re-run `cargo test` to get a live count if precision matters.
- Largest test files: `release8_accounting_tests.rs` (84 tests),
  `phase1a_cert_tests.rs` (831 lines), `handshake_auth_fixes.rs` (800
  lines), `release6_reputation_tests.rs` (69 tests).
- Naming convention: most files are named `release<N>[letter]_<topic>_tests.rs`,
  tracking the incremental "release" milestones in CLAUDE.md — a new
  feature milestone typically ships with its own dedicated test file
  rather than extending an existing one.

### 12.2 What's tested

Every subsystem in §2.1 has dedicated coverage: Sphinx build/process
round-trips and MAC-tamper rejection, ML-KEM/X25519 KAT (known-answer)
vectors, replay-window eviction/stress, hidden-service 10-step protocol
end-to-end on loopback, DHT store/find_value/routing-table wire format,
gossip Sybil-cap enforcement, reputation decay/blacklist/path-selection
integration, accounting earnings-formula arithmetic, cert/CSR parse-sign-
verify, IPC auth (DPAPI format, PEERCRED policy, token expiry), release
manifest signing/verification.

### 12.3 What's NOT tested / missing

No benchmark suite (no `criterion`, no `benches/`). No fuzz-testing
harness detected. No load/soak testing infrastructure. No formal
verification of the cell-state machine (listed as long-term roadmap item).

### 12.4 Running tests

```
cargo test                                   # full suite
cargo test --test release8_accounting_tests  # one file
cargo test replay_window_evicts_oldest       # by name substring
cargo test --all-targets                     # what CI runs (includes bins)
```

---

## 13. Completed Milestones

Chronological (from `CLAUDE.md` "Daily Progress" and `README.md` "Release
History" — both agree on this timeline). Each release added its own test
file(s); test counts are cumulative totals at that point.

| Release | Date | Description | Tests |
|---|---|---|---|
| Audit baseline | 2026-06-03 | 30-finding internal security audit at `ea9f1bf` | — |
| W2-01/02 | 2026-06-10 | CRYPTO-01 reply MAC; CRYPTO-02 strict session lookup | 341 |
| AUTH-02/03 | 2026-06-10 | IPC hardening: DPAPI token (Win), socket 0600+PEERCRED (Unix) | 350 |
| CRYPTO-05 | 2026-06-10 | Replay window 1,024 → 65,536 | 374 |
| T-001 Ph2 | 2026-06-10 | Return-tag migration to 0xF4/0xF6 | 391 |
| CRYPTO-06/07 | 2026-06-11 | Node key wrapping: DPAPI / Argon2id+XChaCha20 | 533 |
| AUTH-05 | 2026-06-11 | HTTPS enforced for non-loopback directory URLs | 584 |
| CRYPTO-03/04 | 2026-06-11 | ChaCha20 keystream; derived nonce; BLAKE2b keyed MAC | 659 |
| C04-4 | 2026-06-11 | BLAKE2b KDF tree, prefix-free labels | 653 |
| Release 4B | 2026-06-16 | HS runtime wiring: IPC ServiceStart/Stop, SOCKS5 `.zero` interception | 1,010 |
| Release 4C | 2026-06-16 | E2E HS connectivity: INTRODUCE1→RENDEZVOUS2 confirmed | 1,042 |
| Release 5 | 2026-06-16 | Decentralized directory: 3-tier bootstrap, BootstrapCache | 1,103 |
| Release 6 | 2026-06-16 | Node reputation: scoring, decay, path selection | 1,172 |
| Release 8 | 2026-06-16 | Bandwidth accounting: earnings formula, schema v1 | 1,256 |
| Release 8A | 2026-06-17 | 6 accounting metrics wired; 232× earnings-accuracy improvement | 1,300 |
| Release 9 | 2026-06-18 | **`sodiumoxide` fully removed**; SOCKS5 auth; CRYPTO-08/AUTH-07 closed | 1,408 |
| Release 10A | 2026-06-18 | Admission gate wired; AUTH-06 descriptor replay closed | 1,454 |
| Release 10B | 2026-06-19 | IntroCircuitManager + RendezvousCircuitPool wiring | 1,611 |
| Release 10C | 2026-06-19 | Real PQ handshakes in `build_circuit()`; legacy TCP HS path deleted | 1,763 |
| Release 11 | 2026-06-19 | ZERO_PROXY removed; HsSphinxCircuit wired; circuit splice in `node.rs` | 1,825 |
| Release 12 | 2026-06-20 | Vanguard protection (L2=4 nodes, L3=8 nodes) | 1,873 |
| Release 13 | 2026-06-20 | PQ Sphinx V2 (per-hop ML-KEM), NodeAd V2 | 1,986 |
| Release 14 | 2026-06-20 | Node install/upgrade/rollback, 9-check doctor | 2,055 |
| Release 15 | 2026-06-20 | Release channels, encrypted backup, recovery workflow | 2,090 |
| Release 16/16A | 2026-06-20 | BootstrapRegistry, doctor→17 checks, network validation | 2,175 |
| Release 17/17A | 2026-06-20 | Live network validation; 4 local nodes proven live | 2,191 |
| Release 18 | 2026-06-20 | Public-alpha ops assessment (R18) | 2,217 |
| Release 20/20B | 2026-06-20 | 4/4 VPS nodes live on WAN, gossiping | 2,236 |
| Beta Phase 2/Final | 2026-06-20 | Clippy 79→0 warnings; CRYPTO-09/11/12 closed | 2,277 |
| PC1 | 2026-06-20 | Prometheus node monitor; systemd hardening | 2,282 |
| PC2 | 2026-06-21 | CI gate (fmt/clippy -D warnings/test/audit); SBOM 249 packages | 2,294 |
| PC6E/PC6F | 2026-06-23 | `relay_cells_forwarded_total` wired; HS E2E blocked by ISP CGNAT (code verified) | 2,294 |
| **Paper rewrite** | 2026-07-14 | `paper/` regenerated from source (code-grounded academic paper) | — |
| **Investor deck** | 2026-07-14 | `ZeroProtocol_Investor_Deck_2026.pptx` — full redesign, code-grounded claims | — |
| **This document** | 2026-07-14 | `ZERO_PROTOCOL_KNOWLEDGE.md` created (this file) | — |

---

## 14. Design Decisions

### 14.1 Decision log

| Decision | Reason | Alternatives considered | Tradeoff accepted |
|---|---|---|---|
| Hybrid X25519+ML-KEM-768 on every hop (not PQ-only) | Graceful degradation — break requires defeating both CDH and MLWE | PQ-only (smaller messages, but a single break is catastrophic); classical-only (no PQ protection) | Larger handshake messages (1249–1449 B vs. ~65 B classical) |
| Fixed 1024-byte Sphinx payload | Prevents length-based traffic analysis | Variable-length payload (less padding overhead) | Bandwidth overhead for small packets |
| BLAKE2b for all KDF/MAC/hash uses instead of HMAC-SHA256 | Native keyed mode avoids HMAC construction overhead; one primitive family | HMAC-SHA256 (more conventional, wider audit history) | Less battle-tested in this exact role than HMAC-SHA256, though BLAKE2 keyed-MAC is itself a standard RFC-7693 construction |
| No `sodiumoxide` — full RustCrypto/dalek migration (Release 9) | `sodiumoxide` was unmaintained; RustCrypto is actively maintained, pure-Rust, no libsodium FFI | Stay on sodiumoxide and accept unmaintained-dependency risk | Migration effort (multi-phase, ~10 commits); `ml-kem` remains pre-release (`0.3.0-pre`) as an accepted residual risk |
| Reputation keyed by Ed25519 pubkey, not IP:port | A Sybil/banned node loses all reputation history on identity change | Keep IP:port keying (legacy) | Required a migration path (`legacy_<key>` prefix) for old data |
| No blockchain/token for node incentives | Avoids regulatory/complexity overhead of a token; ships a working system now | Token-based bandwidth marketplace (mentioned as roadmap-only) | Contribution units are not yet transferable/tradeable — a scaffold, not a market |
| Circuit[0] forced to real TLS 1.3 at L3/L4 | Extra transport-layer protection to the guard specifically (the most-observed hop) | Sphinx/morphing only, no real TLS | Requires the guard to run a TLS listener on a separate port; caused a known deployment friction (`--connect 2` workaround when the listener is absent) |
| No trait-based abstraction; plain structs + free functions | Simplicity; this is a protocol implementation, not a plugin framework | Trait objects for pluggable transports/crypto backends | Less flexible for hypothetical alternate backends, but easier to audit line-by-line |
| Gossip left unauthenticated | Simplicity; rate caps deemed sufficient mitigation for the pre-alpha stage | Signed gossip messages | Key-poisoning risk accepted as an open, tracked item (§10.5) |
| Admission control off by default | Lower friction for the pre-alpha/testnet stage | On-by-default admission | No Sybil resistance on relay-set membership out of the box |

### 14.2 Documentation drift corrections (verified against compiled code — trust these over the named docs)

| Document claims | Reality (code + passing tests) |
|---|---|
| Root `README.md` / `sphinx.rs` inline comments: Sphinx wire = 1600 B, header 576 B, beta 512 B | **1344 B total / 320 B header / 256 B beta** — asserted by `sphinx_packet_size_constants` test |
| Root `README.md`: `PQ_SPHINX_V2_HEADER_LEN = 4929` | **4673** — test-asserted |
| `SECURITY.md` §"Cryptographic Primitives": lists `sodiumoxide` as in-use for AEAD/BLAKE2b | **Fully removed since Release 9** (2026-06-18); replaced by RustCrypto (`chacha20poly1305`, `blake2` crates) |
| `SECURITY.md`: replay window "1,024 entries (≈42s)" and CRYPTO-05 listed under "Deferred findings" | **Closed** — window is 65,536 entries (~44 min at L3), fixed 2026-06-10 |
| `SECURITY.md`: AUTH-06 "DHT descriptors lack replay protection" listed as deferred | **Closed for HS descriptors specifically** (v3 `DescriptorReplayCache`, Release 10A) — but plain DHT `NodeDescriptor`/`ZeroDnsRecord` records still lack per-record nonces (§10.5), so the underlying DHT-level concern is only partially resolved |
| `morphing.rs` module doc / older papers: full 4-message TLS mimic (ClientHello→ServerHello→EncryptedExtensions→KeyUpdate) | Production emits **ClientHello + ServerHello only**; the other two are `#[cfg(test)]`-only |
| Older papers: L2=Raw transport, L3=Obfs4-Lite | **L1=Raw, L2=Obfs4-Lite, L3/L4=TLS-morph** (per `privacy.rs::transport_type`, test-verified) |
| Older papers: ~6,500 LoC, 119 tests | **~45,000 LoC, ~2,294 tests** (current `windows-native`) |

The regenerated `paper/README.md` (§Appendix B) has the fuller list if more
detail is ever needed — treat that appendix as merged into this table.

---

## 15. Known Limitations

*(Living list — remove items once resolved; do not let this section grow
stale.)*

- Reference deployment is 4 nodes — anonymity sets are trivially small; no
  formal GPA resistance claimed at this scale.
- Directory client accepts an unsigned `/consensus`/`/api/v1/nodes` response
  with only a logged warning (no hard failure).
- Gossip protocol carries no signature/MAC; mitigated only by rate caps.
- DHT records (`NodeDescriptor`, `ZeroDnsRecord`) have no per-record replay
  nonce; captured signed records are replayable within their freshness
  window. (HS descriptors specifically are protected — see §14.2.)
- Exit's Sphinx raw-IP datapath enforces the SSRF IP filter but not the
  port/BitTorrent policy (only the SOCKS5 path gets full `ExitPolicy`
  enforcement).
- Kill switch is a no-op on Linux/macOS.
- Low-order transport-handshake keys trigger a panic (`assert_ne!`) instead
  of a graceful `Result` error.
- Hidden-service identity key (`hs/<domain>.key`) is stored in plaintext
  despite a code comment claiming DPAPI/Argon2id wrapping.
- ZeroCert/CSR PKI is implemented and tested but not wired into general
  (non-`0x31`) handshakes.
- Release auto-update is effectively disabled: trusted release pubkey is
  the all-zeros placeholder, default release/directory URLs point to
  undeployed hosts.
- `wintun.dll` is committed as an unpinned binary (no SHA-256 verification
  in `build.rs`).
- `ml-kem` dependency is pinned to a pre-release version (`0.3.0-pre`) —
  accepted residual supply-chain risk pending a stable release.
- No benchmark suite, no fuzz-testing harness.
- `daemon.rs` (~4.6k LoC) and `node.rs` (~2.9k LoC) are oversized single
  files pending a planned module split.
- Hot-path logging uses `eprintln!`/`println!` rather than a filterable
  `tracing` subscriber (every Sphinx forward logs unconditionally).
- `level_tests.rs`/`deep_tests.rs` live in `src/` instead of `tests/`,
  inflating the release binary.
- `SECURITY.md` and root `README.md` contain the specific factual drifts
  catalogued in §14.2 — do not cite them without cross-checking code.

---

## 15A. Pre-Launch Security Audit — Open Findings (2026-07-14)

Tool-driven pre-launch audit (Opus 4.8). Status legend: OPEN unless a fix
commit is noted. Resolve highest-severity first; each has a stable ID (`F#`)
for tracking. When a finding is fixed, move it out of this table into a dated
line in §13 and update the affected subsystem section. Do **not** delete a
finding without a corresponding fix.

| ID | Sev | File:line | Root cause | Fix | Status |
|---|---|---|---|---|---|
| F1 | CRIT | `src/directory.rs:269` (also `:310`) | Signed-consensus check fails **open**: missing `x-dir-sig`/`x-dir-pubkey` headers → unsigned node list accepted with only a warning; `/api/v1/nodes` fallback also unsigned. Attacker/MITM controls the entire relay set → path injection → deanonymization. (This is the CRIT-03 already noted in §10.5/§21.4 of the monograph.) | Return `Err` on missing/invalid signature; never proceed with an unsigned consensus. | **FIXED `ead2230` (2026-07-14)** — both sites fail-closed: consensus requires pinned-key match (`check_pinned_key`) + Ed25519 verify (`verify_ed25519`) over the raw body; unsigned `/api/v1/nodes` fallback removed. `cargo build` clean; no unsigned path remains. |
| F2 | HIGH | `src/node.rs:1404` (also `:1405`–`1407`) | Server unconditionally logs full `circuit_key` (and `confirm_mac`) via `hex::encode` on every `0x31` handshake, plus a `[PROBE_DECRYPT]` `circuit_key` dump. Session-secret material written to stderr/logs. | Delete the `[HANDSHAKE-PROBE]`/`[PROBE_DECRYPT]` key dumps; never log key bytes. | **FIXED** — the two `hex::encode(session.circuit_key)`/`hex::encode(confirm)` `eprintln!` blocks at `node.rs:1403-1410` deleted outright (not truncated/redacted); the adjacent non-secret byte-layout diagnostic (`response_bytes = ...`) kept. A separate `[PROBE_DECRYPT]` `circuit_key` dump noted in the original finding is at a different site (`node.rs:1282`, outside the fix's specified range) and remains untouched — same class of issue, not yet addressed, should be its own follow-up. `cargo build` clean. |
| F3 | HIGH | `Cargo.toml`; `src/crypto.rs:130`; `src/sphinx.rs` (HopKeys); `src/daemon.rs:51` | No `zeroize` dependency. All derived symmetric key material (`SessionKeys`, Sphinx `HopKeys`, `k_reply`, ratchet keys) is plain `[u8;32]` in `Vec`/`VecDeque`, never wiped on drop and optimizable-away. (dalek `StaticSecret`/`SigningKey` self-zeroize, but the *derived* session/circuit/hop keys — the sensitive ones — do not.) | Add `zeroize`; `#[derive(ZeroizeOnDrop)]` on key structs; `Zeroizing<[u8;32]>` for hop keys. | **FIXED** — added `zeroize = { version = "1", features = ["zeroize_derive"] }`; `#[derive(ZeroizeOnDrop)]` added to `SessionKeys` (`crypto.rs`, coexists fine with its existing `Clone`, no `Copy` present) and `HopKeys` (`sphinx.rs`, no prior derives); `RatchetState.lookahead` (private field, `crypto.rs`) and `daemon.rs`'s `sphinx_reply_keys` `VecDeque` element type both changed to `Zeroizing<[u8;32]>`. **Deliberately did not** derive `ZeroizeOnDrop` on `RatchetState` itself — it already has a hand-written `impl Drop` (manual zero-loop on `self.key` + lookahead), and a derived + manual `Drop` on the same struct is a genuine compile-time conflict; wrapping only the *inner* key values in `Zeroizing` gets the guaranteed-non-optimizable-away wipe without touching that existing Drop impl. `cargo build` and `cargo test --no-run` both clean, zero warnings. |
| F4 | HIGH | `src/node.rs:977` (map), `:1890` (scan) | `pending: HashMap<SocketAddr,SessionKeys>` is never size-bounded or evicted. UDP source is spoofable → unlimited half-handshake inserts exhaust memory; unknown-cid `MSG_RELAY` triggers an O(pending) AEAD trial-decrypt (CPU amplification). | Cap map size + LRU/TTL eviction; per-source rate-limit; bound the probe-decrypt scan. | **FIXED** — added a companion `pending_order: VecDeque<(SocketAddr, Instant)>` and a centralizing `insert_pending()` helper (replaces all 5 raw `pending.insert(...)` call sites) that TTL-sweeps entries older than `PENDING_HANDSHAKE_TTL_SECS=30` and caps the map at `MAX_PENDING=4096` (evicting oldest first) on every insert. The probe-decrypt scan now iterates only the `PROBE_DECRYPT_SCAN_LIMIT=256` most-recently-inserted addresses (via `pending_order`, back-to-front) instead of the whole map. No new dependency; `pending`'s value type, wire format, and handshake protocol all unchanged. `cargo build` and `cargo test --no-run` clean. |
| F5 | HIGH | `src/crypto.rs:150` (also `:175`) | `client_session`/`server_session` use `assert_ne!(dh,[0u8;32])` on a low-order/all-zero X25519 result → remote `panic!` = node crash on a crafted handshake pubkey. (The Sphinx path already returns gracefully; only the transport-handshake path panics — see monograph §10.2.) | Return `Result::Err` and drop the session instead of asserting. | **FIXED** — both functions now return `Option<SessionKeys>` (not `Result`; matches this file's own existing convention for the same failure class, e.g. `pq_decapsulate`/`onion_decrypt`), returning `None` in place of the `assert_ne!` panic. Ripple: ~20 call sites across `daemon.rs` (9), `node.rs` (4), `hs_circuit.rs` (1), `vpn.rs`/`client.rs` (1 each, demo/test-client code), plus test fixtures in `crypto.rs`/`deep_tests.rs`/`tests/*.rs` — production sites drop the session gracefully (`continue`/`break`/`?` matching each site's existing local idiom); demo and test sites use `.expect(...)`/`.unwrap()`. `cargo build` and `cargo test --no-run` both clean. |
| F6 | MED | `src/sphinx.rs:436` (also `src/pq_sphinx.rs:462`) | Per-hop Sphinx header MAC (`gamma`) checked with non-constant-time `!=`/`==` on `[u8;32]`. Fixed `alpha` ⇒ fixed `k_mac`, so byte-wise early-exit timing enables incremental `gamma` forgery. | Compare via `subtle::ConstantTimeEq`. | **FIXED** — both sites now `bool::from(computed_mac.ct_eq(&gamma))`. `sphinx.rs` already imported `ConstantTimeEq`; `pq_sphinx.rs` needed a new `use subtle::ConstantTimeEq;`. Same accept/reject logic, timing-only change. |
| F7 | MED | `src/hs_client.rs:107` | Rendezvous `auth_tag != &expected` is a non-constant-time compare of an HS handshake auth tag. | Use `ct_eq`. | **FIXED** — `!bool::from(auth_tag.ct_eq(&expected))`, same pattern as F6; new `use subtle::ConstantTimeEq;` added. |
| F8 | MED | `src/gossip.rs:139` | `Vec::with_capacity(count)` with attacker-controlled `u16` count (≤65535) before length validation → ~3–4 MB alloc per ≤4 KB packet, pre-rate-limit → memory amplification. | Clamp `count.min(GOSSIP_MAX_NEW_PER_MSG)` before allocating. | **FIXED** — `GOSSIP_MAX_NEW_PER_MSG` (=10) already existed as a `pub const`, reused directly (no new const needed, despite the original fallback instruction to add one). Parsing loop itself unchanged (still bounds-checks against actual `data.len()`), so well-formed-message results are identical — only the upfront allocation hint is capped. |
| F9 | MED | `src/node_install.rs:75` (also `:77`) | `signing_sk`/`x25519_sk` written to `node.toml` as plaintext hex (only file perms, no `key_protect` wrapping). Distinct path from the runtime `node_<port>.key` files, which *are* wrapped. | Wrap identity secrets via `key_protect::protect`. | **FIXED** — `generate_identity()` now writes both secret-key fields through a new `protect_or_plaintext()` helper (falls back to plaintext with a one-line `eprintln!` warning if no `ZERO_KEY_PASSPHRASE`/DPAPI available, install-path only). Added `decode_node_secret_key_hex()` (dual-accept reader: always attempts `key_protect::unprotect` first, falls back to raw plaintext on *any* failure — not gated on `is_protected`, since that only checks a 4-byte magic prefix and a genuine protected blob is always ≥61 bytes, so length alone doesn't need to be re-derived but the fallback-on-any-failure structure is what actually guarantees existing deployed guard/mix1/mix2/exit nodes keep working without re-provisioning). **No existing call site reads these fields back today** (confirmed by grep across `main.rs`/`node.rs`/`daemon.rs`) — the dual-accept reader is added for forward use per the finding's instruction, not wired into a new caller. |
| F10 | LOW | `src/node.rs` (+ ~721 sites) | Profuse `eprintln!` in hot/handshake paths leaks metadata (peer addrs, `pending_len`, session-store events, timings) and adds per-cell overhead. | Adopt `tracing` + `RUST_LOG`; strip diagnostics from release. | OPEN |
| F11 | LOW | `Cargo.toml` | `cargo audit`/`deny`/`clippy --pedantic`/`miri` not runnable in the audit env (not installed); `ml-kem` pinned to `0.3.0-pre` (pre-release supply-chain risk). | Gate all four in CI; pin `ml-kem` to a stable release when available. | **PARTIALLY FIXED** — `.github/workflows/ci.yml` already ran `cargo clippy --all-targets -- -D warnings`, `cargo audit`, and `cargo deny check` on `push`/`pull_request` before this pass; added an ml-kem pre-release watch-note comment in the `audit` job (no functional CI change). `miri` is still not configured in CI — remains open. `ml-kem` version pin intentionally left untouched. |

**Top-3 pre-launch blockers:** F1, F2, F4/F5. **All eleven findings now FIXED or partially fixed** (F1 committed separately; F2/F3/F4/F5 in one batch; F6/F7/F8/F9/F11 in a second batch) — remaining OPEN: **F10** (eprintln! → tracing migration, ~721 call sites, explicitly deferred as too invasive to bundle with security fixes) and **miri** (no CI job yet, F11 only partially closed). Also still open: the F2-adjacent `[PROBE_DECRYPT]` dump at `node.rs:1282`, noted but out of F2's specified fix scope.

**Audit method note (for future audits of this file):** findings above were
located tool-first (`rg` with line numbers, `cargo test --no-run` compile
check — clean, exit 0) rather than by full-file reads, per the audit token
policy. `cargo audit`/`deny`/`clippy pedantic`/`miri` were unavailable in the
environment and remain to be run in CI (F11).

**Test-coverage gaps (Phase 4):** no negative test for unsigned-consensus
rejection (F1); no low-order/all-zero-pubkey handshake vector (F5); no
Sphinx-MAC-timing / tampered-`gamma` reject test on the process path (F6); no
`pending`-exhaustion / probe-decrypt-amplification test (F4). Suggested fuzz
targets (not yet written): `fuzz_sphinx_process`, `fuzz_pq_sphinx_deserialize`,
`fuzz_relaypayload_deserialize`, `fuzz_gossip_decode`, `fuzz_dht_handle_packet`;
`proptest` over `SphinxPacket::deserialize`/`process_sphinx_packet`.

---

## 15B. L2 Classical-Onion Reply Routing — CGNAT Staleness Bug (F12)

Found via live-network debugging (real 4-node Hetzner fleet, client behind
Jio CGNAT), not the tool-driven audit. Tracked here under its own id since it
surfaced after §15A was written.

| ID | Sev | File:line | Root cause | Fix | Status |
|---|---|---|---|---|---|
| F12 | HIGH | `src/node.rs` (was `:1698`, `:1785`) | At L2 (classical onion, 3-hop), ICMP echo replies never reached the client — zero inbound packets observed for the entire session, including health-monitor pongs (3/3 misses → exit blacklisted). Root cause: `sphinx_routes` reverse-route entries are correctly self-refreshing at the Relay→Exit leg (the `MSG_RELAY` known/new-circuit caller sites re-insert using the *live* per-packet `from` on every forwarded cell — `node.rs:1818-1824`, `:1975-1981` — matching the Sphinx Forward branch's own pattern at `node.rs:2049`), **but the Guard's `MSG_CELL` caller-side code had no equivalent re-insert**: Guard's `sphinx_routes[Relay_addr]` entry was written exactly once, via `handle_relay_payload`'s internal `Hop`-branch insert (`node.rs:2507`), using an `upstream` parameter sourced from `state.upstream` (`node.rs:1698`, pinned at circuit creation, `node.rs:1649`) and never refreshed thereafter. Guard is the only hop in the chain whose `upstream` value refers to the CGNAT'd client rather than a static VPS peer, so it's the only leg where staleness has a real-world consequence — and a stale-but-present entry produces no "route miss" diagnostic (it just sends to the wrong/expired address), unlike an actual lookup failure. Diagnosed across three rounds of file:line tracing (ruled out: exit-side level gates, unreachable reply target, missing `sphinx_routes` population, client inbound level-gating, and a `MSG_RELAY`-only reply-vs-forward disambiguation at `node.rs:1745-1770` confirmed disjoint from this fix, since ICMP replies are wire type `MSG_SPHINX_REPLY`/`0x08`, never `MSG_RELAY`/`0x03`). | Use the live per-packet `from` instead of `state.upstream` at both `MSG_CELL` (`node.rs:1698`) and `MSG_RELAY` known-circuit (`node.rs:1785`) call sites into `handle_relay_payload` — mirrors what the Sphinx Forward branch already does. `CircuitState.upstream` itself is untouched (still used, unaffected, by the disjoint `our_upstream` disambiguation at `node.rs:1745`). | **FIXED (local, uncommitted at diagnosis time — see commit log for hash).** `cargo build` clean. **Live-network verification (`ping` at L1/L2/L3 on the real 4-node fleet) still pending — do not mark closed until confirmed; if L2 ICMP still fails after this fix, re-open and re-trace, since CGNAT keepalive-interval wiring for the classical L1/L2 path was flagged during diagnosis as a possible contributing factor not yet ruled out.** |

**Do not touch:** L1 (single-hop; `from == state.upstream` always, since there's only one `(local,remote)` pair for the whole circuit — this fix is a no-op there) and L3/L4 (Sphinx path, untouched, already correct).

---

## 16. Future Roadmap

*(Living list — remove items once completed and add them to §13 instead.)*

**Short-term**: fix L3+ Circuit[0] TLS-listener friction on VPS deployments;
complete a live WAN hidden-service E2E test from a non-CGNAT network;
repository hygiene (remove scratchpads, tidy `.gitignore`); adopt `tracing`
in hot paths; pin `wintun.dll` SHA-256 in `build.rs`; fix guard DHT
replication issue (ephemeral-port ISP blocking).

**Mid-term**: refactor `daemon.rs`/`node.rs` into smaller modules
(`circuit.rs`, `tunnel.rs`, `health.rs`, `ipc_server.rs`, `state.rs` for the
former; a typed dispatcher for the latter); multi-signer directory
consensus with a signed key bundle shipped in the binary; containerize
relay deployment (Dockerfile + Helm chart); deploy real
`ZERO_RELEASE_URL`/`ZERO_RELEASE_PUBKEY` for enforced auto-update; wire the
ZeroCert PKI into general (non-`0x31`) handshakes; sign gossip messages;
add per-record DHT replay nonces.

**Long-term**: full per-hop PQ Sphinx envelope as the default datapath
(not opt-in); real TLS handshake fronting instead of cosmetic morphing;
pluggable-transport trait (meek, Snowflake, V2Ray); reputation/ban gossip
for cross-client trust; formal verification of the cell-state machine;
external third-party security audit (Cure53/NCC Group/Trail of Bits class);
50+ node network across diverse jurisdictions; JA3/JA4 browser-fingerprint
spoofing for the morphing layer.

---

## 17. Frequently Used Commands

```bash
# Build
cargo build --release                 # Linux ELF ~12 MB, or Windows zero.exe + wintun.dll

# Test
cargo test                            # full suite
cargo test --all-targets              # what CI runs
cargo test --test <file_stem>         # one integration-test file
cargo test <substring>                # by test-name substring

# Lint / format (CI-enforced, zero tolerance)
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Supply chain
cargo audit
cargo deny check

# Run — client
sudo zero daemon                      # start daemon w/ local test nodes
zero daemon --connect 3               # connect at L3 (default)
zero daemon --status
zero daemon --disconnect

# Run — relay/node
zero node install --type guard --bind <ip>:<port>
systemctl start zero-guard
zero node <addr> <level> --type <role> --monitor-port <N>

# Diagnostics
zero doctor                           # 17-check health report
zero metrics                          # local snapshot
zero network validate                 # live TCP probes
zero validate alpha                   # graded readiness assessment

# Demo (no root / TUN needed)
zero demo 3                           # in-process L3 demo
zero sphinx 3                         # Sphinx self-test + demo

# Deploy scripts
deploy/release-publish.sh
deploy/key-rotation.sh
deploy/backup-verify.sh
```

---

## 18. Glossary

| Term | Meaning |
|---|---|
| **Sphinx** | The fixed-size, per-hop-blinded onion packet format (`sphinx.rs`); this project's core onion-routing primitive |
| **Cell** | A fixed-size (1024-byte payload) unit of onion-routed data |
| **Alpha / Gamma / Beta** | Sphinx header fields: `alpha`=ephemeral pubkey, `gamma`=header MAC, `beta`=encrypted routing block |
| **Circuit** | An established multi-hop path (Guard→…→Exit) with per-hop session keys |
| **Guard** | First hop; knows the client's real IP, pinned for 24h |
| **Mix** | A hop that applies Poisson-distributed random delay (L3/L4 only) |
| **Exit** | Last hop; delivers plaintext to/from the real internet, enforces `ExitPolicy` |
| **Privacy Level (L1–L4)** | User-selectable tradeoff of hop count / mixing / cover traffic / transport, defined authoritatively in `privacy.rs` |
| **Cover traffic** | Constant-rate dummy cells that eliminate observable "silence" |
| **Loop traffic** | L4-only dummy flows that traverse a full circuit and are dropped at the origin |
| **Poisson mixing** | Exponentially-distributed per-hop delay; memoryless, resists timing correlation |
| **Ratchet** | Forward-secrecy key rotation every 100 packets, 8-epoch lookahead |
| **Replay window** | 65,536-entry sliding window rejecting duplicate nonces |
| **Hybrid handshake** | X25519 (classical) + ML-KEM-768 (post-quantum) combined key exchange |
| **ZeroCert / ZeroCSR** | The project's custom node-certificate / CSR formats (264 B / 193 B) |
| **NodeAd** | A self-certified, Ed25519-signed relay advertisement published to the DHT |
| **DHT (Kademlia)** | The decentralized key-value store used for node discovery and `.zero` naming |
| **Gossip** | Unauthenticated UDP peer-exchange protocol, separate from the DHT |
| **`.zero`** | The project's decentralized top-level naming domain, backed by the DHT |
| **Hidden service** | A Tor-style onion service reachable via `.zero`, using introduction/rendezvous points |
| **Vanguard** | A pinned, long-lived relay used as a fixed intermediate hop in HS circuits to reduce guard-discovery risk |
| **Introduction point (IP)** | A relay that forwards `INTRODUCE1` messages from clients to a hidden service |
| **Rendezvous point (RP)** | A relay that splices a client's and a service's circuits together after cookie matching |
| **Reputation score** | A per-node-pubkey trust score in [0,100] driving weighted path selection |
| **Contribution accounting** | Local, deterministic tracking of relayed bytes/uptime/HS-connections into "units" — no blockchain/token |
| **TOFU** | Trust-On-First-Use — pinning a key/cert on first contact and rejecting mismatches thereafter |
| **Obfs4-Lite** | This project's lightweight L2 transport obfuscation (XChaCha20-keystream XOR) |
| **TLS morphing** | Cosmetic framing that makes Sphinx/classical traffic resemble TLS-1.3 records to DPI (not real TLS) |
| **Directory** | The (optional, legacy) centralized HTTP server providing a signed node-consensus list, superseded in principle by the DHT |
| **`directory_mode`** | Config toggle: `"legacy"` (directory server → DHT → seeds) vs `"dht"` (infra-domain DHT discovery only) |
| **Admission control** | Opt-in token allowlist gating NodeAd publication (off by default) |
| **IPC** | The local control-plane channel between the CLI/UI and the running daemon |
| **SOCKS5** | The local proxy (127.0.0.1:1080) that also intercepts `.zero` CONNECTs |
| **DoH** | DNS-over-HTTPS; this project's leak-proof DNS resolution path |
| **Return-tag (`RETURN_TAG_V4/V6`)** | Out-of-band-range byte markers (`0xF4`/`0xF6`) used to encode a classical-path client return address without colliding with real IPv4/IPv6 addresses |
| **Pre-alpha** | Current project maturity stage (`v0.1.0-alpha.1`) — not audited by a third party, not for production/high-stakes use |

---

## Maintenance Notes for Future Sessions

- When a task changes code in a given subsystem, update **only** the
  affected section(s) above — do not append a changelog entry inside this
  file; §13 (Milestones) is the only place new dated entries belong, and
  even there, prefer editing counts/dates if a milestone is amended rather
  than duplicating rows.
- If you discover a *new* documentation-vs-code drift, add it to §14.2
  rather than fixing it silently — this table is what prevents future
  sessions from re-discovering the same drift via a costly re-scan.
- If an item in §15 (Known Limitations) gets fixed, delete it from there
  and add a row to §13 instead.
- **§15A (Pre-Launch Security Audit) is the live bug/vuln tracker.** Every
  future task that touches a subsystem with an OPEN `F#` finding should check
  §15A first. When a finding is fixed: flip its Status to the fix commit hash,
  then move it to a dated §13 row and update the affected subsystem section —
  do not silently delete it. New audit findings get the next `F#` id. To
  resolve a specific finding on request, the user references it by id
  (e.g. "patch F1").
- If new roadmap work is completed, delete it from §16 and add it to §13.
- This document intentionally does not reproduce source code. If a task
  needs an exact function signature, byte offset, or constant value beyond
  what's summarized here, read the specific file named in §2.1 — do not
  re-scan the whole repository for it.
- If a task adds/removes/renames a file, or moves a feature's primary logic
  to a different file, update its row in the **Feature → File Index** (top
  of document) in the same edit — that table is what lets future tasks skip
  repository search entirely, so it must never drift from §2.1 or reality.
