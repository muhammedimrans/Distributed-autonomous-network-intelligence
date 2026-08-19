# Zero Protocol

**Status: pre-alpha v0.1.0-alpha.1 — NOT ready for production use.**

---

## 1. Executive Summary

Zero Protocol is a hybrid VPN plus selective Sphinx mixnet built in Rust, designed to provide traffic-correlation resistance against a global passive adversary. It combines multi-hop onion routing (up to 4 hops with per-hop re-randomized Sphinx packets), optional post-quantum key exchange (ML-KEM-768 hybrid with X25519), pluggable transport obfuscation (raw / Obfs4-Lite / TLS-1.3 morphing / real TLS 1.3), and a decentralized .zero DNS namespace backed by a Kademlia DHT. The system supports three privacy levels (L1-L3), cover traffic generation, a hidden-service protocol analogous to onion services, and a bandwidth accounting system. It is currently pre-alpha (Cargo version `0.1.0-alpha.1`) and is not ready for high-stakes use.

---

## 2. Architecture Overview

### 3 Privacy Levels (privacy.rs)

| Level | Name | Route | Hops | Cover Traffic | Transport Obfuscation | Use Case |
|-------|------|-------|------|--------------|----------------------|----------|
| L1 | Direct Encrypted | Client -> Exit | 1 | None | Raw | Maximum speed, basic encryption |
| L2 | Multi-hop VPN | Client -> Guard -> Relay -> Exit | 3 | None | Obfs4-Lite XOR | ISP-resistant tunneling |
| L3 | Selective Mixnet | Client -> Guard -> Mix -> Mix -> Exit | 4 | Poisson, 40ms interval | TLS 1.3 morphing | High privacy, default |

L3 builds 3 parallel circuits (multipath) and assigns flows round-robin; max mix delay is 50ms (privacy.rs, `max_mix_delay()`).

> `L4FullMix` (the legacy 4-tier "Full Mixnet" profile) was retired per ADR 0014
> (`document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md`) —
> the v3.0 architecture mandates exactly three canonical profiles. See
> `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md` and
> `docs/migration/C3-1_L4_RETIREMENT_COMPLETION_REPORT.md` for the removal record.

### Sphinx Parameters (sphinx.rs)

| Parameter | Value | Source |
|-----------|-------|--------|
| MAX_HOPS | 4 | sphinx.rs:16 |
| ALPHA_LEN (ephemeral key) | 32 bytes | sphinx.rs:21 |
| MAC_LEN (gamma) | 32 bytes | sphinx.rs:19 |
| BETA_LEN (routing layer) | 512 bytes (4 hops x 64 bytes) | sphinx.rs:20 |
| HEADER_LEN | 576 bytes (32+32+512) | sphinx.rs:22 |
| PAYLOAD_LEN | 1024 bytes | sphinx.rs:23 |
| SPHINX_LEN (wire) | 1600 bytes | sphinx.rs:24 |

Note: CLAUDE.md references "320 B header / 1344 B wire" from an earlier version; the actual compiled constants in sphinx.rs are HEADER_LEN=576, SPHINX_LEN=1600 (BETA_LEN=512 for 4 hops x 64 bytes/slot).

### Daemon Architecture Diagram

```
        UI / CLI --- IPC (Unix sock | Win TCP+token) ---+
                                                       v
                              +----------  zero daemon  ----------+
                              |  multipath circuit pool (1-3)    |
                              |  TUN <-> Sphinx <-> UDP           |
                              |  DoH proxy 127.0.0.1:5354         |
                              |  SOCKS5    127.0.0.1:1080         |
                              |  Kill switch + DNS snapshot       |
                              |  Health monitor + ratchet         |
                              +----------------------------------+-+
                                                                |  UDP
                          Sphinx hops (Guard -> ... -> Exit)    |
                                                                v
                                                       Real internet
```

---

## 3. Network Topology

### Node Roles

| Role | Position | Function |
|------|----------|----------|
| Guard | Hop 1 | Client's fixed first-hop entry node. Knows client IP but not destination. Pinned for 24 hours (guard.rs, GUARD_TTL_SECS=86400). |
| Mix1 | Hop 2 | Intermediate relay. Applies Poisson delay at L3. Knows only previous and next hop. |
| Mix2 | Hop 3 | Intermediate relay (L3 path). |
| Exit | Hop 4 | Final hop. Forwards decrypted IP packets to the real internet via NAT (forwarder.rs). Enforces exit policy (blocks BitTorrent, SMTP, low ports, private IPs). |

### Deployed Seed Nodes (config.rs)

| Role | Address | X25519 Public Key |
|------|---------|-------------------|
| Guard | 89.167.84.13:9001 | 6a8a42684dbdfac048f4690dff1e68901fac3611895515316f568692c864c17a |
| Mix1 | 204.168.177.167:9002 | 8480c9df52fa267efff84686618d6753094f513d351caad606cea42a51440c30 |
| Mix2 | 204.168.174.147:9003 | 600eed32a2e20025f7075e58ef6645597582ad5e30cfce017bb92173f6d74469 |
| Exit | 204.168.195.49:9004 | 2e7b9ac34e69f0ad3f43db59aa4cea2d9b5fab4cbe644514ea29dd58026df577 |

Constants: `DEFAULT_GUARD_PK`, `DEFAULT_MIX1_PK`, `DEFAULT_MIX2_PK`, `DEFAULT_EXIT_PK` in `src/config.rs`.

### Transport

All inter-node traffic is UDP-only. Each Sphinx cell is 1600 bytes on the wire (fits in a single Ethernet frame, avoids fragmentation -- sphinx.rs comment at line 16). NAT traversal uses STUN (stun.l.google.com:19302 default) and a 4-second keepalive interval (nat.rs, KEEPALIVE_INTERVAL_SECS=4).

---

## 4. Cryptographic Stack

| Primitive | Library (Cargo.toml) | Where Used |
|-----------|---------------------|------------|
| ML-KEM-768 (NIST FIPS 203) | `ml-kem = "=0.3.0-pre"` | Per-hop hybrid handshake in pq_sphinx.rs `build_pq_sphinx_v2()`. Per-circuit PQ handshake in hs_circuit.rs `build_hs_circuit()`. Client-guard 0x30/0x31 handshake in daemon.rs. Ciphertext 1088 B; encapsulation key 1184 B (crypto.rs). |
| X25519 | `x25519-dalek = "2"` | Sphinx per-hop ECDH (sphinx.rs `build_sphinx_packet()`). HS circuit sessions (hs_circuit.rs). Client-node session establishment. Hidden service X25519 identity key (hidden_service.rs HsIdentity.dh_secret). |
| ChaCha20 | `chacha20 = "0.9"` | Sphinx keystream: `xor_stream()` in sphinx.rs (C03-1 fix; replaces BLAKE2b-CTR). Key is per-packet unique ephemeral ECDH output; nonce is all-zeros (safe because key is unique per packet). |
| XChaCha20-Poly1305 | `chacha20poly1305 = "0.10"` | Node private key encryption at rest on Unix: key_protect.rs `encrypt_argon2()`. Encrypted backup archives: node_ops.rs `backup_encrypted()`. HS client sessions: hs_client.rs. |
| BLAKE2b | `blake2 = "0.10"` | Sphinx KDF tree: `derive_hop_keys()` in sphinx.rs -- 5 independent 32-byte derivations with labels `zero-sphinx-v1-enc/mac/blind/pay/reply`. Sphinx MAC: `compute_mac()` using BLAKE2b native keyed mode (C04-3 fix). Reply MAC: `compute_reply_mac()`. PQ hybrid routing secret in pq_sphinx.rs with label `zero-pq-sphinx-v2-routing`. DHT node IDs: BLAKE2b-256(Ed25519 signing pubkey) in dht.rs. Circuit key: pq_kdf.rs `pq_auth_derive_circuit_key()` with label `zero-pq-v1-ck:`. |
| Ed25519 | `ed25519-dalek = "2"` | Node advertisements: NodeAd signed in node_ads.rs, canonical prefix `b"zero-node-ad-v2"`. DHT node descriptors in dht.rs. Hidden service identity: HsIdentity.signing_key in hidden_service.rs. Release manifest: release_signing.rs domain separator `"zero-release-v1"`. Zero DNS records: self-certified in zero_dns.rs. |
| Argon2id | `argon2 = "0.5"` | Unix node private key wrapping: key_protect.rs `argon2id_derive()`, params m=64 MiB, t=3, p=1. Encrypted backup archives use same derivation path. |
| DPAPI (Windows only) | `windows-sys = "0.52"` | IPC auth token: ipc.rs CryptProtectData/CryptUnprotectData, bound to Windows user logon key. Node private key wrapping on Windows: key_protect.rs METHOD_DPAPI=0x02. |
| subtle (constant-time) | `subtle = "2"` | IPC token comparison. Reply MAC verification in sphinx.rs `verify_reply_mac()`. Binary hash comparison in release_manager.rs. |

### Key Protection On-Disk Format (key_protect.rs)

```
[4B magic "ZKP\x01"][1B method][...]
  method 0x01 = Argon2id+XChaCha20-Poly1305: [16B salt][24B nonce][ciphertext+16B tag]
  method 0x02 = DPAPI: opaque DPAPI blob
```

Plaintext legacy keys are auto-migrated on first load when `ZERO_KEY_PASSPHRASE` env var is set (Unix) or DPAPI is available (Windows).

---

## 5. Sphinx Packet Format

### V1 Wire Layout (sphinx.rs)

```
Offset  Size   Field
0       32     alpha  -- ephemeral X25519 public key
32      32     gamma  -- header MAC (BLAKE2b keyed with k_mac over alpha||beta)
64      512    beta   -- routing layers (4 hops x 64 bytes/slot: 32B addr + 32B MAC)
576     1024   payload -- encrypted payload (XChaCha20-Poly1305 per hop)
---
Total: 1600 bytes (SPHINX_LEN)
```

### V2 PQ Sphinx Wire Layout (pq_sphinx.rs)

```
Offset  Size   Field
0       1      version = 0x02 (PQ_SPHINX_VERSION_V2)
1       32     alpha   -- X25519 ephemeral key
33      32     gamma   -- header MAC
65      512    beta    -- routing layers (same structure as V1)
577     4352   pq_cts  -- ML-KEM-768 ciphertexts: 4 x 1088B
                          (real CT for this hop + random fill for unused slots)
4929    var    payload
```

PQ_SPHINX_V2_HEADER_LEN = 4929 bytes. PQ_CT_ARRAY_LEN = 4352 (MAX_HOPS x MLKEM768_CT_SIZE = 4 x 1088).

### Per-Hop Processing

1. Parse alpha (32B), gamma (32B), beta (512B), payload (1024B) from UDP datagram.
2. Compute ECDH: `shared = X25519(own_static_sk, alpha)`.
3. Derive hop keys via `derive_hop_keys(shared)`: k_enc, k_mac, k_blind, k_pay, k_reply (sphinx.rs).
4. Verify MAC: `BLAKE2b_keyed(k_mac, alpha||beta) == gamma`. Drop packet on failure (CRYPTO-01 fix).
5. Decrypt routing slot from beta with `xor_stream(beta, k_enc)` (ChaCha20). Read next-hop address.
6. Re-randomize alpha: multiply by blinding scalar derived from k_blind.
7. Peel beta: shift left by SLOT_LEN=64, append filler.
8. Decrypt payload layer with XChaCha20-Poly1305, key k_pay, nonce from `sphinx_payload_nonce(k_pay)` (deterministic, domain-separated -- C04-1 fix).
9. Forward to next hop (MSG_RELAY), or exit: inject decrypted IP packet via forwarder.

### Replay Window (replay.rs)

| Parameter | Value |
|-----------|-------|
| WINDOW_SIZE | 65,536 (replay.rs:14) |
| Data structure | HashSet<[u8;24]> + VecDeque<[u8;24]> (FIFO eviction) |
| Lifetime at L3 (25 pkt/s) | 65536 / 25 = 43.7 minutes |
| Memory per window | ~4 MB (HashSet ~2.4 MB + VecDeque ~1.6 MB) |
| Persistence | ~/.zero_protocol/replay_window_<port>.bin |

Both per-circuit and global replay windows are enforced.

### KDF Labels (sphinx.rs, derive_hop_keys())

| Label | Key | Purpose |
|-------|-----|---------|
| `zero-sphinx-v1-enc` | k_enc | ChaCha20 beta keystream key |
| `zero-sphinx-v1-mac` | k_mac | BLAKE2b keyed header MAC key |
| `zero-sphinx-v1-blind` | k_blind | Alpha re-randomization scalar |
| `zero-sphinx-v1-pay` | k_pay | Payload AEAD key |
| `zero-sphinx-v1-reply` | k_reply | MSG_SPHINX_REPLY authentication key |

V2 PQ labels: `"zero-pq-sphinx-v2-routing"` for hybrid routing secret; individual keys use `"zero-pq-sphinx-v2-*"` prefix (pq_sphinx.rs).

---

## 6. Cover Traffic

Cover traffic is active at L3 (`mixing_enabled()` in privacy.rs).

- **Distribution**: Exponential/Poisson with lambda=1/20ms at L3 (mean 20ms between packets). The memoryless property of exponential distribution prevents timing correlation.
- **Rate**: approximately 25 packets/second per node at L3
- **Cover type**: `RELAY_COVER = 0x07` (packet.rs) -- valid Sphinx packets, indistinguishable from real traffic. Dropped silently at exit node, never injected to TUN.
- **Loop type**: `RELAY_LOOP = 0x06` (packet.rs) -- wire format for fake flows that traverse the full circuit and return; the legacy relay-side emitter (gated to the now-retired `L4FullMix` profile) was removed in C3-1 (see `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md` §2) as a pre-v3.0 mechanism that did not match the architecture's client-initiated L3 loop-cell design (architecture §12.4). The type byte, serialization, and receive-side handling remain — a correctly-shaped L3 implementation is future work, not yet wired in.
- **Max mix delay**: L3 = 50ms (`max_mix_delay()` in privacy.rs).
- **Circuit count**: L3 builds 3 parallel circuits; flows assigned round-robin (`circuit_count()` in privacy.rs).

Wire-level message type constants (packet.rs):
- `MSG_SPHINX = 0x05` -- forward direction Sphinx cells
- `MSG_SPHINX_REPLY = 0x08` -- backward authenticated replies (32B BLAKE2b MAC appended, REPLY_MAC_LEN=32)
- `RELAY_COVER = 0x07` -- cover traffic, dropped at exit
- `RELAY_LOOP = 0x06` -- loop traffic, dropped at exit

---

## 7. Decentralized DNS

### .zero TLD (zero_dns.rs)

The `.zero` top-level domain is backed by the Kademlia DHT. Records are self-certified with Ed25519 -- DHT storage nodes cannot forge records. Ownership is locked to the first Ed25519 pubkey that successfully stores a record for a domain.

| Parameter | Value | Source |
|-----------|-------|--------|
| DHT key derivation | SHA-256("zero-dns-v1:" + normalized_domain) | zero_dns.rs, DNS_KEY_PREFIX |
| DNS_TTL_MIN | 60 seconds | zero_dns.rs:25 |
| DNS_TTL_MAX | 86400 seconds | zero_dns.rs:26 |
| DNS_FRESHNESS_SECS | 7200 (2 hours) | zero_dns.rs:27 |
| DNS_CLOCK_SKEW_SECS | 300 | zero_dns.rs:28 |
| REPLICATION_K | 16 | zero_dns.rs:29 |
| VALUE_STORE_MAX | 8192 bytes | zero_dns.rs:30 |

Signing canonical bytes: `b"zero-dns-v1" || version:8LE || domain_len:1 || domain || type:1 || value_len:2LE || value || ttl:4LE || owner_pk:32 || timestamp:8LE`

### Two-Step Hidden Service Lookup

1. Name pointer lookup: `SHA-256("zero-dns-v1:" + domain)` -> returns `hex(service_pubkey)` (published by `publish_hs_name_record()` in node_ads.rs)
2. Descriptor lookup: `BLAKE2b-256("zero-hs-v1-desc" || service_pubkey)` -> returns `HiddenServiceDescriptor` (published by `HiddenService.publish()` in hidden_service.rs)

SOCKS5 handler in socks5.rs performs this two-step lookup for `.zero` CONNECT requests.

### DoH Proxy (dns.rs)

- Listens on `127.0.0.1:5354` (DNS_PROXY_ADDR)
- IP-pinned resolvers: Cloudflare -> 1.1.1.1:443, Google -> 8.8.8.8:443, Quad9 -> 9.9.9.9:443
- No clear-text DNS; all queries go over HTTPS
- Rate limit: `MAX_INFLIGHT = 20` concurrent in-flight requests (API-02 closed)
- DNS response caching with TTL

Reserved infrastructure domains (zero_dns.rs): `guards.zero`, `mixes.zero`, `relays.zero`, `exits.zero`, `bridges.zero`, `directory.zero`.

---

## 8. Hidden Services

### End-to-End Flow (10 Steps)

Protocol implemented across hidden_service.rs, zero_dns.rs, intro_circuit.rs, rendezvous_circuit.rs, hs_circuit.rs, intro_point.rs, rendezvous.rs, hs_listener.rs, socks5.rs:

1. **Identity**: `HsIdentity::load_or_generate(domain)` -- generates/loads Ed25519 + X25519 keypair. Persisted to `~/.zero_protocol/hs/<domain>.key` (64 bytes raw: 32B Ed25519 seed + 32B X25519 secret).
2. **Intro circuit**: Service builds 3-hop Sphinx circuit via `build_hs_circuit()` (hs_circuit.rs): guard -> mix -> intro-point relay. `HS_CIRCUIT_ID_FLAG = 0x8000_0000` set to avoid VPN circuit ID collision.
3. **Descriptor publish**: `HiddenServiceDescriptor::seal()` v3 format with 16B CSPRNG nonce + u64 sequence (replay protection), signed with Ed25519, published to DHT.
4. **Name publish**: Name pointer `domain -> hex(service_pubkey)` published via `publish_hs_name_record()`.
5. **Client lookup**: SOCKS5 intercepts `.zero` CONNECT; performs two-step DHT lookup; verifies descriptor Ed25519 signature.
6. **Rendezvous circuit**: Client builds 3-hop circuit via `RendezvousCircuitPool::build_circuit()` to a randomly selected rendezvous point (RP) relay.
7. **INTRODUCE1**: Client sends INTRODUCE1 cell via intro-point relay. Payload encrypted to service X25519 pubkey; includes RP address, 20B cookie, ephemeral client key.
8. **INTRODUCE2**: Intro-point relays to service (rate-limited: 5/min, monotonic sequence). Service decrypts, extracts RP address + cookie + client ephemeral key.
9. **RENDEZVOUS1**: Service builds 3-hop circuit to RP; sends RENDEZVOUS1 with cookie + session material.
10. **RENDEZVOUS2**: RP matches cookies, splices circuits, sends RENDEZVOUS2 with session key. Bidirectional encrypted tunnel established. Data flows over spliced circuit.

### Key Components

| Component | File | Purpose |
|-----------|------|---------|
| IntroCircuitManager | intro_circuit.rs | Up to MAX_INTRO_CIRCUITS_PER_SERVICE=3 circuits, state Pending/Ready/Failed, INTRO_CIRCUIT_IDLE_TIMEOUT=300s |
| RendezvousCircuitPool | rendezvous_circuit.rs | Per-connection circuits, 20B CSPRNG cookie, single-use, State Pending/Established/Spliced |
| HsSphinxCircuit | hs_circuit.rs | 3-hop Sphinx circuit, HS_CIRCUIT_HOPS=3, rotated every HS_CIRCUIT_ROTATION_SECS=86400s |
| IntroRegistry | intro_point.rs | INTRODUCE2 rate limit 5/min per circuit, monotonic sequence counter, BLAKE2b-256 keyed auth tag |
| RendezvousTable | rendezvous.rs | Cookie matching; `join()` splices client+service circuits; `sweep_expired()` every 30s |
| HsVanguardManager | hs_vanguard.rs | Vanguard node selection and rotation |

### Vanguard Protection (hs_vanguard.rs)

Vanguards are pre-selected, long-lived relay nodes used as fixed intermediate hops in intro/rendezvous circuits. This prevents circuit-correlation attacks.

| Layer | Count | Rotation Interval | Min Reputation Score |
|-------|-------|-------------------|---------------------|
| L2 | 4 nodes | 1-3 days | VANGUARD_MIN_REP_SCORE = 25.0 |
| L3 | 8 nodes | 1-7 days | VANGUARD_MIN_REP_SCORE = 25.0 |

Circuit topology with vanguards: `Service -> Guard -> L2 Vanguard -> L3 Vanguard -> Intro/RP`

- Persistence: `~/.zero_protocol/hs_vanguards.json`
- Background rotation check: every `VANGUARD_ROTATION_CHECK_SECS = 600` seconds
- Cross-layer deduplication enforced via `HashSet<String>` spanning both layers
- `replace_failed()` replaces only the named node; other entries unchanged

### Descriptor Format v3 (zero_dns.rs)

- Version: `DESCRIPTOR_VERSION_V3`
- Nonce: 16B CSPRNG, fresh per `seal()` call
- Sequence: u64, monotonic; `DescriptorReplayCache` rejects same-nonce or equal-or-lower sequence
- Freshness: `DESCRIPTOR_FRESHNESS_SECS = 7200` (2 hours)
- Descriptor lifetime in DHT: `DESCRIPTOR_LIFETIME_SECS = 14400` (4 hours)
- `DESCRIPTOR_ROTATION_SECS` controls refresh interval

### Current Limitations

- Full VPN+TUN must be running for `ServiceStart`; intro circuit building requires an active circuit pool.
- Live WAN E2E test blocked by ISP CGNAT during PC6F; code complete and 2294 unit tests pass.
- At L3+, daemon forces TLS (`use_real_tls || level_u8 >= 3`) for Circuit[0]; VPS nodes without TLS listener on port 8443 will fail Circuit[0] at L3. Workaround: `--connect 2`.

---

## 9. Node Reputation System

### Constants (reputation.rs)

| Constant | Value |
|----------|-------|
| SCORE_INITIAL | 25.0 |
| SCORE_MAX | 100.0 |
| SCORE_MIN | 0.0 |
| SCORE_BLACKLIST | 10.0 (nodes below this are excluded from path selection) |
| DECAY_TARGET | 50.0 |
| DECAY_RATE | 0.02 (per sweep) |

### Score Deltas (reputation.rs)

| Event | Delta |
|-------|-------|
| DELTA_HANDSHAKE_OK | +2.0 |
| DELTA_CIRCUIT_OK | +1.0 |
| DELTA_CIRCUIT_FAIL | -10.0 |
| DELTA_REPLY_OK | +1.0 |
| DELTA_TIMEOUT | -5.0 |
| DELTA_LOW_LATENCY (<50ms) | +1.0 |
| DELTA_HIGH_LATENCY (>300ms) | -2.0 |

### Path Selection (directory.rs)

`apply_rep_filter()` in directory.rs overwrites each `RemoteNode.weight = rep_weight(score)` before every `pick_weighted()` call. Reputation score directly drives selection probability. Daemon records circuit success via `record_circuit_success()` for every hop in a successfully built path. Pubkey-keyed storage (R9): `pubkey_to_rep_key()` maps Ed25519 pk to reputation store key.

### Persistence

- File: `~/.zero_protocol/reputation.db` (JSON)
- Legacy path `~/.zero/reputation.json` migrated on first load (reputation.rs, REP_LEGACY_FILE)
- Background decay task: runs periodically in daemon

### CLI

```
zero reputation status              -- show all node reputation scores
zero reputation top guards          -- top-ranked guard nodes
zero reputation top mixes           -- top-ranked mix nodes
zero reputation top exits           -- top-ranked exit nodes
zero reputation reset               -- clear all reputation data
```

---

## 10. Bandwidth Accounting

### Metrics (accounting.rs, AccountingMetrics)

The daemon tracks 6 primary AtomicU64 counters plus detailed per-role breakdowns:

| Counter | Tracks |
|---------|--------|
| guard_bytes | bytes relayed as guard node (explicitly excluded from relay earnings) |
| mix_bytes | bytes relayed as mix node |
| exit_bytes | bytes forwarded as exit node |
| hs_bytes | bytes relayed for hidden services |
| hs_connections (total_hs_connections) | total hidden service connections served |
| circuits_served | circuits that completed successfully |

Additional structures: `BandwidthUsage` (per-role in/out), `NodeUsage` (uptime, packets), `CircuitUsage` (per-circuit snapshots), `ServiceUsage` (per-domain HS accounting).

### Earnings Formula (accounting.rs, calculate_earnings())

```
earned_units = (relay_bytes_out / BYTES_PER_MB) * UNITS_PER_MB      -- 1 unit per MB
             + circuits_served * UNITS_PER_CIRCUIT                    -- 10 units per circuit
             + uptime_hours * UNITS_PER_HOUR                          -- 100 units per hour
             + hs_connections * UNITS_PER_HS_CONN                     -- 50 units per HS connection

where BYTES_PER_MB = 1_048_576
```

Guard bytes are excluded from relay earnings (guards know client IP). No blockchain, no token.

### Contribution Score Weights (accounting.rs)

| Component | Weight |
|-----------|--------|
| WEIGHT_REPUTATION | 0.35 (35%) |
| WEIGHT_UPTIME | 0.30 (30%) |
| WEIGHT_BANDWIDTH | 0.25 (25%) |
| WEIGHT_SERVICE | 0.10 (10%) |

### Persistence and Background Task

- File: `~/.zero_protocol/accounting.db` (JSON, SCHEMA_VERSION=1)
- Background persistence: every 300 seconds in daemon.rs
- Load validates schema_version; corrupt/missing -> fresh store
- Background uptime/earnings refresh also runs every 300s

### CLI

```
zero accounting status              -- current usage and earnings snapshot
zero accounting usage               -- detailed bandwidth breakdown by role
zero accounting earnings            -- units earned/spent/net
zero accounting top                 -- top entries in local accounting db
zero accounting export              -- export to JSON
```

---

## 11. Bootstrap and Node Discovery

### 3-Tier Bootstrap Cascade (bootstrap.rs)

```
Tier 1: ~/.zero_protocol/bootstrap.cache     -- BootstrapCache, entries < CACHE_TTL_SECS (24h)
Tier 2: BootstrapRegistry (bootstrap.toml)  -- primary + fallback node lists, health tracking
Tier 3: Hardcoded seed nodes (config.rs)    -- last resort
```

`bootstrap_network()` in bootstrap.rs tries tiers in order; first tier returning peers is used (source tracked as `BootstrapSource::Cache`, `::Registry`, or `::Seeds`). `PeerHealthTracker` records the outcome of each attempt to `~/.zero_protocol/peer_health.json` after each tier. On non-first-startup, healthy cached peers (sorted by recency) are prepended (BETA-4 fix).

Cache parameters: `CACHE_TTL_SECS = 86400` (24h), `CACHE_MAX_PEERS = 100` (LRU rotation).

### Kademlia DHT (dht.rs)

| Parameter | Value |
|-----------|-------|
| K (k-bucket size) | 8 |
| Alpha (parallel lookups) | 3 |
| ID bits | 256 |
| MIN_NODES | 3 (minimum peers before circuit can be built) |
| REPLICATION_K | 16 |
| NodeId derivation | BLAKE2b-256(Ed25519 signing pubkey) |

Wire: `MSG_DHT = 0x50` prefix, then `[msg_id:4B][rpc:1B][sender_id:32B][payload]`.
RPC types: PING=0x01, PONG=0x02, FIND_NODE=0x03, FIND_RESP=0x04, STORE=0x05, STORE_ACK=0x06, FIND_VALUE=0x08, FIND_VALUE_RESP=0x09.

### Gossip Protocol (gossip.rs)

| Parameter | Value |
|-----------|-------|
| PEER_TTL_SECS | 86400 (24h) |
| GOSSIP_INTERVAL_SECS | 30 |
| GOSSIP_FANOUT | 3 |
| GOSSIP_MAX_PEERS | 32 |
| GOSSIP_MAX_NEW_PER_MSG | 10 (Sybil cap per message) |
| GOSSIP_MAX_PER_SOURCE | 5 (Sybil cap per source IP) |
| GOSSIP_MAX_MSG_BYTES | 4096 |

Stale peers evicted via `PeerInfo::is_stale()`. Gossip logs "[gossip] Expired N stale peers".

### NodeAd Wire Format v2 (node_ads.rs)

```
[signing_pk:32][x25519_pk:32][addr_len:1][addr_bytes][role_len:1][role_bytes]
[timestamp:8LE][ttl:4LE][sig:64][pq_routing_supported:1]

Canonical bytes signed: b"zero-node-ad-v2" || signing_pk || x25519_pk
                        || addr_len:1 || addr || role_len:1 || role
                        || timestamp:8LE || ttl:4LE || pq_routing_supported:1
```

Constants: `NODE_AD_TTL = 1800s` (30 min); `NODE_AD_FRESHNESS_SECS = 7200` (2h); `NODE_AD_RENEWAL_SECS = 900` (15 min). Field `pq_routing_supported` signals V2 PQ Sphinx capability.

### PeerHealthTracker (bootstrap.rs)

Tracks per-peer liveness. `MAX_CONSECUTIVE_FAILURES = 3` before peer is considered unhealthy. `healthy_peers()` returns peers below the failure threshold. `evict_stale()` removes peers not seen within eviction window. Persisted to `~/.zero_protocol/peer_health.json`.

---

## 12. Node Installation

### What is Implemented (node_install.rs)

The command `zero node install --type guard|mix|exit --bind IP:PORT` performs:

1. Validates bind address format via `validate_announce_addr()`.
2. Calls `generate_identity(role, bind_addr)` -- generates fresh Ed25519 signing key + X25519 DH key via OsRng (node_install.rs:`generate_identity()`).
3. Writes `~/.zero_protocol/node.toml` with `NodeConfig { identity: NodeIdentity { signing_pk, signing_sk, x25519_pk, x25519_sk, role, bind_addr, created_at }, admission_token, dir_url, log_level }`.
4. Generates systemd unit at `/etc/systemd/system/zero-<role>.service` with:
   - `After=network-online.target`, `Wants=network-online.target`
   - `RestartLimitIntervalSec=60s`, `StartLimitBurst=5`, `TimeoutStopSec=30`
   - `KillMode=mixed`, `MemoryMax=512M`, `LimitNOFILE=65536`
   - `EnvironmentFile=-/etc/zero_protocol/env`
5. Calls `enable_systemd_unit()`: `systemctl daemon-reload && systemctl enable zero-<role>.service`.
6. Writes 3 systemd timer+service pairs: backup (daily), doctor (hourly), metrics (every 15 min).
7. Calls `print_install_summary()` showing enabled/not-enabled status.

### Requirements for a New Node to Actually Join

- Valid public IP address reachable by UDP on the configured bind port
- DHT bootstrap peers reachable (via bootstrap.cache, bootstrap.toml, or hardcoded seed nodes)
- If admission is enabled on existing nodes: valid token in `~/.zero_protocol/admission.toml`
- `ZERO_KEY_PASSPHRASE` env var set (Unix) for Argon2id private key protection at rest

### Current Gap

No automated onboarding UI. Operators must SSH to the node and run `zero node install` manually. The existing 4-VPS reference deployment uses this manual procedure.

---

## 13. Build Instructions

### Prerequisites

- Rust 2021 edition (stable toolchain)
- Linux: kernel TUN/TAP support (for VPN mode; not needed for relay-only `zero node`)
- Windows: `wintun.dll` version 0.14+ in PATH or working directory

### Linux (Production Node Binary)

```bash
cargo build --release
# Binary output: target/release/zero (Linux ELF, approximately 12 MB)
scp target/release/zero root@<node-ip>:/usr/local/bin/zero
```

### Windows (Development / Client)

```powershell
cargo build --release
# Binary output: target\release\zero.exe
# wintun.dll (0.14+) must be in PATH or working directory
```

### Run Tests

```bash
cargo test                                        # all 2294 tests
cargo test --test release8_accounting_tests       # one test file
cargo test replay_window_evicts_oldest            # one test by name
```

### Deploy 4-VPS Reference Setup

```bash
# Install in startup order: exit first so guard can reach it
ssh root@204.168.195.49  "zero node install --type exit  --bind 204.168.195.49:9004"
ssh root@204.168.174.147 "zero node install --type mix   --bind 204.168.174.147:9003"
ssh root@204.168.177.167 "zero node install --type mix   --bind 204.168.177.167:9002"
ssh root@89.167.84.13    "zero node install --type guard --bind 89.167.84.13:9001"

# Start services in same order
ssh root@204.168.195.49  "systemctl start zero-exit"
ssh root@204.168.174.147 "systemctl start zero-mix"
ssh root@204.168.177.167 "systemctl start zero-mix"
ssh root@89.167.84.13    "systemctl start zero-guard"
```

---

## 14. Running the Client

### Daemon Mode (requires root / TUN access)

```bash
sudo zero daemon                      # start daemon with local test nodes at L2
sudo zero daemon --no-local-nodes     # start daemon using external VPS nodes only
zero daemon --status                  # print connection status
zero daemon --connect 2               # connect at L2 (multi-hop VPN)
zero daemon --connect 3               # connect at L3 (selective mixnet, default)
zero daemon --disconnect              # disconnect
```

### Demo Mode (no root, no TUN required)

```bash
zero demo 2       # local in-process demo, 4 nodes, L2 privacy level
zero demo 3       # local in-process demo, L3 with Sphinx + Poisson mixing
zero sphinx 3     # Sphinx packet format self-test + network demo
```

### Client Endpoints Once Connected

| Service | Address | Notes |
|---------|---------|-------|
| SOCKS5 proxy | 127.0.0.1:1080 | RFC 1928; optional RFC 1929 password auth via ZERO_SOCKS5_PASSWORD |
| DoH DNS proxy | 127.0.0.1:5354 | UDP DNS queries forwarded over HTTPS; caching enabled |
| TUN interface | 10.7.0.2 (CLIENT_TUN_IP) | Virtual NIC named `zp0` on Linux/macOS; wintun adapter on Windows |

### Environment Variables

| Variable | Purpose |
|----------|---------|
| ZERO_KEY_PASSPHRASE | Unix: Argon2id passphrase for node private key protection at rest |
| ZERO_BACKUP_PASSWORD | Backup/restore encryption password (Argon2id+XChaCha20) |
| ZERO_SOCKS5_PASSWORD | RFC 1929 SOCKS5 authentication password |
| ZERO_RELEASE_PUBKEY | Hex Ed25519 pubkey for release manifest verification |
| ZERO_RELEASE_URL | Override release server URL |
| ZERO_RELEASE_ROTATION_PUBKEY | Rotation key for release verification |
| ZERO_DIRECTORY_MODE | Session-only override: "dht" or "legacy" (not persisted) |

---

## 15. CLI Reference

All subcommands are dispatched from `src/main.rs`.

### Node and Network

| Command | Description |
|---------|-------------|
| `zero node install --type guard\|mix\|exit --bind IP:PORT` | Generate identity, write node.toml, create + enable systemd unit |
| `zero node upgrade [--check\|--rollback]` | Check for upgrade; roll back to previous binary from .rollback file |
| `zero node register` | Offline pre-registration check: validates identity and admission config |
| `zero node <addr> [level]` | Run a relay node at addr (development / testing) |
| `zero node <addr> [level] --type <role> --monitor-port <N>` | Run node with in-process Prometheus metrics endpoint |

### Daemon

| Command | Description |
|---------|-------------|
| `zero daemon` | Start the daemon (starts local test nodes unless --no-local-nodes) |
| `zero daemon --no-local-nodes` | Start daemon using external VPS nodes only |
| `zero daemon --status` | Show connection status |
| `zero daemon --connect N` | Connect at privacy level N (1-4) |
| `zero daemon --disconnect` | Disconnect VPN |

### Hidden Services

| Command | Description |
|---------|-------------|
| `zero service start <domain.zero> <local-port>` | Start hidden service (requires running daemon) |
| `zero service stop <domain.zero>` | Stop hidden service |
| `zero service list` | List running hidden services |

### Demo and Testing

| Command | Description |
|---------|-------------|
| `zero demo N` | Local in-process demo at privacy level N (no root or TUN needed) |
| `zero sphinx N` | Sphinx self-test + network demo at level N |
| `zero transport` | Pluggable transport self-test (raw/obfs4-lite/tls-cover) |
| `zero client [level]` | Send one test message through circuit |

### DNS

| Command | Description |
|---------|-------------|
| `zero dns register <domain.zero> <ip>` | Register a .zero DNS A record in DHT |
| `zero dns lookup <domain.zero>` | Look up a .zero DNS record from DHT |
| `zero dns remove <domain.zero>` | Remove a .zero DNS record |

### Directory

| Command | Description |
|---------|-------------|
| `zero directory status` | Show bootstrap cache stats (entries, fresh count, stale count) |
| `zero directory publish` | Send DirectoryPublish IPC command to running daemon |
| `zero directory lookup guards\|mixes\|exits\|directory` | DHT lookup for nodes by role |

### Reputation

| Command | Description |
|---------|-------------|
| `zero reputation status` | Show all node reputation scores from ~/.zero_protocol/reputation.db |
| `zero reputation top guards\|mixes\|exits` | Top-ranked nodes by role |
| `zero reputation reset` | Clear all reputation data |

### Accounting

| Command | Description |
|---------|-------------|
| `zero accounting status` | Current usage and earnings snapshot |
| `zero accounting usage` | Detailed bandwidth breakdown by role |
| `zero accounting earnings` | Units earned / spent / net balance |
| `zero accounting top` | Top entries in local accounting db |
| `zero accounting export` | Export accounting data to JSON |

### Admission Control

| Command | Description |
|---------|-------------|
| `zero admission add [token]` | Add admission token (auto-generates 32B hex token if omitted) |
| `zero admission remove <token>` | Remove an admission token |
| `zero admission list` | List all tokens and enabled status |

### Operations and Health

| Command | Description |
|---------|-------------|
| `zero doctor` | Run 17-check production health diagnostic; exits 1 on any Fail |
| `zero metrics` | Show operational metrics snapshot from local files |
| `zero metrics serve [--port N]` | Start Prometheus metrics HTTP server |
| `zero monitor [--port N]` | Start Prometheus node monitor (DEFAULT_MONITOR_PORT=9090) |
| `zero ops validate` | Run R18 operational assessment (OpsAssessment) |
| `zero validate alpha` | Run alpha readiness assessment: TCP probes + subsystem checks |
| `zero network validate` | Live TCP probes of bootstrap nodes, DHT peers, DNS, directory |
| `zero network metrics` | Show alpha network metrics (AlphaNetworkMetrics) |
| `zero network status` | Show network status summary |

### Backup and Recovery

| Command | Description |
|---------|-------------|
| `zero backup [--output path] [--encrypt]` | Archive identity + config files; optionally Argon2id+XChaCha20 encrypted |
| `zero restore <backup-file.json>` | Restore from backup archive (reads ZERO_BACKUP_PASSWORD for encrypted) |
| `zero recover <backup-file.json>` | 5-step recovery workflow: Restore, Identity, Keys, Config, Services |

### Release Management

| Command | Description |
|---------|-------------|
| `zero release keygen` | Generate and save persistent Ed25519 signing key to release.toml |
| `zero release sign [--version X.Y.Z]` | Sign release manifest (release.json + release.sig) |
| `zero release verify` | Verify release.json + release.sig in current directory |
| `zero release check` | Check for updates from configured release server |
| `zero release configure --url URL [--pubkey HEX]` | Set release server URL and/or trusted verifying key |
| `zero release channel stable\|beta\|dev` | Set release channel |
| `zero release status` | Show channel, key, and URL configuration state |

---

## 16. Test Suite

Total: **2294 tests** as of PC2 (2026-06-21). Run with `cargo test`.

### Integration Test Files (tests/)

| File | Tests | Coverage |
|------|-------|---------|
| release8_accounting_tests.rs | 84 | Full accounting module: usage, earnings, persistence, contribution score, schema |
| release6_reputation_tests.rs | 69 | Reputation: scoring, decay, path selection integration, persistence, Sybil resistance |
| release8a_runtime_tests.rs | 44 | Accounting runtime: guard/relay/exit/hs bytes wired, hs_connections, circuits |
| release5_directory_tests.rs | 39 | Decentralized directory: bootstrap cascade, NodeAd signature/freshness checks |
| release14_smoke_tests.rs | 39 | Node install, upgrade, rollback, doctor (17 checks), metrics, PQ Sphinx smoke |
| rustcrypto_phased_tests.rs | 32 | RustCrypto migration: Ed25519, X25519, ChaCha20-Poly1305, BLAKE2b, Argon2id, subtle |
| release16_network_tests.rs | 27 | BootstrapRegistry, PeerHealthTracker, network validation, doctor 14-17, alpha metrics |
| release9_install_tests.rs | 26 | Node install: identity, systemd unit, backup/restore, NodeRole round-trip |
| release13_pq_sphinx_tests.rs | 26 | PQ Sphinx V2: version byte, CT array, build/process round-trip, metrics |
| beta_phase2_tests.rs | 26 | Beta hardening: DHT-first bootstrap, ReleaseDeploymentConfig, CRYPTO-09/11/12 |
| release4_types_tests.rs | 25 | DHT types, NodeDescriptor, gossip types, ZeroDnsRecord |
| release15_operator_tests.rs | 25 | Release channels, manifest signing, encrypted backup, recovery, doctor |
| beta_phase1_tests.rs | 25 | Beta phase 1 hardening |
| return_tag_tests.rs | 24 | Return-prefix 0xF4/0xF6 encoding, round-trip, legacy tag rejection |
| release18_operations_tests.rs | 23 | Ops validation: circuit traffic, reputation, accounting, HS, R18 CLI |
| kx_kat_tests.rs | 21 | X25519 known-answer tests |
| handshake_auth_fixes.rs | 21 | Handshake authentication fixes |
| rustcrypto_phasec_tests.rs | 20 | RustCrypto phase C |
| release9_release_signing_tests.rs | 20 | Ed25519 release signing, manifest, domain separator, rotation key |
| release12_vanguard_tests.rs | 20 | Vanguard: constants, persistence, eligibility, no-dup invariant, rotation, metrics |
| release10b_rendezvous1_tests.rs | 20 | RENDEZVOUS1 delivery, rate limiting, single-use cookies, sweep |
| tls_circuit_auth_tests.rs | 19 | TLS circuit authentication |
| release19_remediation_tests.rs | 19 | Release 19 remediation |
| release10b_intro_circuit_tests.rs | 18 | IntroCircuitManager wiring, new_ready(), register(), state machine |
| replay_hardening_tests.rs | 17 | Replay window: constant, lifetime, correctness, stress, attack simulation, independence |
| release3_address_validation_tests.rs | 17 | Address validation, bind address parsing |
| release13_compatibility_tests.rs | 17 | PQ Sphinx V2 compatibility: downgrade protection, trial decapsulation |
| obfs4_nonce_tests.rs | 17 | Obfs4-Lite nonce handling |
| key_protect_tests.rs | 17 | Key protection: Argon2id round-trip, DPAPI (Windows-only), magic header, migration |
| auth05_tests.rs | 17 | AUTH-05: directory URL enforcement, HTTP non-loopback rejection |
| zero_dns_tests.rs | 16 | Zero DNS: record signing, TTL validation, type encoding, freshness rejection |
| release10c_rendezvous_runtime_tests.rs | 16 | Rendezvous runtime: pool, build_circuit |
| phase1a_cert_tests.rs | 16 | ZeroCert, TLS certificate encoding |
| release9_reputation_migration_tests.rs | 15 | Reputation by pubkey, legacy key migration |
| release9_admission_tests.rs | 15 | Admission control: token allowlist, enable/disable, generate |
| release4c_e2e_tests.rs | 15 | E2E HS: INTRODUCE1->RENDEZVOUS2 on loopback, session key, replay rejection |
| release13_nodead_tests.rs | 15 | NodeAd V2: pq_routing_supported field, canonical bytes, wire format |
| release10b_rendezvous_circuit_tests.rs | 15 | RendezvousCircuit: state machine, splice(), cookie single-use |
| release10b_introduce2_tests.rs | 15 | INTRODUCE2: auth tag (BLAKE2b-256 keyed), sequence monotonic, rate limit |
| release10a_descriptor_replay_tests.rs | 15 | Descriptor replay: DescriptorReplayCache, nonce, sequence rejection |
| handshake_auth_tests.rs | 15 | Handshake authentication |
| crypto03_04_phasec_tests.rs | 15 | CRYPTO-03/04 phase C: ChaCha20 keystream, deterministic nonce, keyed MAC |
| release10c_rendezvous1_runtime_tests.rs | 14 | RENDEZVOUS1 runtime wiring |
| release10c_introduce1_runtime_tests.rs | 14 | INTRODUCE1 runtime wiring |
| release10b_splice_tests.rs | 14 | Circuit splicing: join(), double-join rejection, sweep survival |
| release10b_e2e_hidden_service_tests.rs | 14 | HS E2E: full 10-step protocol via loopback |
| scalarmult_kat_tests.rs | 13 | X25519 scalar multiplication known-answer tests |
| release9_hardening_tests.rs | 13 | Release 9 hardening: SOCKS5 auth, CRYPTO-08 eviction, API-07 mutex |
| release10c_introduce2_runtime_tests.rs | 13 | INTRODUCE2 runtime |
| rustcrypto_phaseb_tests.rs | 12 | RustCrypto phase B |
| release3_srv_tests.rs | 12 | SRV record tests |
| release2_tests.rs | 12 | Release 2 node advertisement tests |
| release11_rendezvous_runtime_tests.rs | 12 | RendezvousCircuitPool runtime |
| release11_e2e_hidden_service_runtime_tests.rs | 12 | HS E2E runtime with real DHT relay specs |
| release10b_rendezvous2_tests.rs | 12 | RENDEZVOUS2: session key derivation, k_cs != k_sc, deterministic |
| release10b_introduce_tests.rs | 12 | INTRODUCE1: encoding, decoding, nonce uniqueness, ephemeral key |
| pc2_hardening_tests.rs | 12 | PC2: CI properties, clippy clean, audit compliance |
| release3_cache_tests.rs | 11 | Bootstrap cache: TTL, LRU rotation, persistence |
| release2_f1_tests.rs | 11 | F1: NodeAd discovery via DHT infrastructure domains |
| release11_intro_manager_runtime_tests.rs | 11 | IntroCircuitManager runtime with DaemonState |
| release11_hs_circuit_runtime_tests.rs | 11 | HsSphinxCircuit: snapshot, send_hs_message, recv_hs_message |
| release10c_intro_runtime_tests.rs | 11 | Intro circuit build_circuit() with real PQ handshakes |
| ipc_auth_tests.rs | 11 | IPC auth: DPAPI token format, Unix PEERCRED policy, TOKEN_EXPIRY |
| release9_crypto_migration_tests.rs | 10 | RustCrypto: all 10 primitive verification tests |
| w2_crypto_fix_tests.rs | 9 | W2 crypto: reply MAC computation, strict session lookup (CRYPTO-01/02) |
| release4b_a3_descriptor_tests.rs | 9 | Descriptor versioning: v1/v2/v3, ML-KEM pubkey field evolution |
| release3_ttl_tests.rs | 9 | TTL handling and expiration |
| release16a_remediation_tests.rs | 9 | G1-G5: BootstrapRegistry, PeerHealthTracker, doctor check 17, live probes |
| release11_intro_selection_tests.rs | 9 | Intro point selection from DHT relay pool |
| release10c_splice_tests.rs | 9 | Circuit splice opaque invariant, CircuitRef storage |
| release10c_rendezvous2_runtime_tests.rs | 9 | RENDEZVOUS2 runtime: recv_hs_message loopback |
| c04_4_kdf_tests.rs | 9 | BLAKE2b KDF tree: label uniqueness, no output-splitting |
| release8b_zero_proxy_tests.rs | 8 | ZERO_PROXY TCP path removal confirmed |
| rekey_auth_tests.rs | 8 | Ratchet rekey authentication |
| crypto03_04_phasea_tests.rs | 8 | CRYPTO-03/04 phase A |
| release11_zero_proxy_removal_tests.rs | 7 | ZERO_PROXY removed; circuit path confirmed for .zero domains |
| release4_dht_tests.rs | 6 | DHT: iterative_store, find_value, routing table, wire format |
| release17_alpha_validation_tests.rs | 6 | Alpha readiness: probe helpers, SubsystemReport |
| tls_key_hardening_tests.rs | 5 | TLS key hardening |
| release3_bootstrap_tests.rs | 5 | Bootstrap cascade with fallback |
| handshake_runtime_validation.rs | 4 | Handshake runtime validation |
| release10c_e2e_hidden_service_tests.rs | 2 | HS E2E runtime loopback wire test |
| tls_integration.rs | 1 | TLS integration smoke test |
| release4b_a1_nonce_tests.rs | 1 | INTRODUCE2 nonce FIFO eviction window |

### Inline Tests (src/*.rs)

Notable inline test counts:
- `src/node_install.rs`: 15 tests (identity generation, systemd unit, NodeRole round-trip)
- `src/node_ops.rs`: 15 tests (doctor checks, metrics, backup)
- `src/node_monitor.rs`: 5 tests (Prometheus format, health endpoint, counter updates)
- `src/bootstrap.rs`: 11 tests (cache TTL, peer prioritization, cascade ordering)
- `src/sphinx.rs`: self_test() function + MAC/keystream inline tests
- `src/dht.rs`, `src/zero_dns.rs`, `src/replay.rs`, `src/reputation.rs`: each has inline unit tests

---

## 17. Release History

| Release | Date | Key Changes | Test Count |
|---------|------|-------------|------------|
| Audit baseline | 2026-06-03 | 30 security findings at HEAD ea9f1bf | -- |
| W2-01/02 | 2026-06-10 | CRYPTO-01: reply MAC; CRYPTO-02: strict session lookup | 341 |
| AUTH-02/03 | 2026-06-10 | IPC hardening: DPAPI token (Windows), socket 0o600 + PEERCRED (Unix) | 350 |
| CRYPTO-05 | 2026-06-10 | Replay window grown 1024 -> 65536 | 374 |
| T-001 Ph2 | 2026-06-10 | Return tags 0xF4/0xF6; legacy 0x04/0x06 removed | 391 |
| CRYPTO-06/07 | 2026-06-11 | Node key wrapping: DPAPI (Windows) + Argon2id+XChaCha20 (Unix) | 533 |
| AUTH-05 | 2026-06-11 | HTTPS enforced for non-loopback directory URLs | 584 |
| CRYPTO-03/04 | 2026-06-11 | ChaCha20 keystream; deterministic nonce; BLAKE2b keyed MAC | 659 |
| C04-4 | 2026-06-11 | BLAKE2b KDF tree with unambiguous zero-sphinx-v1-* labels | 653 |
| Release 4B | 2026-06-16 | Runtime HS wiring: IPC ServiceStart/Stop, SOCKS5 .zero interception | 1010 |
| Release 4C | 2026-06-16 | E2E HS connectivity: all 7 gaps closed; INTRODUCE1->RENDEZVOUS2 confirmed | 1042 |
| Release 5 | 2026-06-16 | Decentralized directory: 3-tier bootstrap, BootstrapCache, DirectoryMetrics | 1103 |
| Release 6 | 2026-06-16 | Node reputation: scoring, decay, path selection, persistence | 1172 |
| Release 8 | 2026-06-16 | Bandwidth marketplace: accounting, earnings formula, schema v1 | 1256 |
| Release 8A | 2026-06-17 | 6 accounting metrics runtime-wired; 232x earnings improvement | 1300 |
| Release 9 | 2026-06-18 | sodiumoxide removed; SOCKS5 RFC 1929 auth; CRYPTO-08 closed; AUTH-07 closed | 1408 |
| Release 10A | 2026-06-18 | Admission gate runtime-wired; descriptor replay protection AUTH-06 closed | 1454 |
| Release 10B | 2026-06-19 | IntroCircuitManager + RendezvousCircuitPool wiring; INTRODUCE1/2, RENDEZVOUS1/2 | 1611 |
| Release 10C | 2026-06-19 | build_circuit() real PQ handshakes; TCP hs_relay_forward_tcp() deleted | 1763 |
| Release 11 | 2026-06-19 | ZERO_PROXY removed; HsSphinxCircuit wired; circuit splice in node.rs | 1825 |
| Release 12 | 2026-06-20 | Vanguard protection: L2=4 nodes 1-3d, L3=8 nodes 1-7d, persistence | 1873 |
| Release 13 | 2026-06-20 | PQ Sphinx V2: ML-KEM-768 per-hop, version=0x02, pq_cts array 4352B, NodeAd V2 | 1986 |
| Release 14 | 2026-06-20 | Node install, upgrade/rollback, doctor (9 checks), backup, PQ Sphinx smoke | 2055 |
| Release 15 | 2026-06-20 | Release channels, encrypted backup (Argon2id+XChaCha20), recovery workflow | 2090 |
| Release 16 | 2026-06-20 | BootstrapRegistry, network validation CLI, doctor extended to 17 checks | 2163 |
| Release 16A | 2026-06-20 | G1-G5 all closed: BootstrapRegistry+PeerHealthTracker runtime-wired | 2175 |
| Release 17 | 2026-06-20 | Live network validation: DeploymentInventory, AlphaReadinessAssessment | 2191 |
| Release 17A | 2026-06-20 | 4 local nodes started; E2E circuit, DNS, HS, DHT -> PASS | 2191 |
| Release 18 | 2026-06-20 | Public alpha ops: OpsAssessment, R18 CLI, CONTROLLED ALPHA READY | 2217 |
| Release 20 | 2026-06-20 | VPS inventory (4/4 reachable, 0/4 running); all architecture PARTIAL | 2236 |
| Release 20B | 2026-06-20 | WAN bring-up: 4/4 VPS nodes live, gossip active, replay windows non-zero | 2236 |
| Beta Ph2 | 2026-06-20 | 79 clippy warnings -> 0; CRYPTO-09/11/12 closed; ReleaseDeploymentConfig | 2277 |
| Beta Final | 2026-06-20 | ReleaseDeploymentConfig activated; wintun version check wired in create_tun() | 2277 |
| PC1 | 2026-06-20 | node_monitor.rs (Prometheus); 7 runbooks; systemd hardening network-online.target | 2282 |
| PC2 | 2026-06-21 | clippy -D warnings enforced; cargo audit 0 CVEs; SBOM 249 packages; CI gate | 2294 |
| PC6E | 2026-06-23 | relay_cells_forwarded_total wired to Sphinx hot path; DHT re-bootstrap fix | 2294 |
| PC6F | 2026-06-23 | HS E2E validation attempt; ISP CGNAT blocked live circuit; code verified | 2294 |

---

## 18. Open Items / Known Limitations

### Security Findings Status

All CRITICAL and HIGH findings from the original 30-item audit are closed. Remaining open items:

| ID | Severity | Status | Description |
|----|----------|--------|-------------|
| AUTH-04 | LOW | Accepted risk | IPC has no replay counter; DPAPI+PEERCRED+expiry sufficient at LOW severity |
| AUTH-08 | LOW | Accepted risk | DoH proxy is open resolver to local processes; loopback-only bind + MAX_INFLIGHT=20 is correct mitigation |
| API-08 | LOW | Open | Malformed-packet log flood possible |

All other findings (CRYPTO-01/02/03/04/05/06/07/08/09/11/12/13, AUTH-02/03/05/06/07, API-01/02/03/07, INFRA) are closed. See SECURITY_AUDIT.md and SECURITY_FIXES.md for complete detail.

### Technical Debt (from CLAUDE.md)

- `src/daemon.rs` is approximately 2.5k LoC single file. Should be split into circuit.rs, tunnel.rs, health.rs, ipc_server.rs, state.rs.
- `src/node.rs` main loop is approximately 1200 lines. Should move to a typed dispatcher.
- Profuse `eprintln!`/`println!` in hot paths (every Sphinx forward). Should adopt `tracing` crate with `RUST_LOG`.
- In-tree scratchpads (`*.log`, `*.diff`, `patch_dns.ps1`, `build_pitch.py`, `ZeroProtocol_InvestorPitch.pptx`). Should be removed.
- `wintun.dll` committed as a binary without SHA-256 pinning. Should move to `build.rs` download + verify.
- `level_tests.rs` and `deep_tests.rs` live in `src/` instead of `tests/`, inflating the release binary.
- No `CHANGELOG.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, or `CODE_OF_CONDUCT.md`.
- `ZERO_RELEASE_PUBKEY_HEX` is the all-zeros placeholder; release signing not yet deployed.
- `DEFAULT_RELEASE_BASE_URL = "https://releases.zero.network"` -- server not running.
- Hardcoded directory URL `127.0.0.1:8080` not suitable for production.
- `.zero/peers.json` shipped with empty `public_key` fields (development artifact).

### Live Network Limitations

- **ISP CGNAT**: Jio and similar CGNAT networks block UDP responses on ephemeral high-numbered ports. Live WAN circuit tests require non-CGNAT connectivity.
- **Guard DHT replication**: Guard node consistently shows `0/1 peers acked` on DHT announce. Fallback-to-seeds mitigation active. Root cause: Jio ISP ephemeral port blocking.
- **L3+ TLS requirement**: At L3+, daemon forces TLS for Circuit[0] (`use_real_tls || level_u8 >= 3`). VPS nodes without a TLS listener on port 8443 cause Circuit[0] timeout at L3. Workaround: `--connect 2`.
- **HS live WAN test**: End-to-end hidden service test on WAN not yet completed. Code verified via 2294 unit tests; network test blocked by ISP.

---

## 19. Roadmap

### Short-Term (Next 6 Weeks)

1. Fix L3+ Circuit[0] TLS issue: configure TLS listener on VPS nodes or adjust `use_tls` logic for production.
2. Complete live WAN hidden service E2E test from non-CGNAT network.
3. Repository hygiene: remove scratchpads, fix `.gitignore`.
4. Add `tracing` crate; replace `eprintln!` in hot paths with structured logging via `RUST_LOG`.
5. Pin `wintun.dll` SHA-256 in `build.rs` download step.
6. Create `SECURITY.md`, `CHANGELOG.md`, and `LICENSE` files.
7. Fix guard DHT replication (ephemeral port issue on guard node ISP).

### Mid-Term (3 Months)

1. Refactor `daemon.rs` (~2.5k LoC) into `circuit.rs`, `tunnel.rs`, `health.rs`, `ipc_server.rs`, `state.rs`.
2. Refactor `node.rs` main loop into typed message dispatcher.
3. Multi-signer directory consensus with signed key bundle shipped in binary.
4. Containerize relay: Dockerfile + systemd unit + Helm chart.
5. Deploy `ZERO_RELEASE_URL` and `ZERO_RELEASE_PUBKEY` for enforced upgrade verification.
6. Loopix-style cell-batching to replace static Poisson cover traffic.

### Long-Term (6+ Months)

1. Full PQ envelope from client to exit (per-hop hybrid PQ Sphinx on every hop).
2. Real TLS handshake fronting instead of cosmetic mimic.
3. Pluggable-transport trait with meek, Snowflake, V2Ray plugins.
4. Reputation gossip and ban gossip for cross-client trust.
5. Formal verification of the cell-state machine.
6. External security audit (Cure53, NCC Group, or Trail of Bits).

---

## 20. Source File Inventory

```
src/
  accounting.rs        -- Bandwidth marketplace: AccountingStore, 6 AtomicU64 counters,
                          calculate_earnings() formula, BandwidthUsage, NodeUsage,
                          contribution_score(), SCHEMA_VERSION=1, ~/.zero_protocol/accounting.db

  admission.rs         -- Token-based node admission control: AdmissionConfig, enabled flag,
                          allowed_tokens HashSet, ~/.zero_protocol/admission.toml,
                          CLI: add/remove/list

  alpha_validation.rs  -- Alpha readiness assessment: collect_deployment_inventory() TCP probes,
                          AlphaReadinessAssessment, SubsystemReport{Pass,Partial,Fail},
                          SeedNodeProbe, ReadinessStatus; CLI: zero validate alpha

  bootstrap.rs         -- 3-tier bootstrap cascade: BootstrapCache (24h TTL, LRU-100),
                          BootstrapSource enum, bootstrap_network(), PeerHealthTracker,
                          PeerDiscoveryConfig, DirectoryMetrics (7 AtomicU64 counters)

  bootstrap_registry.rs -- BootstrapRegistry: primary + fallback node lists, health tracking
                           with mark_healthy/failed(), MAX_CONSECUTIVE_FAILURES=3,
                           round-robin rotation, TOML persistence (bootstrap.toml)

  cert.rs              -- ZeroCert: self-signed node certificate, body (200B) + dir_signature
                          (64B) = 264B wire format (ZERO_CERT_LEN), canonical signing input

  client.rs            -- Test client: run_client_with_directory(), run_sphinx_demo(),
                          sends one Sphinx cell and validates reply

  config.rs            -- ZeroConfig: seed node addresses (89.167.84.13:9001 etc.) and
                          X25519 public keys, TLS config, DoH servers, directory_mode,
                          admission_token; loaded from ~/.zero_protocol/config.toml

  crypto.rs            -- ML-KEM-768: pq_generate_keypair(), pq_encapsulate(), pq_decapsulate()
                          (1184B EK, 1088B CT, 32B SS). X25519 keypair, RatchetState,
                          derive_confirmation_mac(), MLKEM768_EK_SIZE=1184, MLKEM768_CT_SIZE=1088

  csr.rs               -- ZeroCSR: future API for certificate signing requests
                          (dead code, intentionally kept for future API)

  daemon.rs            -- ~2.5k LoC: full VPN daemon, multipath circuit pool (1-3 circuits),
                          IPC server (Unix socket / Windows TCP), ServiceStart/Stop for HS,
                          health monitor, cell ratchet every 100 packets, kill switch,
                          DNS snapshot/restore, background accounting task (300s interval)

  deep_tests.rs        -- Inline integration tests living in src/ (should be in tests/)

  dht.rs               -- Kademlia DHT: K=8, Alpha=3, 256-bit NodeId=BLAKE2b-256(ed25519_pk),
                          256 k-buckets, iterative_store/find_value, NodeDescriptor,
                          NodeRole{Guard,Mix,Exit}, REPLICATION_K=16, MIN_NODES=3

  directory.rs         -- Directory client: RemoteNode, NodeList, fetch_nodes(),
                          apply_rep_filter() (overwrites weight = rep_weight(score)),
                          pick_weighted(), DEFAULT_DIRECTORY_URL="http://127.0.0.1:8080"

  dns.rs               -- DoH proxy: DNS_PROXY_ADDR="127.0.0.1:5354", IP-pinned
                          (1.1.1.1/8.8.8.8/9.9.9.9), MAX_INFLIGHT=20 semaphore,
                          DNS response caching, reqwest HTTPS client

  forwarder.rs         -- Exit node IP forwarder: NAT with ephemeral port reuse, TCP/UDP
                          connection tracking, ForwardTable, ExitForwarder, exit policy
                          (blocks BitTorrent, SMTP, ports <1024, private IPs, banned domains)

  gossip.rs            -- P2P gossip: PEER_TTL=86400s, 30s interval, fanout=3,
                          Sybil caps (10/msg, 5/source), 4096B max message,
                          stale eviction, persistent via .zero/peers.json

  guard.rs             -- Guard pinning: GUARD_TTL_SECS=86400 (24h), GuardRecord,
                          ~/.zero/guard.json, to_hop() conversion to HopInfo

  hidden_service.rs    -- HsIdentity (Ed25519 SigningKey + X25519 StaticSecret),
                          HiddenService lifecycle, load_or_generate() persists 64B raw key,
                          publish() -> HiddenServiceDescriptor, MIN_INTRO_POINTS=1

  hs_circuit.rs        -- 3-hop Sphinx circuit builder for HS: build_hs_circuit(),
                          HsSphinxCircuit{send_hs_message, recv_hs_message, snapshot()},
                          HS_CIRCUIT_ID_FLAG=0x8000_0000, HS_CIRCUIT_HOPS=3,
                          HS_CIRCUIT_ROTATION_SECS=86400, HS_HANDSHAKE_TIMEOUT_SECS=10

  hs_client.rs         -- HS client handshake: build_introduce2_payload() returns
                          (StaticSecret, [u8;32], Vec<u8>), verify_rendezvous2_and_derive_keys(),
                          XChaCha20-Poly1305 session encryption, k_cs/k_sc directionality

  hs_listener.rs       -- HS service-side listener: poll_introduce2_via_circuit(),
                          handle_hs_connection_via_circuit(), proxy_hs_via_circuit(),
                          vanguard_manager integration for RendezvousCircuitRequest

  hs_vanguard.rs       -- Vanguard manager: VANGUARD_L2_COUNT=4 (1-3 day rotation),
                          VANGUARD_L3_COUNT=8 (1-7 day rotation), VANGUARD_MIN_REP_SCORE=25.0,
                          VANGUARD_ROTATION_CHECK_SECS=600, ~/.zero_protocol/hs_vanguards.json,
                          cross-layer deduplication, replace_failed(), VanguardMetrics

  identity.rs          -- NodeIdentity/NodeKeyBundle: future API (dead code, kept intentionally
                          for distinct layer-separation from node_install.rs NodeIdentity)

  intro_circuit.rs     -- IntroCircuitManager: MAX_INTRO_CIRCUITS_PER_SERVICE=3,
                          INTRO_CIRCUIT_BUILD_TIMEOUT=30s, INTRO_CIRCUIT_IDLE_TIMEOUT=300s,
                          INTRO_CIRCUIT_HOPS=3, state Pending/Ready/Failed, IntroCircuitRef

  intro_point.rs       -- IntroRegistry: INTRODUCE2 rate limit 5/min per circuit,
                          monotonic sequence counter, BLAKE2b-256 keyed auth tag,
                          seq=0 on first call, per-circuit independence

  ip_pkt.rs            -- IPv4/IPv6 packet helpers: RETURN_TAG_V4=0xF4, RETURN_TAG_V6=0xF6
                          (outside unicast range 1-223), encode/decode return address,
                          CLIENT_TUN_IPV6, EXIT_TUN_IPV6, is_ipv4/is_ipv6

  ipc.rs               -- IPC protocol: Unix domain socket /var/run/zero/daemon.sock
                          (SOCKET_PERMS=0o600) / Windows TCP 127.0.0.1:7891, DPAPI token,
                          TOKEN_EXPIRY_SECS=28800 (8h), DaemonCommand enum, SO_PEERCRED check

  key_protect.rs       -- Platform key protection: magic ZKP\x01 (4B), method 0x01=Argon2id
                          (params m=64MiB, t=3, p=1) + XChaCha20-Poly1305, method 0x02=DPAPI,
                          auto-migration of plaintext keys, is_protected(), protect(), unprotect()

  level_tests.rs       -- Privacy level inline tests (lives in src/, should be in tests/)

  lib.rs               -- Public crate API: re-exports sphinx, zero_dns, packet, replay,
                          dht, accounting, reputation, key_protect, bootstrap, etc.

  main.rs              -- CLI entry point: all subcommand dispatch, ~900 lines,
                          parse_level(), start_local_nodes(), url_validation gate at startup

  metrics.rs           -- NetworkMetrics, start_metrics_server(), DEFAULT_METRICS_PORT,
                          Prometheus text format HTTP server

  mixnet.rs            -- Mixnet policy helpers, Poisson delay scheduling

  morphing.rs          -- TLS 1.3 traffic morphing: record_wrap() TLS Application Data
                          (0x17 0x03 0x01 <len>), ClientHello/ServerHello mimic sequence,
                          post-handshake KeyUpdate, MTU jitter (1-3 records per packet)

  nat.rs               -- NAT: KEEPALIVE_INTERVAL_SECS=4, STUN external address discovery,
                          5-packet UDP hole-punch, MSG_PUNCH=0x10, MSG_KEEPALIVE=0x11

  network_status.rs    -- Network status summary: print_network_status()

  network_validation.rs -- Live network validation: probe_tcp() with tokio TcpStream,
                           run_live_network_validation(), ValidationStatus{Pass,Fail,Skip},
                           AlphaNetworkMetrics, collect_alpha_metrics()

  node.rs              -- ~1200-line relay node: run_node_typed_with_monitor(),
                          Sphinx forward/exit dispatch, relay_cells_forwarded counter
                          (wired to Arc<NodeMetrics> in PC6E), DHT bootstrap, announce loop
                          (NODE_AD_RENEWAL_SECS=900), cover traffic, gossip, DHT re-bootstrap
                          if routing.len() < 2

  node_ads.rs          -- NodeAd v2: self-certified announcements, Ed25519 signed with
                          canonical prefix b"zero-node-ad-v2", wire format with pq_routing_supported,
                          discover_guards/mixes/exits_as_remote(), publish_hs_name_record()

  node_install.rs      -- Node installation: generate_identity() (OsRng, Ed25519+X25519),
                          install_node() writes node.toml + systemd unit with hardened
                          network-online.target, enable_systemd_unit(), 3 timer units,
                          register_node_offline_check() -> NodeRegistrationStatus

  node_monitor.rs      -- Prometheus metrics: NodeMetrics (5 AtomicU64: relay_cells_forwarded,
                          sphinx_packets_built, circuits_active, bytes_relayed,
                          replay_window_hits), /metrics + /health TCP endpoints,
                          DEFAULT_MONITOR_PORT=9090, Linux /proc system metrics

  node_ops.rs          -- Doctor (17 checks), metrics snapshot, backup_to()/backup_encrypted(),
                          restore_from()/restore_encrypted(), run_recovery() 5-step workflow,
                          RecoveryReport, ReadinessScore 0-100, upgrade/rollback

  operational_monitor.rs -- R18 operational assessment: run_ops_assessment() async,
                            OpsAssessment, OpsReport, OpsStatus{Pass,Partial,Fail},
                            print_ops_assessment()

  packet.rs            -- Wire constants: MSG_HANDSHAKE=0x01, MSG_CELL=0x02, MSG_RELAY=0x03,
                          MSG_SPHINX=0x05, MSG_SPHINX_REPLY=0x08, RELAY_COVER=0x07,
                          RELAY_LOOP=0x06, MSG_DHT=0x50, RELAY_PING=0x04, RELAY_PONG=0x05,
                          HsMessage enum (8 variants), pad_to_cell(), FIXED_CELL_PAYLOAD=1024

  pq_kdf.rs            -- PQ circuit key derivation: BLAKE2b-256("zero-pq-v1-ck:" || ss_x || ss_pq)
                          used for 0x31 authenticated handshake circuit keys

  pq_sphinx.rs         -- PQ Sphinx V2: PQ_SPHINX_VERSION_V2=0x02, PQ_CT_ARRAY_LEN=4352
                          (4 x 1088B), build_pq_sphinx_v2() with trial-decap,
                          process_pq_sphinx_v2(), PqSphinxMetrics (3 AtomicU64),
                          hybrid routing secret with label "zero-pq-sphinx-v2-routing"

  privacy.rs           -- PrivacyLevel L1-L3: hop_roles(), mixing_enabled(), max_mix_delay(),
                          lambda_ms(), circuit_count(), cover_interval_ms()

  relay.rs             -- Relay forwarding helpers

  release_manager.rs   -- Release channels stable/beta/dev, ChannelManifest Ed25519 signing,
                          check_for_update()/download_and_install() with SHA-256 + rollback,
                          ReleaseDeploymentConfig (HTTPS enforcement, rotation key, channel check),
                          ZERO_RELEASE_PUBKEY_HEX all-zeros placeholder, DEFAULT_RELEASE_BASE_URL

  release_signing.rs   -- Ed25519 release manifest: build_manifest(), save_release(),
                          verify_release(), domain separator "zero-release-v1", SHA-256 file hashes

  rendezvous.rs        -- RendezvousTable: establish()/join()/splice(), sweep_expired() every 30s,
                          get_client_circuit()/get_service_circuit(), cookie matching,
                          RENDEZVOUS_TABLE_MAX, RENDEZVOUS_WAIT_SECS

  rendezvous_circuit.rs -- RendezvousCircuitPool: per-connection circuits, 20B CSPRNG cookie
                           (single-use), State Pending/Established/Spliced, splice(session_key),
                           new_established_with_circuit()

  replay.rs            -- ReplayWindow: WINDOW_SIZE=65536, (HashSet<[u8;24]>, VecDeque<[u8;24]>)
                          FIFO eviction, load_for_port(), save(), ~4MB memory per window,
                          replay_path_for_port(), persistence to replay_window_<port>.bin

  reputation.rs        -- ReputationStore: SCORE_INITIAL=25.0, SCORE_BLACKLIST=10.0,
                          DECAY_RATE=0.02, DECAY_TARGET=50.0, pubkey-keyed keys via
                          pubkey_to_rep_key(), rep_weight() for path selection weight,
                          decay_all(), ReputationMetrics (7 AtomicU64)

  router.rs            -- Router helpers

  socks5.rs            -- SOCKS5 proxy 127.0.0.1:1080 (SOCKS5_PORT=1080): RFC 1928 + optional
                          RFC 1929 password auth (ZERO_SOCKS5_PASSWORD env var),
                          .zero interception via two-step DHT lookup, circuit routing
                          (ZERO_PROXY TCP path removed in Release 11)

  sphinx.rs            -- Sphinx packet: MAX_HOPS=4, HEADER_LEN=576, SPHINX_LEN=1600,
                          BETA_LEN=512, PAYLOAD_LEN=1024, SLOT_LEN=64, MAC_LEN=32,
                          derive_hop_keys() BLAKE2b KDF tree (5 labels), xor_stream() ChaCha20,
                          compute_mac() BLAKE2b keyed, sphinx_payload_nonce() deterministic,
                          compute_reply_mac(), verify_reply_mac() constant-time

  stun.rs              -- STUN RFC 5389 Binding Request/Response: external_addr_or_local(),
                          DEFAULT_STUN_SERVER="stun.l.google.com:19302", 3-second timeout

  tls_transport.rs     -- Real TLS 1.3: TlsAcceptor/TlsConnector via tokio-rustls, TOFU pin
                          stored in ~/.zero_protocol/tls_pins/, cert_fingerprint() SHA-256,
                          4-byte length-prefixed framing

  transport.rs         -- Pluggable transport abstraction: raw / obfs4-lite / tls-cover,
                          self_test() validates all three paths

  tun.rs               -- TUN interface abstraction: create_tun(), CLIENT_TUN_IP="10.7.0.2",
                          TUN_MTU, dispatches to tun2 (Linux/macOS) or wintun (Windows)

  tun_stack.rs         -- TUN packet processing stack

  tun_windows.rs       -- Windows TUN via wintun crate: WINTUN_MIN_VERSION (major=0, minor=14),
                          WintunVersionStatus{Ok,BelowMinimum,Unknown}, check_wintun_version()
                          called inside create_tun() after DLL load, non-fatal warning

  types.rs             -- Shared type definitions

  url_validation.rs    -- AUTH-05: validate_directory_url() -- HTTPS always allowed;
                          http://127.0.0.1|localhost|[::1] allowed; HTTP to all other
                          hosts rejected with AUTH-05 error; enforced at startup in main.rs

  vpn.rs               -- VPN mode: TUN create_tun() + circuit pool + onion encrypt
                          (outbound) / onion decrypt (inbound) pipeline

  zero_dns.rs          -- .zero DNS: ZeroDnsRecord (Ed25519 self-certified), ZeroDnsType enum,
                          HiddenServiceDescriptor v3 (nonce+sequence replay protection),
                          DescriptorReplayCache, IntroductionPoint, RendezvousCookie,
                          dht_key_for_domain(), DNS_FRESHNESS_SECS=7200, REPLICATION_K=16
```

---

*Generated from source code at branch `windows-native`, 2026-06-24.*
*Zero Protocol is pre-alpha software (v0.1.0-alpha.1). Do not use for production or high-stakes scenarios.*
