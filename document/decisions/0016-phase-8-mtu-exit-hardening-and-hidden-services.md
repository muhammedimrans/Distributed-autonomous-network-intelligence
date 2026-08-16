# ADR 0016: Phase 8 MTU Architecture, Exit Operator Hardening, and Hidden Services (.zero)

## Status
Accepted

## Context & Threat Model (§10, §13, §14, §16.6 / Architecture v3.0)

Zero Protocol v3.0 requires three tightly coupled transport, edge, and service-layer subsystems to operate reliably and safely in production:

1. **The MTU & Transport Integrity Challenge (§10)**:
   - Wire cell payload is 1280 bytes minus the 16-byte redundancy header = 1264 bytes.
   - At a legacy 900 B MTU, QUIC and HTTP/3 fail silently because QUIC enforces a strict 1200 B initial packet floor.
   - Without precise directional TCP MSS clamping, path MTU discovery (PMTUD), and inner redundancy segmentation, packets are silently dropped or truncated.

2. **The Exit Operator Protection Dilemma (§16.6)**:
   - Exit nodes carry the highest operational and legal risk (abuse complaints, ISP termination, malicious scanning).
   - Without a hardened default exit policy blocking spam/malware ports (SMTP, NetBIOS, SMB, BitTorrent) and connection rate limiting, community exit operators are rapidly blocked or de-platformed.
   - Strict zero-logging must be cryptographically and architecturally guaranteed.

3. **Hidden Services (.zero) v3 & Intro Point DoS Resistance (§13, §14)**:
   - Self-authenticating `.zero` addresses must encode post-quantum identity hashes (`ML-DSA-65`) and classical `Ed25519` keys without relying on centralized DNS or Certificate Authorities.
   - Service locations must be shielded using a 3-tier Vanguard topology (Guard -> L2 -> L3 -> Intro/RP) to prevent guard-discovery deanonymization.
   - Introduction points must enforce rate limiting, client Proof-of-Work (PoW) puzzle verification, and optional credential gating to survive botnet attacks.

---

## 1. Subsystem Architectures

### 1.1 MTU & Inner Segmentation Pipeline (§10)

```
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ Inner MTU: 1220 Bytes (Payload 1280 B − Redundancy Header 16 B = 1264 B) │
   └────────────────────────────────────┬────────────────────────────────────┘
                                        │
             ┌──────────────────────────┴──────────────────────────┐
             ▼                                                     ▼
   ┌───────────────────────────────────┐                 ┌───────────────────────────────────┐
   │ Client → Internet Path (§10.2)    │                 │ Internet → Client Path (§10.3)    │
   │ • TUN Interface MTU: 1220 B       │                 │ 1. TCP: Clamp MSS on SYN/SYN-ACK  │
   │ • Clamp TCP MSS to 1180 (IPv4) /  │                 │    toward remote destination.     │
   │   1160 (IPv6).                    │                 │ 2. Non-TCP + DF: Return ICMP      │
   │ • Non-TCP + DF > 1220 B: Return   │                 │    "Packet Too Big" (MTU 1220).   │
   │   ICMP "Fragmentation Needed" /   │                 │ 3. Still Oversized / Fragments:   │
   │   ICMPv6 "Packet Too Big" local.  │                 │    Inner segmentation in header   │
   └───────────────────────────────────┘                 │    (Max 8 segments / 5 s timeout).│
                                                         └───────────────────────────────────┘
```

### 1.2 Exit Policy & Operator Protection Engine (§16.6)

Exits enforce a strict default-deny policy for high-risk ports, port scanning detection, and rate limiting:

| Port / Protocol | Service Name | Default Action | Security Rationale |
| :--- | :--- | :--- | :--- |
| **25, 465, 587** | SMTP / SMTPS / Submission | **REJECT / DROP** | Email spam prevention (eliminates ISP blacklisting) |
| **135, 137–139, 445** | NetBIOS / SMB | **REJECT / DROP** | Windows malware / worm propagation vector |
| **119** | NNTP | **REJECT / DROP** | Abuse / pirated content vectors |
| **6881–6999** | BitTorrent DHT / P2P | **REJECT / DROP** | Copyright notices / tracker flooding |
| **80, 443** | HTTP / HTTPS (TCP/UDP QUIC) | **ALLOW** | Standard web browsing (Inner MTU 1220) |
| **53, 853** | DNS / DoT | **ALLOW** | Domain resolution |
| **Custom Ports** | User configurable | Policy Evaluation | Evaluated against exit descriptor policy table |

### 1.3 Hidden Service v3 Address & Vanguard Topology (§13, §14)

```
                       Base32 Self-Authenticating Address:
   [ Version: 1B (0x03) ] ‖ [ ML-DSA-65 PK Hash: 32B ] ‖ [ Ed25519 PK: 32B ] ‖ [ Checksum: 2B ] ‖ ".zero"
   Checksum = BLAKE2b-16("zero-hs-addr-v3" ‖ version ‖ pk_hash ‖ ed25519_pk)

                                Vanguard Topology:
   ┌─────────┐      ┌─────────┐      ┌─────────────┐      ┌─────────────┐      ┌─────────────┐
   │ Service │ ───► │  Guard  │ ───► │ L2 Vanguard │ ───► │ L3 Vanguard │ ───► │  Intro / RP │
   └─────────┘      └─────────┘      └─────────────┘      └─────────────┘      └─────────────┘
                                     (4 nodes, 1-3d)      (8 nodes, 1-7d)
```

---

## 2. Invariants & Security Guarantees

| Subsystem | Invariant | Specification |
| :--- | :--- | :--- |
| **MTU** | **HTTP/3 & QUIC Viability** | Inner MTU is fixed at 1220 bytes, guaranteeing the QUIC 1200-byte initial floor is met without packet loss. |
| **MSS Clamping** | **TCP Non-Fragmentation** | Inbound and outbound TCP SYN/SYN-ACK segments are clamped to MSS 1180 (IPv4) / 1160 (IPv6). |
| **Exit Security** | **Zero Logging & Anti-Abuse** | Exit policy drops dangerous ports by default; zero connection logs are stored or exported. |
| **HS Addressing** | **Dual Post-Quantum Binding** | Addresses cryptographically bind both ML-DSA-65 and Ed25519 public keys with BLAKE2b-16 checksums. |
| **HS Defense** | **PoW Congestion Resistance** | Intro points issue computational challenge puzzles (Equihash/SHA-256 target) during high traffic load. |
| **Vanguard Protection**| **Guard Discovery Defense** | Services maintain strict L2 and L3 vanguard pools with persistent rotations to prevent statistical guard discovery. |

---

## 3. Four-Step Implementation Plan

### Step 1: MTU Management, MSS Clamping & Segmentation (`src/mtu.rs`)
- **What We Are Trying to Do**:
  Implement inner MTU (1220 B), directional TCP MSS clamping, ICMP error packet generation, and multi-segment inner reassembly engine.
- **What We Are Achieving**:
  Full HTTP/3 (QUIC) compatibility through the 1280-byte cell transport; zero silent packet truncation.
- **What We Are Building**:
  - `MtuManager`: Enforces 1220 B MTU, MSS clamping (1180/1160), and ICMP Packet Too Big generation.
  - `InnerSegmenter` & `InnerReassembler`: 8-segment / 5-second reassembly buffer for oversized non-TCP frames.

### Step 2: Exit Operator Protections & Hardened Policy Engine (`src/exit_policy.rs`)
- **What We Are Trying to Do**:
  Build a high-performance exit policy evaluator and anti-abuse protection filter for Exit nodes.
- **What We Are Achieving**:
  Default-deny for abusive ports (SMTP, SMB, NetBIOS, BitTorrent), port-scan rate limiting, and exit notice generation.
- **What We Are Building**:
  - `ExitPolicy`: Rule table parsing CIDR/Port rules with frozen default safe profile.
  - `ExitAbuseFilter`: Rate limiter tracking destination diversity and mitigating abusive connection floods.

### Step 3: Hidden Services v3 Addressing, Vanguards & Intro PoW (`src/hs_v3.rs`)
- **What We Are Trying to Do**:
  Implement self-authenticating base32 `.zero` v3 addresses, Vanguard L2/L3 topology manager, and Intro Point Proof-of-Work challenge verification.
- **What We Are Achieving**:
  Post-quantum + classical hybrid hidden service addressing, anti-guard-discovery protection, and DoS-resistant introduction circuits.
- **What We Are Building**:
  - `HsAddressV3`: Base32 self-authenticating parser/formatter with BLAKE2b-16 checksum.
  - `VanguardManager`: Manages L2 (4 nodes, 1-3d) and L3 (8 nodes, 1-7d) vanguard pools with deduplication.
  - `IntroPointPow`: Client PoW solver and Intro Point verification engine.

### Step 4: Verification, Deterministic JSON Test Vectors & Migration Inventory
- **What We Are Trying to Do**:
  Provide 100% test coverage for MTU clamping, exit policy evaluation, `.zero` v3 address encoding/decoding, and PoW puzzle verification.
- **What We Are Achieving**:
  Comprehensive test suite and migration documentation.
- **What We Are Building**:
  - `tests/phase8_mtu_exit_hs_vectors.json`: Deterministic JSON test vectors.
  - `tests/phase8_mtu_exit_hs_tests.rs`: Complete integration test suite.
  - `PHASE_8_MIGRATION_AND_DEAD_CODE.md`: Migration documentation.
