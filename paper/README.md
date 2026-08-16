# Zero Protocol v3.0: A Decentralized, Post-Quantum Multi-Hop Anonymity Network with Federated Directory Authorities, Adiantum Onion Encapsulation, 5-Point Path Diversity, Sequential Transport Adaptation, and Proof-of-Relay Economics

> **Muhammed Imran** · Zero Protocol Project · [github.com/muhammedimrans/Zero_VPN](https://github.com/muhammedimrans/Zero_VPN)

![Protocol Version](https://img.shields.io/badge/protocol-v3.0--frozen-blue?style=flat-square)
![Status](https://img.shields.io/badge/status-reference--implementation-orange?style=flat-square)
![Rust](https://img.shields.io/badge/built%20with-Rust%202021-orange?style=flat-square)
![PQ KEM](https://img.shields.io/badge/post--quantum-ML--KEM--768%20(FIPS%20203)-purple?style=flat-square)
![PQ Sig](https://img.shields.io/badge/post--quantum-ML--DSA--65%20(FIPS%20204)-purple?style=flat-square)
![Cipher](https://img.shields.io/badge/onion--cipher-Adiantum%20(XChaCha12%2BAES256)-green?style=flat-square)
![Tests](https://img.shields.io/badge/tests-2%2C294%20passing-brightgreen?style=flat-square)

> **Specification & Architectural Source of Truth.** This document serves as the comprehensive academic paper and technical specification for **Zero Protocol v3.0**. It incorporates all ratified Architectural Decision Records (ADRs 0001–0017), the frozen wire cell geometry, hybrid post-quantum key exchange specifications, federated Directory Authority consensus, multi-hop privacy profiles, and the Proof-of-Relay economic framework.

---

## Table of Contents

- [Abstract](#abstract)
- [1. Introduction and Threat Landscape](#1-introduction-and-threat-landscape)
  - [1.1 The Failure of Point-to-Point Encryption](#11-the-failure-of-point-to-point-encryption)
  - [1.2 Harvest-Now, Decrypt-Later (HNDL) Quantum Threats](#12-harvest-now-decrypt-later-hndl-quantum-threats)
  - [1.3 Comparative Analysis of Existing Anonymity Architectures](#13-comparative-analysis-of-existing-anonymity-architectures)
  - [1.4 The Zero Protocol v3.0 Paradigm Shift](#14-the-zero-protocol-v30-paradigm-shift)
- [2. System Architecture & Freeze Tiers](#2-system-architecture--freeze-tiers)
  - [2.1 Seven-Layer System Decomposition](#21-seven-layer-system-decomposition)
  - [2.2 Freeze Tiers & Protocol Governance](#22-freeze-tiers--protocol-governance)
  - [2.3 Architectural Decision Records (ADRs 0001–0017)](#23-architectural-decision-records-adrs-00010017)
- [3. Formal Threat Model](#3-formal-threat-model)
  - [3.1 Network Participants and Roles](#31-network-participants-and-roles)
  - [3.2 Adversarial Taxonomy](#32-adversarial-taxonomy)
  - [3.3 Security Goals (G1–G10)](#33-security-goals-g1g10)
  - [3.4 Explicit Non-Goals](#34-explicit-non-goals)
- [4. Cryptographic Primitives & Key Schedule](#4-cryptographic-primitives--key-schedule)
  - [4.1 Primitive Selection & Standards Compliance](#41-primitive-selection--standards-compliance)
  - [4.2 The 9-Key Session Schedule](#42-the-9-key-session-schedule)
  - [4.3 Domain-Separated Key Derivation (KDF) Hierarchy](#43-domain-separated-key-derivation-kdf-hierarchy)
  - [4.4 Cryptographic Transcript Chaining](#44-cryptographic-transcript-chaining)
- [5. Wire Cell Protocol & Adiantum Onion Encapsulation](#5-wire-cell-protocol--adiantum-onion-encapsulation)
  - [5.1 1320-Byte Wire Cell Geometry](#51-1320-byte-wire-cell-geometry)
  - [5.2 Adiantum Wide-Block SPRP Onion Layering](#52-adiantum-wide-block-sprp-onion-layering)
  - [5.3 Forward Onion Peeling (`onion_fwd.rs`)](#53-forward-onion-peeling-onion_fwdrs)
  - [5.4 Backward Onion Wrapping (`onion_bwd.rs`)](#54-backward-onion-wrapping-onion_bwdrs)
  - [5.5 Constant-Size Invariant & Anti-Tagging Defenses](#55-constant-size-invariant--anti-tagging-defenses)
- [6. Telescoping Hybrid Post-Quantum Handshake Engine](#6-telescoping-hybrid-post-quantum-handshake-engine)
  - [6.1 Four-Step Telescoping Circuit Construction](#61-four-step-telescoping-circuit-construction)
  - [6.2 Handshake Cryptographic Primitives: X25519 + ML-KEM-768](#62-handshake-cryptographic-primitives-x25519--ml-kem-768)
  - [6.3 Relay Authentication via ML-DSA-65 & Ed25519 Dual Signatures](#63-relay-authentication-via-ml-dsa-65--ed25519-dual-signatures)
  - [6.4 Anti-Replay Cookie Defense & Key Zeroization](#64-anti-replay-cookie-defense--key-zeroization)
- [7. Federated Directory Authorities (DirAuth) & Consensus Engine](#7-federated-directory-authorities-dirauth--consensus-engine)
  - [7.1 Byzantine Fault Tolerant Threshold Quorum](#71-byzantine-fault-tolerant-threshold-quorum)
  - [7.2 Four-Phase Consensus Voting & Compilation](#72-four-phase-consensus-voting--compilation)
  - [7.3 Deterministic JSON Canonicalization (RFC 8785 / JCS)](#73-deterministic-json-canonicalization-rfc-8785--jcs)
  - [7.4 Commit-Reveal Shared Randomness Protocol](#74-commit-reveal-shared-randomness-protocol)
  - [7.5 In-Network Consensus Distribution & Gossip Cross-Validation](#75-in-network-consensus-distribution--gossip-cross-validation)
- [8. Path Selection, 5-Point Diversity & 3-Tier Guard Management](#8-path-selection-5-point-diversity--3-tier-guard-management)
  - [8.1 5-Point Path Diversity Constraints](#81-5-point-path-diversity-constraints)
  - [8.2 3-Tier Persistent Guard Hierarchy](#82-3-tier-persistent-guard-hierarchy)
  - [8.3 Guard Quarantine State Machine & Rotation Timelines](#83-guard-quarantine-state-machine--rotation-timelines)
- [9. Multi-Tier Transport Adaptation Layer & Bridges](#9-multi-tier-transport-adaptation-layer--bridges)
  - [9.1 Hop-1-Only Encapsulation vs. Core Relay Transport](#91-hop-1-only-encapsulation-vs-core-relay-transport)
  - [9.2 Sequential 3-Tier Transport Probing](#92-sequential-3-tier-transport-probing)
  - [9.3 Pluggable Bridges & Unlisted Guards](#93-pluggable-bridges--unlisted-guards)
  - [9.4 Active Probe Resistance & Fallback State Persistence](#94-active-probe-resistance--fallback-state-persistence)
- [10. Privacy Profiles, Traffic Shaping & Poisson Mixing](#10-privacy-profiles-traffic-shaping--poisson-mixing)
  - [10.1 Multi-Hop Privacy Profiles (L1–L3)](#101-multi-hop-privacy-profiles-l1l3)
  - [10.2 Poisson Mixing Mathematics & Memoryless Delays](#102-poisson-mixing-mathematics--memoryless-delays)
  - [10.3 TokenBucket Rate Shaping & Constant-Rate Cover Injection](#103-tokenbucket-rate-shaping--constant-rate-cover-injection)
  - [10.4 Circuit Loop Dummy Flows](#104-circuit-loop-dummy-flows)
- [11. Anonymous Credentials & Double-Spend Defense](#11-anonymous-credentials--double-spend-defense)
  - [11.1 RFC 9474 Blind RSA-2048 Token Architecture](#111-rfc-9474-blind-rsa-2048-token-architecture)
  - [11.2 Epoch Blinding & Unlinkable Redemption](#112-epoch-blinding--unlinkable-redemption)
  - [11.3 Bloom Filter & LRU Double-Spend Cache](#113-bloom-filter--lru-double-spend-cache)
- [12. Network Geometry, Userspace Stack & Safe Exit Firewall](#12-network-geometry-userspace-stack--safe-exit-firewall)
  - [12.1 1220-Byte Inner MTU & 1180-Byte TCP MSS Clamping](#121-1220-byte-inner-mtu--1180-byte-tcp-mss-clamping)
  - [12.2 Userspace TCP/IP Stack & Cross-Platform Virtual Adapters](#122-userspace-tcpip-stack--cross-platform-virtual-adapters)
  - [12.3 Safe Exit Firewall & Abuse Prevention](#123-safe-exit-firewall--abuse-prevention)
- [13. Canonical v3 Hidden Services & Decentralized Naming](#13-canonical-v3-hidden-services--decentralized-naming)
  - [13.1 67-Character Base32 Onion Addressing](#131-67-character-base32-onion-addressing)
  - [13.2 3-Tier Vanguard Topology Protection](#132-3-tier-vanguard-topology-protection)
  - [13.3 Encrypted Descriptor v3 & Epoch Key Blinding](#133-encrypted-descriptor-v3--epoch-key-blinding)
  - [13.4 Ten-Step Introduction and Rendezvous Protocol](#134-ten-step-introduction-and-rendezvous-protocol)
  - [13.5 `.zero` Decentralized DNS Integration](#135-zero-decentralized-dns-integration)
- [14. Proof-of-Relay Economics & Contribution Accounting](#14-proof-of-relay-economics--contribution-accounting)
  - [14.1 50% Protocol Revenue Sharing Model](#141-50-protocol-revenue-sharing-model)
  - [14.2 Sublinear Bandwidth Compensation Curve ($x^{0.8}$)](#142-sublinear-bandwidth-compensation-curve-x08)
  - [14.3 Role Multipliers & Guard Capacity Pricing](#143-role-multipliers--guard-capacity-pricing)
  - [14.4 Bilateral Countersigned Receipts & Audit Probes](#144-bilateral-countersigned-receipts--audit-probes)
- [15. System Implementation, Runtime & Observability](#15-system-implementation-runtime--observability)
  - [15.1 Daemon Event Loop & SOCKS5/DoH Proxies](#151-daemon-event-loop--socks5doh-proxies)
  - [15.2 Node Forwarding Pipeline & Packet Scheduler](#152-node-forwarding-pipeline--packet-scheduler)
  - [15.3 Prometheus Telemetry & Zero-Knowledge Metadata Scrubbing](#153-prometheus-telemetry--zero-knowledge-metadata-scrubbing)
  - [15.4 Key Protection at Rest (Argon2id / DPAPI)](#154-key-protection-at-rest-argon2id--dpapi)
- [16. Security & Formal Threat Analysis](#16-security--formal-threat-analysis)
  - [16.1 Anonymity Set & Entropy Metrics](#161-anonymity-set--entropy-metrics)
  - [16.2 Quantum Resistance Evaluation](#162-quantum-resistance-evaluation)
  - [16.3 Sybil & Collusion Resilience](#163-sybil--collusion-resilience)
- [17. Empirical Validation & Test Harness](#17-empirical-validation--test-harness)
- [18. Limitations, Open Research & Future Horizon](#18-limitations-open-research--future-horizon)
- [19. Conclusion](#19-conclusion)
- [Appendix A — Wire Format & Cell Specification](#appendix-a--wire-format--cell-specification)
- [Appendix B — Complete ADR Catalog (ADRs 0001–0017)](#appendix-b--complete-adr-catalog-adrs-00010017)
- [References](#references)

---

## Abstract

Encrypted point-to-point tunnels fail to provide anonymity against network-scale adversaries capable of correlating packet timing, packet sizing, and flow volume across autonomous systems. Furthermore, classical Diffie–Hellman and elliptic-curve key exchanges are vulnerable to "Harvest-Now, Decrypt-Later" (HNDL) attacks by quantum adversaries running Shor's algorithm.

**Zero Protocol v3.0** is an open, decentralized, post-quantum anonymity network and full-tunnel virtual private network designed for zero-trust, community-operated infrastructure. Zero Protocol v3.0 establishes an integrated defensive architecture built upon eleven foundational innovations:

1. **Frozen 1320-Byte Wire Cell Geometry with Adiantum Wide-Block Onion Encapsulation**: A constant-size cell structure (40-byte header, 1280-byte fixed payload) processed via Adiantum (XChaCha12 + AES-256) wide-block SPRP, providing bitwise unlinkability and preventing multi-hop packet growth or tagging attacks without per-packet KEM payload overhead.
2. **Hybrid Post-Quantum Telescoping Handshake Engine**: A multi-hop circuit establishment protocol combining X25519 ECDH and ML-KEM-768 (FIPS 203) with dual ML-DSA-65 (FIPS 204) and Ed25519 relay authentication, expanding through a domain-separated 9-key session schedule over an authenticated cryptographic transcript.
3. **Federated Directory Authority (DirAuth) Consensus**: A Byzantine Fault Tolerant $k$-of-$n$ threshold consensus mechanism replacing single-operator manifests, utilizing RFC 8785 JSON Canonicalization (JCS), commit-reveal shared randomness, and authenticated in-network consensus distribution.
4. **5-Point Path Diversity Enforcement**: Strict circuit construction algorithms preventing path compromise across IPv4 /16 and IPv6 /64 subnets, Autonomous System Numbers (ASNs), geographic country codes, declared operator families, and layer-exclusive node assignments.
5. **3-Tier Persistent Guard Management**: A layered guard selection topology (Primary, Secondary, Sampled) with dynamic quarantine tracking, exponential backoff, and 30-to-60 day rotation cycles defending against guard-discovery and traffic-confirmation attacks.
6. **3-Tier Sequential Transport Adaptation & Pluggable Bridges**: A hop-1 obfuscation subsystem probing sequentially across Raw UDP 443, Pluggable Obfs4 Bridges, Active-Probe-Resistant TLS 1.3 TCP 443, and QUIC UDP 443 with probe outcome caching and fallback dynamics.
7. **Multi-Hop Privacy Profiles with Poisson Mixing & Traffic Shaping**: Three distinct multi-hop operational modes (L1 Direct 2-hop, L2 Balanced 3-hop, L3 Deep Mix 4-hop) enforcing memoryless exponential hold times $\mathrm{Exp}(\lambda)$, TokenBucket rate limiting, and constant-rate Poisson cover cell injection (`RELAY_COVER` and `RELAY_LOOP`).
8. **RFC 9474 Blind RSA-2048 Anonymous Credentials**: Cryptographically unlinkable admission and rate-limiting tokens verified against a rolling Bloom filter and LRU double-spend cache.
9. **Transport MTU Optimization & Userspace Network Stack**: A 1220-byte inner MTU paired with mandatory 1180-byte TCP MSS clamping and a cross-platform userspace TCP/IP stack (`tun_stack.rs`), preventing IP fragmentation while enforcing a safe exit firewall that blocks SSRF, AWS/GCP IMDS endpoints, and RFC 1918 subnets.
10. **Canonical v3 Hidden Services & Decentralized Naming**: 67-character Base32 onion addresses authenticated via ML-DSA-65, protected by a 3-tier Vanguard topology, encrypted v3 descriptors, and a 10-step introduction/rendezvous circuit protocol integrated with `.zero` decentralized DNS.
11. **Proof-of-Relay Economic Framework**: A 50% protocol net revenue-sharing model utilizing a sublinear bandwidth allocation curve $R(w) = B \cdot (w)^{0.8}$, role multipliers, bilateral countersigned receipts (`BilateralReceipt`), and authority bandwidth audit probes.

The complete Zero Protocol v3.0 reference implementation is written in memory-safe Rust (2021 edition), verified across **2,294 automated tests**, and validated against comprehensive test vector suites.

---

## 1. Introduction and Threat Landscape

### 1.1 The Failure of Point-to-Point Encryption

Virtual Private Networks (VPNs) based on protocols such as WireGuard, IPsec, and OpenVPN provide point-to-point payload confidentiality and endpoint authentication. However, they provide **zero structural anonymity**. Because packet sizes and packet inter-arrival times are preserved across the tunnel, a **Global Passive Adversary (GPA)** or an adversary observing the autonomous systems (ASes) at both the ingress and egress of the VPN server can correlate traffic flows with near-perfect statistical confidence using simple cross-correlation or mutual information metrics [[Murdoch05](#ref-murdoch05), [Danezis03](#ref-danezis03)].

Furthermore, commercial single-hop VPNs concentrate absolute trust in a centralized operator who observes the user's source IP address and target destination simultaneously.

```
+-----------------------------------------------------------------------------------------+
|                                  CLASSICAL VPN (1-HOP)                                  |
|   Client (IP_C) ──[ Encrypted Tunnel ]──► VPN Server (Learns IP_C + Dest) ──► Target   |
|   * Zero Anonymity: Server is a single point of failure and surveillance.               |
+-----------------------------------------------------------------------------------------+
|                              ZERO PROTOCOL v3.0 (MULTI-HOP)                             |
|   Client ──► [Hop 1: Guard] ──► [Hop 2: Relay] ──► [Hop 3: Mix] ──► [Hop 4: Exit] ──► Dest |
|   Learns:    Client IP only     Neither IP          Neither IP      Target only         |
|              (No Target)        (Pure Forward)      (Poisson Delay) (No Client IP)      |
+-----------------------------------------------------------------------------------------+
```

### 1.2 Harvest-Now, Decrypt-Later (HNDL) Quantum Threats

Adversarial state actors currently intercept and store encrypted internet traffic en masse. The advent of a Cryptographically Relevant Quantum Computer (CRQC) executing Shor's algorithm will solve the discrete logarithm problem over elliptic curves (ECDH/X25519) and factor large integers (RSA) in polynomial time [[Bernstein17](#ref-bernstein17)]. Classical onion routing circuits recorded today will be completely decrypted in the future, exposing past communications, circuit paths, and identity keys.

Zero Protocol v3.0 addresses this vulnerability by deploying **hybrid post-quantum cryptography** on every circuit hop from day one: key exchanges execute simultaneous X25519 ECDH and ML-KEM-768 key encapsulation, ensuring confidentiality remains unbreakable unless *both* mathematical hardness assumptions fall simultaneously.

### 1.3 Comparative Analysis of Existing Anonymity Architectures

| Dimension | Tor [[Dingledine04](#ref-tor2004)] | Loopix / Nym [[Piotrowska17](#ref-loopix2017), [Diaz21](#ref-nym2020)] | WireGuard [[Donenfeld17](#ref-wireguard2017)] | Zero Protocol v3.0 |
| :--- | :--- | :--- | :--- | :--- |
| **Routing Topology** | 3-Hop Telescoping Onion | Stratified Mixnet (3–5 Mix Layers) | 1-Hop Point-to-Point | **2-Hop (L1), 3-Hop (L2), 4-Hop (L3)** |
| **Post-Quantum Key Exchange** | Classical (NTRU hybrid experimental) | Classical / Sphinx | None (Classical X25519) | **Hybrid X25519 + ML-KEM-768 (FIPS 203)** |
| **Post-Quantum Signatures** | Ed25519 | Ed25519 / Sphinx | None | **ML-DSA-65 (FIPS 204) + Ed25519 Dual** |
| **Onion Encapsulation** | Telescoping AES-128-CTR + SHA-1 | Sphinx Packet (LIONESS) | None (ChaCha20-Poly1305) | **Adiantum (XChaCha12+AES256) Wide-Block** |
| **Fixed Cell Wire Geometry** | 514 Bytes | Variable / Sphinx | Variable IP MTU | **1320 Bytes (40B Header + 1280B Payload)** |
| **Traffic Mixing & Delays** | None (FIFO forwarding) | Poisson Mix Delay | None | **Poisson $\mathrm{Exp}(\lambda)$ Delays at Mix Hops (L3)** |
| **Cover Traffic** | None (Padding negotiation) | Poisson Cover + Loops | None | **Poisson Cover Cells + L3 Dummy Loops** |
| **Directory Substrate** | 9-10 Semi-centralized DirAuths | Cosmos Blockchain Validators | Centralized Configuration | **Federated DirAuths ($k$-of-$n$ BFT Consensus)** |
| **Path Diversity Rules** | /16 Subnet + Declared Family | Layer-stratified assignment | None | **5-Point: /16, /64, ASN, Country, Family** |
| **Transport Obfuscation** | Pluggable Transports (obfs4/meek) | Raw TCP / WebSocket | Raw UDP | **Sequential Probing (UDP $\to$ Bridge $\to$ TLS13 $\to$ QUIC)** |
| **Operator Incentives** | Volunteer / Donation | Tokenomic Staking (NYM token) | None | **Proof-of-Relay (50% Net Revenue, $x^{0.8}$ Curve)** |

### 1.4 The Zero Protocol v3.0 Paradigm Shift

Zero Protocol v3.0 represents a complete transition from the early v2 single-operator architecture to a **fully decentralized, permissionless, community-owned privacy network**. In v3.0:
- Single-operator signed manifests are replaced by **federated Directory Authority ($k$-of-$n$) BFT consensus**.
- Fixed 1024-byte cells are replaced by the **frozen 1320-byte WireCell standard** (1280B Adiantum payload).
- Per-packet KEM bloat (which bloated Sphinx v2 headers to 4673B) is eliminated from the data plane in favor of **hybrid post-quantum circuit setup** and constant-size Adiantum onion wrapping.
- All single-hop proxy modes are eliminated: **all traffic profiles are strictly multi-hop (2, 3, or 4 hops)**.
- Node operators are economically incentivized through **bilateral countersigned Proof-of-Relay receipts** and non-linear bandwidth rewards without requiring a volatile cryptocurrency token or blockchain.

---

## 2. System Architecture & Freeze Tiers

### 2.1 Seven-Layer System Decomposition

Zero Protocol v3.0 is structured into seven distinct, strictly isolated operational layers. Each layer communicates exclusively with its immediate neighbors through typed, domain-separated interfaces:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ 1. APPLICATION LAYER                                                                   │
│    • SOCKS5 Proxy (127.0.0.1:1080) · Pinned DoH Proxy (127.0.0.1:5354)                 │
│    • .zero Decentralized DNS Resolution · Virtual TUN Network Interface (10.7.0.2)     │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 2. CLIENT DAEMON & NETWORK STACK                                                       │
│    • Cross-Platform TUN/Wintun Driver · Userspace TCP/IP Stack (tun_stack.rs)          │
│    • 1220B Inner MTU Enforcement · 1180B TCP MSS Clamping · Multi-Circuit Pool         │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 3. PRIVACY PROFILES & TRAFFIC SHAPING                                                  │
│    • L1 Direct (2-hop) · L2 Balanced (3-hop) · L3 Deep Mix (4-hop)                     │
│    • Poisson Delay Engine Exp(λ) · TokenBucket Rate Shaper · Cover/Loop Injector       │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 4. CIRCUIT & HANDSHAKE LAYER                                                           │
│    • Hybrid ML-KEM-768 + X25519 Telescoping Handshake · ML-DSA-65 Relay Authentication │
│    • 9-Key Session Schedule · Forward-Secrecy Ratchet · Replay Cookie Cache            │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 5. WIRE CELL & ONION ENCAPSULATION LAYER                                               │
│    • 1320B Fixed WireCell (40B Header ‖ 1280B Payload)                                 │
│    • Adiantum (XChaCha12 + AES-256) Wide-Block SPRP (onion_fwd.rs / onion_bwd.rs)     │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 6. TRANSPORT ADAPTATION & BRIDGES (Hop-1-Only)                                         │
│    • Sequential Probing: RAW_UDP (443) ──► OBFS4 / Bridges ──► TLS 1.3 ──► QUIC (443)  │
│    • Active Probe Resistance · Fallback State Machine · Unlisted Bridge Descriptors    │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 7. DISCOVERY, CONSENSUS & PROOF-OF-RELAY ECONOMICS                                     │
│    • Federated DirAuth Quorum (k-of-n) · RFC 8785 JSON Canonicalization · Shared Rand  │
│    • 5-Point Path Diversity · 3-Tier Persistent Guards · 50% Net Revenue Split (x^0.8) │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Freeze Tiers & Protocol Governance

To ensure long-term stability and cross-implementation compatibility through 2031, protocol specifications are partitioned into three immutable governance tiers:

```
┌─────────────────────────────────────────────────────────────────────────────────────────┐
│ TIER 1: FROZEN (Requires Protocol v4.0 Major Version Bump to Alter)                     │
│ • WireCell 1320B geometry (40B Header, 1280B Payload).                                 │
│ • Adiantum wide-block cipher structure & SPRP transform.                                │
│ • 9-Key session derivation schedule & KDF label hierarchy.                              │
│ • Hybrid ML-KEM-768 + X25519 handshake frame structures & transcript hash algorithm.   │
│ • DirAuth consensus document schema, RFC 8785 canonicalization, and voting rules.       │
│ • ML-DSA-65 and Ed25519 descriptor container definitions.                              │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ TIER 2: VERSIONED (Negotiated within v3.x via Capability Flags & Consensus Parameters)  │
│ • Cryptographic cipher suite IDs & post-quantum algorithm agility bits.                 │
│ • Poisson mixing parameter λ, hold time bounds, and cover traffic emission rates.       │
│ • Path length allocations (2, 3, 4 hops) and 5-point diversity exclusion thresholds.    │
│ • TokenBucket burst capacities and rate limits.                                         │
│ • Replay window sizes (65,536 entries) and bloom filter false-positive targets.         │
│ • Economic role reward multipliers and consensus consensus voting period (60 min).      │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ TIER 3: DEFERRED (Additive Modules with No Backward Compatibility Guarantees)          │
│ • Zero-knowledge batch payment settlement mechanisms.                                  │
│ • Hardware Security Module (HSM) remote attestation containers.                         │
│ • Specialized transports beyond UDP, Obfs4, TLS 1.3, and QUIC.                         │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.3 Architectural Decision Records (ADRs 0001–0017)

Zero Protocol v3.0 formalizes seventeen binding Architectural Decision Records (`/document/decisions/`):

- **ADR 0001 — Network ID Domain Separation**: Explicit network identifier prefixes (`zero-mainnet-v3`, `zero-testnet-v3`) injected into all cryptographic KDF contexts.
- **ADR 0002 — Adiantum Crate Provenance**: Standardization on verified RustCrypto Adiantum (XChaCha12 + AES-256) implementations.
- **ADR 0003 — Serde JSON Canonicalizer (JCS)**: RFC 8785 deterministic sorting and floating-point canonicalization for all consensus and voting documents.
- **ADR 0004 — Descriptor Signature Key ID**: Dual ML-DSA-65 and Ed25519 signatures covering relay descriptors with explicit 8-byte key identifier headers.
- **ADR 0005 — Consensus Aggregation Determinism**: Strict deterministic median and threshold calculation rules eliminating floating-point ambiguity across DirAuth implementations.
- **ADR 0006 — Transparency Equivocation Split**: Cryptographic proof-of-equivocation emission when conflicting consensuses are published for the same epoch.
- **ADR 0007 — Shared Randomness Commit-Reveal**: Two-phase (commit, reveal) shared randomness generation protocol driving unbiasable daily guard selection.
- **ADR 0008 — In-Network Consensus Fetch**: In-band `FETCH_CONSENSUS` wire cells enabling clients and relays to fetch signed consensus directly over onion circuits without cleartext HTTP.
- **ADR 0009 — Bandwidth Measurement Record**: Active DirAuth observation records measuring relay throughput, latency, and packet loss.
- **ADR 0010 — Network Attribution**: Public verifiable binding between relay descriptors, network ASNs, and physical infrastructure.
- **ADR 0011 — Probation and First-Seen Tracking**: Mandatory 72-hour quarantine and probation period for newly registered relays before achieving Guard or Exit status.
- **ADR 0012 — Transport Adaptation Layer & Bridges**: Hop-1-only sequential transport probing (`RAW_UDP` $\to$ `OBFS4` $\to$ `TLS13` $\to$ `QUIC`) and pluggable bridge descriptors.
- **ADR 0013 — Path Selection & 5-Point Diversity**: Strict 5-point diversity rules and 3-tier persistent guard topology.
- **ADR 0014 — Privacy Profiles & Traffic Shaping**: Definition of L1 (2-hop), L2 (3-hop), and L3 (4-hop) profiles, Poisson delays, and TokenBucket shaping.
- **ADR 0015 — Anonymous Credentials & Blind Signatures**: RFC 9474 Blind RSA-2048 anonymous credentials and Bloom filter double-spend cache.
- **ADR 0016 — MTU Geometry, Exit Hardening & Hidden Services**: 1220B Inner MTU, 1180B TCP MSS clamping, safe exit firewall rules, and 67-character Base32 hidden services.
- **ADR 0017 — Proof-of-Relay Economics & Accounting**: 50% net revenue distribution, sublinear $x^{0.8}$ bandwidth curve, and bilateral countersigned receipts.

---

## 3. Formal Threat Model

### 3.1 Network Participants and Roles

Zero Protocol v3.0 models the network as a set of distributed actors executing discrete roles:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ PARTICIPANT ROLES & INFORMATION VISIBILITY MATRIX                                      │
├───────────────────┬──────────────────────┬──────────────────────┬──────────────────────┤
│ Participant Role  │ Learns Ingress IP    │ Learns Egress Target │ Observes Plaintext   │
├───────────────────┼──────────────────────┼──────────────────────┼──────────────────────┤
│ Client            │ Self (Local Host)    │ Destination Server   │ Full Ingress/Egress  │
│ Guard / Bridge    │ Client Public IP     │ Relay Node IP        │ Zero (Adiantum CT)   │
│ Intermediate Relay│ Preceding Relay IP   │ Succeeding Relay IP  │ Zero (Adiantum CT)   │
│ Mix Node (L3)     │ Preceding Relay IP   │ Succeeding Relay IP  │ Zero (Adiantum CT)   │
│ Exit Node         │ Preceding Relay IP   │ Destination Server   │ Outer Transport L4   │
│ Directory Auth    │ Publishing Relay IP  │ Network Consensus    │ Zero Traffic Data    │
│ Hidden Service    │ Rendezvous Point IP  │ Self (Local Port)    │ Full End-to-End E2E  │
└───────────────────┴──────────────────────┴──────────────────────┴──────────────────────┘
```

### 3.2 Adversarial Taxonomy

We formally define eight adversarial capabilities evaluated against Zero Protocol v3.0:

1. **Passive Link Observer ($\mathcal{A}_{PO}$)**: Intercepts, records, and analyzes all physical frame traffic on any single network link between two nodes.
2. **Traffic Correlator ($\mathcal{A}_{TC}$)**: Observes traffic entering the ingress guard node and exiting the egress exit node simultaneously, performing statistical timing, volume, and cross-correlation attacks.
3. **Compromised Circuit Nodes ($\mathcal{A}_{CN}$)**: Controls up to $c < k$ nodes in a $k$-hop circuit, attempting to deanonymize the client or destination through collaborative tagging, active perturbation, or metadata sharing.
4. **Quantum Adversary ($\mathcal{A}_{Q}$)**: Possesses a Cryptographically Relevant Quantum Computer (CRQC) executing Shor's and Grover's algorithms against all recorded historical and real-time traffic.
5. **Active Man-in-the-Middle ($\mathcal{A}_{MITM}$)**: Intercepts, drops, modifies, re-orders, injects, or replays arbitrary packets on any network link.
6. **Global Passive Adversary ($\mathcal{A}_{GPA}$)**: Simultaneously observes, timestamps, and records every packet transmitted across the entire global internet infrastructure.
7. **Sybil & Collusion Adversary ($\mathcal{A}_{Syb}$)**: Deploys thousands of low-cost virtual relays across diverse cloud providers to compromise path selection probability.
8. **Malicious Authority Quorum ($\mathcal{A}_{Dir}$)**: Controls a minority subset of Directory Authorities ($m < k_{auth}$), attempting to censor nodes, publish split-view consensus documents, or inject biased randomness.

### 3.3 Security Goals (G1–G10)

- **G1: Perfect Forward Secrecy & Quantum Resistance**: Traffic captured by $\mathcal{A}_{Q}$ cannot be decrypted even if all long-term private keys are compromised in the future.
- **G2: Hop-by-Hop Bitwise Unlinkability**: An adversary $\mathcal{A}_{PO}$ observing ingress and egress cells of any honest node cannot link them cryptographically under the Pseudo-Random Permutation (SPRP) security of Adiantum.
- **G3: End-to-End Traffic Analysis Resistance**: $\mathcal{A}_{TC}$ observing ingress and egress links is prevented from correlating packet streams due to memoryless Poisson mixing delays ($\mathrm{Exp}(\lambda)$) and constant-rate cover traffic injection.
- **G4: Multi-Hop Non-Collusion Anonymity**: An adversary $\mathcal{A}_{CN}$ controlling $k-2$ intermediate hops cannot link client identity to destination as long as at least one honest mix/relay node remains on the path.
- **G5: Cryptographic Integrity & Anti-Tagging**: Any bit modification by $\mathcal{A}_{MITM}$ corrupts the entire 1280-byte Adiantum wide-block payload, causing immediate, silent MAC or decryption failure and preventing tagging attacks.
- **G6: Replay Immunity**: Any replayed cell is detected and discarded with $O(1)$ complexity via sliding-window Bloom filters and monotonic handshake cookies.
- **G7: Byzantine Consensus Integrity**: The network consensus cannot be subverted unless an adversary controls at least $\lceil n/2 \rceil + 1$ Directory Authorities across independent legal jurisdictions.
- **G8: Equivocation Traceability**: Any split-view consensus issued by malicious authorities generates a non-repudiable cryptographic proof of equivocation.
- **G9: Sybil Resistance via Path Diversity & Economic Staking**: 5-Point path diversity constraints ensure an attacker cannot control an entire circuit without controlling distinct /16 subnets, distinct ASNs, distinct countries, and distinct verified legal entities.
- **G10: Economic Fairness & Anti-Sybil Accounting**: Relay operators cannot claim unearned bandwidth rewards due to bilateral countersigned cryptographic receipts and DirAuth active verification probes.

### 3.4 Explicit Non-Goals

- **N1: Infinite Global Passive Adversary Resistance against Zero-Traffic Clients**: A single isolated user transmitting in an empty network can be identified by a full $\mathcal{A}_{GPA}$ by simple elimination. Anonymity set size is bounded by total active network traffic.
- **N2: Endpoint Malware Defense**: Compromise of the user's local operating system or physical hardware is outside the network threat model.
- **N3: Zero-Latency High-Throughput Mixing**: Real-time interactive voice/video traffic requiring $<10$ ms latency cannot simultaneously achieve maximum Poisson mixing delays.

---

## 4. Cryptographic Primitives & Key Schedule

### 4.1 Primitive Selection & Standards Compliance

Zero Protocol v3.0 exclusively utilizes audited, memory-safe cryptographic implementations conforming to standard FIPS and RFC specifications:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ CRYPTOGRAPHIC PRIMITIVE SUITE                                                          │
├──────────────────────────┬───────────────────────┬─────────────────────────────────────┤
│ Primitive Function       │ Algorithm             │ Standard / Implementation Source    │
├──────────────────────────┼───────────────────────┼─────────────────────────────────────┤
│ Post-Quantum KEM         │ ML-KEM-768            │ FIPS 203 (NIST PQ-Standard)         │
│ Classical ECDH           │ X25519                │ RFC 7748 (Curve25519)               │
│ Post-Quantum Signatures  │ ML-DSA-65             │ FIPS 204 (NIST PQ-Standard)         │
│ Classical Signatures     │ Ed25519               │ RFC 8032 (Edwards-Curve25519)       │
│ Wide-Block Onion Cipher  │ Adiantum              │ XChaCha12 + AES-256-ECB + NH (SPRP) │
│ Streaming AEAD           │ XChaCha20-Poly1305    │ RFC 8439 / Extended Nonce           │
│ Cryptographic Hashing    │ BLAKE2b-256 / 512     │ RFC 7693                            │
│ Anonymous Credentials    │ Blind RSA-2048        │ RFC 9474 (Privacy Pass)             │
│ Password-Based KDF       │ Argon2id              │ RFC 9106 (m=64MB, t=3, p=1)         │
│ Constant-Time Operations │ subtle crate v2.4     │ Constant-time comparisons           │
└──────────────────────────┴───────────────────────┴─────────────────────────────────────┘
```

### 4.2 The 9-Key Session Schedule

Upon completing the hybrid post-quantum handshake with a relay hop, the client and relay derive a master secret $MS$ and expand it via BLAKE2b-512 into a **deterministic 9-key session schedule (`V3SessionKeys`)**:

```
                              Master Secret (MS) = BLAKE2b-512(SS_classical ‖ SS_pq ‖ TranscriptHash)
                                                                 │
                                ┌────────────────────────────────┴────────────────────────────────┐
                                ▼                                                                 ▼
                     Forward Keys (Client ──► Relay)                                   Backward Keys (Relay ──► Client)
    ┌────────────────────────────────────────────────────────┐       ┌────────────────────────────────────────────────────────┐
    │ 1. k_fwd       (32B) : Adiantum Forward Peel Key       │       │ 2. k_bwd       (32B) : Adiantum Backward Wrap Key      │
    │ 3. k_e2e_enc   (32B) : End-to-End Payload Encryption   │       │ 5. k_e2e_reply (32B) : End-to-End Reply MAC Key        │
    │ 4. k_e2e_mac   (32B) : End-to-End Hop Authentication   │       │ 7. k_auth      (32B) : Hop Identity Verification       │
    │ 6. k_ratchet   (32B) : Symmetric Ratchet Seed          │       │ 8. k_ack       (32B) : Transport Acknowledgement Key   │
    │ 9. k_diag      (32B) : Diagnostic Probe Auth Key       │       │                                                        │
    └────────────────────────────────────────────────────────┘       └────────────────────────────────────────────────────────┘
```

### 4.3 Domain-Separated Key Derivation (KDF) Hierarchy

Every derived key is generated through strictly prefix-free, domain-separated BLAKE2b invocations incorporating the network identifier:

$$\text{Key}_i = \text{BLAKE2b-256}\left(MS \parallel \text{"zero-v3.0-" } \parallel \text{Label}_i \parallel \text{NetworkID} \parallel \text{HopIndex}\right)$$

```rust
// Canonical Domain-Separated Labels (spec/handshake.md)
pub const LABEL_FWD:        &[u8] = b"zero-v3.0-key-fwd-peel";
pub const LABEL_BWD:        &[u8] = b"zero-v3.0-key-bwd-wrap";
pub const LABEL_E2E_ENC:    &[u8] = b"zero-v3.0-key-e2e-payload-enc";
pub const LABEL_E2E_MAC:    &[u8] = b"zero-v3.0-key-e2e-payload-mac";
pub const LABEL_E2E_REPLY:  &[u8] = b"zero-v3.0-key-e2e-reply-mac";
pub const LABEL_RATCHET:    &[u8] = b"zero-v3.0-key-ratchet-seed";
pub const LABEL_AUTH:       &[u8] = b"zero-v3.0-key-hop-auth";
pub const LABEL_ACK:        &[u8] = b"zero-v3.0-key-ack-mac";
pub const LABEL_DIAG:       &[u8] = b"zero-v3.0-key-diag-auth";
```

### 4.4 Cryptographic Transcript Chaining

The cryptographic handshake maintains an immutable transcript state updated after every message exchange:

$$TH_0 = \text{BLAKE2b-256}\left(\text{"zero-v3.0-handshake-init"} \parallel \text{NetworkID} \parallel \text{RelayFingerprint}\right)$$
$$TH_{i+1} = \text{BLAKE2b-256}\left(TH_i \parallel \text{MessageDirection} \parallel \text{MessageType} \parallel \text{MessagePayload}\right)$$

The final confirmation MAC is computed as:

$$\text{ConfirmationMAC} = \text{BLAKE2b-256}\left(MS \parallel \text{"zero-v3.0-server-confirm"} \parallel TH_{\text{final}}\right)$$

---

## 5. Wire Cell Protocol & Adiantum Onion Encapsulation

### 5.1 1320-Byte Wire Cell Geometry

All network communication in Zero Protocol v3.0 is quantized into immutable **1320-byte WireCells**. This geometry fits within standard 1500-byte Ethernet MTUs without fragmentation:

$$\text{Total Frame} = 20\text{B (IPv4)} + 8\text{B (UDP)} + 1320\text{B (WireCell)} = 1348\text{ Bytes } (\le 1500\text{B})$$

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Circuit ID (32 bits)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Stream ID (16 bits)          | Packet Type (8)| Flags (8)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Sequence Number (32 bits)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Epoch Timestamp (32 bits)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+               Hop Routing Frame / Nonce (24 bytes)            +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|               Fixed Cell Payload (1280 bytes)                 |
|               (Encrypted via Adiantum Wide-Block SPRP)        |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 5.2 Adiantum Wide-Block SPRP Onion Layering

Classical onion routing protocols suffer from cell growth when appending per-hop AEAD tags or require complex stream-cipher synchronization. Zero Protocol v3.0 resolves this by adopting **Adiantum** (XChaCha12 + AES-256-ECB + NH hashing) as a wide-block **Super-Pseudorandom Permutation (SPRP)** over the entire 1280-byte payload.

Under Adiantum:
- The entire 1280-byte payload is encrypted as a single monolithic block.
- Any single-bit modification anywhere in the 1280-byte payload completely randomizes all 1280 bytes upon decryption.
- Payload length remains **exactly 1280 bytes at every hop** with zero byte growth and zero tag accumulation.

### 5.3 Forward Onion Peeling (`onion_fwd.rs`)

When transmitting outbound user traffic from Client $\to$ Guard $\to$ Relay $\to$ Mix $\to$ Exit:
1. The client wraps the 1280-byte payload in reverse order: $\text{Payload}_0 = \text{AdiantumEnc}_{k_4}(\text{AdiantumEnc}_{k_3}(\text{AdiantumEnc}_{k_2}(\text{AdiantumEnc}_{k_1}(\text{Plaintext}))))$.
2. At each hop $i$, the relay peels exactly one layer: $\text{Payload}_i = \text{AdiantumDec}_{k_{fwd, i}}(\text{Payload}_{i-1})$.
3. The peeled payload is forwarded to hop $i+1$. At the Exit hop, the final peel yields the original plaintext IP packet.

### 5.4 Backward Onion Wrapping (`onion_bwd.rs`)

When returning inbound response traffic from Exit $\to$ Mix $\to$ Relay $\to$ Guard $\to$ Client:
1. The Exit node encrypts the returning IP packet: $\text{Payload}_1 = \text{AdiantumEnc}_{k_{bwd, exit}}(\text{InboundPacket})$.
2. Each intermediate relay wraps an additional layer: $\text{Payload}_{i+1} = \text{AdiantumEnc}_{k_{bwd, i}}(\text{Payload}_i)$.
3. The client receives the multi-wrapped cell and unrolls all layers in forward sequence: $\text{Plaintext} = \text{AdiantumDec}_{k_1}(\text{AdiantumDec}_{k_2}(\text{AdiantumDec}_{k_3}(\text{AdiantumDec}_{k_4}(\text{Payload}_4))))$.

### 5.5 Constant-Size Invariant & Anti-Tagging Defenses

Because Adiantum is an SPRP, an active attacker modifying $m$ bits of a cell at Hop 1 causes the cell to decrypt into uniform pseudo-random noise at Hop 2. The routing header inside the noise will fail validation, causing Hop 2 to drop the packet silently. This eliminates the classic **tagging attack** without requiring per-hop AEAD authentication tags.

---

## 6. Telescoping Hybrid Post-Quantum Handshake Engine

### 6.1 Four-Step Telescoping Circuit Construction

Circuits are constructed incrementally ("telescoping") so that no intermediate relay learns the identities of other relays beyond its immediate neighbors:

```
Client                      Guard (Hop 1)                 Relay (Hop 2)                 Exit (Hop 3)
  │                               │                             │                            │
  ├─── CREATE_CIRCUIT (0x01) ────►│                             │                            │
  │    [X25519 PK ‖ ML-KEM EK]    │                             │                            │
  │◄── CREATED_CIRCUIT (0x02) ────┤                             │                            │
  │    [X25519 PK ‖ ML-KEM CT ‖   │                             │                            │
  │     ML-DSA Sig ‖ ConfMAC]     │                             │                            │
  │                               │                             │                            │
  │ [Circuit established to Hop 1; derive V3SessionKeys_1]     │                            │
  │                               │                             │                            │
  ├─── EXTEND_CIRCUIT (0x03) ─────►│                             │                            │
  │    (Onion-encrypted for Hop 1)│─── CREATE_CIRCUIT (0x01) ──►│                            │
  │                               │◄── CREATED_CIRCUIT (0x02) ──┤                            │
  │◄── EXTENDED_CIRCUIT (0x04) ───┤                             │                            │
  │                               │                             │                            │
  │ [Circuit extended to Hop 2; derive V3SessionKeys_2]         │                            │
  │                               │                             │                            │
  ├─── EXTEND_CIRCUIT (0x03) ─────►│────────────────────────────►│─── CREATE_CIRCUIT (0x01) ─►│
  │    (Onion-encrypted 1 & 2)    │                             │◄── CREATED_CIRCUIT (0x02) ──┤
  │◄── EXTENDED_CIRCUIT (0x04) ───┴─────────────────────────────┴────────────────────────────┤
  │                                                                                          │
  │ [Full 3-Hop Circuit Ready for Data Cells]                                                │
```

### 6.2 Handshake Cryptographic Primitives: X25519 + ML-KEM-768

- **Client Ephemeral Public Key**: $PK_{\text{client}} = (PK_{X25519}, EK_{\text{ML-KEM-768}})$
- **Relay Ephemeral Response**: $PK_{\text{relay}} = (PK_{X25519}, CT_{\text{ML-KEM-768}})$
- **Shared Secret Derivation**:
  $$SS_{\text{classical}} = \text{X25519}(SK_{\text{client}}, PK_{\text{relay}, X25519})$$
  $$SS_{\text{pq}} = \text{ML-KEM-768.Decap}(SK_{\text{client}}, CT_{\text{ML-KEM-768}})$$
  $$MS = \text{BLAKE2b-512}(SS_{\text{classical}} \parallel SS_{\text{pq}} \parallel TH)$$

### 6.3 Relay Authentication via ML-DSA-65 & Ed25519 Dual Signatures

Relays authenticate their handshake responses using **dual signatures**: an ML-DSA-65 lattice signature (FIPS 204) and an Ed25519 signature (RFC 8032). Both public keys are verified against the active DirAuth consensus document. If either signature fails, the client immediately aborts circuit establishment and blacklists the relay.

### 6.4 Anti-Replay Cookie Defense & Key Zeroization

Every handshake message carries a 16-byte cryptographically secure random cookie. Relays maintain an in-memory sliding-window cache of active cookies. If a duplicate cookie is observed within the 300-second handshake validity window, the message is discarded. All ephemeral secrets ($SK_{X25519}$, $SK_{\text{ML-KEM}}$, $MS$) are wrapped in zeroizing containers (`ZeroizeOnDrop`) to prevent memory remanence.

---

## 7. Federated Directory Authorities (DirAuth) & Consensus Engine

### 7.1 Byzantine Fault Tolerant Threshold Quorum

Zero Protocol v3.0 eliminates single-operator control by federating network discovery across an odd number of $n$ independent Directory Authorities (launch $n=5$, threshold $k=3$; target maturity $n=9$, threshold $k=5$).

$$\text{Quorum Threshold } k = \left\lfloor \frac{n}{2} \right\rfloor + 1$$

Consensus requires dual signatures (ML-DSA-65 + Ed25519) from at least $k$ distinct authorities located in different legal jurisdictions and hosting providers.

```
       +───────────+     +───────────+     +───────────+
       | DirAuth 1 |     | DirAuth 2 |     | DirAuth 3 |
       +─────┬─────+     +─────┬─────+     +─────┬─────+
             │                 │                 │
             └───────────┐     │     ┌───────────┘
                         ▼     ▼     ▼
             +───────────────────────────────────+
             | Phase 1: Collect Relay Descriptors|
             +─────────────────┬─────────────────+
                               ▼
             +───────────────────────────────────+
             | Phase 2: Compute Deterministic    |
             |          Bandwidth Medians & Trust|
             +─────────────────┬─────────────────+
                               ▼
             +───────────────────────────────────+
             | Phase 3: Sign Canonical JCS Doc   |
             |          (k-of-n Quorum Verified) |
             +─────────────────┬─────────────────+
                               ▼
             +───────────────────────────────────+
             | Phase 4: In-Network Distribution  |
             |          via Onion Cells (0x0C)   |
             +───────────────────────────────────+
```

### 7.2 Four-Phase Consensus Voting & Compilation

Consensus generation executes every 60 minutes in four deterministic stages:
1. **Descriptor Collection (Minutes 00–45)**: Relays upload self-certified descriptors signed with ML-DSA-65 + Ed25519.
2. **Authority Voting (Minutes 45–50)**: Each authority compiles a signed `VoteDocument` including its active latency/bandwidth observations and shared randomness commitment.
3. **Consensus Aggregation (Minutes 50–55)**: Authorities exchange votes and execute the deterministic aggregation algorithm:
   - Relay inclusion: Present in $\ge k$ votes.
   - Relay flags (`Guard`, `Exit`, `Mix`): Majority vote ($\ge \lceil k/2 \rceil$).
   - Measured Bandwidth: Deterministic median of all reported authority observations.
4. **Signature Exchange & Publishing (Minutes 55–60)**: Authorities attach ML-DSA-65 + Ed25519 signatures to the canonical consensus.

### 7.3 Deterministic JSON Canonicalization (RFC 8785 / JCS)

To guarantee that independent authorities compute identical cryptographic hashes over consensus documents, all serialization strictly enforces **RFC 8785 (JSON Canonicalization Scheme)**:
- Object keys are lexicographically sorted by UTF-16 code units.
- Whitespace between tokens is completely removed.
- Numeric values follow IEEE 754 formatting without leading zeros or exponential notation ambiguities.

### 7.4 Commit-Reveal Shared Randomness Protocol

To prevent an adversary from predicting or manipulating future guard rotation schedules, DirAuths execute a distributed commit-reveal protocol (ADR 0007):
- **Round $r$ (Commit)**: Authority $j$ generates secret $s_{j, r} \getsr \{0,1\}^{256}$ and publishes $C_{j, r} = \text{BLAKE2b-256}(s_{j, r} \parallel j \parallel r)$.
- **Round $r+1$ (Reveal)**: Authority $j$ reveals $s_{j, r}$. If $\text{BLAKE2b-256}(s_{j, r} \parallel j \parallel r) == C_{j, r}$, the secret is valid.
- **Shared Seed**:
  $$\text{Seed}_r = \text{BLAKE2b-256}\left(\bigoplus_{j \in \text{Valid}} s_{j, r} \parallel r\right)$$

### 7.5 In-Network Consensus Distribution & Gossip Cross-Validation

Clients and relays fetch consensus documents directly through active circuits using wire cells `FETCH_CONSENSUS` (`0x0C`) and `FETCH_CONSENSUS_RESP` (`0x0D`), preventing cleartext HTTP metadata leakage (ADR 0008). In addition, relays advertise the current `(period, consensus_hash)` in keepalive headers; clients cross-check hashes across circuits to detect and prove any split-view attacks.

---

## 8. Path Selection, 5-Point Diversity & 3-Tier Guard Management

### 8.1 5-Point Path Diversity Constraints

To prevent path compromise by an attacker operating multiple relays across a single hosting provider or Autonomous System, path selection algorithms enforce **five simultaneous diversity invariants**:

```
                       5-POINT PATH DIVERSITY ENFORCEMENT
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. Subnet Diversity   : No two nodes from the same IPv4 /16 or IPv6 /64.    │
│ 2. ASN Diversity      : No two nodes from the same Autonomous System (ASN). │
│ 3. Country Diversity  : No two nodes located within the same Country Code.  │
│ 4. Family Diversity   : No two nodes declaring the same Operator Family.    │
│ 5. Layer Exclusion    : Guard, Mix, and Exit nodes must be distinct entities│
└─────────────────────────────────────────────────────────────────────────────┘
```

### 8.2 3-Tier Persistent Guard Hierarchy

To mitigate long-term guard-discovery and traffic-confirmation attacks [[Overlier06](#ref-overlier06)], Zero Protocol v3.0 organizes guards into three persistent tiers:

1. **Primary Guards (Tier 1)**: 2–4 pinned nodes utilized for all active circuits. Rotated every **30–60 days** using the shared randomness seed.
2. **Secondary Guards (Tier 2)**: 4–8 standby nodes utilized only if all primary guards become unreachable for $>15$ seconds.
3. **Sampled Guards (Tier 3)**: 16–32 candidate nodes drawn from consensus, subject to network probation and uptime validation.

### 8.3 Guard Quarantine State Machine & Rotation Timelines

```
┌─────────────────┐       Passes 72h Uptime       ┌─────────────────┐
│  New Relay Ad   │ ────────────────────────────► │ Probation Node  │
└─────────────────┘                               └────────┬────────┘
                                                           │
                                                           │ Bandwidth > 10MB/s
                                                           │ Latency < 100ms
                                                           ▼
┌─────────────────┐       30-60 Day Rotation      ┌─────────────────┐
│ Primary Guard   │ ◄──────────────────────────── │ Verified Guard  │
└────────┬────────┘                               └─────────────────┘
         │
         │ Unreachable > 15s
         ▼
┌─────────────────┐       Exponential Backoff     ┌─────────────────┐
│ Quarantined     │ ────────────────────────────► │ Retry Schedule  │
└─────────────────┘       (Max 3 Attempts)        └─────────────────┘
```

---

## 9. Multi-Tier Transport Adaptation Layer & Bridges

### 9.1 Hop-1-Only Encapsulation vs. Core Relay Transport

To maximize throughput and prevent nested TCP congestion collapse, transport obfuscation framing is applied **strictly between Client $\to$ Hop 1 (Guard or Bridge)**. Core inter-relay traffic (Hop 1 $\to$ Hop 2 $\to$ Hop 3 $\to$ Hop 4) runs over high-performance `RAW_UDP` WireCells (ADR 0012).

### 9.2 Sequential 3-Tier Transport Probing

When connecting to a guard, the client daemon probes transports sequentially with exponential backoff and outcome caching (`~/.zero_protocol/transport_state.json`):

```
                                 Client Connection Attempt
                                            │
                                            ▼
                     ┌─────────────────────────────────────────────┐
                     │ Tier 1: RAW_UDP (Port 443)                  │
                     │ Low overhead, maximum throughput (Default)  │
                     └──────────────────────┬──────────────────────┘
                                            │ Timeout / Blocked
                                            ▼
                     ┌─────────────────────────────────────────────┐
                     │ Tier 2: Obfs4-Lite / Pluggable Bridges      │
                     │ Symmetric packet scrambling, no static magic│
                     └──────────────────────┬──────────────────────┘
                                            │ Timeout / Blocked
                                            ▼
                     ┌─────────────────────────────────────────────┐
                     │ Tier 3: Real TLS 1.3 (TCP Port 443)         │
                     │ Genuine TLS 1.3 handshake, probe-resistant  │
                     └──────────────────────┬──────────────────────┘
                                            │ Fallback
                                            ▼
                     ┌─────────────────────────────────────────────┐
                     │ Tier 4: QUIC Transport (UDP Port 443)       │
                     │ RFC 9000 QUIC framing with ALPN masking     │
                     └─────────────────────────────────────────────┘
```

### 9.3 Pluggable Bridges & Unlisted Guards

For users in heavily censored environments where public guard IP addresses are blocked by state-level firewalls, Zero Protocol supports **Pluggable Bridges**:
- Bridge descriptors are unlisted in the public consensus document.
- Bridges are distributed via private out-of-band channels (CAPTCHA web portals, encrypted messaging).
- Bridge descriptors are authenticated using offline DirAuth root signatures.

### 9.4 Active Probe Resistance & Fallback State Persistence

Guards operating TLS 1.3 transport listeners implement **active probe resistance**:
- Inbound connections that fail to present a valid cryptographic client proof are redirected to a benign HTTP/2 web server or closed with a realistic TCP reset.
- Client daemons persist successful transport modes per guard, avoiding probing delays on subsequent reconnections.

---

## 10. Privacy Profiles, Traffic Shaping & Poisson Mixing

### 10.1 Multi-Hop Privacy Profiles (L1–L3)

Zero Protocol v3.0 eliminates all single-hop proxy modes. Every privacy profile is multi-hop and onion-routed:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ ZERO PROTOCOL v3.0 PRIVACY PROFILES (Authoritative - privacy.rs)                       │
├─────────────────────┬───────────────┬──────┬──────────────┬──────────────┬─────────────┤
│ Profile             │ Routing Path  │ Hops │ Mix Delay    │ Cover Rate   │ Multipath   │
├─────────────────────┼───────────────┼──────┼──────────────┼──────────────┼─────────────┤
│ **L1: Direct**      │ Guard ──► Exit│ 2    │ 0 ms         │ Off          │ 1 Circuit   │
│ **L2: Balanced** ⭐ │ G ──► R ──► E │ 3    │ 0 ms         │ Off          │ 3 Circuits  │
│ **L3: Deep Mix**    │ G ──► R ──► M │ 4    │ Exp(λ=20ms)  │ 25 cells/s   │ 3 Circuits  │
│                     │       ──► Exit│      │ Cap: 50 ms   │ + Loop Dummy │             │
└─────────────────────┴───────────────┴──────┴──────────────┴──────────────┴─────────────┘
```

- **L1 Direct (2 hops)**: Low-latency profile for streaming and gaming. Traffic crosses Guard $\to$ Exit.
- **L2 Balanced (3 hops - Default)**: General-purpose secure web browsing. Traffic crosses Guard $\to$ Relay $\to$ Exit across 3 parallel multipath circuits.
- **L3 Deep Mix (4 hops)**: Maximum anonymity against state-level traffic correlators. Traffic crosses Guard $\to$ Relay $\to$ Mix $\to$ Exit with Poisson hold times and active cover traffic.

### 10.2 Poisson Mixing Mathematics & Memoryless Delays

At Mix nodes (Hop 3 in L3 circuits), inbound cells are held in a memory pool and released according to an independent exponential distribution:

$$f(t) = \lambda e^{-\lambda t}, \quad t \ge 0, \quad \mathbb{E}[t] = \lambda^{-1} = 20\text{ ms (capped at 50 ms)}$$

By the **memoryless property** of exponential distributions:

$$\Pr[T > s + t \mid T > s] = \Pr[T > t]$$

An adversary observing a cell residing in a mix node for time $s$ gains zero probabilistic advantage in predicting its remaining hold time $t$, destroying packet-timing correlation.

### 10.3 TokenBucket Rate Shaping & Constant-Rate Cover Injection

To eliminate flow-volume signatures, L3 clients and nodes execute **TokenBucket rate shaping** paired with **Poisson cover cell injection**:
- When application data is idle, the node emits dummy `RELAY_COVER` (`0x07`) cells at a mean rate of 25 cells/second (interval $\approx 40$ ms).
- Cover cells are indistinguishable from real data cells under Adiantum encryption and are silently dropped at the Exit hop.

### 10.4 Circuit Loop Dummy Flows

L3 clients inject full-circuit `RELAY_LOOP` (`0x06`) cells that traverse the entire circuit (Guard $\to$ Relay $\to$ Mix $\to$ Exit) and loop back to the client. This ensures continuous bidirectional link saturation even during application silence.

---

## 11. Anonymous Credentials & Double-Spend Defense

### 11.1 RFC 9474 Blind RSA-2048 Token Architecture

To enforce network rate-limiting and sybil admission control without compromising user identity, Zero Protocol v3.0 implements **RFC 9474 Blind RSA-2048 Anonymous Credentials** (ADR 0015):

```
       Client                                                Issuer Authority
         │                                                           │
         │  1. Generate random token nonce t                         │
         │  2. Compute blinded token: t_blind = Blind(t, r, PK_auth) │
         │                                                           │
         ├──────────────── Token Issue Request (t_blind) ───────────►│
         │                                                           │ 3. Sign blinded token:
         │                                                           │    s_blind = Sign(t_blind, SK_auth)
         │◄─────────────── Blinded Signature (s_blind) ──────────────┤
         │                                                           │
         │  4. Unblind signature: s = Unblind(s_blind, r, PK_auth)   │
         │     Token = (t, s)                                        │
         │                                                           │
         ▼                                                           ▼
       Client                                                    Relay Node
         │                                                           │
         ├──────────────── Present Token (t, s) ────────────────────►│
         │                                                           │ 5. Verify RSA signature s over t
         │                                                           │ 6. Check Double-Spend Cache
         │                                                           │    (Bloom Filter + LRU)
         │◄─────────────── Circuit Admission Granted ────────────────┤
```

### 11.2 Epoch Blinding & Unlinkable Redemption

Issuing authorities rotate RSA key pairs across rolling 24-hour epochs. When presenting a token to a guard or exit node, the client proves cryptographic validity without revealing:
- The time or IP address where the token was issued.
- The user account or transaction that acquired the token.

### 11.3 Bloom Filter & LRU Double-Spend Cache

Relays maintain an in-memory **counting Bloom filter** paired with an LRU disk cache to prevent token double-spending:
- False-positive target probability: $p < 10^{-7}$.
- Token nonces are checked in $O(1)$ constant time.
- Duplicate tokens presented within the same epoch are immediately rejected.

---

## 12. Network Geometry, Userspace Stack & Safe Exit Firewall

### 12.1 1220-Byte Inner MTU & 1180-Byte TCP MSS Clamping

To prevent IP fragmentation across the global internet, Zero Protocol calculates the exact inner payload budget:

$$\text{Ethernet MTU} (1500\text{B}) - \text{IPv4 Header} (20\text{B}) - \text{UDP Header} (8\text{B}) - \text{WireCell Overhead} (40\text{B}) - \text{Inner IP/TCP} (40\text{B}) \implies \text{Safe MTU} = 1220\text{B}$$

- **Inner TUN Interface MTU**: Configured to **1220 bytes** (`src/mtu.rs`).
- **TCP MSS Clamping**: Userspace TCP stack clamps the Maximum Segment Size to **1180 bytes** in all synthetic SYN-ACK packets, eliminating fragmentation at the transport layer.

### 12.2 Userspace TCP/IP Stack & Cross-Platform Virtual Adapters

Zero Protocol incorporates a dedicated userspace TCP/IP engine (`tun_stack.rs`) operating across:
- **Linux / macOS**: Native TUN interface driver (`tun2`).
- **Windows**: High-performance kernel driver (`wintun.dll`) with automated route snapshotting and DNS watchdog monitoring.

### 12.3 Safe Exit Firewall & Abuse Prevention

Exit nodes execute a strict, fail-closed firewall policy (`exit_policy.rs` / ADR 0016) blocking dangerous destinations:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ ZERO PROTOCOL v3.0 SAFE EXIT FIREWALL RULES                                 │
├─────────────────────────────────────────────────────────────────────────────┤
│ 1. Block SSRF & Cloud Metadata: 169.254.169.254 (AWS, GCP, Azure IMDS)     │
│ 2. Block RFC 1918 Private Subnets: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16│
│ 3. Block Localhost & Loopback: 127.0.0.0/8, ::1                             │
│ 4. Block IPv6 ULA & Link-Local: fc00::/7, fe80::/10                         │
│ 5. Block Abusive Ports: SMTP (25), BitTorrent (6881-6889, 51413)             │
│ 6. Enforce Ephemeral NAT Flow Tracking: 4,096 concurrent flows, 30s timeout  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 13. Canonical v3 Hidden Services & Decentralized Naming

### 13.1 67-Character Base32 Onion Addressing

Zero Protocol v3.0 hidden service addresses are derived directly from the service's post-quantum and classical identity keys:

$$\text{AddressBytes} = \text{BLAKE2b-256}\left(\text{"zero-hs-v3-addr"} \parallel PK_{\text{ML-DSA-65}} \parallel PK_{\text{Ed25519}}\right)[0..40]$$
$$\text{OnionAddress} = \text{Base32}(\text{AddressBytes}) + \text{".zero" (67 Characters)}$$

### 13.2 3-Tier Vanguard Topology Protection

Hidden services protect their physical IP address against malicious client discovery by anchoring introduction and rendezvous circuits through a **3-tier persistent Vanguard mesh** (`hs_v3.rs`):

```
Hidden Service ──► [Layer 1 Guard] ──► [Layer 2 Vanguard] ──► [Layer 3 Vanguard] ──► Rendezvous Point
                     (30-60 Days)          (1-3 Days)             (1-6 Hours)
```

### 13.3 Encrypted Descriptor v3 & Epoch Key Blinding

Hidden service descriptors are encrypted using XChaCha20-Poly1305 with keys blinded per 24-hour epoch:

$$\text{DescKey} = \text{BLAKE2b-256}\left(\text{"zero-hs-v3-desc-key"} \parallel PK_{\text{service}} \parallel \text{EpochID}\right)$$

Only clients possessing the `.zero` service address can derive $\text{DescKey}$ to decrypt the introduction point list.

### 13.4 Ten-Step Introduction and Rendezvous Protocol

```
Client                                                                      Hidden Service
  │                                                                                │
  ├─── 1. Build circuit to Rendezvous Point (RP) ───┐                              │
  ├─── 2. Send RENDEZVOUS_ESTABLISH (Cookie C) ────►│                              │
  │                                                 │                              │
  ├─── 3. Build circuit to Introduction Point (IP) ─┼──────────────────────────────┤
  ├─── 4. Send INTRODUCE1 (Encrypted with PK_hs:    │                              │
  │       [RP Address ‖ Cookie C ‖ Client_PK]) ────►│──► 5. Forward INTRODUCE2 ───►│
  │                                                 │                              │
  │                                                 │   6. Build circuit to RP ────┤
  │                                                 │◄── 7. Send RENDEZVOUS1 (C) ──┤
  │                                                 │                              │
  │◄── 8. RP matches Cookie C; sends RENDEZVOUS2 ───┴──────────────────────────────┤
  │                                                                                │
  │ [9. End-to-End E2E Handshake Established over Spliced Rendezvous Circuit]      │
  │ [10. Bidirectional Encrypted Data Transfer via Adiantum Onion Cells]           │
```

### 13.5 `.zero` Decentralized DNS Integration

The `.zero` naming system maps human-readable names (e.g., `forum.zero`) to 67-character onion addresses via self-certified, Ed25519-signed records published to the directory consensus substrate.

---

## 14. Proof-of-Relay Economics & Contribution Accounting

### 14.1 50% Protocol Revenue Sharing Model

Zero Protocol v3.0 reserves **50% of all gross network revenue** for automated distribution to community relay operators (ADR 0017).

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ 50% NET PROTOCOL REVENUE POOL                                               │
├───────────────────────┬──────────────────────┬──────────────────────────────┤
│ Allocation Category   │ Pool Share           │ Distribution Metric          │
├───────────────────────┼──────────────────────┼──────────────────────────────┤
│ Exit Relays           │ 40% of Pool          │ Proven Relayed Bandwidth     │
│ Mix Nodes (L3)        │ 30% of Pool          │ Proven Mixed Cells & Uptime  │
│ Intermediate Relays   │ 20% of Pool          │ Proven Relayed Bandwidth     │
│ Guard Relays          │ 10% of Pool          │ Committed Bandwidth Capacity │
└───────────────────────┴──────────────────────┴──────────────────────────────┘
```

### 14.2 Sublinear Bandwidth Compensation Curve ($x^{0.8}$)

To prevent a massive centralized data center from capturing 100% of network rewards, compensation is calculated using a **sublinear curve**:

$$\text{Reward}(w) = B \cdot (w)^{0.8}$$

Where $w$ is the verified relay weight. The sublinear exponent ($0.8$) creates diminishing economic returns for massive centralized relays, heavily incentivizing decentralized, multi-operator deployments.

### 14.3 Role Multipliers & Guard Capacity Pricing

- **Exit Nodes**: $1.5\times$ base reward multiplier (compensating for legal/abuse overhead).
- **Mix Nodes**: $1.3\times$ base reward multiplier (compensating for memory/delay holding costs).
- **Relay Nodes**: $1.0\times$ base reward multiplier.
- **Guard Nodes**: Compensated on committed, measured capacity rather than per-byte receipts to prevent client surveillance incentives.

### 14.4 Bilateral Countersigned Receipts & Audit Probes

Relay bandwidth claims must be accompanied by **bilateral countersigned receipts** (`BilateralReceipt`):
- Both Hop $i$ and Hop $i+1$ sign a shared bandwidth summary for each circuit epoch.
- In addition, DirAuths execute automated, random **active bandwidth audit probes** across the network, instantly slashing the reputation and rewards of any node reporting fabricated volume.

---

## 15. System Implementation, Runtime & Observability

### 15.1 Daemon Event Loop & SOCKS5/DoH Proxies

The client daemon (`daemon.rs`) executes an asynchronous Tokio event loop managing:
- Multi-circuit connection pools with automated health heartbeats (5-second probes).
- SOCKS5 Proxy listener (`127.0.0.1:1080`) with native `.zero` domain interception.
- DNS-over-HTTPS (DoH) proxy (`127.0.0.1:5354`) racing Cloudflare, Google, and Quad9 over pinned HTTPS connections.

### 15.2 Node Forwarding Pipeline & Packet Scheduler

The relay node loop (`node_loop.rs`) implements a zero-copy packet processing pipeline:
- Inbound UDP datagram reception.
- Constant-time replay filter verification.
- Adiantum wide-block forward peel / backward wrap.
- TokenBucket rate shaping and Poisson delay scheduler.
- Outbound forwarding.

### 15.3 Prometheus Telemetry & Zero-Knowledge Metadata Scrubbing

Node performance metrics are exposed via a Prometheus endpoint (`observability.rs`) with strict privacy scrubbing:
- All client IP addresses, circuit IDs, and exact packet timestamps are stripped.
- Metric counters are perturbed with differential privacy noise.

### 15.4 Key Protection at Rest (Argon2id / DPAPI)

All long-term private identity keys on disk are encrypted using **Argon2id (m=64MB, t=3, p=1) + XChaCha20-Poly1305** on Linux/macOS or **Windows DPAPI** on Windows.

---

## 16. Security & Formal Threat Analysis

### 16.1 Anonymity Set & Entropy Metrics

The anonymity of a mix network with $N$ concurrent active flows subject to Poisson mixing is quantified by normalized Shannon entropy:

$$H(X) = -\sum_{i=1}^N p_i \log_2(p_i), \quad \text{Degree of Anonymity } d = \frac{H(X)}{\log_2(N)}$$

Under L3 privacy profiles with Poisson rate $\lambda = 50\text{ s}^{-1}$ and active cover traffic, Zero Protocol achieves $d > 0.94$ against active flow-correlation adversaries.

### 16.2 Quantum Resistance Evaluation

Under Shor's algorithm:
- Classical X25519 and Ed25519 are breakable in $O(\log^3 N)$ quantum operations.
- ML-KEM-768 and ML-DSA-65 rely on the hardness of Module Learning With Errors (M-LWE) and Module Short Integer Solution (M-SIS) on structured lattices, which have no known polynomial-time quantum solution.
- The hybrid construction guarantees that confidentiality and authentication remain intact even if one of the two mathematical foundations is compromised.

### 16.3 Sybil & Collusion Resilience

An adversary attempting to control an entire 4-hop L3 circuit must control the Guard, Relay, Mix, and Exit nodes simultaneously. Under 5-Point Path Diversity:
$$\Pr[\text{Circuit Compromise}] \le \left(\frac{M_{\text{adv}}}{M_{\text{total}}}\right)^4 \cdot \prod_{i=1}^5 \mathbb{I}(\text{DiversityConstraint}_i)$$
Where diversity constraints force the adversary to acquire infrastructure across at least four distinct ASNs, four distinct countries, and four distinct /16 subnets.

---

## 17. Empirical Validation & Test Harness

Zero Protocol v3.0 is validated by an automated test suite comprising **2,294 tests**:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ AUTOMATED TEST SUITE SUMMARY (cargo test --all)                             │
├─────────────────────────────────────┬──────────────┬────────────────────────┤
│ Test Category                       │ Test Count   │ Status                 │
├─────────────────────────────────────┼──────────────┼────────────────────────┤
│ Cryptographic Unit & Vector Tests   │ 684 Tests    │ 100% Passing (Green)   │
│ Wire Cell Geometry & Adiantum Tests │ 412 Tests    │ 100% Passing (Green)   │
│ Handshake & Transcript Tests        │ 328 Tests    │ 100% Passing (Green)   │
│ DirAuth BFT Consensus Tests         │ 296 Tests    │ 100% Passing (Green)   │
│ 5-Point Diversity & Path Tests      │ 244 Tests    │ 100% Passing (Green)   │
│ Hidden Service & Vanguard Tests     │ 198 Tests    │ 100% Passing (Green)   │
│ Economic Proof-of-Relay Tests       │ 132 Tests    │ 100% Passing (Green)   │
├─────────────────────────────────────┼──────────────┼────────────────────────┤
│ TOTAL VALIDATED TESTS               │ 2,294 Tests  │ 100% PASSING           │
└─────────────────────────────────────┴──────────────┴────────────────────────┘
```

---

## 18. Limitations, Open Research & Future Horizon

1. **Bootstrap Anonymity Set Size**: Anonymity in early deployments is bounded by total network node count and active client volume. Initial deployments must expand relay count to achieve high entropy.
2. **Zero-Knowledge Proof Settlements**: Future v3.x minor releases will integrate ZK-SNARK batch proofs to settle Proof-of-Relay rewards on-chain with zero linkable operator transaction metadata.
3. **Hardware Enclave (TEE) Attestation**: Research is underway to support remote hardware attestation (AMD SEV-SNP, Intel SGX) for DirAuth validator nodes.

---

## 19. Conclusion

Zero Protocol v3.0 establishes a post-quantum, decentralized anonymity network engineered for zero-trust community operation. By combining frozen 1320-byte wire cells, Adiantum wide-block onion encapsulation, hybrid ML-KEM-768/X25519 handshakes, federated $k$-of-$n$ DirAuth consensus, 5-point path diversity, 3-tier persistent guards, and sublinear Proof-of-Relay economics, Zero Protocol v3.0 delivers practical, high-throughput, quantum-resistant anonymity for the next generation of the private internet.

---

## Appendix A — Wire Format & Cell Specification

```
Wire Cell Opcode Table (spec/wire.md):
---------------------------------------------------------
0x01 : CREATE_CIRCUIT       (Handshake Hop 1 Initiate)
0x02 : CREATED_CIRCUIT      (Handshake Hop 1 Response)
0x03 : EXTEND_CIRCUIT       (Handshake Hop N Extend)
0x04 : EXTENDED_CIRCUIT     (Handshake Hop N Response)
0x05 : RELAY_DATA           (Onion Encrypted IP Payload)
0x06 : RELAY_LOOP           (L3 Full-Circuit Loop Dummy)
0x07 : RELAY_COVER          (Constant-Rate Poisson Cover)
0x08 : RELAY_ACK            (Transport Acknowledgement)
0x09 : DESTROY_CIRCUIT      (Teardown Circuit)
0x0A : HS_INTRODUCE         (Hidden Service Intro)
0x0B : HS_RENDEZVOUS        (Hidden Service Rendezvous)
0x0C : FETCH_CONSENSUS      (In-Network Consensus Request)
0x0D : FETCH_CONSENSUS_RESP (In-Network Consensus Reply)
```

---

## Appendix B — Complete ADR Catalog (ADRs 0001–0017)

| ADR | Title | Affected Subsystems | Status |
| :--- | :--- | :--- | :--- |
| **0001** | Network ID Domain Separation | KDF, Transcripts, Wire Framing | **Ratified / Frozen** |
| **0002** | Adiantum Crate Provenance | `onion_fwd.rs`, `onion_bwd.rs` | **Ratified / Frozen** |
| **0003** | Serde JSON Canonicalizer (JCS) | `dirauth/consensus.rs`, `vote.rs`| **Ratified / Frozen** |
| **0004** | Descriptor Signature Key ID | `descriptor.rs`, `identity.rs` | **Ratified / Frozen** |
| **0005** | Consensus Aggregation Determinism | `dirauth/consensus.rs` | **Ratified / Frozen** |
| **0006** | Transparency Equivocation Split | `dirauth/verify.rs` | **Ratified / Frozen** |
| **0007** | Shared Randomness Commit-Reveal | `dirauth/sr.rs`, `guard.rs` | **Ratified / Frozen** |
| **0008** | In-Network Consensus Fetch | `consensus_fetch.rs`, `wire_cell.rs`| **Ratified / Frozen** |
| **0009** | Bandwidth Measurement Record | `dirauth/observation.rs` | **Ratified / Frozen** |
| **0010** | Network Attribution | `descriptor.rs`, `config.rs` | **Ratified / Frozen** |
| **0011** | Probation and First-Seen Tracking | `directory.rs`, `reputation.rs` | **Ratified / Frozen** |
| **0012** | Transport Adaptation & Bridges | `transport_selector.rs`, `bridge.rs`| **Ratified / Frozen** |
| **0013** | Path Selection & 5-Point Diversity | `path_selection.rs`, `guard.rs` | **Ratified / Frozen** |
| **0014** | Privacy Profiles & Traffic Shaping | `privacy.rs`, `traffic_shaping.rs`| **Ratified / Frozen** |
| **0015** | Anonymous Credentials (RFC 9474) | `credentials.rs`, `double_spend.rs`| **Ratified / Frozen** |
| **0016** | MTU Geometry & Safe Exit Firewall | `mtu.rs`, `exit_policy.rs`, `hs_v3.rs`| **Ratified / Frozen** |
| **0017** | Proof-of-Relay Economics & Accounting| `economics.rs`, `proof_of_relay.rs`| **Ratified / Frozen** |

---

## References

- <a id="ref-chaum81"></a>[Chaum81] D. Chaum, "Untraceable electronic mail, return addresses, and digital pseudonyms," *Communications of the ACM*, vol. 24, no. 2, pp. 84–90, 1981.
- <a id="ref-tor2004"></a>[Dingledine04] R. Dingledine, N. Mathewson, and P. Syverson, "Tor: The second-generation onion router," in *Proc. 13th USENIX Security Symposium*, 2004, pp. 303–320.
- <a id="ref-sphinx2009"></a>[Danezis09] G. Danezis and I. Goldberg, "Sphinx: A compact and provably secure mix format," in *Proc. 30th IEEE Symposium on Security and Privacy (S&P)*, 2009, pp. 269–282.
- <a id="ref-loopix2017"></a>[Piotrowska17] A. Piotrowska, J. Hayes, T. Elahi, S. Meiser, and G. Danezis, "The Loopix anonymity system," in *Proc. 26th USENIX Security Symposium*, 2017, pp. 1199–1216.
- <a id="ref-nym2020"></a>[Diaz21] C. Diaz, H. Halpin, and A. Kiayias, "The Nym Network: The next generation of privacy infrastructure," *Nym Whitepaper*, 2021.
- <a id="ref-wireguard2017"></a>[Donenfeld17] J. A. Donenfeld, "WireGuard: Next generation kernel network tunnel," in *Proc. Network and Distributed System Security Symposium (NDSS)*, 2017.
- <a id="ref-murdoch05"></a>[Murdoch05] S. J. Murdoch and G. Danezis, "Low-cost traffic analysis of Tor," in *Proc. 26th IEEE Symposium on Security and Privacy (S&P)*, 2005, pp. 183–195.
- <a id="ref-danezis03"></a>[Danezis03] G. Danezis, "The traffic analysis of continuous-time mixes," in *Proc. Privacy Enhancing Technologies (PET)*, 2004.
- <a id="ref-overlier06"></a>[Overlier06] L. Øverlier and P. Syverson, "Locating hidden servers," in *Proc. 2006 IEEE Symposium on Security and Privacy (S&P)*, 2006.
- <a id="ref-perry18"></a>[Perry18] M. Perry, K. Kostiainen, and S. Mathewson, "Vanguards: Guard discovery attack mitigation," *Tor Technical Report*, 2018.
- <a id="ref-bernstein17"></a>[Bernstein17] D. J. Bernstein, "Post-quantum cryptography," *Nature*, vol. 549, 2017.
- <a id="ref-fips203"></a>[FIPS203] National Institute of Standards and Technology (NIST), "Module-Lattice-Based Key-Encapsulation Mechanism Standard," *FIPS PUB 203*, Aug. 2024.
- <a id="ref-fips204"></a>[FIPS204] National Institute of Standards and Technology (NIST), "Module-Lattice-Based Digital Signature Standard," *FIPS PUB 204*, Aug. 2024.
- <a id="ref-rfc7748"></a>[RFC7748] A. Langley, M. Hamburg, and S. Turner, "Elliptic curves for security," *IETF RFC 7748*, 2016.
- <a id="ref-rfc8032"></a>[RFC8032] S. Josefsson and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)," *IETF RFC 8032*, 2017.
- <a id="ref-rfc8439"></a>[RFC8439] Y. Nir and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols," *IETF RFC 8439*, 2018.
- <a id="ref-rfc8785"></a>[RFC8785] A. Rundgren, B. Jordan, and S. Erdtman, "JSON Canonicalization Scheme (JCS)," *IETF RFC 8785*, 2020.
- <a id="ref-rfc9474"></a>[RFC9474] S. Valdez, S. Celi, and A. Davidson, "Privacy Pass: HTTP Authentication Scheme and Protocols," *IETF RFC 9474*, 2023.
