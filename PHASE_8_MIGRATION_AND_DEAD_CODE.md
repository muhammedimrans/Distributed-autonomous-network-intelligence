# Phase 8 Migration & Dead Code Elimination Inventory

## Objective
Record the implementation of Phase 8 (MTU Architecture, Exit Operator Hardening, and Hidden Services v3) and document the formal migration path from legacy MTU and exit configurations to Zero Protocol v3.0 standards.

---

## 1. Newly Implemented Subsystems

| Module | File | Purpose | Security & Transport Invariants |
| :--- | :--- | :--- | :--- |
| **MTU & MSS Clamping Engine** | `src/mtu.rs` | Enforces 1220 B Inner MTU, directional TCP MSS clamping (1180 IPv4 / 1160 IPv6), ICMP PTB generation, and inner segmentation. | Fixes HTTP/3 (QUIC) 1200 B initial packet floor; eliminates silent drops. |
| **Exit Operator Protections** | `src/exit_policy.rs` | Hardened default-deny policy for spam/malware ports, port-scan detection, and exit notice generator. | Protects community exit operators; default-drops SMTP (25, 465, 587), SMB (135, 137-139, 445), and BitTorrent (6881-6999). |
| **Hidden Services v3 Engine** | `src/hs_v3.rs` | Post-quantum self-authenticating base32 `.zero` addresses, 3-tier Vanguard topology (Guard -> L2 -> L3), and Intro Point PoW DoS protection. | Cryptographically binds ML-DSA-65 & Ed25519; prevents statistical guard-discovery deanonymization. |
| **Deterministic JSON Test Vectors** | `tests/phase8_mtu_exit_hs_vectors.json` | Test vectors for MTU targets, exit policy port classifications, and `.zero` address geometry. | Conformance to ADR 0016 and Architecture §10, §13, §14, §16.6. |
| **Integration Test Suite** | `tests/phase8_mtu_exit_hs_tests.rs` | 100% test coverage across MTU clamping, exit filtering, address encoding/tampering, vanguards, and PoW. | Verifies all positive and negative security invariants. |

---

## 2. Migration & Deprecation Path

### 2.1 MTU Alignment (`src/tun_stack.rs` & `src/vpn.rs`)
- Legacy 900 B or 1500 B un-clamped TUN interfaces caused silent drops on QUIC / HTTP/3 initial datagrams.
- `MtuManager` now guarantees exact 1220 B inner MTU with RFC 1624 incremental checksum updates on TCP SYN/SYN-ACK segments.

### 2.2 Exit Node Policies (`src/node_ops.rs`)
- Default exit configurations now automatically load `ExitPolicy::hardened_default()`, safeguarding relay node operators by dropping high-abuse traffic vectors while permitting clean web (80, 443) and DNS (53, 853) traffic.

---

## 3. Verification Checklist

- [x] TCP MSS clamping verified for IPv4 (1180 B) and IPv6 (1160 B) with incremental 1's complement checksum updates.
- [x] ICMP "Packet Too Big" / "Fragmentation Needed" packets verified.
- [x] Inner segmentation & reassembly tested up to 8 segments with bounded 5s expiration.
- [x] Exit policy enforces hardened default rejections (SMTP, NetBIOS, SMB, BitTorrent).
- [x] Exit anti-abuse filter detects port-scanning / IP sweep patterns.
- [x] Post-quantum `.zero` base32 self-authenticating address encoder/decoder and checksum verifier tested.
- [x] 3-tier Vanguard topology path constructor tested.
- [x] Introduction point Proof-of-Work puzzle solver and validator tested.
- [x] JSON test vectors and full integration tests verified.
- [x] Linter clean and build green.
