//! Phase 8 Comprehensive Integration Tests (ADR 0016 / Architecture §10, §13, §14, §16.6).
//!
//! Verifies:
//! 1. Inner MTU 1220 bytes enforcement and ICMP "Packet Too Big" response generation.
//! 2. In-place TCP MSS clamping for IPv4 (1180 B) and IPv6 (1160 B) SYN frames.
//! 3. Multi-segment inner fragmentation and reassembly engine up to 8 segments.
//! 4. Exit policy evaluation and anti-abuse filter port-scanning throttling.
//! 5. Post-quantum self-authenticating base32 `.zero` hidden service address encode/decode/tamper checks.
//! 6. 3-tier Vanguard topology path selection (Guard -> L2 -> L3 -> Target).
//! 7. Intro point Proof-of-Work puzzle generation, client solving, and verification.

use std::time::Instant;
use zero_protocol::mtu::*;
