# Privacy Architecture

This document explains how Zero Protocol V3's individually-documented privacy mechanisms combine into one privacy model, and states plainly what each party in the network can and cannot learn — including where the implementation currently falls short of the design.

## The Combined Model

No single mechanism in this codebase provides anonymity by itself. The model is layered:

1. **Post-quantum hybrid handshake** (`03`, `04`) establishes per-hop session keys that an adversary can't retroactively break even with a future quantum computer, and whose transcript binding prevents an active attacker from influencing which parameters two parties agree on.
2. **Multi-hop onion routing** (`06`, `07`) means no single relay, other than the Exit, ever sees plaintext, and — *by design* — no single relay other than the Guard ever sees the client's real IP.
3. **Consensus-sourced relay keys** (`11`, `AUTHORITY_AND_CONSENSUS.md`) mean a client never trusts a key a peer hands it directly, closing the active-MITM path that would otherwise undermine layer 1.
4. **Replay protection** (`09`) prevents a captured cell from being used to probe circuit state or trigger duplicate processing as a side channel.
5. **Guard persistence and path diversity** (`14`) bound how much a hostile network position can learn about a specific client over many circuits, and prevent a single circuit's hops from secretly sharing a trust domain.
6. **Mixing, cover traffic, and traffic shaping** (`08`, `15`, `16`) target the residual timing/traffic-analysis signal that survives encryption and hop-isolation alone.
7. **Structural forbidden-telemetry enforcement** (`30`, `obs.rs`) means the operational-visibility layer that operators legitimately need cannot, by construction, carry per-circuit or per-client identifying data.
8. **B′ payment privacy** (`23`), when enabled, uses per-Guard-derived credentials specifically so a payment mechanism doesn't become a cross-Guard correlation channel.

Each layer covers a distinct threat; none of them substitutes for another.

## What Does Each Hop Know?

- **Guard**: the client's real IP address (by design). Per-circuit routing state (`cid` mappings), but not the destination or plaintext content.
- **Mix**: only its immediate upstream and downstream neighbors' addresses via the relay-mediated `EXTEND`/`EXTENDED` handshake path; not the client's IP nor the destination, nor plaintext content.
- **Exit**: the destination address and plaintext application content, but never the client's identity (by design).

**Correction (2026-09-02)**: an earlier version of this document stated that relay-mediated `EXTEND` dispatch was not implemented and that every hop therefore saw the client's real IP. That was wrong — re-verified directly against current `HEAD`: `daemon.rs::build_one_circuit_v3` (`daemon.rs:4727-4995`) dials only the Guard directly, and `node_loop.rs`'s EXTEND handler (`node_loop.rs:1935-2230`) has each relay resolve the next hop from its own verified consensus and dial it itself, implemented in commit `cd3ffaf` (landed the same day as ADR 0028) and confirmed by a live 16/16-check re-run of `tests/adr0028_extend_fail_closed_tests.rs` (58.73s, real multi-process topology). See `06-circuit-construction-and-extend.md` for full detail.

**A real, narrow gap was found and has since been fixed (2026-09-02)**: `daemon.rs::build_one_circuit_v3` used to call `crate::nat::punch_circuit(&socket, &hop_addrs)` with `hop_addrs` covering *every* hop in the path, whenever NAT/STUN punching was needed (privacy level L3, i.e. `needs_stun = level_u8 >= 3`). `punch_circuit` (`nat.rs:30-42`) sent raw `MSG_PUNCH` UDP packets from the client's own socket directly to Mix1, Mix2, and the Exit's real addresses — not just the Guard's. Those packets were silently dropped by the receiving relay's packet loop without processing (`node_loop.rs:1787-1789`), but they still physically arrived, so at L3 every hop's network stack could observe the client's real IP at the transport layer, independent of the (correctly relay-mediated) handshake-cell path. The fix scopes the punch target list to the Guard's address only (`daemon::nat_punch_targets_v3`), verified by real-socket unit tests and a real 4-hop multi-process L3 test with live traffic; see `06-circuit-construction-and-extend.md`'s "Known Limitations" section for the full before/after and test evidence.

## What Does the Client Know?

The client knows its own real IP, the full path it built (which specific relays are its Guard/Mix/Exit for a given circuit — it chose them), the destination it's talking to, and the plaintext of its own traffic. It does not know other clients' traffic or paths. It trusts the consensus document (verified cryptographically) for relay identity, and nothing else by default.

## What Does the Exit Know?

The destination address and plaintext application content — by design, this is unavoidable for the last hop of any onion-routing scheme that connects to an unmodified destination. It does **not** learn the client's real IP via the circuit-construction handshake, nor (since the fix above) via NAT-punch traffic. Forbidden-telemetry rules (`obs.rs`) prevent the Exit's own operational logging from correlating destination + client-adjacent data even locally.

## What Does the Directory/Authority Know?

The PG-5 dev/test authority (Admin DA, Trust Anchor — see `AUTHORITY_AND_CONSENSUS.md`) knows the set of relay descriptors submitted to it (fingerprints, addresses, capabilities, measured bandwidth) — it does not see client traffic, circuit membership, or any per-client information at all; nothing in the authority pipeline touches client-side data. Shared randomness (ADR 0007) is explicitly scoped to hidden-service directory placement only, never path selection, limiting what even a compromised subset of authorities could bias.

## What the System Does NOT Guarantee

Stated plainly, drawing directly from this documentation set's per-feature "Known Limitations" sections:

- **Hop-IP-isolation at L3 is now achieved on both the handshake path and the NAT-punch path** — the relay-mediated `EXTEND` handshake path always isolated the client's IP to the Guard; the L3 NAT-punch path (`daemon.rs`, `nat.rs:30-42`) previously sent UDP packets from the client's own socket directly to every hop, but as of the 2026-09-02 fix (`daemon::nat_punch_targets_v3`) it targets the Guard only (`06`).
- **Long-term flow watermarking / traffic correlation across a full circuit is not defeated** by the transport-obfuscation layer alone — ADR 0012 states this explicitly.
- **Sophisticated ML-based website fingerprinting** is not defeated without active cover traffic (only enabled at L3).
- **Bridge-fleet attrition** by an adversary systematically harvesting invitation tokens is not prevented, only slowed by partition slicing (`16`).
- **The CLAUDE.md-mandated ">99% of bytes differ across two consecutive links" onion-routing proof does not exist as a literal test** in the repository — the underlying cryptographic properties are tested by other means, but this exact claim is not verified by a named test (`07`).
- **ZDIL's privacy-preserving telemetry is not live** — it's implemented and unit-tested but not wired into any runtime path (`26`), so it currently provides no privacy benefit *or* privacy risk, because it doesn't run.
- **B′ payments are a non-revenue-bearing prototype** — no code path can move real money (`23`, `PAYMENTS.md`); its privacy design (per-Guard credentials) is real and tested, but it protects a system that isn't live for actual settlement.
- **Anonymous credentials (ADR 0015)** were designed, then formally retired, then the corresponding code was deleted — B′ is the actual, current mechanism in this space; do not describe ADR 0015's blind-signature scheme as active.
- **DHT bootstrap and gossip make direct, un-onion-routed UDP contact with many peers** (`bootstrap.rs::bootstrap_network`, `dht.rs::bootstrap`, `gossip.rs::start_gossip_task`) — by protocol necessity, since bootstrap happens before any circuit exists to route it through. This exposes a node's real address to every peer it bootstraps against or gossips with, comparable in kind to Tor's own directory-fetch exposure. This is a real, current, un-worked-around property of the network-discovery layer, not a bug — but until this note it was not documented anywhere as an accepted tradeoff. Found during the 2026-09 final closure audit (`FINAL_V3_AUDIT_AND_CLOSURE.md`).
- **Hidden-service vanguard selection (L2/L3) fails open, not closed, when the candidate pool is too small** (`daemon.rs`, intro-circuit construction around `vanguard_mgr.pick_l2()`/`pick_l3()`): if no vanguard candidate is available, the intro circuit silently falls back to an ordinary Mix hop instead of refusing to build the circuit, with no warning surfaced. This narrows the guard-discovery-attack mitigation vanguards exist for, specifically under a small-candidate-pool condition (e.g. cold start, small testnets); it does not affect the core Guard-only client-IP-isolation property, which is unrelated to vanguards. See `SECURITY_MODEL.md`.

## Related Documents

`06-circuit-construction-and-extend.md`, `07-onion-routing-and-layered-encryption.md`, `09-replay-protection.md`, `14-guard-selection-and-path-diversity.md`, `15-privacy-levels-and-traffic-shaping.md`, `NODE_ROLES.md`, `SECURITY_MODEL.md`.
