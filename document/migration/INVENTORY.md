# Zero Protocol v3 — Migration Inventory

**Generated:** 2026-08-02 12:25 UTC — *do not hand-edit; regenerate with `scripts/v3_inventory.py`*

**Files:** 82 · **Existing LoC:** 35,618


## Disposition summary

| Disposition | Files | LoC affected |
|---|---:|---:|
| NEW | 15 | 0 |
| REWRITE | 6 | 3,196 |
| REFACTOR | 9 | 8,608 |
| EXTEND | 23 | 11,939 |
| KEEP | 8 | 3,425 |
| DELETE | 2 | 318 |
| UNTRIAGED | 19 | 8,132 |

## Blocking defects — fix before or during Phase 1

| File | Flags | Why it blocks |
|---|---|---|
| `alpha_validation.rs` | CELL-1600, PERPKT-KEM, HARDCODED-IP | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `bootstrap_registry.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `client.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `config.rs` | HARDCODED-IP, HARDCODED-PK | Hardcoded seed node; must come from consensus |
| `daemon.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `deep_tests.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `hs_listener.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `node.rs` | HARDCODED-IP, IP-LOG? | Hardcoded seed node; must come from consensus |
| `node_ads.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `operational_monitor.rs` | CELL-1600, PERPKT-KEM | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `pq_sphinx.rs` | PERPKT-KEM | Per-packet ML-KEM ciphertexts in the data path |
| `replay.rs` | REPLAY-SET | Replay HashSet; replace with bitmap |
| `sphinx.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `tls_transport.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `tun.rs` | IP-LOG? | AUDIT: possible client IP in logs/metrics |
| `tun_windows.rs` | IP-LOG? | AUDIT: possible client IP in logs/metrics |

## Untriaged — add to DISPOSITION in the script

- `node.rs` (2,422 LoC)
- `tun_windows.rs` (864 LoC)
- `operational_monitor.rs` (843 LoC)
- `network_validation.rs` (538 LoC)
- `morphing.rs` (470 LoC)
- `tun.rs` (412 LoC)
- `node_monitor.rs` (348 LoC)
- `metrics.rs` (327 LoC)
- `level_tests.rs` (324 LoC)
- `vpn.rs` (294 LoC)
- `network_status.rs` (222 LoC)
- `ip_pkt.rs` (217 LoC)
- `identity.rs` (209 LoC)
- `mixnet.rs` (191 LoC)
- `stun.rs` (133 LoC)
- `url_validation.rs` (126 LoC)
- `router.rs` (80 LoC)
- `types.rs` (61 LoC)
- `lib.rs` (51 LoC)

## Full inventory

| Phase | File | LoC | Disposition | Tests | Panics | Flags | Change required |
|---:|---|---:|---|:-:|---:|---|---|
| 0 | `deep_tests.rs` | 1,246 | REFACTOR | yes | 42 | CELL-1600, PAYLOAD-1024, ED25519, MLKEM, PRIVACY-LVL | Move inline integration tests out of src/ into tests/ |
| 1 | `kdf.rs` | new | NEW | — | — | — | Key schedule, all labels from architecture 7.5 |
| 1 | `onion_bwd.rs` | new | NEW | — | — | — | ChaCha20 backward layers + exit XChaCha20-Poly1305, normative nonces |
| 1 | `onion_fwd.rs` | new | NEW | — | — | — | Adiantum forward layers + tweak + redundancy header |
| 1 | `transcript.rs` | new | NEW | — | — | — | Byte-exact TH construction, length-prefixed, relay keys from consensus only |
| 1 | `pq_sphinx.rs` | 567 | REWRITE | yes | 14 | PAYLOAD-1024, PERPKT-KEM, BLAKE2, MLKEM | DELETE per-packet KEM (4352 B ct/packet). KEM only at circuit build, ntor-style implicit auth |
| 1 | `replay.rs` | 162 | REWRITE | yes | — | REPLAY-SET, PRIVACY-LVL | HashSet 65536 (~4 MB/window) -> 8192-bit bitmap (~1 KB/direction/circuit) |
| 1 | `client.rs` | 423 | REFACTOR | — | 11 | CELL-1600, PAYLOAD-1024, BLAKE2, ED25519, PRIVACY-LVL | Test client against new cell format |
| 1 | `daemon.rs` | 3,909 | REFACTOR | — | 26 | PAYLOAD-1024, BLAKE2, ED25519, MLKEM, HARDCODED-IP, PRIVACY-LVL, UNSAFE | Touched in nearly every phase; split before it grows past 2.5k LoC |
| 1 | `packet.rs` | 653 | REFACTOR | yes | 9 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL | 1320 B cell, new transport/routing headers, universal fragmentation, new packet types |
| 1 | `pq_kdf.rs` | 16 | REFACTOR | — | 2 | BLAKE2 | HKDF-SHA-512 with INFO(label,hop,epoch,TH); remove BLAKE2b-as-KDF |
| 1 | `sphinx.rs` | 713 | REFACTOR | yes | 20 | CELL-1600, PAYLOAD-1024, BLAKE2, PRIVACY-LVL | Retain header processing for EXTEND; drop 1600 B cell; per-hop keys move to HKDF |
| 1 | `crypto.rs` | 669 | EXTEND | yes | 27 | BLAKE2, MLKEM | Add ML-DSA-65 keygen/sign/verify alongside Ed25519 |
| 2 | `dirauth/consensus.rs` | new | NEW | — | — | — | Deterministic consensus computation; byte-identical across authorities |
| 2 | `dirauth/log.rs` | new | NEW | — | — | — | Append-only transparency log |
| 2 | `dirauth/measure.rs` | new | NEW | — | — | — | Bandwidth probes indistinguishable from user traffic |
| 2 | `dirauth/sr.rs` | new | NEW | — | — | — | Shared randomness commit-reveal |
| 2 | `dirauth/vote.rs` | new | NEW | — | — | — | Per-authority vote generation |
| 2 | `cert.rs` | 745 | REWRITE | yes | 10 | BLAKE2, ED25519, MLKEM | Subsumed by descriptor + consensus; ZeroCert format retired |
| 2 | `directory.rs` | 492 | REWRITE | — | 3 | ED25519, PRIVACY-LVL | k-of-n consensus verification, hash chain, params at runtime |
| 2 | `node_ads.rs` | 677 | REWRITE | yes | 11 | ED25519, HARDCODED-IP | NodeAd v2 -> descriptor schema with dual signatures + exit_policy + stake |
| 2 | `config.rs` | 201 | REFACTOR | — | — | ED25519, HARDCODED-IP, HARDCODED-PK | Remove hardcoded seed nodes/keys; params come from consensus |
| 2 | `bootstrap.rs` | 565 | EXTEND | yes | 2 | — | Consensus-aware; in-network CONSENSUS_REQ/RESP fallback |
| 2 | `bootstrap_registry.rs` | 324 | EXTEND | yes | 3 | ED25519, HARDCODED-IP | DirAuth endpoints replace seed node list |
| 2 | `gossip.rs` | 366 | EXTEND | — | — | ED25519 | Advertise (period, consensus_hash); fail closed on mismatch |
| 2 | `key_protect.rs` | 310 | EXTEND | yes | 16 | ED25519, UNSAFE | Wrap ML-DSA private keys (4032 B) alongside Ed25519 |
| 2 | `node_install.rs` | 410 | EXTEND | — | — | ED25519 | Generate 4 keypairs; stake proof; descriptor publication |
| 2 | `csr.rs` | 254 | DELETE | yes | 3 | BLAKE2, ED25519, MLKEM | Dead code; superseded by descriptor publication |
| 3 | `guard.rs` | 319 | EXTEND | yes | 4 | ED25519 | 2 primary / 4 total, 60-day lifetime, mutual diversity in guard set |
| 3 | `reputation.rs` | 338 | KEEP | — | — | ED25519 | Sound as-is; wire scores into consensus weighting |
| 4 | `bridge.rs` | new | NEW | — | — | — | DirAuth-signed bridge records, offline-verifiable |
| 4 | `quic_transport.rs` | new | NEW | — | — | — | QUIC datagram transport on 443 |
| 4 | `transport.rs` | 432 | REFACTOR | yes | 16 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL | Formal ZeroTransport trait; hop-1 scope enforced; OBFS hardening |
| 4 | `tls_transport.rs` | 361 | EXTEND | yes | 2 | HARDCODED-IP | Constant-size record packing so cell count is not observable |
| 4 | `nat.rs` | 42 | KEEP | — | — | — | STUN/keepalive unchanged |
| 5 | `loop_traffic.rs` | new | NEW | — | — | — | LOOP cell generation, exit turnaround, client verification, loss alerting |
| 5 | `shaper.rs` | new | NEW | — | — | — | Link-level constant-rate scheduler + rate ladder + 60 s change floor |
| 5 | `privacy.rs` | 553 | REWRITE | yes | 2 | PRIVACY-LVL | L1/L2/L3 + hop presets; remove per-circuit cover; mix delay default 0 |
| 6 | `credential.rs` | new | NEW | — | — | — | Token store, batch fetch, epoch rotation, spend |
| 6 | `admission.rs` | 64 | DELETE | — | — | — | Static shared tokens replaced by unlinkable blind-RSA credentials |
| 7 | `dht.rs` | 883 | EXTEND | yes | 3 | BLAKE2, ED25519 | NodeId from ML-DSA pk; require consensus listing |
| 7 | `forwarder.rs` | 889 | EXTEND | — | 6 | PRIVACY-LVL | Exit-side PMTUD + per-destination cache + inner segmentation + policy enforcement |
| 7 | `hidden_service.rs` | 526 | EXTEND | yes | 6 | BLAKE2, ED25519 | ML-DSA-65 signatures, shared-random blinding |
| 7 | `hs_circuit.rs` | 484 | EXTEND | yes | 4 | ED25519, MLKEM, PRIVACY-LVL | Rebuild on v3 circuit primitives |
| 7 | `hs_client.rs` | 225 | EXTEND | yes | 15 | BLAKE2 | Descriptor verification with dual signatures |
| 7 | `intro_circuit.rs` | 320 | EXTEND | yes | 11 | ED25519, PRIVACY-LVL | Rebuild on v3 circuit primitives |
| 7 | `intro_point.rs` | 210 | EXTEND | yes | 15 | BLAKE2 | Client proof-of-work under congestion |
| 7 | `rendezvous.rs` | 243 | EXTEND | yes | 20 | — | Rebuild on v3 circuit primitives |
| 7 | `rendezvous_circuit.rs` | 330 | EXTEND | yes | 9 | ED25519, PRIVACY-LVL | Rebuild on v3 circuit primitives |
| 7 | `tun_stack.rs` | 564 | EXTEND | — | — | — | Inner MTU 1220, MSS clamp, inner-segment reassembly |
| 7 | `zero_dns.rs` | 1,242 | EXTEND | yes | 30 | BLAKE2, ED25519, MLKEM | Dual signatures, record renewal, consensus-listed DHT IDs |
| 7 | `dns.rs` | 325 | KEEP | — | 4 | — | DoH proxy; verify kill switch covers it |
| 7 | `hs_listener.rs` | 596 | KEEP | yes | 14 | CELL-1600, BLAKE2, ED25519, PRIVACY-LVL |  |
| 7 | `hs_vanguard.rs` | 739 | KEEP | yes | 48 | ED25519, PRIVACY-LVL | L2=4 / L3=8 layout is correct |
| 7 | `socks5.rs` | 705 | KEEP | — | 2 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL, UNSAFE |  |
| 8 | `settlement.rs` | new | NEW | — | — | — | Epoch settlement and payout computation |
| 8 | `node_ops.rs` | 1,015 | REFACTOR | yes | 15 | MLKEM | Restrict metrics to the frozen health+transfer schema |
| 8 | `accounting.rs` | 525 | EXTEND | — | — | — | RECEIPT cells, min(self, countersigned), sampling, ^0.8 curve, guards on capacity |
| 9 | `alpha_validation.rs` | 775 | EXTEND | — | — | CELL-1600, PAYLOAD-1024, PERPKT-KEM, ED25519, MLKEM, HARDCODED-IP, PRIVACY-LVL | Add v3 exit-criteria probes |
| 9 | `main.rs` | 1,265 | EXTEND | — | 3 | ED25519, PRIVACY-LVL | CLI surface for new subsystems |
| 9 | `release_signing.rs` | 134 | EXTEND | — | — | ED25519 | Dual-signature release manifests |
| 9 | `ipc.rs` | 233 | KEEP | — | — | ED25519, UNSAFE |  |
| 9 | `release_manager.rs` | 447 | KEEP | yes | 1 | ED25519 |  |
| ? | `identity.rs` | 209 | UNTRIAGED | yes | 6 | BLAKE2, ED25519, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `ip_pkt.rs` | 217 | UNTRIAGED | — | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `level_tests.rs` | 324 | UNTRIAGED | yes | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `lib.rs` | 51 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `metrics.rs` | 327 | UNTRIAGED | yes | — | MLKEM | Not in migration map — triage required |
| ? | `mixnet.rs` | 191 | UNTRIAGED | — | 2 | PRIVACY-LVL | Not in migration map — triage required |
| ? | `morphing.rs` | 470 | UNTRIAGED | yes | 6 | PAYLOAD-1024, ED25519 | Not in migration map — triage required |
| ? | `network_status.rs` | 222 | UNTRIAGED | yes | 2 | — | Not in migration map — triage required |
| ? | `network_validation.rs` | 538 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `node.rs` | 2,422 | UNTRIAGED | yes | 18 | BLAKE2, ED25519, MLKEM, HARDCODED-IP, PRIVACY-LVL, IP-LOG? | Not in migration map — triage required |
| ? | `node_monitor.rs` | 348 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `operational_monitor.rs` | 843 | UNTRIAGED | — | — | CELL-1600, PAYLOAD-1024, PERPKT-KEM, PRIVACY-LVL | Not in migration map — triage required |
| ? | `router.rs` | 80 | UNTRIAGED | — | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `stun.rs` | 133 | UNTRIAGED | — | 1 | — | Not in migration map — triage required |
| ? | `tun.rs` | 412 | UNTRIAGED | — | — | IP-LOG?, UNSAFE | Not in migration map — triage required |
| ? | `tun_windows.rs` | 864 | UNTRIAGED | — | — | IP-LOG?, UNSAFE | Not in migration map — triage required |
| ? | `types.rs` | 61 | UNTRIAGED | — | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `url_validation.rs` | 126 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `vpn.rs` | 294 | UNTRIAGED | — | 8 | ED25519, PRIVACY-LVL | Not in migration map — triage required |

---

**Panics column** counts `.unwrap()` / `.expect(` occurrences. These are forbidden on packet hot paths — a panic in a relay's forwarding loop is a remote denial of service.

**IP-LOG?** is a heuristic, not a finding. Every hit needs a human read against architecture section 15.2 (prohibited metrics).

