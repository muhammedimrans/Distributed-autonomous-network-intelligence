# Zero Protocol v3 — Migration Inventory

**Generated:** 2026-09-26 19:40 UTC — *do not hand-edit; regenerate with `scripts/v3_inventory.py`*

**Files:** 149 · **Existing LoC:** 80,782


## Disposition summary

| Disposition | Files | LoC affected |
|---|---:|---:|
| NEW | 15 | 3,390 |
| REWRITE | 5 | 4,623 |
| REFACTOR | 10 | 11,271 |
| EXTEND | 24 | 16,133 |
| KEEP | 8 | 3,807 |
| DELETE | 1 | 64 |
| UNTRIAGED | 86 | 41,494 |

## Blocking defects — fix before or during Phase 1

| File | Flags | Why it blocks |
|---|---|---|
| `client_runtime/daemon.rs` | HARDCODED-IP, IP-LOG? | Hardcoded seed node; must come from consensus |
| `client_runtime/tun.rs` | IP-LOG? | AUDIT: possible client IP in logs/metrics |
| `client_runtime/tun_windows.rs` | IP-LOG? | AUDIT: possible client IP in logs/metrics |
| `config.rs` | HARDCODED-IP, HARDCODED-PK | Hardcoded seed node; must come from consensus |
| `deep_tests.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `discovery/bootstrap_registry.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `discovery/node_ads.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `hs/hs_listener.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `legacy/client.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `legacy/sphinx.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `ops/alpha_validation.rs` | CELL-1600, HARDCODED-IP | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `ops/operational_monitor.rs` | CELL-1600 | Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP |
| `path/net_prefix.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `path/path_selection.rs` | HARDCODED-IP | Hardcoded seed node; must come from consensus |
| `relay/node_loop.rs` | HARDCODED-IP, IP-LOG? | Hardcoded seed node; must come from consensus |
| `v3/replay.rs` | REPLAY-SET | Replay HashSet; replace with bitmap |

## Untriaged — add to DISPOSITION in the script

- `relay/node_loop.rs` (4,012 LoC)
- `payments_bprime/tests.rs` (3,943 LoC)
- `dirauth/dev_pg5_process.rs` (3,656 LoC)
- `v3/wire_cell.rs` (1,671 LoC)
- `dirauth/dev_pg5_service.rs` (1,406 LoC)
- `hs/hs_relay.rs` (1,087 LoC)
- `client_runtime/tun_windows.rs` (998 LoC)
- `bprime_bridge/tests.rs` (860 LoC)
- `dirauth/dev_trust_anchor.rs` (856 LoC)
- `ops/operational_monitor.rs` (843 LoC)
- `relay/circuit.rs` (842 LoC)
- `v3/handshake_runtime.rs` (800 LoC)
- `v3/handshake_engine.rs` (678 LoC)
- `v3/mtu.rs` (624 LoC)
- `dirauth/dev_admin_da.rs` (619 LoC)
- `v3/handshake_codec.rs` (609 LoC)
- `path/path_selection.rs` (603 LoC)
- `zdil/privacy_filter.rs` (603 LoC)
- `zdil/types.rs` (557 LoC)
- `obs.rs` (549 LoC)
- `ops/network_validation.rs` (538 LoC)
- `dirauth/dev_measure.rs` (532 LoC)
- `v3/circuit_control.rs` (517 LoC)
- `payments_bprime/persistence.rs` (507 LoC)
- `identity/descriptor.rs` (505 LoC)
- `v3/epoch.rs` (498 LoC)
- `hs/hs_relay_v3.rs` (482 LoC)
- `bprime_bridge.rs` (471 LoC)
- `transports/morphing.rs` (470 LoC)
- `zdil/canary.rs` (448 LoC)
- `zdil/memory.rs` (428 LoC)
- `client_runtime/tun.rs` (412 LoC)
- `v3/consensus_fetch.rs` (398 LoC)
- `legacy/vpn.rs` (391 LoC)
- `zdil/delta.rs` (369 LoC)
- `ops/node_monitor.rs` (365 LoC)
- `ip_pkt.rs` (360 LoC)
- `dirauth/verify.rs` (356 LoC)
- `zdil/params.rs` (336 LoC)
- `ops/metrics.rs` (327 LoC)
- `path/traffic_shaping.rs` (320 LoC)
- `hs/hs_control.rs` (307 LoC)
- `zdil/aggregation.rs` (293 LoC)
- `dirauth/relay_admission.rs` (288 LoC)
- `zdil/sync.rs` (288 LoC)
- `dirauth/attribution.rs` (271 LoC)
- `dirauth/observation.rs` (268 LoC)
- `level_tests.rs` (263 LoC)
- `hs/hs_v3.rs` (263 LoC)
- `zdil/ring_buffer.rs` (263 LoC)
- `v3/retry.rs` (247 LoC)
- `transports/transport_selector.rs` (225 LoC)
- `ops/network_status.rs` (222 LoC)
- `payments_bprime/recovery.rs` (220 LoC)
- `identity/identity.rs` (209 LoC)
- `dirauth/dev_consensus_service.rs` (200 LoC)
- `path/net_prefix.rs` (197 LoC)
- `identity/relay_publish.rs` (192 LoC)
- `v3/bwd_reassembly.rs` (186 LoC)
- `payments_bprime/retention.rs` (170 LoC)
- `payments_bprime/concurrency.rs` (159 LoC)
- `lib.rs` (157 LoC)
- `dirauth/trust.rs` (146 LoC)
- `client_runtime/stun.rs` (133 LoC)
- `v3/consensus_index.rs` (128 LoC)
- `url_validation.rs` (126 LoC)
- `relay/reply.rs` (115 LoC)
- `dirauth/dev_pg5_config.rs` (101 LoC)
- `payments_bprime/identity.rs` (100 LoC)
- `v3/consensus_params.rs` (99 LoC)
- `payments_bprime/version.rs` (92 LoC)
- `payments_bprime/quality.rs` (90 LoC)
- `payments_bprime/pipeline.rs` (86 LoC)
- `payments_bprime/guard_binding.rs` (77 LoC)
- `dirauth/intake.rs` (66 LoC)
- `hs/hs_crypto.rs` (65 LoC)
- `payments_bprime/increment.rs` (59 LoC)
- `zdil/mod.rs` (55 LoC)
- `payments_bprime/acceptance.rs` (47 LoC)
- `dirauth/mod.rs` (40 LoC)
- `payments_bprime/treasury.rs` (39 LoC)
- `relay/mix_local.rs` (33 LoC)
- `payments_bprime/mod.rs` (18 LoC)
- `payments_bprime/redemption.rs` (18 LoC)
- `legacy/onion_build.rs` (17 LoC)
- `payments_bprime/denomination.rs` (10 LoC)

## Full inventory

| Phase | File | LoC | Disposition | Tests | Panics | Flags | Change required |
|---:|---|---:|---|:-:|---:|---|---|
| 0 | `deep_tests.rs` | 1,593 | REFACTOR | yes | 44 | CELL-1600, PAYLOAD-1024, ED25519, MLKEM, MLDSA, PRIVACY-LVL | Move inline integration tests out of src/ into tests/ |
| 1 | `v3/kdf.rs` | 179 | NEW | yes | 14 | MLKEM | Key schedule, all labels from architecture 7.5 |
| 1 | `v3/onion_bwd.rs` | 688 | NEW | yes | 77 | PAYLOAD-1024 | ChaCha20 backward layers + exit XChaCha20-Poly1305, normative nonces |
| 1 | `v3/onion_fwd.rs` | 711 | NEW | yes | 33 | PAYLOAD-1024, BLAKE2 | Adiantum forward layers + tweak + redundancy header |
| 1 | `v3/transcript.rs` | 123 | NEW | yes | 17 | BLAKE2, MLKEM | Byte-exact TH construction, length-prefixed, relay keys from consensus only |
| 1 | `v3/replay.rs` | 448 | REWRITE | yes | — | REPLAY-SET, PRIVACY-LVL | HashSet 65536 (~4 MB/window) -> 8192-bit bitmap (~1 KB/direction/circuit) |
| 1 | `client_runtime/daemon.rs` | 5,737 | REFACTOR | yes | 84 | PAYLOAD-1024, BLAKE2, ED25519, MLKEM, MLDSA, HARDCODED-IP, PRIVACY-LVL, IP-LOG?, UNSAFE | Touched in nearly every phase; split before it grows past 2.5k LoC |
| 1 | `legacy/client.rs` | 467 | REFACTOR | yes | 15 | CELL-1600, PAYLOAD-1024, BLAKE2, ED25519, MLKEM, MLDSA, PRIVACY-LVL | Test client against new cell format |
| 1 | `legacy/pq_kdf.rs` | 13 | REFACTOR | — | — | BLAKE2 | HKDF-SHA-512 with INFO(label,hop,epoch,TH); remove BLAKE2b-as-KDF |
| 1 | `legacy/sphinx.rs` | 684 | REFACTOR | yes | 16 | CELL-1600, PAYLOAD-1024, BLAKE2, PRIVACY-LVL | Retain header processing for EXTEND; drop 1600 B cell; per-hop keys move to HKDF |
| 1 | `packet.rs` | 691 | REFACTOR | yes | 9 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL | 1320 B cell, new transport/routing headers, universal fragmentation, new packet types |
| 1 | `crypto.rs` | 907 | EXTEND | yes | 55 | BLAKE2, ED25519, MLKEM, MLDSA | Add ML-DSA-65 keygen/sign/verify alongside Ed25519 |
| 2 | `dirauth/consensus.rs` | 855 | NEW | yes | 56 | BLAKE2, ED25519, MLDSA, PRIVACY-LVL | Deterministic consensus computation; byte-identical across authorities |
| 2 | `dirauth/log.rs` | new | NEW | — | — | — | Append-only transparency log |
| 2 | `dirauth/measure.rs` | new | NEW | — | — | — | Bandwidth probes indistinguishable from user traffic |
| 2 | `dirauth/sr.rs` | 288 | NEW | yes | 26 | BLAKE2 | Shared randomness commit-reveal |
| 2 | `dirauth/vote.rs` | 196 | NEW | yes | 3 | ED25519, MLDSA, PRIVACY-LVL | Per-authority vote generation |
| 2 | `discovery/node_ads.rs` | 743 | REWRITE | yes | 11 | ED25519, MLKEM, MLDSA, HARDCODED-IP | NodeAd v2 -> descriptor schema with dual signatures + exit_policy + stake |
| 2 | `identity/cert.rs` | 729 | REWRITE | yes | 10 | BLAKE2, ED25519, MLKEM | Subsumed by descriptor + consensus; ZeroCert format retired |
| 2 | `path/directory.rs` | 2,230 | REWRITE | yes | 71 | BLAKE2, ED25519, MLKEM, MLDSA, PRIVACY-LVL | k-of-n consensus verification, hash chain, params at runtime |
| 2 | `config.rs` | 296 | REFACTOR | yes | 2 | ED25519, MLKEM, MLDSA, HARDCODED-IP, HARDCODED-PK, PRIVACY-LVL | Remove hardcoded seed nodes/keys; params come from consensus |
| 2 | `payments_bprime/config.rs` | 50 | REFACTOR | yes | — | — | Remove hardcoded seed nodes/keys; params come from consensus |
| 2 | `discovery/bootstrap.rs` | 565 | EXTEND | yes | 2 | — | Consensus-aware; in-network CONSENSUS_REQ/RESP fallback |
| 2 | `discovery/bootstrap_registry.rs` | 324 | EXTEND | yes | 3 | ED25519, HARDCODED-IP | DirAuth endpoints replace seed node list |
| 2 | `discovery/gossip.rs` | 400 | EXTEND | yes | 2 | ED25519, MLKEM, MLDSA | Advertise (period, consensus_hash); fail closed on mismatch |
| 2 | `identity/key_protect.rs` | 395 | EXTEND | yes | 18 | ED25519, MLDSA, UNSAFE | Wrap ML-DSA private keys (4032 B) alongside Ed25519 |
| 2 | `ops/node_install.rs` | 595 | EXTEND | yes | 9 | ED25519, MLKEM, MLDSA | Generate 4 keypairs; stake proof; descriptor publication |
| 3 | `path/guard.rs` | 2,015 | EXTEND | yes | 27 | ED25519, MLKEM, MLDSA, PRIVACY-LVL | 2 primary / 4 total, 60-day lifetime, mutual diversity in guard set |
| 3 | `path/reputation.rs` | 349 | KEEP | — | — | ED25519, MLKEM | Sound as-is; wire scores into consensus weighting |
| 4 | `transports/bridge.rs` | 200 | NEW | yes | 3 | ED25519, MLDSA | DirAuth-signed bridge records, offline-verifiable |
| 4 | `transports/quic_transport.rs` | 150 | NEW | yes | 3 | — | QUIC datagram transport on 443 |
| 4 | `transports/transport.rs` | 725 | REFACTOR | yes | 16 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL | Formal ZeroTransport trait; hop-1 scope enforced; OBFS hardening |
| 4 | `transports/tls_transport.rs` | 495 | EXTEND | yes | 1 | — | Constant-size record packing so cell count is not observable |
| 4 | `client_runtime/nat.rs` | 60 | KEEP | — | — | — | STUN/keepalive unchanged |
| 5 | `loop_traffic.rs` | new | NEW | — | — | — | LOOP cell generation, exit turnaround, client verification, loss alerting |
| 5 | `shaper.rs` | new | NEW | — | — | — | Link-level constant-rate scheduler + rate ladder + 60 s change floor |
| 5 | `path/privacy.rs` | 473 | REWRITE | yes | 2 | PRIVACY-LVL | L1/L2/L3 + hop presets; remove per-circuit cover; mix delay default 0 |
| 6 | `credential.rs` | new | NEW | — | — | — | Token store, batch fetch, epoch rotation, spend |
| 6 | `identity/admission.rs` | 64 | DELETE | — | — | — | Static shared tokens replaced by unlinkable blind-RSA credentials |
| 7 | `discovery/dht.rs` | 903 | EXTEND | yes | 5 | BLAKE2, ED25519 | NodeId from ML-DSA pk; require consensus listing |
| 7 | `discovery/zero_dns.rs` | 1,239 | EXTEND | yes | 30 | BLAKE2, ED25519, MLKEM | Dual signatures, record renewal, consensus-listed DHT IDs |
| 7 | `hs/hidden_service.rs` | 547 | EXTEND | yes | 6 | BLAKE2, ED25519 | ML-DSA-65 signatures, shared-random blinding |
| 7 | `hs/hs_circuit.rs` | 485 | EXTEND | yes | 4 | ED25519, MLKEM, PRIVACY-LVL | Rebuild on v3 circuit primitives |
| 7 | `hs/hs_client.rs` | 239 | EXTEND | yes | 21 | BLAKE2 | Descriptor verification with dual signatures |
| 7 | `hs/intro_circuit.rs` | 320 | EXTEND | yes | 11 | ED25519, PRIVACY-LVL | Rebuild on v3 circuit primitives |
| 7 | `hs/intro_point.rs` | 206 | EXTEND | yes | 15 | BLAKE2 | Client proof-of-work under congestion |
| 7 | `hs/rendezvous.rs` | 290 | EXTEND | yes | 25 | BLAKE2 | Rebuild on v3 circuit primitives |
| 7 | `hs/rendezvous_circuit.rs` | 330 | EXTEND | yes | 9 | ED25519, PRIVACY-LVL | Rebuild on v3 circuit primitives |
| 7 | `legacy/tun_stack.rs` | 550 | EXTEND | — | — | — | Inner MTU 1220, MSS clamp, inner-segment reassembly |
| 7 | `relay/forwarder.rs` | 1,687 | EXTEND | yes | 48 | MLKEM, PRIVACY-LVL | Exit-side PMTUD + per-destination cache + inner segmentation + policy enforcement |
| 7 | `client_runtime/dns.rs` | 323 | KEEP | — | 4 | — | DoH proxy; verify kill switch covers it |
| 7 | `client_runtime/socks5.rs` | 1,065 | KEEP | yes | 15 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL, UNSAFE |  |
| 7 | `hs/hs_listener.rs` | 591 | KEEP | yes | 14 | CELL-1600, BLAKE2, ED25519, PRIVACY-LVL |  |
| 7 | `hs/hs_vanguard.rs` | 739 | KEEP | yes | 48 | ED25519, PRIVACY-LVL | L2=4 / L3=8 layout is correct |
| 8 | `settlement.rs` | new | NEW | — | — | — | Epoch settlement and payout computation |
| 8 | `ops/node_ops.rs` | 1,015 | REFACTOR | yes | 15 | MLKEM | Restrict metrics to the frozen health+transfer schema |
| 8 | `ops/accounting.rs` | 525 | EXTEND | — | — | — | RECEIPT cells, min(self, countersigned), sampling, ^0.8 curve, guards on capacity |
| 8 | `payments_bprime/accounting.rs` | 260 | EXTEND | — | — | — | RECEIPT cells, min(self, countersigned), sampling, ^0.8 curve, guards on capacity |
| 9 | `main.rs` | 1,948 | EXTEND | — | 3 | ED25519, PRIVACY-LVL | CLI surface for new subsystems |
| 9 | `ops/alpha_validation.rs` | 774 | EXTEND | — | — | CELL-1600, PAYLOAD-1024, ED25519, MLKEM, HARDCODED-IP, PRIVACY-LVL | Add v3 exit-criteria probes |
| 9 | `ops/release_signing.rs` | 134 | EXTEND | — | — | ED25519 | Dual-signature release manifests |
| 9 | `client_runtime/ipc.rs` | 233 | KEEP | — | — | ED25519, UNSAFE |  |
| 9 | `ops/release_manager.rs` | 447 | KEEP | yes | 1 | ED25519 |  |
| ? | `bprime_bridge.rs` | 471 | UNTRIAGED | yes | — | PAYLOAD-1024, ED25519, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `bprime_bridge/tests.rs` | 860 | UNTRIAGED | yes | 49 | PAYLOAD-1024, ED25519, MLKEM, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `client_runtime/stun.rs` | 133 | UNTRIAGED | — | 1 | — | Not in migration map — triage required |
| ? | `client_runtime/tun.rs` | 412 | UNTRIAGED | — | — | IP-LOG?, UNSAFE | Not in migration map — triage required |
| ? | `client_runtime/tun_windows.rs` | 998 | UNTRIAGED | — | — | IP-LOG?, UNSAFE | Not in migration map — triage required |
| ? | `dirauth/attribution.rs` | 271 | UNTRIAGED | yes | 2 | MLKEM | Not in migration map — triage required |
| ? | `dirauth/dev_admin_da.rs` | 619 | UNTRIAGED | yes | 36 | BLAKE2, ED25519, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `dirauth/dev_consensus_service.rs` | 200 | UNTRIAGED | yes | 5 | ED25519, MLDSA | Not in migration map — triage required |
| ? | `dirauth/dev_measure.rs` | 532 | UNTRIAGED | yes | 10 | ED25519, MLDSA | Not in migration map — triage required |
| ? | `dirauth/dev_pg5_config.rs` | 101 | UNTRIAGED | yes | 6 | — | Not in migration map — triage required |
| ? | `dirauth/dev_pg5_process.rs` | 3,656 | UNTRIAGED | yes | 208 | ED25519, MLDSA | Not in migration map — triage required |
| ? | `dirauth/dev_pg5_service.rs` | 1,406 | UNTRIAGED | yes | 87 | ED25519, MLDSA | Not in migration map — triage required |
| ? | `dirauth/dev_trust_anchor.rs` | 856 | UNTRIAGED | yes | 26 | BLAKE2, ED25519, MLKEM, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `dirauth/intake.rs` | 66 | UNTRIAGED | yes | 4 | MLKEM, PRIVACY-LVL | Not in migration map — triage required |
| ? | `dirauth/mod.rs` | 40 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `dirauth/observation.rs` | 268 | UNTRIAGED | yes | 18 | — | Not in migration map — triage required |
| ? | `dirauth/relay_admission.rs` | 288 | UNTRIAGED | yes | 7 | BLAKE2 | Not in migration map — triage required |
| ? | `dirauth/trust.rs` | 146 | UNTRIAGED | yes | — | ED25519, MLDSA | Not in migration map — triage required |
| ? | `dirauth/verify.rs` | 356 | UNTRIAGED | yes | 27 | ED25519, MLDSA | Not in migration map — triage required |
| ? | `hs/hs_control.rs` | 307 | UNTRIAGED | yes | 8 | — | Not in migration map — triage required |
| ? | `hs/hs_crypto.rs` | 65 | UNTRIAGED | yes | 4 | BLAKE2 | Not in migration map — triage required |
| ? | `hs/hs_relay.rs` | 1,087 | UNTRIAGED | yes | 65 | PRIVACY-LVL | Not in migration map — triage required |
| ? | `hs/hs_relay_v3.rs` | 482 | UNTRIAGED | yes | 13 | — | Not in migration map — triage required |
| ? | `hs/hs_v3.rs` | 263 | UNTRIAGED | yes | 9 | BLAKE2, ED25519, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `identity/descriptor.rs` | 505 | UNTRIAGED | yes | 35 | BLAKE2, ED25519, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `identity/identity.rs` | 209 | UNTRIAGED | yes | 6 | BLAKE2, ED25519, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `identity/relay_publish.rs` | 192 | UNTRIAGED | yes | 8 | ED25519, MLKEM, MLDSA, PRIVACY-LVL, UNSAFE | Not in migration map — triage required |
| ? | `ip_pkt.rs` | 360 | UNTRIAGED | — | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `legacy/onion_build.rs` | 17 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `legacy/vpn.rs` | 391 | UNTRIAGED | yes | 13 | ED25519, MLKEM, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `level_tests.rs` | 263 | UNTRIAGED | yes | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `lib.rs` | 157 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `obs.rs` | 549 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `ops/metrics.rs` | 327 | UNTRIAGED | yes | — | MLKEM | Not in migration map — triage required |
| ? | `ops/network_status.rs` | 222 | UNTRIAGED | yes | 2 | — | Not in migration map — triage required |
| ? | `ops/network_validation.rs` | 538 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `ops/node_monitor.rs` | 365 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `ops/operational_monitor.rs` | 843 | UNTRIAGED | — | — | CELL-1600, PAYLOAD-1024, PRIVACY-LVL | Not in migration map — triage required |
| ? | `path/net_prefix.rs` | 197 | UNTRIAGED | yes | 20 | HARDCODED-IP | Not in migration map — triage required |
| ? | `path/path_selection.rs` | 603 | UNTRIAGED | — | 1 | ED25519, MLKEM, MLDSA, HARDCODED-IP, PRIVACY-LVL | Not in migration map — triage required |
| ? | `path/traffic_shaping.rs` | 320 | UNTRIAGED | yes | 1 | PRIVACY-LVL | Not in migration map — triage required |
| ? | `payments_bprime/acceptance.rs` | 47 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `payments_bprime/concurrency.rs` | 159 | UNTRIAGED | — | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `payments_bprime/denomination.rs` | 10 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `payments_bprime/guard_binding.rs` | 77 | UNTRIAGED | yes | 1 | BLAKE2, ED25519, MLDSA | Not in migration map — triage required |
| ? | `payments_bprime/identity.rs` | 100 | UNTRIAGED | — | 3 | ED25519, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `payments_bprime/increment.rs` | 59 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `payments_bprime/mod.rs` | 18 | UNTRIAGED | yes | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `payments_bprime/persistence.rs` | 507 | UNTRIAGED | yes | — | ED25519, MLDSA | Not in migration map — triage required |
| ? | `payments_bprime/pipeline.rs` | 86 | UNTRIAGED | — | 1 | — | Not in migration map — triage required |
| ? | `payments_bprime/quality.rs` | 90 | UNTRIAGED | yes | — | ED25519, MLDSA | Not in migration map — triage required |
| ? | `payments_bprime/recovery.rs` | 220 | UNTRIAGED | — | — | ED25519, MLDSA | Not in migration map — triage required |
| ? | `payments_bprime/redemption.rs` | 18 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `payments_bprime/retention.rs` | 170 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `payments_bprime/tests.rs` | 3,943 | UNTRIAGED | yes | 132 | ED25519, MLDSA, PRIVACY-LVL | Not in migration map — triage required |
| ? | `payments_bprime/treasury.rs` | 39 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `payments_bprime/version.rs` | 92 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `relay/circuit.rs` | 842 | UNTRIAGED | yes | 32 | — | Not in migration map — triage required |
| ? | `relay/mix_local.rs` | 33 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `relay/node_loop.rs` | 4,012 | UNTRIAGED | yes | 100 | PAYLOAD-1024, BLAKE2, ED25519, MLKEM, MLDSA, HARDCODED-IP, PRIVACY-LVL, IP-LOG? | Not in migration map — triage required |
| ? | `relay/reply.rs` | 115 | UNTRIAGED | yes | 2 | — | Not in migration map — triage required |
| ? | `transports/morphing.rs` | 470 | UNTRIAGED | yes | 6 | PAYLOAD-1024, ED25519 | Not in migration map — triage required |
| ? | `transports/transport_selector.rs` | 225 | UNTRIAGED | yes | 2 | — | Not in migration map — triage required |
| ? | `url_validation.rs` | 126 | UNTRIAGED | yes | — | — | Not in migration map — triage required |
| ? | `v3/bwd_reassembly.rs` | 186 | UNTRIAGED | yes | 1 | — | Not in migration map — triage required |
| ? | `v3/circuit_control.rs` | 517 | UNTRIAGED | yes | 31 | PAYLOAD-1024, BLAKE2, PRIVACY-LVL | Not in migration map — triage required |
| ? | `v3/consensus_fetch.rs` | 398 | UNTRIAGED | yes | 37 | — | Not in migration map — triage required |
| ? | `v3/consensus_index.rs` | 128 | UNTRIAGED | yes | 6 | ED25519, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `v3/consensus_params.rs` | 99 | UNTRIAGED | yes | — | PRIVACY-LVL | Not in migration map — triage required |
| ? | `v3/epoch.rs` | 498 | UNTRIAGED | yes | 20 | PRIVACY-LVL | Not in migration map — triage required |
| ? | `v3/handshake_codec.rs` | 609 | UNTRIAGED | yes | 77 | PAYLOAD-1024, BLAKE2, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `v3/handshake_engine.rs` | 678 | UNTRIAGED | yes | 51 | MLKEM | Not in migration map — triage required |
| ? | `v3/handshake_runtime.rs` | 800 | UNTRIAGED | yes | 49 | PAYLOAD-1024, BLAKE2, ED25519, MLKEM, MLDSA | Not in migration map — triage required |
| ? | `v3/mtu.rs` | 624 | UNTRIAGED | yes | 6 | PAYLOAD-1024 | Not in migration map — triage required |
| ? | `v3/retry.rs` | 247 | UNTRIAGED | yes | 18 | BLAKE2 | Not in migration map — triage required |
| ? | `v3/wire_cell.rs` | 1,671 | UNTRIAGED | yes | 100 | PAYLOAD-1024, BLAKE2, ED25519, MLDSA | Not in migration map — triage required |
| ? | `zdil/aggregation.rs` | 293 | UNTRIAGED | — | 2 | BLAKE2 | Not in migration map — triage required |
| ? | `zdil/canary.rs` | 448 | UNTRIAGED | — | 13 | — | Not in migration map — triage required |
| ? | `zdil/delta.rs` | 369 | UNTRIAGED | — | — | MLDSA | Not in migration map — triage required |
| ? | `zdil/memory.rs` | 428 | UNTRIAGED | yes | 20 | — | Not in migration map — triage required |
| ? | `zdil/mod.rs` | 55 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `zdil/params.rs` | 336 | UNTRIAGED | — | 5 | — | Not in migration map — triage required |
| ? | `zdil/privacy_filter.rs` | 603 | UNTRIAGED | yes | 5 | — | Not in migration map — triage required |
| ? | `zdil/ring_buffer.rs` | 263 | UNTRIAGED | yes | 4 | — | Not in migration map — triage required |
| ? | `zdil/sync.rs` | 288 | UNTRIAGED | — | — | — | Not in migration map — triage required |
| ? | `zdil/types.rs` | 557 | UNTRIAGED | yes | 7 | MLDSA | Not in migration map — triage required |

---

**Panics column** counts `.unwrap()` / `.expect(` occurrences. These are forbidden on packet hot paths — a panic in a relay's forwarding loop is a remote denial of service.

**IP-LOG?** is a heuristic, not a finding. Every hit needs a human read against architecture section 15.2 (prohibited metrics).

