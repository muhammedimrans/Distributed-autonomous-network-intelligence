# V3 Cover-Traffic No-Downgrade Remediation

**Baseline:** `17c435b` (`fix(reputation): classify V3 handshake failures`)
**Prior finding:** `docs/migration/FINAL_V3_PRODUCTION_READINESS_AUDIT.md` §4/§9 — the sole concrete blocker from the last read-only audit.

---

## 1. Root cause

`start_vpn`'s L3 cover-traffic task (`src/daemon.rs`, the block introduced by `// Cover traffic task — 1 Sphinx cover packet per second.`) selected a circuit by round-robin index and unconditionally built and sent a classical `SphinxPacket` wrapped in `MSG_SPHINX`, with **no `circ.is_v3_ready()` check** — unlike the two sibling traffic-emission sites in the same function (the outbound-forward path and the health-monitor ping task), which both explicitly branch on `circ.is_v3_ready()` before choosing between the V3 and classical mechanisms. Since `require_v3=true` at privacy level L3 guarantees every circuit in `core.circuits` is V3-only (the C3-5/6/7 dispatch guarantee: `require_v3` circuits are built exclusively via `build_one_circuit_v3`, which always produces `v3_ready: true`), this task would construct and transmit a classical `SphinxPacket`/`MSG_SPHINX` packet against a V3-only circuit's guard address once per second.

## 2. Existing cover-traffic flow (traced before any change)

- Spawned unconditionally inside `start_vpn` whenever the L3 cover-traffic block is reached; gated only on `cover_level as u8 >= 3` (the configured privacy level), independent of `require_v3`.
- 1-second warm-up, then a 1-second interval tick loop.
- Each tick: re-reads `core.circuits` fresh (`core.read().await`), computes `sphinx_idx` via round-robin over circuits `1..n` (mirroring the outbound task's selection), and fetches `circ = c.get(sphinx_idx)`.
- Builds a `RELAY_COVER` payload (`packet::build_cover_payload(0)`), pads it, wraps it via `crate::sphinx::path_to_sphinx_hops` + `crate::sphinx::build_sphinx_packet`, prefixes `MSG_SPHINX`, and sends over `circ.socket` or `circ.tls_write` (whichever the circuit uses).
- **User-visible:** yes, on the wire — a V3-only relay receiving this would fail to parse it as a `WireCell` (wrong version byte, not a valid `TransportHeader`) and silently drop it (fail-closed, no crash, no observable error response — `WireCell::parse` returns `Result`, no `.unwrap()`/`.expect()` in the packet-handling hot path, independently spot-checked). No functional break, but a genuine reachable classical-protocol wire emission.
- **Separate metrics/state:** none — the cover-traffic task has no counter, no `obs::event_*` call, unlike other traffic-emission sites in the file.
- **Equivalent V3-native mechanism:** investigated, none is wired into the live runtime (see §4).

## 3. Fix

One `continue`-guarded check added immediately after circuit selection, before any Sphinx-building call, in `src/daemon.rs`:

```rust
let circ = c.get(sphinx_idx);

// No-downgrade: a V3-ready circuit MUST NOT receive classical
// Sphinx cover traffic. No V3-native cover/padding mechanism
// is currently wired into the live runtime ...
if circ.is_v3_ready() {
    continue;
}

let first_addr = circ.path.hops[0].address;
```

This is the exact same gating pattern (`circ.is_v3_ready()`, checked per-tick against freshly-read circuit state) already used by the sibling outbound-forward and health-monitor-ping tasks in the same function — no new mechanism, no new config flag, no new wire format.

## 4. V3 behavior

**No V3-native cover mechanism was wired in — investigated and rejected, per the task's explicit fallback instruction, rather than assumed absent:**

- `ChaffGenerator::build_dummy_cell()` (`src/traffic_shaping.rs`, one of the Phase-6 modules) produces `CELL_TOTAL_LEN` bytes of pure `OsRng` randomness with a single marker byte set at offset 40 — it is **not** a real `WireCell` (no valid `TransportHeader.version`, no valid `header_mac`). A real V3 relay would fail `WireCell::parse`/MAC verification on it and drop it, identically to the original bug — using it would not have fixed anything, only swapped one malformed-cell source for another.
- `onion_fwd::build_client_forward_cell` (the mechanism the health-monitor ping already legitimately reuses for its ICMP loop-back probe) produces a genuine, MAC-valid, decryptable V3 cell — but its payload is exit-interpreted as real IP traffic for forwarding to the internet, with no cover-recognized code path at the exit. Routing a synthetic cover payload through it would mean either inventing new exit-side semantics (a new "this decrypted content means cover, drop silently" branch) or letting the exit attempt to forward garbage as if it were a real packet — both touch the TCP/UDP data plane, explicitly out of this fix's scope ("Do NOT modify... TCP/UDP return path").

Per the task's own instruction — *"If no V3-native mechanism exists: for V3-required circuits, suppress/skip the legacy cover packet rather than emitting legacy protocol traffic"* — the fix suppresses the cover packet for V3-ready circuits rather than substituting anything. **This means require_v3=true circuits currently receive no cover traffic at all during L3 operation** — a coverage gap for future work (see §10), not a defect of this fix, which was scoped narrowly to eliminating the legacy emission.

## 5. Non-V3 compatibility behavior

Fully preserved, byte-for-byte unchanged: `packet::build_cover_payload(0)`, `sphinx::path_to_sphinx_hops`, `sphinx::build_sphinx_packet`, the `MSG_SPHINX` prefix, and the `circ.socket`/`circ.tls_write` dual-path send are all untouched and still execute for any circuit that fails the new `is_v3_ready()` check — i.e., every classical (`require_v3=false`) circuit's cover-traffic behavior is identical to before this fix. Confirmed by test `non_v3_circuit_cover_behavior_is_unchanged` (§7).

## 6. No-downgrade proof

Full-tree search for `MSG_SPHINX`/`MSG_SPHINX_REPLY`/`SphinxPacket`/legacy handshake/health/cover/return references, classified:

| Reference | File | Classification |
|---|---|---|
| Cover-traffic task | `daemon.rs` (this fix) | **Fixed — now gated** |
| Health-monitor ping (non-V3 branch) | `daemon.rs:~638-640` | Classical compatibility — gated on `is_v3_ready()`, unchanged |
| Outbound classical-forward path | `daemon.rs:~2691-2708` | Classical compatibility — gated on `is_v3_ready()` (verified above the branch), unchanged, explicitly commented *"require_v3 traffic never reaches this code at all"* |
| `client::run_sphinx_demo` | `client.rs:510` | **Tests/diagnostic tooling** — a separate CLI subcommand (`Some("demo")`-style path in `main.rs`, spawns local test nodes and runs a manual Sphinx demo), entirely disjoint from the `Some("vpn")` subcommand that invokes `start_vpn`/`require_v3`. Not reachable from any require_v3=true VPN session |
| `MSG_SPHINX`/`MSG_SPHINX_REPLY` inbound handler arms | `node_loop.rs:2293-2431` | Receive-side compatibility for a mixed-mode network (relay-forwarding traffic it receives from classical peers) — not a self-initiated emission from a require_v3=true node; unreachable in an all-V3 deployment since no such peer would send it |
| `MSG_SPHINX_REPLY` exit-side NAT-table reply construction | `forwarder.rs:~720,843` | Classical compatibility — keyed via `e.reply_key`/`e.reply_to`, entries in the classical circuit/NAT reply table populated only for classical (Sphinx-handshake) circuits; V3 circuits use the separate, already-established `onion_bwd`/backward-`WireCell` mechanism (Runtime-4) for their return path, never this table. Out of this fix's scope to modify per the task's explicit rule (TCP/UDP return path) |
| `MSG_SPHINX_REPLY` | `hs_relay.rs:323` | Hidden-service frozen subsystem — explicitly out of scope, unrelated to `require_v3` |
| Comments/doc references (`daemon.rs`, `forwarder.rs`, `obs.rs`, `circuit.rs`, `deep_tests.rs`) | various | Documentation only |

**Structural proof (test `every_outbound_msg_sphinx_construction_site_in_daemon_is_gated`, §7):** exactly 3 outbound `MSG_SPHINX`-construction sites exist in `daemon.rs` — health-monitor ping, classical outbound-forward, and the cover-traffic task fixed here — and every one is now provably preceded by an `is_v3_ready()` gate within 3000 bytes of source. **`require_v3=true` → zero legacy protocol emission from any active circuit-traffic path in the daemon.**

## 7. Tests

Added `tests/v3_cover_traffic_no_downgrade_tests.rs` (`daemon.rs` is bin-only, so all 6 tests use the established structural/source-text verification technique, same as `sec_downgrade_02_privacy_log_tests.rs`/`runtime2_transcript_binding_tests.rs`):

| Test | Covers |
|---|---|
| `v3_ready_circuit_is_gated_before_any_sphinx_construction_in_cover_task` | Items 1/2 — the `is_v3_ready()` guard appears before both `build_sphinx_packet` and `MSG_SPHINX` construction |
| `non_v3_circuit_cover_behavior_is_unchanged` | Item 3 — every original classical cover-building call is still present, unmodified |
| `cover_task_does_not_invent_a_v3_native_substitute` | Item 4 — proves neither `ChaffGenerator::build_dummy_cell()` nor `onion_fwd::build_client_forward_cell()` was silently wired in as a substitute |
| `cover_task_re_evaluates_v3_readiness_every_tick_not_just_at_spawn` | Item 5 — the guard runs against freshly-read circuit state every tick, so post-rotation/rebuilt circuits are protected on the next tick |
| `health_monitor_ping_task_remains_gated_on_is_v3_ready` | Item 6 — regression guard confirming the sibling mechanism this fix was modeled on is untouched |
| `every_outbound_msg_sphinx_construction_site_in_daemon_is_gated` | Item 7 — structural no-downgrade proof across the full daemon traffic set (exactly 3 sites, all gated) |

Result: **6/6 pass.**

## 8. Build

| Check | Result | vs. `17c435b` baseline |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | Unchanged |
| `cargo check --bin zero` | **0 errors** | Unchanged — still 0, requirement met |
| `cargo build --bin zero` | Succeeds, `target/debug/zero` (171 MB ELF executable) produced | Unchanged, re-confirmed |
| `cargo test --all-targets` | Fails to build one pre-existing, unrelated ZDIL test target (this run: `phase1h_zdil_canary_tests`, 9 errors; non-deterministic which ZDIL file surfaces first, as previously documented) | Pre-existing, confirmed via zero `git diff` to any ZDIL file |
| `cargo clippy --all-targets --all-features -- -D warnings` | Fails: `lib` (143 errors), `lib test` (71 errors) — identical counts to every prior baseline this engagement has recorded | Pre-existing; grepped clippy output for the changed `daemon.rs` line range and the new test file — zero matches |

Regression matrix re-run fresh: Critical-1 13/13, Critical-2 10/10, C3-1 9/9, C3-2 18/18, C3-5/6/7 21/21, Runtime-2 10/10, Runtime-3 10/10, Runtime-4 18/18, Runtime-5 20/20, Hidden-Service Security 9/9, Hidden-Service Master 15/15, Handshake Reputation Policy 10/10 = **163/163**, plus the new 6/6 = **169/169 total, zero regressions**.

## 9. Legacy reachability

See §6's full table. Summary: **zero reachable legacy protocol emission from any `require_v3=true` circuit-traffic path** (normal forward traffic, health traffic, cover traffic, return traffic) — all confirmed by direct source inspection and the structural test suite, not assumption.

## 10. Remaining production blockers

None from this fix's scope. One **coverage gap, not a defect**, noted for future work: `require_v3=true` circuits at privacy level L3 now receive **no** cover traffic at all (suppressed rather than substituted, per §4's investigated absence of a safe V3-native mechanism) — a statistical/traffic-analysis-resistance property that classical L3 circuits still have and V3-only circuits currently lack. Implementing a genuine V3-native cover mechanism (a real, MAC-valid, exit-recognized `RELAY_COVER`-equivalent WireCell, analogous to how the health monitor's loop-back ICMP already proves the pattern works for round-trip probes) is a legitimate follow-up task, but was correctly out of scope here per the "do NOT invent a new V3 wire format" / "do not redesign V3" constraints.

All other areas from the last full audit (`FINAL_V3_PRODUCTION_READINESS_AUDIT.md`) remain unaffected and unchanged: build, handshake, crypto, WireCell, routing, mixing, TCP/UDP, replay, health, privacy, hidden services, reputation, ZDIL (pre-existing, out of scope), and the 5 `PRODUCT DECISION REQUIRED` dead-code clusters.

---

## FINAL STATUS

**BLOCKER RESOLVED**

The L3 cover-traffic task in `start_vpn` now gates on `circ.is_v3_ready()` before any classical Sphinx construction, using the exact same pattern already proven by its two sibling traffic-emission sites in the same function. No V3-native cover mechanism was invented or silently substituted — none exists in the wired runtime, confirmed by direct investigation, so the fix suppresses rather than replaces, per the task's own explicit fallback rule. `cargo check --bin zero` remains 0 errors; a real binary still builds. 169/169 tests pass (163 established + 6 new). Full-tree legacy reachability search confirms exactly 3 outbound `MSG_SPHINX` construction sites in `daemon.rs`, all now provably gated — `require_v3=true` implies zero legacy protocol emission across normal, health, cover, and return traffic.
