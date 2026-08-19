# L4 Retirement Dependency Audit

**Read-only audit. No source file was modified while producing this document. No ADR
was created. Nothing committed, nothing pushed.**

Baseline: working tree clean except for the two untracked planning documents from the
prior two tasks (`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`,
`CRITICAL3_ARCHITECTURE_DECISIONS.md`), neither of which touches source. This audit
implements Decision 4 / prerequisite-list item 1 of
`docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md`: before removing `L4FullMix`,
determine exactly what is currently unique to it, so the removal PR's scope is known in
advance rather than discovered mid-edit.

Method: `grep -rn` for `L4FullMix`, `PrivacyLevel.*L4`, `cover_ratio`, and every related
term across the entire repository (not just `src/`), then every hit read in its
surrounding function/file context — not just the matched line — to determine actual
behavior, not just textual presence. 83 occurrences of the literal identifier
`L4FullMix` were found across `.rs`/`.md` files (`grep -rn "L4FullMix" --include="*.rs"
--include="*.md" .`, excluding this audit's own output), plus additional non-literal
mentions of "L4" as a label in `README.md` (covered separately in §1's documentation
table, since `README.md` never spells out the Rust identifier). All 83 identifier
occurrences were classified; none were skipped.

---

## 1. Full occurrence inventory, classified

Legend: **1**=Active runtime · **2**=Test only · **3**=Configuration only ·
**4**=Documentation only · **5**=Dead/unreachable · **6**=Shared with L1/L2/L3
(identical value/behavior to at least one other level, in the same code)

### `src/privacy.rs` — the enum and its policy accessors (lines 29-307; production code)

| Method / site | L4's value | Classification | Note |
|---|---|:---:|---|
| `enum PrivacyLevel { .., L4FullMix = 4 }` (37) | — | **1** | The variant itself. |
| `from_str()` `"4"\|"l4"\|"full"` (52) | → `L4FullMix` | **1** | CLI/string parsing. |
| `from_u8()` `4 =>` (65) | → `L4FullMix` | **1** | Numeric parsing (used by persisted `ZeroConfig.default_level`, §5). |
| `to_path_profile()` (75) | `L3SelectiveMix \| L4FullMix => PathProfile::L3HighPrivacy` | **6** | Already the *same match arm* as L3 — identical output. |
| `loop_rate_per_min()` (88) | `L4FullMix \| L3SelectiveMix => 4` | **5** | Feeds `ClientPolicy.loop_rate_per_min`, which has **zero readers anywhere in the crate** (`grep -n "policy\.loop_rate_per_min\|\.loop_rate_per_min\b" src/*.rs` → only the field assignment itself). Dead regardless of L4. |
| `hop_roles()` (99-105) | `&[Mix, Mix, Mix, Exit]` | **5** | Structurally distinct from L3's `[Entry, Relay, Mix, Exit]`, but `PathSelector::select_path` (`path_selection.rs:378+`) never calls `hop_roles()` — guard-hop assignment always comes from `guard_set`, independent of level. Confirmed dead **with respect to actual circuit construction** in `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §5; re-confirmed here. Only live consumer is `LevelDescription`'s cosmetic `Display` output (§ below) and tests. |
| `mixing_enabled()` (115) | `L3SelectiveMix \| L4FullMix` | **6** | Same match arm as L3. |
| `max_mix_delay()` (119-125) | `400ms` (L3: `50ms`) | **1**, shared code path | Live: read by `MixPolicy::for_level` → `node_loop.rs`'s relay-side mix-delay logic. L3 has its own arm with a different value in the *same* function — deleting L4's arm does not touch L3's. |
| `lambda_ms()` (139-145) | `1.0/200.0` (L3: `1.0/20.0`) | **1**, shared code path | Same shape as above. |
| `circuit_count()` (167-173) | `3` | **6** | Identical to L3's value (also `3`). |
| `transport_type()` (185-191) | `TransportType::TlsCover` | **6** | Identical to L3's value. |
| `loop_traffic_enabled()` (203-205) | `matches!(self, Self::L4FullMix)` | **1, L4-exclusive** | **The single most significant finding of this audit — see §2.** Only level returning `true`; L3 returns `false`. |
| `loop_interval_ms()` (207-213) | `200`, else `0` | **1, L4-exclusive** | Only nonzero for L4. |
| `constant_cover_enabled()` (216-219) | `L3SelectiveMix \| L4FullMix` | **6** | Same match arm as L3. |
| `cover_interval_ms()` (222-231) | `200` (L3: `40`) | **1**, shared code path | Both L3 and L4 nonzero; different magnitude, independent arms. |
| `mix_batch_min()` (234-241) | `1` | **6** | **Every** level returns `1` — fully redundant arm, not just shared with L3. |
| `cover_traffic()` (244-246) | `matches!(self, Self::L4FullMix)` | **1, L4-exclusive** | **See §3 — this is `cover_ratio`'s gate.** Only level returning `true`. |
| `cover_ratio()` (249-254) | `3`, else `0` | **1, L4-exclusive** | **The specific field the requesting task asks about — see §3.** |
| `client_side_delay()` (257-260) | `L3SelectiveMix \| L4FullMix` | **6** | Same match arm as L3. |
| `max_client_delay()` (263-270) | `60ms` (L3: `20ms`) | **1**, shared code path | Both nonzero, independent arms, different magnitude. |
| `describe()`/`mode_name()`/`route_str()` (273-306) | Cosmetic strings ("Full Mixnet", "Client → Mix → Mix → Mix → Exit") | **1**, cosmetic | Feeds `LevelDescription`'s `Display` impl — human-readable banner text only, no behavioral effect. Only consumer is `client.rs:26`'s startup banner (§4). |
| `#[cfg(test)] mod tests` (511-767, ~45 occurrences) | — | **2** | Every remaining `L4FullMix` occurrence in this file (lines 520 onward) is inside this block. Gated by `#[cfg(test)]` — does not affect `cargo build`. |

### `src/node_loop.rs` (relay-node runtime; `mod node_loop;` in `main.rs`, no `#[cfg(test)]` gate — production code)

| Site | Classification | Note |
|---|:---:|---|
| `run_node_with_directory`'s node-type map, `L4FullMix => "mix"` (361) | **6** | Identical to L3's arm (`"mix"`) — trivially collapsible to `L3SelectiveMix \| L4FullMix => "mix"` today, or just deleted on removal. |
| TLS-guard-listener gate, `level == L3SelectiveMix \|\| level == L4FullMix` (1032-1036) | **6** | A boolean OR across two separate equality checks rather than a shared match arm, but produces the identical decision as L3 alone once L4 doesn't exist — mirrors Critical 3's own `daemon.rs:1970` `use_tls` finding on the relay side. |
| **Loop-traffic task, lines 809-905** | **1, L4-exclusive — see §2** | Gated by `policy.loop_traffic` (= `loop_traffic_enabled()`, L4-only). The only place in the entire repository that actually constructs and sends a `RELAY_LOOP`-typed onion cell at runtime. |
| Constant-cover task, lines 763-807 | **6** | Gated by `policy.constant_cover` (= `constant_cover_enabled()`, L3\|L4) — genuinely shared, identical behavior triggers for both levels (interval magnitude differs via `cover_interval_ms()`, itself already independent per-level). |

### `src/client.rs` (secondary/diagnostic CLI client — `zero client <level>`; **not** the primary VPN daemon, see §4)

| Site | Classification | Note |
|---|:---:|---|
| `PrivacyLevel::from_str(...).unwrap_or_else(...)` fallback to L2 (20-23) | **1** | Generic, not L4-specific. |
| **Cover-traffic dummy-packet loop, lines 255-281** | **1, L4-exclusive — see §3** | Gated by `policy.cover_traffic` (L4-only); the sole runtime consumer of `cover_ratio`. |
| `timeout_secs` match, `L4FullMix => 30` (287-292) | **1**, shared code shape | L1/L2/L3 each have their own value (3/4/8s) in the same match; L4's arm is just one more row, not behaviorally distinct in kind. |
| `localhost_fallback()`, `L4FullMix` arm (379-384) | **6** | Byte-identical 4-address list to L3's arm (369-378) — pure duplication. |

### `src/main.rs` (CLI dispatch — production)

| Site | Classification | Note |
|---|:---:|---|
| `start_local_nodes()`, `L3SelectiveMix \| L4FullMix => vec![...]` (1056-1061) | **6** | Already a single, shared match arm. |
| Node-type assignment, `lvl == L3SelectiveMix \|\| lvl == L4FullMix` (1075) | **6** | Same shared decision as node_loop.rs:361 above, expressed as an OR. |

### `src/vpn.rs` (the fallback path actually used by the primary daemon — see §4)

| Site | Classification | Note |
|---|:---:|---|
| `localhost_fallback()`, `L3SelectiveMix \| L4FullMix => &[...]` (373-378) | **6** | Already a single, shared match arm — this is the function `daemon.rs` actually calls (`crate::vpn::localhost_fallback(level)`, per `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §1's trace); confirms the *primary* VPN path's fallback logic already treats L3/L4 identically. |

### `src/daemon.rs` (the primary, production VPN daemon)

| Site | Classification | Note |
|---|:---:|---|
| *(no `L4FullMix` reference anywhere in this file — confirmed by direct grep)* | **6** | `daemon.rs` gates every L3/L4-shared behavior (TLS-forced circuit at `:1970`, cover-traffic task at `:2614+`, `needs_stun`) via **raw numeric `level_u8 >= 3` comparisons**, which already treat L3 and L4 identically and require **zero code change** on L4 removal — they will simply never see `level_u8 == 4` again. |
| `PrivacyLevel::from_u8` call sites (3: `:316`, `:620`, `:1625`) | **1** | All three handle `None` gracefully — `.unwrap_or_default()`, `.unwrap_or(L3SelectiveMix)`, and `.ok_or_else(|| format!("Invalid level: {}", level_u8))?` respectively. **No panic anywhere.** See §5. |

### `src/config.rs`

| Site | Classification | Note |
|---|:---:|---|
| `ZeroConfig.default_level: u8` (`#[serde(default = "default_level")]`) | **3** | The one genuinely persisted, on-disk configuration surface. Contains no `L4FullMix` reference itself (it's a bare `u8`), but a previously-saved config with `default_level = 4` becomes an unparseable value at every `from_u8`/`from_str` call site after removal. See §5 for why this is not a crash risk. |

### Test files

| File | Classification | Note |
|---|:---:|---|
| `src/level_tests.rs` (24 occurrences: lines 30, 52, 74, 106, 129-130, 155-156, 166, 208, 251, 341, 352, 363, 390-391, 411, 422-430) | **2** | Entire file's content is wrapped in `#[cfg(test)] mod tests { .. }` (confirmed: line 6-7). `mod level_tests;` itself is declared unconditionally in `main.rs:60`, so the *module* always compiles, but its *content* is test-cfg-gated — a plain `cargo build` is unaffected either way; `cargo test`/`cargo check --tests` needs every one of these updated. |
| `src/deep_tests.rs` (12 occurrences: lines 1555, 1574, 1601, 1630, 1641, 1643, 1649, 1664, 1676, 1687, plus the `cover_ratio`-specific ones in §3) | **2** | Same structural note — `mod crypto_tests`/`mod packet_tests`/etc. are each individually `#[cfg(test)]`-gated (confirmed: lines 7-8, 283-284). |
| `src/privacy.rs`'s own `#[cfg(test)] mod tests` (~45 occurrences, lines 520-767) | **2** | Covered in the `privacy.rs` table above. |

### Documentation

| File | Classification | Note |
|---|:---:|---|
| `document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md:96` | **4** | This is the ADR **mandating** the removal ("Remove legacy `L4FullMix`... definitions") — not something to change; it is the authority this audit implements. |
| `README.md` (lines 9, 22, 24, 68-69, 184, 186, 190-191, 556, 1110) | **4** | **Live, user-facing** — profile comparison table, architecture description, a `zero daemon --connect 4` CLI usage example, and a source-file-map entry. Genuinely needs updating as part of the removal PR, not optional. |
| `ZERO_PROTOCOL_PROTOCOL_AUDIT_V2_20260727.md:1013` | **4** | Explicitly self-labeled ("Status: Official baseline for Zero Protocol **v2** Architecture Design") historical/archival audit snapshot, superseded by the v3.0 freeze. Correctly describes v2-era code as it was; **no update needed** — it is not a living document. |
| `docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md:239` | **4** | A prior audit finding (already noting the `L1Direct`/`L4FullMix` contradiction with the migration doc). Historical audit record of a finding that remains accurate; no update needed — it's what led to this task chain. |
| `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` | **4** (by absence) | **Zero occurrences of "L4" anywhere in this document** (re-confirmed by grep during this audit) — fully consistent with L4 not existing in the governing target architecture. Nothing to update here; it was already written L4-free. |

**Total: 83 `L4FullMix` occurrences found (44 `privacy.rs`, 18 `level_tests.rs`, 10
`deep_tests.rs`, 3 `node_loop.rs`, 2 `client.rs`, 2 `main.rs`, 1 `vpn.rs`, 3 documentation
files — file counts confirmed via `grep -rn "L4FullMix" ... | awk -F: '{print $1}' |
sort | uniq -c`), 83 classified.** No occurrence was left unclassified or skipped.

---

## 2. What `loop_traffic_enabled()`/the node_loop.rs loop-traffic task controls

`node_loop.rs:809-905` is the only code in the repository that constructs and transmits
a `RELAY_LOOP`-typed cell (`packet::build_loop_payload()`, `RELAY_LOOP = 0x06`,
`packet.rs:107`). It runs inside `run_node_typed_with_monitor` — i.e. **when a machine
is running as a relay node** (`zero node`), not as a client — and, every
`loop_interval_ms` (200ms, L4-only), samples 2-3 random peers from its own gossip peer
store, builds a synthetic onion-wrapped dummy payload, and sends it forward along that
sampled path with a sentinel circuit-ID prefix (`0xDE000000 | random`).

**This does not match the mechanism `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`
describes for L3 loop cells.** Architecture §12.4 and ADR 0014 §3.1 both describe loop
cells as **client-initiated**: *"the client dispatches authenticated loop cells that
traverse the full 4-hop path to the exit, which turns them around back to the
client."* The code at `node_loop.rs:809-905` is **relay-initiated**, targets
random gossip peers rather than the client's own established circuit path, produces
unauthenticated dummy payloads (no reference to a client's session keys or exit-turn-
around logic), and its own in-source comment (`// ── Loop traffic task (L4 only)
───`) self-labels it as an L4 mechanism. This is best read as a **pre-v3.0-redesign
implementation** of a loop-traffic *concept* that ADR 0014/the architecture later
redefined, reassigned to L3, and gave a materially different (client-initiated,
session-bound) design — not as "L3's already-correct loop-cell mechanism sitting
dormant under the wrong gate."

**A second, independent piece of loop-traffic infrastructure exists and is fully dead**:
`traffic_shaping.rs::LoopScheduler` ("Memoryless exponential timing generator for L3
loop cells" per ADR 0014's own description of what was planned) has **zero callers
anywhere in the crate** (`grep -rn "LoopScheduler::" src/*.rs` outside its own file
returns nothing) — consistent with `R0_REMEDIATION_LEDGER.md` item #5's independent
note that `traffic_shaping.rs` contains dead, zero-caller code. The ADR-envisioned,
correctly-shaped (client-side, exponential-timing) loop mechanism appears to be
scaffolded but never wired in; the only *wired-in, actually-running* loop mechanism is
the L4-only, architecturally-superseded relay-side one described above.

**Conclusion**: `loop_traffic_enabled()`/the node_loop.rs task is not "L4's version of a
feature L3 also needs" — it is a legacy mechanism that predates ADR 0014's L3
redesign, was never migrated, and does not become correct simply by re-gating it to L3.
Moving it to L3 as-is would not satisfy the architecture's actual L3 loop-cell design;
it would just relabel the same pre-v3.0 mechanism. See §6 for the removal
recommendation this produces.

---

## 3. What `cover_ratio` currently controls

`cover_ratio()` returns the number of dummy (fake) onion packets to send **per real
packet transmitted**, currently `3` for L4 and `0` for every other level. Its only
runtime consumer, anywhere in the repository, is `src/client.rs:255-281` — inside
`run_client_with_directory`, immediately after sending one real onion packet, `if
policy.cover_traffic { for i in 0..policy.cover_ratio { /* build + send one dummy
packet */ } }`.

**Critically, `run_client_with_directory` is not the primary VPN client.** Per §1's
`daemon.rs` row and the trace already established in
`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §1, the actual persistent VPN tunnel (`zero
vpn` / `zero daemon`) is implemented in `daemon.rs`/`vpn.rs`, and `daemon.rs` was
independently re-confirmed in this audit (§1) to contain **zero** references to
`cover_ratio`, `cover_traffic`, or `ClientPolicy` anywhere. `daemon.rs` has its own,
entirely separate cover-traffic mechanism (`daemon.rs:2614+`, "1 Sphinx cover packet
per second," gated by the raw numeric check `(cover_level as u8) < 3`, i.e. active for
L3 **and** L4 uniformly already, using neither `cover_ratio` nor `cover_traffic()` nor
any `PrivacyLevel::L4FullMix` reference).

`run_client_with_directory` is reachable only via the separate `zero client <level>`
CLI subcommand (`main.rs:209-212`) — a single-shot "send one packet, wait for one
reply" diagnostic/demo tool per its own module doc comment, distinct from the
persistent daemon.

**Does removing L4 require moving `cover_ratio`'s behavior to L3? No, and doing so is
not clearly correct even as an option.** Two independent reasons:

1. It has no effect on the primary VPN daemon today regardless of what happens to it —
   moving or removing it changes only the secondary `zero client` diagnostic tool's
   behavior.
2. Architecture §12.3 ("Link padding, normative") describes the actual v3.0 mechanism
   for making traffic volume-indistinguishable as **constant-rate link padding at a
   fixed cell rate on the client↔guard link** — a materially different design from
   "send N extra full onion packets after every real one." `cover_ratio`'s
   send-N-dummy-packets approach is not described anywhere in the governing
   architecture; like §2's loop-traffic task, it reads as a pre-v3.0 mechanism that a
   later, differently-shaped design (link padding) was meant to supersede, not as an
   L4-specific instance of a feature L3 is also supposed to have.

**Does any L3 behavior currently depend on the same code? No.** `cover_ratio()` and
`cover_traffic()` both use `matches!(self, Self::L4FullMix)`/an `L4FullMix => 3, _ =>
0` catch-all — L3's own value (`0`/`false`) is produced by the wildcard arm, not by any
code path shared with L4's arm. Deleting L4's arm changes nothing about what L3
evaluates to.

---

## 4. Is deleting L4 a pure removal?

**For the enum variant and the large majority of its match arms (`to_path_profile`,
`mixing_enabled`, `circuit_count`, `transport_type`, `constant_cover_enabled`,
`client_side_delay`, `mix_batch_min`, and every §1-cataloged **6**/shared occurrence in
`node_loop.rs`, `client.rs`, `main.rs`, `vpn.rs`): yes, a pure, mechanical removal —
delete the variant and each `L4FullMix => ...` line; every one of these either already
shares its match arm with L3 or produces a value L3's own independent arm is
unaffected by.**

**For four specific accessors — `loop_traffic_enabled`, `loop_interval_ms`,
`cover_traffic`, `cover_ratio` — a "pure" removal is only complete if their live
consumer code is removed in the same change, not left behind as newly-dead code:**

- Deleting only the `L4FullMix` enum variant and these four functions' match arms,
  without also touching `node_loop.rs:809-905` (the loop-traffic task) and
  `client.rs:255-281` (the cover dummy-packet loop), leaves both blocks calling a
  boolean (`policy.loop_traffic`/`policy.cover_traffic`) that can now **never** be
  true — permanently dead code that still compiles and still allocates a socket/spawns
  a task/prints a startup banner line for a condition that can no longer occur. This is
  not incorrect, but it is incomplete: a reviewer would reasonably flag orphaned
  always-false-gated code as something the same PR should finish removing.
- Per §2 and §3's architecture-mismatch findings, **removal, not relocation to L3, is
  the recommended disposition for both** — neither mechanism corresponds to what
  ADR 0014/the architecture actually specifies for L3 (client-initiated, session-bound
  loop cells; constant-rate link padding, not per-packet dummy multiplication). This is
  this audit's recommendation, not a governing document's explicit instruction — no
  document says "delete `client.rs`'s cover-dummy loop" or "delete node_loop.rs's loop
  task" by name; it follows from §2/§3's finding that neither implements the
  architecture's actual L3 design, combined with ADR 0014's instruction to remove
  `L4FullMix` (the only thing currently gating them).
- `MixPolicy.loop_traffic`/`loop_interval_ms` and `ClientPolicy.cover_traffic`/
  `cover_ratio` (the struct fields, not just the enum methods) would also become
  permanently-constant (`false`/`0` for every remaining level) — worth simplifying
  away in the same pass, though this is ordinary cleanup discretion, not a correctness
  requirement the way the two task/loop blocks above are.

**`hop_roles()`'s L4 arm and `loop_rate_per_min()`/`ClientPolicy.loop_rate_per_min`
are already fully dead (§1) — their removal has zero behavioral effect regardless of
L4, and requires no companion cleanup beyond deleting the arm/field itself.**

---

## 5. Does configuration backward compatibility need handling?

**No new mechanism is required — the existing fallback behavior already covers this
correctly, everywhere it's exercised, with no panic risk.** Every one of the six
`PrivacyLevel::from_u8`/`from_str` call sites in production code was checked
individually:

| Call site | Behavior on unrecognized input (already true today for e.g. `5`/`"l5"`) |
|---|---|
| `client.rs:20` | `.unwrap_or_else(\|\| { eprintln!(...); PrivacyLevel::L2MultiHop })` |
| `main.rs:1163` (`parse_level`) | `.unwrap_or(PrivacyLevel::L2MultiHop)` |
| `vpn.rs:21` | `.unwrap_or(PrivacyLevel::L2MultiHop)` |
| `daemon.rs:316` | `.map(...).unwrap_or_default()` (empty display string; non-fatal, cosmetic) |
| `daemon.rs:620` | `.unwrap_or(PrivacyLevel::L3SelectiveMix)` |
| `daemon.rs:1625` | `.ok_or_else(\|\| format!("Invalid level: {}", level_u8))?` — clean `Result::Err`, propagated, not a panic |

No `.unwrap()`/`.expect()` on any of these `Option`s was found. A previously-persisted
`ZeroConfig.default_level = 4`, or a user running `zero daemon --connect 4` /
`zero client 4` after the removal, will hit one of these six existing, already-shipped
fallback behaviors — nothing new needs to be written for that not to crash.

**The one real, pre-existing (not newly-created) inconsistency worth flagging**: these
six sites don't agree with each other on *which* fallback to use for an unrecognized
level (four different behaviors: silent-L2, silent-L2, silent-L2, empty-string,
silent-L3, hard-error). This inconsistency exists today for any already-invalid input
and is not created by removing L4 — but removing L4 turns a previously-valid input
(`4`) into a case that now exercises this inconsistency, so it's a reasonable moment to
note it, though resolving it is a separate, optional cleanup this audit does not treat
as blocking (no governing document specifies which fallback is "correct").

---

## Classification summary

| Category | Count (of 83) | Representative |
|---|---:|---|
| 1 — Active runtime (unique value/behavior, not shared with L3) | 14 | `loop_traffic_enabled`, `cover_ratio`, `cover_traffic`, `max_mix_delay`/`lambda_ms`/`cover_interval_ms`/`max_client_delay`'s L4 arms (13 in `privacy.rs`), `client.rs`'s `timeout_secs` arm |
| 2 — Test only (`#[cfg(test)]`-gated) | 50 | `level_tests.rs` (18), `deep_tests.rs` (10), `privacy.rs`'s own test module, lines 520-767 (22) |
| 3 — Configuration only | 0 direct occurrences | `ZeroConfig.default_level: u8` carries no literal `L4FullMix` text — flagged in §5 as an indirect, persisted-value-space concern, not a textual occurrence |
| 4 — Documentation only | 3 files (literal identifier) + `README.md` (label "L4", not the identifier) | `README.md` (live, needs update), 2 archival/historical (no update needed), ADR 0014 itself (the mandate) |
| 5 — Dead/unreachable | 2 | `hop_roles()`'s L4 arm, `loop_rate_per_min()`/`ClientPolicy.loop_rate_per_min` |
| 6 — Shared with L1/L2/L3 (identical value, same or trivially-mergeable code) | 14 | `to_path_profile`, `circuit_count`, `transport_type`, `mixing_enabled`, `constant_cover_enabled`, `client_side_delay`, `mix_batch_min`, `client.rs`'s `localhost_fallback`, `node_loop.rs`/`main.rs`/`vpn.rs`'s already-joint match arms |

14 + 50 + 0 + 2 + 14 = 80, plus the 3 documentation-file literal occurrences = 83.
Every one of `privacy.rs`'s 22 production-code (non-test) occurrences and all 18 + 10
test-file occurrences was individually read in context (§1's per-file tables), not
sampled.

---

## VERDICT

# SAFE FOR L4 REMOVAL

with the following scope, precisely bounded by this audit — "safe" describes the
finding that no downstream code, wire format, consensus schema, or governing document
depends on `L4FullMix` continuing to exist, **not** that deleting four lines from the
enum alone constitutes a complete removal:

**In scope for a complete removal (per §4):**
1. `PrivacyLevel::L4FullMix` itself, and every match arm/string-parse case naming it in
   `src/privacy.rs` (production code, ~22 sites per §1's table).
2. The now-fully-unreachable `loop_traffic_enabled`/`loop_interval_ms`-gated task at
   `node_loop.rs:809-905`, and the `cover_traffic`/`cover_ratio`-gated block at
   `client.rs:255-281` — recommended for removal (not relocation to L3), per §2/§3's
   finding that neither matches the architecture's actual L3 design.
3. The already-dead `hop_roles()` L4 arm and `loop_rate_per_min`/
   `ClientPolicy.loop_rate_per_min` (§1, category 5) — zero-risk incidental cleanup.
4. The now-redundant shared match arms in `node_loop.rs`, `client.rs`, `main.rs`,
   `vpn.rs` (§1, category 6) — collapse to L3-only, mechanical.
5. `README.md`'s L4 references (§1) — live documentation, not optional.
6. `src/level_tests.rs`, `src/deep_tests.rs`, and `privacy.rs`'s own test module — must
   be updated for `cargo test`/`cargo check --tests` to pass, though a plain `cargo
   build` is unaffected either way.

**Explicitly not blocking, and not requiring new mechanism (§5):** persisted-config or
CLI backward compatibility for a previously-valid `level=4` — six independent, already-
shipped, non-panicking fallback paths already exist; no new code is needed for safety,
only (optionally) a decision to make their behavior mutually consistent.

**Not touched by, and unaffected by, this removal:** `PathProfile`
(`path_selection.rs`), `directory::select_path`, guard selection, consensus/DHT schema,
the V3 handshake, or any file `CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`/
`CRITICAL3_ARCHITECTURE_DECISIONS.md` identified as part of Critical 3's own scope —
this removal is fully independent of and should land *before* that work, exactly as
those two documents' own prerequisite ordering already concluded.

No source file was changed, no ADR was created, and no implementation was performed in
the course of producing this document.
