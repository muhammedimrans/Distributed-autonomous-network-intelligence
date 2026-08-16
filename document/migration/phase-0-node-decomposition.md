# Phase 0 Work Order: `node.rs` Partial Decomposition (structural prerequisite only — M-03 NOT closed)

**Audit finding:** M-03 (High) — §14.3  
**Prerequisite for:** Phase 1 REWRITE of `reply.rs` (C-01 fix) and `circuit.rs` (C-02 fix)  
**Branch:** `v2`  
**Status:** AWAITING APPROVAL — do not begin implementation until this document is signed off

---

## What this work order covers — and what it does NOT fix

**This is a partial decomposition. M-03 is not closed by this work order.**

Phase 0 extracts four already-parameterized helper functions and confirmed-dead
data structures out of `node.rs` into separate files. After it completes, the
`'packet: loop` receive loop (~1,172 lines) remains intact and monolithic inside
`node_loop.rs`, with `circuits`, `mix_queue`, `sphinx_routes`, and the
`MSG_SPHINX_REPLY` inline handler all co-located in the same function scope. The
core M-03 complaint — "No reviewer can hold the reply path, mix queue, session
table and reverse-route table in view simultaneously — which is why the return path
went unencrypted without anyone noticing" — applies equally to `node_loop.rs` after
Phase 0 as it does to `node.rs` before it.

`node_loop.rs` after Phase 0 is approximately **2,400 lines**. Seeing "phase-0
node.rs decomposition" in the commit log does not mean M-03 is resolved.

**What Phase 0 actually does:**
- Extracts four standalone helper functions (`send_reply`, `forward`,
  `flush_mix_queue`, `handle_relay_payload`) that already carry their dependencies
  as `&mut` parameters — pure moves, no new signatures, no new shared state.
- Extracts HS relay dispatch (`HsNodeState`, `dispatch_hs_message`) into
  `hs_relay.rs`, removing ~380 lines from the hot path's visible scope.
- Creates `reply.rs` as the Phase 1 target file, ready to receive
  `handle_sphinx_reply()` when the C-01 REWRITE begins.
- Separates `CircuitState`, `ReplyRoute`, and `QueueEntry` type definitions into
  `circuit.rs` and `mix_local.rs`.

**What Phase 0 does NOT do:**
- Does not extract the `MSG_SPHINX_REPLY` inline handler (doing so requires a new
  function signature — a structural change; see §2).
- Does not slim the receive loop dispatch.
- Does not fix C-01 or C-02.
- Does not close M-03.

**M-03 is closed in Phase 1** when `handle_sphinx_reply()` is written as a proper
function in `reply.rs` and the receive loop is reduced to a dispatch table.

This work order does NOT cover: fixing C-01, fixing C-02, or extracting the
`MSG_SPHINX_REPLY` inline handler. See §5 below for the explicit phase boundary.

---

## 1. Existing tests in `node.rs` — complete list

`node.rs` contains exactly **one test module** (`mod tests`, line 2841), with exactly
**five test functions**. All five test the helper function `proxy_bind_addr` (line 344).

| # | Test name | What it asserts |
|---|---|---|
| 1 | `proxy_bind_addr_loopback` | loopback bind `127.0.0.1:9000` → proxy addr `127.0.0.1:10000` |
| 2 | `proxy_bind_addr_private_ip` | private-IP bind `10.7.0.1:9000` → proxy addr `10.7.0.1:10000` |
| 3 | `proxy_bind_addr_never_wildcard` | for any valid bind addr, proxy never starts with `0.0.0.0` |
| 4 | `proxy_bind_addr_port_is_base_plus_offset` | port arithmetic `9050 + offset = 10050` |
| 5 | `proxy_bind_addr_fallback_is_loopback_not_wildcard` | malformed bind addr → `127.0.0.1`, not `0.0.0.0` |

There are **no other tests in `node.rs`**. Grep confirms:

```
grep -n "#\[test\]\|^fn test_\|#\[cfg(test)\]" src/node.rs
# 2841: #[cfg(test)]
# 2842: mod tests {
# 2845: #[test]
# 2853: #[test]
# 2861: #[test]
# 2881: #[test]
# 2887: #[test]
```

No integration test file in `tests/` references `node::` (only `node_install::`,
`node_ads::`, `node_ops::` — separate modules).

**Acceptance gate:** After decomposition, `cargo test` must pass the same five tests,
unmodified, with no changes to test function bodies or assertions.

`proxy_bind_addr` is a startup/dispatcher helper (not circuit, not reply, not mix).
It moves to `src/node_loop.rs`. The `mod tests` block moves with it, in the same file.
The test code is unchanged line for line: `use super::proxy_bind_addr` still resolves.

---

## 2. Session table sharing — structural analysis

**Answer to the question: does decomposition require new shared state or new function
signatures?**

The three local variables at issue are:

```
node.rs:1016  let mut circuits: HashMap<u32, CircuitState> = HashMap::new();
node.rs:1027  let mut mix_queue: VecDeque<QueueEntry> = VecDeque::new();
node.rs:1030  let mut sphinx_routes: HashMap<SocketAddr, ReplyRoute> = HashMap::new();
```

All three are **local `mut` variables** owned by `run_node_typed_with_monitor`. They
are never wrapped in `Arc` or `Mutex`. Access is via `&mut` borrows passed at each
call site.

### Standalone helper functions — no change needed

The four helpers that Phase 0 moves to new files already receive the session table
and mix queue as explicit `&mut` parameters in their existing signatures today:

```rust
// src/node.rs:2708 — moves to reply.rs
async fn forward(
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,   // ← already a parameter
    policy: &MixPolicy,
    ...

// src/node.rs:2779 — moves to mix_local.rs
async fn flush_mix_queue(
    queue: &mut VecDeque<QueueEntry>,       // ← already a parameter
    socket: &UdpSocket,
)

// src/node.rs:2818 — moves to reply.rs
async fn send_reply(
    socket: &UdpSocket,
    mix_queue: &mut VecDeque<QueueEntry>,   // ← already a parameter
    ...

// src/node.rs:2504 — moves to hs_relay.rs
async fn handle_relay_payload(
    ...
    sphinx_routes: &mut HashMap<SocketAddr, ReplyRoute>,  // ← already a parameter
    ...
```

Moving these four functions to new files requires no new `Arc<Mutex<>>` wrapper, no
new parameters, and no changes to the call sites in `node_loop.rs`. The local `mut`
variables in `run_node_typed_with_monitor` stay exactly where they are. `node_loop.rs`
passes `&mut mix_queue` and `&mut sphinx_routes` to the helpers exactly as `node.rs`
does today.

### The `MSG_SPHINX_REPLY` inline handler — structural change required

The `MSG_SPHINX_REPLY` handler (lines 2275–2309) is **not a standalone function**. It
is inline code inside the `'packet: loop` body and reads `sphinx_routes`, `socket`,
`buf`, `len`, `from`, and `bind` directly from the surrounding scope:

```rust
// node.rs:2275 — inline in 'packet: loop, not a function
if msg_type == packet::MSG_SPHINX_REPLY {
    ...
    if let Some(route) = sphinx_routes.get(&from) {   // ← reads outer scope
        let _ = socket.send_to(&out, route.upstream).await; // ← reads outer scope
        ...
    }
    continue;
}
```

To move this code to `reply.rs` as a standalone function, a new function signature
must be written:

```rust
// This function does not exist today — it is new code
pub async fn handle_sphinx_reply(
    bind: &str,
    socket: &Arc<UdpSocket>,
    buf: &[u8],
    len: usize,
    from: SocketAddr,
    sphinx_routes: &HashMap<SocketAddr, ReplyRoute>,
) { ... }
```

A new function signature is new code, even if the body lines are verbatim. **This is
a structural change, not a pure move.**

### Resolution: keep the inline handler in `node_loop.rs` for Phase 0

The `MSG_SPHINX_REPLY` inline handler stays in `node_loop.rs`'s receive loop body
through Phase 0. Phase 0 does not extract it. `reply.rs` is created as a file that
contains `send_reply` and `forward` (both already standalone), making it the target
for Phase 1's REWRITE without forcing a structural change in Phase 0.

Phase 1 creates `handle_sphinx_reply()` with the new signature above as part of the
REWRITE. That function is Phase 1 work, subject to Phase 1 review, not Phase 0.

**Under this resolution, Phase 0 requires:**
- No new `Arc<Mutex<>>` or other shared-state wrapper.
- No new parameters to any function.
- No new function signatures.

Phase 0 is a pure move of the four already-parameterized standalone helpers.

---

## 3. Pure move or behavioral change?

**Under the resolution in §2: pure move. Zero logic changes. Zero new signatures.**

Each function body, struct definition, and `impl` block moves to its target file
verbatim. The only lines added that do not exist in `node.rs` are per-file boilerplate:
`use` declarations, module doc comments, and `#![allow(...)]` attributes.

The `MSG_SPHINX_REPLY` handler is NOT extracted in Phase 0. It stays inline in
`node_loop.rs`'s receive loop.

---

## 4. Decomposition target files

| New file | Content from `node.rs` | Approx lines |
|---|---|---|
| `src/node_loop.rs` | All startup helpers (lines 94–350); entry points (`run_node_with_directory`, `run_node_typed`, `run_node_typed_with_monitor`, `insert_pending`); **complete receive loop body** including inline `MSG_SPHINX_REPLY` handler (lines 2275–2309); the 5-test `mod tests` block | ~1,900 |
| `src/circuit.rs` | `CircuitState` (line 62), `ReplyRoute` (line 73) | ~30 |
| `src/reply.rs` | `send_reply` (lines 2818–2839, VERBATIM), `forward` (lines 2708–2778, VERBATIM) | ~100 |
| `src/mix_local.rs` | `QueueEntry` (line 83), `flush_mix_queue` (lines 2779–2812) | ~50 |
| `src/hs_relay.rs` | `HsNodeState` (line 34), `dispatch_hs_message` (lines 2336–2501), `handle_relay_payload` (lines 2504–2703) | ~380 |

**What is NOT in `reply.rs` after Phase 0:** the `MSG_SPHINX_REPLY` inline handler.
It remains in `node_loop.rs` until Phase 1.

Note: the existing `src/hs_circuit.rs` is the client-side HS circuit builder. It is
not the destination for `HsNodeState` — that is relay-side dispatch. New file
`hs_relay.rs` is correct.

**`node.rs` after decomposition:** deleted. `mod node;` removed from `main.rs`;
replaced with `mod node_loop; mod circuit; mod reply; mod mix_local; mod hs_relay;`.

---

## 5. Phase boundary — what this step does NOT do

**Phase 0 does not fix C-01 or C-02. It only moves the vulnerable code.**

| Function / handler | C-01/C-02 relevance | Phase 0 action | Phase 1 action |
|---|---|---|---|
| `MSG_SPHINX_REPLY` inline handler (line 2275) | **C-01** — relays forward plaintext client address unchanged | **Stays inline in `node_loop.rs`; not extracted** | REWRITE as `handle_sphinx_reply()` in `reply.rs` — encrypt backward cell |
| `send_reply` (line 2818) | **C-01** — exit constructs the plaintext `0x08` reply | **Move verbatim to `reply.rs`** | REWRITE in `reply.rs` — replaced by onion-encrypted backward cell |
| `MSG_SPHINX` handler (line ~2082, `daemon.rs:2851` legacy) | **C-02** — unauthenticated TUN injection | **Stays inline in `node_loop.rs`; not extracted** | REWRITE — remove legacy path |

The Phase 0 commit must contain **no line that changes the behavior** of
`MSG_SPHINX_REPLY`, `send_reply`, or the `MSG_SPHINX` legacy path.

---

## 6. Diff-based acceptance gate

### Gate A — line count balance (two separate buckets)

Gate A is split into two buckets. They must be reviewed separately.

**Bucket 1 — boilerplate:** `use` declarations, module doc comments, `#![allow(...)]`
attributes. These are new lines that do not correspond to any line in `node.rs`.

```sh
# Count boilerplate-only additions: use declarations, doc lines, allow attrs
git show HEAD -- src/node_loop.rs src/circuit.rs src/reply.rs src/mix_local.rs \
  src/hs_relay.rs \
  | grep '^+' | grep -v '^+++' \
  | grep -E '^\+\s*(use |//[!/]|#!\[allow)' \
  | wc -l
```

Expected: ≤ 100 lines. With 5 files at ~10–15 `use` declarations and 3–5 doc lines
each, the total should be 65–100. A count significantly above 100 means something
other than boilerplate was added.

**Bucket 2 — structural additions (must be zero under this plan):**

Note: the `+`/`-` diff prefix must be stripped before the `comm` comparison, otherwise
`+line` can never equal `-line` and all additions appear net-new. The boilerplate
filter also strips inner lines of multi-line `use crate::{...}` blocks (those start
with whitespace, not `use `) via the added `^\+\s+\S` exclusion for brace/comma lines.

```sh
# Count non-boilerplate additions that are not matched by a deletion from node.rs
# These are new lines that are neither boilerplate nor moved content.
git show HEAD -- src/node_loop.rs src/circuit.rs src/reply.rs src/mix_local.rs \
  src/hs_relay.rs \
  | grep '^+' | grep -v '^+++' \
  | grep -vE '^\+\s*(use |//[!/]|#!\[allow|$)' \
  | sed 's/^.//' \
  | sort > /tmp/added_logic.txt

git show HEAD -- src/node.rs \
  | grep '^-' | grep -v '^---' \
  | grep -vE '^-\s*(use |//[!/]|#!\[allow|$)' \
  | sed 's/^.//' \
  | sort > /tmp/removed_logic.txt

# Lines in added_logic that do NOT appear in removed_logic are net-new structural lines
comm -23 /tmp/added_logic.txt /tmp/removed_logic.txt | wc -l

# Inspect the flagged lines (expected: only pub(crate) upgrades + use-block innards)
comm -23 /tmp/added_logic.txt /tmp/removed_logic.txt
```

Expected count: the only non-zero lines should be `pub(crate)` visibility additions
(one per moved struct or fn, never present in `node.rs` which uses private visibility)
and inner lines of multi-line `use crate::{...}` blocks missed by the boilerplate
filter. Zero new function signatures. Zero new `Arc<Mutex<>>`. Zero new logic.
Any flagged line that is not a `pub(crate)` prefix or a use-block brace/comma must
be explicitly justified before the commit is accepted.

### Gate B — function bodies moved verbatim

The `comm`-on-sorted-content approach cannot distinguish signal from noise:
common parameter names (`bind`, `socket`, `dest`, `policy`) match hundreds
of lines throughout `node.rs`, producing a "deleted" list that requires prose
to interpret. The replacement is a direct function-body extraction and diff —
it either says IDENTICAL or shows exactly which lines differ.

```sh
COMMIT=HEAD

# reply.rs: forward and send_reply
for fn in forward send_reply; do
  echo "=== $fn ==="
  git show ${COMMIT}~1:src/node.rs \
    | sed -n "/^async fn ${fn}(/,/^}/p" > /tmp/old_${fn}.rs
  sed -n "/^pub(crate) async fn ${fn}(/,/^}/p" src/reply.rs \
    | sed 's/^pub(crate) //' > /tmp/new_${fn}.rs
  diff /tmp/old_${fn}.rs /tmp/new_${fn}.rs && echo "IDENTICAL"
  echo "old: $(wc -l < /tmp/old_${fn}.rs) lines, new: $(wc -l < /tmp/new_${fn}.rs) lines"
done

# mix_local.rs: flush_mix_queue
echo "=== flush_mix_queue ==="
git show ${COMMIT}~1:src/node.rs \
  | sed -n "/^async fn flush_mix_queue(/,/^}/p" > /tmp/old_flush_mix_queue.rs
sed -n "/^pub(crate) async fn flush_mix_queue(/,/^}/p" src/mix_local.rs \
  | sed 's/^pub(crate) //' > /tmp/new_flush_mix_queue.rs
diff /tmp/old_flush_mix_queue.rs /tmp/new_flush_mix_queue.rs && echo "IDENTICAL"
echo "old: $(wc -l < /tmp/old_flush_mix_queue.rs) lines, new: $(wc -l < /tmp/new_flush_mix_queue.rs) lines"

# hs_relay.rs: dispatch_hs_message and handle_relay_payload
for fn in dispatch_hs_message handle_relay_payload; do
  echo "=== $fn ==="
  git show ${COMMIT}~1:src/node.rs \
    | sed -n "/^async fn ${fn}(/,/^}/p" > /tmp/old_${fn}.rs
  sed -n "/^pub(crate) async fn ${fn}(/,/^}/p" src/hs_relay.rs \
    | sed 's/^pub(crate) //' > /tmp/new_${fn}.rs
  diff /tmp/old_${fn}.rs /tmp/new_${fn}.rs && echo "IDENTICAL"
  echo "old: $(wc -l < /tmp/old_${fn}.rs) lines, new: $(wc -l < /tmp/new_${fn}.rs) lines"
done
```

Expected: every function prints `IDENTICAL` with matching line counts.
Any diff output is a blocker — stop and report exactly which lines differ.

Note: `sed -n "/^PATTERN/,/^}/p"` extracts from the matching signature line
to the first unindented `}`. This is correct for top-level Rust async functions
where all inner closing braces are indented. Do not use this pattern for
functions that contain inner closures or trait impls with `}` at column 0.

### Gate C — tests still pass

```sh
cargo test --bin zero proxy_bind_addr
```

Expected: 5 tests pass, 0 fail.

---

## 7. Implementation sequence (for when approved)

1. Create the 5 new files. Copy verbatim from `node.rs` per §4 target table.
2. The `MSG_SPHINX_REPLY` inline handler (lines 2275–2309) stays in `node_loop.rs`.
   Do NOT wrap it in a new function. Do NOT move it to `reply.rs`.
3. Update `main.rs`: remove `mod node;`, add 5 new `mod` declarations.
4. Run `cargo build` — fix `use` path errors only. No logic changes.
5. Run `cargo test` — 5 tests pass.
6. Run Gate A Bucket 1 and Bucket 2, then Gate B. Gate A Bucket 2 must read 0.
7. Commit: `refactor(phase-0): decompose node.rs into 5 modules (M-03)`
8. Do NOT extract `MSG_SPHINX_REPLY` or `MSG_SPHINX` into functions in this commit.
   If a test fails for any reason other than a missing `use` path, stop and report —
   it means the pure-move assumption was wrong somewhere.
