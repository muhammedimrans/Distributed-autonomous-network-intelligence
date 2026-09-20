# TEST PLAN — Current Reality

Measured at commit `6b715ef`. All counts below come from actually running the commands,
not from documentation.

---

## 1. The single most important fact

**This repository has three distinct test scopes, and CI runs only the smallest.**

| Scope | Command | Tests | Run by CI? |
|---|---|---|---|
| Library target | `cargo test --release --lib` | **641 passed / 0 failed** | **Yes** |
| Binary target | `cargo test --release --bin zero` | **854 passed / 0 failed** | **No** |
| Integration crates | `cargo test --release --tests` | ~1,780 test fns across 128 files | **No** |

Every test step in `.github/workflows/ci.yml` is `cargo test --lib` (plus the same
command under `--features dev-fixtures` and `--features payments_bprime`). `--lib`
excludes both the binary target and the `tests/` integration crates.

Approximate combined universe: **~2,634 test functions**. CI covers ~641 of them (~24%).

### Why the lib/bin split matters

`src/lib.rs` declares 69 modules; `src/main.rs` declares 88. **22 modules exist only in
the binary** and are therefore invisible to `cargo test --lib`:

`circuit`, `client`, `daemon`, `deep_tests`, `dns`, `forwarder`, `gossip`, `hs_relay`,
`ip_pkt`, `ipc`, `level_tests`, `mix_local`, `morphing`, `nat`, `node_loop`, `reply`,
`socks5`, `stun`, `tun`, `tun_stack`, `tun_windows`, `vpn`

That list includes the two largest files in the repository — `src/daemon.rs` (6,771 LoC)
and `src/node_loop.rs` (4,615 LoC) — plus `src/deep_tests.rs` (1,881 LoC, which is
*entirely* test code). The 213-test delta between 641 and 854 lives here.

## 2. Commands that actually work

Verified by execution at `6b715ef`:

```bash
cargo fmt --check                        # clean
cargo build --release --bin zero         # succeeds; 323 warnings
cargo test --release --lib               # 641 passed / 0 failed  (~9s)
cargo test --release --bin zero          # 854 passed / 0 failed  (~9s)
cargo tree -i <crate>                    # dependency inversion
./scripts/check_privacy_log_fields.sh    # the CI privacy gate, runnable locally
```

Feature-gated variants, as run by CI:

```bash
cargo test --lib --features dev-fixtures
cargo test --lib --features payments_bprime
```

Historical counts for those variants, from commit `0928742` (2026-09-06):
620 default / 770 dev-fixtures / 781 payments_bprime. The default figure has since grown
to 641.

**Not verified during derivation:** the full `tests/` integration suite was deliberately
not executed — several files spin up multi-process authority stacks and real sockets, and
runtime/network requirements were not established. Its behaviour outside CI is
`UNKNOWN — needs human input`.

## 3. Test layers present

| Layer | Location | Notes |
|---|---|---|
| Unit / internal | `#[cfg(test)] mod tests` blocks inside `src/**/*.rs` | The 641 / 854 counts |
| Deep/cross-module | `src/deep_tests.rs` (1,881 LoC) | Binary-only ⇒ never runs in CI |
| Integration | 128 files under `tests/` | ~1,780 test fns; never runs in CI |
| Conformance | `tests/conformance/` | Vector-driven; see `spec/vectors/` (24 JSON files) |
| Fuzzing | `fuzz/fuzz_targets/` | Present; not wired into any CI workflow |
| Regression anchors | `tests/regression_anchors.rs` | Self-described as deliberately `#[ignore]`-free |

**There are zero `#[ignore]`d tests in the entire repository** — the only `#[ignore]`
string is a doc comment in `tests/regression_anchors.rs:13` stating anchors are written
`#[ignore]`-free. Nothing is silently skipped.

## 4. Coverage by area

Derived from the legacy/V3 audit performed against this tree. Counts are for the
854-test binary scope unless stated.

| Area | Coverage | Notes |
|---|---|---|
| V3 data plane (`wire_cell`, `onion_fwd`, `onion_bwd`, `handshake_*`) | **Good** — ~118 tests | `wire_cell` 28, `handshake_codec` 25, `onion_bwd` 15, `onion_fwd` 13, `bwd_reassembly` 7, `handshake_runtime` 8, `handshake_engine` 5 |
| Classical / Sphinx data plane | **Good** — ~105 tests | `src/sphinx.rs` internal 15; `src/packet.rs` 19; `src/deep_tests.rs` sphinx+packet ~29; `deep_tests` directory_tests 28 |
| Directory authority (`dirauth`) | **Good** — ~54 tests | Plus `tests/authority_live_relay_admission_test.rs` (9, integration-only ⇒ not in CI) |
| Path selection / diversity | Covered | `tests/phase5_path_selection_tests.rs`; `deep_tests::directory_tests` exercises `select_path` only, not `select_path_require_v3` |
| Guard selection | ~42 tests | Mechanism-agnostic |
| ZDIL | ~22 internal tests | Tests a subsystem the runtime does not call — see [TASKS.md](./TASKS.md) task 6 |
| Hidden services | ~117 tests, but shallow | Mostly dispatch/param/error-Display level. The actual HS send/receive path has ~9 tests, all in `tests/` ⇒ **never run in CI** |
| `daemon.rs` / `node_loop.rs` | Present but **CI-invisible** | Binary-only modules |

## 5. Untested and under-tested surface

| Gap | Evidence | Risk |
|---|---|---|
| **Integration suite unguarded in CI** | ~1,780 test fns never execute in CI | Highest-value gap; these are the tests that exercise real multi-process and real-socket behaviour |
| **`daemon.rs` + `node_loop.rs` CI-invisible** | Binary-only modules; 11,386 LoC combined | The two files where the runtime actually lives |
| **HS data path** | ~9 real-path tests, all integration-only | Hidden services could regress silently |
| **`authority-live` feature** | No CI job builds it | Production-path code compiled only by hand |
| **Fuzz targets not in CI** | `fuzz/` exists; absent from all workflows | Parser hardening unverified continuously |
| **No coverage measurement** | No coverage tooling in any workflow | Trend is unknown; the percentages above are test *counts*, not line coverage |
| **The `CLAUDE.md` acceptance test** | ">99% of payload bytes differ between two consecutive links" — no test of that description identified by name | `UNKNOWN — needs human input`. If absent, the repo's own stated proof-of-correctness is unexecuted |

## 6. Recommended additions

In priority order, matching [TASKS.md](./TASKS.md) tasks 3, 4, and 20:

1. Add a CI step running `cargo test --bin zero` — recovers 213 tests including all of
   `deep_tests.rs`.
2. Add a CI step running `cargo test --tests` (or plain `cargo test`) — recovers ~1,780
   integration tests. Expect this to need runner tuning; several tests bind sockets and
   spawn multi-process authority stacks.
3. Locate or write the `CLAUDE.md` two-consecutive-links payload-divergence test and make
   it a named, CI-gated test.
4. Add a coverage job so the figures in §4 become line coverage rather than test counts.
5. Wire `fuzz/` targets into a scheduled CI run.
