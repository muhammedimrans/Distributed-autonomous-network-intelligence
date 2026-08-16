# Fuzzing

Addresses blocker **B-4** / technical debt **TD-03** from the Phase 7 audit: the repository
has **318 `unwrap()` calls** and has never been fuzzed.

## Why this is a separate workspace

`cargo-fuzz` requires nightly. Making the main build depend on nightly would be a
buildability regression for every contributor, so `fuzz/` is excluded from the parent
workspace and built independently.

## Running

```
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run sphinx_process -- -max_total_time=300
```

## Targets

| Target | Path under test | Invariant |
|---|---|---|
| `sphinx_process` | Sphinx packet processing | INV-IMPL-02 |
| `packet_parse` | Wire-format dispatch | INV-IMPL-02 |
| `ip_packet_parse` | IPv4/IPv6 helpers | INV-IMPL-02 |
| `morphing_unwrap` | Transport morphing | INV-IMPL-02 |
| `replay_window` | Replay detection | INV-TIME-01, INV-IMPL-02 |

## Required next step

Each target calls a `*_fuzz_entry` shim that **does not yet exist** in the corresponding
module. Adding those shims is the first task of the fuzzing work item — they must be thin
wrappers over the real parse path, not reimplementations, or the fuzzing tests nothing.

Targets are committed first so the harness, CI job and corpus layout are in place and the
shim work has somewhere to land.

## Corpus

Every crash becomes a permanent regression test in `tests/`. A fuzz crash that is fixed
without a regression test will recur.
