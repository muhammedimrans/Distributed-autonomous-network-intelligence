# Development Environment Standard

**Date:** 2026-08-01 · **Status:** Recommended configuration, not yet applied

---

## 1. The problem this solves

The repository declares **no toolchain version anywhere**. There is no `rust-toolchain.toml`
and no `rust-version` in `Cargo.toml`.

The dependency graph transitively requires **rustc ≥ 1.85** (`edition2024`, via
`cpufeatures 0.3.0`, `base64ct 1.8.3`, `crypto-common 0.2.2`, `time 0.3.47`, and further
crates). Nothing states this.

**Observed failure mode.** An engineer on rustc 1.75 sees:

```
error: failed to parse manifest at .../cpufeatures-0.3.0/Cargo.toml
Caused by: feature `edition2024` is required
```

— naming a crate they have never depended on directly, with no indication that their
toolchain is the cause. Diagnosing this consumed an entire working session during Wave 1
preparation. **A four-line file eliminates the whole class.**

---

## 2. `rust-toolchain.toml` — highest priority

```toml
# Pins the toolchain for every contributor and every CI run.
#
# MSRV rationale: the dependency graph transitively requires edition2024
# (cpufeatures >= 0.3, base64ct >= 1.8, crypto-common >= 0.2, time >= 0.3.47),
# which requires rustc >= 1.85. Without this pin, older toolchains fail with
# manifest-parse errors naming transitive crates, which is very hard to diagnose.
#
# Reproducible builds (ARCHITECTURE_FREEZE_REPORT_V1.0.md §6, EPIC-12 F-12-01)
# additionally require a pinned toolchain.

[toolchain]
channel    = "1.85.0"
components = ["rustfmt", "clippy", "rust-src"]
targets    = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc", "aarch64-apple-darwin"]
profile    = "default"
```

Add the matching declaration to `Cargo.toml` so `cargo` produces a clear error rather than a
parse failure:

```toml
[package]
rust-version = "1.85"
```

**Pin an exact version, not `stable`.** `stable` reintroduces the problem the moment a new
release changes lint behaviour, and it makes builds non-reproducible.

---

## 3. `rustfmt.toml`

```toml
edition            = "2021"
max_width          = 100
use_small_heuristics = "Default"
newline_style      = "Unix"
```

CI already enforces `cargo fmt --check`. Declaring the configuration means contributors
match it before pushing rather than discovering it from a failed job.

## 4. `clippy.toml`

```toml
# Module size limits are an engineering standard, not an architectural one.
# TD-05: daemon.rs is 4,676 lines and node.rs is 2,961 — 17% of production code
# in two files, which the Phase 7 audit identified as an obstacle to external review.
too-many-lines-threshold  = 800
cognitive-complexity-threshold = 30
```

### Lint policy

Deny at the crate root (`src/lib.rs`, `src/main.rs`):

```rust
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
```

**Scope this deliberately.** The repository has **318 `unwrap()` calls** (TD-01). Denying
globally today would fail the build. Recommended path: apply `#![deny(...)]` per module as
each is cleaned, starting with network-reachable paths, so the count can only decrease.

**Note:** the Phase 7 finding that `sphinx.rs` carried a panic surface was **retracted** —
all 39 constructs were inside `#[cfg(test)]`. Verify per-module before assuming a module
needs work.

## 5. `.cargo/config.toml`

```toml
[build]
rustflags = ["-D", "warnings"]

[alias]
conformance = "test --test conformance -- --nocapture"
anchors     = "test --test regression_anchors -- --nocapture"
lint        = "clippy --all-targets --all-features -- -D warnings"
audit-all   = "deny check"
```

The `conformance` and `anchors` aliases matter: they make the two commands an engineer most
needs discoverable without reading the programme documents.

## 6. `.editorconfig`

```ini
root = true

[*]
charset = utf-8
end_of_line = lf
insert_final_newline = true
trim_trailing_whitespace = true

[*.rs]
indent_style = space
indent_size = 4
max_line_length = 100

[*.{yml,yaml,toml,json}]
indent_style = space
indent_size = 2

[*.md]
trim_trailing_whitespace = false
```

## 7. Git configuration

Recommended `.gitattributes` additions:

```
* text=auto eol=lf
*.rs   text diff=rust
*.dll  binary
*.pptx binary
Cargo.lock merge=binary
```

`eol=lf` matters: the project builds on Windows and Linux, and CRLF drift breaks
`cargo fmt --check` in ways that look like formatting violations.

## 8. VS Code

`.vscode/extensions.json`:

```json
{ "recommendations": ["rust-lang.rust-analyzer", "tamasfe.even-better-toml", "vadimcn.vscode-lldb"] }
```

`.vscode/settings.json`:

```json
{
  "rust-analyzer.check.command": "clippy",
  "rust-analyzer.check.allTargets": true,
  "editor.formatOnSave": true,
  "files.eol": "\n"
}
```

## 9. Dev container

`.devcontainer/devcontainer.json`:

```json
{
  "name": "Zero Protocol",
  "image": "mcr.microsoft.com/devcontainers/rust:1-bookworm",
  "features": { "ghcr.io/devcontainers/features/docker-in-docker:2": {} },
  "postCreateCommand": "rustup toolchain install 1.85.0 && rustup component add rustfmt clippy",
  "customizations": { "vscode": { "extensions": ["rust-lang.rust-analyzer"] } }
}
```

Docker-in-Docker is required because `testnet/` runs an eight-container topology.

## 10. Platform support

| Platform | Status | Notes |
|---|---|---|
| **Linux** | Primary | CI `test-linux` |
| **Windows** | Supported | CI `test-windows`; `tun_windows.rs` is 1,040 LoC of platform code |
| **macOS** | Declared target | **No CI coverage** — see gap below |
| **WSL** | Development only | **Cannot validate containment conformance** (EDS-007 R01–R05); container networking differs from host |

**Gap:** `EDS-007·T01` requires containment to survive abnormal termination **on all three
platforms**. CI covers two. macOS coverage must be added before that anchor can be claimed.

## 11. Prerequisites

| Requirement | Version | Why |
|---|---|---|
| Rust | **1.85.0** (pinned) | §2 |
| Docker + Compose | Current | `testnet/` topology |
| `cargo-deny` | Latest | CI `deny` job |
| `cargo-audit` | Latest | CI `audit` job |
| `cargo-fuzz` + nightly | Latest | `fuzz/` only; **not required for the main build** |
| Git | ≥ 2.30 | — |

`cargo-fuzz` requires nightly. `fuzz/` is deliberately a separate workspace so the main build
never depends on nightly.

## 12. Verification

An environment is correctly configured when all of these succeed:

```bash
rustc --version                  # must report 1.85.0
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo build
cargo test
cargo conformance                # 125 registered, 0 implemented — expected
cargo anchors                    # 10 protocol anchors FAIL — expected and correct
cd testnet && ./up.sh
```

**`cargo anchors` reporting failures is the correct outcome.** The ten protocol anchors
encode confirmed defects and must fail until each is remediated. An anchor suite that passes
today would mean the anchors do not detect the defects.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial standard. |
