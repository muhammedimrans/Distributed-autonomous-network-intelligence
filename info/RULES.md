# RULES — Standards Actually Enforced Here

Describes what this repository really does, as verified at commit `6b715ef`. Rules the
repo does not follow are not listed as rules — they appear under [§9 Gaps](#9-gaps).

Design rationale lives in
[`../document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`](../document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md).
Normative wire/protocol rules live in [`../spec/`](../spec/) and outrank this file.

---

## 1. Toolchain

| Setting | Value | Evidence |
|---|---|---|
| Edition | 2021 | `Cargo.toml:4` |
| Version | `0.1.0-alpha.1` | `Cargo.toml:3` |
| Toolchain in CI | `dtolnay/rust-toolchain@stable` — floating stable | `.github/workflows/ci.yml` |
| MSRV | **None declared** | No `rust-version` in `Cargo.toml`; no `rust-toolchain` / `rust-toolchain.toml` file |

There is no pinned toolchain. CI tracks whatever `stable` currently is, so a new stable
release can break the build without any repository change.

## 2. CI gates — what actually runs

Nine jobs in `.github/workflows/ci.yml`:

| Job | Command | Enforcement |
|---|---|---|
| Rustfmt | `cargo fmt --check` | Hard fail |
| Clippy | `cargo clippy --lib -- -D warnings` | Hard fail (lib only) |
| Clippy | `cargo clippy --bin zero` | **Warnings not denied** — no `-D warnings` |
| Build | `cargo check --lib`, `--bin zero`, both `--features dev-fixtures` | Hard fail |
| Test (Linux) | `cargo test --lib`, `--lib --features dev-fixtures`, `--lib --features payments_bprime` | Hard fail |
| Test (Windows) | `cargo test --lib` | Hard fail |
| Privacy Log Field Scan | `./scripts/check_privacy_log_fields.sh` | Hard fail |
| cargo-audit | `cargo audit` + `cargo outdated` | Hard fail |
| cargo-deny | `EmbarkStudios/cargo-deny-action@v2` | Hard fail |
| Release Binary Artifact | `cargo build --release --bin zero` + SHA-256 | Hard fail |

A second workflow, `.github/workflows/project-tracker.yml`, contains a `ci-gate` job
running the broader `cargo clippy --all-targets --no-deps -- -D warnings` (described in
commit `0928742`).

> **CI is currently RED on `main`.** Run #55 (`7424903`, 2026-09-18): `cargo-deny` and
> `cargo-audit` both fail; the other seven jobs pass. Last green run was #54 (`e0018c8`,
> 2026-09-13). See [TASKS.md](./TASKS.md) task 1.

## 3. Dependency policy

`deny.toml` (cargo-deny v2 config format):

- **Licences — allowlist only.** MIT, Apache-2.0 (+LLVM-exception), BSD-2/3-Clause, ISC,
  Unicode-DFS-2016, Unicode-3.0, CC0-1.0, OpenSSL, WTFPL, CDLA-Permissive-2.0. Anything
  else is denied.
- **Wildcard dependencies denied** (`wildcards = "deny"`).
- **Multiple versions warn**, not deny.
- **Unmaintained/unsound checks are off** (`unmaintained = "none"`, `unsound = "none"`) —
  `deny.toml` states "cargo-audit is the advisory gate".
- Targets checked: `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`.

Pinned-for-a-reason dependencies carry inline justification in `Cargo.toml` — e.g.
`kem = "=0.3.0-pre.0"` (`Cargo.toml:49-56`) is pinned exactly because the caret range
would resolve to an API-incompatible stable release. **Do not "modernise" a pinned
version without reading its comment.**

## 4. Feature flags

| Feature | Default | Purpose | Rule |
|---|---|---|---|
| `dev-fixtures` | off | Fixture-seed keys, `TrustedAuthoritySet::dev_fixture`, `ZERO_DEV_DIRAUTH=1` | "Must NEVER be a default feature — F-019" (`Cargo.toml:25-27`) |
| `payments_bprime` | off | B′ payments prototype | Production payments "NOT AUTHORIZED" (`Cargo.toml:28-34`) |
| `authority-live` | off | Production-capable PG-5 authority stack without fixture shortcuts | "Must never be combined with `dev-fixtures` in a deployed binary" (`Cargo.toml:41-43`) |

`default = []` (`Cargo.toml:24`) — no feature is on by default.

## 5. Error handling

- **No `thiserror`, no `anyhow`** — neither appears in `Cargo.toml`.
- **34 hand-written `pub enum *Error` types** across `src/`, each with its own
  `Display`/`std::error::Error` impls.
- `Result<T, String>` is also used in places (e.g. `src/daemon.rs` circuit-build paths).

Follow the local convention of the module you are editing rather than introducing a new
error library.

## 6. Panic policy

`CLAUDE.md` § "Hot-path rules" states:

> No `.unwrap()` or `.expect()` in packet handling, parsing, or forwarding. A panic in a
> relay's forward loop is a remote denial of service.

Measured compliance in production regions (code above the `mod tests` block):

| File | `.unwrap()`/`.expect()` in production region |
|---|---|
| `src/onion_bwd.rs` | 0 |
| `src/wire_cell.rs` | 1 |
| `src/handshake_engine.rs` | 1 |
| `src/onion_fwd.rs` | 4 |
| `src/sphinx.rs` | 11 |

Test code uses them freely and that is accepted. Whether each production-region
occurrence sits on an actual packet-handling path (versus constant/setup code) was not
individually verified — `UNKNOWN — needs human input`, tracked in [TASKS.md](./TASKS.md).

Other hot-path rules from `CLAUDE.md`, all normative:

- No unbounded allocation from network input.
- Constant-time comparison for keys, MACs, tags, cookies, credentials — use `subtle`.
- Zeroize master secrets, session keys, ephemeral keys, credentials, and replay state on
  teardown and epoch rollover.

## 7. Module layout

Flat module tree, no workspace, no sub-crates:

- **90 files** directly under `src/`, plus four module directories: `src/dirauth/`,
  `src/zdil/`, `src/payments_bprime/`, `src/bprime_bridge/`.
- **Two targets with different module sets.** `src/lib.rs` declares **69** modules;
  `src/main.rs` declares **88**. **22 modules are binary-only** and absent from the
  library: `circuit`, `client`, `daemon`, `deep_tests`, `dns`, `forwarder`, `gossip`,
  `hs_relay`, `ip_pkt`, `ipc`, `level_tests`, `mix_local`, `morphing`, `nat`,
  `node_loop`, `reply`, `socks5`, `stun`, `tun`, `tun_stack`, `tun_windows`, `vpn`.
  Three are library-only: `bridge`, `quic_transport`, `transport_selector`.

**This split has a direct consequence: code you put in a binary-only module is invisible
to `cargo test --lib`, which is the only test command CI runs.** See
[TEST_PLAN.md](./TEST_PLAN.md).

Tests live in two places: internal `#[cfg(test)] mod tests` blocks inside `src/` files,
and 128 integration files under `tests/`.

## 8. Change-process rules

From `CLAUDE.md` § "Rules for changes" — normative:

1. Nothing goes on the wire that is not specified in `spec/`. No ad-hoc fields, no
   "temporary" format tweaks.
2. No `spec/` change without an ADR in the decisions directory.
3. **Test vectors before implementation.** If `spec/vectors/` has no vector for what you
   are building, write the vector first and verify one entry by hand. (24 vector files
   exist today.)
4. One phase task per session. Cite the spec section and the vector file.
5. Delete the path you replaced. No long-lived dual paths.

### Commit conventions

Observed across 74 commits, two coexisting styles:

- Conventional Commits — `feat(dirauth):`, `fix(runtime):`, `refactor(cleanup):`,
  `docs:`, `ci:`, `test(bprime):`
- Plain imperative sentences — e.g. `Fix relay revocation reconciliation in active consensus`

Bodies are substantial: root cause, fix, and test evidence, often with test counts
inline. Commits authored with AI assistance carry `Co-Authored-By:` and
`Claude-Session:` trailers. Follow the surrounding style; write a real body.

### Branch and PR flow

All 18 PRs to date went from the single long-lived branch
`claude/zero-protocol-v3-audit-8kxac9` into `main`. There are no other contributor
branches in the PR history and no open PRs.

---

## 9. Gaps

Things a reader might reasonably assume are enforced here but are not.

| Gap | Evidence | Impact |
|---|---|---|
| **CI does not run the integration suite.** Every CI test step is `cargo test --lib`, which excludes `tests/*.rs` entirely. ~1,780 test functions across 128 files never run in CI. | `.github/workflows/ci.yml` test steps | Large regression surface unguarded |
| **CI does not test binary-only modules.** `cargo test --lib` = 641 tests; `cargo test --bin zero` = 854. 213 tests — including everything in `daemon.rs` (6,771 LoC), `node_loop.rs` (4,615 LoC), and all of `deep_tests.rs` — never run in CI. | Measured at `6b715ef` | The two largest runtime files are untested by CI |
| **No MSRV, no pinned toolchain.** | No `rust-version`, no `rust-toolchain*` file | Stable-channel drift can break builds unannounced |
| **`clippy --bin zero` does not deny warnings.** The release build emits 323 warnings. | `.github/workflows/ci.yml`; local `cargo build --release --bin zero` | Dead code accumulates unnoticed — see [TASKS.md](./TASKS.md) |
| **No coverage gate.** | No coverage tooling in any workflow | Coverage trend is unmeasured |
| **No `clippy.toml`.** | File absent | No project-specific lint configuration |
| **`authority-live` is never built in CI.** Build job covers default and `dev-fixtures` only. | `.github/workflows/ci.yml` build steps | A production-path feature compiles unverified |
| **The Node side has fake quality scripts.** `package.json` defines `"lint": "node -e \"console.log('Lint clean')\""` and `"build": "node -e \"console.log('Build complete')\""` — both no-ops that always succeed. | `package.json` | Any CI or human trusting them is misled |
| **`deny.toml` disables unmaintained/unsound checks.** | `deny.toml` `unmaintained = "none"`, `unsound = "none"` | Relies solely on `cargo audit`, which is currently failing |
