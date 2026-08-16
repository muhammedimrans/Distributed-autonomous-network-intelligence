# Developer Onboarding Guide

**Date:** 2026-08-01 · **Target:** productive first contribution

---

## 1. Read this first

Zero Protocol has a **frozen architecture** and an **implementation that does not yet match
it**. Both statements are true and neither is a criticism.

| | |
|---|---|
| The architecture | Complete, ratified, **read-only** |
| The implementation | ~45k lines predating V1.0; **ten confirmed defects live** |
| Your job | Close the distance, without changing the architecture |

**Where the implementation and the architecture disagree, the architecture wins and the
implementation changes.** Never the reverse.

## 2. Setup

```bash
git clone <repo> && cd Zero_VPN
git checkout v2                # official development branch — NOT windows-native

rustup toolchain install 1.85.0    # required; see §3
rustup component add rustfmt clippy
cargo install cargo-deny cargo-audit

cargo build
cargo test
```

### 2.1 If the build fails with an unfamiliar crate name

Symptom:

```
error: failed to parse manifest at .../cpufeatures-0.3.0/Cargo.toml
Caused by: feature `edition2024` is required
```

**Your toolchain is too old.** The dependency graph requires rustc ≥ 1.85. The error names a
transitive crate rather than saying so, which makes it hard to diagnose — it cost a full
session to work out the first time.

Once `rust-toolchain.toml` is added (`DEVELOPMENT_ENVIRONMENT_STANDARD.md` §2) this becomes
automatic.

## 3. Verify your environment

```bash
rustc --version            # 1.85.0
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --test conformance -- --nocapture
cargo test --test regression_anchors -- --nocapture
```

**Expected — and this surprises people:**

| Command | Expected result |
|---|---|
| `conformance` | 125 registered, **0 implemented**, coverage 0.0% |
| `regression_anchors` | **10 tests FAIL**, OBS-T01 passes |

**The failing anchors are correct.** Each encodes a defect the Phase 2.5 sprint confirmed
exists. They must fail until remediated. An anchor suite that passed today would mean the
anchors do not detect the defects — worse than having none.

## 4. Local test network

```bash
cd testnet && ./up.sh      # 8 containers: 3 authorities + guard/relay/mix/exit/sink/client
./down.sh                  # destroys ephemeral identities
```

**Three authorities are mandatory, including locally.** A conforming client refuses to
bootstrap below the threshold (C19 / INV-TRUST-06). A one-authority setup tests a
non-conforming build.

The exit reaches a local sink only; the compose network is `internal: true`. **Never reuse a
dev identity on a real network.**

## 5. Orientation — read in this order

| # | Document | Why |
|---|---|---|
| 1 | `version2/phase-04-freeze/ARCHITECTURE_FREEZE_REPORT_V1.0.md` | What is frozen and what is carried forward |
| 2 | `version2/phase-02-architecture/ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` | What the protocol is |
| 3 | `version2/phase-02-architecture/ARCHITECTURE_INVARIANTS.md` | The 43 properties you must not violate |
| 4 | The EDS for your subsystem | Your actual specification |
| 5 | `version2/phase-07-implementation/10_PHASE7_READINESS_REPORT.md` | Where the implementation stands |
| 6 | `PHASE_8_ENGINEERING_EXECUTION_FRAMEWORK.md` | How to work |

**Ignore root-level `ZERO_PROTOCOL_KNOWLEDGE.md` and the root audit documents.** They predate
V1.0 and state superseded constants as fact (relocation planned — `REPOSITORY_REORGANIZATION_PLAN.md`
M-01, M-02).

## 6. Your first contribution

1. Pick an issue meeting Definition of Ready.
2. **Read the EDS section and the invariants it names.** The EDS is your specification; the
   issue text is a pointer to it.
3. `git checkout -b feature/eds-00X-short-description`
4. Implement. Write the named compliance test.
5. Run the self-review checklist (`PHASE_8_ENGINEERING_EXECUTION_FRAMEWORK.md` §4.1).
6. PR into `v2`.

## 7. Rules that will trip you up

| Rule | Why |
|---|---|
| **Never edit `version2/adr/`, `phase-02-*`, `phase-04-freeze/`, `EDS-*.md`** | Frozen. `architecture-guard` closes such PRs |
| **Never weaken a compliance test to make it pass** | The test derives from an invariant. A failing test means the code is wrong |
| **Never disable or relabel a regression anchor** | Non-waivable |
| **Never log two peer addresses in one record** | Reconstructs predecessor→successor linkage (INV-ROUTE-02). This defect was found and fixed in Wave 0 — do not reintroduce it |
| **Never resolve an architectural ambiguity yourself** | Escalate. Two prior escalations both produced better outcomes than a local fix would have |
| **Never add `unwrap()` on a network-reachable path** | INV-IMPL-02 |
| **Never enlarge `daemon.rs` or `node.rs`** | Already 4,676 and 2,961 lines |

## 8. When you hit an architectural ambiguity

Stop. Open an issue labelled `arb-escalation`. Record the conflict, the governing ADR, and
**why implementation cannot proceed**. Do not implement a workaround.

**Test:** would resolving it change *what the protocol is*, or only *how it is built*? The
first is architectural.

## 9. Where things live

| Looking for | Location |
|---|---|
| The frozen architecture | `version2/` |
| Your subsystem's spec | `version2/phase-03-engineering/EDS-00X-*.md` |
| The invariants | `version2/phase-02-architecture/ARCHITECTURE_INVARIANTS.md` |
| The backlog | `version2/phase-07-implementation/05_IMPLEMENTATION_BACKLOG.md` |
| Compliance registry | `tests/conformance/mod.rs` |
| Regression anchors | `tests/regression_anchors.rs` |
| Observability rules | `version2/phase-06-operations/OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md` |
| Local network | `testnet/` |
| Superseded material | root `.md` files — treat as historical |

## 10. Honest statement of where the project is

- **Ten confirmed defects are live**, including a return path with no unlinkability,
  application traffic bypassing the mixnet, and cover traffic providing no correlation
  resistance.
- **The network is too small for anonymity** to hold (T9). This is a precondition, not a
  protocol defect, and no code change fixes it.
- **Deployment beyond internal beta is blocked on governance** — three independent
  authorities do not exist.
- **0 of 125 compliance tests are written.** Conformance coverage is genuinely 0%.

None of this is hidden in the documents. Knowing it up front is better than discovering it
in week three.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial guide. |
