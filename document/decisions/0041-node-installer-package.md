# 0041 — Node Installer Package (`npx`-style executable: install → enroll → activate)

**Date:** 2026-09-29 (revision 2; revision 1, 2026-09-28, proposed a web portal)
**Status:** Proposed — **this ADR authorizes no implementation.** It records the
maintainer's direction (an executable package, *not* a web portal), checks it against
what exists in this repository today, and lists what must exist first.
**Revision note:** revision 1 of this ADR (`0041-node-onboarding-portal.md`) proposed a
request/review/access-code web portal. The maintainer replaced that with an executable
package the operator runs on their own machine. The portal's two open decisions (a new
access-code secret vs. redesigning ADR 0034's token; binding a grant to a fingerprint
that does not exist yet) largely dissolve under this design — see "Why this is simpler".
**Affects (if accepted and implemented, not by this ADR):** a new `zero node enroll` /
`zero node activate` / `zero node status` subcommand set in the Rust binary; a new
`relay-admission review` reviewer command; a distribution wrapper package (working
name `zero-node`) and its release pipeline (`.github/workflows/release.yml`); an
`authority-live` build of the released binary.
**Does not affect:** `RelayAdmissionRoster` and ADR 0034's token model (used as-is);
wire formats, consensus schema, cryptography; the node runtime (`zero node <addr> …`);
existing `install.sh`/`install.ps1` (kept as the no-Node.js fallback path).
**Spec sections:** none.

---

## Problem

Getting a Guard/Mix/Exit relay from "operator has a VPS" to "in the published consensus"
is today, checked against source:

1. **Binary install is scripted but not usable.** `install.sh`/`install.ps1` resolve
   `/releases/latest`, and **no GitHub release has ever been published** (`list_releases`
   returns `[]`; `release.yml` fires only on a `v*` tag). Both scripts fail at step 1.
2. **The released binary cannot finish admission.** `release.yml` runs plain `cargo
   build --release` with `default = []`; `zero node submit-descriptor` and every
   `relay-admission` subcommand are gated on `dev-fixtures` or `authority-live`
   (`src/main.rs:280`, `src/dirauth/mod.rs`). An operator gets a running node that cannot
   submit its descriptor.
3. **Admission is manual, two-human and out-of-band** (ADR 0034): the operator sends a
   fingerprint to an Admin-DA operator, who runs `zero relay-admission admit` and hands
   back a token, which the operator feeds to `zero node submit-descriptor --token`.
4. **`zero node install` prints the wrong next step**: `src/ops/node_install.rs:452`
   tells the operator to run `zero admission add <token>` — the legacy fail-open
   `AdmissionConfig` that ADR 0034 rejected — not `submit-descriptor`.
5. **A new node has no bootstrap** for `dirauth_roots.toml` or a `--dir` URL; nothing in
   the install path sets them, so it cannot verify a consensus.
6. **Acceptance ≠ active.** Durable acceptance is immediate; appearance in a signed
   `ConsensusDocument` waits for the next Trust-Anchor round (hourly in production).
7. **Platform gaps.** Release builds Linux x86_64/aarch64 and Windows only; the guide
   claims macOS 13+, but there is no macOS asset or launchd unit. The systemd unit is
   Linux-only (`node_install.rs`).

## Decision (proposed)

Ship node onboarding as **an executable the operator runs locally**, in three layers,
strictly in this order of authority:

1. **The Rust binary owns all logic.** New subcommands, not a rewrite of anything
   existing:
   - `zero node enroll --role <guard|mix|exit> [--bind …] [--network <profile>]` —
     preflight checks, `zero node install` (identity + descriptor already exist there),
     then writes a **signed enrollment request** and prints it.
   - `zero node activate --token <t>` — installs the network profile
     (`dirauth_roots.toml`, `--dir`), runs the existing `submit-descriptor --token`.
   - `zero node status` — polls the consensus and reports
     `INSTALLED → REQUESTED → ADMITTED → ACCEPTED → WAITING_FOR_CONSENSUS → ACTIVE`.
2. **A thin distribution wrapper (`zero-node`, npm-style) only fetches and execs.**
   No enrollment logic in JavaScript. Use the platform-package pattern (one
   `optionalDependencies` package per OS/arch carrying the binary — as esbuild/swc do),
   **no `postinstall` download**, published with npm provenance, so the binary is
   covered by the registry's integrity + provenance rather than a same-origin checksum.
   Self-elevates with an explicit `sudo` prompt; `sudo npx` is not the documented path.
3. **`install.sh`/`install.ps1` stay as the no-Node.js fallback** and call the same
   `zero node enroll`. One flow, two delivery mechanisms.

### Operator flow

```
npx zero-node enroll --role guard          # on the VPS
   1 preflight: OS/arch, root, systemd, port free, public IP, clock, disk/RAM,
     outbound reachability to the authority; firewall is reported, not changed
   2 fetch + verify binary (platform package; provenance-checked)
   3 zero node install  -> keys + descriptor.json  (fingerprint now exists)
   4 write enrollment-request.json: role, bind, detected IP, self-declared
     region/provider, contact, descriptor hash, fingerprint — signed by the
     node identity key (proof of possession)
   5 start the node service; print the request + "send this to your reviewer"

reviewer (existing Admin-DA operator, one human or two):
   zero relay-admission review enrollment-request.json     # NEW
      verifies the signature, diversity (net_prefix / DiversityValidator),
      duplicate fingerprint/IP, and a live UDP reachability probe — possible now
      because the node is already running
   zero relay-admission admit --fingerprint <fp> --label <name>   # existing, ADR 0034
      -> prints the token once; sent back to the operator

npx zero-node activate --token <t>         # on the VPS
   installs the network profile, runs submit-descriptor, then `status` until ACTIVE
```

Phase 2 (optional): `enroll` POSTs the signed request to an Admin-DA `pending` queue so
the reviewer needs no side channel. Not required for the first version.

### Why this is simpler than the portal

- **Fingerprint first.** Identity is generated locally before any request exists, so the
  request and the eventual `admit` bind to a real fingerprint. The portal's "grant with
  nothing to bind to" problem disappears.
- **No new secret.** The token is ADR 0034's existing admission token, used unmodified.
  The separate short-lived "access code" is not needed for v1.
- **Reachability is checkable** at review time (the node is up), unlike the portal.
- **No new internet-facing stateful service, database, or operator-PII store.**

## Missing today — must exist before this is executable

| # | Missing | Evidence |
|---|---|---|
| 1 | A published, signed release (none exists) | `list_releases` → `[]` |
| 2 | Released binary built with `authority-live` | `release.yml` builds default features only |
| 3 | `enroll` / `activate` / `status` subcommands; `relay-admission review` | absent from `src/main.rs` |
| 4 | Network-profile bootstrap (`dirauth_roots.toml`, `--dir`) with pinned trust roots | nothing in `node_install.rs` |
| 5 | Fix stale next-step hint (`zero admission add`) | `node_install.rs:452` |
| 6 | macOS asset + launchd unit, or an explicit "Linux/Windows only" statement | release matrix; guide claims macOS |
| 7 | Binary signing (cosign/minisign or npm provenance) — a same-release `SHA256SUMS.txt` proves nothing against a compromised release | `release.yml` |
| 8 | Reinstall / IP-change handling (new vs. reused fingerprint) | undefined |
| 9 | Client-side "am I active?" status against the published consensus | absent |
| 10 | Test evidence: clean-VM matrix + end-to-end against a real Admin DA | none |

## Risks

- **Trust-root delivery.** If `dirauth_roots.toml` ships inside the package, a package
  compromise substitutes the authority set. Mitigate: print the root-set hash for the
  operator to compare against an out-of-band value; sign the profile.
- **npm supply chain.** No install scripts; provenance required; pin platform-package
  versions to the wrapper version.
- **Operator needs root and, for the npm path, Node.js on a server** that may not have
  it — the reason the curl path is retained.
- **Diversity/cap checks are weak until ADR 0029/0031 land.** The reviewer checks
  subnet/duplicate today; per-operator caps need `OperatorID`. Contact email is not an
  identity.
- **Secrets.** The key passphrase (`/etc/zero_protocol/env`, mode 600) must never appear
  in the enrollment request, logs, or wrapper output (CLAUDE.md forbids logging
  credential tokens).

## What this ADR is not

It does not authorize building anything, cutting a release, or changing any CLI. It does
not redesign ADR 0034. It does not implement ADR 0029–0033.

## Open questions for the maintainer

1. Ship enrollment in the Rust binary with npm as a wrapper (recommended), or npm-first?
2. Is a side-channel request/token hand-off acceptable for v1, or is the Admin-DA
   `pending` queue (Phase 2) required at launch?
3. Which networks does the first package target (testnet only, or mainnet roots too)?
4. Supported platforms for v1: Linux only, Linux + Windows, or add macOS?
5. Who is the reviewer — the same person as the Admin-DA operator?

## Related ADRs

Builds on ADR 0034 (accepted; token and roster used unmodified). Would benefit from, but
does not depend on, ADR 0029/0030/0031/0033. Supersedes revision 1 of this ADR.
