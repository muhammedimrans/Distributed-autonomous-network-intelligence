# 0041 — Self-Service Node Onboarding Portal (Request → Review → Access Code → Install → Admission)

**Date:** 2026-09-28
**Status:** Proposed — **this ADR authorizes no implementation.** It records a
maintainer-proposed onboarding flow, checks it against what actually exists in this
repository today, and surfaces the design decisions that need answering before any code
is written. Nothing under `src/` changes because of this document.
**Affects (if accepted and implemented, not by this ADR itself):** a new, standalone web
service (out of scope for this repository's Rust binary — not `src/main.rs`, not a new
CLI subcommand) with its own datastore, two authenticated internal roles (Developer
reviewer, Admin), and one public-facing request-intake surface; an extension to
`install.sh`/`install.ps1` to consume an access code and drive the identity-generation →
admission-token-exchange → descriptor-submission sequence automatically; possibly a new,
narrower token type alongside (not replacing) `RelayAdmissionRoster` — see "Open
decisions" below, which this ADR deliberately does not resolve.
**Does not affect:** `src/dirauth/relay_admission.rs` (ADR 0034's admission-token
mechanism — unchanged, and this ADR proposes building *in front of* it, not
redesigning it, pending the decision in §"Open decision 1"); `src/main.rs`'s existing
`node`/`admin-da`/`trust-anchor`/`relay-admission` CLI subcommands (unchanged, remain
the mechanism this portal would eventually call into, not replace); `install.sh`/
`install.ps1`'s existing local-install behavior (unchanged; extension is additive,
proposed, not designed here); ADR 0029–0033 (all still `Proposed`, unimplemented — this
ADR depends on some of them for full value but does not implement or accelerate them).
**Spec sections:** none. This is operational/product tooling around admission, not a
protocol, wire, or cryptographic change.

---

## Problem

Getting a Guard/Mix/Exit relay from "operator has a VPS" to "node is in the published
consensus" today is, checked against source at time of writing:

1. **Node software install is scripted.** `install.sh`/`install.ps1` (repo root) is a
   real curl-pipe-bash/PowerShell installer: downloads the release binary, verifies it
   against `SHA256SUMS.txt`, creates the `zero` system user, runs `zero node install
   --type <role> --bind <addr>`, starts the systemd unit. This part is not the gap.
2. **Everything from there to consensus membership is unscripted, two-human, and
   out-of-band.** `zero node install` generates identity locally and self-signs a
   descriptor (`node_install::install_node`). To get admitted, the relay operator must
   separately hand their fingerprint to an Admin-DA operator, who runs `zero
   relay-admission admit --fingerprint <fp> --label <text>` (`src/main.rs`,
   `relay_admission.rs`) to mint a one-time-printed bearer token, hand that token back to
   the relay operator out of band, who then runs `zero node submit-descriptor --admin-da
   <url> --token <token>`. No web surface, no request/review/approve state machine, no
   self-service path exists anywhere in this repository for *initial* admission — grepped
   across `src/`, `document/`, `docs/`, `zero_features/`, `info/`; confirmed absent.
3. **The closest existing thing is `RelayAdmissionRoster`** (`src/dirauth/
   relay_admission.rs`, ADR 0034, `Accepted` and implemented) — a flat, Admin-DA-
   operator-run allowlist: fingerprint → hashed bearer token → revoked bool. It has no
   request/pending intermediate state (an admit either happens or it doesn't), no
   expiry, and is not single-use (it authorizes repeated descriptor resubmission until
   explicitly revoked; re-admitting the same fingerprint rotates it).
4. **Acceptance and publication are genuinely two different events, separated by real
   time.** `DevAdminDaState::submit_descriptor` durably accepts a descriptor into
   `admin_durable_state.json` immediately; it only appears in a signed
   `ConsensusDocument` on the Trust Anchor/merger's next round — hourly in production
   (`period = now_unix / 3600`). Any onboarding UX has to represent this honestly rather
   than implying instant activation.

This ADR's proposal is a response to (2): put a web front end on the request/review step
that precedes token issuance, so a prospective operator doesn't need an existing
relationship with an Admin-DA operator to start the process.

## Proposed flow (as submitted by the maintainer)

Two entry points from a landing page — "I have an access code" (existing operators
continuing an approved request) and "Request a new node" (first-time operators):

```
                    ZERO PROTOCOL NODE ONBOARDING PORTAL
                              |
                ┌─────────────┴─────────────┐
                |                           |
         I HAVE ACCESS CODE          REQUEST A NEW NODE
                |                           |
                v                           v
         Enter Access Code          Fill Node Request Form
                |                           |
                |                           v
                |                    Developer Review
                |                           |
                |                    ┌──────┴──────┐
                |                    |             |
                |                 REJECT         APPROVE
                |                    |             |
                |                    v             v
                |                 Reason       Admin gets
                |                               approval task
                |                                   |
                |                                   v
                |                           Admin generates/
                |                           shares Access Code
                |                                   |
                └───────────────────────────────────┘
                              |
                              v
                      Enter Access Code
                              |
                              v
                       Node Installation
                              |
                              v
                     Verify VPS / Node
                              |
                              v
                    Generate / register identity
                              |
                              v
                      Create descriptor
                              |
                              v
                     Authority admission
                              |
                              v
                     Wait for consensus
                              |
                              v
                       NODE ACTIVE
```

**Node Request Form** (single form for all three roles — role is a field, not three
separate forms): role (Guard/Mix/Exit), IP, port, hosting provider, region/country,
server OS, requested node name, operator email, free-text notes. Returns a tracking ID
(`NR-2026-000123`) and status `Pending Review`. No installation code issued at this
point.

**Developer Review**: a queue of pending requests with Approve/Reject actions. Proposed
checklist: valid role; valid public endpoint; UDP endpoint reachable; required port
available; region/provider information valid; does not violate current diversity rules;
meets current admission requirements; no duplicate/conflicting node; requested role
allowed.

**Admin**: on approval, generates a short-lived, one-time access code
(`ZP-GRD-7K4M-92XF-AB8Q`-shaped), shares it with the operator out of one channel
(email), with an explicit "do not send private keys or other sensitive node material
through this workflow" instruction and an explicit expiry (proposed: 30 minutes).

**Installation page**, after the code is accepted: a 7-step progress tracker (Prepare
Server / Install Node / Generate Identity / Register Descriptor / Authority Approval /
Consensus / Active), driven by a proposed (not designed here) extension to the installer.

**Request state machine** (proposed):

```
REQUESTED → UNDER_REVIEW → APPROVED → ACCESS_CODE_ISSUED → INSTALLATION_STARTED →
IDENTITY_CREATED → DESCRIPTOR_REGISTERED → AUTHORITY_ACCEPTED → WAITING_FOR_CONSENSUS →
ACTIVE
```
with failure states `REJECTED`, `CODE_EXPIRED`, `CODE_USED`, `INSTALL_FAILED`,
`AUTHORITY_REJECTED`, `CONSENSUS_PENDING`.

**Responsibility split** (proposed): Operator submits/installs; Developer reviews
technical acceptability; Admin controls authorization/access; an Installation Service
validates the code and drives the install; the Authority admits the relay/descriptor;
Consensus publishes it; the operator waits for `ACTIVE`.

## Where this lines up with what exists, and where it doesn't

The `AUTHORITY_ACCEPTED` → `WAITING_FOR_CONSENSUS` → `ACTIVE` tail of the state machine
is accurate to the code as described in "Problem" item 4 above — good, keep it as-is.
The single-form-three-roles design matches how the CLI already treats role as one
parameter — good, keep it as-is. Two things do not yet line up and need an explicit
decision, not just implementation detail, before this is buildable:

### Open decision 1 — is the "access code" a new secret, or a redesign of the existing admission token?

`RelayAdmissionRoster`'s token (ADR 0034, implemented) has no expiry and is not
single-use — it is a durable bearer credential that authorizes repeated descriptor
resubmission until explicitly revoked. The proposal's access code (short-lived,
one-time) is a stricter model than what exists. Two paths, not interchangeable:

- **(a) Redesign the ADR 0034 token itself** to add expiry and true single-use. This
  would break the token's existing job of authorizing ongoing descriptor *refresh*
  (a relay resubmitting an updated descriptor later needs a still-valid credential),
  unless that's split into a second, separate long-lived credential issued after first
  use — itself a real design task, not a one-line change.
- **(b) Introduce the portal's access code as a new, separate, narrower secret**,
  whose only job is gating the *installer's first run* — bound to the request ID, role,
  and IP, not to a fingerprint (which doesn't exist yet — see Open decision 2). The
  installer consumes it, then automatically drives the existing, unmodified ADR 0034
  admission-token exchange once identity exists. `RelayAdmissionRoster` is left exactly
  as-is, tested and proven.

This ADR does not choose between them — that's a real product/security decision for the
maintainer, not something to default into by writing code. (b) is recommended, informally,
in the discussion above, but is not adopted as this ADR's decision.

### Open decision 2 — the admission token is fingerprint-keyed; the fingerprint doesn't exist until after installation

`relay-admission admit --fingerprint <fp>` requires the fingerprint up front, because
`RelayAdmissionEntry` is keyed by it. `zero node install` — Step 3 of the proposed
installation page, *after* the access code is already issued — is what generates that
fingerprint. So at Developer Review / Admin's "generate access code" time, there is no
fingerprint to bind anything to yet. The proposed flow's "tied to the request" and
"matches approved request" checks (§5) can validate request ID, role, and IP — they
cannot yet validate a fingerprint, because none exists.

If Open decision 1 resolves to (b) above, this resolves naturally: the access code binds
only to (request ID, role, IP); the real, fingerprint-bound `RelayAdmissionEntry` gets
minted automatically, server-side, once the installer's identity-generation step
actually produces a fingerprint — not by the Admin ahead of time. This needs to be
designed as an explicit two-phase handoff (portal-issued bootstrap secret → auto-minted
ADR 0034 admission token), not implied as one flat secret doing both jobs.

### Smaller gaps, noted but not blocking

- **"UDP endpoint reachable" cannot be checked at Developer Review time** — nothing is
  listening on that port before Step 1 of installation runs. This check belongs after
  the install step, not before it, in whatever this ADR's eventual implementation looks
  like.
- **"Does not violate current diversity rules" is genuinely checkable today from just
  the submitted IP** (`DiversityValidator`/`net_prefix.rs`, ADR 0035's `/16`/`/32`
  logic is a pure function of address), but is not currently wired into the admission
  path at all — this would be new integration work. ADR 0031's `policy` closure hook
  (`dev_trust_anchor.rs`, currently a no-op) is a plausible existing seam to extend
  rather than inventing a parallel check.
- **"No duplicate/conflicting node" and any real per-operator cap** depend on ADR 0029
  (`OperatorID`/`DelegationCertificate`) and ADR 0031 (N-per-operator cap enforcement) —
  both `Proposed`, not implemented. "Operator email" as collected by the Request Form is
  a workable interim proxy for operator identity, but it is not the cryptographically
  verified mechanism those ADRs define, and is trivially spoofable (nothing stops one
  operator from submitting under five different email addresses). If this portal ships
  before 0029/0031, its per-operator diversity value is limited to whatever the email
  field actually deters — should be stated plainly to users of this document, not
  implied to be equivalent to the eventual real mechanism.
- **This is a new, internet-facing, stateful service** — its own datastore, two
  authenticated internal roles, and one public request-intake endpoint that will need
  rate-limiting/abuse handling (nothing today stops spam submissions to a public form).
  It stores operator PII (email, IP, region) — distinct from, but adjacent to, the dense
  client-privacy culture this codebase already enforces elsewhere (CLAUDE.md's
  forbidden-logs list is about *client* traffic, not operator PII, but the same
  deliberateness should apply here: retention period, who can read it, whether it's
  purged after `ACTIVE` or kept for audit, should all be explicit design decisions in
  whatever ADR eventually accepts this for implementation).

## What this ADR is not

This ADR does not:
- Authorize building the portal, the extended installer, or any new token type. It is a
  design-review checkpoint, not an implementation green light.
- Choose between Open decisions 1 and 2's options. Both need an explicit answer from the
  maintainer before an implementing ADR (or a revision of this one, re-proposed with
  `Status: Accepted`) can be written.
- Modify `RelayAdmissionRoster`, `install.sh`/`install.ps1`, or any CLI subcommand.
  Nothing in `src/` changes because this document exists.
- Implement or accelerate ADR 0029–0033. This portal's value is explicitly capped
  until those land (see "Smaller gaps" above), and this ADR does not attempt to close
  that gap itself.

## Rejected alternatives

None formally evaluated — this is a first-draft proposal review, not a comparison of
onboarding-flow designs. A future revision, once Open decisions 1/2 are answered, should
evaluate at minimum: keeping admission fully manual/CLI-only (status quo, rejected by
the maintainer's own request for this ADR); a lighter-weight design that skips the
Developer-Review step entirely and relies only on the diversity/cap checks being
automatable (deferred — those checks aren't implemented yet, see "Smaller gaps").

## Open questions for the maintainer

1. Open decision 1 above: new narrow bootstrap secret, or redesign ADR 0034's token?
2. Open decision 2's corollary: is auto-minting the real admission token server-side
   (once identity exists) acceptable, or does the maintainer want a human
   (Admin/Developer) to see and approve the actual fingerprint before the relay is
   admitted, even under this portal flow? (The current proposal's checklist implies the
   Developer already approved before a fingerprint exists — worth confirming that's
   intentional.)
3. Where does this service run, and who operates it? (Out of scope for this
   repository's existing Rust binary/CLI — a new, separate service.)
4. Data retention for the PII this portal collects (operator email, IP, region) —
   purged after `ACTIVE`, kept for audit, or something else?
5. Should this portal ship ahead of ADR 0029/0031 (accepting the "operator email is a
   weak proxy for operator identity" limitation), or wait for them?

## Related ADRs

Builds in front of ADR 0034 (`Accepted`) — this ADR's Open decision 1 explicitly
proposes not modifying it. Depends on, but does not implement, ADR 0029
(`OperatorID`/`DelegationCertificate`), ADR 0030 (probationary membership — would add a
third state between "durable acceptance" and "main consensus" if implemented first),
ADR 0031 (per-operator cap enforcement), ADR 0033 (public operator-reference field, for
independent audit of the cap this portal's Developer Review step is meant to help
enforce). Unrelated to ADR 0035, 0036, 0037.
