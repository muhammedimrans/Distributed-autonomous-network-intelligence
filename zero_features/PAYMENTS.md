# Payments in Zero Protocol V3 — Landscape Overview

This document orients a reader across everything in this repository that touches "payments" or "economics," and states unambiguously what is and is not live.

## The Headline Fact

```
PRODUCTION_SETTLEMENT_ENABLED: bool = false
```

This is a **compile-time Rust constant** (`src/payments_bprime/config.rs:22`), not a runtime flag, not an environment variable, not something an operator can toggle. Module doc comment (`payments_bprime/mod.rs:22-25`): "there is no external payment-provider client, no network call, and no settlement-asset integration anywhere in this module tree." No code anywhere in this repository can move real money. There is no Stripe/bank/crypto-wallet integration anywhere in the source (confirmed by grep across `src/`).

## Three Distinct Systems — Do Not Conflate Them

### 1. B′ (PAY-001 Rev 2) — the payment prototype

A Guard-bound micropayment credit-increment scheme. Non-revenue-bearing by construction. See `BPRIME_PAYMENTS.md` for the full picture, `23-bprime-payments-protocol.md` for the wire protocol, `24-bprime-accounting-and-redemption.md` for the accounting/redemption side.

**Status**: DEV/TEST prototype. Compiled only under `--features payments_bprime` (not default). Runtime-disabled by default even when compiled in (`BPrimeConfig::enabled` defaults `false`).

### 2. Local accounting/reputation — not a payment system at all

`src/accounting.rs` and `src/reputation.rs` track local bandwidth-contribution units and trust scores, respectively. Neither moves value; both are explicitly documented as having "no blockchain, no token, no staking." See `25-local-accounting-and-reputation.md`.

**Status**: production-implemented, and confirmed by ADR 0017's 2026-08-27 status update to be "active production bandwidth/contribution-unit tracking, unrelated to this ADR's economic/reward model or to the B′ ledger."

### 3. `economics.rs` / `proof_of_relay.rs` — retired

An earlier 50/50-revenue-split-plus-role-multiplier scheme (`economics.rs`) and a bilateral-adjacent-relay-receipt scheme (`proof_of_relay.rs`) whose shipped `BilateralReceipt` implementation used a dummy SHA-256 keyed-hash placeholder instead of a real signature scheme, never intended to ship as-is. **Retired as implementations** per ADR 0017's 2026-08-27 status update. The physical files remain in the repository unchanged (source deletion is described as "a separate, not-yet-authorized implementation task"), but they should not be described as active — B′ and the local accounting system are what's live.

**A documented discrepancy exists between two in-repo documents on this exact point**: `document/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` recommends deleting `accounting.rs` (calling it superseded) while marking `economics.rs`/`proof_of_relay.rs` "KEEP (ADR 0017)" — the *opposite* of ADR 0017's own later status update, which retires `economics.rs`/`proof_of_relay.rs` and calls `accounting.rs` active. The ADR update is more recent (2026-08-27) and is treated as authoritative throughout this documentation set; the catalog is stale on this specific point. See `DOCUMENTATION_AUDIT.md`.

## What Was Also Retired: Anonymous Credentials (ADR 0015)

A Blind RSA-2048 (RFC 9474) anonymous-token admission scheme was designed (ADR 0015), then formally retired (dated 2026-08-27, in favor of B′'s HKDF-derived per-Guard credentials and the V3 handshake's own long-term-identity authentication), and the corresponding code (`credentials.rs`, `double_spend.rs`, `link_handshake.rs`) has since been **deleted** from the repository entirely (confirmed via `git log --diff-filter=D`). This is fully retired, not merely dormant — do not describe it as present.

## Production Safety Gates, Explicitly

| Gate | Type | Default | What it controls |
|---|---|---|---|
| `PRODUCTION_SETTLEMENT_ENABLED` | compile-time `const` | `false` | Whether any real settlement could ever occur (it can't — no such integration exists to gate) |
| `payments_bprime` Cargo feature | build-time feature flag | not in `default = []` | Whether the entire B′ module tree compiles in at all |
| `BPrimeConfig::enabled` | runtime struct field | `false` | Whether a compiled-in B′ prototype actually processes increments |
| `ZERO_BPRIME_DEV_TEST` env var | runtime env var | unset | The only way a live (non-`#[cfg(test)]`) daemon process can flip `BPrimeConfig::enabled` to `true`, and only when `payments_bprime` is also compiled in |

Three independent gates must all be satisfied (feature compiled in, config enabled, and in practice a dev/test environment variable) before B′ processes anything at all — and even then, no real value moves, because no settlement integration exists anywhere in the codebase for it to move through.

## Related Documents

`BPRIME_PAYMENTS.md`, `23-bprime-payments-protocol.md`, `24-bprime-accounting-and-redemption.md`, `25-local-accounting-and-reputation.md`, `document/decisions/0017-phase-9-economics-and-accounting.md`, `document/decisions/0018-ai-agent-anonymous-payments-sdk.md`, `document/decisions/0027-bprime-increment-closure-wire-messages.md`.
