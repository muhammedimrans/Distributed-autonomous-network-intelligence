//! Zero Protocol — B′ Payments (PAY-001 Rev 2) prototype.
//!
//! **STATUS: PROTOTYPE, FEATURE-GATED (`payments_bprime`), DISABLED BY
//! DEFAULT.** This crate feature is not part of the default feature set —
//! `cargo build`/`cargo check` without `--features payments_bprime` does
//! not compile this module at all.
//!
//! This module implements the B′ architecture (CLIENT → ENTRY GUARD →
//! TREASURY, non-transferable service-consumption increments) as a
//! non-revenue-bearing prototype, per `docs/migration/PAYMENTS_FINAL_ADR.md`
//! §17 ("Production payment and reward implementation is NOT AUTHORIZED").
//!
//! Structural decisions implemented here (P1, P2, P3, P4, P5, P6, P7, P10)
//! come from `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md`
//! §2 and are **not reopened** by this module. Every numeric constant in
//! this tree is named `DEV_TEST_ONLY` (or lives behind a `dev_test_*`
//! constructor) and is not a production value — P1's denomination, P2's
//! thresholds, P4's `K`, P10's `R`, P5's `ρ`, P6's probe/evidence
//! parameters, and P7's epoch/jitter values all remain OPEN per that
//! matrix, gated on Finance, Security review, and/or L1 as marked there.
//!
//! **Why production settlement is structurally impossible from this code,
//! not just configuration-gated:** there is no external payment-provider
//! client, no network call, and no settlement-asset integration anywhere
//! in this module tree — grep it and there is nothing to find.
//! [`config::PRODUCTION_SETTLEMENT_ENABLED`] is a compile-time `false`
//! constant, not a runtime flag; flipping it requires a code change and
//! re-audit, and even then nothing here would know how to reach an
//! external payment rail. [`config::BPrimeConfig::enabled`] separately
//! defaults to `false`.
//!
//! **Isolation from legacy Architecture-A components:** this module tree
//! does not import or call `crate::economics`, `crate::proof_of_relay`,
//! `crate::accounting`, `crate::credentials`, `crate::double_spend`, or
//! `crate::link_handshake`. Those remain untouched
//! (`PAYMENTS_FINAL_ADR.md` §15, §17 "Must not proceed").
//!
//! **Security/privacy invariant maintained throughout this tree:** no
//! module here logs, exports to metrics, or otherwise surfaces a client
//! IP, destination address/port, payload byte, circuit ID, session key,
//! credential/token, per-circuit byte count, or per-packet timestamp —
//! the CLAUDE.md forbidden-telemetry list. None of these types even carry
//! such a field, so there is no call site that could leak one.

pub mod acceptance;
pub mod accounting;
pub mod concurrency;
pub mod config;
pub mod denomination;
pub mod guard_binding;
pub mod identity;
pub mod increment;
pub mod persistence;
pub mod pipeline;
pub mod quality;
pub mod recovery;
pub mod redemption;
pub mod retention;
pub mod treasury;
pub mod version;

#[cfg(test)]
mod tests;
