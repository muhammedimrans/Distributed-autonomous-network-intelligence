# 0002 — Adopt vlad9486/adiantum, gated on reference vector verification

Date: 2026-08-05
Status: Accepted
Affects: frozen (onion forward-layer implementation)

## Context
Every other cryptographic dependency in this project (chacha20,
chacha20poly1305, blake2, ml_kem, x25519-dalek, ed25519-dalek, subtle,
zeroize) is RustCrypto or Dalek. No RustCrypto Adiantum implementation
exists. The only available crate is vlad9486/adiantum (0.2.0, single
maintainer, ~13 month history, no stated audit).

## Decision
Adopt vlad9486/adiantum, gated on independently verifying it reproduces
published Adiantum test vectors — from the original Crowley/Biggers paper,
Google's reference implementation, and/or Linux kernel's crypto/adiantum.c
self-test vectors — before any Zero Protocol code depends on it.

## Alternatives rejected
| Option | Why not |
|---|---|
| Plain ChaCha20 for onion layers | Reverses the specific tagging-attack resistance Adiantum was chosen to provide (architecture §8.4/§9.2). Not a scope reduction — a silent threat-model regression. |
| Implement Adiantum in-house | Multi-week undertaking to validate a novel construction correctly; incompatible with project timeline. |

## Consequences
Dependency provenance is weaker here than everywhere else in the crypto
stack. Mitigated by: independent reference-vector verification before use
(this ADR's gate), and this is the one dependency in the project explicitly
flagged for re-evaluation if a RustCrypto-family Adiantum crate is ever
published.

## Verification required before use
spec/vectors/adiantum_reference.json — vlad9486/adiantum's output checked
against independently-sourced reference vectors, not self-generated.
