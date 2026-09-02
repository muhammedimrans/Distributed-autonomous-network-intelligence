# Release Signing and Upgrades

## What It Is

A channel-based (stable/beta/dev) binary update system: `src/release_signing.rs` defines the signed manifest wire format (`release.json`/`release.sig`, Ed25519 signature over canonical bytes), and `src/release_manager.rs` wraps it with signing-key persistence, and a download → verify → rollback → install upgrade flow, exposed via `zero release keygen|sign|configure|verify|check|channel|status` and `zero node upgrade [--rollback|--check]`.

## Why Zero Protocol Uses It

Relay operators need a way to receive binary updates without manually re-downloading and re-verifying each time, but an automated update mechanism is also a high-value target — if an attacker could push an unsigned or falsely-signed binary, they could compromise every relay that trusts the update channel. Signed manifests plus a rollback point are the standard mitigation.

## Why It Matters for Privacy

Indirect: a compromised update mechanism could push a backdoored relay binary that violates every privacy property documented elsewhere in this set. Signature verification before install is what prevents that from being a viable attack path via the update channel itself.

## Advantages

- A rollback point is created before any upgrade is applied (`create_rollback_point`), and `atomic_binary_replace` performs the actual swap atomically — an interrupted or failed upgrade shouldn't leave a relay running a partially-replaced binary.
- Channel separation (stable/beta/dev) lets operators choose their own risk tolerance for how quickly they receive updates.

## Where It Is Used

Any node role — the update mechanism is role-agnostic.

## When It Is Used

On-demand (`zero node upgrade`) or via the automatically-installed hourly doctor-check systemd timer that can trigger update checks.

## Protocol Flow

```
zero release keygen -> generates/persists a signing key
zero release sign <binary> -> release.json + release.sig (Ed25519 over canonical bytes)
        |
        v
(operator side) zero node upgrade [--check]
        |
        v
fetch release manifest for configured channel
        |
        v
verify_release(): Ed25519 signature check, sha256_file() integrity check
        |
   fail --> abort, no install
        |
       ok
        v
create_rollback_point()
        |
        v
atomic_binary_replace()
        |
   fail --> restore_rollback()
```

## Traffic Lifecycle

Not application traffic — operational/control traffic, out-of-band from any circuit.

## Cryptography

Ed25519 signature over canonical manifest bytes; SHA-256 for binary integrity (`sha2_file`).

## Security Properties

Signature verification is required before any binary replacement; rollback is available if a post-upgrade check fails.

## Failure Behavior

Failed signature/integrity verification: abort, no install. Failed atomic swap: restore from rollback point.

## Performance / Cost Considerations

No numerical data present.

## Configuration

Release channel (stable/beta/dev), signing key persisted locally (`generate_and_save_signing_key`/`load_persistent_signing_key`).

## Production Status

**Production implemented.**

## Tests and Validation

No specific test function names were enumerated in this research pass; a reader should check `release_signing.rs`/`release_manager.rs`'s own test modules.

## Source Code

`src/release_signing.rs`, `src/release_manager.rs`, `src/node_ops.rs` (`create_rollback_point`, `restore_rollback`, `atomic_binary_replace`).

## Related ADRs / Documentation

None specifically cited.

## Known Limitations / Gaps

None found specific to this feature in the reviewed source.
