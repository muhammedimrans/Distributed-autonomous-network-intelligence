# Node Installation and Long-Term Identity

## What It Is

`zero node install --type guard|mix|exit --bind <addr>` (`node_install::install_node`, `src/node_install.rs:585-667`) is the one-time setup step that gives a relay a long-term cryptographic identity, writes its configuration, registers it as a system service, and produces its first self-signed descriptor.

## Why Zero Protocol Uses It

A relay's identity must exist independently of, and before, any handshake it ever performs — this is what makes "relay public keys come from the verified consensus, never from a handshake message" (CLAUDE.md) possible at all: the consensus can only distribute a key that was generated and persisted ahead of time.

## Why It Matters for Privacy

If a relay's identity keys were ephemeral or regenerated per-connection, a client could never build a stable trust relationship to a specific relay via the consensus — every circuit would effectively be trust-on-first-use to whatever key showed up on the wire, exactly the downgrade CLAUDE.md's "Relay key handling" rule (and `04-v3-handshake-protocol.md`) forbids. Fixed, disk-resident identity keys are what let a client validate a handshake against a key it already obtained from a separate, verified channel (the consensus document), rather than the peer that's actively trying to authenticate.

## Advantages

- One identity, generated once, reused for the relay's operational lifetime (until deliberate rotation/reinstall).
- Four distinct keypairs cover four distinct purposes (signing, PQ signing, classical KEX, PQ KEX) rather than one key being overloaded for multiple roles — CLAUDE.md's "Never authenticate with an encryption key, or encrypt with an identity key" invariant.
- At-rest protection is opt-in strong (Argon2id + XChaCha20-Poly1305 on Unix, DPAPI on Windows) rather than mandatory-but-brittle, with an explicit, visible fallback rather than a silent one.

## Where It Is Used

Client-facing: none (this is a relay-only step). Roles: Guard, Mix, Exit — any relay role installed via `zero node install --type <role>`.

## When It Is Used

Once, at relay provisioning time, before the relay process ever starts (`zero node <addr>`).

```
zero node install --type guard --bind 1.2.3.4:9001
        |
        v
generate_identity()            <- 4 keypairs generated
        |
        v
key_protect::protect (Argon2id+XChaCha20 or DPAPI, or plaintext fallback)
        |
        v
write node.toml (~/.zero_protocol/node.toml)
        |
        v
write systemd units + timers
        |
        v
relay_publish::build_self_descriptor -> descriptor.json (best-effort, non-fatal)
        |
        v
zero node <addr>   <- relay process starts, loads node.toml
```

## Traffic Lifecycle

Not traffic-carrying itself — this is a one-time, offline (no network I/O beyond an optional descriptor-file write) provisioning step. `zero node register` (a *separate* command) performs a further offline consistency check (parses `node.toml`, checks admission config) with no network calls either.

## Cryptography

`generate_identity()` (`src/node_install.rs:219-262`) generates exactly four keypairs:

| Key | Algorithm | Purpose |
|---|---|---|
| Signing key | Ed25519 (`SigningKey::generate`) | Classical signature half of the dual-signature scheme |
| ML-DSA-65 key | ML-DSA-65 (`crypto::ml_dsa65_generate_keypair`) | Post-quantum signature half of the dual-signature scheme |
| X25519 key | X25519 static | Classical Diffie-Hellman half of the V3 handshake |
| ML-KEM-768 key | ML-KEM-768 static | Post-quantum KEM half of the V3 handshake |

The raw ML-KEM-768 decapsulation key is explicitly zeroized after being wrapped for storage (`node_install.rs:241-242`). See `03-post-quantum-cryptography.md` for how each of these is actually used during a handshake.

**At-rest protection** (`src/key_protect.rs`): each secret key is passed through `protect_or_plaintext`/`protect_or_plaintext_bytes` (`node_install.rs:76-99` → `key_protect::protect`, `key_protect.rs:197-210`):
- Unix: Argon2id key derivation from the `ZERO_KEY_PASSPHRASE` environment variable, then XChaCha20-Poly1305 encryption. Blob format: 4-byte magic `b"ZKP\x01"` + method byte + 16-byte salt + 24-byte nonce + ciphertext (`key_protect.rs:6-8,64-70`).
- Windows: OS-native DPAPI (`CryptProtectData`/`CryptUnprotectData`).
- **If no passphrase is set, protection silently falls back to plaintext storage with a printed warning** (`node_install.rs:92-95`, `key_protect.rs:204-208`) — this is a real gap, not a hidden one; the warning is visible at install time, but an operator who doesn't set `ZERO_KEY_PASSPHRASE` gets an unencrypted identity file on disk.

## Security Properties

- **Confidentiality of identity secrets at rest**, conditional on the operator setting `ZERO_KEY_PASSPHRASE` (Unix) — not enforced by default.
- **Separation of signature vs. key-exchange material** — the four keys are never interchanged.
- **Dual-signature (ML-DSA-65 + Ed25519) design** means an attacker must break both a classical and a post-quantum primitive to forge a relay's signature — see `03-post-quantum-cryptography.md`.

## Failure Behavior

- Missing/unparseable `node.toml` at daemon start: the relay cannot load its identity and cannot start correctly (downstream behavior depends on the caller — `node_install.rs` itself does not silently fabricate an identity).
- Missing passphrase for key protection: **fails open to plaintext**, not fail-closed — this is the one place in this feature where the default behavior is a visible-but-permissive fallback rather than a hard stop. See `SECURITY_MODEL.md` for how this is scoped.
- Descriptor build/write failure during install: **non-fatal** — install completes even if `relay_publish::build_self_descriptor`/`write_self_descriptor` fails (`node_install.rs:634-656`), since the descriptor is best-effort and can be regenerated later.

## Configuration

- `~/.zero_protocol/node.toml` — the `NodeConfig{identity, admission_token, dir_url, log_level}` structure (`node_install.rs:277-286`).
- Env var `ZERO_KEY_PASSPHRASE` — Unix-only, enables Argon2id-derived key protection; unset means plaintext fallback.
- Systemd units: `zero-<role>.service` plus daily backup, hourly doctor, and 15-minute metrics timer units, auto-enabled on Linux (`node_install.rs:288-403,463-582`).

## Production Status

**Production-implemented.** This is the real, only identity-provisioning path for a relay — there is no separate dev/test identity mechanism for relays (as distinct from the `dev-fixtures`-gated *authority* identities documented in `AUTHORITY_AND_CONSENSUS.md`). The plaintext-fallback behavior for key protection is a genuine operational caveat operators should be aware of.

## Tests and Validation

- `node_install.rs`'s `bprime_identity_tests` submodule (`#[cfg(all(test, feature = "payments_bprime"))]`) includes `load_identity_missing_file_returns_none`, `load_identity_roundtrips_real_generated_identity`, `guard_signs_with_real_relay_identity_and_verifies`, `signature_from_one_guard_identity_does_not_verify_against_another` — these validate the B′-specific identity-loading path (`load_node_identity_for_bprime_from`), a narrower reader of the same `node.toml` this feature writes; see `BPRIME_PAYMENTS.md`.
- `key_protect.rs` has round-trip tests for Argon2id+XChaCha20 protection and a `ZeroizeOnDrop` verification test (`ml_dsa65_seed_zeroize_on_drop_clears_memory`) confirming the ML-DSA-65 signing key's memory is actually cleared on drop.

## Source Code

- `src/node_install.rs` — `generate_identity`, `install_node`, `register_node_offline_check`.
- `src/key_protect.rs` — at-rest key protection (Argon2id/XChaCha20-Poly1305, DPAPI).
- `src/relay_publish.rs` — self-descriptor construction, called at the end of install.
- `src/config.rs` — `NodeConfig` and related structures.

## Related ADRs / Documentation

- `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §3.3 (referenced in `node_install.rs:217-218` as "the admission pipeline" naming all four keys).

## Known Limitations / Gaps

- Plaintext fallback for key-at-rest protection when `ZERO_KEY_PASSPHRASE` is unset (Unix).
- `relay_publish.rs` documents that there is no in-repo network channel from a relay's self-descriptor to a *production* directory authority (see `AUTHORITY_AND_CONSENSUS.md`) — the descriptor this step writes has no automated production distribution path yet.
