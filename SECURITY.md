# Security

Zero Protocol is pre-alpha and has had no independent review. Do not rely on it for your safety.

## Reporting a vulnerability

Email aleimran03@gmail.com. Please do not open a public issue. Include what an attacker gains and how to
reproduce it. We aim to answer within 48 hours and to fix or publish an advisory within 90 days.

Only the latest commit on `main` is supported.

## What it protects, and from whom

| Observer | Learns | Does not learn |
|---|---|---|
| Your network provider | That you use this network; your Guard; roughly when | Destinations, content |
| Guard | Your address | Destinations, content |
| Mix | Its two neighbours | You, destinations, content |
| Exit | Destinations, and content that is not itself encrypted | You |
| Whoever records today's traffic and later owns a quantum computer | What they saw | Session keys: every hop uses X25519 and ML-KEM-768 together |

## Known limits

- **Someone who watches both ends** can still correlate traffic by timing and volume. Level 3 makes it harder,
  not impossible. Replies are not mixed, and constant-rate sending (`emission_scheduler`) is off by default.
- **Website fingerprinting** on the link to the Guard is not fully addressed, for the same reason.
- **Containment is Linux only.** On Windows and macOS, traffic can leave in the clear if the daemon dies.
- **Authority and relay keys** are encrypted on disk only if `ZERO_KEY_PASSPHRASE` is set, and there is no offline root
  key above the Trust Anchors yet.
- **Hidden services** are a demonstration: end-to-end keys are X25519 only, and an introduction point does not
  check who registers.
- **Quantum attackers who are active** (not only recording) could impersonate a relay to a client: relays prove
  who they are with X25519. The consensus itself is signed with ML-DSA-65 as well.

Primitives: X25519, ML-KEM-768, Ed25519, ML-DSA-65, Adiantum, ChaCha20, XChaCha20-Poly1305, HKDF-SHA-512,
BLAKE2b, Argon2id. Libraries: RustCrypto and dalek, checked against advisories in CI.
