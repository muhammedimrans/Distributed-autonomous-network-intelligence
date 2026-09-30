# ADR 0045 — The hidden-service v3 address, and the post-quantum identity it commits to

Status: Accepted
Date: 2026-09-30
Amends: ADR 0016 (wires what it specified); relates to ADR 0039 (HS on V3 DATA cells)
Closes: P5-3. Partially advances P4-5.
Spec: architecture §13.1. Vector: `spec/vectors/hs_address_v3.json`.

## 1. The question P5-3 asked

`hs_v3.rs` had no callers anywhere in `src/`. P5 frames every such module
the same way: wire it or remove it, no third option, because an unwired
module is a claim the code does not make.

The answer here is **wire it** — but the reason it was unwired turned out
to be the interesting part, and it is not that somebody forgot.

## 2. Why it could not be wired

`hs_v3.rs` defines an address that commits to an ML-DSA-65 key:

```
version(1) ‖ ml_dsa_65_pk_hash(32) ‖ ed25519_pk(32) ‖ checksum(2)
```

`HsIdentity` had no ML-DSA-65 key. It had Ed25519 and X25519 and nothing
else. So the module could not be called: there was no post-quantum
identity for the address to commit to.

That is a gap in the protocol, not in the module. Every other identity in
V3 is dual ML-DSA-65 + Ed25519 — DirAuth votes, consensus documents,
relay descriptors, bridge descriptors. Hidden services were the one
identity that stayed classical, in a protocol whose stated premise is that
classical signatures will not hold. An adversary who breaks Ed25519 can
mint a hidden-service identity that is indistinguishable from the real one.

## 3. What the address replaced, and why it was worse

`HsIdentity::onion_address` returned `zero-hs-v1-addr`: a 10-byte
(80-bit) BLAKE2b truncation of the Ed25519 verifying key, hex-encoded,
plus `.zero`. It is deleted, not kept alongside, per "delete the path you
replaced". It was weaker on three independent axes:

  * **80 bits of commitment**, against 256 bits of carried key plus a
    256-bit commitment.
  * **Nothing post-quantum was bound.** Even once an ML-DSA-65 key exists,
    an address that does not commit to it lets an adversary who breaks
    Ed25519 substitute a whole identity, post-quantum key included.
  * **Not self-authenticating.** The old address held a *hash* of the key,
    so a client had to be handed the key by the directory and could only
    check it afterwards. A v3 address carries the Ed25519 key **in full**,
    so a client verifies a fetched descriptor against a key it already
    holds and never trusts the directory for key authenticity. That is the
    entire point of the format and it is what the old one could not do.

## 4. Decisions

**4.1 The ML-DSA-65 key is generated independently, never derived from the
Ed25519 seed.** Deriving it would have kept existing addresses stable
across the upgrade, which is tempting. It would also make the post-quantum
key's secrecy contingent on classical key material — the exact dependency
the post-quantum key exists to remove — and it runs against the invariant
against reusing key material across purposes. Stable addresses are not
worth that.

**4.2 The address carries the Ed25519 key and only a hash of the ML-DSA-65
key.** An ML-DSA-65 verifying key is 1952 bytes; an address has to be
something a person can paste. The descriptor supplies the key, and
`HsAddressV3::commits_to` checks it against the hash before anything is
verified with it. Both halves are checked, in constant time, because the
input is attacker-supplied descriptor bytes.

**4.3 The checksum is BLAKE2b-256, not SHA-256.** The implementation used
SHA-256 while its own module doc said BLAKE2b. Every other digest in this
protocol is BLAKE2b — consensus chain hash, cell header MAC, HS handshake
KDF — so the code was the error and the doc was right. Nothing had ever
been published in the SHA-256 form, because the type had no callers at
all, so there is no compatibility cost. The vector was written first and
its all-zero case verified by hand, independently of the Rust code.

**4.4 A stored v1 identity is upgraded, not replaced.** A 64-byte identity
file keeps its Ed25519 and X25519 keys and gains a freshly generated
ML-DSA-65 seed; the file is rewritten as 96 bytes. The service's **address
changes** — unavoidable under 4.1 — and that is logged loudly with the new
address, because the operator has to republish. Regenerating the whole
identity would have been simpler and is what the first draft of this
change did; it throws away the service's Ed25519 key, which is a far worse
outcome than an address change, and it does it silently.

**4.5 The identity file is protected at rest.** Found on the way: the doc
comment said "DPAPI/Argon2id wrapped" and the code wrote raw bytes with
whatever the umask gave. It is now `key_protect`-wrapped and mode 0600, on
the same pattern as the node TLS key. Unprotected files are still accepted
on read and rewritten protected, so an existing service is upgraded rather
than locked out. A file that is protected but will not decrypt is fatal
rather than regenerated — quietly minting a new identity because a key
could not be read is how a service loses its name.

## 5. Wire impact: none

INTRO and RENDEZVOUS (`spec/wire.md` §5.11–5.12, FROZEN) identify a
service by `service_pubkey(32)` carried in full. The address is a naming
and resolution artifact, not a cell field, so nothing frozen moves. The
vector is new, not a change to an existing one, and `spec/wire.md` is
untouched.

## 6. What this does not do

  * **Intro-point proof of work** — `IntroPointPow` in the same module is
    still unwired. It needs a home in the intro point's rate limiter
    (§13.5), which is P4-5's remaining half.
  * **Vanguards** — `VanguardManager` is still unwired.
  * **Descriptors and DHT records are still Ed25519-only.** This is a new
    finding and it is the natural next step: the address now commits to an
    ML-DSA-65 key that nothing yet signs with. Until descriptors are
    dual-signed, the post-quantum half of the address is a commitment
    without a consumer — real and checkable, but not yet load-bearing.
    Tracked as a new open item rather than folded in here, because it
    changes the DHT record format and so needs its own vector and ADR.
  * **`.zero` resolution in SOCKS5** still refuses, pending descriptor
    fetch over V3 (P4-5). What changed is that the address now contains
    enough to verify a descriptor once one can be fetched.

## 7. Consequences

  * `hs_v3.rs`'s `HsAddressV3` has real callers; P5-3's question is
    answered.
  * Hidden services have a post-quantum identity for the first time.
  * Every existing hidden service's address changes on next start, with a
    loud log line naming the new one.
  * The address is pinned by a hand-verified vector, so a future refactor
    that changes the digest or the field order fails a test rather than
    silently renaming every service on the network.
