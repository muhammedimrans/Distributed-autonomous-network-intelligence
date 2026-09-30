# ADR 0046 — Dual-signed hidden-service descriptors, bound to the address

Status: Accepted
Date: 2026-09-30
Builds on: ADR 0045 (the v3 address and the post-quantum identity)
Closes: P4-8
Spec: architecture §13.2. Vector: `spec/vectors/hs_descriptor_v4.json`.

## 1. What ADR 0045 left half-done

ADR 0045 gave hidden services an ML-DSA-65 key and made the v3 address
commit to it. It said so plainly at the time: the address then committed
to a post-quantum key that **nothing signed with**. The commitment was
real and checkable and load-bearing for nothing, because descriptors —
the objects a client actually fetches and trusts — were still Ed25519-only,
as were the DHT records carrying them.

That is the gap this closes. An adversary who breaks Ed25519 could not
forge the *address*, but could forge the *descriptor*, and the descriptor
is what tells a client which introduction points to use. Winning the
descriptor is winning the connection.

## 2. Decisions

**2.1 Descriptor v4 carries the ML-DSA-65 key inside the signed body, and
an ML-DSA-65 signature alongside the Ed25519 one.**

```
unsigned: version(1)=4 ‖ service_pubkey(32) ‖ service_dh_pubkey(32)
          ‖ ml_kem_present(1) [‖ ml_kem_pubkey(1184)]
          ‖ nonce(16) ‖ sequence(8 LE) ‖ created_at(8 LE) ‖ lifetime(4 LE)
          ‖ enc_len(4 LE) ‖ encrypted_intro_points
          ‖ ml_dsa_65_pk(1952)
signed:   unsigned ‖ ed25519_sig(64) ‖ ml_dsa_65_sig(3309)
```

The v1→v2→v3 format was already versioned and extended twice the same
way, so v4 is the idiomatic move rather than a new object.

**The key goes inside the signed body, not after the signatures.** That
cross-binds the two: an adversary who can forge Ed25519 cannot swap the
ML-DSA-65 key for one it holds, because the ML-DSA-65 signature covers
that field too; and an adversary who can forge ML-DSA-65 cannot swap
`service_pubkey`, for the mirror reason. Appending the key after the
signatures would leave it unauthenticated and the whole exercise would be
decorative. A test re-signs the post-quantum half after substituting the
key and confirms the descriptor still fails, because Ed25519 covers it.

**2.2 Both signatures must verify. There is no accept-on-one path.**
"One of the two held" is precisely the state an adversary who has broken a
single primitive wants a verifier to accept. A v4 descriptor missing
either the key or either signature is rejected, and a v4 descriptor that
fails to decode its post-quantum tail does not fall back to decoding as
something shorter and weaker.

**2.3 A client that knows the address must refuse v1–v3 for that service.**
This is the downgrade that matters and it is easy to miss. Verifying a
descriptor's own signatures proves it is self-consistent; it does not
prove it is the right version. If a client accepted a v3 descriptor for a
service whose address commits to a post-quantum key, an adversary who
broke Ed25519 would simply publish v3 and the post-quantum key would
protect nothing at all. `verify_for_address` enforces the version floor
before anything else, and logs the refusal rather than failing quietly.

**2.4 `verify_for_address` is the client entry point, not `verify`.**
`verify` answers "is this descriptor signed by the keys it names". Only
the address can answer "are those the keys for the service the user asked
for". `HsAddressV3::commits_to` (ADR 0045) supplies that check, and a
test confirms a perfectly valid descriptor belonging to a *different*
service is refused — which `verify` alone accepts, correctly, because that
is not the question it is asked.

**2.5 The DHT key is unchanged.** Still
`BLAKE2b-256("zero-hs-v1-desc" ‖ service_pubkey)`, so a v4 descriptor
replaces the v3 at the same location and the existing sequence counter
keeps ordering them. Versioning the key would have stranded every existing
lookup for no security gain.

## 3. Size

A v4 descriptor is roughly 5.4 KiB, against ~250 B for v3 — 1952 + 3309
bytes added. The DHT read buffer is 65536 bytes so it fits in one
datagram, and it will IP-fragment on a 1500-byte path, which the DHT
already tolerates for ML-KEM-bearing descriptors. This is the cost of a
post-quantum signature and there is no way to pay less of it; recording it
here so a future "why are descriptors big" question has an answer.

## 4. What this does not do

  * **v1–v3 still verify on their own terms.** They are only refused on
    the address-bound path (2.3). Removing them outright would break
    `from_bytes` for any stored descriptor and is a separate cleanup once
    nothing publishes them — `seal_with_sequence` still exists and still
    produces v3, used by the operational monitor's synthetic descriptor.
    The one path that matters, `HiddenService::publish`, seals v4, and a
    test asserts that rather than trusting it.
  * **`ZeroDnsRecord` is still Ed25519-only.** It carries the generic
    `.zero` DNS records, not hidden-service descriptors; a
    `HIDDENSERVICE`-type record points at a descriptor that is now
    dual-signed, so the trust decision has moved to the descriptor. Making
    every DNS record carry 5 KiB of post-quantum signature is a different
    trade-off and needs its own decision.
  * **`.zero` resolution in SOCKS5 still refuses** pending descriptor
    fetch over V3 (P4-5). What changed is that when that lands, the
    verification it needs already exists and is tested.

## 5. Consequences

  * The post-quantum commitment ADR 0045 put in the address now has a
    consumer: forging a hidden-service descriptor requires breaking
    ML-DSA-65 *and* Ed25519.
  * Hidden services publish ~5.4 KiB descriptors.
  * A client resolving a v3 address has a single call,
    `verify_for_address`, that enforces the version floor, the name
    binding and both signatures — so the secure path is the short one.
