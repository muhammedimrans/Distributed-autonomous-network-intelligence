# ADR 0049 — Hidden-service descriptors and their DHT records are dual-signed (ML-DSA-65 + Ed25519)

Status: Proposed
Date: 2026-12-14
Amends: ADR 0045 section 6 ("Descriptors and DHT records are still Ed25519-only")
Closes: P4-8. Enables the `.zero` resolution half of P4-5.
Spec: architecture §13.1. Vector: `spec/vectors/hs_descriptor_v4.json` (written first).

## 1. The problem

ADR 0045 made the hidden-service address commit to an ML-DSA-65 key. Nothing
signs with that key. A descriptor is signed with Ed25519 alone and is stored
in the DHT inside a `ZeroDnsRecord` that is also Ed25519-only. So an adversary
who can forge Ed25519 can publish a descriptor for a service whose address it
cannot forge, and the post-quantum half of the address is a commitment with no
consumer.

Two other facts shape the fix:

  * **No code resolves a `.zero` address today.** `lookup_descriptor` has no
    caller and `publish_descriptor` has one. The verifier is being written
    now, so it can be written correctly instead of retrofitted.
  * **The DHT is untrusted storage, and DHT nodes cannot tell whose record
    they are holding.** The old record domain was `hs<service_pubkey_hex>.zero`.
    That string commits to the Ed25519 key only, so a node can check an
    Ed25519 signature and nothing else. A post-quantum adversary passes that
    check and, because a stored slot is locked to its first owner, can also
    squat on a service's slot before the service publishes.

## 2. Decisions

**2.1 Descriptor version 4 carries the ML-DSA-65 key and both signatures.**
After `encrypted_intro_points` comes `ml_dsa_65_pk` (1952 B); the wire form
then appends `ed25519_sig` (64 B) and `ml_dsa_65_sig` (3309 B). Both
signatures cover the same bytes: the 25-byte label `zero-hs-v4-descriptor-sig`
followed by the unsigned body. The body contains the ML-DSA key, so the
Ed25519 signature binds the post-quantum key; the label gives the signature
its own domain. Pinned by `hs_descriptor_v4.json`.

**2.2 `verify()` requires both, and refuses versions 1 to 3.** Versions 1 to
3 are still parsed so old bytes decode, but an Ed25519-only descriptor is not
acceptable. That is CLAUDE.md's "never downgrade silently" applied to the
format: a verifier that accepts v3 lets an attacker choose the weaker format.
`seal` produces v4 only. There is no v3 sealing path left, per "delete the
path you replaced".

**2.3 The client checks the key against the address before it checks the
signature.** `verify_for_address` runs `HsAddressV3::commits_to` (constant
time, both halves) first. A descriptor that verifies against a key the
address does not name proves nothing, and that check is the whole reason the
address binds the ML-DSA key.

**2.4 The record domain is the v3 address, and the rule runs in every DHT
node.** A v3 descriptor is stored under `dht_key_for_domain(<address>)`. The
domain is the address string, so a node needs nothing but the record to check
that the key commits to the address, and it does so inside `try_store`. A
post-quantum adversary cannot place a record at a service's key: it would
need a key pair hashing to the address's commitment. This also makes lookup
one step: the address is the name.

The rules (named in the vector's `must_reject` list) are: the domain is the
canonical address; the value is a v4 descriptor; its keys commit to the
address; `owner_pubkey` is the service key; the record `version` equals the
descriptor `sequence`; `ttl` is within the descriptor lifetime; the
descriptor is fresh and dual-signed; and it is not a tombstone.

**2.5 The envelope's own Ed25519 signature is kept and is not what protects
anyone.** `ZeroDnsRecord` has no field for a second signature, and adding one
would change the record format for every DNS type to protect one. The binding
rules in 2.4 do the work instead: everything an envelope field could be used
to forge (owner, version, ttl, domain) is tied to the dual-signed descriptor,
so forging the envelope's Ed25519 signature gains an adversary nothing it
could not already do by replaying a genuine record.

**2.6 `record.version == descriptor.sequence`.** Without it, a post-quantum
adversary could replay an old genuine descriptor inside a forged envelope with
a larger version and win the "newest record" comparison. With it, a replay
carries its own old sequence. This exposed a bug: the one production caller
sealed every descriptor with sequence 0 while counting the record version
separately. It now seals with the same counter it publishes with, which also
makes `DescriptorReplayCache` meaningful.

**2.7 Tombstones are refused for v3 addresses.** A tombstone's only
authentication would be the classical envelope signature, so it would let a
post-quantum adversary delete a service. Descriptors expire (at most 4 h)
instead.

**2.8 Lookup picks the best VALID record, not the highest version.** The old
code took the highest-version record and verified only that one, so one bad
record with a high version made the lookup fail. `lookup_descriptor` now
verifies every candidate and takes the highest sequence among those that pass.

**2.9 The old petname step is removed from descriptor lookup, and name
records are NOT made dual-signed here.** Architecture §14.1 keeps the
two-step name, key, descriptor lookup and asks for name records signed with
ML-DSA-65 + Ed25519, because "a CRQC forging a name record hijacks a service
permanently". This ADR does not deliver that. The old second step resolved a
name to a bare Ed25519 key (`hs<pubkey>.zero`), which cannot be checked
against any commitment, and that storage form is gone, so the old lookup and
`publish_hs_name_record` (no callers) are deleted rather than left pointing
at nothing. The §14.1 design is: a dual-signed name record that resolves to a
**v3 address** (trust in the name, classical or post-quantum depending on that
record), then address to descriptor as above. It needs a `ZeroDnsRecord`
format change that touches every record type, so it is its own ADR and
vector, filed as an open item rather than folded in here.

## 3. Wire impact

`spec/wire.md` is untouched: INTRO and RENDEZVOUS carry `service_pubkey(32)`
in full and do not carry descriptors. The DHT record format is unchanged; only
what a HiddenService record's `value` may contain, and the domain it may use,
is constrained. A new vector is added; no existing vector changes.

## 4. Costs

  * **Size.** A v4 descriptor is about 5.4 KB raw, 11 KB hex-encoded inside
    the record. The record length fields are u16, so it fits (limit 65535).
    The DHT carries it in one UDP datagram, which IP will fragment on a real
    network; a lost fragment loses the record and the client retries. The DHT
    already ran over plain UDP and nothing here raises that risk beyond the
    size.
  * **CPU.** A node verifies one ML-DSA-65 signature per accepted STORE. The
    cheaper checks (envelope Ed25519, key commitment) run first, so garbage
    that cannot name a real address is rejected before the expensive one.
  * **Existing services.** Every service republishes on its next start; the
    old `hs<pubkey>.zero` records are never read again and expire.

## 5. What this does not do

  * **Name records (§14.1) are still Ed25519-only and are no longer consumed by
    descriptor lookup (2.9).** A forged name record can still send a visitor
    who typed a name to an attacker's address; this ADR protects what happens
    once the address is known, not the name.
  * A passive observer of the DHT still sees which addresses are published.
    Blinded or per-period keys are a separate design.
  * It does not wire `.zero` resolution into SOCKS5; it supplies the verified
    descriptor lookup that resolution needs.
