# Admission Control

## What It Is

A per-node allowlist mechanism (`src/admission.rs`) that can gate whether a node's `NodeAd` announcements (self-certified DHT presence announcements, see `src/node_ads.rs`) are accepted, based on a token the announcing node presents.

## Why Zero Protocol Uses It

An operator running a private or invite-only deployment (or wanting to rate-limit/curate which nodes' announcements they honor) needs a way to restrict admission without modifying the core protocol.

## Why It Matters for Privacy

Admission tokens are a coarse, operator-local access-control mechanism — they don't themselves carry or protect anonymity properties; they gate whether a node's presence announcement is honored, a network-membership decision, not a per-circuit privacy one.

## Advantages

- Disabled by default (`enabled: false`), so a standard install doesn't accidentally restrict the network to an allowlist an operator never intended to set up.
- Simple allowlist model — easy to audit, no complex trust-scoring interacting with it.

## Where It Is Used

Any node evaluating whether to accept a `NodeAd` announcement.

## When It Is Used

At `NodeAd` validation time, only if `AdmissionConfig.enabled == true`.

## Protocol Flow

```
NodeAd announcement received
        |
        v
AdmissionConfig.enabled?
        |
       no  --> accept regardless of token (default behavior)
        |
       yes
        v
is_admitted(token)?  <- checked against allowed_tokens: HashSet<String>
        |
   no --> reject
        |
  yes --> accept
```

## Traffic Lifecycle

Control-plane — gates DHT announcement acceptance, not application data.

## Cryptography

None — token-based allowlist, not a cryptographic proof.

## Security Properties

A coarse binary gate; not designed as a strong Sybil-resistance mechanism on its own (compare to `14-guard-selection-and-path-diversity.md`'s diversity checks, or `25-local-accounting-and-reputation.md`'s Sybil-resistant identity binding, which are the mechanisms actually doing that work).

## Failure Behavior

Default (`enabled: false`): every node passes, i.e. fails open with respect to admission — by design, since the feature is opt-in.

## Performance / Cost Considerations

Negligible — a HashSet lookup.

## Configuration

`~/.zero_protocol/admission.toml` (`AdmissionConfig{allowed_tokens, enabled}`), managed via `zero admission add|remove|list`.

## Production Status

**Production implemented.**

## Tests and Validation

No specific test function names were enumerated in this research pass.

## Source Code

`src/admission.rs`.

## Related ADRs / Documentation

None specifically cited.

## Known Limitations / Gaps

None found specific to this feature; its scope is intentionally narrow (a simple allowlist), not a comprehensive Sybil-resistance mechanism.
