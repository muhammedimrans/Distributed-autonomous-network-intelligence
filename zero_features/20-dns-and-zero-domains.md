# DNS Resolution and `.zero` Decentralized Domains

## What It Is

Two related mechanisms: a local DNS-over-HTTPS (DoH) proxy for ordinary internet domains (`src/dns.rs`), and a fully decentralized `.zero` name system backed by the Kademlia DHT with self-certified, Ed25519-signed records (`src/zero_dns.rs`).

## Why Zero Protocol Uses It

Ordinary DNS queries sent in the clear (even over an anonymized transport) can leak destination information to whichever resolver handles them; DoH provides transport encryption for standard lookups. `.zero` domains solve a different problem: naming resources (including hidden services) without any central registrar, using a DHT and self-certification instead.

## Why It Matters for Privacy

DoH prevents a local network observer from trivially reading DNS query contents in transit to the resolver. `.zero`'s self-certified ownership model (first pubkey to successfully store a record for a domain owns it) means no registrar can be compelled to reveal, transfer, or censor a `.zero` name registration, because no registrar exists.

## Advantages

- DoH queries fan out in parallel to multiple providers (Cloudflare/Google/Quad9) with caching, rather than depending on a single resolver.
- `.zero` records are self-certifying (Ed25519-signed, ownership locked to the first successful claimant) — no registration authority to compromise or subpoena.
- `.zero` domain handling is integrated at both the DNS layer (`dns.rs::handle_zero_query`) and the SOCKS5 layer (`socks5.rs`'s `.zero` suffix check), so `.zero` names resolve correctly regardless of which application-ingress path is used.

## Where It Is Used

Client: DoH proxy and `.zero` resolution both run client-side. `.zero` records are written by whichever party owns that name (could be any node — a hidden service operator publishing their own address, for instance).

## When It Is Used

DoH: for every ordinary DNS query the client's applications make. `.zero`: whenever an application queries a `.zero`-suffixed name, either via the local DNS proxy or via a SOCKS5 CONNECT to a `.zero` hostname.

## Protocol Flow

```
DNS query arrives at local proxy (127.0.0.1:5354, or port 53 relay)
        |
        v
zero_dns::is_zero_domain(qname)?
        |
       yes                              no
        |                                |
        v                                v
handle_zero_query():              forward to DoH providers
  DHT iterative_find_value           (Cloudflare/Google/Quad9,
  key = SHA-256("zero-dns-v1:"       parallel fan-out + cache)
       + normalized_domain)
        |
        v
build DNS wire response from matching ZeroDnsRecord(s)
```

```
SOCKS5 CONNECT to a hostname ending in ".zero"
        |
        v
handle_zero_domain(): DHT descriptor lookup (distinct from a plain A-record
  lookup — this resolves to a hidden-service descriptor, see 21-hidden-services.md)
```

## Traffic Lifecycle

Application ingress / name-resolution, occurring before circuit selection for the resolved destination (ordinary DNS) or before hidden-service circuit construction (`.zero`).

## Cryptography

`.zero` records: Ed25519 signature over the record content (`sign`/`verify`, `zero_dns.rs:202-240`); DHT key = `SHA-256("zero-dns-v1:" + normalized_domain)`.

## Security Properties

- **Self-certified `.zero` ownership**: first-claimant model, Ed25519-signed — no central authority to compromise.
- **DoH transport encryption** for ordinary DNS queries.
- **No `.zero`-specific verification bypass**: `.zero` records are checked the same way regardless of which ingress path (DNS proxy or SOCKS5) triggered the lookup.

## Failure Behavior

If the DHT is unavailable, `.zero` queries via the DNS proxy fall through to DoH, which will SERVFAIL for `.zero` names (DoH providers have no knowledge of this namespace) — an honest failure, not a silent misresolution.

## Performance / Cost Considerations

DHT lookups (`.zero`) inherently cost more round trips than a cached DoH answer; no numerical latency data is present in the repository.

## Configuration

`DNS_PROXY_ADDR` (127.0.0.1:5354), optional port-53 relay for platforms needing plain DNS forwarded to the DoH proxy. Record types supported by `.zero`: A, AAAA, CNAME, TXT, MX, SRV, plus internal-only `NodeAd` and `HiddenService` types.

## Production Status

**Production implemented** for both mechanisms.

## Tests and Validation

No specific `#[test]` function names for `dns.rs`/`zero_dns.rs` were enumerated in this research pass; a reader citing test coverage for this feature should check those files' own test modules directly.

## Source Code

`src/dns.rs` (DoH proxy, `.zero` query routing), `src/zero_dns.rs` (`ZeroDnsRecord`, signing/verification, DHT key derivation, `is_zero_domain`), `src/dht.rs` (the underlying Kademlia DHT `.zero` records are stored in), `src/node_ads.rs` (a related self-certified DHT announcement mechanism for node roles, distinct from but architecturally similar to `.zero` records).

## Related ADRs / Documentation

None specifically cited for this feature in the ADR set reviewed; see `21-hidden-services.md` for the related hidden-service descriptor lookup that also rides the DHT.

## Known Limitations / Gaps

None found specific to this feature beyond the inherent fail-through-to-SERVFAIL behavior when the DHT is unavailable, which is an honest failure mode rather than a gap.
