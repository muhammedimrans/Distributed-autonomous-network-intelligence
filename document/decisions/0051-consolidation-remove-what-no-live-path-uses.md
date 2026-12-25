# 0051 — Consolidation: Remove What No Live Path Uses

**Date:** 2026-12-25
**Status:** Accepted (owner delegation, 2026-12-24), on branch `claude/v3-consolidation`
**Supersedes:** 0018 and 0027 (payments); 0019–0026 and 0043 (ZDIL); 0012 and 0044 (bridges, transport selector); the DHT and node-ad parts of earlier ADRs; decision D-P4 of 2026-09-26
**Affects:** `spec/wire.md` §5 (types `0x10`, `0x11` become reserved), most of `src/`, all of `docs/`,
`version2/`, `zero_features/`, `document/migration/`
**Does not affect:** cell sizes, headers, the handshake, the key schedule, the onion layers, the consensus schema

## 1. Problem

The tree held 138 source files and about 100,000 lines. `src/main.rs` and `src/lib.rs` each declared the same
~95 modules, so everything compiled twice and modules nobody called looked used. Audits kept finding features
that were written, tested and never connected. Each cost review time and none protected a user.

## 2. Decision

1. **One module tree.** `src/modules.rs`; `main.rs` only calls `run()`. Modules are private unless the test-only
   `internals` feature is on, so unreachable code is a compiler warning. CI rejects warnings, on Linux and
   Windows.
2. **Remove what no command reaches, and what weakens the design.**

| Removed | Why |
|---|---|
| Kademlia DHT, gossip, node ads, seed list, DHT admission tokens, `.zero` records in the DHT | Relays may come only from the signed consensus, so nothing it found could be used. DHT lookups for relays are attackable by design (Mittal & Borisov, CCS 2008; Wang, Mittal & Borisov, CCS 2010) and told strangers who runs a client |
| B′ payments and its two cell types | Never enabled, no settlement, no decided parameters |
| ZDIL telemetry | Its one live effect, exponential hold times, stays as `poisson_mixing` |
| obfs4-style morphing, TLS mimicry, bridges, transport selector | Morphing used a fixed key; nothing selected a bridge. The guard's real TLS 1.3 leg stays |
| Vanguards, hidden-service proof of work, v3 onion address, DHT descriptors | Not connected to the hidden-service path. ADR 0045 stays as the design for later |
| Local bandwidth accounting; `network`, `ops`, `validate`, `metrics`, `transport`, `dns`, `directory`, `admission`, `service` commands | They reported on the parts above |
| Relay registration and heartbeat over HTTP | The directory that accepted them no longer exists |
| Tests that checked copies of code pasted into the test, and a list of 125 V1 tests never written | They could not fail for a reason that matters |

3. **Not removed:** everything a client, relay or authority runs. The multi-process suite (circuit build, refusal
   of bad hops, authority outage, guard pinning, real HTTPS through four relays, capture of two consecutive
   links, hidden-service echo) passes unchanged in meaning.
4. **Deferred, and not part of a first release:** operator identity, probation and stake (ADRs 0029–0033);
   a credentialed link handshake (nothing left to pay for); hidden services beyond the demonstration.
5. **Accepted as merged:** ADRs 0047 and 0048.

## 3. Defects found on the way, all present before this change

| Defect | Effect |
|---|---|
| Mixing depended on an optional number on the relay's command line, which the installer never passed | No installed mix ever mixed. Now a mix always mixes, and a guard always opens its TLS port; `[level]` is gone from `zero node` |
| Guard did the TLS handshake inside its accept loop, without a timeout | One idle connection kept every other client out |
| Guard kept a socket and task for every TLS client that had left | File handles ran out over time |
| Any relay a client named last forwarded to the internet | Guards and mixes were open exits |
| Windows disconnect set the firewall to allow inbound on all profiles | The machine stayed exposed after using the VPN |
| Windows adapter names went from a shared temp file into an administrator's PowerShell | Local privilege escalation |
| Linux disconnect added a default route from a file in `/tmp` | Any local user could redirect traffic |
| `zero restore` wrote to any path the archive named | A crafted backup could overwrite any file |
| Authority, release and restored keys, backups and guard lists written world-readable | Key disclosure on shared machines |
| SOCKS5 errors logged the destination name | Forbidden by the logging rules |
| `.zero` names were sent to public DNS servers | Disclosed which hidden service a user wanted |
| Mixing delay cut off at 1.5 × mean | 22% of cells left at one predictable moment; now 10 × |
| Disconnect removed routes to four fixed addresses, not the guard's | The guard's direct route stayed behind |
| A relay without its installed identity invented another | It ran but no client could ever use it |
| Authority listeners stopped at the first failed `accept` | No new consensus until someone restarted them |
| Reputation credited successes under a key nothing read | Relays only ever lost score |

## 4. Consequences

* About half the source remains; the numbers are in `CHANGELOG.md`.
* An existing relay identity must be installed again: the ML-KEM secret is now its 64-byte seed.
* Everything removed is in the history of `main` at `4d024ef`.
* Older ADRs, and some source comments, cite files under `docs/`, `document/migration/` and `zero_features/`.
  Those are in the same history. The ADRs are records and are not edited.
