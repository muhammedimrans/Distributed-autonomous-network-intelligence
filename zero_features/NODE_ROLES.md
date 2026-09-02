# Node Roles

Zero Protocol V3 runs every role from one binary (`zero`, see `zero_features/01-core-architecture-and-cli.md`). This document catalogs every distinct role the codebase implements.

---

## Client

**Purpose**: the application-facing role — builds circuits, sends application traffic, consumes the directory/consensus.

**Responsibilities**: TUN device / SOCKS5 ingress capture, path/guard selection, circuit build (handshakes to each hop), onion-layer encryption of forward traffic and decryption of backward traffic, consensus fetch and verification, optional B′ payment increment closure to its Guard.

**Inputs**: application IP traffic (TUN) or SOCKS5 CONNECTs; the fetched consensus document; backward cells from its circuits.

**Outputs**: forward onion-encrypted cells to its Guard; optionally B′ CLOSE messages; DNS/`.zero` queries.

**Connections**: directly to its Guard only, for circuit-construction handshake cells — subsequent hops are reached via relay-mediated `EXTEND` (ADR 0028, `daemon.rs:4727-4995`). At privacy level L3, the client's NAT-punch step additionally sends raw UDP packets from its own socket directly to every hop (see `zero_features/06-circuit-construction-and-extend.md`'s "Known Limitations" section) — a separate, real gap distinct from circuit construction itself.

**Trust level**: trusts the consensus document (verified against locally-held authority keys), trusts nothing else by default.

**Cryptographic material**: no long-term identity required to *use* the network (a client doesn't need to be in the consensus); ephemeral X25519/ML-KEM-768 keys per handshake; a B′ `root_secret` if payments are enabled (never transmitted).

**State**: guard set (`~/.zero_protocol`), reputation store, B′ `ConcurrencyState` if enabled, transport-selector cache.

**Traffic visibility**: sees plaintext of its own application traffic (obviously) and the full path it built (which relays it's connected to) — does not see other clients' traffic.

**Privacy relevance**: the party every other privacy mechanism in this document set exists to protect.

**Startup**: `zero vpn`/`zero daemon [level]`. **Shutdown**: `zero daemon --disconnect` or process termination; circuits torn down, ephemeral keys zeroized.

**Persistence**: `~/.zero_protocol/*` (guard set, reputation, B′ state if enabled) — no long-term identity key persisted for the Client role itself (distinct from a relay's `node.toml`).

**Configuration**: `level` (privacy level), `--no-local-nodes`, `require_v3`.

---

## Guard

**Purpose**: the entry relay — the only hop that (by design) should see the client's real IP address.

**Responsibilities**: accepts `CREATE` from clients, forwards/mixes cells onward, dispatches B′ `BPRIME_INCREMENT_CLOSE` if payments are enabled (Guard-side acceptance).

**Inputs**: client `CREATE`, forward cells, B′ CLOSE messages.

**Outputs**: `CREATED`, forwarded cells to the next hop, B′ ACK messages, backward cells toward the client.

**Connections**: client (upstream), next hop (downstream).

**Trust level**: the intended highest-visibility role, and the implementation matches this for circuit-construction handshake traffic — the Guard alone receives `CREATE`/`EXTEND` cells directly from the client. At privacy level L3, the client's NAT-punch step also reaches Mix/Exit hops directly at the transport layer (see "Known Limitations" in `zero_features/06-circuit-construction-and-extend.md`), which narrows the Guard's visibility advantage specifically at that level.

**Cryptographic material**: long-term Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768 identity (from `zero node install --type guard`).

**State**: per-circuit `V3RelaySession`s, B′ per-cid credential cache (transient, in-memory only — never persisted, see `zero_features/23-bprime-payments-protocol.md`).

**Traffic visibility**: client's real IP; cannot see plaintext application data or the destination (still onion-encrypted).

**Privacy relevance**: the role CLAUDE.md's threat model is most protective of correctly isolating.

**Startup**: `zero node install --type guard`, then `zero node <addr>`. **Shutdown**: process termination — circuit state is not persisted across restarts (matches ADR 0027 §10's "Guard restart" row, see `zero_features/23-bprime-payments-protocol.md`).

**Persistence**: `node.toml` (long-term identity, see `zero_features/02-node-installation-and-identity.md`); no per-circuit or per-client state persisted.

**Configuration**: `--bind`, `--monitor-port`.

---

## Mix

**Purpose**: an intermediate relay hop, providing additional onion layers and mixing.

**Responsibilities**: peels/applies one onion layer per direction, participates in the shared Poisson-mixing queue.

**Inputs/Outputs**: cells from/to its upstream and downstream neighbors on a circuit.

**Connections**: upstream and downstream hop only, for circuit-construction and forwarding — reached via relay-mediated `EXTEND`, not dialed by the client (see Guard's entry above for the separate, narrower L3 NAT-punch caveat).

**Trust level**: intended to never see the client's real IP nor the final destination.

**Cryptographic material**: same four-keypair identity as any relay role.

**State**: per-circuit `V3RelaySession`s.

**Traffic visibility**: onion-encrypted cells only; cannot see plaintext.

**Startup/Shutdown/Persistence/Configuration**: identical pattern to Guard, via `zero node install --type mix`.

---

## Exit

**Purpose**: the last hop — makes the real destination connection and sees plaintext application data (but never the client's identity, by design).

**Responsibilities**: peels the final onion layer, opens real TCP/UDP connections to destinations, enforces exit policy (SSRF/BitTorrent/SMTP/low-port blocking), synthesizes reply cells.

**Inputs**: forward onion-peeled application data (IP packets).

**Outputs**: real network connections to destinations; backward onion-sealed reply cells.

**Connections**: upstream hop (Mix or Guard, depending on circuit length) and the real destination.

**Trust level**: sees the destination and plaintext content, never the client's identity (by design).

**Cryptographic material**: same four-keypair identity as any relay role, plus the `e2e` session key (return-traffic AEAD boundary).

**State**: `ExitPolicy` config, `V3TcpFlow` table (CID-scoped, bounded).

**Traffic visibility**: destination address, plaintext application content — the mirror-image visibility to the Guard's client-IP visibility.

**Privacy relevance**: the role whose visibility CLAUDE.md's forbidden-telemetry rules most directly constrain from ever being logged.

**Startup/Shutdown/Persistence/Configuration**: `zero node install --type exit`; exit policy at `~/.zero_protocol/exit_policy.toml`.

---

## Admin DA (dev/test only)

**Purpose**: descriptor intake and vote production for the PG-5 dev/test consensus harness.

See `zero_features/13-authoritative-nodes-and-pg5.md` and `AUTHORITY_AND_CONSENSUS.md` for full detail. **DEV/TEST only** — `dev-fixtures` Cargo feature required; explicitly "NOT production PG-5" per its own module doc comments.

**Startup**: `zero admin-da start --config <path>` (after `zero admin-da keygen`).

---

## Trust Anchor (dev/test only)

**Purpose**: independently re-derives and byte-compares the aggregated consensus candidate before signing — "the load-bearing security control of the whole PG-5 split."

See `zero_features/13-authoritative-nodes-and-pg5.md` and `AUTHORITY_AND_CONSENSUS.md`. **DEV/TEST only**.

**Startup**: `zero trust-anchor keygen|run-once|start|partial-sign|merge-once|merge-start --config <path>`.

---

## Dev Consensus Service (dev/test only)

**Purpose**: a simplified dev HTTP service serving relay-descriptor-derived consensus, for local testing without the full PG-5 pipeline.

**Startup**: `zero dev-consensus-service --bind <addr>`. **DEV/TEST only**, `dev-fixtures`-gated.

---

## Directory Publisher / Consumer

Not a separate process role — `DirectoryClient` (client-side consumption) is a library component used by the Client role; the publication side is the PG-5 pipeline's `dev_pg5_service` publication server (dev/test) or, in a production deployment, whatever HTTP endpoint an operator configures `dir_url` to point at (no production directory-server implementation ships in this repository beyond the dev harness).

---

## Cross-Role Summary Table

| Role | Sees client IP | Sees destination | Sees plaintext | Long-term identity | DEV/TEST only |
|---|---|---|---|---|---|
| Client | (is the client) | (chose it) | yes (own traffic) | no | no |
| Guard | **yes** (by design) | no | no | yes | no |
| Mix | no (by design) | no | no | yes | no |
| Exit | no (by design) | **yes** | **yes** | yes | no |
| Admin DA | n/a | n/a | n/a | dev fixture | **yes** |
| Trust Anchor | n/a | n/a | n/a | dev fixture | **yes** |

**Caveat, repeated deliberately from `zero_features/06-circuit-construction-and-extend.md`**: the "by design" column above is implemented for circuit-construction handshake traffic — the client dials only the Guard, and relay-mediated `EXTEND` dispatch (ADR 0028) has each relay reach the next hop itself. The one place this table is not yet fully accurate is privacy level L3, where a separate NAT-punch step sends UDP packets from the client's own socket directly to every hop. See `SECURITY_MODEL.md` for how this narrower gap is scoped.
