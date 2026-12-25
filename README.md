# Zero Protocol

A post-quantum, multi-hop VPN with a mixing layer, in Rust. One binary, `zero`, runs every role.

**Status: pre-alpha. Do not rely on it for your safety.** It has had no independent review, and hidden
services are a demonstration. What is left before a first release is in [`progress.md`](progress.md).

## What it does

A client builds a circuit of two to four relays. Each relay knows only its neighbours: the Guard sees the
client but not the destination, the Exit sees the destination but not the client.

| Level | Hops | Path | Extra |
|---|---|---|---|
| 1 | 2 | Guard → Exit | fastest, no mixing |
| 2 | 3 | Guard → Mix → Exit | one mix |
| 3 | 4 | Guard → Mix → Mix → Exit | two mixes, three circuits at once, loop cells |

A mix holds every cell for a random time (20 ms on average) and sends them out in a different order. That costs
speed; use level 1 when speed matters more.

Every round trip crosses the relays, 0.5 to 0.8 s when they are on three continents, so the client saves them where it
can: connections open at once, and their data follows without waiting (ADR 0054).

- **Handshake with each hop:** X25519 + ML-KEM-768, both required. There is no classical fallback.
- **Relay keys** come only from a consensus signed by a threshold of authorities with ML-DSA-65 and Ed25519.
- **Every cell is 1320 bytes** and is re-encrypted at every hop with Adiantum (forward) or ChaCha20
  (backward, sealed end to end with XChaCha20-Poly1305), so no two links carry the same bytes.
- **The client extends one hop at a time through the circuit.** It never contacts any relay but its Guard.
- **Containment (Linux):** an nftables table allows only loopback, the tunnel and the Guard. It stays in
  place if the daemon dies, until you disconnect. If it cannot be installed, the client refuses to connect.
- **TLS to the Guard:** `use_real_tls = true` wraps the first link in TLS 1.3 on port 8443.
- **Steady circuits (default at level 3):** the same number of cells every second in both directions, used or not. An
  observer of both ends then cannot simply match them by time and volume. It costs 3.5 GB an hour and speed: see
  ADRs 0055 and 0056. `steady_rate = 0` turns it off, `1` to `4` sets another speed, for every level.
- **DNS** goes through the tunnel (DoH); `.zero` names never leave the machine.

The wire format and handshake are specified in [`spec/`](spec/), with test vectors. Why things are the way
they are: [`document/decisions/`](document/decisions/).

## Build and test

```bash
cargo build --release                              # client and relay
cargo build --release --features authority-live    # also the authority commands
cargo test --lib
scripts/run_integration_tests.sh                   # everything that needs no root
sudo -E env "PATH=$PATH" scripts/run_integration_tests.sh multiprocess   # a real network of processes
```

| Feature | Use |
|---|---|
| `authority-live` | Admin DA, Trust Anchor and relay-admission commands |
| `dev-fixtures` | Tests only: published keys. Never deploy it |
| `testnet-unsafe-diversity` | Test networks whose relays share a provider or subnet. Client only, never deploy it |
| `internals` | Set by the test suite only |

## Use

```bash
sudo zero daemon --dir https://directory.example   # needs ~/.zero_protocol/dirauth_roots.toml
zero daemon --connect 3
zero daemon --status
zero daemon --disconnect
```

Once connected, the whole system goes through the tunnel. A SOCKS5 proxy listens on `127.0.0.1:1080` and a
DNS-over-HTTPS proxy on `127.0.0.1:5354`. Windows needs `wintun.dll` next to the binary, and
`containment = false`, because containment exists only on Linux so far.

- Run a relay: [`document/guides/relay.md`](document/guides/relay.md)
- Run the authorities: [`document/guides/authority.md`](document/guides/authority.md)

Settings live in `~/.zero_protocol/config.toml`; every field is documented in `src/config.rs`.

## The source

| Directory | Holds |
|---|---|
| `src/v3` | cells, handshake, key schedule, onion layers, replay windows, rekeying |
| `src/client_runtime` | daemon, TUN, SOCKS5, DNS, containment |
| `src/relay` | relay loop, exit forwarding |
| `src/path` | consensus loading, guards, path selection, reputation, link padding |
| `src/dirauth` | consensus verification; Admin DA and Trust Anchor |
| `src/identity`, `src/ops` | descriptors, installation, enrollment, backup, upgrades |
| `src/transports` | the guard's TLS leg, NAT punching |
| `src/hs` | hidden-service echo demonstration |

Every module is private to one module tree (`src/modules.rs`), so code that no command reaches is a compiler
warning, and CI rejects warnings.

License: MIT.
