# Source layout

Modules are grouped by subsystem. Each file keeps its original module name
(`crate::wire_cell`, `crate::node_loop`, ...) — `lib.rs` / `main.rs` declare
them with `#[path = "<folder>/<file>.rs"]` — so moving a file between
folders never changes a `crate::` path.

| Folder | What lives here |
|---|---|
| `v3/` | V3 protocol core: cell format (`wire_cell`), handshake (`handshake_codec`, `handshake_engine`, `handshake_runtime`, `transcript`, `kdf`), onion layers (`onion_fwd`, `onion_bwd`, `bwd_reassembly`), replay windows, RETRY cookies (`retry`), MTU, consensus parameters/index/in-network fetch. |
| `client_runtime/` | Client daemon and its local interfaces: `daemon`, TUN (`tun`, `tun_windows`), DoH (`dns`), SOCKS5, IPC, NAT/STUN. |
| `relay/` | Relay node: packet dispatch (`node_loop`), exit forwarding (`forwarder`), shared forward/mix helpers (`reply`, `mix_local`), per-circuit state (`circuit`). |
| `path/` | Directory client and path selection: `directory`, `path_selection` (diversity rules, test-only node-rule switches), `guard`, `net_prefix`, `reputation`, `privacy` levels, `traffic_shaping`. |
| `discovery/` | DHT, `.zero` naming (`zero_dns`), NodeAds, gossip, bootstrap. |
| `transports/` | Transport adaptation layer: raw/obfs (`transport`), TLS 1.3, QUIC, transport selector, bridges, traffic morphing. |
| `identity/` | Node identity, certificates, key-at-rest protection, relay descriptors, self-publication, admission tokens. |
| `dirauth/` | Directory Authorities: consensus, votes, verification, trust roots, relay admission, PG-5 authority processes, dev consensus service. |
| `hs/` | Hidden services (`.zero`): descriptors, intro/rendezvous circuits, HS relay dispatch, vanguards. Still on the classical mechanism (progress.md P4). |
| `ops/` | Operations tooling: install, doctor, monitoring, metrics, validation, release management, accounting counters. |
| `legacy/` | Classical/Sphinx code scheduled for removal (progress.md P3): `sphinx`, `vpn`, demo `client`, `onion_build`, `pq_kdf`, `tun_stack`. |
| `zdil/` | Zero Distributed Intelligence Layer. |
| `payments_bprime/`, `bprime_bridge*` | B′ payments prototype (`payments_bprime` feature). |
| (root) | Cross-cutting: `lib.rs`, `main.rs`, `config`, `crypto`, `packet`, `ip_pkt`, `obs`, `url_validation`, in-crate test suites (`deep_tests`, `level_tests`). |

Tests that inspect source text locate files by name through
`tests/common/src_path.rs`, so they do not depend on this layout.
