# Application Ingress: TUN Device

## What It Is

The mechanism by which real, unmodified OS-level applications get their IP traffic captured and routed into Zero Protocol: a virtual TUN network interface (`src/tun.rs` on Unix via the `tun2` crate, `src/tun_windows.rs` on Windows via `wintun`), created by `daemon.rs::start_vpn`.

## Why Zero Protocol Uses It

A TUN device is what makes Zero Protocol usable as a transparent, whole-system VPN rather than something every application needs to be individually configured (e.g., SOCKS5-aware) to use — any application's normal IP traffic is captured at the OS routing layer without modification.

## Why It Matters for Privacy

Whole-system capture prevents the class of "app that doesn't respect the proxy setting" leaks common with SOCKS5-only setups — if an application can't be configured to use a proxy, or ignores the setting, its traffic still doesn't leave the real network interface in the clear when a TUN device is the default route.

## Advantages

- Real, non-stub implementations on both Unix (`tun2`) and Windows (`wintun`) — Windows support includes split-tunnel routing, a kill switch, and DNS redirection, not a reduced feature set.
- A dedicated OS read thread per platform decouples packet capture from the async runtime's own scheduling, avoiding capture-loop starvation under load.

## Where It Is Used

Client only.

## When It Is Used

For the entire duration of a `zero vpn`/`zero daemon` session, from TUN device creation until disconnect.

## Protocol Flow

```
OS routes application traffic to the TUN interface (zp0)
        |
        v
create_tun(): OS-native read thread captures raw bytes
        |
        v
strip macOS utun 4-byte framing if present; filter to IP packets only (ip_pkt::is_ip_packet)
        |
        v
capture_tx (mpsc channel) -> TunHandle.capture_rx
        |
        v
daemon.rs main capture loop (daemon.rs:2796-2835):
   drop non-IP / multicast / broadcast
   TCP and NOT require_v3?  -> classical userspace TCP stack (tun_stack_tx)
   otherwise (require_v3, or non-TCP)  -> real V3 onion-forward pipeline (sphinx_pkt_tx)
```

## Traffic Lifecycle

Application ingress — the very first stage of the traffic lifecycle described in `TRAFFIC_LIFECYCLE.md`, before circuit selection or any cryptographic operation.

## Cryptography

None at this stage — packets are plaintext IP until they reach the onion-forward pipeline.

## Security Properties

Not a cryptographic boundary; this is the capture point, not a protection mechanism in itself. The privacy properties come from what happens *after* capture (see `06`–`10`, `15`).

## Failure Behavior

Malformed or non-IP packets from the TUN device are dropped at capture time (`is_ip_packet` filter) — never forwarded as-is.

## Performance / Cost Considerations

No numerical throughput data present in the repository.

## Configuration

TUN interface name (`zp0`), `CLIENT_TUN_IP` (the fixed client-side IP address used on the virtual interface). `require_v3` (daemon config) determines whether captured TCP goes through the classical userspace stack or is forced through the V3 pipeline.

## Production Status

**Production implemented** on both Unix and Windows.

## Tests and Validation

No dedicated `tun.rs`/`tun_windows.rs` unit tests were enumerated in this research pass (packet-capture code inherently depends on OS-level TUN device creation, which is not typically exercised in a unit-test sandbox). See `19-socks5-and-tcp-udp-bridging.md` for the downstream bridge tests that *are* unit-testable and do exercise the shared V3 pipeline this feature feeds into.

## Source Code

`src/tun.rs`, `src/tun_windows.rs`, `src/tun_stack.rs` (classical userspace TCP stack for non-`require_v3` TCP), `src/ip_pkt.rs` (`is_ip_packet` and shared IP/TCP segment builders), `src/daemon.rs` (`start_vpn`, capture loop).

## Related ADRs / Documentation

`docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md` (referenced directly in `daemon.rs`/`socks5.rs`/`forwarder.rs` comments — the design rationale for routing captured TCP through the real V3 pipeline rather than a separate classical path).

## Known Limitations / Gaps

- **Windows route-verification asymmetry**: Unix's `verify_split_routes_installed` stub always returns `true` (no real verification), whereas Windows actually re-parses `route print` output to confirm split-tunnel routes are installed — a genuine, documented platform asymmetry in verification rigor (not in actual routing correctness).
- Windows' kill switch disables/re-enables IPv6 bindings on physical adapters via PowerShell; it is not a full outbound-block firewall kill switch in the sense some VPN products implement.
