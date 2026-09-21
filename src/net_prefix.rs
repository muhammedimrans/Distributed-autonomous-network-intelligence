//! Shared IPv4/IPv6 network-prefix comparison for path-diversity Rule 3
//! (ADR 0013 §2, ADR 0035). Single implementation; `path_selection.rs`'s
//! `DiversityValidator::same_subnet` and `directory.rs`'s `same_subnet`
//! both delegate here instead of each carrying their own octet/segment
//! slicing.

use std::net::{IpAddr, SocketAddr};

/// IPv4 network-prefix width used by diversity Rule 3 (ADR 0013 §2): two
/// hops sharing this many leading bits are considered the same subnet.
pub const IPV4_PREFIX_BITS: u32 = 16;

/// IPv6 network-prefix width used by diversity Rule 3 (ADR 0013 §2).
pub const IPV6_PREFIX_BITS: u32 = 32;

/// Core mask-arithmetic prefix comparison. `v4_bits`/`v6_bits` let callers
/// pass a narrower or wider prefix than the standard Rule 3 width if a
/// future caller ever needs that (none does today — both current callers
/// pass [`IPV4_PREFIX_BITS`]/[`IPV6_PREFIX_BITS`]).
///
/// Cross-family pairs (one IPv4, one IPv6) always return `false` — an
/// IPv4 address and an IPv6 address are never "the same subnet."
pub fn same_prefix(a: IpAddr, b: IpAddr, v4_bits: u32, v6_bits: u32) -> bool {
    match (a, b) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) => {
            let mask = mask32(v4_bits);
            (u32::from(a4) & mask) == (u32::from(b4) & mask)
        }
        (IpAddr::V6(a6), IpAddr::V6(b6)) => {
            let mask = mask128(v6_bits);
            (u128::from(a6) & mask) == (u128::from(b6) & mask)
        }
        _ => false,
    }
}

/// `prefix_bits` leading one-bits, rest zero. `prefix_bits >= 32` yields
/// all-ones (`!0`); `prefix_bits == 0` yields all-zeros.
fn mask32(prefix_bits: u32) -> u32 {
    if prefix_bits >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_bits)
    }
}

/// Same shape as [`mask32`], for the 128-bit IPv6 address space.
fn mask128(prefix_bits: u32) -> u128 {
    if prefix_bits >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_bits)
    }
}

/// `&str` wrapper matching the two current call sites' existing signature:
/// each side is a `SocketAddr` string (`"ip:port"`); the port is ignored.
///
/// Preserves existing behaviour exactly, including for unparseable input:
/// a side that fails to parse as a `SocketAddr` makes the pair compare as
/// *not* the same subnet (`false`), never an error and never `true`. This
/// is preserved, not endorsed — an unparseable address silently passing
/// the diversity check (rather than being rejected as invalid input
/// upstream) is carried over unchanged from the pre-existing
/// `DiversityValidator::same_subnet`/`directory::same_subnet`
/// implementations this module replaces, and is recorded as an open item
/// in ADR 0035 rather than fixed here, since fixing it would change
/// diversity-check behaviour beyond what that ADR scopes.
pub fn same_subnet(a: &str, b: &str) -> bool {
    let ip_a = a.parse::<SocketAddr>().ok().map(|s| s.ip());
    let ip_b = b.parse::<SocketAddr>().ok().map(|s| s.ip());
    match (ip_a, ip_b) {
        (Some(a), Some(b)) => same_prefix(a, b, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- mask-arithmetic equivalence against the old octet/segment
    // comparison this module replaces ----

    fn old_ipv4(a: &str, b: &str) -> bool {
        let a: std::net::Ipv4Addr = a.parse().unwrap();
        let b: std::net::Ipv4Addr = b.parse().unwrap();
        a.octets()[0..2] == b.octets()[0..2]
    }

    fn old_ipv6(a: &str, b: &str) -> bool {
        let a: std::net::Ipv6Addr = a.parse().unwrap();
        let b: std::net::Ipv6Addr = b.parse().unwrap();
        a.segments()[0..2] == b.segments()[0..2]
    }

    #[test]
    fn ipv4_matches_old_octet_comparison_same_16() {
        let a = "89.167.84.13".parse().unwrap();
        let b = "89.167.200.1".parse().unwrap();
        assert_eq!(
            same_prefix(a, b, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS),
            old_ipv4("89.167.84.13", "89.167.200.1")
        );
        assert!(same_prefix(a, b, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS));
    }

    #[test]
    fn ipv4_matches_old_octet_comparison_different_16() {
        let a = "89.167.84.13".parse().unwrap();
        let b = "204.168.177.167".parse().unwrap();
        assert_eq!(
            same_prefix(a, b, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS),
            old_ipv4("89.167.84.13", "204.168.177.167")
        );
        assert!(!same_prefix(a, b, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS));
    }

    #[test]
    fn ipv4_boundary_first_16_bits_differ_by_one() {
        // 204.168.x.x vs 204.169.x.x: differ in the 16th bit, must NOT match.
        let a: std::net::Ipv4Addr = "204.168.255.255".parse().unwrap();
        let b: std::net::Ipv4Addr = "204.169.0.0".parse().unwrap();
        assert_eq!(
            same_prefix(
                IpAddr::V4(a),
                IpAddr::V4(b),
                IPV4_PREFIX_BITS,
                IPV6_PREFIX_BITS
            ),
            old_ipv4("204.168.255.255", "204.169.0.0")
        );
        assert!(!same_prefix(
            IpAddr::V4(a),
            IpAddr::V4(b),
            IPV4_PREFIX_BITS,
            IPV6_PREFIX_BITS
        ));
    }

    #[test]
    fn ipv4_boundary_last_16_bits_differ_still_matches() {
        // 204.168.0.0 vs 204.168.255.255: identical first 16 bits, must match.
        let a: std::net::Ipv4Addr = "204.168.0.0".parse().unwrap();
        let b: std::net::Ipv4Addr = "204.168.255.255".parse().unwrap();
        assert_eq!(
            same_prefix(
                IpAddr::V4(a),
                IpAddr::V4(b),
                IPV4_PREFIX_BITS,
                IPV6_PREFIX_BITS
            ),
            old_ipv4("204.168.0.0", "204.168.255.255")
        );
        assert!(same_prefix(
            IpAddr::V4(a),
            IpAddr::V4(b),
            IPV4_PREFIX_BITS,
            IPV6_PREFIX_BITS
        ));
    }

    #[test]
    fn ipv6_matches_old_segment_comparison_same_32() {
        let a: std::net::Ipv6Addr = "2001:db8:1:2::1".parse().unwrap();
        let b: std::net::Ipv6Addr = "2001:db8:9:9::2".parse().unwrap();
        assert_eq!(
            same_prefix(
                IpAddr::V6(a),
                IpAddr::V6(b),
                IPV4_PREFIX_BITS,
                IPV6_PREFIX_BITS
            ),
            old_ipv6("2001:db8:1:2::1", "2001:db8:9:9::2")
        );
        assert!(same_prefix(
            IpAddr::V6(a),
            IpAddr::V6(b),
            IPV4_PREFIX_BITS,
            IPV6_PREFIX_BITS
        ));
    }

    #[test]
    fn ipv6_matches_old_segment_comparison_different_32() {
        let a: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let b: std::net::Ipv6Addr = "2001:db9::1".parse().unwrap();
        assert_eq!(
            same_prefix(
                IpAddr::V6(a),
                IpAddr::V6(b),
                IPV4_PREFIX_BITS,
                IPV6_PREFIX_BITS
            ),
            old_ipv6("2001:db8::1", "2001:db9::1")
        );
        assert!(!same_prefix(
            IpAddr::V6(a),
            IpAddr::V6(b),
            IPV4_PREFIX_BITS,
            IPV6_PREFIX_BITS
        ));
    }

    #[test]
    fn ipv6_boundary_32nd_bit_differs() {
        // 2001:0db8: vs 2001:0db9: differ in the second segment's low bit
        // (bit 32), must NOT match.
        let a: std::net::Ipv6Addr = "2001:db8:ffff:ffff::".parse().unwrap();
        let b: std::net::Ipv6Addr = "2001:db9::".parse().unwrap();
        assert_eq!(
            same_prefix(
                IpAddr::V6(a),
                IpAddr::V6(b),
                IPV4_PREFIX_BITS,
                IPV6_PREFIX_BITS
            ),
            old_ipv6("2001:db8:ffff:ffff::", "2001:db9::")
        );
        assert!(!same_prefix(
            IpAddr::V6(a),
            IpAddr::V6(b),
            IPV4_PREFIX_BITS,
            IPV6_PREFIX_BITS
        ));
    }

    #[test]
    fn cross_family_never_matches() {
        let v4: IpAddr = "89.167.84.13".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(!same_prefix(v4, v6, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS));
        assert!(!same_prefix(v6, v4, IPV4_PREFIX_BITS, IPV6_PREFIX_BITS));
    }

    // ---- &str wrapper: SocketAddr parsing, port-agnostic, unparseable -> false ----

    #[test]
    fn str_wrapper_same_16_ignores_port() {
        assert!(same_subnet("204.168.177.167:9001", "204.168.174.147:9002"));
    }

    #[test]
    fn str_wrapper_different_16() {
        assert!(!same_subnet("89.167.84.13:9001", "204.168.177.167:9002"));
    }

    #[test]
    fn str_wrapper_unparseable_returns_false_not_error() {
        assert!(!same_subnet("not-an-address", "204.168.177.167:9002"));
        assert!(!same_subnet("204.168.177.167:9002", "not-an-address"));
        assert!(!same_subnet("not-an-address", "also-not-one"));
    }

    #[test]
    fn str_wrapper_cross_family() {
        assert!(!same_subnet("89.167.84.13:9001", "[2001:db8::1]:9001"));
    }
}
