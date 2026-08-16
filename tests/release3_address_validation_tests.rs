//! Release 3 — address validation tests.

use zero_protocol::zero_dns::validate_announce_addr;

#[test]
fn valid_public_ip_accepted() {
    assert!(validate_announce_addr("203.0.113.1:9001").is_ok());
}

#[test]
fn valid_high_port_accepted() {
    assert!(validate_announce_addr("89.167.84.13:65535").is_ok());
}

#[test]
fn unspecified_rejected() {
    assert!(validate_announce_addr("0.0.0.0:9001").is_err());
}

#[test]
fn loopback_rejected() {
    assert!(validate_announce_addr("127.0.0.1:9001").is_err());
    assert!(validate_announce_addr("127.5.5.5:9001").is_err());
}

#[test]
fn port_zero_rejected() {
    assert!(validate_announce_addr("1.2.3.4:0").is_err());
}

#[test]
fn private_10_rejected() {
    assert!(validate_announce_addr("10.0.0.1:9001").is_err());
    assert!(validate_announce_addr("10.255.255.255:9001").is_err());
}

#[test]
fn private_172_rejected() {
    assert!(validate_announce_addr("172.16.0.1:9001").is_err());
    assert!(validate_announce_addr("172.31.255.255:9001").is_err());
}

#[test]
fn public_172_above_31_accepted() {
    // 172.32.x.x is not private.
    assert!(validate_announce_addr("172.32.0.1:9001").is_ok());
}

#[test]
fn private_192_168_rejected() {
    assert!(validate_announce_addr("192.168.1.1:9001").is_err());
    assert!(validate_announce_addr("192.168.255.255:9001").is_err());
}

#[test]
fn link_local_rejected() {
    assert!(validate_announce_addr("169.254.1.1:9001").is_err());
}

#[test]
fn broadcast_rejected() {
    assert!(validate_announce_addr("255.255.255.255:9001").is_err());
}

#[test]
fn multicast_rejected() {
    assert!(validate_announce_addr("224.0.0.1:9001").is_err());
    assert!(validate_announce_addr("239.255.255.255:9001").is_err());
}

#[test]
fn malformed_rejected() {
    assert!(validate_announce_addr("not-an-addr").is_err());
    assert!(validate_announce_addr("").is_err());
    assert!(validate_announce_addr("1.2.3.4").is_err()); // missing port
    assert!(validate_announce_addr("1.2.3.999:9001").is_err()); // bad octet
}

#[test]
fn ipv6_loopback_rejected() {
    assert!(validate_announce_addr("[::1]:9001").is_err());
}

#[test]
fn ipv6_unspecified_rejected() {
    assert!(validate_announce_addr("[::]:9001").is_err());
}

#[test]
fn ipv6_multicast_rejected() {
    assert!(validate_announce_addr("[ff00::1]:9001").is_err());
}

#[test]
fn ipv6_valid_accepted() {
    // 2001:db8:: documentation prefix is not multicast/loopback/unspecified;
    // we accept it for validation purposes.
    assert!(validate_announce_addr("[2001:db8::1]:9001").is_ok());
}
