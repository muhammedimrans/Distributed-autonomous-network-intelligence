//! AUTH-05 integration tests — directory URL policy enforcement.
//!
//! Verifies that `validate_directory_url` correctly accepts loopback HTTP and
//! all HTTPS URLs, while rejecting plain HTTP to non-loopback hosts.

use zero_protocol::url_validation::validate_directory_url;

// ── Accepted URLs ─────────────────────────────────────────────────────────────

#[test]
fn http_127_0_0_1_with_port_is_accepted() {
    assert!(validate_directory_url("http://127.0.0.1:8080").is_ok());
}

#[test]
fn http_127_0_0_1_without_port_is_accepted() {
    assert!(validate_directory_url("http://127.0.0.1").is_ok());
}

#[test]
fn http_localhost_with_port_is_accepted() {
    assert!(validate_directory_url("http://localhost:8080").is_ok());
}

#[test]
fn http_localhost_without_port_is_accepted() {
    assert!(validate_directory_url("http://localhost").is_ok());
}

#[test]
fn http_ipv6_loopback_with_port_is_accepted() {
    assert!(validate_directory_url("http://[::1]:8080").is_ok());
}

#[test]
fn http_ipv6_loopback_without_port_is_accepted() {
    assert!(validate_directory_url("http://[::1]").is_ok());
}

#[test]
fn https_public_hostname_is_accepted() {
    assert!(validate_directory_url("https://dir.zerovpn.net:443").is_ok());
}

#[test]
fn https_public_ip_is_accepted() {
    assert!(validate_directory_url("https://203.0.113.1:8443").is_ok());
}

#[test]
fn https_no_port_is_accepted() {
    assert!(validate_directory_url("https://directory.example.com/api/v1").is_ok());
}

// ── Rejected URLs ─────────────────────────────────────────────────────────────

#[test]
fn http_public_ip_is_rejected() {
    let r = validate_directory_url("http://203.0.113.1:8080");
    assert!(r.is_err(), "public IP HTTP must be rejected");
    let msg = r.unwrap_err();
    assert!(
        msg.contains("AUTH-05"),
        "error must reference AUTH-05; got: {msg}"
    );
}

#[test]
fn http_domain_name_is_rejected() {
    let r = validate_directory_url("http://dir.example.com");
    assert!(r.is_err());
    assert!(r.unwrap_err().contains("AUTH-05"));
}

#[test]
fn http_internal_hostname_is_rejected() {
    let r = validate_directory_url("http://internal.corp:9000");
    assert!(r.is_err());
    assert!(r.unwrap_err().contains("AUTH-05"));
}

#[test]
fn empty_url_is_rejected() {
    assert!(validate_directory_url("").is_err());
}

#[test]
fn whitespace_only_is_rejected() {
    assert!(validate_directory_url("  ").is_err());
}

#[test]
fn unknown_scheme_is_rejected() {
    assert!(validate_directory_url("ws://127.0.0.1:8080").is_err());
}

#[test]
fn https_missing_host_is_rejected() {
    assert!(validate_directory_url("https://").is_err());
}

#[test]
fn no_scheme_is_rejected() {
    assert!(validate_directory_url("127.0.0.1:8080").is_err());
}
