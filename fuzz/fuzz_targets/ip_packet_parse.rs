//! Fuzz IPv4/IPv6 packet helpers.
//!
//! These parse attacker-influenced tunnel payloads. Historical findings in this area
//! include fragment handling and header-offset assumptions.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zero_protocol::ip_pkt::parse_fuzz_entry(data);
});
