//! Fuzz wire-format packet parsing.
//!
//! Every message type dispatched by the relay is reachable from an unauthenticated peer.
//! INV-IMPL-02: no input may terminate the process.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zero_protocol::packet::parse_fuzz_entry(data);
});
