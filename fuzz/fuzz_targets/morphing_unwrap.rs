//! Fuzz the transport morphing unwrapper.
//!
//! Reachable from any peer that can send a datagram. Finding `ZP-C-36` confirmed that
//! mimicry framing is accepted on the datagram path.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zero_protocol::morphing::unwrap_fuzz_entry(data);
});
