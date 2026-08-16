//! Fuzz replay window insert/check semantics.
//!
//! Property under test: no input sequence causes a panic, and a nonce accepted once is
//! never accepted again within its validity period (INV-TIME-01).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zero_protocol::replay::window_fuzz_entry(data);
});
