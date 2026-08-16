//! Fuzz the Sphinx packet processing path.
//!
//! `sphinx.rs` carries 30 asserts, 9 `panic!`, 16 `expect` and 4 `unwrap` on a path
//! reachable from the network (audit finding S-02 / TD-02). INV-IMPL-02 requires that no
//! network input cause abnormal termination. This target is the primary evidence for that
//! invariant.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Any byte sequence arriving on the wire must be rejected gracefully, never panic.
    let _ = zero_protocol::sphinx::process_fuzz_entry(data);
});
