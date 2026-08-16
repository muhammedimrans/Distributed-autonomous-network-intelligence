//! Entry point for the conformance registry test target.
//!
//! The registry itself lives in `tests/conformance/mod.rs`. This file exists so the
//! harness runs as `cargo test --test conformance`.

#[path = "conformance/mod.rs"]
mod conformance;

/// Emit the machine-readable conformance report for CI ingestion.
#[test]
fn emit_conformance_report() {
    let r = conformance::Registry::new();
    let rep = r.report();
    println!("{}", r.render());
    // The registry must describe the full matrix even when no test is written yet.
    assert_eq!(rep.total, 125);
    assert_eq!(
        rep.anchors_total, 11,
        "11 non-waivable anchors: 10 protocol + 1 operational"
    );
}
