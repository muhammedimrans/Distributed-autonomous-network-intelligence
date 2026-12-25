//! Zero Protocol — a post-quantum, multi-hop mixnet VPN.
//!
//! One crate, one module tree. `src/main.rs` only calls [`cli::run`], so in a normal build every
//! module is private and `cli::run` is the single root: **code that no command reaches is a compiler
//! warning, and CI turns that warning into a failure.** This is the guard against modules that are
//! written, tested, and never connected.
//!
//! The `internals` feature makes the modules public for the integration tests in `tests/`. It is
//! enabled only through the dev-dependency on this crate and must never be used in a release build.

// The authority code (aggregation, votes, shared randomness) is reached only by the authority commands,
// which the plain client/relay build leaves out. CI checks dead code with `authority-live` on, where
// all of it must be reachable.
#![cfg_attr(
    not(any(feature = "authority-live", feature = "dev-fixtures")),
    allow(dead_code)
)]

mod modules;

#[cfg(not(feature = "internals"))]
use modules::*;
#[cfg(feature = "internals")]
pub use modules::*;

/// Parse the command line and run the requested command.
pub async fn run() {
    cli::run().await
}
