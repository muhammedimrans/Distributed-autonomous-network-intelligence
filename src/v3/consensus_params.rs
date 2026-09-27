//! Live consensus parameters — process-wide store for §2.6 voted params.
//!
//! Populated from `DirectoryClient::fetch_nodes()`'s verified-fetch success
//! path (directory.rs), so every existing call site keeps this fresh with no
//! signature changes. Before any verified fetch, reads are 100%
//! `dirauth::PARAM_DEFAULTS`.
//!
//! Deliberately NOT instance-scoped on `DirectoryClient` (cf. `ConsensusTip`):
//! `DirectoryClient` is constructed fresh-and-dropped at every call site in
//! this codebase, so an instance field would reset on every construction and
//! never actually persist a verified value across calls (F-029).

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};

pub type LiveConsensusParams = Arc<RwLock<BTreeMap<String, u64>>>;

/// For each `PARAM_DEFAULTS` key, take `incoming`'s value if present else the
/// coded default. Full per-key-defaulted replace, not an accumulating merge —
/// a key absent from `incoming` (e.g. dropped in a later consensus period)
/// reverts to its coded default rather than keeping a stale prior-period
/// value. Unrecognized keys in `incoming` are dropped.
fn defaulted(incoming: &BTreeMap<String, u64>) -> BTreeMap<String, u64> {
    crate::dirauth::PARAM_DEFAULTS
        .iter()
        .map(|(name, default)| {
            let v = incoming.get(*name).copied().unwrap_or(*default);
            ((*name).to_string(), v)
        })
        .collect()
}

static LIVE: OnceLock<LiveConsensusParams> = OnceLock::new();

fn live() -> &'static LiveConsensusParams {
    LIVE.get_or_init(|| Arc::new(RwLock::new(defaulted(&BTreeMap::new()))))
}

/// Called from `DirectoryClient::fetch_nodes()`'s verified-fetch success
/// path with the just-verified document's params. `incoming` has already
/// been through DirAuth-side `clamp_param` before signing — this store does
/// not re-clamp, since re-clamping a verified signed value client-side would
/// silently alter cryptographically-attested content.
pub fn apply_verified_params(incoming: &BTreeMap<String, u64>) {
    if let Ok(mut guard) = live().write() {
        *guard = defaulted(incoming);
    }
}

fn read_or(key: &str, fallback: u64) -> u64 {
    live()
        .read()
        .ok()
        .and_then(|m| m.get(key).copied())
        .unwrap_or(fallback)
}

pub fn rekey_interval_s() -> u64 {
    read_or("rekey_interval_s", 600)
}

pub fn circuit_max_lifetime_s() -> u64 {
    read_or("circuit_max_lifetime_s", 3600)
}

pub fn loop_rate_l3() -> u64 {
    read_or("loop_rate_l3", 4)
}

pub fn path_len_l2() -> u64 {
    read_or("path_len_l2", 3)
}

pub fn path_len_l3() -> u64 {
    read_or("path_len_l3", 4)
}

pub fn guard_lifetime_days() -> u64 {
    read_or("guard_lifetime_days", 60)
}

pub fn min_stake_mix() -> u64 {
    read_or("min_stake_mix", 100)
}

pub fn min_stake_guard() -> u64 {
    read_or("min_stake_guard", 300)
}

pub fn min_stake_exit() -> u64 {
    read_or("min_stake_exit", 500)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaulted_empty_map_is_all_coded_defaults() {
        let out = defaulted(&BTreeMap::new());
        for (name, default) in crate::dirauth::PARAM_DEFAULTS {
            assert_eq!(
                out.get(*name).copied(),
                Some(*default),
                "{name} should default"
            );
        }
    }

    #[test]
    fn defaulted_takes_incoming_value_when_present() {
        let mut incoming = BTreeMap::new();
        incoming.insert("rekey_interval_s".to_string(), 900);
        let out = defaulted(&incoming);
        assert_eq!(out.get("rekey_interval_s").copied(), Some(900));
        // Untouched key still defaults.
        assert_eq!(out.get("path_len_l2").copied(), Some(3));
    }

    #[test]
    fn defaulted_ignores_unrecognized_keys() {
        let mut incoming = BTreeMap::new();
        incoming.insert("not_a_real_param".to_string(), 42);
        let out = defaulted(&incoming);
        assert!(!out.contains_key("not_a_real_param"));
        assert_eq!(out.len(), crate::dirauth::PARAM_DEFAULTS.len());
    }

    // `live()` backs a process-wide OnceLock: cargo test runs #[test] fns
    // concurrently by default, so any test that mutates it via
    // apply_verified_params() must serialize against other such tests in
    // this module (this lock cannot protect against unrelated tests
    // elsewhere in the crate touching the same global).
    static GLOBAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn apply_verified_params_updates_the_live_singleton() {
        let _guard = GLOBAL_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut incoming = BTreeMap::new();
        incoming.insert("rekey_interval_s".to_string(), 1234);
        apply_verified_params(&incoming);
        assert_eq!(rekey_interval_s(), 1234);
        // Reset so this mutation doesn't leak into other tests in the binary
        // that read these accessors.
        apply_verified_params(&BTreeMap::new());
        assert_eq!(rekey_interval_s(), 600);
        assert_eq!(path_len_l2(), 3);
        assert_eq!(path_len_l3(), 4);
    }
}
