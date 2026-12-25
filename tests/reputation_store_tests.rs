//! Scores must still be found under the same relay after a restart.

use zero_protocol::reputation::{ReputationEntry, ReputationStore};

#[test]
fn a_relay_keeps_its_entry_across_save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("reputation.db");
    let relay = "192.0.2.1:9001".to_string();
    let mut store = ReputationStore::load_from_path(db.clone());
    assert!(store.entries.is_empty());
    store
        .entries
        .insert(relay.clone(), ReputationEntry::default());
    store.save();
    for _ in 0..3 {
        let again = ReputationStore::load_from_path(db.clone());
        assert_eq!(again.entries.keys().collect::<Vec<_>>(), [&relay]);
        again.save();
    }
}
