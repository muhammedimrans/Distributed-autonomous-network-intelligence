//! Locate a source file under `src/` by name, independent of which
//! subsystem folder it lives in (`src/v3/`, `src/relay/`, `src/hs/`, ...).
//! Used by the source-structure tests so a folder move never breaks them.

use std::path::{Path, PathBuf};

/// Path of the unique file under `src/` whose path ends with `name`
/// (`"daemon.rs"`, `"src/hs_relay.rs"`, `"dirauth/verify.rs"`, ...).
/// Panics if none or more than one match.
#[allow(dead_code)]
pub fn src_file(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let want = name.strip_prefix("src/").unwrap_or(name);
    // An exact path (e.g. "config.rs" = src/config.rs) wins over files of
    // the same name in subfolders (src/payments_bprime/config.rs).
    let exact = root.join(want);
    if exact.is_file() {
        return exact;
    }
    let mut hits = Vec::new();
    walk(&root, &mut |p| {
        let rel = p.strip_prefix(&root).unwrap_or(p);
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if rel_s.ends_with(&format!("/{want}")) {
            hits.push(p.to_path_buf());
        }
    });
    assert_eq!(
        hits.len(),
        1,
        "expected exactly one src file matching {want}: {hits:?}"
    );
    hits.remove(0)
}

/// Contents of [`src_file`].
#[allow(dead_code)]
pub fn read_src_file(name: &str) -> String {
    let p = src_file(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn walk(dir: &Path, f: &mut dyn FnMut(&Path)) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, f);
        } else if p.extension().is_some_and(|x| x == "rs") {
            f(&p);
        }
    }
}
