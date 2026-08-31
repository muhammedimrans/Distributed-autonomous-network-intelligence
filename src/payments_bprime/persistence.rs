//! Durable storage abstraction for B′ prototype state (see
//! `super::recovery` for what is actually persisted through it, and when).
//!
//! **No production *settlement* backend is chosen here** — this module
//! now includes a real, file-backed [`FileDurableStore`] (see its own doc
//! for the exact durability/concurrency guarantees it does and does not
//! provide), but a file on disk holding prototype B′ state is not, and
//! does not become, a production payment system: [`FileDurableStore`] is
//! reachable only through the same `payments_bprime` feature gate as
//! everything else in this tree, `BPrimeConfig::enabled` still defaults
//! `false`, and `config::PRODUCTION_SETTLEMENT_ENABLED` remains a
//! compile-time `false` with no settlement-provider client anywhere to
//! flip it toward. [`DurableStore`] is the contract any backend must
//! satisfy; [`InMemoryDurableStore`] remains the simplest implementation
//! and the foundation the `#[cfg(test)]`-only [`CrashSimulatingStore`]
//! wraps to exercise crash-ordering scenarios deterministically.
//!
//! **CAS is by version number, not by value equality** — deliberately, so
//! this trait never requires `T: PartialEq` on the (sometimes large,
//! nested) snapshot types it stores. A version number is exactly the
//! guarantee a real concurrent backend would need to offer ("only write
//! if nothing else has written here since I last read"), without forcing
//! every snapshot type in this tree to derive an equality comparison it
//! otherwise has no use for.
//!
//! **No forbidden telemetry can flow through this abstraction**: keys are
//! static ASCII scope identifiers chosen by `recovery.rs` (never derived
//! from client IPs, destinations, circuit IDs, or payload bytes), and
//! values are exactly the existing B′ snapshot types, none of which carry
//! any such field — persistence can only durably store what those types
//! already hold in memory.

use std::collections::BTreeMap;

/// An opaque, ordered key naming one durable record. Always constructed
/// from a small, static, non-sensitive scope identifier — see
/// `recovery.rs`'s `*_KEY` constants.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurableKey(pub Vec<u8>);

impl DurableKey {
    pub fn new(scope: &str) -> Self {
        Self(scope.as_bytes().to_vec())
    }
}

/// A `serde(with = "...")` adapter for a `BTreeMap` whose key is a
/// *tuple* (or any other type with no natural JSON-object-key form).
/// `serde_json` only accepts string or numeric object keys; a tuple key
/// has no single string representation regardless of what its elements
/// are, so the only field in the current snapshot graph that actually
/// needs this is `RecoverySnapshot::interior_allocations`
/// (`BTreeMap<(u64, RelayId), u64>`). On the wire the map becomes a JSON
/// array of `[key, value]` pairs; the in-memory type is unchanged — this
/// only affects serialization, never `BTreeMap`'s own API or the rest of
/// this codebase's use of it.
pub mod tuple_key_map {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<K, V, S>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize + Ord,
        V: Serialize,
        S: Serializer,
    {
        map.iter().collect::<Vec<(&K, &V)>>().serialize(serializer)
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let pairs: Vec<(K, V)> = Vec::deserialize(deserializer)?;
        Ok(pairs.into_iter().collect())
    }
}

/// A durable record was expected to be at a specific version (or absent)
/// but was not — the CAS conflict outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasConflict;

/// The durable storage contract every B′ recovery boundary writes
/// through. `put` is an unconditional, idempotent overwrite — writing the
/// same value twice in a row leaves the store in the same observable
/// state either time, which is exactly what "idempotent writes" requires
/// for this prototype's single-writer-per-party design (see
/// `recovery.rs`'s module docs for why a stronger, per-write CAS
/// discipline is not needed at every call site). `compare_and_swap` is
/// available wherever a caller genuinely needs "only if nothing else
/// wrote here since I last read" — a real concurrent backend's natural
/// primitive.
pub trait DurableStore<T: Clone> {
    /// Unconditionally writes `value`, returning its new version number
    /// (monotonically increasing per key, starting at 1).
    fn put(&mut self, key: &DurableKey, value: T) -> u64;

    /// Reads the current value and its version, if anything has ever been
    /// written for `key`.
    fn get(&self, key: &DurableKey) -> Option<(T, u64)>;

    /// Writes `new` only if the key's current version matches
    /// `expected_version` exactly (`None` = "must not exist yet"). On a
    /// mismatch, the store is left unchanged and `Err(CasConflict)` is
    /// returned — the caller decides how to react (retry after re-reading,
    /// surface the conflict, etc.); this trait does not retry on its own.
    fn compare_and_swap(
        &mut self,
        key: &DurableKey,
        expected_version: Option<u64>,
        new: T,
    ) -> Result<u64, CasConflict>;

    /// Removes a record entirely — used for durable markers (e.g. a
    /// redemption-intent record, see `recovery.rs`) whose presence or
    /// absence *is* the state, rather than a value that ever needs to be
    /// read back. A `delete` of an already-absent key is a no-op, not an
    /// error — deletion is idempotent, matching `put`.
    fn delete(&mut self, key: &DurableKey);
}

#[derive(Debug, Clone)]
struct Versioned<T> {
    value: T,
    version: u64,
}

/// The only [`DurableStore`] implementation in this tree. Still
/// in-process, in-memory — "durable" here means "the shape and ordering
/// discipline a real durable backend would need to preserve," not that
/// this specific implementation survives an actual process crash. Tests
/// that need to simulate an actual crash use [`CrashSimulatingStore`]
/// instead, which wraps one of these.
#[derive(Debug, Clone)]
pub struct InMemoryDurableStore<T: Clone> {
    data: BTreeMap<DurableKey, Versioned<T>>,
}

impl<T: Clone> Default for InMemoryDurableStore<T> {
    fn default() -> Self {
        Self {
            data: BTreeMap::new(),
        }
    }
}

impl<T: Clone> DurableStore<T> for InMemoryDurableStore<T> {
    fn put(&mut self, key: &DurableKey, value: T) -> u64 {
        let version = self.data.get(key).map(|v| v.version + 1).unwrap_or(1);
        self.data.insert(key.clone(), Versioned { value, version });
        version
    }

    fn get(&self, key: &DurableKey) -> Option<(T, u64)> {
        self.data.get(key).map(|v| (v.value.clone(), v.version))
    }

    fn compare_and_swap(
        &mut self,
        key: &DurableKey,
        expected_version: Option<u64>,
        new: T,
    ) -> Result<u64, CasConflict> {
        let current_version = self.data.get(key).map(|v| v.version);
        if current_version != expected_version {
            return Err(CasConflict);
        }
        Ok(self.put(key, new))
    }

    fn delete(&mut self, key: &DurableKey) {
        self.data.remove(key);
    }
}

/// Test-only crash simulator: wraps an [`InMemoryDurableStore`] and adds
/// the ability to discard everything written since the last checkpoint —
/// exactly like a process crashing before an in-flight write reaches
/// disk. A real backend has no equivalent method; this exists purely as a
/// test harness for exercising `recovery.rs`'s crash-ordering scenarios
/// deterministically, without needing an actual process crash.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct CrashSimulatingStore<T: Clone> {
    committed: InMemoryDurableStore<T>,
    pending: BTreeMap<DurableKey, PendingOp<T>>,
}

/// One staged, not-yet-checkpointed mutation — a write or a deletion.
/// Kept distinct from "absent from `pending`" (which means "no staged
/// change for this key; defer to `committed`") so a staged delete of a
/// key that still exists in `committed` is itself discardable by `crash`.
#[cfg(test)]
#[derive(Debug, Clone)]
enum PendingOp<T> {
    Put(Versioned<T>),
    Delete,
}

#[cfg(test)]
impl<T: Clone> Default for CrashSimulatingStore<T> {
    fn default() -> Self {
        Self {
            committed: InMemoryDurableStore::default(),
            pending: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
impl<T: Clone> CrashSimulatingStore<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes every write/delete since the last checkpoint (or
    /// construction) durable — call this to mark "the write actually
    /// reached disk."
    pub fn checkpoint(&mut self) {
        for (k, op) in std::mem::take(&mut self.pending) {
            match op {
                PendingOp::Put(v) => {
                    self.committed.data.insert(k, v);
                }
                PendingOp::Delete => {
                    self.committed.data.remove(&k);
                }
            }
        }
    }

    /// Simulates a crash: discards every write since the last checkpoint,
    /// as if the process died before any of it reached durable storage.
    pub fn crash(&mut self) {
        self.pending.clear();
    }

    /// A fresh store seeded only with what actually survived the
    /// simulated crash — the view a *new* process would recover from.
    pub fn recovered_view(&self) -> InMemoryDurableStore<T> {
        self.committed.clone()
    }
}

#[cfg(test)]
impl<T: Clone> DurableStore<T> for CrashSimulatingStore<T> {
    fn put(&mut self, key: &DurableKey, value: T) -> u64 {
        // Staged, not yet durable — matches `put`'s "unconditional
        // overwrite" contract from the *caller's* point of view (reads
        // see it immediately via `get`, below), while keeping it
        // discardable by `crash` until the next `checkpoint`. Each
        // successive un-checkpointed `put` still gets its own
        // monotonically increasing version, computed from whichever of
        // pending/committed is currently newest for this key.
        let version = self.get(key).map(|(_, v)| v + 1).unwrap_or(1);
        self.pending
            .insert(key.clone(), PendingOp::Put(Versioned { value, version }));
        version
    }

    fn get(&self, key: &DurableKey) -> Option<(T, u64)> {
        match self.pending.get(key) {
            Some(PendingOp::Put(v)) => Some((v.value.clone(), v.version)),
            Some(PendingOp::Delete) => None,
            None => self.committed.get(key),
        }
    }

    fn compare_and_swap(
        &mut self,
        key: &DurableKey,
        expected_version: Option<u64>,
        new: T,
    ) -> Result<u64, CasConflict> {
        let current_version = self.get(key).map(|(_, v)| v);
        if current_version != expected_version {
            return Err(CasConflict);
        }
        Ok(self.put(key, new))
    }

    fn delete(&mut self, key: &DurableKey) {
        // Staged, not yet durable — matches `delete`'s contract for
        // `put`: visible to a subsequent `get` immediately, but
        // discardable by `crash` until the next `checkpoint`.
        self.pending.insert(key.clone(), PendingOp::Delete);
    }
}

// =====================================================================
// Test-only write-order observation and crash-boundary injection.
//
// Exists to close a real gap a security audit found in this module tree:
// a crash test that manually reproduces `durable_redeem_batch`'s steps in
// the "correct" order proves the *protocol* is sound, but does not prove
// the *actual production function* still writes in that order — a future
// edit could quietly regress the write order back to the exact bug this
// protocol was built to close, and such a test would keep passing. These
// types close that gap by wrapping the real `DurableStore` calls
// `durable_redeem_batch` issues and recording (or, above a configured
// threshold, silently dropping) each one, in the order they actually
// happen — never by re-implementing what order they *should* happen in.
// =====================================================================

/// A shared, observable log of every write/delete a group of
/// [`LoggingStore`]s has been asked to perform, in the order they were
/// asked — reflecting the wrapped production function's *actual* call
/// sequence, not an assumption about it. Optionally also a crash
/// injector: once `crash_after` writes have been recorded, every
/// subsequent write is still recorded (so the test can see how far
/// execution got) but is **not** forwarded to the underlying store —
/// simulating the process dying at exactly that point, without touching
/// any production code path.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct WriteBoundary {
    inner: std::rc::Rc<std::cell::RefCell<WriteBoundaryState>>,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct WriteBoundaryState {
    sequence: Vec<&'static str>,
    crash_after: Option<usize>,
}

#[cfg(test)]
impl WriteBoundary {
    /// Never crashes — pure observation, for the write-order regression
    /// test.
    pub fn new() -> Self {
        Self::default()
    }

    /// Crashes after exactly `n` writes have landed for real; every write
    /// attempted at or after the `n`-th is recorded but dropped.
    pub fn crash_after(n: usize) -> Self {
        Self {
            inner: std::rc::Rc::new(std::cell::RefCell::new(WriteBoundaryState {
                sequence: Vec::new(),
                crash_after: Some(n),
            })),
        }
    }

    /// Records `label` as attempted and returns whether it should
    /// actually be forwarded to the underlying store (`true`) or dropped
    /// as if the process had already crashed (`false`).
    fn record_and_check(&self, label: &'static str) -> bool {
        let mut state = self.inner.borrow_mut();
        let should_land = match state.crash_after {
            Some(n) => state.sequence.len() < n,
            None => true,
        };
        state.sequence.push(label);
        should_land
    }

    /// The full sequence of writes/deletes attempted so far, in order —
    /// including any that were dropped past the crash boundary.
    pub fn sequence(&self) -> Vec<&'static str> {
        self.inner.borrow().sequence.clone()
    }
}

/// Wraps a real `&mut impl DurableStore<T>` and records every `put`/
/// `delete` into a shared [`WriteBoundary`] under a caller-chosen label,
/// delegating to the real store only while the boundary says the write
/// should still land. `get`/`compare_and_swap`'s CAS-success path are
/// pass-through/gated the same way `put` is — this wrapper changes
/// nothing about `DurableStore`'s contract, it only observes (and,
/// optionally, truncates) the sequence of calls made through it.
#[cfg(test)]
pub struct LoggingStore<'a, T: Clone, S: DurableStore<T>> {
    inner: &'a mut S,
    boundary: WriteBoundary,
    label_put: &'static str,
    label_delete: &'static str,
    _marker: std::marker::PhantomData<T>,
}

#[cfg(test)]
impl<'a, T: Clone, S: DurableStore<T>> LoggingStore<'a, T, S> {
    pub fn new(
        inner: &'a mut S,
        boundary: WriteBoundary,
        label_put: &'static str,
        label_delete: &'static str,
    ) -> Self {
        Self {
            inner,
            boundary,
            label_put,
            label_delete,
            _marker: std::marker::PhantomData,
        }
    }
}

#[cfg(test)]
impl<'a, T: Clone, S: DurableStore<T>> DurableStore<T> for LoggingStore<'a, T, S> {
    fn put(&mut self, key: &DurableKey, value: T) -> u64 {
        if self.boundary.record_and_check(self.label_put) {
            self.inner.put(key, value)
        } else {
            0
        }
    }

    fn get(&self, key: &DurableKey) -> Option<(T, u64)> {
        self.inner.get(key)
    }

    fn compare_and_swap(
        &mut self,
        key: &DurableKey,
        expected_version: Option<u64>,
        new: T,
    ) -> Result<u64, CasConflict> {
        if self.boundary.record_and_check(self.label_put) {
            self.inner.compare_and_swap(key, expected_version, new)
        } else {
            Err(CasConflict)
        }
    }

    fn delete(&mut self, key: &DurableKey) {
        if self.boundary.record_and_check(self.label_delete) {
            self.inner.delete(key);
        }
    }
}

// =====================================================================
// FileDurableStore — file-backed DurableStore, matching this
// repository's own persistence convention (`guard.rs`, `bootstrap.rs`,
// `bootstrap_registry.rs`, `config.rs`: `serde` + `std::fs`, JSON or
// TOML, no embedded database). No database dependency is added here
// either — this is JSON via `serde_json`, exactly like `guard.rs`.
//
// Two things make this different from simply copying `guard.rs`'s
// `load`/`save` pattern verbatim, both deliberate:
//
// 1. **Atomic writes.** `guard.rs::save` writes straight to the final
//    path (`std::fs::write`) — a crash mid-write leaves a truncated or
//    zero-length file. That is an acceptable risk for a cached Guard
//    pick (worst case: pick a new one), but not for a Guard's balance
//    ledger or a redemption-intent record. `FileDurableStore` instead
//    writes to a temp file in the same directory, `fsync`s it, and
//    `rename`s it over the final path — atomic on the same filesystem on
//    every platform Rust supports (POSIX `rename(2)`; Windows
//    `MoveFileEx` with `MOVEFILE_REPLACE_EXISTING`, which `std::fs::rename`
//    uses). See [`FileDurableStore`]'s own doc for exactly what is and
//    is not guaranteed beyond that.
//
// 2. **Never silently treats corruption as empty state.** `guard.rs::load`
//    returns `None` on *either* a missing file *or* a parse failure
//    (`.ok()` on both `std::fs::read_to_string` and `serde_json::from_str`,
//    collapsed together) — reasonable for a cache, wrong for financial
//    state, where "never written" and "written but corrupted" must never
//    be confused. `FileDurableStore` keeps those two outcomes distinct —
//    see the "Corruption and I/O failure handling" section of its doc.
// =====================================================================

use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// One durably-persisted record on disk: the value plus its version, so
/// a restart can recover both without a separate index file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FileRecord<T> {
    version: u64,
    value: T,
}

/// A `FileDurableStore` directory is already held open by another
/// `FileDurableStore` — either another process, or a leftover lock from
/// a process that did not exit cleanly (crashed while holding it).
///
/// This module deliberately does **not** try to distinguish those two
/// cases by itself, and does **not** auto-break a stale lock — doing so
/// safely would require knowing, cross-platform, whether the PID that
/// created the lock is still alive and still the *same* process (PIDs
/// recycle), which is exactly the kind of "invent a complex distributed
/// lock" this task was told not to do. [`StoreLockError::held_by_pid`]
/// reports the PID recorded in the lock file so an operator (or a
/// higher-level supervisor with real process-liveness knowledge) can
/// decide; see [`FileDurableStore::inspect_lock`].
#[derive(Debug)]
pub struct StoreLockError {
    pub dir: PathBuf,
    held_by_pid: Option<u32>,
}

impl StoreLockError {
    /// The PID recorded in the lock file, if the lock file existed and
    /// was itself readable and well-formed. `None` means the lock file
    /// exists but couldn't be attributed to a specific PID (e.g. it was
    /// written by a future, incompatible version of this code) — treat
    /// that the same as an unknown holder, not as "safe to ignore."
    pub fn held_by_pid(&self) -> Option<u32> {
        self.held_by_pid
    }

    /// Best-effort, Unix-only liveness check for the recorded PID, via
    /// `/proc/<pid>` — the same zero-dependency mechanism already usable
    /// anywhere in this codebase without a new crate. Returns `None` when
    /// the platform can't answer (non-Unix) or no PID was recorded.
    /// **Never used to auto-break a lock** — this is exposed only so an
    /// operator-facing tool can print a more useful diagnostic
    /// ("PID 1234, which is no longer running" vs. "PID 1234").
    #[cfg(target_os = "linux")]
    pub fn holder_appears_dead(&self) -> Option<bool> {
        self.held_by_pid
            .map(|pid| !Path::new(&format!("/proc/{pid}")).exists())
    }
    #[cfg(not(target_os = "linux"))]
    pub fn holder_appears_dead(&self) -> Option<bool> {
        None
    }
}

impl std::fmt::Display for StoreLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.held_by_pid {
            Some(pid) => write!(
                f,
                "B' durable store directory {} is already locked (held by pid {pid}); \
                 refusing to open a second store against the same directory",
                self.dir.display()
            ),
            None => write!(
                f,
                "B' durable store directory {} is already locked (holder unknown)",
                self.dir.display()
            ),
        }
    }
}
impl std::error::Error for StoreLockError {}

const LOCK_FILE_NAME: &str = ".bprime-store.lock";

/// Exclusive, per-directory, dependency-free advisory lock: a file
/// created with the equivalent of POSIX `O_CREAT|O_EXCL` (Rust's
/// `OpenOptions::create_new`, portable — it maps to `O_EXCL` on Unix and
/// `CREATE_NEW` on Windows), containing this process's PID. Held for the
/// lifetime of the owning [`FileDurableStore`]; removed on `Drop`.
///
/// This is the "minimum safe protection" chosen for Task 4's concurrency
/// requirement: it prevents **two `FileDurableStore`s ever being open
/// against the same directory at once**, which is the granularity B′'s
/// own model already assumes exclusive ownership at (recovery.rs: "one
/// physical party" per Guard, per client credential, per Treasury). It
/// is deliberately *not* a per-key or per-`(GuardId, epoch_id)` lock —
/// that finer granularity is unnecessary because each such domain
/// already lives in its own directory in the intended deployment shape
/// (one directory per Guard, one per Treasury instance), so the coarse
/// directory-level lock already gives exactly the isolation a
/// `(GuardId, epoch_id)` redemption domain needs, without inventing a
/// distributed lock manager.
///
/// **What this does NOT protect against**, stated plainly rather than
/// implied: two *threads* in the same process sharing one
/// `FileDurableStore` — the `DurableStore` trait's `&mut self` methods
/// already require the caller to have exclusive access (the same
/// guarantee `InMemoryDurableStore` relies on); wrap in
/// `Arc<Mutex<FileDurableStore<T>>>` if concurrent threads need it, the
/// same standard-library pattern used anywhere else in Rust for shared
/// mutable state — no new dependency required for that either.
#[derive(Debug)]
struct LockFile {
    path: PathBuf,
}

impl LockFile {
    fn acquire(dir: &Path) -> Result<Self, StoreLockError> {
        let path = dir.join(LOCK_FILE_NAME);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                let _ = f.sync_all();
                Ok(Self { path })
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let held_by_pid = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok());
                Err(StoreLockError {
                    dir: dir.to_path_buf(),
                    held_by_pid,
                })
            }
            Err(e) => {
                // Anything other than "already locked" (permission
                // denied, disk full while creating the lock file, ...) is
                // a genuine I/O failure, not a locking decision — surface
                // it as such rather than folding it into `StoreLockError`,
                // whose whole meaning is "someone else holds this."
                panic!(
                    "B' durable store: failed to create lock file {}: {e}",
                    path.display()
                );
            }
        }
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// `#[cfg(unix)]`-only best-effort directory-entry durability: fsyncs the
/// directory itself after a rename, so the rename's presence in the
/// directory is not just in the filesystem's in-memory cache. This is a
/// real, well-known POSIX gap (`rename` alone does not guarantee the
/// directory entry survives a crash on all filesystems/mount options
/// without this) — see [`FileDurableStore`]'s doc for the precise,
/// honest statement of what is and is not guaranteed, including on
/// non-Unix platforms, where this function is a no-op because Rust's
/// standard library has no portable way to open and fsync a directory
/// handle.
#[cfg(unix)]
fn fsync_dir_best_effort(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}
#[cfg(not(unix))]
fn fsync_dir_best_effort(_dir: &Path) {}

/// Maps a `DurableKey` to a fixed-length filename component. Keys are not
/// hex-encoded directly: some real key families (e.g.
/// `recovery::redemption_intent_key`) embed a full `GuardId` — an
/// ML-DSA-65 + Ed25519 dual public key, ~2 KB — and hex-encoding that
/// inline would produce a multi-thousand-character filename, exceeding
/// `NAME_MAX` on real filesystems (`ENAMETOOLONG`). Hashing the key with
/// SHA-256 gives a deterministic, fixed-length (64 hex chars), filesystem-
/// safe filename regardless of the key's own length, at the cost of the
/// filename no longer being a reversible encoding of the key — which
/// [`FileDurableStore`] never needed, since it always looks records up by
/// key, never by scanning filenames.
fn hex_key(key: &DurableKey) -> String {
    let digest = Sha256::digest(&key.0);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A file-backed [`DurableStore`]. One directory per store instance (the
/// natural production shape: one directory per physical party — a Guard,
/// a Treasury, a client credential — matching `recovery.rs`'s existing
/// per-party key scoping), one JSON file per logical key within it.
///
/// # Atomic write safety
///
/// Every `put`/successful `compare_and_swap` follows: serialize → write
/// to a temp file in the *same* directory → `File::sync_all` (fsync the
/// temp file's data and metadata) → `std::fs::rename` the temp file over
/// the final path → best-effort `fsync` of the containing directory
/// (Unix only; see [`fsync_dir_best_effort`]).
///
/// **What this guarantees:** a reader can never observe a partially
/// written record — `rename` is atomic at the filesystem level on every
/// platform Rust's standard library targets, so the final path always
/// contains either the previous complete record or the new complete one,
/// never a mixture or a truncated one.
///
/// **What this does NOT guarantee, stated precisely rather than implied:**
/// - On non-Unix platforms, the directory-entry `fsync` is a no-op (no
///   portable API exists in `std` for it), so a crash immediately after
///   a successful `rename` can, on some filesystems, still lose the
///   rename itself if the underlying storage had not yet flushed the
///   directory metadata. On Unix, the best-effort directory `fsync`
///   closes most of this gap but is still filesystem- and
///   mount-option-dependent (e.g. it does not help against a full power
///   loss on a filesystem mounted without write-barrier support).
/// - This is **not a transactional multi-file commit**: if a caller
///   writes to two different `FileDurableStore`s as two separate calls
///   (e.g. Guard-side and Treasury-side in `recovery::durable_redeem_batch`),
///   each individual `put` is atomic, but the *pair* is not — which is
///   exactly why that specific two-party write is protected by the
///   [`super::recovery`] redemption-intent protocol instead of by this
///   layer; this store only ever promises atomicity for one record at a
///   time, never claims more.
/// - `fsync` itself is a request to the storage stack, not an absolute
///   guarantee against every class of hardware failure (e.g. a drive
///   that lies about write completion) — this implementation cannot
///   detect or compensate for that, and does not claim to.
///
/// # Corruption and I/O failure handling
///
/// `get`/`compare_and_swap`'s read path distinguishes exactly two cases:
/// - **File does not exist** (`io::ErrorKind::NotFound`) → legitimate
///   "never written," returns `None`/proceeds as `expected_version: None`
///   would predict — the same meaning `InMemoryDurableStore` already
///   gives an absent key.
/// - **Anything else** — a different I/O error, or a file that exists
///   but fails to parse (truncated JSON, invalid JSON, wrong schema) —
///   **panics**, with a message naming the exact path and underlying
///   error. This is a deliberate design choice, not an oversight: this
///   trait has no `Result`-based error channel (`put`/`get`/`delete`
///   return bare values, matching `InMemoryDurableStore`'s already-fixed,
///   infallible signatures — widening the trait itself was out of scope
///   for this task), so the only way to avoid the one thing Task 9
///   explicitly forbids — *silently treating corruption as valid empty
///   state* — is to refuse to proceed at all. A panic here is exactly
///   equivalent, from `recovery.rs`'s point of view, to the process
///   crashing at that instant — and every operation built on this store
///   (`durable_redeem_batch`'s intent protocol, P8's retention, P9's
///   version-policy round trip) was already proven, by this session's
///   extensive crash-matrix tests, to recover correctly from a crash at
///   any point. A panic on corruption is therefore not a new risk this
///   store introduces; it is the same already-handled failure mode,
///   triggered by a different cause. What it is **not**: a silent `None`
///   that could make recovery logic believe a Guard's balance ledger, or
///   a spent-nullifier registry, had never existed.
/// - `put`/`delete`'s write path panics on any I/O failure (temp-file
///   creation, write, fsync, or rename) for the identical reason: the
///   trait has no channel to report it, and pretending the write
///   succeeded when it did not is the one outcome that must never happen
///   for financial state.
pub struct FileDurableStore<T> {
    dir: PathBuf,
    _lock: LockFile,
    _marker: std::marker::PhantomData<T>,
}

impl<T> FileDurableStore<T> {
    /// Opens (creating if necessary) a store rooted at `dir`. Fails with
    /// [`StoreLockError`] if another `FileDurableStore` already holds
    /// this exact directory — see [`LockFile`]'s doc for exactly what
    /// that does and does not protect against, and why a directory-level
    /// lock, not a finer one, is the right granularity here.
    ///
    /// Also sweeps and deletes any leftover `.tmp-*` files in `dir` on
    /// open: since the lock just acquired guarantees no other
    /// `FileDurableStore` can be concurrently writing here, any `.tmp-*`
    /// file found is unambiguously a stale leftover from a *previous*
    /// process that crashed between creating its temp file and renaming
    /// it over the final path — never a file this call's own writes
    /// created. Such a file was never consulted by any read path (`get`
    /// only ever reads the final, non-temp path), so it is inert garbage,
    /// not a correctness risk, but cleaning it up here (Task 9/10's
    /// "stale temporary file" case) keeps the directory from
    /// accumulating it forever.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreLockError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| {
            panic!(
                "B' durable store: failed to create directory {}: {e}",
                dir.display()
            )
        });
        let lock = LockFile::acquire(&dir)?;
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(".tmp-") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(Self {
            dir,
            _lock: lock,
            _marker: std::marker::PhantomData,
        })
    }

    /// Inspects (without acquiring) whether `dir` currently appears
    /// locked, and by which PID if determinable — for an operator-facing
    /// diagnostic before attempting [`FileDurableStore::open`]. Never
    /// used internally to make an open/skip decision.
    pub fn inspect_lock(dir: impl AsRef<Path>) -> Option<u32> {
        let path = dir.as_ref().join(LOCK_FILE_NAME);
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
    }

    fn path_for(&self, key: &DurableKey) -> PathBuf {
        self.dir.join(format!("{}.json", hex_key(key)))
    }
}

impl<T: Clone + Serialize + DeserializeOwned> FileDurableStore<T> {
    fn read_record(&self, path: &Path) -> Option<FileRecord<T>> {
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => panic!("B' durable store: failed to open {}: {e}", path.display()),
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .unwrap_or_else(|e| panic!("B' durable store: failed to read {}: {e}", path.display()));
        if bytes.is_empty() {
            panic!(
                "B' durable store: {} exists but is empty — this is a corrupt/truncated \
                 record, not a legitimate 'never written' state (that is represented by \
                 the file's absence, not an empty file); refusing to silently treat it as \
                 empty, per this store's fail-closed corruption policy",
                path.display()
            );
        }
        match serde_json::from_slice::<FileRecord<T>>(&bytes) {
            Ok(record) => Some(record),
            Err(e) => panic!(
                "B' durable store: {} is present but failed to parse as a valid record \
                 ({e}) — this could be truncated JSON, invalid JSON, or a schema this \
                 version doesn't recognize; refusing to silently treat corruption as \
                 empty state for financial data",
                path.display()
            ),
        }
    }

    fn write_record_atomic(&self, path: &Path, record: &FileRecord<T>) {
        let json = serde_json::to_vec_pretty(record).unwrap_or_else(|e| {
            panic!(
                "B' durable store: failed to serialize record for {}: {e}",
                path.display()
            )
        });
        let tmp_name = format!(
            ".tmp-{}-{}-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("record"),
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        let tmp_path = self.dir.join(tmp_name);
        {
            let mut f = File::create(&tmp_path).unwrap_or_else(|e| {
                panic!(
                    "B' durable store: failed to create temp file {}: {e}",
                    tmp_path.display()
                )
            });
            f.write_all(&json).unwrap_or_else(|e| {
                panic!(
                    "B' durable store: failed to write temp file {}: {e}",
                    tmp_path.display()
                )
            });
            f.sync_all().unwrap_or_else(|e| {
                panic!(
                    "B' durable store: failed to fsync temp file {}: {e}",
                    tmp_path.display()
                )
            });
        }
        std::fs::rename(&tmp_path, path).unwrap_or_else(|e| {
            panic!(
                "B' durable store: failed to atomically rename {} -> {}: {e}",
                tmp_path.display(),
                path.display()
            )
        });
        fsync_dir_best_effort(&self.dir);
    }
}

impl<T: Clone + Serialize + DeserializeOwned> DurableStore<T> for FileDurableStore<T> {
    fn put(&mut self, key: &DurableKey, value: T) -> u64 {
        let path = self.path_for(key);
        let version = self.read_record(&path).map(|r| r.version + 1).unwrap_or(1);
        self.write_record_atomic(&path, &FileRecord { version, value });
        version
    }

    fn get(&self, key: &DurableKey) -> Option<(T, u64)> {
        self.read_record(&self.path_for(key))
            .map(|r| (r.value, r.version))
    }

    fn compare_and_swap(
        &mut self,
        key: &DurableKey,
        expected_version: Option<u64>,
        new: T,
    ) -> Result<u64, CasConflict> {
        let path = self.path_for(key);
        let current_version = self.read_record(&path).map(|r| r.version);
        if current_version != expected_version {
            return Err(CasConflict);
        }
        let version = current_version.map(|v| v + 1).unwrap_or(1);
        self.write_record_atomic(
            &path,
            &FileRecord {
                version,
                value: new,
            },
        );
        Ok(version)
    }

    fn delete(&mut self, key: &DurableKey) {
        let path = self.path_for(key);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {} // idempotent, matches the trait's documented contract
            Err(e) => panic!("B' durable store: failed to delete {}: {e}", path.display()),
        }
        fsync_dir_best_effort(&self.dir);
    }
}
