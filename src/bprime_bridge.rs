//! Zero Protocol V3 daemon/relay ↔ B′ Payments prototype integration bridge.
//!
//! **STATUS: PROTOTYPE, FEATURE-GATED (`payments_bprime`), DISABLED BY
//! DEFAULT.** This module is not part of the default feature set and
//! compiles out entirely without `--features payments_bprime`. Even when
//! compiled in, every path here is inert unless [`crate::payments_bprime`]'s
//! own gates are also on: `BPrimeConfig::enabled` (defaults `false`) and
//! `payments_bprime::config::PRODUCTION_SETTLEMENT_ENABLED` (a compile-time
//! `false` with no external settlement client anywhere in the tree). A
//! normal production/default build is byte-for-byte unaffected by this
//! module's existence.
//!
//! This is a thin adapter, not a reimplementation: every financial/security
//! decision (K/C/R bounds, P8 lifecycle, P9 version gating, redemption
//! atomicity) is made by [`crate::payments_bprime`] itself, exactly as
//! already implemented and tested. This module's only job is session/stream
//! lifecycle plumbing — translating real V3 runtime events (session
//! established, circuit rebuilt, forward cell received, epoch tick) into
//! calls against that existing, already-audited API. It does not touch
//! [`crate::wire_cell`], the V3 handshake, or onion peeling/forwarding
//! logic.
//!
//! # Why `ConcurrencyState` is tracked on both the client and the Guard
//!
//! [`payments_bprime::concurrency::ConcurrencyState`] is deliberately
//! anchored, by its own module doc, to *"the same source-evidenced function
//! that already governs how many circuits **the V3 daemon** opens"* — i.e.
//! it is fundamentally client-shaped: one instance per
//! [`ClientCredentialId`], tracking up to `C` simultaneous Guard streams
//! (different Guards, for L3). Only the client is ever simultaneously aware
//! of all `C` of its own Guards, so [`ClientBridge`] below is what Section 3
//! and Section 6 of this integration describe: the client daemon opens one
//! `ConcurrencyState` at session establishment and calls `open_stream` again
//! on every health-monitor-triggered rebuild.
//!
//! But [`payments_bprime::acceptance::accept_increment`] (and its durable
//! wrapper) — the function Section 5 requires the *Guard* to call — takes a
//! `&mut ConcurrencyState` and a `&mut GuardPendingIncrementStore` as
//! sibling arguments in one call. `GuardPendingIncrementStore` is
//! unambiguously Guard-local state (P8's own doc: "Guard-side retention
//! lifecycle"). For the Guard to be able to call the one authoritative
//! acceptance path at all, it must also hold *its own* `ConcurrencyState` —
//! not a mirror of the client's, but the Guard's own defensive view of its
//! exposure to that one credential (exactly one stream: itself), independent
//! of anything the client claims about its own bookkeeping. This is the
//! standard "don't trust the other party's accounting" posture: the
//! client's copy is that party's own view/diagnostics; the Guard's copy is
//! the one that actually protects the Guard's `MAX_LOSS` bound, since a
//! compromised or buggy client could ignore its own local state but cannot
//! bypass the Guard's independent enforcement. [`GuardBridge`] below is that
//! second, independent instance, keyed per connected `ClientCredentialId`.
//!
//! # Named gap: real bilateral increment signing is out of scope here
//!
//! [`payments_bprime::guard_binding::GuardBoundIncrement`] requires *both* a
//! client signature and a Guard signature over the same closure message
//! before [`GuardPendingIncrementStore::accept`] treats it as valid. In a
//! real deployment this requires a wire-level round trip: the client closes
//! an increment locally (P2, no synchronous check) and needs the Guard's
//! counter-signature. No such message exists in `spec/` or
//! [`crate::wire_cell::WirePacketType`] today, and CLAUDE.md is explicit —
//! *"Nothing goes on the wire that is not specified in spec/"* and *"No
//! spec/ change without an ADR"* — both of which this integration task's
//! own instructions also forbid touching (no new Payments ADR, no
//! `WireCell` changes). Building that exchange is therefore out of scope
//! for this task, not an oversight.
//!
//! What this module *does* wire up, fully and honestly: [`GuardBridge`]'s
//! non-blocking cell observation and hybrid-threshold closure detection
//! (Section 4) are real and exercised by real V3 traffic; on closure, the
//! *seam* — [`GuardBridge::accept_closed_increment`] — is real and routes
//! through the exact composed, durable, authoritative acceptance path
//! (`recovery::durable_accept_increment`, which itself calls
//! `acceptance::accept_increment`, never `GuardPendingIncrementStore::accept`
//! directly). It simply has no caller in this integration that can supply a
//! genuinely bilaterally-signed `GuardBoundIncrement`, because the wire
//! exchange that would produce one does not exist yet. Production readiness
//! requires that exchange, specified in `spec/` with its own ADR and test
//! vectors — a separate, scoped follow-up.
//!
//! # Named gap: Guard-side long-term identity
//!
//! [`GuardBridge`] needs the Guard's own [`GuardId`] (the same key material
//! published in its relay descriptor) to know which increments are
//! addressed to it and to sign redemption/acceptance material in a full
//! implementation. `node_loop.rs`'s running relay loop does not currently
//! load [`crate::node_install::NodeIdentity`] into its runtime state (that
//! type is used only by the separate `relay_publish`/`node_install`
//! CLI-time bootstrap flow) — wiring real long-term private key material
//! into the hot packet-forwarding loop is a substantive, separately-scoped
//! change, not a "thin adapter" addition. [`GuardBridge::new`] therefore
//! takes a [`GuardId`] as a caller-supplied parameter; call sites that
//! cannot yet supply the relay's real identity should not fabricate one.

use crate::directory::HopInfo;
use crate::handshake_codec::CELL_PAYLOAD_LEN;
use crate::payments_bprime::acceptance::AcceptanceOutcome;
use crate::payments_bprime::accounting::BPrimeAccountingState;
use crate::payments_bprime::accounting::RecoverySnapshot;
use crate::payments_bprime::concurrency::{ConcurrencyState, ConcurrencyStateSnapshot};
use crate::payments_bprime::config::BPrimeConfig;
use crate::payments_bprime::denomination::Denomination;
use crate::payments_bprime::guard_binding::{ClientCredentialId, GuardBoundIncrement, GuardId};
use crate::payments_bprime::identity::DualPublicKey;
use crate::payments_bprime::increment::{ClosedIncrement, IncrementTracker};
use crate::payments_bprime::persistence::{DurableStore, FileDurableStore, StoreLockError};
use crate::payments_bprime::pipeline::RedemptionOutcome;
use crate::payments_bprime::recovery::{
    self, GuardPendingSnapshot, RedemptionIntent, RedemptionRecoveryOutcome,
};
use crate::payments_bprime::retention::GuardPendingIncrementStore;
use crate::payments_bprime::treasury::RoleShares;
use crate::payments_bprime::version::VersionPolicy;
use std::collections::HashMap;
use std::path::PathBuf;

// =====================================================================
// §7 — Persistence locations. `~/.zero/bprime/{client,guard,treasury}/`,
// matching the existing `~/.zero/...` convention (`guard.rs::guard_path`),
// never `/tmp`. Guard-side and Treasury-side state are separate
// directories/stores, matching `FileDurableStore`'s "one directory per
// physical party" design and this task's explicit requirement.
// =====================================================================

fn bprime_root() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(PathBuf::from(home).join(".zero").join("bprime"))
}

/// Client-side `ConcurrencyState` snapshot directory.
pub fn client_state_dir() -> Option<PathBuf> {
    Some(bprime_root()?.join("client"))
}

/// Guard-side `GuardPendingIncrementStore` + per-credential
/// `ConcurrencyState` snapshot directory.
pub fn guard_state_dir() -> Option<PathBuf> {
    Some(bprime_root()?.join("guard"))
}

/// Treasury-side accounting state directory (P5/P6/P7 ledgers).
pub fn treasury_state_dir() -> Option<PathBuf> {
    Some(bprime_root()?.join("treasury"))
}

/// Redemption-intent crash-recovery directory — deliberately separate from
/// both `guard_state_dir` and `treasury_state_dir` even though it is
/// conceptually "Guard-side cleanup" material, so a single directory-level
/// lock never has to be shared between the pending-increment store and the
/// intent store.
pub fn redemption_intent_dir() -> Option<PathBuf> {
    Some(bprime_root()?.join("redemption_intent"))
}

/// Best-effort restrictive permissions on a just-created prototype state
/// directory (`0700` — owner-only). Non-fatal if it fails (e.g.
/// non-Unix): this is defense in depth, not the only access control B′
/// state relies on, and a permissions failure must never block daemon
/// startup.
#[cfg(unix)]
fn restrict_dir_permissions(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}
#[cfg(not(unix))]
fn restrict_dir_permissions(_dir: &std::path::Path) {}

fn open_store<T: Clone + serde::Serialize + serde::de::DeserializeOwned>(
    dir: Option<PathBuf>,
) -> Result<FileDurableStore<T>, String> {
    let dir = dir.ok_or_else(|| "B′ prototype state dir: $HOME not set".to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all({}): {e}", dir.display()))?;
    restrict_dir_permissions(&dir);
    FileDurableStore::open(&dir).map_err(|e: StoreLockError| format!("{e}"))
}

// =====================================================================
// §3/§6 — Client-side bridge. One per daemon connect (one B′ client
// credential per running daemon process — see the module doc's "named
// gap" for why this is a prototype-generated credential, not a real
// issued one: real credential issuance is a separate, not-yet-built
// system, out of scope for "integrate with the daemon," not something to
// fake here).
// =====================================================================

/// ADR 0027 — one in-flight, unacknowledged `BPRIME_INCREMENT_CLOSE` for a
/// given Guard stream. Holds the exact already-encoded, already-signed
/// cells so a retry after ACK timeout resends verbatim — "never generate a
/// new signature merely because ACK was lost" (ADR 0027 §9/Phase 8).
struct PendingClose {
    nonce: [u8; 16],
    cells: Vec<[u8; crate::wire_cell::CELL_TOTAL_LEN]>,
    sent_at: std::time::Instant,
}

/// Per-Guard-stream client-side CLOSE state — one entry per Guard this
/// client currently has (or has had) a circuit through. `credential` is
/// this stream's ADR 0027 §4 per-Guard-derived wire credential
/// (deterministic in `(root_secret, guard fingerprint)` — same Guard always
/// gets the same credential back, a different Guard never does). `tracker`
/// is this stream's own P2 hybrid closure clock, mirroring
/// `GuardBridge::PerCredential.tracker` on the other side so both parties
/// reach the same close decision independently from the same observed
/// traffic.
struct ClientGuardStream {
    credential: crate::payments_bprime::identity::DualKeyPair,
    tracker: IncrementTracker,
    cid: [u8; 8],
    /// `true` once this Guard has ACKed (accepted or rejected — ADR 0027's
    /// ACK is informational-only) at least one CLOSE carrying the current
    /// credential announcement. `false` right after `establish`/a circuit
    /// rebuild, so the next CLOSE on this stream re-announces the
    /// credential — required because the Guard's own credential memory is
    /// keyed per-`cid` (`node_loop.rs`), and a rebuild always changes
    /// `cid`.
    credential_confirmed: bool,
    pending: Option<PendingClose>,
    /// Monotonic per-stream §6 `frag_id` source — advanced only when a
    /// genuinely new CLOSE is built, never on a retry (a retry reuses the
    /// same already-encoded cells, `frag_id` included).
    next_frag_id: u32,
}

impl ClientGuardStream {
    fn open(
        root_secret: &[u8; 32],
        guard: &GuardId,
        thresholds: crate::payments_bprime::increment::IncrementThresholds,
        cid: [u8; 8],
    ) -> Self {
        let fingerprint = bprime_guard_fingerprint(guard);
        Self {
            credential: crate::payments_bprime::identity::DualKeyPair::derive_guard_scoped(
                root_secret,
                &fingerprint,
            ),
            tracker: IncrementTracker::open(thresholds),
            cid,
            credential_confirmed: false,
            pending: None,
            next_frag_id: 0,
        }
    }
}

/// ADR 0027 §4 — the byte string a per-Guard credential is derived
/// against, alongside `root_secret`. The full raw `DualPublicKey` bytes
/// (ML-DSA-65 verifying key ‖ Ed25519 verifying key) rather than a hash:
/// simple, collision-free by construction (two distinct Guard identities
/// never share these bytes), and this function's only caller already has
/// the bytes in hand.
fn bprime_guard_fingerprint(guard: &GuardId) -> Vec<u8> {
    let mut fp = guard.0.ml_dsa65.clone();
    fp.extend_from_slice(&guard.0.ed25519);
    fp
}

/// Client-side session/stream lifecycle tracker. Owns exactly one
/// [`ConcurrencyState`] for this daemon connection's B′ credential — never
/// more than one, matching Section 3's explicit requirement. Also owns,
/// per Guard, the ADR 0027 wire-level CLOSE/ACK state (`per_guard`) — a
/// separate concept from `state`'s own `ClientCredentialId`: that one is
/// this client's local P4/P10 bookkeeping key, never sent on the wire;
/// `per_guard`'s credentials are the ones actually transmitted to each
/// Guard, one distinct value per Guard by design (ADR 0027 §11 L3
/// unlinkability).
pub struct ClientBridge {
    state: ConcurrencyState,
    store: FileDurableStore<ConcurrencyStateSnapshot>,
    /// Never logged, serialized, or transmitted — only `HKDF-Expand`d into
    /// per-Guard credentials (ADR 0027 §15 invariant 6). Generated fresh
    /// per `establish`; not durable across daemon restarts, matching this
    /// prototype's not-yet-built credential-issuance posture (see the
    /// module doc's "named gap").
    root_secret: [u8; 32],
    per_guard: HashMap<GuardId, ClientGuardStream>,
    increment_thresholds: crate::payments_bprime::increment::IncrementThresholds,
    denomination: Denomination,
    version: crate::payments_bprime::version::ProtocolVersion,
    epoch_config: crate::payments_bprime::redemption::EpochConfig,
}

/// P7 epoch alignment as a pure function of wall-clock time and the
/// network's epoch length — both the client (here) and, in a full
/// deployment, the Guard's own redemption-epoch scheduling derive
/// `epoch_id` this same way, without any network round trip to agree on
/// it. Not part of `payments_bprime::redemption` itself: that module is
/// explicitly Guard-side/post-hoc/no-client-involvement by its own module
/// doc, so a client-observable epoch-id function belongs at this
/// integration boundary instead of widening that module's scope.
fn bprime_current_epoch_id(cfg: crate::payments_bprime::redemption::EpochConfig) -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    secs / cfg.epoch_length.as_secs().max(1)
}

impl ClientBridge {
    /// Called once at successful V3 session establishment (right after
    /// `MultiCircuit::new(circuit_cores)` in `daemon.rs::start_vpn` — the
    /// point where every initial circuit for this session has already
    /// completed its V3 handshake). Recovers prior durable state if any
    /// (restart-safety — never resets K/R on its own), then opens one
    /// stream per already-built circuit's actual entry Guard.
    ///
    /// Returns `None` (never panics, never partially-initializes) if B′ is
    /// disabled, or if durable state genuinely cannot be opened (e.g. a
    /// concurrent daemon instance already holds the store's lock) — the
    /// caller treats that exactly like "B′ disabled" and the VPN session
    /// proceeds with zero payment behavior, per Section 15's "B′ disabled →
    /// zero behavior change" requirement.
    pub fn establish(
        config: &BPrimeConfig,
        credential: ClientCredentialId,
        privacy_level: crate::privacy::PrivacyLevel,
        guards: &[GuardId],
    ) -> Option<Self> {
        Self::establish_in(
            client_state_dir()?,
            config,
            credential,
            privacy_level,
            guards,
        )
    }

    /// Directory-parameterized form of [`Self::establish`] — the real entry
    /// point calls this with `client_state_dir()`; `#[cfg(test)]` call
    /// sites pass an isolated temp directory instead of touching `~/.zero`.
    /// `pub(crate)` (not `pub`) — only in-crate test modules (this module's
    /// own `tests.rs`, and `node_loop.rs`'s live-wire CLOSE/ACK dispatch
    /// tests) need it; never a production call site outside `Self::establish`.
    pub(crate) fn establish_in(
        dir: PathBuf,
        config: &BPrimeConfig,
        credential: ClientCredentialId,
        privacy_level: crate::privacy::PrivacyLevel,
        guards: &[GuardId],
    ) -> Option<Self> {
        if !config.enabled {
            return None;
        }
        let mut store: FileDurableStore<ConcurrencyStateSnapshot> = open_store(Some(dir)).ok()?;
        let mut state = recovery::recover_concurrency_state(&store).unwrap_or_else(|| {
            ConcurrencyState::new(
                credential,
                privacy_level,
                config.optimistic_window_k,
                config.rebuild_cap_r,
            )
        });
        let mut root_secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut root_secret);
        let mut per_guard = HashMap::new();
        for g in guards {
            // Best-effort: a `RejectConcurrencyBoundExceeded` here means
            // more guards were supplied than `C` allows for this privacy
            // level — silently capping at `C` (never opening beyond it) is
            // the correct, fail-closed behavior, not an error to surface.
            let _ = state.open_stream(g.clone(), false);
            // `cid` is filled in properly once the caller learns the real
            // per-circuit cid (there is no wire send before then, so a
            // zeroed placeholder here is never observable) — matches the
            // existing pattern of `state.open_stream` running ahead of any
            // wire activity for this Guard.
            per_guard.entry(g.clone()).or_insert_with(|| {
                ClientGuardStream::open(&root_secret, g, config.increment_thresholds, [0u8; 8])
            });
        }
        store.put(
            &crate::payments_bprime::persistence::DurableKey::new(recovery::CONCURRENCY_STATE_KEY),
            state.snapshot(),
        );
        Some(Self {
            state,
            store,
            root_secret,
            per_guard,
            increment_thresholds: config.increment_thresholds,
            denomination: config.denomination,
            version: config.initial_version,
            epoch_config: config.redemption_epoch,
        })
    }

    /// Real per-circuit cid for an already-open Guard stream — call once
    /// the caller (`daemon.rs`) knows the built circuit's actual
    /// `v3_cid`, since `establish`/`establish_in` run before that is
    /// available. A no-op for a Guard this bridge doesn't track.
    pub fn set_stream_cid(&mut self, guard: &GuardId, cid: [u8; 8]) {
        if let Some(s) = self.per_guard.get_mut(guard) {
            s.cid = cid;
        }
    }

    /// Called from `daemon.rs::spawn_health_monitor`'s rebuild-success arm
    /// only (`Ok(new_core) => { ... }`), exactly once per successfully
    /// rebuilt circuit — never from the `Err` arm, so a failed/retried
    /// rebuild never double-counts `R` (Section 6's explicit requirement).
    /// `new_cid` is the rebuilt circuit's real `v3_cid`.
    pub fn on_circuit_rebuilt(&mut self, new_guard: GuardId, new_cid: [u8; 8]) {
        let _ = self.state.open_stream(new_guard.clone(), true);
        self.persist();
        // A rebuild is a new authenticated Guard-stream (new `cid`); the
        // Guard's per-cid credential memory (`node_loop.rs`'s
        // `bprime_credential_by_cid`) does not carry over, so the next
        // CLOSE on this stream must re-announce the credential even though
        // the derived credential value itself is unchanged (ADR 0027 §4 —
        // same root + same Guard ⇒ same credential, deterministically).
        let thresholds = self.increment_thresholds;
        let root_secret = self.root_secret;
        let stream = self.per_guard.entry(new_guard.clone()).or_insert_with(|| {
            ClientGuardStream::open(&root_secret, &new_guard, thresholds, new_cid)
        });
        stream.cid = new_cid;
        stream.credential_confirmed = false;
        stream.pending = None;
        stream.tracker = IncrementTracker::open(thresholds);
    }

    /// ADR 0027 §5/§9 — record cells sent to `guard` on this forward
    /// stream (fixed per-cell cost, `CELL_PAYLOAD_LEN` — never the real
    /// inner packet length, matching `GuardBridge::observe_guard_forward_cell`'s
    /// own forbidden-telemetry rationale) and, if the P2 hybrid threshold
    /// just fired, build, sign, and encode exactly one new
    /// `BPRIME_INCREMENT_CLOSE` — self-announcing the per-Guard credential
    /// only if this stream's Guard has never confirmed one. Returns the
    /// ready-to-send cells for the caller to transmit; this function never
    /// performs I/O itself (Phase 8's "must not block packet forwarding" —
    /// the caller decides when/how to send, off the hot path).
    pub fn observe_forward_cell(
        &mut self,
        guard: &GuardId,
    ) -> Option<Vec<[u8; crate::wire_cell::CELL_TOTAL_LEN]>> {
        let denomination = self.denomination;
        let version = self.version;
        let epoch_id = bprime_current_epoch_id(self.epoch_config);
        let stream = self.per_guard.get_mut(guard)?;
        stream.tracker.record_bytes(CELL_PAYLOAD_LEN as u64);
        let _closed = stream.tracker.try_close(denomination)?;
        // A close fired while a previous CLOSE on this stream is still
        // unacknowledged — extremely unlikely given P2's thresholds, but
        // fail closed rather than emit a second, conflicting CLOSE for the
        // same stream: drop this closure signal, let the pending one
        // resolve (accept/reject/retry) first. The next `try_close` after
        // `on_ack` reopens the tracker, so no closure is lost, only
        // delayed.
        if stream.pending.is_some() {
            return None;
        }

        let client_credential = crate::payments_bprime::guard_binding::ClientCredentialId(
            stream.credential.public.clone(),
        );
        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let msg = crate::payments_bprime::guard_binding::binding_message(
            version,
            guard,
            &client_credential,
            denomination,
            epoch_id,
            &nonce,
        );
        let sig = stream.credential.sign(&msg);
        let fields = crate::wire_cell::BPrimeIncrementCloseFields {
            credential: if stream.credential_confirmed {
                None
            } else {
                Some((
                    stream.credential.public.ml_dsa65.clone(),
                    stream.credential.public.ed25519,
                ))
            },
            nonce,
            epoch_id,
            version: version.0,
            client_sig: (sig.ml_dsa65, sig.ed25519),
        };
        let frag_id = stream.next_frag_id;
        stream.next_frag_id = stream.next_frag_id.wrapping_add(1);
        let cells = crate::wire_cell::encode_bprime_increment_close_cells(&fields, frag_id).ok()?;
        stream.pending = Some(PendingClose {
            nonce,
            cells: cells.clone(),
            sent_at: std::time::Instant::now(),
        });
        Some(cells)
    }

    /// ADR 0027 §9 — any Guard stream whose CLOSE has gone unacknowledged
    /// for longer than `retry_after` gets resent verbatim (same nonce, same
    /// signature — never a fresh one). Call periodically (e.g. from the
    /// existing health-monitor tick); returns `(cid, cells)` pairs for the
    /// caller to actually transmit.
    pub fn retry_due_closes(
        &mut self,
        retry_after: std::time::Duration,
    ) -> Vec<([u8; 8], Vec<[u8; crate::wire_cell::CELL_TOTAL_LEN]>)> {
        let now = std::time::Instant::now();
        let mut due = Vec::new();
        for stream in self.per_guard.values_mut() {
            if let Some(p) = stream.pending.as_mut() {
                if now.duration_since(p.sent_at) >= retry_after {
                    p.sent_at = now;
                    due.push((stream.cid, p.cells.clone()));
                }
            }
        }
        due
    }

    /// ADR 0027 §5 — deliver a received `BPRIME_INCREMENT_ACK` to the
    /// matching Guard stream. Informational-only per the ADR: any status
    /// (accepted or rejected) ends this stream's retry cycle and reopens
    /// its tracker for the next increment — this function never treats an
    /// ACK as authorization and never creates accounting from it alone
    /// (that only ever happens Guard-side, in `node_loop.rs`). Returns
    /// `true` if `nonce` matched this Guard's pending CLOSE.
    pub fn on_ack_received(&mut self, guard: &GuardId, nonce: [u8; 16]) -> bool {
        let Some(stream) = self.per_guard.get_mut(guard) else {
            return false;
        };
        let matched = stream.pending.as_ref().map(|p| p.nonce) == Some(nonce);
        if matched {
            stream.pending = None;
            stream.credential_confirmed = true;
            stream.tracker = IncrementTracker::open(self.increment_thresholds);
        }
        matched
    }

    /// Session end or credential epoch boundary, whichever comes first —
    /// the one call site `ConcurrencyState::maybe_reset` is designed for.
    /// Never called on a bare process restart (restart is not a session-end
    /// signal — see `ConcurrencyState::snapshot`'s own doc).
    pub fn on_window_boundary(
        &mut self,
        session_ended: bool,
        current_epoch: u64,
        credential_epoch_boundary: u64,
    ) {
        if self
            .state
            .maybe_reset(session_ended, current_epoch, credential_epoch_boundary)
        {
            self.persist();
        }
    }

    fn persist(&mut self) {
        self.store.put(
            &crate::payments_bprime::persistence::DurableKey::new(recovery::CONCURRENCY_STATE_KEY),
            self.state.snapshot(),
        );
    }

    pub fn active_stream_count(&self) -> usize {
        self.state.active_stream_count()
    }

    pub fn rebuild_count(&self) -> u32 {
        self.state.rebuild_count()
    }
}

// =====================================================================
// §4/§5/§8/§9 — Guard-side bridge. Lives on the relay process
// (`node_loop.rs`'s runtime), one instance for the relay overall (not per
// credential — see `PerCredential` below for the per-credential
// `ConcurrencyState` map this type owns internally).
// =====================================================================

/// One entry_guard's defensive, independent P4/P10 view of one connected
/// client credential — see the module doc's "why `ConcurrencyState` is
/// tracked on both sides" section. Always exactly one stream (this Guard's
/// own identity); `C`/`R` still come from `config`, mirroring the client's
/// own bound so the Guard's enforcement is at least as strict.
struct PerCredential {
    concurrency: ConcurrencyState,
    tracker: IncrementTracker,
}

/// A free function (not a `GuardBridge` method) so its caller can borrow
/// `per_credential` mutably while separately borrowing other `GuardBridge`
/// fields (`pending`, `pending_store`, `policy`, `concurrency_store`) in the
/// same call — Rust allows disjoint direct field borrows of `self` across
/// one function call, but not through an intermediate `&mut self` method
/// that itself returns a borrow tied to the whole struct.
///
/// §3/§5 — a client credential established (or re-established, e.g. after
/// a client-side rebuild) a stream with this Guard. Called from
/// `node_loop.rs` at V3 session establishment for a new `cid`, keyed by the
/// credential the client declares (see the module doc: in this prototype
/// the Guard has no independent way to verify a client's declared identity
/// beyond the bilateral signature it will eventually see on a closed
/// increment — this call only prepares the defensive counter, it does not
/// itself authorize anything).
fn ensure_credential_entry<'a>(
    per_credential: &'a mut HashMap<ClientCredentialId, PerCredential>,
    guard_id: &GuardId,
    config: &BPrimeConfig,
    credential: ClientCredentialId,
    is_rebuild: bool,
) -> &'a mut PerCredential {
    let k = config.optimistic_window_k;
    let r = config.rebuild_cap_r;
    let thresholds = config.increment_thresholds;
    let guard_id_owned = guard_id.clone();
    let entry = per_credential.entry(credential.clone()).or_insert_with(|| {
        // `L1Direct` here is not this credential's real privacy level (the
        // Guard has no verified way to learn that in this prototype) — it
        // is chosen only because `circuit_count() == 1` for it, matching
        // this per-credential state's actual shape: exactly one stream,
        // this Guard's own. See the module doc's "why ConcurrencyState is
        // tracked on both sides".
        let mut cs =
            ConcurrencyState::new(credential, crate::privacy::PrivacyLevel::L1Direct, k, r);
        let _ = cs.open_stream(guard_id_owned.clone(), false);
        PerCredential {
            concurrency: cs,
            tracker: IncrementTracker::open(thresholds),
        }
    });
    if is_rebuild {
        let _ = entry.concurrency.open_stream(guard_id_owned, true);
    }
    entry
}

/// Guard-side (relay-side) B′ lifecycle + acceptance + redemption bridge.
pub struct GuardBridge {
    guard_id: GuardId,
    config: BPrimeConfig,

    pending: GuardPendingIncrementStore,
    pending_store: FileDurableStore<GuardPendingSnapshot>,

    policy: VersionPolicy,
    policy_store: FileDurableStore<crate::payments_bprime::version::VersionPolicySnapshot>,

    treasury: BPrimeAccountingState,
    treasury_store: FileDurableStore<RecoverySnapshot>,

    intent_store: FileDurableStore<RedemptionIntent>,

    concurrency_store: FileDurableStore<ConcurrencyStateSnapshot>,
    /// Per-credential defensive `ConcurrencyState` + transient
    /// `IncrementTracker`, keyed by the credential's dual public key.
    /// `IncrementTracker` is never persisted (by its own type's design —
    /// see `increment.rs`'s module doc) and never survives a restart; only
    /// `ConcurrencyState`'s snapshot does.
    per_credential: HashMap<ClientCredentialId, PerCredential>,
}

impl GuardBridge {
    /// Boot-time construction: recovers every durable party's state (Guard
    /// pending store, network version policy, Treasury accounting state)
    /// and resolves any leftover redemption intent from a crash mid-batch,
    /// in the one order `durable_redeem_batch`'s crash protocol requires
    /// (`recovery::recover_guard_and_resolve_redemption_intent`).
    ///
    /// `guard_id` — see the module doc's "named gap: Guard-side long-term
    /// identity"; caller-supplied, never fabricated here.
    pub fn boot(config: BPrimeConfig, guard_id: GuardId) -> Result<Self, String> {
        let guard_dir =
            guard_state_dir().ok_or_else(|| "B′ prototype state dir: $HOME not set".to_string())?;
        let treasury_dir = treasury_state_dir()
            .ok_or_else(|| "B′ prototype state dir: $HOME not set".to_string())?;
        let intent_dir = redemption_intent_dir()
            .ok_or_else(|| "B′ prototype state dir: $HOME not set".to_string())?;
        Self::boot_in(&guard_dir, &treasury_dir, &intent_dir, config, guard_id)
    }

    /// Directory-parameterized form of [`Self::boot`] — see
    /// [`ClientBridge::establish_in`]'s doc for why this split exists.
    /// `pub(crate)` for the same in-crate-tests-only reason as
    /// `establish_in`.
    pub(crate) fn boot_in(
        guard_dir: &std::path::Path,
        treasury_dir: &std::path::Path,
        intent_dir: &std::path::Path,
        config: BPrimeConfig,
        guard_id: GuardId,
    ) -> Result<Self, String> {
        let pending_store: FileDurableStore<GuardPendingSnapshot> =
            open_store(Some(guard_dir.to_path_buf()))?;
        let policy_store: FileDurableStore<crate::payments_bprime::version::VersionPolicySnapshot> =
            open_store(Some(guard_dir.join("version_policy")))?;
        let treasury_store: FileDurableStore<RecoverySnapshot> =
            open_store(Some(treasury_dir.to_path_buf()))?;
        let intent_store: FileDurableStore<RedemptionIntent> =
            open_store(Some(intent_dir.to_path_buf()))?;
        let concurrency_store: FileDurableStore<ConcurrencyStateSnapshot> =
            open_store(Some(guard_dir.join("concurrency")))?;

        let policy = recovery::recover_version_policy(&policy_store)
            .unwrap_or_else(|| VersionPolicy::new(config.initial_version));
        let treasury = recovery::recover_treasury_state(&treasury_store);

        // Resolve any leftover redemption intent for every (guard, epoch)
        // this Guard might have crashed mid-batch on. Since a fresh boot
        // has no epoch history in scope yet, this reduces to a pure
        // pending-store recovery — a leftover intent for a *specific*
        // epoch is resolved lazily by `run_epoch_tick` calling
        // `durable_redeem_batch` again for that epoch, which is itself
        // idempotent (payout idempotency, `PayoutIdempotency::is_recorded`).
        let pending = recovery::recover_guard_pending_store(&pending_store);

        Ok(Self {
            guard_id,
            config,
            pending,
            pending_store,
            policy,
            policy_store,
            treasury,
            treasury_store,
            intent_store,
            concurrency_store,
            per_credential: HashMap::new(),
        })
    }

    /// §3/§5 — a client credential established (or re-established, e.g.
    /// after a client-side rebuild) a stream with this Guard. Called from
    /// `node_loop.rs` at V3 session establishment for a new `cid`, keyed by
    /// the credential the client declares (see the module doc: in this
    /// prototype the Guard has no independent way to verify a client's
    /// declared identity beyond the bilateral signature it will eventually
    /// see on a closed increment — this call only prepares the defensive
    /// counter, it does not itself authorize anything).
    /// §4 — non-blocking side observation. Call at the exact safe point
    /// `node_loop.rs` already has: after `verify_header_mac` and
    /// `sess.replay.check_and_insert` both succeed, before
    /// `onion_fwd::peel_forward_layer`, and only when `sess.hop_index == 0`
    /// (this relay is acting as the entry Guard for this circuit) and the
    /// direction is forward (client → exit), not backward.
    ///
    /// Records exactly `CELL_PAYLOAD_LEN` (1280 B, the fixed on-wire cell
    /// payload size) per observed cell — never the real inner packet
    /// length, which is still onion-encrypted at this point and, even once
    /// peeled, is exactly the kind of per-packet byte/timing detail
    /// CLAUDE.md's forbidden-telemetry list exists to keep out of any
    /// counter. Every cell already costs the same fixed amount on the wire
    /// by the mixnet's own design, so the fixed constant is not an
    /// approximation — it is the actually-correct unit.
    ///
    /// Returns the closed increment's value/trigger if the hybrid P2
    /// threshold just fired — the caller (this module's own
    /// `accept_closed_increment` seam, or a future real bilateral-signing
    /// call site) decides what to do with it. This function never blocks
    /// on anything and never touches `pending`/`treasury`.
    pub fn observe_guard_forward_cell(
        &mut self,
        credential: ClientCredentialId,
    ) -> Option<ClosedIncrement> {
        let denomination = self.config.denomination;
        let entry = ensure_credential_entry(
            &mut self.per_credential,
            &self.guard_id,
            &self.config,
            credential,
            false,
        );
        entry.tracker.record_bytes(CELL_PAYLOAD_LEN as u64);
        entry.tracker.try_close(denomination)
    }

    /// §5 — the one authoritative Guard-side acceptance entry point. Takes
    /// an already bilaterally-signed [`GuardBoundIncrement`] (see the
    /// module doc's "named gap" for why nothing in this integration
    /// constructs one) and routes it through
    /// `recovery::durable_accept_increment` — which itself calls
    /// `acceptance::accept_increment`, never
    /// `GuardPendingIncrementStore::accept` directly — preserving K, C, R,
    /// P3 Guard binding, P8 lifecycle, and P9 version checks exactly as
    /// already implemented. A rejected increment (duplicate, bad
    /// signature, stale version, K exhausted) never consumes concurrency
    /// capacity incorrectly and never creates Guard balance — both already
    /// guaranteed by `acceptance::accept_increment`'s own release-on-reject
    /// logic, not reimplemented here.
    pub fn accept_closed_increment(
        &mut self,
        credential: ClientCredentialId,
        increment: GuardBoundIncrement,
    ) -> AcceptanceOutcome {
        let entry = ensure_credential_entry(
            &mut self.per_credential,
            &self.guard_id,
            &self.config,
            credential,
            false,
        );
        recovery::durable_accept_increment(
            &mut entry.concurrency,
            &mut self.concurrency_store,
            &mut self.pending,
            &mut self.pending_store,
            &self.policy,
            increment,
        )
    }

    /// §8/§9 — post-hoc, Guard-side, no client-path call. Runs one P7
    /// redemption batch for this Guard's own identity and `epoch_id`
    /// through the crash-safe `durable_redeem_batch` protocol (durable
    /// intent → Treasury commit → Guard cleanup → intent delete), then
    /// persists. Idempotent: a repeated call for an already-redeemed epoch
    /// is a safe no-op via `PayoutIdempotency`.
    pub fn run_epoch_tick(
        &mut self,
        epoch_id: u64,
        alpha: f64,
        shares: RoleShares,
    ) -> Option<RedemptionOutcome> {
        recovery::durable_redeem_batch(
            &mut self.pending,
            &mut self.pending_store,
            &mut self.treasury,
            &mut self.treasury_store,
            &mut self.intent_store,
            &self.policy,
            &self.guard_id,
            epoch_id,
            alpha,
            self.config.denomination,
            shares,
        )
    }

    /// Boot-time (or post-tick) cleanup of any leftover redemption intent
    /// for a specific `(guard, epoch_id)` — see
    /// `recovery::recover_guard_and_resolve_redemption_intent`'s doc for
    /// the exact crash scenarios this resolves.
    pub fn recover_epoch(&mut self, epoch_id: u64) -> RedemptionRecoveryOutcome {
        recovery::recover_redemption_intent(
            &mut self.pending,
            &mut self.pending_store,
            &self.treasury,
            &mut self.intent_store,
            &self.guard_id,
            epoch_id,
        )
    }

    /// P8 bounded-retention sweep — call periodically (e.g. once per
    /// epoch tick, alongside `run_epoch_tick`), not on the packet-forward
    /// hot path.
    pub fn sweep(
        &mut self,
        current_epoch: u64,
    ) -> Vec<crate::payments_bprime::accounting::Nullifier> {
        recovery::durable_sweep(
            &mut self.pending,
            &mut self.pending_store,
            current_epoch,
            self.config.n_grace_epochs,
        )
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// ADR 0027 §5.5 — `GuardBoundIncrement::value` is not carried on the
    /// wire (P1's single fixed denomination); `node_loop.rs`'s CLOSE
    /// dispatch needs this Guard's configured denomination to reconstruct
    /// the exact bytes the client signed.
    pub fn denomination(&self) -> Denomination {
        self.config.denomination
    }
}

// =====================================================================
// §3 — deriving a real `GuardId` from verified-consensus data only, per
// CLAUDE.md's relay-key-handling invariant. Returns `None` (never
// fabricates identity material) when the hop's ML-DSA-65 identity key
// is unavailable — a hop sourced outside verified consensus (DHT/gossip/
// seed fallback), matching the same "empty means unknown" convention
// `HopInfo`'s own fields already use.
// =====================================================================

pub fn guard_id_from_hop(hop: &HopInfo) -> Option<GuardId> {
    if hop.ml_dsa65_pk.is_empty() || hop.ed25519_pk.is_empty() {
        return None;
    }
    let ml_dsa65 = hex::decode(&hop.ml_dsa65_pk).ok()?;
    let ed25519_vec = hex::decode(&hop.ed25519_pk).ok()?;
    let ed25519: [u8; 32] = ed25519_vec.try_into().ok()?;
    Some(GuardId(DualPublicKey { ml_dsa65, ed25519 }))
}

/// Every real `Denomination`/`ProtocolVersion`/etc. this module surfaces is
/// re-exported from `payments_bprime` unchanged — nothing here redefines a
/// B′ type. This helper exists only so `daemon.rs`/`node_loop.rs` call
/// sites do not need to know `Denomination`'s internal shape.
pub fn dev_test_denomination() -> Denomination {
    Denomination::DEV_TEST_ONLY
}

#[cfg(test)]
mod tests;
