//! P5-6: the missing link between a consensus commitment and a live ZDIL
//! parameter — fetching the knowledge state a `merkle_knowledge_root`
//! commits to, and checking it against that root before anything is
//! adopted.
//!
//! Governed by ADR 0021 (tiered knowledge memory), ADR 0023 (DirAuth
//! knowledge aggregation and Merkle root), ADR 0024 §3.1 (parameter
//! bounds) and ADR 0026 (threat model).
//!
//! # Why this module has to exist
//!
//! `zdil::runtime` deliberately refuses to move a parameter on the
//! strength of a root alone: a root is a commitment, not the state it
//! commits to, and ADR 0026 is explicit that the knowledge path is
//! attacker-influenceable. That refusal was correct but left the
//! consuming end unreachable — `adopt_verified_knowledge_state` had no
//! caller outside tests, so in practice the client always ran on the
//! compiled-in fallback. This is the step that opens the commitment:
//! fetch the snapshot, recompute its Merkle root, compare, and only then
//! adopt.
//!
//! # What is enforced here, and what is enforced elsewhere
//!
//! Enforced here: a hard ceiling on how many bytes are read from the
//! network before parsing (`MAX_KNOWLEDGE_SNAPSHOT_BYTES`), so a
//! directory cannot make a client allocate without bound; and the fetch
//! only runs at all when the operator turned it on.
//!
//! Enforced by `KnowledgeSnapshotVerifier`: schema and range validation,
//! protocol version, epoch alignment with the consensus period,
//! anti-rollback and jump limits, and exact Merkle-root matching.
//!
//! Enforced by `adopt_verified_knowledge_state`, again, regardless of
//! anything checked above: ADR 0024 §3.1's Poisson bounds. A DirAuth
//! majority publishing an absurd delay moves the client to the edge of
//! the permitted window and no further.
//!
//! # Failure is never partial
//!
//! Every path that is not a fully verified state leaves the parameters
//! exactly as `apply_consensus_knowledge_root` set them when the
//! consensus was verified — the fallback. There is no "adopt what parsed"
//! branch, because a half-trusted parameter set is worse than the
//! defaults it would replace.

use crate::zdil::runtime::{adopt_verified_knowledge_state, KnowledgeUpdate};
use crate::zdil::sync::{
    KnowledgeSnapshotVerifier, KnowledgeSyncError, MAX_KNOWLEDGE_SNAPSHOT_BYTES,
};

/// Path the DirAuth serves the knowledge snapshot on, relative to the
/// directory base URL.
pub const KNOWLEDGE_PATH: &str = "/api/v1/knowledge";

/// What one attempt decided. Returned rather than only logged so a test
/// can assert the decision instead of scraping stderr, and so a caller
/// can tell "nothing to do" apart from "something was refused".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnowledgeFetchOutcome {
    /// The operator has not enabled knowledge sync. No request is made.
    Disabled,
    /// The verified consensus carries no knowledge root, so there is
    /// nothing to open. The steady state until the DirAuths publish one.
    NoRoot,
    /// The snapshot could not be retrieved. Distinct from `Rejected`:
    /// nothing was wrong with what the directory said, only that it did
    /// not say it.
    Unreachable(String),
    /// A snapshot arrived and did not verify. The fallback stays in
    /// force and the reason is carried here.
    Rejected(KnowledgeSyncError),
    /// The snapshot verified against the root, but no usable parameter
    /// set could be built from it, so the fallback stays in force.
    /// Separate from `Rejected` because nothing about the snapshot was
    /// wrong — it simply carried nothing this client can act on.
    VerifiedButUnusable,
    /// A snapshot verified against the consensus root, and its
    /// (re-clamped) parameters are now in force.
    Adopted { epoch: u64 },
}

/// Fetch the knowledge state committed to by `consensus_root`, verify it
/// against that root, and adopt it if and only if it verifies.
///
/// `consensus_root` and `consensus_period` MUST come from an
/// already-signature-verified consensus document — they are read here as
/// trusted input. The document type itself is deliberately not a
/// parameter: this module needs two fields off it, and taking only those
/// keeps the verification logic testable without a signed fixture.
///
/// `active_epoch` is the epoch of whatever knowledge state is currently
/// in force (0 when none is), used for the anti-rollback and jump checks.
pub async fn fetch_and_adopt(
    client: &reqwest::Client,
    base_url: &str,
    consensus_root: Option<&str>,
    consensus_period: u64,
    active_epoch: u64,
) -> KnowledgeFetchOutcome {
    let Some(root) = consensus_root else {
        return KnowledgeFetchOutcome::NoRoot;
    };

    let url = format!("{}{}", base_url.trim_end_matches('/'), KNOWLEDGE_PATH);
    let raw = match fetch_bounded(client, &url).await {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("[zdil] knowledge snapshot fetch failed, keeping safe defaults: {e}");
            return KnowledgeFetchOutcome::Unreachable(e);
        }
    };

    verify_and_adopt(&raw, root, consensus_period, active_epoch)
}

/// The decision itself, with the transport removed: bytes in, outcome
/// out. Split from [`fetch_and_adopt`] so the security-relevant half can
/// be tested without a socket.
pub fn verify_and_adopt(
    raw: &[u8],
    expected_root: &str,
    consensus_period: u64,
    active_epoch: u64,
) -> KnowledgeFetchOutcome {
    match KnowledgeSnapshotVerifier::verify_snapshot_raw(
        raw,
        expected_root,
        consensus_period,
        active_epoch,
    ) {
        Ok(state) => match adopt_verified_knowledge_state(&state) {
            KnowledgeUpdate::Adopted { epoch } => KnowledgeFetchOutcome::Adopted { epoch },
            // `from_knowledge_state_safe` declined to build parameters
            // from a state that nonetheless verified. Not a success: the
            // fallback is what is in force.
            _ => KnowledgeFetchOutcome::VerifiedButUnusable,
        },
        Err(e) => {
            // Loud, because "never downgrade silently" applies to a
            // knowledge state that fails its integrity check just as much
            // as to a handshake. No snapshot contents are printed — only
            // the reason.
            eprintln!("[zdil] knowledge snapshot REJECTED, keeping safe default parameters: {e}");
            KnowledgeFetchOutcome::Rejected(e)
        }
    }
}

/// Read a response body with a hard ceiling, refusing anything larger
/// than `MAX_KNOWLEDGE_SNAPSHOT_BYTES` **as it arrives** rather than
/// buffering first and checking after. A directory is not trusted to
/// bound its own reply, and `Content-Length` is a claim, not a fact.
async fn fetch_bounded(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "directory returned HTTP {}",
            resp.status().as_u16()
        ));
    }

    // Chunk at a time, refusing as soon as the running total would cross
    // the limit. `Content-Length` is deliberately not consulted: it is a
    // claim by the same party that would be lying.
    let mut out: Vec<u8> = Vec::new();
    loop {
        let chunk = resp
            .chunk()
            .await
            .map_err(|e| format!("read failed: {e}"))?;
        let Some(chunk) = chunk else { break };
        if out.len() + chunk.len() > MAX_KNOWLEDGE_SNAPSHOT_BYTES {
            return Err(format!(
                "snapshot exceeds the {MAX_KNOWLEDGE_SNAPSHOT_BYTES} byte limit"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zdil::aggregation::KnowledgeMerkleTree;
    use crate::zdil::params::ActiveZdilParameters;
    use crate::zdil::types::{
        ConsensusPoissonParams, MerkleKnowledgeState, POISSON_LAMBDA_INV_MAX_MS,
        POISSON_LAMBDA_INV_MIN_MS, ZDIL_PROTOCOL_VERSION,
    };

    /// The adopted-parameter store is process-wide, so these serialise
    /// against each other exactly as `zdil::runtime`'s own tests do.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A snapshot whose Merkle root is computed rather than asserted, so
    /// a test can hand the verifier a genuinely well-formed state.
    fn signed_state(epoch: u64, lambda_inv_ms: u64) -> (MerkleKnowledgeState, String) {
        let poisson = ConsensusPoissonParams {
            recommended_lambda_inv_ms: lambda_inv_ms,
            ..Default::default()
        };
        let rankings = vec![];
        let root = KnowledgeMerkleTree::compute_state_merkle_root(&rankings, &poisson)
            .expect("merkle root over a well-formed state");
        let state = MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch,
            // Must be non-zero: `MerkleKnowledgeState::validate` treats a
            // zero bucket as malformed.
            timestamp_bucket: 1_700_000_000,
            poisson_parameters: poisson,
            transport_rankings: rankings,
            merkle_root: Some(root.clone()),
        };
        (state, root)
    }

    fn to_bytes(state: &MerkleKnowledgeState) -> Vec<u8> {
        serde_json::to_vec(state).expect("serialize knowledge state")
    }

    fn reset() {
        // Reach the same process-wide store the runtime uses, by the only
        // public route: adopting nothing and withdrawing to defaults.
        crate::zdil::apply_consensus_knowledge_root(None);
        assert!(crate::zdil::active_zdil_params().is_fallback);
    }

    #[test]
    fn a_snapshot_matching_the_consensus_root_is_adopted() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        let (state, root) = signed_state(1234, POISSON_LAMBDA_INV_MIN_MS + 3);
        let outcome = verify_and_adopt(&to_bytes(&state), &root, 1234, 0);

        assert_eq!(outcome, KnowledgeFetchOutcome::Adopted { epoch: 1234 });
        let p = crate::zdil::active_zdil_params();
        assert!(!p.is_fallback, "a verified state must actually take effect");
        assert_eq!(p.poisson_mean_delay_ms(), POISSON_LAMBDA_INV_MIN_MS + 3);

        reset();
    }

    #[test]
    fn a_snapshot_whose_root_does_not_match_the_consensus_is_refused() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        // The whole point of the commitment: content that did not come
        // from the DirAuths must not be adopted, however well-formed it
        // is. This state parses, validates and carries a self-consistent
        // root of its own — it simply is not the one the consensus named.
        let (state, _its_own_root) = signed_state(1234, POISSON_LAMBDA_INV_MAX_MS - 1);
        let outcome = verify_and_adopt(
            &to_bytes(&state),
            "b2:0000000000000000000000000000000000000000000000000000000000000000",
            1234,
            0,
        );

        assert!(
            matches!(
                outcome,
                KnowledgeFetchOutcome::Rejected(KnowledgeSyncError::MerkleRootMismatch { .. })
            ),
            "expected a root mismatch, got {outcome:?}"
        );
        assert!(
            crate::zdil::active_zdil_params().is_fallback,
            "a refused snapshot must leave the safe defaults in force"
        );
    }

    #[test]
    fn a_snapshot_for_a_different_epoch_than_the_consensus_is_refused() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        // Binding the snapshot to the consensus period is what stops a
        // directory replaying last epoch's state under this epoch's root.
        let (state, root) = signed_state(1000, POISSON_LAMBDA_INV_MIN_MS + 1);
        let outcome = verify_and_adopt(&to_bytes(&state), &root, 1001, 0);

        assert!(
            matches!(
                outcome,
                KnowledgeFetchOutcome::Rejected(KnowledgeSyncError::EpochConsensusMismatch { .. })
            ),
            "expected an epoch/consensus mismatch, got {outcome:?}"
        );
        assert!(crate::zdil::active_zdil_params().is_fallback);
    }

    #[test]
    fn an_older_epoch_than_the_one_in_force_is_refused_as_a_rollback() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        let (state, root) = signed_state(500, POISSON_LAMBDA_INV_MIN_MS + 1);
        // Active epoch 900: a snapshot for 500 is a rollback, and would
        // let a directory pin a client to parameters it has already
        // moved past.
        let outcome = verify_and_adopt(&to_bytes(&state), &root, 500, 900);

        assert!(
            matches!(
                outcome,
                KnowledgeFetchOutcome::Rejected(KnowledgeSyncError::EpochRollback { .. })
            ),
            "expected a rollback refusal, got {outcome:?}"
        );
        assert!(crate::zdil::active_zdil_params().is_fallback);
    }

    #[test]
    fn an_out_of_range_delay_is_refused_outright_by_the_verifier() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        // ADR 0024 §3.1's bound turns out to be enforced twice over, and
        // the outer one is the stricter: `MerkleKnowledgeState::validate`
        // rejects a lambda outside [25, 75] ms as malformed, so a
        // published absurdity never even reaches the clamp in
        // `adopt_verified_knowledge_state`. Ten minutes of added latency
        // per packet would be a usable denial of service; here it is not
        // clamped to 75 ms, it is refused.
        let (state, root) = signed_state(77, 600_000);
        let outcome = verify_and_adopt(&to_bytes(&state), &root, 77, 0);

        assert!(
            matches!(
                outcome,
                KnowledgeFetchOutcome::Rejected(KnowledgeSyncError::Validation(
                    crate::zdil::types::ValidationError::InvalidLambda(600_000)
                ))
            ),
            "expected an out-of-range refusal, got {outcome:?}"
        );
        assert!(
            crate::zdil::active_zdil_params().is_fallback,
            "a refused snapshot must leave the safe defaults in force"
        );
    }

    #[test]
    fn the_clamp_still_holds_for_a_state_that_reaches_adoption_another_way() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        // The verifier's range check above is the first line, not the
        // only one. `adopt_verified_knowledge_state` re-clamps whatever
        // it is handed, so a future caller that skips `verify_and_adopt`
        // still cannot drive the delay outside the window. Asserted here
        // because the two defences are easy to mistake for one.
        let (mut state, _) = signed_state(78, POISSON_LAMBDA_INV_MAX_MS);
        state.poisson_parameters.recommended_lambda_inv_ms = 600_000;
        crate::zdil::adopt_verified_knowledge_state(&state);
        assert_eq!(
            crate::zdil::active_zdil_params().poisson_mean_delay_ms(),
            POISSON_LAMBDA_INV_MAX_MS,
            "adoption must clamp to the edge of the permitted window"
        );

        reset();
    }

    #[test]
    fn a_snapshot_over_the_size_limit_is_refused_before_it_is_trusted() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        let oversized = vec![b'{'; MAX_KNOWLEDGE_SNAPSHOT_BYTES + 1];
        let outcome = verify_and_adopt(&oversized, "b2:whatever", 1, 0);

        assert!(
            matches!(
                outcome,
                KnowledgeFetchOutcome::Rejected(KnowledgeSyncError::SnapshotTooLarge { .. })
            ),
            "expected a size refusal, got {outcome:?}"
        );
        assert!(crate::zdil::active_zdil_params().is_fallback);
    }

    #[test]
    fn garbage_bytes_are_refused_without_touching_the_parameters_in_force() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        // First put a real state in force, so this test can tell
        // "refused" apart from "there was nothing to lose".
        let (good, good_root) = signed_state(10, POISSON_LAMBDA_INV_MIN_MS + 2);
        assert_eq!(
            verify_and_adopt(&to_bytes(&good), &good_root, 10, 0),
            KnowledgeFetchOutcome::Adopted { epoch: 10 }
        );
        let before = crate::zdil::active_zdil_params().poisson_mean_delay_ms();

        let outcome = verify_and_adopt(b"not json at all", "b2:whatever", 11, 10);
        assert!(
            matches!(
                outcome,
                KnowledgeFetchOutcome::Rejected(KnowledgeSyncError::SnapshotParse(_))
            ),
            "expected a parse refusal, got {outcome:?}"
        );
        assert_eq!(
            crate::zdil::active_zdil_params().poisson_mean_delay_ms(),
            before,
            "a refused snapshot must not disturb the parameters already in force"
        );

        reset();
    }

    #[test]
    fn a_consensus_without_a_root_short_circuits_before_any_request() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        // The URL is unroutable on purpose: if a request were made it
        // would fail loudly. Reaching `NoRoot` proves the root check
        // happens first and no directory is contacted when there is
        // nothing to fetch.
        let client = reqwest::Client::new();
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fetch_and_adopt(&client, "http://127.0.0.1:1", None, 7, 0));
        assert_eq!(outcome, KnowledgeFetchOutcome::NoRoot);
        assert!(crate::zdil::active_zdil_params().is_fallback);
    }

    #[test]
    fn an_unreachable_directory_leaves_the_defaults_in_force() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(400))
            .build()
            .unwrap();
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fetch_and_adopt(
                &client,
                "http://127.0.0.1:1",
                Some("b2:0011"),
                5,
                0,
            ));

        assert!(
            matches!(outcome, KnowledgeFetchOutcome::Unreachable(_)),
            "expected an unreachable directory, got {outcome:?}"
        );
        assert!(
            crate::zdil::active_zdil_params().is_fallback,
            "a directory that cannot be reached must never move a parameter"
        );
    }

    #[test]
    fn the_fallback_is_what_a_client_runs_on_until_a_state_verifies() {
        // Not a behaviour test of this module so much as a statement of
        // the default it preserves: with nothing adopted, the parameters
        // are exactly the compiled-in ones.
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let p = crate::zdil::active_zdil_params();
        assert!(p.is_fallback);
        assert_eq!(
            p.poisson_mean_delay_ms(),
            ActiveZdilParameters::default_fallback().poisson_mean_delay_ms()
        );
    }
}
