//! P5-6 / ADR 0023: the client's knowledge-state fetch, over real HTTP.
//!
//! `src/zdil/fetch.rs`'s own unit tests cover the decision logic with the
//! transport removed. These cover what that cannot: an actual socket, an
//! actual response body, and the bounded read that stands between a
//! directory and an unbounded allocation in the client.
//!
//! The server here is deliberately hand-rolled rather than a framework —
//! it has to be able to answer *badly* (oversized bodies, error statuses),
//! which a well-behaved server library makes awkward.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use zero_protocol::zdil::aggregation::KnowledgeMerkleTree;
use zero_protocol::zdil::fetch::{fetch_and_adopt, KnowledgeFetchOutcome};
use zero_protocol::zdil::sync::MAX_KNOWLEDGE_SNAPSHOT_BYTES;
use zero_protocol::zdil::types::{
    ConsensusPoissonParams, MerkleKnowledgeState, POISSON_LAMBDA_INV_MAX_MS,
    POISSON_LAMBDA_INV_MIN_MS, ZDIL_PROTOCOL_VERSION,
};

/// The adopted-parameter store is process-wide, so these tests serialise
/// against each other.
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reset() {
    zero_protocol::zdil::apply_consensus_knowledge_root(None);
    assert!(zero_protocol::zdil::active_zdil_params().is_fallback);
}

/// A well-formed knowledge state plus the Merkle root a DirAuth would
/// publish for it.
fn signed_state(epoch: u64, lambda_inv_ms: u64) -> (MerkleKnowledgeState, String) {
    let poisson = ConsensusPoissonParams {
        recommended_lambda_inv_ms: lambda_inv_ms,
        ..Default::default()
    };
    let rankings = vec![];
    let root = KnowledgeMerkleTree::compute_state_merkle_root(&rankings, &poisson)
        .expect("merkle root over a well-formed state");
    (
        MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch,
            timestamp_bucket: 1_700_000_000,
            poisson_parameters: poisson,
            transport_rankings: rankings,
            merkle_root: Some(root.clone()),
        },
        root,
    )
}

/// What the fake directory should answer with.
enum Answer {
    Body(Vec<u8>),
    Status(u16),
}

/// Serve exactly one request on loopback and return the base URL.
async fn serve_once(answer: Answer) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake directory");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        // Drain the request line and headers; the path is not checked
        // because this server exists to answer one call.
        let mut buf = [0u8; 4096];
        let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
        let head = match &answer {
            Answer::Body(b) => format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b.len()
            ),
            Answer::Status(code) => format!(
                "HTTP/1.1 {code} Nope\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        };
        let _ = sock.write_all(head.as_bytes()).await;
        if let Answer::Body(b) = &answer {
            let _ = sock.write_all(b).await;
        }
        let _ = sock.shutdown().await;
    });
    format!("http://127.0.0.1:{port}")
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build test client")
}

#[tokio::test]
async fn a_served_snapshot_that_matches_the_root_is_fetched_verified_and_adopted() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset();

    let (state, root) = signed_state(4242, POISSON_LAMBDA_INV_MIN_MS + 5);
    let base = serve_once(Answer::Body(serde_json::to_vec(&state).unwrap())).await;

    let outcome = fetch_and_adopt(&client(), &base, Some(&root), 4242, 0).await;

    assert_eq!(outcome, KnowledgeFetchOutcome::Adopted { epoch: 4242 });
    let p = zero_protocol::zdil::active_zdil_params();
    assert!(
        !p.is_fallback,
        "the whole point of this path is that a verified state takes effect"
    );
    assert_eq!(p.poisson_mean_delay_ms(), POISSON_LAMBDA_INV_MIN_MS + 5);

    reset();
}

#[tokio::test]
async fn a_body_over_the_limit_is_refused_by_the_bounded_read() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset();

    // A directory is not trusted to bound its own reply. This is the
    // hot-path rule "no unbounded allocation from network input" applied
    // to the one place the client reads an attacker-influenceable
    // document off the network.
    let oversized = vec![b'x'; MAX_KNOWLEDGE_SNAPSHOT_BYTES + 4096];
    let base = serve_once(Answer::Body(oversized)).await;

    let outcome = fetch_and_adopt(&client(), &base, Some("b2:0011"), 1, 0).await;

    assert!(
        matches!(outcome, KnowledgeFetchOutcome::Unreachable(_)),
        "an oversized body must be refused during the read, got {outcome:?}"
    );
    assert!(zero_protocol::zdil::active_zdil_params().is_fallback);
}

#[tokio::test]
async fn an_error_status_from_the_directory_changes_nothing() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset();

    let base = serve_once(Answer::Status(503)).await;
    let outcome = fetch_and_adopt(&client(), &base, Some("b2:0011"), 1, 0).await;

    assert!(
        matches!(outcome, KnowledgeFetchOutcome::Unreachable(_)),
        "expected an unreachable outcome, got {outcome:?}"
    );
    assert!(
        zero_protocol::zdil::active_zdil_params().is_fallback,
        "a directory that will not serve the state must not move a parameter"
    );
}

#[tokio::test]
async fn a_served_snapshot_for_the_wrong_root_is_refused_after_the_fetch() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset();

    // Reaching the client is not the same as being believed: this body
    // arrives intact and parses, and is still refused because it is not
    // what the consensus committed to.
    let (state, _its_own_root) = signed_state(9, POISSON_LAMBDA_INV_MAX_MS - 2);
    let base = serve_once(Answer::Body(serde_json::to_vec(&state).unwrap())).await;

    let outcome = fetch_and_adopt(
        &client(),
        &base,
        Some("b2:0000000000000000000000000000000000000000000000000000000000000000"),
        9,
        0,
    )
    .await;

    assert!(
        matches!(outcome, KnowledgeFetchOutcome::Rejected(_)),
        "expected a refusal, got {outcome:?}"
    );
    assert!(zero_protocol::zdil::active_zdil_params().is_fallback);
}

#[test]
fn the_knowledge_fetch_is_off_by_default() {
    // The switch matters as much as the code behind it: with it off, a
    // client behaves exactly as it did before ZDIL existed, and no extra
    // request is made per consensus refresh.
    let cfg = zero_protocol::config::ZeroConfig::default();
    assert!(
        !cfg.zdil_knowledge_sync,
        "ZDIL knowledge sync must not be on by default"
    );
}
