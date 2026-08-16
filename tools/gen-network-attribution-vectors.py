#!/usr/bin/env python3
"""
Independent network_attribution aggregation reference for ADR 0010 §4/§5.

Does NOT import or call Rust. Hand-builds vote sets for five decision-point
cases and computes the expected network_attribution array using ADR 0010's
rule (per-fingerprint k-way byte-identical agreement, NOT the plain set
union families/revocations use — see ADR 0010 §4's explicit rejection of
plain union), then writes spec/vectors/network_attribution_aggregate.json.

Reuses relay()/vote() shape from tools/gen-consensus-aggregate-vectors.py
so votes deserialize as real ConsensusVote objects, but keeps relay/params
content boilerplate — the payload under test is network_attribution only.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "spec" / "vectors" / "network_attribution_aggregate.json"

PERIOD = 918342
K = 3  # 3-of-5, matches consensus_aggregate.json's convention
DEFAULTS = {
    "path_len_l2": 3,
    "path_len_l3": 4,
    "link_pad_rate": 200,
    "loop_rate_l3": 4,
    "mix_delay_max_ms": 0,
    "guard_lifetime_days": 60,
    "circuit_max_lifetime_s": 3600,
    "rekey_interval_s": 600,
    "replay_window": 8192,
}
PREV_HASH = "b2:" + ("11" * 32)


def period_validity(period: int) -> tuple[str, str]:
    start = period * 3600
    vf = datetime.fromtimestamp(start, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vu = datetime.fromtimestamp(start + 3 * 3600, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    return vf, vu


def relay(fp: str, id_key: str = "aa" * 8) -> dict:
    return {
        "fingerprint": fp,
        "roles": ["mix"],
        "identity": [
            {"alg": "ml-dsa-65", "key": id_key},
            {"alg": "ed25519", "key": "cc" * 32},
        ],
        "onion_keys": {"x25519": "11" * 32, "ml_kem_768": "22" * 32},
        "endpoints": [
            {"transport": "raw-udp", "ip": "203.0.113.10", "port": 9001, "family": "v4"}
        ],
        "capabilities": ["CAP_MIX", "CAP_PQ_V3"],
        "exit_policy": {"allow": ["443"], "deny": ["25"]},
        "bandwidth": {"advertised_mbps": 100, "measured_mbps": 100},
        "family": [],
        "contact": "op@example.org",
        "stake": {"amount": "1000", "locked_until": "2027-01-01T00:00:00Z", "proof": "00" * 32},
        "version": "3.0.0",
        "published": "2026-08-02T09:14:00Z",
    }


def net_info(fp: str, as_number: int, provider: str, country: str) -> dict:
    return {"fingerprint": fp, "as_number": as_number, "provider": provider, "country": country}


def vote(voter: str, relays: list[dict], network_attribution: list[dict] | None = None) -> dict:
    return {
        "doc_type": "zero-consensus-vote",
        "schema": 3,
        "period": PERIOD,
        "voter": voter,
        "protocol_versions": ["3.0"],
        "min_client_version": "3.0.0",
        "params": dict(DEFAULTS),
        "relays": copy.deepcopy(relays),
        "families": [],
        "bandwidth_weights": {"Wgg": 1, "Wmg": 1, "Wed": 1},
        "revocations": [],
        "shared_random_commit": None,
        "network_attribution": network_attribution or [],
        "signatures": [],  # aggregation vectors: content-only, same convention
                            # as consensus_aggregate.json — dual-sign is
                            # covered separately in Rust unit tests.
    }


def na_key(entry: dict) -> str:
    """Deterministic dump of the (as_number, provider, country) tuple —
    same 'JCS-ish sorted-key dump' convention as
    gen-consensus-aggregate-vectors.py's locked_fingerprint()."""
    obj = {k: entry[k] for k in ("as_number", "provider", "country")}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def aggregate_network_attribution(votes: list[dict]) -> list[dict]:
    """ADR 0010 §4 (corrected 2026-08-12): per-fingerprint k-SUBSET
    agreement — any tuple that at least k entries agree on wins,
    regardless of how many other entries disagree. Deliberately NOT
    ADR 0005 §4.1's identity-field rule (unanimous among ALL including
    votes, `locks.len() != 1 => omit`) — confirmed and documented as an
    intentional divergence, not a mistake: AS/provider/country data has
    real expected cross-DirAuth vintage skew that identity-field
    disagreement does not. Also NOT §4.3's plain set union (families/
    revocations) — see §4's explicit rejection of that weaker rule."""
    fps = sorted({e["fingerprint"] for v in votes for e in v["network_attribution"]})
    out = []
    for fp in fps:
        entries = [e for v in votes for e in v["network_attribution"] if e["fingerprint"] == fp]
        if len(entries) < K:
            continue
        counts: dict[str, int] = {}
        first_by_key: dict[str, dict] = {}
        for e in entries:
            key = na_key(e)
            counts[key] = counts.get(key, 0) + 1
            first_by_key.setdefault(key, e)
        winner = next((key for key, c in counts.items() if c >= K), None)
        if winner is None:
            continue
        out.append(copy.deepcopy(first_by_key[winner]))
    out.sort(key=lambda e: e["fingerprint"])
    return out


def relay_fingerprints_admitted(votes: list[dict]) -> list[str]:
    """Relay admission itself (≥k votes list the fingerprint at all) —
    used only to assert network_attribution omission never touches relay
    admission (ADR 0010 §5's axis-only-omission property). Simplified
    from the real aggregate() relay rule (no identity-lock check) since
    every relay() here uses identical locked fields by construction."""
    fps = sorted({r["fingerprint"] for v in votes for r in v["relays"]})
    out = []
    for fp in fps:
        count = sum(1 for v in votes for r in v["relays"] if r["fingerprint"] == fp)
        if count >= K:
            out.append(fp)
    return out


def main() -> None:
    FP_A = "b2:" + ("aa" * 32)
    FP_B = "b2:" + ("bb" * 32)
    r_a = relay(FP_A)
    r_b = relay(FP_B, id_key="bb" * 8)

    cases = []

    # --- 1. unanimous_5: all 5 voters agree on FP_A's tuple ---
    tuple_a = dict(as_number=64512, provider="example-hosting", country="DE")
    votes1 = [vote(f"da-0{i}", [r_a], [net_info(FP_A, **tuple_a)]) for i in range(1, 6)]
    exp1 = aggregate_network_attribution(votes1)
    assert exp1 == [net_info(FP_A, **tuple_a)]
    cases.append({
        "id": "unanimous_5",
        "hand_check": "5/5 voters propose the identical tuple for FP_A; k=3; included as-is.",
        "k": K,
        "votes": votes1,
        "expected_network_attribution": exp1,
        "expected_relays_admitted": relay_fingerprints_admitted(votes1),
    })

    # --- 2. sub_k_omitted: only 2 of 5 voters propose ANY entry for FP_A ---
    votes2 = [
        vote("da-01", [r_a], [net_info(FP_A, **tuple_a)]),
        vote("da-02", [r_a], [net_info(FP_A, **tuple_a)]),
        vote("da-03", [r_a], []),  # hasn't looked it up yet — §6 cadence
        vote("da-04", [r_a], []),
        vote("da-05", [r_a], []),
    ]
    exp2 = aggregate_network_attribution(votes2)
    assert exp2 == [], "only 2 < k=3 voters proposed anything for FP_A — must be omitted"
    admitted2 = relay_fingerprints_admitted(votes2)
    assert FP_A in admitted2, "relay admission (5/5 list FP_A) is unaffected by na omission"
    cases.append({
        "id": "sub_k_omitted",
        "hand_check": (
            "Only 2 of 5 voters propose any network_attribution entry for FP_A "
            "(others simply haven't looked it up yet, §6) — below k=3, omitted "
            "from network_attribution. FP_A is still admitted to relays (5/5 "
            "list it) — proves omission is scoped to the attribution axis, "
            "not relay admission."
        ),
        "k": K,
        "votes": votes2,
        "expected_network_attribution": exp2,
        "expected_relays_admitted": admitted2,
    })

    # --- 3. disagreement_below_quorum: ≥k propose, but no tuple reaches k agreement ---
    tuple_x = dict(as_number=64512, provider="host-x", country="DE")
    tuple_y = dict(as_number=64513, provider="host-y", country="FR")
    votes3 = [
        vote("da-01", [r_a], [net_info(FP_A, **tuple_x)]),
        vote("da-02", [r_a], [net_info(FP_A, **tuple_x)]),
        vote("da-03", [r_a], [net_info(FP_A, **tuple_y)]),
        vote("da-04", [r_a], [net_info(FP_A, **tuple_y)]),
        vote("da-05", [r_a], [net_info(FP_A, **{**tuple_x, "country": "NL"})]),
    ]
    exp3 = aggregate_network_attribution(votes3)
    assert exp3 == [], "2-2-1 split at k=3 — no tuple reaches k agreement, must be omitted"
    admitted3 = relay_fingerprints_admitted(votes3)
    assert FP_A in admitted3, (
        "the single most important assertion in this vector set (ADR 0010 §5): "
        "disagreement omits the attribution axis ONLY — FP_A stays a fully "
        "eligible, admitted relay, checkable on fingerprint/family/subnet, "
        "just not on AS/provider/country this period"
    )
    cases.append({
        "id": "disagreement_below_quorum",
        "hand_check": (
            "5 voters propose entries for FP_A but split 2/2/1 across three "
            "distinct tuples at k=3 — no tuple reaches k-way agreement, so "
            "FP_A's network_attribution entry is omitted. Critically, FP_A "
            "remains in expected_relays_admitted (5/5 still list the relay "
            "itself) — proves ADR 0010 §5's axis-only-omission property: a "
            "relay is never dropped from consensus over network_attribution "
            "disagreement, only disqualified from the AS/provider/country "
            "diversity axis for that period."
        ),
        "k": K,
        "votes": votes3,
        "expected_network_attribution": exp3,
        "expected_relays_admitted": admitted3,
    })

    # --- 4. partial_agreement_reaches_k: 5 propose, exactly 3 agree (not all 5) ---
    votes4 = [
        vote("da-01", [r_a], [net_info(FP_A, **tuple_a)]),
        vote("da-02", [r_a], [net_info(FP_A, **tuple_a)]),
        vote("da-03", [r_a], [net_info(FP_A, **tuple_a)]),
        vote("da-04", [r_a], [net_info(FP_A, **tuple_x)]),
        vote("da-05", [r_a], [net_info(FP_A, **tuple_y)]),
    ]
    exp4 = aggregate_network_attribution(votes4)
    assert exp4 == [net_info(FP_A, **tuple_a)], (
        "exactly k=3 (not all 5) agree on tuple_a — still included; the rule "
        "is >= k agreement among INCLUDING voters, not unanimity"
    )
    cases.append({
        "id": "partial_agreement_reaches_k",
        "hand_check": (
            "5 voters propose entries for FP_A; exactly 3 (da-01..03) agree on "
            "tuple_a, da-04/da-05 each propose a distinct disagreeing tuple. "
            "3 >= k=3 is sufficient — included with tuple_a. Proves the rule "
            "is 'at least k agree', not 'every including voter must agree'."
        ),
        "k": K,
        "votes": votes4,
        "expected_network_attribution": exp4,
        "expected_relays_admitted": relay_fingerprints_admitted(votes4),
    })

    # --- 5. mixed_relays_independent: FP_A reaches quorum, FP_B does not, same vote set ---
    votes5 = [
        vote("da-01", [r_a, r_b], [net_info(FP_A, **tuple_a), net_info(FP_B, **tuple_x)]),
        vote("da-02", [r_a, r_b], [net_info(FP_A, **tuple_a), net_info(FP_B, **tuple_y)]),
        vote("da-03", [r_a, r_b], [net_info(FP_A, **tuple_a)]),  # no FP_B entry at all
        vote("da-04", [r_a, r_b], [net_info(FP_A, **tuple_a)]),
        vote("da-05", [r_a, r_b], [net_info(FP_A, **tuple_a)]),
    ]
    exp5 = aggregate_network_attribution(votes5)
    assert exp5 == [net_info(FP_A, **tuple_a)], "FP_A: 5/5 agree, included; FP_B: never reaches k agreement, omitted"
    admitted5 = relay_fingerprints_admitted(votes5)
    assert FP_A in admitted5 and FP_B in admitted5, "both relays admitted regardless of attribution outcome"
    cases.append({
        "id": "mixed_relays_independent",
        "hand_check": (
            "Two fingerprints in the same vote set and the same aggregate() "
            "call: FP_A has unanimous agreement (included), FP_B has only 1 "
            "vote proposing any entry plus 2 disagreeing ones from da-01/da-02 "
            "(never reaches k, omitted). Both relays are fully admitted either "
            "way. Proves per-fingerprint independence within one aggregation."
        ),
        "k": K,
        "votes": votes5,
        "expected_network_attribution": exp5,
        "expected_relays_admitted": admitted5,
    })

    doc = {
        "comment": (
            "ADR 0010 SS4/SS5 network_attribution aggregation vectors. "
            "expected_* computed by tools/gen-network-attribution-vectors.py "
            "(independent Python), not by dirauth/consensus.rs. Signatures "
            "empty, same convention as consensus_aggregate.json -- these "
            "exercise the network_attribution aggregation rule specifically, "
            "not full Aggregate() body construction or dual-sign."
        ),
        "period": PERIOD,
        "k": K,
        "cases": cases,
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {OUT} ({len(cases)} cases)")
    for c in cases:
        print(f"  {c['id']}: network_attribution={c['expected_network_attribution']}")


if __name__ == "__main__":
    main()
