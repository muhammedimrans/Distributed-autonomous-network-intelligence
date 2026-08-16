#!/usr/bin/env python3
"""
Independent consensus-aggregation reference for ADR 0005.

This script does NOT import or call Rust. It hand-builds vote sets for the
five decision-point cases and computes expected consensus bodies using the
ADR rules, then writes spec/vectors/consensus_aggregate.json.

Hand-check notes are embedded per case in the vector file.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "spec" / "vectors" / "consensus_aggregate.json"

PERIOD = 918342
K = 3  # 3-of-5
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
    "min_stake_mix": 100,
    "min_stake_guard": 300,
    "min_stake_exit": 500,
}
LADDER = (50, 200, 800, 3200)
PREV_HASH = "b2:" + ("11" * 32)
SHARED_RANDOM = "00" * 32


def period_validity(period: int) -> tuple[str, str]:
    start = period * 3600
    vf = datetime.fromtimestamp(start, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vu = datetime.fromtimestamp(start + 3 * 3600, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    return vf, vu


def lower_median(nums: list[int]) -> int:
    s = sorted(nums)
    n = len(s)
    if n == 0:
        raise ValueError("empty")
    if n % 2 == 1:
        return s[n // 2]
    return s[n // 2 - 1]  # lower median — anti-inflation


def snap_ladder(v: int) -> int:
    best = LADDER[0]
    best_d = abs(v - best)
    for step in LADDER[1:]:
        d = abs(v - step)
        if d < best_d or (d == best_d and step < best):
            best, best_d = step, d
    return best


def clamp(name: str, v: int) -> int:
    ranges = {
        "path_len_l2": (2, 4),
        "path_len_l3": (3, 4),
        "loop_rate_l3": (0, 60),
        "mix_delay_max_ms": (0, 500),
        "guard_lifetime_days": (30, 120),
        "circuit_max_lifetime_s": (600, 7200),
        "rekey_interval_s": (60, 1800),
        "replay_window": (1024, 65536),
    }
    if name == "link_pad_rate":
        return snap_ladder(v)
    if name in ranges:
        lo, hi = ranges[name]
        return max(lo, min(hi, v))
    return max(0, v)


def relay(
    fp: str,
    measured: int,
    id_key: str = "aa" * 8,
    roles: list[str] | None = None,
) -> dict:
    return {
        "fingerprint": fp,
        "roles": roles or ["mix"],
        "identity": [
            {"alg": "ml-dsa-65", "key": id_key},
            {"alg": "ed25519", "key": "cc" * 32},
        ],
        "onion_keys": {
            "x25519": "11" * 32,
            "ml_kem_768": "22" * 32,  # shortened in vectors; Rust accepts as opaque hex
        },
        "endpoints": [
            {
                "transport": "raw-udp",
                "ip": "203.0.113.10",
                "port": 9001,
                "family": "v4",
            }
        ],
        "capabilities": ["CAP_MIX", "CAP_PQ_V3"],
        "exit_policy": {"allow": ["443"], "deny": ["25"]},
        "bandwidth": {"advertised_mbps": measured, "measured_mbps": measured},
        "family": [],
        "contact": "op@example.org",
        "stake": {
            "amount": "1000",
            "locked_until": "2027-01-01T00:00:00Z",
            "proof": "00" * 32,
        },
        "version": "3.0.0",
        "published": "2026-08-02T09:14:00Z",
    }


def vote(
    voter: str,
    relays: list[dict],
    params: dict | None = None,
    min_client_version: str = "3.0.0",
    families: list | None = None,
    revocations: list | None = None,
    weights: dict | None = None,
) -> dict:
    return {
        "doc_type": "zero-consensus-vote",
        "schema": 3,
        "period": PERIOD,
        "voter": voter,
        "protocol_versions": ["3.0"],
        "min_client_version": min_client_version,
        "params": params or dict(DEFAULTS),
        "relays": copy.deepcopy(relays),
        "families": families or [],
        "bandwidth_weights": weights or {"Wgg": 1, "Wmg": 1, "Wed": 1},
        "revocations": revocations or [],
        "shared_random_commit": None,
        "signatures": [],  # aggregation vectors: content-only; dual-sign tested in Rust
    }


LOCKED_RELAY_FIELDS = (
    "identity",
    "onion_keys",
    "endpoints",
    "exit_policy",
    "contact",
    "stake",
    "version",
    "published",
)


def locked_fingerprint(r: dict) -> str:
    """JCS-ish deterministic dump of identity-locked fields (sorted keys)."""
    obj = {k: r[k] for k in LOCKED_RELAY_FIELDS}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def aggregate(
    votes_in: list[dict],
    previous_min_client_version: str | None,
    hand_check: str,
) -> dict:
    # period filter
    votes = [v for v in votes_in if v["period"] == PERIOD]

    # duplicate period+voter → drop authority entirely
    from collections import Counter

    counts = Counter(v["voter"] for v in votes)
    dup_voters = {voter for voter, c in counts.items() if c > 1}
    votes = [v for v in votes if v["voter"] not in dup_voters]

    # sort by voter ascending
    votes = sorted(votes, key=lambda v: v["voter"].encode("utf-8"))

    # relays
    fps = sorted({r["fingerprint"] for v in votes for r in v["relays"]})
    out_relays = []
    for fp in fps:
        entries = []
        for v in votes:
            for r in v["relays"]:
                if r["fingerprint"] == fp:
                    entries.append(r)
        if len(entries) < K:
            continue
        # identity-locked field agreement (ADR 0005 §4.1)
        locks = {locked_fingerprint(r) for r in entries}
        if len(locks) != 1:
            continue  # omit on disagreement — not majority-pick
        base = copy.deepcopy(entries[0])
        # roles / caps intersection
        roles = set(entries[0]["roles"])
        caps = set(entries[0]["capabilities"])
        for r in entries[1:]:
            roles &= set(r["roles"])
            caps &= set(r["capabilities"])
        base["roles"] = sorted(roles)
        base["capabilities"] = sorted(caps)
        # bandwidth lower-median
        adv = lower_median([r["bandwidth"]["advertised_mbps"] for r in entries])
        meas = lower_median([r["bandwidth"]["measured_mbps"] for r in entries])
        base["bandwidth"] = {
            "advertised_mbps": max(0, adv),
            "measured_mbps": max(0, meas),
        }
        # family union
        fam = sorted({f for r in entries for f in r["family"]})
        base["family"] = fam
        # other identity-locked fields already identical
        out_relays.append(base)
    out_relays.sort(key=lambda r: r["fingerprint"])

    # params
    out_params = {}
    for key, default in DEFAULTS.items():
        vals = [v["params"][key] for v in votes if key in v["params"]]
        if len(vals) < K:
            out_params[key] = default
        else:
            out_params[key] = clamp(key, lower_median(vals))

    # weights — median per key among votes that propose it
    weight_keys = sorted({k for v in votes for k in v["bandwidth_weights"]})
    out_weights = {}
    for key in weight_keys:
        vals = [
            v["bandwidth_weights"][key]
            for v in votes
            if key in v["bandwidth_weights"]
        ]
        if len(vals) < K:
            continue
        out_weights[key] = lower_median(vals)

    # families union
    fam_groups = []
    seen = set()
    for v in votes:
        for g in v["families"]:
            ng = tuple(sorted(g))
            if ng not in seen:
                seen.add(ng)
                fam_groups.append(list(ng))
    fam_groups.sort(key=lambda g: (g[0] if g else "", len(g), json.dumps(g)))

    # revocations union
    rev = sorted({r for v in votes for r in v["revocations"]})

    # protocol_versions intersection
    if not votes:
        raise SystemExit("no votes after filter")
    pvers = set(votes[0]["protocol_versions"])
    for v in votes[1:]:
        pvers &= set(v["protocol_versions"])
    pvers_list = sorted(pvers)

    # min_client_version quorum
    from collections import Counter

    mcv_counts = Counter(v["min_client_version"] for v in votes)
    mcv = None
    for s, c in mcv_counts.items():
        if c >= K:
            mcv = s
            break
    if mcv is None:
        if previous_min_client_version is None:
            mcv = "3.0.0"
        else:
            mcv = previous_min_client_version

    vf, vu = period_validity(PERIOD)
    return {
        "hand_check": hand_check,
        "doc_type": "zero-consensus",
        "schema": 3,
        "protocol_versions": pvers_list,
        "min_client_version": mcv,
        "period": PERIOD,
        "valid_from": vf,
        "valid_until": vu,
        "prev_hash": PREV_HASH,
        "params": out_params,
        "relays": out_relays,
        "families": fam_groups,
        "bandwidth_weights": out_weights,
        "shared_random": SHARED_RANDOM,
        "revocations": rev,
        "signatures": [],
        "admissible_voters": [v["voter"] for v in votes],
    }


def main() -> None:
    FP_A = "b2:" + ("aa" * 32)
    FP_B = "b2:" + ("bb" * 32)

    cases = []

    # --- 1. Simple unanimous 5-of-5, k=3 ---
    r_a = relay(FP_A, 100)
    votes1 = [vote(f"da-0{i}", [r_a]) for i in range(1, 6)]
    exp1 = aggregate(
        votes1,
        previous_min_client_version="3.0.0",
        hand_check=(
            "5 unanimous votes; k=3; relay A included; measured=100; "
            "params=defaults; valid_from/until from period only; "
            f"valid_from={period_validity(PERIOD)[0]}"
        ),
    )
    cases.append(
        {
            "id": "unanimous_5",
            "k": K,
            "previous_min_client_version": "3.0.0",
            "prev_hash": PREV_HASH,
            "votes": votes1,
            "expected": exp1,
        }
    )

    # --- 2. Duplicate voter da-05 dropped entirely ---
    # da-01..04 vote A only; da-05 votes twice (A+B). After drop: only A, voters da-01..04
    r_b = relay(FP_B, 50)
    votes2 = [vote(f"da-0{i}", [r_a]) for i in range(1, 5)]
    votes2.append(vote("da-05", [r_a, r_b], revocations=["rev:only-da05"]))
    votes2.append(
        vote("da-05", [r_a, r_b], params={**DEFAULTS, "path_len_l2": 4})
    )  # duplicate
    exp2 = aggregate(
        votes2,
        previous_min_client_version="3.0.0",
        hand_check=(
            "da-05 appears twice → drop da-05 entirely; FP_B gone; "
            "rev:only-da05 gone; admissible=da-01..04; FP_A still ≥k"
        ),
    )
    assert FP_B not in {r["fingerprint"] for r in exp2["relays"]}
    assert "da-05" not in exp2["admissible_voters"]
    assert "rev:only-da05" not in exp2["revocations"]
    cases.append(
        {
            "id": "duplicate_voter_dropped",
            "k": K,
            "previous_min_client_version": "3.0.0",
            "prev_hash": PREV_HASH,
            "votes": votes2,
            "expected": exp2,
        }
    )

    # --- 3. Even split bandwidth → lower median 100 not 200 ---
    # 4 votes: measured 100,100,200,200 → lower median 100
    votes3 = [
        vote("da-01", [relay(FP_A, 100)]),
        vote("da-02", [relay(FP_A, 100)]),
        vote("da-03", [relay(FP_A, 200)]),
        vote("da-04", [relay(FP_A, 200)]),
    ]
    exp3 = aggregate(
        votes3,
        previous_min_client_version="3.0.0",
        hand_check=(
            "even sample [100,100,200,200]; lower-median index n/2-1 → 100 "
            "(upper would be 200). Anti-inflation."
        ),
    )
    assert exp3["relays"][0]["bandwidth"]["measured_mbps"] == 100
    cases.append(
        {
            "id": "lower_median_even_split",
            "k": K,
            "previous_min_client_version": "3.0.0",
            "prev_hash": PREV_HASH,
            "votes": votes3,
            "expected": exp3,
        }
    )

    # --- 4. Identity disagreement → omit relay ---
    votes4 = [
        vote("da-01", [relay(FP_A, 100, id_key="aa" * 8)]),
        vote("da-02", [relay(FP_A, 100, id_key="aa" * 8)]),
        vote("da-03", [relay(FP_A, 100, id_key="aa" * 8)]),
        vote("da-04", [relay(FP_A, 100, id_key="bb" * 8)]),
        vote("da-05", [relay(FP_A, 100, id_key="bb" * 8)]),
    ]
    exp4 = aggregate(
        votes4,
        previous_min_client_version="3.0.0",
        hand_check=(
            "FP_A in 5 votes but identity keys disagree (aa vs bb) → omit relay; "
            "not majority-pick"
        ),
    )
    assert exp4["relays"] == []
    cases.append(
        {
            "id": "identity_disagreement_omit",
            "k": K,
            "previous_min_client_version": "3.0.0",
            "prev_hash": PREV_HASH,
            "votes": votes4,
            "expected": exp4,
        }
    )

    # --- 5. min_client_version no k-quorum → retain previous non-genesis ---
    PREV_MCV = "2.9.9"
    votes5 = [
        vote("da-01", [r_a], min_client_version="3.0.1"),
        vote("da-02", [r_a], min_client_version="3.0.2"),
        vote("da-03", [r_a], min_client_version="3.1.0"),
        vote("da-04", [r_a], min_client_version="3.2.0"),
        vote("da-05", [r_a], min_client_version="3.3.0"),
    ]
    exp5 = aggregate(
        votes5,
        previous_min_client_version=PREV_MCV,
        hand_check=(
            f"all five min_client_version strings distinct; no ≥k identical; "
            f"retain previous={PREV_MCV} (not genesis 3.0.0, not lex-greatest)"
        ),
    )
    assert exp5["min_client_version"] == PREV_MCV
    cases.append(
        {
            "id": "min_client_version_retain_previous",
            "k": K,
            "previous_min_client_version": PREV_MCV,
            "prev_hash": PREV_HASH,
            "votes": votes5,
            "expected": exp5,
        }
    )

    doc = {
        "comment": (
            "ADR 0005 aggregation vectors. expected.* computed by "
            "tools/gen-consensus-aggregate-vectors.py (independent Python), "
            "not by dirauth/consensus.rs. Signatures empty — these exercise "
            "Aggregate body rules; dual-sign covered in Rust unit tests."
        ),
        "period": PERIOD,
        "k": K,
        "cases": cases,
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {OUT} ({len(cases)} cases)")
    for c in cases:
        e = c["expected"]
        print(
            f"  {c['id']}: voters={e['admissible_voters']} "
            f"relays={len(e['relays'])} mcv={e['min_client_version']}"
        )


if __name__ == "__main__":
    main()
