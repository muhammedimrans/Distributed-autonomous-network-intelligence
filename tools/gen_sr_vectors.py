#!/usr/bin/env python3
"""Generate spec/vectors/shared_random.json — ADR 0007.

Independent of Rust Aggregate. Uses hashlib.blake2b (digest_size=32).

Reveal construction (matches ADR 0007 §1, Tor-shaped):
  RN     = BLAKE2b-256(b\"RN|\" || voter_index_u8 || b\"|\" || tag)
           # deterministic test RN — NOT a literal constant; derived then
           # treated as if it were CSPRNG output
  R_hash = BLAKE2b-256(RN)
  TIMESTAMP = period_start(target) = target * 3600  (u64 BE)
  REVEAL = TIMESTAMP_BE || R_hash                   # 40 bytes
  COMMIT = TIMESTAMP_BE || BLAKE2b-256(REVEAL)      # stored as commit_hex = digest only

Combine (ADR 0007 SRCALC):
  Sort (voter_id, REVEAL) by REVEAL ascending
  HASHED_REVEALS = BLAKE2b-256( ID_0 || R_0 || ID_1 || R_1 || … )
  SRV = BLAKE2b-256(
          b\"zero-shared-random\"   # NOT Tor's \"shared-random\"
          || INT8_BE(|S|)
          || INT4_BE(1)            # version
          || HASHED_REVEALS
          || PREVIOUS_SRV          # 32 bytes; zeros if none
        )
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "spec" / "vectors" / "shared_random.json"


def blake2b256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


DOMAIN = b"zero-shared-random"
PLACEHOLDER = "00" * 32


def period_start(p: int) -> int:
    return p * 3600


def rn_for(voter_i: int, tag: bytes) -> bytes:
    return blake2b256(b"RN|" + bytes([voter_i]) + b"|" + tag)


def reveal_bytes(ts: int, r_hash: bytes) -> bytes:
    return struct.pack(">Q", ts) + r_hash


def commit_digest(reveal: bytes) -> bytes:
    return blake2b256(reveal)


def compute_srv(pairs: list[tuple[str, bytes]], previous_srv: bytes, version: int = 1) -> bytes:
    pairs = sorted(pairs, key=lambda x: x[1])
    buf = b"".join(vid.encode("utf-8") + rev for vid, rev in pairs)
    hashed_reveals = blake2b256(buf)
    n = len(pairs)
    msg = (
        DOMAIN
        + struct.pack(">Q", n)
        + struct.pack(">I", version)
        + hashed_reveals
        + previous_srv
    )
    return blake2b256(msg)


def materials(tag: bytes, target_period: int) -> dict:
    ts = period_start(target_period)
    out = {}
    for i in range(1, 6):
        v = f"da-0{i}"
        rn = rn_for(i, tag)
        r_hash = blake2b256(rn)
        rev = reveal_bytes(ts, r_hash)
        com = commit_digest(rev)
        entry = {
            "rn_hex": rn.hex(),
            "r_hash_hex": r_hash.hex(),
            "reveal_hex": rev.hex(),
            "commit_hex": com.hex(),
            "timestamp": ts,
        }
        out[v] = entry
    return out


def main() -> None:
    P, P1, P2 = 1000, 1001, 1002
    ts_p1, ts_p2 = period_start(P1), period_start(P2)
    voters = [f"da-0{i}" for i in range(1, 6)]
    prev0 = bytes(32)

    m1 = materials(b"target-P1", P1)
    m2 = materials(b"target-P2", P2)

    pairs_simple = [(v, bytes.fromhex(m1[v]["reveal_hex"])) for v in ["da-01", "da-02", "da-03"]]
    srv_simple = compute_srv(pairs_simple, prev0)
    sorted_ids = [v for v, _ in sorted(pairs_simple, key=lambda x: x[1])]

    pairs_rev = [(v, bytes.fromhex(m1[v]["reveal_hex"])) for v in ["da-02", "da-03", "da-04"]]
    srv_rev = compute_srv(pairs_rev, prev0)

    pairs_ok = [(v, bytes.fromhex(m2[v]["reveal_hex"])) for v in ["da-02", "da-03", "da-04"]]
    srv_ok = compute_srv(pairs_ok, prev0)
    wrong_leaked = compute_srv(
        [("da-01", bytes.fromhex(m1["da-01"]["reveal_hex"]))] + pairs_ok,
        prev0,
    )

    # Drop rn from P2 materials in output to match existing vector shape (optional keep)
    m2_out = {
        v: {k: val for k, val in e.items() if k != "rn_hex"} for v, e in m2.items()
    }

    vectors = {
        "comment": "ADR 0007 shared_random vectors. BLAKE2b-256. Hand-computed independently of Aggregate. k=3, n=5.",
        "domain": "zero-shared-random",
        "k": 3,
        "placeholder": PLACEHOLDER,
        "periods": {
            "P": P,
            "P1": P1,
            "P2": P2,
            "period_start_P1": ts_p1,
            "period_start_P2": ts_p2,
        },
        "materials_target_P1": m1,
        "materials_target_P2": m2_out,
        "cases": [
            {
                "id": "genesis_p0_placeholder",
                "aggregate_period": P,
                "prior_commits": {},
                "reveals_in_votes": {},
                "trusted": voters,
                "previous_shared_random_hex": None,
                "expect_shared_random_hex": PLACEHOLDER,
                "hand_check": "P0: no P-1 commits → S empty → |S|<k → placeholder",
            },
            {
                "id": "simple_k_reveals_combine",
                "aggregate_period": P1,
                "prior_commits": {
                    v: {"timestamp": ts_p1, "commit_hex": m1[v]["commit_hex"]} for v in voters
                },
                "reveals_in_votes": {
                    v: {
                        "timestamp": ts_p1,
                        "reveal_hash_hex": m1[v]["r_hash_hex"],
                    }
                    for v in ["da-01", "da-02", "da-03"]
                },
                "trusted": voters,
                "previous_shared_random_hex": PLACEHOLDER,
                "expect_shared_random_hex": srv_simple.hex(),
                "sorted_voter_order_by_reveal": sorted_ids,
                "hand_check": f"S={{da-01,02,03}}; PREVIOUS=0; sorted_by_reveal={sorted_ids}; SRV={srv_simple.hex()}",
            },
            {
                "id": "revoked_authority_excluded",
                "aggregate_period": P1,
                "prior_commits": {
                    v: {"timestamp": ts_p1, "commit_hex": m1[v]["commit_hex"]} for v in voters
                },
                "reveals_in_votes": {
                    v: {
                        "timestamp": ts_p1,
                        "reveal_hash_hex": m1[v]["r_hash_hex"],
                    }
                    for v in ["da-01", "da-02", "da-03", "da-04"]
                },
                "trusted": ["da-02", "da-03", "da-04", "da-05"],
                "previous_shared_random_hex": PLACEHOLDER,
                "expect_shared_random_hex": srv_rev.hex(),
                "hand_check": f"da-01 reveal presented but revoked → S={{02,03,04}}; SRV={srv_rev.hex()}",
            },
            {
                "id": "multi_period_late_reveal_leakage",
                "steps": [
                    {
                        "aggregate_period": P1,
                        "prior_commits": {
                            v: {"timestamp": ts_p1, "commit_hex": m1[v]["commit_hex"]}
                            for v in voters
                        },
                        "reveals_in_votes": {},
                        "trusted": voters,
                        "previous_shared_random_hex": PLACEHOLDER,
                        "expect_shared_random_hex": PLACEHOLDER,
                        "hand_check": "no reveals in P1 → S empty → placeholder",
                    },
                    {
                        "aggregate_period": P2,
                        "prior_commits": {
                            v: {"timestamp": ts_p2, "commit_hex": m2[v]["commit_hex"]}
                            for v in voters
                        },
                        "reveals_in_votes": {
                            "da-01": {
                                "timestamp": ts_p1,
                                "reveal_hash_hex": m1["da-01"]["r_hash_hex"],
                            },
                            "da-02": {
                                "timestamp": ts_p2,
                                "reveal_hash_hex": m2["da-02"]["r_hash_hex"],
                            },
                            "da-03": {
                                "timestamp": ts_p2,
                                "reveal_hash_hex": m2["da-03"]["r_hash_hex"],
                            },
                            "da-04": {
                                "timestamp": ts_p2,
                                "reveal_hash_hex": m2["da-04"]["r_hash_hex"],
                            },
                        },
                        "trusted": voters,
                        "previous_shared_random_hex": PLACEHOLDER,
                        "expect_shared_random_hex": srv_ok.hex(),
                        "wrong_if_stale_da01_included_hex": wrong_leaked.hex(),
                        "hand_check": f"stale da-01 P1 reveal excluded; S={{02,03,04}}; SRV={srv_ok.hex()}",
                    },
                ],
                "hand_check": "Late P1 reveal in P2 vote excluded from P2 mix",
            },
            {
                "id": "insufficient_reveals_below_k",
                "aggregate_period": P1,
                "prior_commits": {
                    v: {"timestamp": ts_p1, "commit_hex": m1[v]["commit_hex"]} for v in voters
                },
                "reveals_in_votes": {
                    v: {
                        "timestamp": ts_p1,
                        "reveal_hash_hex": m1[v]["r_hash_hex"],
                    }
                    for v in ["da-01", "da-02"]
                },
                "trusted": voters,
                "previous_shared_random_hex": PLACEHOLDER,
                "expect_shared_random_hex": PLACEHOLDER,
                "hand_check": "|S|=2 < k=3 → placeholder, not a 2-of-n partial SRV",
            },
        ],
    }

    OUT.write_text(json.dumps(vectors, indent=2) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
