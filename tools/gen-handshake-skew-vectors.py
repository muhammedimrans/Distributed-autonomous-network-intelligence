#!/usr/bin/env python3
"""
tools/gen-handshake-skew-vectors.py

Generates spec/vectors/handshake_consensus_skew.json -- the vectors for
ADR 0050 (spec/handshake.md section 5.1): what `auth_tag` does when the client
and the relay hold consensus documents one period apart, and what the
one-period fallback does about it.

Every handshake input except `consensus_hash` is taken unchanged from
spec/vectors/handshake_full.json, so this file only has to say what changes:
the two parties' consensus hashes.  The TH / MS / auth_tag construction below
is the same one tools/gen-handshake-vectors.py uses (spec/handshake.md
section 5 and section 6); it is repeated here only so this script needs nothing
beyond the Python standard library.

The three stand-in "documents" are not real consensus documents.  They exist to
make one relation explicit and checkable: a document's `prev_hash` field is
"b2:" + hex(chain hash of the document before it), and that chain hash is
exactly the 32 bytes a relay binds into TH while it still holds that document.
The real chain-hash definition (BLAKE2b-256 of the canonical body without
signatures) is covered by spec/vectors/consensus_verify.json.

Usage (from the repository root):
    python3 tools/gen-handshake-skew-vectors.py
"""

import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / "spec" / "vectors" / "handshake_full.json"
OUT = ROOT / "spec" / "vectors" / "handshake_consensus_skew.json"


def blake2b_256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def lp(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def compute_th(v: dict, consensus_hash: bytes) -> bytes:
    """spec/handshake.md section 5, field for field."""
    h = bytes.fromhex
    msg = b"".join([
        b"zero/v3.0/transcript",
        struct.pack(">I", v["network_id"]),
        struct.pack(">H", v["protocol_version"]),
        struct.pack(">H", v["suite_id"]),
        struct.pack(">I", v["caps_requested"]),
        struct.pack(">I", v["caps_granted"]),
        struct.pack(">B", v["hop_index"]),
        lp(h(v["relay_fingerprint"])),
        lp(h(v["relay_static_x25519_pk"])),
        lp(h(v["relay_static_mlkem_ek"])),
        lp(h(v["client_x25519_pk"])),
        lp(h(v["relay_x25519_pk"])),
        lp(h(v["client_mlkem_ek"])),
        lp(h(v["relay_mlkem_ct"])),
        lp(consensus_hash),
    ])
    return blake2b_256(msg)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    t, okm, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
        i += 1
    return okm[:length]


def auth_tag(v: dict, th: bytes) -> bytes:
    """spec/handshake.md section 6: HKDF-Expand(MS, INFO("auth"), 32)."""
    ms = hkdf_extract(th, bytes.fromhex(v["ikm"]))
    info = (b"zero/v3.0/" + b"auth" + b"\x00"
            + struct.pack(">B", v["hop_index"])
            + struct.pack(">H", v["epoch"]) + th)
    return hkdf_expand(ms, info, 32)


def main() -> None:
    v = json.loads(BASE.read_text())

    # Three stand-in documents, each naming its predecessor.
    body0 = b'{"period":499233,"stand_in":"zero/vector/handshake-skew"}'
    h0 = blake2b_256(body0)
    body1 = b'{"period":499234,"prev_hash":"b2:' + h0.hex().encode() + b'"}'
    h1 = blake2b_256(body1)
    prev_hash_of_2 = "b2:" + h1.hex()
    body2 = b'{"period":499235,"prev_hash":"' + prev_hash_of_2.encode() + b'"}'
    h2 = blake2b_256(body2)

    # The fallback hash, as a client derives it from the document it holds.
    assert prev_hash_of_2.startswith("b2:") and len(prev_hash_of_2) == 3 + 64
    fallback = bytes.fromhex(prev_hash_of_2[3:])
    assert fallback == h1

    def case(cid: str, client_hash: bytes, relay_hash: bytes, comment: str) -> dict:
        th_c, th_r = compute_th(v, client_hash), compute_th(v, relay_hash)
        tag_c, tag_r = auth_tag(v, th_c), auth_tag(v, th_r)
        return {
            "id": cid,
            "client_consensus_hash": client_hash.hex(),
            "relay_consensus_hash": relay_hash.hex(),
            "th_client": th_c.hex(),
            "th_relay": th_r.hex(),
            "auth_tag_client": tag_c.hex(),
            "auth_tag_relay": tag_r.hex(),
            "auth_tag_matches": hmac.compare_digest(tag_c, tag_r),
            "comment": comment,
        }

    cases = [
        case("both_on_the_new_period", h2, h2,
             "Steady state: client and relay both hold period 499235."),
        case("relay_one_period_behind", h2, h1,
             "The failure seen live on 2026-12-14 at 11:00 UTC: the client holds the new "
             "document, the relay still holds the previous one. TH differs, so the client's "
             "check of auth_tag fails closed."),
        case("client_falls_back_to_previous_hash", fallback, h1,
             "ADR 0050: after that failure the client retries the hop binding the hash named "
             "by the prev_hash field of the document it holds. It equals the relay's hash, "
             "so auth_tag verifies."),
        case("fallback_against_a_caught_up_relay", fallback, h2,
             "The fallback buys nothing against a relay that already holds the new period: "
             "the hashes differ and the handshake fails closed."),
        case("relay_two_periods_behind", fallback, h0,
             "The fallback reaches exactly one period back. A relay two periods behind "
             "still fails closed, so a stuck relay is not masked."),
    ]

    expect = {"both_on_the_new_period": True, "relay_one_period_behind": False,
              "client_falls_back_to_previous_hash": True,
              "fallback_against_a_caught_up_relay": False,
              "relay_two_periods_behind": False}
    for c in cases:
        assert c["auth_tag_matches"] == expect[c["id"]], c["id"]

    doc = {
        "_spec": "spec/handshake.md section 5.1 (ADR 0050)",
        "_base_vector": "spec/vectors/handshake_full.json: every handshake input except "
                        "consensus_hash is read from it unchanged",
        "_note": "The documents below are stand-ins. They only fix the relation "
                 "'prev_hash of period N+1 == \"b2:\" + hex(chain hash of period N)' "
                 "and 'a relay holding period N binds that chain hash into TH'.",
        "documents": [
            {"period": 499233, "body": body0.decode(), "chain_hash": h0.hex()},
            {"period": 499234, "body": body1.decode(), "chain_hash": h1.hex()},
            {"period": 499235, "body": body2.decode(), "chain_hash": h2.hex(),
             "prev_hash": prev_hash_of_2},
        ],
        "fallback_hash_of_period_499235": fallback.hex(),
        "cases": cases,
        "hand_check": "case relay_one_period_behind, th_relay: build the TH message of "
                      "section 5 from handshake_full.json with consensus_hash = chain_hash "
                      "of period 499234, pipe it through `b2sum -l 256`, compare with th_relay "
                      "(done during review of ADR 0050; see the ADR).",
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(cases)} cases)")
    for c in cases:
        print(f"  {c['id']:<40} auth_tag_matches={c['auth_tag_matches']}")


if __name__ == "__main__":
    sys.exit(main())
