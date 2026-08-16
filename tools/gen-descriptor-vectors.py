#!/usr/bin/env python3
"""
tools/gen-descriptor-vectors.py

Independent construction of spec/vectors/descriptor_relay.json.

Independence rules (do not weaken):
  - RFC 8785 JCS bytes come from the Python `jcs` package — NOT
    serde_json_canonicalizer, NOT descriptor.rs.
  - Ed25519 public key + signature come from `cryptography` — NOT
    descriptor.rs / ed25519 wrappers under test via descriptor.
  - ML-DSA-65 pk + signature come from crypto.rs primitives only, via the
    `sign_descriptor_vector` CLI (mldsa-pk / dual-sign). That binary must
    not import `descriptor`.
  - Fingerprint is BLAKE2b-256 in this script (hashlib).

descriptor.rs is tested *against* this vector; it must not generate it.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

try:
    import jcs
except ImportError:
    sys.exit("ERROR: jcs not available\n  pip install jcs")

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    sys.exit("ERROR: cryptography not available\n  pip install cryptography")

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "spec" / "vectors" / "descriptor_relay.json"
HELPER = ["cargo", "run", "--quiet", "--bin", "sign_descriptor_vector", "--"]

ML_DSA65_SEED = bytes(range(32))  # 00..1f
ED25519_SEED = bytes(range(32, 64))  # 20..3f


def blake2b_256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def run_helper(args: list[str]) -> str:
    r = subprocess.run(
        HELPER + args,
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit(f"helper failed: {args[0]} (exit {r.returncode})")
    return r.stdout.strip()


def canonicalize(obj: dict) -> bytes:
    raw = jcs.canonicalize(obj)
    if isinstance(raw, str):
        return raw.encode("utf-8")
    return bytes(raw)


def main() -> None:
    ed_sk = Ed25519PrivateKey.from_private_bytes(ED25519_SEED)
    ed_pk = ed_sk.public_key().public_bytes_raw()

    ml_pk_hex = run_helper(["mldsa-pk", ML_DSA65_SEED.hex()])
    ml_pk = bytes.fromhex(ml_pk_hex)
    fingerprint = "b2:" + blake2b_256(ml_pk).hex()

    unsigned = {
        "fingerprint": fingerprint,
        "roles": ["mix", "exit"],
        "identity": [
            {"alg": "ml-dsa-65", "key": ml_pk_hex},
            {"alg": "ed25519", "key": ed_pk.hex()},
        ],
        "onion_keys": {
            "x25519": bytes(range(64, 96)).hex(),
            "ml_kem_768": "ab" * 1184,
        },
        "endpoints": [
            {
                "transport": "raw-udp",
                "ip": "203.0.113.10",
                "port": 9001,
                "family": "v4",
            },
            {
                "transport": "tls13",
                "ip": "203.0.113.10",
                "port": 443,
                "family": "v4",
            },
        ],
        "capabilities": [
            "CAP_GUARD",
            "CAP_MIX",
            "CAP_EXIT",
            "CAP_HSDIR",
            "CAP_IPV6",
            "CAP_PQ_V3",
            "CAP_LOOP",
            "CAP_BRIDGE",
        ],
        "exit_policy": {
            "allow": ["80", "443", "853", "1024-65535"],
            "deny": ["25", "465", "587", "135-139", "445", "119", "6881-6999"],
        },
        "bandwidth": {"advertised_mbps": 500, "measured_mbps": 412},
        "family": [
            "fp:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ],
        "contact": "operator@example.org",
        "stake": {
            "amount": "1000",
            "locked_until": "2027-01-01T00:00:00Z",
            "proof": "00" * 32,
        },
        "version": "3.0.0",
        "published": "2026-08-02T09:14:00Z",
    }

    # Independent JCS (Python jcs package).
    canon = canonicalize(unsigned)

    # Independent Ed25519 over those bytes (cryptography).
    ed_sig = ed_sk.sign(canon)

    # ML-DSA-65 + Ed25519 via crypto::dual_sign only (not descriptor::sign).
    dual_json = run_helper(
        ["dual-sign", ML_DSA65_SEED.hex(), ED25519_SEED.hex(), canon.hex()]
    )
    dual = json.loads(dual_json)
    ml_sig_hex = dual["ml_dsa65"]
    ed_sig_from_dual = bytes.fromhex(dual["ed25519"])

    if ed_sig_from_dual != ed_sig:
        sys.exit(
            "FATAL: crypto::dual_sign Ed25519 disagrees with independent "
            "cryptography Ed25519 over the same JCS bytes"
        )

    signatures = [
        {"alg": "ml-dsa-65", "key_id": fingerprint, "sig": ml_sig_hex},
        {"alg": "ed25519", "key_id": fingerprint, "sig": ed_sig.hex()},
    ]

    vector = {
        "comment": (
            "§3.2 relay descriptor. expected_canonical_hex from Python jcs "
            "(independent of serde_json_canonicalizer / descriptor.rs). "
            "Ed25519 sig from cryptography; ML-DSA-65 from crypto::dual_sign "
            "CLI (no descriptor import). Fixed seeds."
        ),
        "ml_dsa65_seed": ML_DSA65_SEED.hex(),
        "ed25519_seed": ED25519_SEED.hex(),
        "ml_dsa65_pk": ml_pk_hex,
        "ed25519_pk": ed_pk.hex(),
        "expected_canonical_hex": canon.hex(),
        "unsigned": unsigned,
        "signatures": signatures,
        "generator": "tools/gen-descriptor-vectors.py",
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(vector, indent=2) + "\n")
    print(f"wrote {OUT}")
    print(f"JCS len={len(canon)} (Python jcs)")
    print(f"fingerprint={fingerprint}")
    print("Ed25519: cryptography == crypto::dual_sign OK")


if __name__ == "__main__":
    main()
