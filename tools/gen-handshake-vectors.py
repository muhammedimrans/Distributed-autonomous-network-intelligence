#!/usr/bin/env python3
"""
tools/gen-handshake-vectors.py

Generates spec/vectors/handshake_full.json — full Zero Protocol v3.0
circuit handshake vector, both sides.

Covers spec/handshake.md §3–§6: client-side and relay-side computation of
SS_ec, SS_pq, IKM, TH, MS, and auth_tag.  The defining property verified
here: client_auth_tag == relay_auth_tag — two vantage points, one shared
secret.

Usage (from repository root):
    python3 tools/gen-handshake-vectors.py

Dependencies:
    pip install kyber-py       # ML-KEM-768 (FIPS 203)
    pip install cryptography   # X25519

HMAC-SHA-512 and BLAKE2b-256 are Python stdlib (hmac, hashlib).

IKM is the real 96-byte construction (SS_ec=64B || SS_pq=32B), unlike
kdf.json which used a 64-byte placeholder IKM.
"""

import hashlib
import hmac
import json
import os
import struct
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
except ImportError as exc:
    sys.exit(f"ERROR: cryptography not available ({exc})\n"
             "  pip install cryptography")

try:
    from kyber_py.ml_kem import ML_KEM_768
except ImportError:
    sys.exit("ERROR: kyber-py not available\n"
             "  pip install kyber-py")

# ---------------------------------------------------------------------------
# Cryptographic primitives — consistent with gen-transcript-vectors.py
# ---------------------------------------------------------------------------

def blake2b_256(data: bytes) -> bytes:
    """BLAKE2b with 32-byte digest, per spec §5."""
    return hashlib.blake2b(data, digest_size=32).digest()


def lp(data: bytes) -> bytes:
    """Length-prefixed field: u16(len) || data, big-endian. Per spec §0."""
    return struct.pack(">H", len(data)) + data


def x25519_keygen() -> tuple[bytes, bytes]:
    """Returns (sk_bytes_raw, pk_bytes_raw), 32 bytes each."""
    sk = X25519PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def x25519_dh(sk_bytes: bytes, peer_pk_bytes: bytes) -> bytes:
    """X25519 Diffie-Hellman. Returns 32-byte shared secret."""
    sk = X25519PrivateKey.from_private_bytes(sk_bytes)
    return sk.exchange(X25519PublicKey.from_public_bytes(peer_pk_bytes))


def mlkem768_keygen() -> tuple[bytes, bytes]:
    """Returns (ek, dk). ek=1184 bytes (encapsulation key), dk=2400 bytes."""
    ek, dk = ML_KEM_768.keygen()
    assert len(ek) == 1184, f"ML-KEM-768 ek: expected 1184 bytes, got {len(ek)}"
    assert len(dk) == 2400, f"ML-KEM-768 dk: expected 2400 bytes, got {len(dk)}"
    return ek, dk


def mlkem768_encaps(ek: bytes) -> tuple[bytes, bytes]:
    """
    ML-KEM-768 encapsulation against peer's ek.
    kyber-py returns (ss, ct) — shared secret first, ciphertext second.
    Returns (ss, ct): ss=32 bytes, ct=1088 bytes.
    """
    ss, ct = ML_KEM_768.encaps(ek)
    assert len(ss) == 32,   f"ML-KEM-768 ss: expected 32 bytes, got {len(ss)}"
    assert len(ct) == 1088, f"ML-KEM-768 ct: expected 1088 bytes, got {len(ct)}"
    return ss, ct


def mlkem768_decaps(dk: bytes, ct: bytes) -> bytes:
    """ML-KEM-768 decapsulation. Returns ss (32 bytes)."""
    ss = ML_KEM_768.decaps(dk, ct)
    assert len(ss) == 32, f"ML-KEM-768 decaps ss: expected 32 bytes, got {len(ss)}"
    return ss


# ---------------------------------------------------------------------------
# TH — spec/handshake.md §5, field-for-field
# Identical construction to gen-transcript-vectors.py.
# ---------------------------------------------------------------------------

def compute_th(
    network_id:             int,
    protocol_version:       int,
    suite_id:               int,
    caps_requested:         int,
    caps_granted:           int,
    hop_index:              int,
    relay_fingerprint:      bytes,
    relay_static_x25519_pk: bytes,
    relay_static_mlkem_ek:  bytes,
    client_x25519_pk:       bytes,
    relay_x25519_pk:        bytes,
    client_mlkem_ek:        bytes,
    relay_mlkem_ct:         bytes,
    consensus_hash:         bytes,
) -> bytes:
    msg = b"".join([
        b"zero/v3.0/transcript",
        struct.pack(">I", network_id),
        struct.pack(">H", protocol_version),
        struct.pack(">H", suite_id),
        struct.pack(">I", caps_requested),
        struct.pack(">I", caps_granted),
        struct.pack(">B", hop_index),
        lp(relay_fingerprint),
        lp(relay_static_x25519_pk),
        lp(relay_static_mlkem_ek),
        lp(client_x25519_pk),
        lp(relay_x25519_pk),
        lp(client_mlkem_ek),
        lp(relay_mlkem_ct),
        lp(consensus_hash),
    ])
    return blake2b_256(msg)


# ---------------------------------------------------------------------------
# HKDF-SHA-512 — spec/handshake.md §6
# Identical implementation to gen-kdf-vectors.py.
# ---------------------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract(salt, IKM) = HMAC-SHA-512(key=salt, data=IKM). Returns 64 bytes."""
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand per RFC 5869 §2.3 with HMAC-SHA-512."""
    hash_len = 64  # SHA-512 block size
    n = (length + hash_len - 1) // hash_len
    t = b""
    okm = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
    return okm[:length]


def make_info(label: str, hop_index: int, epoch: int, th: bytes) -> bytes:
    """
    INFO(label) = "zero/v3.0/" || label || 0x00 || u8(hop_index) || u16(epoch) || TH
    Per spec/handshake.md §6.
    """
    return (
        b"zero/v3.0/"
        + label.encode("ascii")
        + b"\x00"
        + struct.pack(">B", hop_index)
        + struct.pack(">H", epoch)
        + th
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:

    # -----------------------------------------------------------------------
    # Frozen protocol parameters
    # -----------------------------------------------------------------------
    network_id       = 1           # mainnet (consistent with transcript.json entry 1)
    protocol_version = 0x0300      # v3.0
    suite_id         = 0x0001      # ZP3-A
    caps_requested   = 0x00000007
    caps_granted     = 0x00000003
    hop_index        = 0           # guard hop
    epoch            = 0           # initial epoch, no rekey yet

    # -----------------------------------------------------------------------
    # Key generation
    # relay_fingerprint: relay identity (simulated — no real ML-DSA-65 key)
    # -----------------------------------------------------------------------
    relay_fingerprint = os.urandom(32)

    # Relay static keypair — long-term, consensus-listed.
    # relay_static_x25519_pk goes into TH (§5) and into SS_ec (§6).
    # relay_static_mlkem_ek goes into TH (§5) only — NOT the encapsulation target.
    relay_static_x25519_sk, relay_static_x25519_pk = x25519_keygen()
    relay_static_mlkem_ek, _relay_static_mlkem_dk  = mlkem768_keygen()

    # Client ephemeral keypairs — fresh per handshake, sent in CREATE (§3).
    # client_x25519_pk → CREATE field client_x25519_pk
    # client_mlkem_ek  → CREATE field client_mlkem_ek; relay encapsulates against this
    client_eph_x25519_sk, client_x25519_pk = x25519_keygen()
    client_mlkem_ek, client_mlkem_dk       = mlkem768_keygen()

    # Relay ephemeral X25519 keypair — fresh per handshake, sent in CREATED (§4).
    # relay_x25519_pk → CREATED field relay_x25519_pk
    relay_eph_x25519_sk, relay_x25519_pk = x25519_keygen()

    # consensus_hash: 32 zero bytes — no real consensus document exists yet.
    consensus_hash = bytes(32)

    # -----------------------------------------------------------------------
    # Relay-side: encapsulate against client's ephemeral ML-KEM ek.
    # This produces relay_mlkem_ct (sent in CREATED §4) and SS_pq.
    # -----------------------------------------------------------------------
    ss_pq_relay, relay_mlkem_ct = mlkem768_encaps(client_mlkem_ek)

    # -----------------------------------------------------------------------
    # Client-side: decapsulate relay_mlkem_ct with client's dk → SS_pq.
    # -----------------------------------------------------------------------
    ss_pq_client = mlkem768_decaps(client_mlkem_dk, relay_mlkem_ct)

    assert ss_pq_client == ss_pq_relay, (
        "ML-KEM shared secret mismatch — library correctness failure"
    )
    ss_pq = ss_pq_client  # both parties hold this value; 32 bytes

    # -----------------------------------------------------------------------
    # Client-side SS_ec — spec/handshake.md §6:
    #   SS_ec = X25519(client_eph_sk, relay_eph_pk) || X25519(client_eph_sk, relay_static_pk)
    # -----------------------------------------------------------------------
    ss_ec_eph_x_eph    = x25519_dh(client_eph_x25519_sk, relay_x25519_pk)         # 32 B
    ss_ec_eph_x_static = x25519_dh(client_eph_x25519_sk, relay_static_x25519_pk)  # 32 B
    ss_ec_client       = ss_ec_eph_x_eph + ss_ec_eph_x_static                     # 64 B

    ikm_client = ss_ec_client + ss_pq  # 96 bytes

    # -----------------------------------------------------------------------
    # Relay-side SS_ec — by DH symmetry must equal client-side:
    #   SS_ec = X25519(relay_eph_sk, client_eph_pk) || X25519(relay_static_sk, client_eph_pk)
    # -----------------------------------------------------------------------
    ss_ec_eph_x_eph_relay_side    = x25519_dh(relay_eph_x25519_sk,    client_x25519_pk)  # 32 B
    ss_ec_eph_x_static_relay_side = x25519_dh(relay_static_x25519_sk, client_x25519_pk)  # 32 B
    ss_ec_relay                   = ss_ec_eph_x_eph_relay_side + ss_ec_eph_x_static_relay_side  # 64 B

    ikm_relay = ss_ec_relay + ss_pq  # 96 bytes

    assert ikm_client == ikm_relay, (
        "IKM mismatch — DH symmetry violated; X25519 implementation bug"
    )
    ikm = ikm_client  # 96 bytes; both parties derive this identically

    # -----------------------------------------------------------------------
    # TH — spec/handshake.md §5 (all public values; both parties compute the same TH)
    # -----------------------------------------------------------------------
    th = compute_th(
        network_id             = network_id,
        protocol_version       = protocol_version,
        suite_id               = suite_id,
        caps_requested         = caps_requested,
        caps_granted           = caps_granted,
        hop_index              = hop_index,
        relay_fingerprint      = relay_fingerprint,
        relay_static_x25519_pk = relay_static_x25519_pk,
        relay_static_mlkem_ek  = relay_static_mlkem_ek,
        client_x25519_pk       = client_x25519_pk,
        relay_x25519_pk        = relay_x25519_pk,
        client_mlkem_ek        = client_mlkem_ek,
        relay_mlkem_ct         = relay_mlkem_ct,
        consensus_hash         = consensus_hash,
    )

    # -----------------------------------------------------------------------
    # Key schedule — spec/handshake.md §6
    # MS   = HKDF-Extract(salt=TH, IKM=IKM)       — HMAC-SHA-512; 64 bytes
    # auth_tag = HKDF-Expand(MS, INFO("auth"), 32) — 32 bytes
    # -----------------------------------------------------------------------
    ms        = hkdf_extract(salt=th, ikm=ikm)
    auth_info = make_info("auth", hop_index, epoch, th)
    auth_tag  = hkdf_expand(ms, auth_info, 32)

    # -----------------------------------------------------------------------
    # Relay-side independent verification: same IKM → same MS → same auth_tag
    # -----------------------------------------------------------------------
    ms_relay       = hkdf_extract(salt=th, ikm=ikm_relay)
    auth_tag_relay = hkdf_expand(ms_relay, auth_info, 32)

    assert auth_tag == auth_tag_relay, (
        "auth_tag mismatch between client-side and relay-side key schedules"
    )

    # -----------------------------------------------------------------------
    # JSON output — all inputs, all intermediates (both sides)
    # Integer protocol fields stored as integers; byte fields as lowercase hex.
    # Secret keys included so the vector is fully independently reproducible.
    # -----------------------------------------------------------------------
    vector = {
        "_spec":    "spec/handshake.md §3-§6",
        "_library": (
            "kyber-py (ML-KEM-768 / FIPS 203), cryptography (X25519), "
            "hmac+hashlib (HKDF-SHA-512, BLAKE2b-256)"
        ),
        "_note": (
            "IKM is the real 96-byte construction (SS_ec=64B || SS_pq=32B), "
            "unlike kdf.json which used a 64-byte placeholder IKM. "
            "consensus_hash is 32 zero bytes — no real consensus exists yet. "
            "relay_fingerprint is os.urandom(32) — not a real ML-DSA-65 key. "
            "Secret keys are synthetic; included only for independent verification."
        ),
        # --- protocol parameters ---
        "network_id":       network_id,
        "protocol_version": protocol_version,
        "suite_id":         suite_id,
        "caps_requested":   caps_requested,
        "caps_granted":     caps_granted,
        "hop_index":        hop_index,
        "epoch":            epoch,
        # --- consensus-layer relay identity ---
        "relay_fingerprint":              relay_fingerprint.hex(),
        # --- relay static keypair (pk: in TH; sk: for verification only) ---
        "relay_static_x25519_sk":         relay_static_x25519_sk.hex(),
        "relay_static_x25519_pk":         relay_static_x25519_pk.hex(),
        "relay_static_mlkem_ek":          relay_static_mlkem_ek.hex(),
        # --- client ephemeral X25519 (CREATE §3 field: client_x25519_pk) ---
        "client_eph_x25519_sk":           client_eph_x25519_sk.hex(),
        "client_x25519_pk":               client_x25519_pk.hex(),
        # --- client ephemeral ML-KEM (CREATE §3 field: client_mlkem_ek) ---
        "client_mlkem_ek":                client_mlkem_ek.hex(),
        "client_mlkem_dk":                client_mlkem_dk.hex(),
        # --- relay ephemeral X25519 (CREATED §4 field: relay_x25519_pk) ---
        "relay_eph_x25519_sk":            relay_eph_x25519_sk.hex(),
        "relay_x25519_pk":                relay_x25519_pk.hex(),
        # --- CREATED §4 wire output ---
        "relay_mlkem_ct":                 relay_mlkem_ct.hex(),
        # --- other inputs ---
        "consensus_hash":                 consensus_hash.hex(),
        # --- intermediates: client-side DH terms ---
        # X25519(client_eph_sk, relay_eph_pk)
        "ss_ec_eph_x_eph":                ss_ec_eph_x_eph.hex(),
        # X25519(client_eph_sk, relay_static_pk)
        "ss_ec_eph_x_static":             ss_ec_eph_x_static.hex(),
        # SS_ec as seen by client (64 bytes)
        "ss_ec":                          ss_ec_client.hex(),
        # --- intermediates: relay-side DH terms (same values via different keys) ---
        # X25519(relay_eph_sk, client_eph_pk) — equals ss_ec_eph_x_eph by DH symmetry
        "ss_ec_eph_x_eph_relay_side":     ss_ec_eph_x_eph_relay_side.hex(),
        # X25519(relay_static_sk, client_eph_pk) — equals ss_ec_eph_x_static by DH symmetry
        "ss_ec_eph_x_static_relay_side":  ss_ec_eph_x_static_relay_side.hex(),
        # SS_ec as seen by relay (64 bytes) — must equal ss_ec
        "ss_ec_relay_side":               ss_ec_relay.hex(),
        # --- shared secret ---
        "ss_pq":                          ss_pq.hex(),
        "ikm":                            ikm.hex(),
        # --- key schedule ---
        "TH":                             th.hex(),
        "MS":                             ms.hex(),
        "auth_tag":                       auth_tag.hex(),
    }

    out = Path("spec/vectors/handshake_full.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(vector, indent=2) + "\n")

    print(f"written: {out}", file=sys.stderr)
    print(f"IKM ({len(ikm)} bytes): {ikm.hex()}", file=sys.stderr)
    print(f"TH:       {th.hex()}", file=sys.stderr)
    print(f"MS:       {ms.hex()}", file=sys.stderr)
    print(f"auth_tag: {auth_tag.hex()}", file=sys.stderr)
    print(
        f"ss_ec client == ss_ec relay: "
        f"{'PASS' if ss_ec_client == ss_ec_relay else 'FAIL'}",
        file=sys.stderr,
    )
    print(
        f"client_auth_tag == relay_auth_tag: "
        f"{'PASS' if auth_tag == auth_tag_relay else 'FAIL'}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
