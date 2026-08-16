#!/usr/bin/env python3
"""
tools/gen-transcript-vectors.py

Generates spec/vectors/transcript.json — TH computation vectors for
Zero Protocol v3.  Implements spec/handshake.md §5 exactly.

Usage (from repository root):
    python3 tools/gen-transcript-vectors.py

Dependencies:
    pip install kyber-py       # ML-KEM-768 (FIPS 203 / NIST standard)
    pip install cryptography   # X25519

BLAKE2b-256 is Python stdlib (hashlib).
"""

import hashlib
import json
import os
import struct
import sys

# ---------------------------------------------------------------------------
# Dependency checks
# ---------------------------------------------------------------------------

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
except ImportError as exc:
    sys.exit(f"ERROR: cryptography not available ({exc})\n"
             "  pip install cryptography")

try:
    from kyber_py.ml_kem import ML_KEM_768
except ImportError:
    sys.exit("ERROR: kyber-py not available\n"
             "  pip install kyber-py")

# ---------------------------------------------------------------------------
# Cryptographic primitives
# ---------------------------------------------------------------------------

def blake2b_256(data: bytes) -> bytes:
    """BLAKE2b with 32-byte (256-bit) digest, as required by spec §5."""
    return hashlib.blake2b(data, digest_size=32).digest()


def lp(data: bytes) -> bytes:
    """
    Length-prefixed field: u16(len(data)) || data, big-endian.
    Per spec/handshake.md §0: lp(x) = u16(len(x)) ‖ x.
    """
    return struct.pack(">H", len(data)) + data


def x25519_keygen() -> tuple[bytes, bytes]:
    """Returns (private_key_bytes_raw, public_key_bytes_raw), 32 bytes each."""
    sk = X25519PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def mlkem768_keygen() -> tuple[bytes, bytes]:
    """
    ML-KEM-768 key generation.
    Returns (encapsulation_key, decapsulation_key).
    Sizes: ek = 1184 bytes (spec §3 client_mlkem_ek), dk = 2400 bytes.
    """
    ek, dk = ML_KEM_768.keygen()
    assert len(ek) == 1184, f"ML-KEM-768 ek should be 1184 bytes, got {len(ek)}"
    return ek, dk


def mlkem768_encaps(ek: bytes) -> tuple[bytes, bytes]:
    """
    ML-KEM-768 encapsulation.
    Returns (shared_secret, ciphertext).
    kyber-py returns (ss, ct) — shared secret first, ciphertext second.
    Ciphertext size: 1088 bytes (spec §4 relay_mlkem_ct).
    """
    ss, ct = ML_KEM_768.encaps(ek)
    assert len(ct) == 1088, f"ML-KEM-768 ct should be 1088 bytes, got {len(ct)}"
    assert len(ss) == 32,   f"ML-KEM-768 ss should be 32 bytes, got {len(ss)}"
    return ss, ct


# ---------------------------------------------------------------------------
# TH computation — spec/handshake.md §5, field-for-field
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
    """
    TH = BLAKE2b-256(
           "zero/v3.0/transcript"      ||
           u32(network_id)             ||   <- ADR 0001: first after label
           u16(protocol_version)       ||
           u16(suite_id)               ||
           u32(caps_requested)         ||
           u32(caps_granted)           ||
           u8(hop_index)              ||
           lp(relay_fingerprint)       ||   <- from VERIFIED CONSENSUS
           lp(relay_static_x25519_pk)  ||   <- from VERIFIED CONSENSUS
           lp(relay_static_mlkem_ek)   ||   <- from VERIFIED CONSENSUS
           lp(client_x25519_pk)        ||   <- from CREATE §3
           lp(relay_x25519_pk)         ||   <- from CREATED §4
           lp(client_mlkem_ek)         ||   <- from CREATE §3
           lp(relay_mlkem_ct)          ||   <- from CREATED §4
           lp(consensus_hash)              <- client's loaded consensus hash
         )

    Every field is mandatory; no field is reordered or omitted.
    Per spec/handshake.md §5: "A transcript computed with fields in a different
    order, or with any field skipped, will not match."
    """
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
# Main
# ---------------------------------------------------------------------------

def main() -> None:

    # -----------------------------------------------------------------------
    # Generate one complete, shared set of realistic inputs
    # All cryptographic values are freshly generated each run.
    # -----------------------------------------------------------------------

    # Frozen protocol parameters (spec/wire.md §5, spec/handshake.md §3–§4)
    protocol_version = 0x0300    # v3.0
    suite_id         = 0x0001    # ZP3-A
    caps_requested   = 0x00000007
    caps_granted     = 0x00000003
    hop_index        = 0          # 0 = guard hop

    # relay_fingerprint: relay's Ed25519 identity key (32 bytes), from consensus.
    # Simulated as random bytes; no real relay network exists yet.
    relay_fingerprint = os.urandom(32)

    # X25519 keypairs
    # client_eph: fresh per handshake, sent in CREATE §3 as client_x25519_pk
    _client_eph_sk,        client_x25519_pk        = x25519_keygen()
    # relay_eph: fresh per handshake, sent in CREATED §4 as relay_x25519_pk
    _relay_eph_sk,         relay_x25519_pk          = x25519_keygen()
    # relay_static: relay's long-term key from consensus, used in key schedule §6
    _relay_static_x25519_sk, relay_static_x25519_pk = x25519_keygen()

    # ML-KEM-768 keypairs
    # client ephemeral: sent in CREATE §3 as client_mlkem_ek; relay encapsulates against it
    client_mlkem_ek,       _client_mlkem_dk         = mlkem768_keygen()
    # relay static: from consensus, bound into TH but NOT the encapsulation target
    relay_static_mlkem_ek, _relay_static_mlkem_dk   = mlkem768_keygen()

    # Relay encapsulates against the client's ephemeral ek (spec §4, key schedule §6)
    # → produces relay_mlkem_ct (sent in CREATED) and the shared secret (not in TH)
    _relay_mlkem_ss, relay_mlkem_ct = mlkem768_encaps(client_mlkem_ek)

    # consensus_hash: 32 zero bytes — no real consensus document exists yet.
    # A real implementation reads this from its loaded, verified consensus.
    consensus_hash = bytes(32)

    # -----------------------------------------------------------------------
    # Entry 1: network_id = 1 (mainnet)
    # -----------------------------------------------------------------------
    network_id_1 = 1
    TH_1 = compute_th(
        network_id             = network_id_1,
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
    # Entry 2: network_id = 2 (testnet) — every other input IDENTICAL to entry 1.
    # Per ADR 0001 §Consequences item 3: the two MUST produce different TH values.
    # -----------------------------------------------------------------------
    network_id_2 = 2
    TH_2 = compute_th(
        network_id             = network_id_2,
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
    # JSON output — field names match spec/handshake.md §5 exactly
    # Integer protocol fields are stored as plain integers (not hex strings)
    # so their values are unambiguous; all byte fields are lowercase hex.
    # -----------------------------------------------------------------------
    def make_entry(network_id: int, th: bytes) -> dict:
        return {
            "_spec":    "spec/handshake.md §5",
            "_library": "kyber-py (ML-KEM-768 / FIPS 203), cryptography (X25519), hashlib (BLAKE2b)",
            "_note":    "consensus_hash is 32 zero bytes — no real consensus document exists yet; "
                        "relay_fingerprint is os.urandom(32) — not a real ML-DSA-65 identity key",
            # --- integer fields (stored as numbers, not hex) ---
            "network_id":       network_id,
            "protocol_version": protocol_version,
            "suite_id":         suite_id,
            "caps_requested":   caps_requested,
            "caps_granted":     caps_granted,
            "hop_index":        hop_index,
            # --- byte fields (lowercase hex) ---
            "relay_fingerprint":      relay_fingerprint.hex(),
            "relay_static_x25519_pk": relay_static_x25519_pk.hex(),
            "relay_static_mlkem_ek":  relay_static_mlkem_ek.hex(),
            "client_x25519_pk":       client_x25519_pk.hex(),
            "relay_x25519_pk":        relay_x25519_pk.hex(),
            "client_mlkem_ek":        client_mlkem_ek.hex(),
            "relay_mlkem_ct":         relay_mlkem_ct.hex(),
            "consensus_hash":         consensus_hash.hex(),
            # --- output ---
            "TH": th.hex(),
        }

    vectors = [
        make_entry(network_id_1, TH_1),
        make_entry(network_id_2, TH_2),
    ]

    out_path = "spec/vectors/transcript.json"
    with open(out_path, "w") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")

    # -----------------------------------------------------------------------
    # Stdout: labeled TH values + explicit assertion
    # -----------------------------------------------------------------------
    print(f"Written: {out_path}")
    print()
    print(f"TH_1 (network_id={network_id_1}): {TH_1.hex()}")
    print(f"TH_2 (network_id={network_id_2}): {TH_2.hex()}")
    print()
    if TH_1 != TH_2:
        print("TH_1 != TH_2: PASS")
    else:
        print("TH_1 == TH_2: FAIL")
        sys.exit(1)


if __name__ == "__main__":
    main()
