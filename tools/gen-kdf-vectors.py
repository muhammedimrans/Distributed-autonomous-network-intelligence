#!/usr/bin/env python3
"""
tools/gen-kdf-vectors.py

Generates spec/vectors/kdf.json — KDF label derivation vectors for
Zero Protocol v3.  Implements spec/handshake.md §6 exactly.

Usage (from repository root):
    python3 tools/gen-kdf-vectors.py

Dependencies: stdlib only (hmac, hashlib, json, struct, os, sys).
TH is read from spec/vectors/transcript.json (network_id=1 entry) so
the vector suite forms one connected chain: transcript → KDF.
"""

import hashlib
import hmac
import json
import os
import struct
import sys

# ---------------------------------------------------------------------------
# HKDF-SHA-512 — spec/handshake.md §6 ("HMAC-SHA-512")
# ---------------------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """
    HKDF-Extract(salt, IKM) = HMAC-SHA-512(key=salt, data=IKM).
    Returns a 64-byte pseudorandom key (MS in the spec).
    Per RFC 5869 §2.2.
    """
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """
    HKDF-Expand(PRK, info, L) per RFC 5869 §2.3, using HMAC-SHA-512.
    T(0) = b""
    T(i) = HMAC-SHA-512(key=PRK, data=T(i-1) || info || u8(i))
    OKM  = T(1) || T(2) || ... truncated to L bytes.
    For all spec labels L=32 bytes; SHA-512 gives 64-byte blocks so one
    round suffices, but the loop is correct for any L.
    """
    hash_len = 64  # SHA-512 block size
    n = (length + hash_len - 1) // hash_len
    t = b""
    okm = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
    return okm[:length]


# ---------------------------------------------------------------------------
# INFO construction — spec/handshake.md §6, verbatim
# ---------------------------------------------------------------------------

def make_info(label: str, hop_index: int, epoch: int, th: bytes) -> bytes:
    """
    INFO(label) = "zero/v3.0/" ‖ label ‖ 0x00 ‖ u8(hop_index) ‖ u16(epoch) ‖ TH

    Fields:
      "zero/v3.0/"  — 10-byte ASCII prefix (domain separation + version)
      label         — ASCII label string (variable length)
      0x00          — null separator
      u8(hop_index) — 1 byte, big-endian (0 = guard, 1 = first mix, etc.)
      u16(epoch)    — 2 bytes, big-endian
      TH            — 32-byte transcript hash from §5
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
# Labels — spec/handshake.md §6 table, all ten entries
# ---------------------------------------------------------------------------

LABELS = [
    "auth",       # Handshake confirmation tag — §4
    "fwd",        # Adiantum key, forward direction, this hop
    "bwd",        # ChaCha20 key, backward direction, this hop
    "hdr",        # Routing-header MAC key — spec/wire.md §2
    "replay",     # Replay-window keying
    "keepalive",  # Keepalive authentication
    "e2e",        # XChaCha20-Poly1305, exit hop only
    "pad",        # Padding-cell generation
    "loop",       # Loop-cell authentication (L3)
    "ratchet",    # Input to the next epoch's MS, on rekey
]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:

    # -----------------------------------------------------------------------
    # Load TH from spec/vectors/transcript.json — network_id=1 entry.
    # The KDF vector chains from the transcript vector so the suite is
    # internally consistent: TH here is the same TH a Rust implementation
    # would have after computing the transcript.
    # -----------------------------------------------------------------------
    transcript_path = "spec/vectors/transcript.json"
    with open(transcript_path) as f:
        transcript_vectors = json.load(f)

    th_entry = next(e for e in transcript_vectors if e["network_id"] == 1)
    TH = bytes.fromhex(th_entry["TH"])
    assert len(TH) == 32, f"expected 32-byte TH, got {len(TH)}"

    # -----------------------------------------------------------------------
    # Random 64-byte IKM.
    # In a real handshake: IKM = SS_ec || SS_pq
    #   SS_ec = X25519(eph×eph) || X25519(eph×static)  — 64 bytes
    #   SS_pq = ML-KEM-768 shared secret                — 32 bytes
    # For this vector we use 64 random bytes rather than re-running a full
    # handshake; the KDF is exercised correctly regardless of IKM content.
    # -----------------------------------------------------------------------
    IKM = os.urandom(64)

    # -----------------------------------------------------------------------
    # MS = HKDF-Extract(salt=TH, IKM=IKM)  — HMAC-SHA-512, 64-byte output
    # -----------------------------------------------------------------------
    MS = hkdf_extract(salt=TH, ikm=IKM)
    assert len(MS) == 64, f"expected 64-byte MS, got {len(MS)}"

    # -----------------------------------------------------------------------
    # Derive all 10 labels at hop_index=0, epoch=0
    # -----------------------------------------------------------------------
    hop_index_0 = 0
    epoch       = 0

    derived: dict[str, bytes] = {}
    for label in LABELS:
        info = make_info(label, hop_index_0, epoch, TH)
        key  = hkdf_expand(MS, info, 32)
        assert len(key) == 32
        derived[label] = key

    # -----------------------------------------------------------------------
    # Cross-hop proof: fwd at hop_index=1, all else identical.
    # Demonstrates the no-collision-across-hops property from spec §6:
    # "no two derived keys anywhere in the system can collide — not across hops"
    # -----------------------------------------------------------------------
    hop_index_1  = 1
    fwd_info_h1  = make_info("fwd", hop_index_1, epoch, TH)
    fwd_hop1     = hkdf_expand(MS, fwd_info_h1, 32)
    assert len(fwd_hop1) == 32

    fwd_hop0 = derived["fwd"]
    if fwd_hop0 == fwd_hop1:
        print("fwd@hop_index=0 == fwd@hop_index=1: FAIL")
        sys.exit(1)

    # -----------------------------------------------------------------------
    # JSON output — field names match spec/handshake.md §6 exactly
    # -----------------------------------------------------------------------
    vector = {
        "_spec":  "spec/handshake.md §6",
        "_note":  (
            "IKM is 64 bytes of os.urandom. "
            "The real protocol's IKM is 96 bytes (SS_ec 64B ‖ SS_pq 32B, per spec §6) — "
            "this vector tests HKDF-Expand and the INFO()/label derivation chain starting "
            "from MS, not the SS_ec/SS_pq concatenation step, which HKDF-Extract's "
            "variable-length IKM handling makes irrelevant to this vector's actual purpose. "
            "TH is echoed from spec/vectors/transcript.json (network_id=1 entry) "
            "so the KDF vector chains from the transcript vector."
        ),
        "TH":        TH.hex(),
        "IKM":       IKM.hex(),
        "MS":        MS.hex(),
        "hop_index": hop_index_0,
        "epoch":     epoch,
        "derived": {label: derived[label].hex() for label in LABELS},
        "cross_hop_proof": {
            "_note": (
                "fwd label recomputed at hop_index=1, all other inputs identical to "
                "the main entry above. Values MUST differ (spec §6 no-collision guarantee)."
            ),
            "hop_index":    hop_index_1,
            "fwd@hop_index=1": fwd_hop1.hex(),
        },
    }

    out_path = "spec/vectors/kdf.json"
    with open(out_path, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")

    # -----------------------------------------------------------------------
    # Stdout: labeled outputs + explicit assertions
    # -----------------------------------------------------------------------
    print(f"Written: {out_path}")
    print()
    print(f"TH  (from transcript.json, network_id=1):")
    print(f"    {TH.hex()}")
    print(f"IKM (64 bytes random):")
    print(f"    {IKM.hex()}")
    print(f"MS  (HKDF-Extract, 64 bytes):")
    print(f"    {MS.hex()}")
    print()
    print(f"Derived keys (hop_index={hop_index_0}, epoch={epoch}):")
    for label in LABELS:
        print(f"  {label:<12}: {derived[label].hex()}")
    print()
    print(f"Cross-hop proof (fwd label only):")
    print(f"  fwd@hop=0 : {fwd_hop0.hex()}")
    print(f"  fwd@hop=1 : {fwd_hop1.hex()}")
    print()
    if fwd_hop0 != fwd_hop1:
        print("fwd@hop_index=0 != fwd@hop_index=1: PASS")
    else:
        print("fwd@hop_index=0 == fwd@hop_index=1: FAIL")
        sys.exit(1)


if __name__ == "__main__":
    main()
