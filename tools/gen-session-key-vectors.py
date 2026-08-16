#!/usr/bin/env python3
"""
tools/gen-session-key-vectors.py

Derives the 9 V3SessionKeys labels from the verified master secret (MS) in
spec/vectors/handshake_full.json, producing spec/vectors/session_keys.json.

Why a separate script (not extending gen-handshake-vectors.py):
  gen-handshake-vectors.py calls os.urandom() on every run.  Re-running it
  would regenerate all ephemeral keys and invalidate the independently-
  verified handshake_full.json.  This script instead reads the verified MS
  from that file and derives all nine labels deterministically — no
  randomness, fully reproducible given the same source file.

Why a separate output file (not modifying handshake_full.json):
  handshake_full.json is already independently verified.  Modifying it would
  re-open the entire file for re-verification.  A separate file lets the
  verifier check only the new HKDF-Expand outputs against the known MS, with
  an explicit cross-reference to the source.

  auth_tag (the 10th label in spec/handshake.md §6) is present in
  handshake_full.json as a verification value and is NOT a V3SessionKeys
  field; it is excluded here accordingly.

Dependencies: stdlib only (hmac, hashlib, json, struct).

Usage (from repository root):
    python3 tools/gen-session-key-vectors.py
"""

import hashlib
import hmac
import json
import struct
import sys


# ---------------------------------------------------------------------------
# HKDF-Expand — spec/handshake.md §6 (HMAC-SHA-512), RFC 5869 §2.3
# ---------------------------------------------------------------------------

def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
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
    INFO(label) = "zero/v3.0/" || label || 0x00 || u8(hop_index) || u16(epoch) || TH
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
# V3SessionKeys labels — spec/handshake.md §6 table, minus auth
# Field names match V3SessionKeys struct fields exactly.
# ---------------------------------------------------------------------------

SESSION_KEY_LABELS = [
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
    # Load verified MS and TH from spec/vectors/handshake_full.json.
    # These values were independently verified before this script was written.
    # -----------------------------------------------------------------------
    source_path = "spec/vectors/handshake_full.json"
    with open(source_path) as f:
        src = json.load(f)

    MS        = bytes.fromhex(src["MS"])
    TH        = bytes.fromhex(src["TH"])
    hop_index = int(src["hop_index"])
    epoch     = int(src["epoch"])

    assert len(MS) == 64, f"expected 64-byte MS, got {len(MS)}"
    assert len(TH) == 32, f"expected 32-byte TH, got {len(TH)}"

    # -----------------------------------------------------------------------
    # Derive all 9 session-key labels at hop_index=0, epoch=0
    # -----------------------------------------------------------------------
    derived: dict[str, bytes] = {}
    for label in SESSION_KEY_LABELS:
        info = make_info(label, hop_index, epoch, TH)
        key  = hkdf_expand(MS, info, 32)
        assert len(key) == 32
        derived[label] = key

    # -----------------------------------------------------------------------
    # JSON output
    # -----------------------------------------------------------------------
    vector = {
        "_spec":   "spec/handshake.md §6",
        "_source": source_path,
        "_note": (
            "MS and TH are read from spec/vectors/handshake_full.json "
            "(network_id=1, hop_index=0, epoch=0), which was independently "
            "verified before this script was written.  These are the 9 "
            "V3SessionKeys fields — auth_tag (10th label in spec §6 table) "
            "is a handshake-verification value, not a session-key field; it "
            "is absent here and present in handshake_full.json instead.  "
            "Field names match V3SessionKeys struct fields exactly."
        ),
        "MS":        MS.hex(),
        "TH":        TH.hex(),
        "hop_index": hop_index,
        "epoch":     epoch,
        "session_keys": {label: derived[label].hex() for label in SESSION_KEY_LABELS},
    }

    out_path = "spec/vectors/session_keys.json"
    with open(out_path, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")

    # -----------------------------------------------------------------------
    # Stdout
    # -----------------------------------------------------------------------
    print(f"Written: {out_path}")
    print()
    print(f"Source: {source_path}")
    print(f"MS  : {MS.hex()}")
    print(f"TH  : {TH.hex()}")
    print(f"hop_index={hop_index}, epoch={epoch}")
    print()
    print("Derived session keys:")
    for label in SESSION_KEY_LABELS:
        print(f"  {label:<12}: {derived[label].hex()}")


if __name__ == "__main__":
    main()
