#!/usr/bin/env python3
"""
Independent generator for spec/vectors/ratchet.json — architecture §9.6.

One ratchet step MS_e → MS_{e+1}, using only stdlib hmac/hashlib.
No Rust, no crates. Cross-checks src/crypto.rs::RatchetState::derive_next_ms.

  IKM      = HKDF-Expand-SHA512(PRK=MS_e, info=INFO("ratchet"), L=32)
  MS_{e+1} = HKDF-Extract-SHA512(salt=TH ‖ u16(e+1), IKM)

INFO("ratchet") epoch field is e+1 (architecture §9.6 addendum).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from pathlib import Path


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha512).digest()  # 64 B


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    hash_len = 64
    n = (length + hash_len - 1) // hash_len
    okm = b""
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
    return okm[:length]


def make_info(label: str, hop_index: int, epoch: int, th: bytes) -> bytes:
    # "zero/v3.0/" ‖ label ‖ 0x00 ‖ u8(hop) ‖ u16(epoch BE) ‖ TH
    return b"zero/v3.0/" + label.encode() + b"\x00" + bytes([hop_index]) + struct.pack(">H", epoch) + th


# Deterministic fixtures
MS_E = bytes(range(64))          # 0x00..0x3f
TH = bytes([0xA5] * 32)
HOP_INDEX = 2
EPOCH = 0                        # e; derive toward e+1 = 1
NEXT_EPOCH = EPOCH + 1

INFO = make_info("ratchet", HOP_INDEX, NEXT_EPOCH, TH)
IKM = hkdf_expand(MS_E, INFO, 32)
SALT = TH + struct.pack(">H", NEXT_EPOCH)
MS_NEXT = hkdf_extract(SALT, IKM)

assert len(IKM) == 32 and len(MS_NEXT) == 64 and len(SALT) == 34

out = {
    "_meta": {
        "spec": "architecture §9.6 Rekey ratchet",
        "generator": "tools/gen-ratchet-vectors.py",
        "backends": ["hmac.HMAC(SHA-512)", "hashlib"],
        "note": "INFO epoch = e+1 (addendum); salt = TH ‖ u16(e+1)",
    },
    "MS_e": MS_E.hex(),
    "TH": TH.hex(),
    "hop_index": HOP_INDEX,
    "epoch": EPOCH,
    "next_epoch": NEXT_EPOCH,
    "INFO": INFO.hex(),
    "IKM": IKM.hex(),
    "salt": SALT.hex(),
    "MS_e_plus_1": MS_NEXT.hex(),
}

dest = Path(__file__).resolve().parents[1] / "spec" / "vectors" / "ratchet.json"
dest.write_text(json.dumps(out, indent=2) + "\n")

print("=== raw ratchet step (independent Python) ===")
print(f"MS_e        = {MS_E.hex()}")
print(f"TH          = {TH.hex()}")
print(f"hop_index   = {HOP_INDEX}")
print(f"epoch e     = {EPOCH}")
print(f"next_epoch  = {NEXT_EPOCH}")
print(f"INFO        = {INFO.hex()}")
print(f"IKM (32)    = {IKM.hex()}")
print(f"salt (34)   = {SALT.hex()}")
print(f"MS_{{e+1}}   = {MS_NEXT.hex()}")
print(f"wrote {dest}")
