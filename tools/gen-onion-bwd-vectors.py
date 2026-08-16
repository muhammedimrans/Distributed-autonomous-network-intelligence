#!/usr/bin/env python3
"""
Independent generator for spec/vectors/onion_bwd.json.

Cross-checks src/onion_bwd.rs (§9.3) using:
  - cryptography ChaCha20 (stream XOR layers)
  - PyNaCl XChaCha20-Poly1305 (exit AEAD)

No Rust code is imported. If this file and the Rust tests disagree,
the Rust has a bug (or this generator does — investigate both).

Layout (architecture §9.3 + cell geometry from spec/wire.md):

  After all ChaCha20 layers peeled, CELL_PAYLOAD_LEN = 1280:
      [0..24)    nonce192 (CSPRNG, carried in the cell)
      [24..1280) XChaCha20-Poly1305 ciphertext (plaintext ‖ 16-byte tag)

  AEAD plaintext (1240 B) = ip_packet ‖ redundancy:
      [0..n)           ip_packet
      [n..1224)        zero padding
      [1224..1240)     16-byte redundancy header
                       (inner_len, flags, segment_id, check=0)

  N(i) = u8(0x01) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence)   # 12 B
  L_i  = ChaCha20(K_bwd[i], N(i)) ⊕ L_{i+1}
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt,
)

CELL_PAYLOAD_LEN = 1280
EXIT_NONCE_LEN = 24
AEAD_TAG_LEN = 16
AEAD_PT_LEN = CELL_PAYLOAD_LEN - EXIT_NONCE_LEN - AEAD_TAG_LEN  # 1240
IP_AREA_LEN = AEAD_PT_LEN - 16  # 1224
MAX_BWD_IP_LEN = 1220  # architecture §10.1 inner MTU
DIRECTION_BACKWARD = 0x01


def build_nonce(hop_index: int, epoch: int, sequence: int) -> bytes:
    """N(i) = u8(0x01) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence)."""
    return bytes([DIRECTION_BACKWARD, hop_index]) + struct.pack(">HQ", epoch, sequence)


def serialize_redundancy_header(inner_len: int, flags: int, segment_id: int) -> bytes:
    """16-byte trailer: inner_len ‖ flags ‖ segment_id ‖ check(zeros)."""
    return struct.pack(">HHI", inner_len, flags, segment_id) + bytes(8)


def build_aead_plaintext(ip_packet: bytes, flags: int, segment_id: int) -> bytes:
    if len(ip_packet) > MAX_BWD_IP_LEN:
        raise ValueError(f"ip_packet too long: {len(ip_packet)} > {MAX_BWD_IP_LEN}")
    pt = bytearray(AEAD_PT_LEN)
    pt[: len(ip_packet)] = ip_packet
    # zeros already fill [n..1224)
    pt[IP_AREA_LEN:] = serialize_redundancy_header(len(ip_packet), flags, segment_id)
    return bytes(pt)


def exit_seal(k_e2e: bytes, nonce192: bytes, ip_packet: bytes, flags: int, segment_id: int) -> bytes:
    assert len(k_e2e) == 32 and len(nonce192) == 24
    pt = build_aead_plaintext(ip_packet, flags, segment_id)
    ct = crypto_aead_xchacha20poly1305_ietf_encrypt(pt, None, nonce192, k_e2e)
    assert len(ct) == AEAD_PT_LEN + AEAD_TAG_LEN
    return nonce192 + ct


def exit_open(k_e2e: bytes, buf: bytes) -> tuple[int, int, int, bytes]:
    """Return (inner_len, flags, segment_id, ip_packet)."""
    assert len(buf) == CELL_PAYLOAD_LEN
    nonce = buf[:EXIT_NONCE_LEN]
    ct = buf[EXIT_NONCE_LEN:]
    pt = crypto_aead_xchacha20poly1305_ietf_decrypt(ct, None, nonce, k_e2e)
    assert len(pt) == AEAD_PT_LEN
    hdr = pt[IP_AREA_LEN:]
    inner_len, flags, segment_id = struct.unpack(">HHI", hdr[:8])
    if inner_len > MAX_BWD_IP_LEN:
        raise ValueError("inner_len out of bounds")
    if any(pt[inner_len:IP_AREA_LEN]):
        raise ValueError("non-zero padding")
    return inner_len, flags, segment_id, pt[:inner_len]


def chacha20_xor(key: bytes, nonce12: bytes, buf: bytearray) -> None:
    """Apply RFC 8439 ChaCha20 keystream in place (counter = 0)."""
    # cryptography wants 16-byte nonce = counter_be32 ‖ nonce96
    full_nonce = (0).to_bytes(4, "big") + nonce12
    cipher = Cipher(algorithms.ChaCha20(key, full_nonce), mode=None)
    enc = cipher.encryptor()
    ks = enc.update(bytes(len(buf))) + enc.finalize()
    for i, b in enumerate(ks):
        buf[i] ^= b


def apply_layer(key: bytes, hop_index: int, epoch: int, sequence: int, buf: bytearray) -> None:
    assert len(buf) == CELL_PAYLOAD_LEN
    chacha20_xor(key, build_nonce(hop_index, epoch, sequence), buf)


def b(hexstr: str) -> bytes:
    return bytes.fromhex(hexstr)


# Deterministic fixtures (not CSPRNG — vectors must be reproducible).
K_E2E = bytes(range(32))
K_BWD = [
    bytes([0x10] * 32),
    bytes([0x20] * 32),
    bytes([0x30] * 32),
]
NONCE192 = bytes(range(24))
IP_SMALL = bytes.fromhex("45000028000100004011abcd7f00000108080808")  # 20 B fake IPv4 hdr-ish
IP_MAX = bytes([0xAB] * MAX_BWD_IP_LEN)

CASES = []

# --- Case 0: exit seal only (no hop layers) ---
inner0 = exit_seal(K_E2E, NONCE192, IP_SMALL, flags=0, segment_id=0)
ilen, flags, seg, ip = exit_open(K_E2E, inner0)
assert ip == IP_SMALL and ilen == len(IP_SMALL)
CASES.append(
    {
        "name": "exit_seal_open_roundtrip_small",
        "k_e2e": K_E2E.hex(),
        "nonce192": NONCE192.hex(),
        "flags": 0,
        "segment_id": 0,
        "ip_packet": IP_SMALL.hex(),
        "inner": inner0.hex(),
    }
)

# --- Case 1: three-hop backward path ---
epoch, sequence = 1, 42
inner = bytearray(exit_seal(K_E2E, NONCE192, IP_SMALL, flags=0x0004, segment_id=0xDEADBEEF))
# Exit is hop 2 (h-1 = 2 for h=3); apply layers exit→guard: hop 2, then 1, then 0
for hop in (2, 1, 0):
    apply_layer(K_BWD[hop], hop, epoch, sequence, inner)
wire = bytes(inner)

# Client peels guard→exit: hop 0, 1, 2
peeled = bytearray(wire)
for hop in (0, 1, 2):
    apply_layer(K_BWD[hop], hop, epoch, sequence, peeled)
ilen, flags, seg, ip = exit_open(K_E2E, bytes(peeled))
assert ip == IP_SMALL and flags == 0x0004 and seg == 0xDEADBEEF

CASES.append(
    {
        "name": "three_hop_backward_roundtrip",
        "k_e2e": K_E2E.hex(),
        "k_bwd": [k.hex() for k in K_BWD],
        "nonce192": NONCE192.hex(),
        "epoch": epoch,
        "sequence": sequence,
        "flags": 0x0004,
        "segment_id": 0xDEADBEEF,
        "ip_packet": IP_SMALL.hex(),
        "wire_after_all_layers": wire.hex(),
        "N": [build_nonce(h, epoch, sequence).hex() for h in range(3)],
    }
)

# --- Case 2: max-size IP packet ---
inner_max = exit_seal(K_E2E, NONCE192, IP_MAX, flags=0, segment_id=1)
ilen, _, _, ip = exit_open(K_E2E, inner_max)
assert ip == IP_MAX
CASES.append(
    {
        "name": "exit_seal_max_ip",
        "k_e2e": K_E2E.hex(),
        "nonce192": NONCE192.hex(),
        "flags": 0,
        "segment_id": 1,
        "ip_packet": IP_MAX.hex(),
        "inner": inner_max.hex(),
    }
)

# --- Case 3: layer is involution (apply twice = identity) ---
buf = bytearray(exit_seal(K_E2E, NONCE192, IP_SMALL, 0, 0))
before = bytes(buf)
apply_layer(K_BWD[0], 0, 7, 99, buf)
mid = bytes(buf)
apply_layer(K_BWD[0], 0, 7, 99, buf)
assert bytes(buf) == before
CASES.append(
    {
        "name": "layer_involution",
        "k_bwd0": K_BWD[0].hex(),
        "hop_index": 0,
        "epoch": 7,
        "sequence": 99,
        "before": before.hex(),
        "after_one_apply": mid.hex(),
    }
)

# --- Case 4: N(i) construction ---
CASES.append(
    {
        "name": "nonce_construction",
        "vectors": [
            {
                "hop_index": 0,
                "epoch": 0,
                "sequence": 0,
                "N": build_nonce(0, 0, 0).hex(),
            },
            {
                "hop_index": 2,
                "epoch": 0x0102,
                "sequence": 0x0102030405060708,
                "N": build_nonce(2, 0x0102, 0x0102030405060708).hex(),
            },
        ],
    }
)

out = {
    "_meta": {
        "spec": "architecture §9.3 Backward onion",
        "cell_payload_len": CELL_PAYLOAD_LEN,
        "exit_nonce_len": EXIT_NONCE_LEN,
        "aead_pt_len": AEAD_PT_LEN,
        "max_bwd_ip_len": MAX_BWD_IP_LEN,
        "generator": "tools/gen-onion-bwd-vectors.py",
        "backends": ["cryptography.ChaCha20", "PyNaCl XChaCha20-Poly1305"],
    },
    "cases": CASES,
}

dest = Path(__file__).resolve().parents[1] / "spec" / "vectors" / "onion_bwd.json"
dest.write_text(json.dumps(out, indent=2) + "\n")
print(f"wrote {dest} ({len(CASES)} cases)", file=sys.stderr)
