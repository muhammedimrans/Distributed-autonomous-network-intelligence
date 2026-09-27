#!/usr/bin/env python3
"""
Independent generator for spec/vectors/circuit_control.json —
spec/wire.md §5.7 (DESTROY), §5.9 (PADDING), §5.10 (LOOP); ADR 0038.

Uses only the Python standard library (hashlib.blake2b), no Rust code.

  DESTROY header_mac = BLAKE2b-64(key = K_hdr,
                                  transport[0..8] ‖ routing[0..24])
  padding check      = BLAKE2b-64(key = K_pad, T ‖ u16(0))
      T (forward)    = u8(0x00) ‖ u8(0) ‖ u16(epoch) ‖ u64(seq)
      T (backward)   = u8(0x01) ‖ u8(0) ‖ u16(epoch) ‖ u64(seq)
  padding plaintext  = u16(0) ‖ u16(0x0001) ‖ u32(0) ‖ check ‖ 1264 x 0x00
  loop_id            = BLAKE2b-128(key = K_loop, u64(counter))
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path


def tweak(direction: int, hop: int, epoch: int, seq: int) -> bytes:
    return struct.pack(">BBHQ", direction, hop, epoch, seq)


def destroy_mac(k_hdr: bytes, cid: bytes, seq: int, epoch: int) -> tuple[bytes, bytes]:
    transport8 = bytes([0x30, 0x05]) + struct.pack(">HI", 0, 0)
    routing24 = cid + struct.pack(">QH", seq, epoch) + b"\x00" * 6
    mac = hashlib.blake2b(transport8 + routing24, digest_size=8, key=k_hdr).digest()
    return transport8 + routing24, mac


def pad_check(k_pad: bytes, t: bytes) -> bytes:
    return hashlib.blake2b(t + struct.pack(">H", 0), digest_size=8, key=k_pad).digest()


def pad_plaintext(check: bytes) -> bytes:
    return struct.pack(">HHI", 0, 0x0001, 0) + check + b"\x00" * 1264


def loop_id(k_loop: bytes, counter: int) -> bytes:
    return hashlib.blake2b(struct.pack(">Q", counter), digest_size=16, key=k_loop).digest()


def main() -> None:
    k_hdr = bytes(range(32))
    k_pad = bytes([0x5A] * 32)
    k_loop = bytes(range(0x40, 0x60))
    cid = bytes.fromhex("0102030405060708")

    hdr_bytes, mac = destroy_mac(k_hdr, cid, 7, 3)
    t_fwd = tweak(0x00, 0, 2, 41)
    t_bwd = tweak(0x01, 0, 2, 41)
    c_fwd = pad_check(k_pad, t_fwd)
    c_bwd = pad_check(k_pad, t_bwd)
    assert c_fwd != c_bwd, "direction must separate padding checks"

    out = {
        "_meta": {
            "spec": "spec/wire.md §5.7, §5.9, §5.10 (ADR 0038)",
            "generator": "tools/gen-circuit-control-vectors.py",
            "backends": ["hashlib.blake2b"],
        },
        "destroy": {
            "K_hdr": k_hdr.hex(),
            "cid": cid.hex(),
            "sequence": 7,
            "epoch": 3,
            "mac_input": hdr_bytes.hex(),
            "header_mac": mac.hex(),
        },
        "padding": {
            "K_pad": k_pad.hex(),
            "epoch": 2,
            "sequence": 41,
            "forward_tweak": t_fwd.hex(),
            "forward_check": c_fwd.hex(),
            "forward_plaintext_prefix": pad_plaintext(c_fwd)[:16].hex(),
            "backward_tweak": t_bwd.hex(),
            "backward_check": c_bwd.hex(),
            "plaintext_len": len(pad_plaintext(c_fwd)),
        },
        "loop": {
            "K_loop": k_loop.hex(),
            "counter_0": {"counter": 0, "loop_id": loop_id(k_loop, 0).hex()},
            "counter_1": {"counter": 1, "loop_id": loop_id(k_loop, 1).hex()},
        },
    }
    path = Path(__file__).resolve().parent.parent / "spec" / "vectors" / "circuit_control.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
