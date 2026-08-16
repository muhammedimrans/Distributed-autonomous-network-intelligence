#!/usr/bin/env python3
"""
Independent generator for spec/vectors/redundancy_check.json.

Uses hashlib.blake2b directly — no Rust, no crate code.  Provides an
independent cross-check of compute_check() in src/onion_fwd.rs.

Formula (§9.4):
  check = Blake2bMac-8( key = K_fwd[h-1],
                        msg = T(h-1) || u16(inner_len) || ip_packet )
  T(h-1) = u8(direction) || u8(hop_index) || u16(epoch) || u64(sequence)
  All integers big-endian (spec §0).

Keyed, not concatenated-then-hashed: an unkeyed Blake2b<U8> over
K_fwd[h-1] || T || ... would be forgeable by anyone holding those same
public/observable inputs, since it doesn't require possessing K_fwd[h-1]
as an actual secret to reproduce.  Keyed MAC is required for `check` to
mean anything as tamper detection.
"""

import hashlib
import json
import struct
import sys


def build_tweak(direction: int, hop_index: int, epoch: int, sequence: int) -> bytes:
    return bytes([direction, hop_index]) + struct.pack(">HQ", epoch, sequence)


def compute_check(
    key: bytes,
    direction: int,
    hop_index: int,
    epoch: int,
    sequence: int,
    inner_len: int,
    ip_packet: bytes,
) -> bytes:
    tweak = build_tweak(direction, hop_index, epoch, sequence)
    msg   = tweak + struct.pack(">H", inner_len) + ip_packet
    h     = hashlib.blake2b(key=key, digest_size=8)
    h.update(msg)
    return h.digest()


KEY_A = bytes(range(32))        # 0x00..0x1f — same as TEST_KEY in Rust tests
KEY_B = bytes([0x20] * 32)     # distinct from KEY_A: proves key independence
KEY_C = bytes([0x42] * 32)     # third distinct key

CASES = [
    {
        "_note":     "Baseline: direction=0 hop=0 epoch=1 seq=1, 20-byte ip_packet.",
        "direction": 0,
        "hop_index": 0,
        "epoch":     1,
        "sequence":  1,
        "key":       KEY_A,
        "inner_len": 20,
        "ip_packet": bytes([0xAA] * 20),
    },
    {
        "_note":     "Different tweak — direction=1 hop=2 epoch=3 seq=4.",
        "direction": 1,
        "hop_index": 2,
        "epoch":     3,
        "sequence":  4,
        "key":       KEY_A,
        "inner_len": 4,
        "ip_packet": bytes.fromhex("cafebabe"),
    },
    {
        "_note":     "KEY_B — same message as case 0, different key.  check MUST differ.",
        "direction": 0,
        "hop_index": 0,
        "epoch":     1,
        "sequence":  1,
        "key":       KEY_B,
        "inner_len": 20,
        "ip_packet": bytes([0xAA] * 20),
    },
    {
        "_note":     "KEY_C — same message as case 0, third key.  check MUST differ from cases 0 and 2.",
        "direction": 0,
        "hop_index": 0,
        "epoch":     1,
        "sequence":  1,
        "key":       KEY_C,
        "inner_len": 20,
        "ip_packet": bytes([0xAA] * 20),
    },
]


def make_entry(c: dict) -> dict:
    tag = compute_check(
        c["key"],
        c["direction"], c["hop_index"],
        c["epoch"],     c["sequence"],
        c["inner_len"], c["ip_packet"],
    )
    return {
        "_note":     c["_note"],
        "direction": c["direction"],
        "hop_index": c["hop_index"],
        "epoch":     c["epoch"],
        "sequence":  c["sequence"],
        "key":       c["key"].hex(),
        "inner_len": c["inner_len"],
        "ip_packet": c["ip_packet"].hex(),
        "check":     tag.hex(),
    }


entries = [make_entry(c) for c in CASES]

# Key-differentiation assertion: cases 0/2/3 share the same message but
# different keys — all three check values must be distinct.
same_msg_checks = [entries[0]["check"], entries[2]["check"], entries[3]["check"]]
assert len(set(same_msg_checks)) == 3, (
    "BUG: same-message, different-key entries produced a duplicate check value"
)

OUT = "spec/vectors/redundancy_check.json"
with open(OUT, "w") as f:
    json.dump(entries, f, indent=2)
    f.write("\n")

print(f"Wrote {OUT}  ({len(entries)} entries)")
for e in entries:
    print(
        f"  dir={e['direction']} hop={e['hop_index']} "
        f"epoch={e['epoch']} seq={e['sequence']} "
        f"key={e['key'][:8]}...  check={e['check']}"
    )

# Emit the key-differentiation check result explicitly.
print("\nKey-differentiation assertion: PASSED")
print(f"  case-0 (KEY_A): {same_msg_checks[0]}")
print(f"  case-2 (KEY_B): {same_msg_checks[1]}")
print(f"  case-3 (KEY_C): {same_msg_checks[2]}")
