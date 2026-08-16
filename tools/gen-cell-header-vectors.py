#!/usr/bin/env python3
"""
Independent generator for spec/vectors/cell_header.json — spec/wire.md §2.

header_mac = Blake2b-64 keyed with K_hdr, over:
  transport_header[0..8]  (version ‖ packet_type ‖ flags ‖ reserved)
  ‖ routing_header[0..24] (cid ‖ sequence ‖ epoch ‖ reserved)

Uses only hashlib.blake2b — no Rust, no crates.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path


def build_transport_prefix(version: int, packet_type: int, flags: int, reserved: int) -> bytes:
    """First 8 bytes of the transport header (MAC covers these, not the MAC itself)."""
    return bytes([version, packet_type]) + struct.pack(">HI", flags, reserved)


def build_routing(cid: bytes, sequence: int, epoch: int, reserved6: bytes = b"\x00" * 6) -> bytes:
    assert len(cid) == 8 and len(reserved6) == 6
    return cid + struct.pack(">QH", sequence, epoch) + reserved6


def compute_header_mac(k_hdr: bytes, transport_prefix8: bytes, routing24: bytes) -> bytes:
    assert len(k_hdr) == 32 and len(transport_prefix8) == 8 and len(routing24) == 24
    msg = transport_prefix8 + routing24
    return hashlib.blake2b(msg, digest_size=8, key=k_hdr).digest()


K_A = bytes(range(32))
K_B = bytes([0x20] * 32)

# Baseline cell headers
VERSION = 0x30
TYPE_DATA = 0x03
FLAGS = 0x0000
RESERVED_U32 = 0
CID = bytes.fromhex("0102030405060708")
SEQUENCE = 1
EPOCH = 1

prefix = build_transport_prefix(VERSION, TYPE_DATA, FLAGS, RESERVED_U32)
routing = build_routing(CID, SEQUENCE, EPOCH)
mac_a = compute_header_mac(K_A, prefix, routing)
mac_b = compute_header_mac(K_B, prefix, routing)  # same header, different key

# Same key, different packet_type
prefix_ext = build_transport_prefix(VERSION, 0x02, FLAGS, RESERVED_U32)  # EXTEND
mac_type = compute_header_mac(K_A, prefix_ext, routing)

# Same key, different flags (cover bit)
prefix_flags = build_transport_prefix(VERSION, TYPE_DATA, 0x0002, RESERVED_U32)
mac_flags = compute_header_mac(K_A, prefix_flags, routing)

# Same key, different routing sequence
routing_seq = build_routing(CID, 99, EPOCH)
mac_seq = compute_header_mac(K_A, prefix, routing_seq)

assert mac_a != mac_b, "key-changes-mac must differ"
assert mac_a != mac_type, "packet_type change must differ"
assert mac_a != mac_flags, "flags change must differ"
assert mac_a != mac_seq, "sequence change must differ"

cases = [
    {
        "name": "baseline",
        "k_hdr": K_A.hex(),
        "transport_prefix": prefix.hex(),
        "routing_header": routing.hex(),
        "version": VERSION,
        "packet_type": TYPE_DATA,
        "flags": FLAGS,
        "reserved_u32": RESERVED_U32,
        "cid": CID.hex(),
        "sequence": SEQUENCE,
        "epoch": EPOCH,
        "header_mac": mac_a.hex(),
        "_note": "DATA cell, K_A, seq=1 epoch=1",
    },
    {
        "name": "key_changes_mac",
        "k_hdr": K_B.hex(),
        "transport_prefix": prefix.hex(),
        "routing_header": routing.hex(),
        "header_mac": mac_b.hex(),
        "differs_from": "baseline",
        "_note": "Identical header bytes as baseline; only K_hdr differs. MAC MUST differ.",
    },
    {
        "name": "header_changes_mac_packet_type",
        "k_hdr": K_A.hex(),
        "transport_prefix": prefix_ext.hex(),
        "routing_header": routing.hex(),
        "packet_type": 0x02,
        "header_mac": mac_type.hex(),
        "differs_from": "baseline",
        "_note": "Same K_hdr as baseline; packet_type DATA→EXTEND. MAC MUST differ.",
    },
    {
        "name": "header_changes_mac_flags",
        "k_hdr": K_A.hex(),
        "transport_prefix": prefix_flags.hex(),
        "routing_header": routing.hex(),
        "flags": 0x0002,
        "header_mac": mac_flags.hex(),
        "differs_from": "baseline",
        "_note": "Same K_hdr; flags cover-bit set. MAC MUST differ.",
    },
    {
        "name": "header_changes_mac_sequence",
        "k_hdr": K_A.hex(),
        "transport_prefix": prefix.hex(),
        "routing_header": routing_seq.hex(),
        "sequence": 99,
        "header_mac": mac_seq.hex(),
        "differs_from": "baseline",
        "_note": "Same K_hdr; sequence 1→99. MAC MUST differ.",
    },
]

out = {
    "_meta": {
        "spec": "spec/wire.md §2 header_mac",
        "generator": "tools/gen-cell-header-vectors.py",
        "mac": "Blake2b-64 keyed (hashlib.blake2b digest_size=8 key=K_hdr)",
        "covered": "transport[0..8] ‖ routing[0..24]",
    },
    "cases": cases,
}

dest = Path(__file__).resolve().parents[1] / "spec" / "vectors" / "cell_header.json"
dest.write_text(json.dumps(out, indent=2) + "\n")

print("=== raw cell_header vector generation ===")
for c in cases:
    print(f"PASS name={c['name']}")
    print(f"  k_hdr     = {c['k_hdr'][:16]}… ({len(c['k_hdr'])//2} B)" if len(c['k_hdr']) > 16 else f"  k_hdr = {c['k_hdr']}")
    print(f"  prefix8   = {c['transport_prefix']}")
    print(f"  routing24 = {c['routing_header']}")
    print(f"  header_mac= {c['header_mac']}")
print(f"wrote {dest} ({len(cases)} cases)")
print("key_changes_mac differs from baseline:", mac_a.hex() != mac_b.hex())
print("packet_type change differs:", mac_a.hex() != mac_type.hex())
print("flags change differs:", mac_a.hex() != mac_flags.hex())
print("sequence change differs:", mac_a.hex() != mac_seq.hex())
