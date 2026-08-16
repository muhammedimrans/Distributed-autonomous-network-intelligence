#!/usr/bin/env python3
"""
tools/gen-cookie-vectors.py

Generates spec/vectors/cookie.json — RETRY cookie computation vectors for
Zero Protocol v3.  Implements spec/handshake.md §8 exactly.

Usage (from repository root):
    python3 tools/gen-cookie-vectors.py

Dependencies: stdlib only (hashlib, json, os, socket, struct, sys).
"""

import hashlib
import json
import os
import socket
import struct
import sys

# ---------------------------------------------------------------------------
# src_ip serialization — read this before verifying by hand
# ---------------------------------------------------------------------------
#
# The spec writes:
#   cookie = BLAKE2b-128(K_cookie ‖ src_ip ‖ src_port ‖ u32(time_slot))
#
# No length prefix appears on any field.  No-length-prefix concatenation is
# only unambiguous when every field is fixed-length.  For an IPv4 address
# there are two candidates:
#
#   (a) 4-byte packed binary — socket.inet_aton("203.0.113.7") → cb 00 71 07
#       Fixed-length.  The form used in every network protocol and relay-cookie
#       scheme (Tor, WireGuard) for exactly this reason.
#
#   (b) ASCII string — b"203.0.113.7" → 11 bytes (or 7 for "10.0.0.1")
#       Variable-length.  Requires a length prefix to be unambiguous; the spec
#       has none.
#
# This script uses (a): 4-byte packed IPv4 (socket.inet_aton / inet_pton
# AF_INET), big-endian network byte order.  The spec's no-length-prefix
# formulation is correct only with this choice.
#
# src_port:   u16 big-endian (2 bytes) — consistent with spec's global big-endian rule.
# time_slot:  u32 big-endian (4 bytes) — consistent with spec's u32(time_slot) notation.
# K_cookie:   32 bytes (spec/handshake.md §8 fix: "K_cookie is 32 bytes, CSPRNG-generated").
# BLAKE2b-128: BLAKE2b with digest_size=16 (128 bits).
#
# Total input to BLAKE2b: 32 + 4 + 2 + 4 = 42 bytes → 16-byte cookie.
#
# IPv6 source addresses are out of scope for this vector; IPv6 serialization
# (16-byte packed binary, AF_INET6) is explicitly deferred — see spec/handshake.md §8.

# ---------------------------------------------------------------------------
# Cookie computation — spec/handshake.md §8
# ---------------------------------------------------------------------------

def compute_cookie(
    k_cookie:  bytes,   # 32 bytes
    src_ip:    str,     # IPv4 dotted-decimal — serialized as 4-byte packed binary
    src_port:  int,     # u16
    time_slot: int,     # u32
) -> bytes:
    """
    cookie = BLAKE2b-128(K_cookie ‖ src_ip ‖ src_port ‖ u32(time_slot))

    src_ip:    4-byte packed IPv4 (socket.inet_aton) — fixed-length, see module header.
    src_port:  u16 big-endian.
    time_slot: u32 big-endian.
    Output:    16 bytes (BLAKE2b-128).
    """
    ip_bytes   = socket.inet_aton(src_ip)       # 4 bytes, packed network order
    port_bytes = struct.pack(">H", src_port)    # 2 bytes, u16 big-endian
    slot_bytes = struct.pack(">I", time_slot)   # 4 bytes, u32 big-endian

    msg = k_cookie + ip_bytes + port_bytes + slot_bytes
    assert len(msg) == 42, f"expected 42-byte input, got {len(msg)}"
    return hashlib.blake2b(msg, digest_size=16).digest()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:

    # -----------------------------------------------------------------------
    # Fixed inputs
    # -----------------------------------------------------------------------

    # K_cookie: 32 bytes, CSPRNG-generated (spec §8 as amended).
    K_cookie = os.urandom(32)

    # src_ip: RFC 5737 TEST-NET-3 documentation range (203.0.113.0/24).
    # Not a real routable address — safe to commit in a test vector.
    src_ip = "203.0.113.7"

    # src_port: arbitrary u16, representative of a typical ephemeral port.
    src_port = 51820

    # time_slot: arbitrary u32, representative of a real slot counter value.
    time_slot = 0x0A1B2C3D

    # -----------------------------------------------------------------------
    # Cookie 1 — base case
    # -----------------------------------------------------------------------
    cookie_1 = compute_cookie(K_cookie, src_ip, src_port, time_slot)
    assert len(cookie_1) == 16

    # -----------------------------------------------------------------------
    # Cookie 2 — time_slot + 1 (next rotation window)
    #
    # Spec §8: relay MUST accept cookies computed against the current time slot
    # AND the immediately preceding one.  Both are valid during the grace window,
    # but they MUST produce different cookie values — otherwise an attacker who
    # captures a cookie can replay it into the next slot without detection.
    # -----------------------------------------------------------------------
    time_slot_next = time_slot + 1
    cookie_2 = compute_cookie(K_cookie, src_ip, src_port, time_slot_next)
    assert len(cookie_2) == 16
    if cookie_1 == cookie_2:
        print("cookie_1 == cookie_2 (time_slot+1): FAIL")
        sys.exit(1)

    # -----------------------------------------------------------------------
    # Cookie 3 — src_port + 1, everything else identical to cookie_1
    #
    # Demonstrates per-source unforgeability: a cookie issued to one
    # (src_ip, src_port) cannot be replayed from a different (src_ip, src_port).
    # The relay recomputes the cookie from the *observed* src_ip and src_port
    # at receive time; an attacker spoofing from a different port gets a
    # different expected cookie and cannot pass verification.
    # -----------------------------------------------------------------------
    src_port_alt = src_port + 1    # still a valid u16
    cookie_3 = compute_cookie(K_cookie, src_ip, src_port_alt, time_slot)
    assert len(cookie_3) == 16
    if cookie_1 == cookie_3:
        print("cookie_1 == cookie_3 (src_port+1): FAIL")
        sys.exit(1)

    # -----------------------------------------------------------------------
    # JSON output
    # -----------------------------------------------------------------------
    vector = {
        "_spec": "spec/handshake.md §8",
        "_note": (
            "src_ip is serialized as 4-byte packed IPv4 (socket.inet_aton / "
            "inet_pton AF_INET — cb 00 71 07 for 203.0.113.7), NOT as the ASCII "
            "string. The spec's no-length-prefix concatenation requires fixed-length "
            "encoding for every field; packed binary is the only fixed-length IPv4 "
            "form. src_port is u16 big-endian (2 bytes). time_slot is u32 big-endian "
            "(4 bytes). K_cookie is 32 bytes, CSPRNG-generated (spec §8). "
            "Total BLAKE2b input: 32+4+2+4 = 42 bytes → 16-byte cookie. "
            "src_ip is from RFC 5737 TEST-NET-3 (203.0.113.0/24) — documentation "
            "range, not a real routable address."
        ),
        "K_cookie":      K_cookie.hex(),
        "src_ip":        src_ip,
        "src_ip_bytes":  socket.inet_aton(src_ip).hex(),
        "src_port":      src_port,
        "time_slot":     time_slot,
        "cookie_1": {
            "_desc":  "base case: K_cookie, src_ip, src_port, time_slot",
            "cookie": cookie_1.hex(),
        },
        "cookie_2": {
            "_desc":     "time_slot+1: next rotation window — must differ from cookie_1",
            "time_slot": time_slot_next,
            "cookie":    cookie_2.hex(),
        },
        "cookie_3": {
            "_desc":    "src_port+1: different source port — must differ from cookie_1",
            "src_port": src_port_alt,
            "cookie":   cookie_3.hex(),
        },
    }

    out_path = "spec/vectors/cookie.json"
    with open(out_path, "w") as f:
        json.dump(vector, f, indent=2)
        f.write("\n")

    # -----------------------------------------------------------------------
    # Stdout: labeled inputs, byte encodings, outputs, explicit assertions
    # -----------------------------------------------------------------------
    print(f"Written: {out_path}")
    print()
    print(f"K_cookie  : {K_cookie.hex()}")
    print(f"src_ip    : {src_ip}")
    print(f"           → {socket.inet_aton(src_ip).hex()} (4-byte packed IPv4, big-endian)")
    print(f"src_port  : {src_port}")
    print(f"           → {struct.pack('>H', src_port).hex()} (u16 big-endian)")
    print(f"time_slot : 0x{time_slot:08x}")
    print(f"           → {struct.pack('>I', time_slot).hex()} (u32 big-endian)")
    print()
    print(f"cookie_1 (base, time_slot=0x{time_slot:08x}, src_port={src_port}):")
    print(f"  {cookie_1.hex()}")
    print(f"cookie_2 (time_slot+1=0x{time_slot_next:08x}, src_port={src_port}):")
    print(f"  {cookie_2.hex()}")
    print(f"cookie_3 (time_slot=0x{time_slot:08x}, src_port+1={src_port_alt}):")
    print(f"  {cookie_3.hex()}")
    print()
    if cookie_1 != cookie_2:
        print("cookie_1 != cookie_2 (time_slot+1 differs): PASS")
    else:
        print("cookie_1 == cookie_2 (time_slot+1 differs): FAIL")
        sys.exit(1)
    if cookie_1 != cookie_3:
        print("cookie_1 != cookie_3 (src_port+1 differs):  PASS")
    else:
        print("cookie_1 == cookie_3 (src_port+1 differs):  FAIL")
        sys.exit(1)


if __name__ == "__main__":
    main()
