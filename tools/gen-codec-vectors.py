#!/usr/bin/env python3
"""
Generate spec/vectors/handshake_codec.json from spec/handshake.md §3, §4, §8.

stdlib struct.pack only. No crypto. No Rust-derived code.
Every offset is taken verbatim from the spec table.
"""

import json
import struct
import sys
from pathlib import Path

CELL_PAYLOAD_LEN = 1280

# spec/handshake.md §3 — CREATE/EXTEND field layout
CREATE_OFFSETS = {
    "msg_type":          (0,       1),   # u8
    "protocol_version":  (1,       2),   # u16 BE
    "suite_id":          (3,       2),   # u16 BE
    "capability_bitmap": (5,       4),   # u32 BE
    "client_x25519_pk":  (9,      32),   # [u8;32]
    "client_mlkem_ek":   (41,   1184),   # [u8;1184]
    "retry_cookie":      (1225,   16),   # [u8;16]
    "padding":           (1241,   39),   # [u8;39]
}

# spec/handshake.md §4 — CREATED/EXTENDED field layout
CREATED_OFFSETS = {
    "msg_type":          (0,       1),   # u8
    "protocol_version":  (1,       2),   # u16 BE
    "suite_id":          (3,       2),   # u16 BE
    "capability_bitmap": (5,       4),   # u32 BE
    "relay_x25519_pk":   (9,      32),   # [u8;32]
    "relay_mlkem_ct":    (41,   1088),   # [u8;1088]
    "auth_tag":          (1129,   32),   # [u8;32]
    "padding":           (1161,  119),   # [u8;119]
}

# spec/handshake.md §8 — RETRY field layout
RETRY_OFFSETS = {
    "msg_type": (0,      1),  # u8 (must be 0x08)
    "cookie":   (1,     16),  # [u8;16]
    "padding":  (17,  1263),  # [u8;1263]
}


def verify_layout(offsets: dict, total: int, name: str) -> None:
    """Assert the offset table covers [0, total) with no gaps or overlaps."""
    sorted_fields = sorted(offsets.values(), key=lambda t: t[0])
    pos = 0
    for offset, size in sorted_fields:
        assert offset == pos, (
            f"{name}: gap before offset {offset}, expected {pos}"
        )
        pos += size
    assert pos == total, (
        f"{name}: total {pos} != expected {total}"
    )


verify_layout(CREATE_OFFSETS,  CELL_PAYLOAD_LEN, "CREATE")
verify_layout(CREATED_OFFSETS, CELL_PAYLOAD_LEN, "CREATED")
verify_layout(RETRY_OFFSETS,   CELL_PAYLOAD_LEN, "RETRY")


def build_create() -> tuple[dict, bytes]:
    """One CREATE example with arbitrary distinct non-zero field values."""
    msg_type          = 0x01
    protocol_version  = 0x0300
    suite_id          = 0x0001
    capability_bitmap = 0x00000003
    # 32 distinct non-zero bytes: 0x01..0x20
    client_x25519_pk  = bytes([i + 1 for i in range(32)])
    # 1184 bytes cycling 0x01..0xFF (no zeros)
    client_mlkem_ek   = bytes([(i % 255) + 1 for i in range(1184)])
    # all-zero: first-attempt CREATE (spec §3)
    retry_cookie      = bytes(16)

    buf = bytearray(CELL_PAYLOAD_LEN)  # zero-initialised; padding auto-zeroed

    struct.pack_into(">B", buf, 0,    msg_type)
    struct.pack_into(">H", buf, 1,    protocol_version)
    struct.pack_into(">H", buf, 3,    suite_id)
    struct.pack_into(">I", buf, 5,    capability_bitmap)
    buf[9:41]      = client_x25519_pk
    buf[41:1225]   = client_mlkem_ek
    buf[1225:1241] = retry_cookie
    # buf[1241:1280] zero (padding — MUST be zero on send per §3)

    assert len(buf) == CELL_PAYLOAD_LEN
    assert buf[1241:1280] == bytes(39), "CREATE: padding must be all-zero on send"

    fields = {
        "msg_type":          f"0x{msg_type:02x}",
        "protocol_version":  f"0x{protocol_version:04x}",
        "suite_id":          f"0x{suite_id:04x}",
        "capability_bitmap": f"0x{capability_bitmap:08x}",
        "client_x25519_pk":  client_x25519_pk.hex(),
        "client_mlkem_ek":   client_mlkem_ek.hex(),
        "retry_cookie":      retry_cookie.hex(),
    }
    return fields, bytes(buf)


def build_created() -> tuple[dict, bytes]:
    """One CREATED example with arbitrary distinct non-zero field values."""
    msg_type          = 0x81
    protocol_version  = 0x0300
    suite_id          = 0x0001
    capability_bitmap = 0x00000001
    # 32 distinct non-zero bytes: 0x81..0xa0
    relay_x25519_pk   = bytes([i + 0x81 for i in range(32)])
    # 1088 bytes cycling 0x02..0xFE (no zeros, no 0xFF)
    relay_mlkem_ct    = bytes([(i % 253) + 2 for i in range(1088)])
    # 32 distinct non-zero bytes: 0xc1..0xe0
    auth_tag          = bytes([i + 0xc1 for i in range(32)])

    buf = bytearray(CELL_PAYLOAD_LEN)

    struct.pack_into(">B", buf, 0,    msg_type)
    struct.pack_into(">H", buf, 1,    protocol_version)
    struct.pack_into(">H", buf, 3,    suite_id)
    struct.pack_into(">I", buf, 5,    capability_bitmap)
    buf[9:41]      = relay_x25519_pk
    buf[41:1129]   = relay_mlkem_ct
    buf[1129:1161] = auth_tag
    # buf[1161:1280] zero (padding — MUST be zero on send per §4)

    assert len(buf) == CELL_PAYLOAD_LEN
    assert buf[1161:1280] == bytes(119), "CREATED: padding must be all-zero on send"

    fields = {
        "msg_type":          f"0x{msg_type:02x}",
        "protocol_version":  f"0x{protocol_version:04x}",
        "suite_id":          f"0x{suite_id:04x}",
        "capability_bitmap": f"0x{capability_bitmap:08x}",
        "relay_x25519_pk":   relay_x25519_pk.hex(),
        "relay_mlkem_ct":    relay_mlkem_ct.hex(),
        "auth_tag":          auth_tag.hex(),
    }
    return fields, bytes(buf)


def build_retry() -> tuple[dict, bytes]:
    """One RETRY example with distinct non-zero cookie bytes."""
    msg_type = 0x08
    # 16 distinct non-zero bytes: 0x11..0x20
    cookie   = bytes([i + 0x11 for i in range(16)])

    buf = bytearray(CELL_PAYLOAD_LEN)

    struct.pack_into(">B", buf, 0, msg_type)
    buf[1:17] = cookie
    # buf[17:1280] zero (padding — MUST be zero on send per §8)

    assert len(buf) == CELL_PAYLOAD_LEN
    assert buf[17:1280] == bytes(1263), "RETRY: padding must be all-zero on send"

    fields = {
        "msg_type": f"0x{msg_type:02x}",
        "cookie":   cookie.hex(),
    }
    return fields, bytes(buf)


def main() -> None:
    create_fields,  create_bytes  = build_create()
    created_fields, created_bytes = build_created()
    retry_fields,   retry_bytes   = build_retry()

    assert len(create_bytes)  == CELL_PAYLOAD_LEN
    assert len(created_bytes) == CELL_PAYLOAD_LEN
    assert len(retry_bytes)   == CELL_PAYLOAD_LEN

    vectors = {
        "create":  {"fields": create_fields,  "bytes": create_bytes.hex()},
        "created": {"fields": created_fields, "bytes": created_bytes.hex()},
        "retry":   {"fields": retry_fields,   "bytes": retry_bytes.hex()},
    }

    out = Path(__file__).parent.parent / "spec" / "vectors" / "handshake_codec.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(vectors, indent=2) + "\n")
    print(f"wrote {out} ({len(vectors)} vectors)", file=sys.stderr)


if __name__ == "__main__":
    main()
