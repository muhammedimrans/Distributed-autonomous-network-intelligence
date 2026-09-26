#!/usr/bin/env python3
"""Generate spec/vectors/hs_control.json — the frozen INTRO/RENDEZVOUS inner
control-message framing (spec/wire.md §5.11-5.12, ADR 0039).

Pure byte framing, no crypto: each vector is `opcode(1) ‖ message`, the body
that follows the exit-layer redundancy header inside a V3 DATA cell carrying
FLAG_INTRO or FLAG_RENDEZVOUS.
"""
import json
import struct

FLAG_INTRO = 1 << 3
FLAG_RENDEZVOUS = 1 << 4


def h(b: bytes) -> str:
    return b.hex()


def rep(byte: int, n: int) -> bytes:
    return bytes([byte]) * n


def main() -> None:
    service_pk = rep(0xA1, 32)
    intro_auth_pk = rep(0xA2, 32)
    introduce_payload = rep(0xC3, 200)  # client_eph_pk ‖ ct, opaque here
    cookie = rep(0xB0, 32)
    service_eph_pk = rep(0xB1, 32)
    auth_tag = rep(0xB2, 32)

    intro = {
        "flag": FLAG_INTRO,
        "register": h(bytes([0x01]) + service_pk + intro_auth_pk),
        "register_ack": h(bytes([0x02]) + service_pk),
        "introduce": h(
            bytes([0x03])
            + service_pk
            + struct.pack(">H", len(introduce_payload))
            + introduce_payload
        ),
        "introduce_payload_len": len(introduce_payload),
    }
    rv = {
        "flag": FLAG_RENDEZVOUS,
        "establish": h(bytes([0x01]) + cookie),
        "established": h(bytes([0x02]) + cookie),
        "join": h(bytes([0x03]) + cookie + service_eph_pk + auth_tag),
        "joined": h(bytes([0x04]) + cookie),
        "deliver": h(bytes([0x05]) + service_eph_pk + auth_tag),
    }
    out = {
        "_meta": {
            "spec": "spec/wire.md §5.11-5.12 (ADR 0039)",
            "generator": "tools/gen-hs-control-vectors.py",
            "note": "opcode(1) ‖ message; the exit-layer inner body under FLAG_INTRO/FLAG_RENDEZVOUS",
        },
        "fields": {
            "service_pubkey": h(service_pk),
            "intro_auth_pubkey": h(intro_auth_pk),
            "introduce_payload": h(introduce_payload),
            "cookie": h(cookie),
            "service_eph_pk": h(service_eph_pk),
            "auth_tag": h(auth_tag),
        },
        "intro": intro,
        "rendezvous": rv,
    }
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
