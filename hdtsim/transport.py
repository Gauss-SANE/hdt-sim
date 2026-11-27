"""Message encoding and BLE fragmentation.

Messages of P2 are lists of fields. Each field is encoded as a 2-byte
big-endian length followed by its bytes, so that empty fields (for
example no ECDH share in the LOW profile) are allowed.

The BLE profile carries at most 244 bytes of payload per packet
(maximum attribute payload with the BLE data length extension).
"""
from __future__ import annotations

BLE_MAX_PAYLOAD = 244


class DecodeError(ValueError):
    pass


def encode(fields: list[bytes]) -> bytes:
    out = bytearray()
    for f in fields:
        if len(f) > 0xFFFF:
            raise ValueError("field too long")
        out += len(f).to_bytes(2, "big") + f
    return bytes(out)


def decode(data: bytes, expected: int) -> list[bytes]:
    fields, i = [], 0
    while i < len(data):
        if i + 2 > len(data):
            raise DecodeError("truncated length")
        n = int.from_bytes(data[i:i + 2], "big")
        i += 2
        if i + n > len(data):
            raise DecodeError("truncated field")
        fields.append(data[i:i + n])
        i += n
    if len(fields) != expected:
        raise DecodeError(f"expected {expected} fields, got {len(fields)}")
    return fields


def fragment(msg: bytes, mtu: int = BLE_MAX_PAYLOAD) -> list[bytes]:
    return [msg[i:i + mtu] for i in range(0, len(msg), mtu)] or [b""]


def n_packets(length: int, mtu: int = BLE_MAX_PAYLOAD) -> int:
    return max(1, -(-length // mtu))
