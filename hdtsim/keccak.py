"""Keccak-f[1600] and the SHA-3 derived functions used by the framework.

KMAC256 (NIST SP 800-185) is the key derivation function of Protocol P2
(Chapter 5). It is implemented here in pure Python because the standard
Python library offers SHA-3 and SHAKE but not cSHAKE/KMAC.

Correctness is checked in tests/test_primitives.py:
  * sha3_256 and shake256 against Python's hashlib (same permutation),
  * kmac256 against OpenSSL (`openssl mac KMAC256`) when available.
"""

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# rotation offsets r[x][y]
_R = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_M = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def keccak_f(a):
    """Keccak-f[1600] on 25 lanes, lane (x, y) at index x + 5*y."""
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _R[x][y])
        a = [b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)]) & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
             for i in range(25)]
        a[0] ^= rc
    return a


def _sponge(rate, data, suffix, outlen):
    a = [0] * 25
    msg = bytearray(data)
    msg.append(suffix)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = keccak_f(a)
    out = bytearray()
    while True:
        for i in range(rate // 8):
            out += a[i].to_bytes(8, "little")
        if len(out) >= outlen:
            return bytes(out[:outlen])
        a = keccak_f(a)


def sha3_256(data: bytes) -> bytes:
    return _sponge(136, data, 0x06, 32)


def shake256(data: bytes, outlen: int) -> bytes:
    return _sponge(136, data, 0x1F, outlen)


# --- SP 800-185 encodings ------------------------------------------------
def left_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return bytes([n]) + x.to_bytes(n, "big")


def right_encode(x: int) -> bytes:
    n = max(1, (x.bit_length() + 7) // 8)
    return x.to_bytes(n, "big") + bytes([n])


def encode_string(s: bytes) -> bytes:
    return left_encode(8 * len(s)) + s


def bytepad(x: bytes, w: int) -> bytes:
    z = left_encode(w) + x
    return z + b"\x00" * ((-len(z)) % w)


def cshake256(x: bytes, outlen: int, n: bytes = b"", s: bytes = b"") -> bytes:
    if not n and not s:
        return shake256(x, outlen)
    return _sponge(136, bytepad(encode_string(n) + encode_string(s), 136) + x, 0x04, outlen)


def kmac256(key: bytes, data: bytes, outlen: int, custom: bytes = b"") -> bytes:
    """KMAC256(K, X, L, S) of SP 800-185, with L = 8*outlen bits."""
    newx = bytepad(encode_string(key), 136) + data + right_encode(8 * outlen)
    return cshake256(newx, outlen, b"KMAC", custom)
