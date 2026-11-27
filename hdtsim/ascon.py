"""Ascon-AEAD128 as specified in NIST SP 800-232 (August 2025).

Pure-Python reference implementation, used by the simulated sensors and
gateways (Protocol P3). Words are loaded in little-endian order, as in
SP 800-232. If the reference package `ascon` (pyascon) is installed,
tests/test_primitives.py cross-checks this implementation against it.

API
---
encrypt(key16, nonce16, ad, plaintext) -> ciphertext || tag16
decrypt(key16, nonce16, ad, ciphertext||tag16) -> plaintext   (raises InvalidTag)
"""

_M = (1 << 64) - 1
IV = 0x00001000808C0001          # Ascon-AEAD128, SP 800-232
_RC = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]
RATE = 16


class InvalidTag(Exception):
    pass


def _rotr(v, n):
    return ((v >> n) | (v << (64 - n))) & _M


def _perm(s, rounds):
    x0, x1, x2, x3, x4 = s
    for rc in _RC[12 - rounds:]:
        x2 ^= rc
        # substitution layer
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = (~x0 & _M) & x1
        t1 = (~x1 & _M) & x2
        t2 = (~x2 & _M) & x3
        t3 = (~x3 & _M) & x4
        t4 = (~x4 & _M) & x0
        x0 ^= t1; x1 ^= t2; x2 ^= t3; x3 ^= t4; x4 ^= t0
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 = ~x2 & _M
        # linear diffusion layer
        x0 ^= _rotr(x0, 19) ^ _rotr(x0, 28)
        x1 ^= _rotr(x1, 61) ^ _rotr(x1, 39)
        x2 ^= _rotr(x2, 1) ^ _rotr(x2, 6)
        x3 ^= _rotr(x3, 10) ^ _rotr(x3, 17)
        x4 ^= _rotr(x4, 7) ^ _rotr(x4, 41)
    s[:] = [x0, x1, x2, x3, x4]


def _le(b):
    return int.from_bytes(b, "little")


def _pad(b):
    """Pad to a multiple of the rate with 0x01 then zeros (little-endian)."""
    return b + b"\x01" + b"\x00" * ((RATE - 1 - len(b)) % RATE)


def _init(key, nonce, ad):
    if len(key) != 16 or len(nonce) != 16:
        raise ValueError("Ascon-AEAD128 needs a 16-byte key and a 16-byte nonce")
    k0, k1 = _le(key[:8]), _le(key[8:])
    s = [IV, k0, k1, _le(nonce[:8]), _le(nonce[8:])]
    _perm(s, 12)
    s[3] ^= k0
    s[4] ^= k1
    if ad:
        pa = _pad(ad)
        for off in range(0, len(pa), RATE):
            s[0] ^= _le(pa[off:off + 8])
            s[1] ^= _le(pa[off + 8:off + 16])
            _perm(s, 8)
    s[4] ^= 1 << 63                      # domain separation
    return s, k0, k1


def _final(s, k0, k1):
    s[2] ^= k0
    s[3] ^= k1
    _perm(s, 12)
    s[3] ^= k0
    s[4] ^= k1
    return s[3].to_bytes(8, "little") + s[4].to_bytes(8, "little")


def encrypt(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> bytes:
    s, k0, k1 = _init(key, nonce, ad)
    ct = bytearray()
    full = len(pt) - len(pt) % RATE
    for off in range(0, full, RATE):
        s[0] ^= _le(pt[off:off + 8])
        s[1] ^= _le(pt[off + 8:off + 16])
        ct += s[0].to_bytes(8, "little") + s[1].to_bytes(8, "little")
        _perm(s, 8)
    last = _pad(pt[full:])
    s[0] ^= _le(last[:8])
    s[1] ^= _le(last[8:])
    ct += (s[0].to_bytes(8, "little") + s[1].to_bytes(8, "little"))[:len(pt) - full]
    return bytes(ct) + _final(s, k0, k1)


def decrypt(key: bytes, nonce: bytes, ad: bytes, ctag: bytes) -> bytes:
    if len(ctag) < 16:
        raise InvalidTag("ciphertext too short")
    ct, tag = ctag[:-16], ctag[-16:]
    s, k0, k1 = _init(key, nonce, ad)
    pt = bytearray()
    full = len(ct) - len(ct) % RATE
    for off in range(0, full, RATE):
        c0, c1 = _le(ct[off:off + 8]), _le(ct[off + 8:off + 16])
        pt += (s[0] ^ c0).to_bytes(8, "little") + (s[1] ^ c1).to_bytes(8, "little")
        s[0], s[1] = c0, c1
        _perm(s, 8)
    r = len(ct) - full
    sb = s[0].to_bytes(8, "little") + s[1].to_bytes(8, "little")
    p = bytes(a ^ b for a, b in zip(sb[:r], ct[full:]))
    pt += p
    nb = bytearray(sb)
    nb[:r] = ct[full:]
    nb[r] ^= 0x01
    s[0], s[1] = _le(nb[:8]), _le(nb[8:])
    if not _ct_eq(_final(s, k0, k1), tag):
        raise InvalidTag("authentication failed")
    return bytes(pt)


def _ct_eq(a, b):
    r = len(a) ^ len(b)
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0
