"""Correctness of the primitives implemented in this project.

* Keccak / SHA3-256 / SHAKE256  -> compared with Python's hashlib
* KMAC256                       -> NIST SP 800-185 sample (KMAC_samples.pdf, sample 4)
* Ascon permutation             -> Ascon v1.2 Ascon-128 KAT, count 1
* Ascon-AEAD128 (SP 800-232)    -> official KAT file, if present in
                                   data/ascon_kat/LWC_AEAD_KAT_128_128.txt
                                   (README, section 5), and the reference
                                   package `ascon` (pyascon), if installed
"""
import hashlib
import os
from pathlib import Path

import pytest

from hdtsim import ascon
from hdtsim.keccak import kmac256, sha3_256, shake256

ROOT = Path(__file__).resolve().parent.parent
KAT = ROOT / "data/ascon_kat/LWC_AEAD_KAT_128_128.txt"


@pytest.mark.parametrize("n", [0, 1, 135, 136, 137, 1000])
def test_sha3_and_shake_match_hashlib(n):
    m = os.urandom(n)
    assert sha3_256(m) == hashlib.sha3_256(m).digest()
    assert shake256(m, 77) == hashlib.shake_256(m).digest(77)


def test_kmac256_nist_sample_4():
    key = bytes(range(0x40, 0x60))
    data = bytes([0, 1, 2, 3])
    out = kmac256(key, data, 64, b"My Tagged Application")
    assert out.hex().upper().startswith("20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B")


def test_ascon_permutation_v12_kat():
    """Ascon-128 (v1.2) uses the same permutation: its KAT checks _perm."""
    def v12_encrypt(key, nonce, ad, pt):      # Ascon-128 v1.2, big-endian, rate 8
        M = (1 << 64) - 1
        be = lambda b: int.from_bytes(b, "big")
        k0, k1 = be(key[:8]), be(key[8:])
        s = [0x80400C0600000000, k0, k1, be(nonce[:8]), be(nonce[8:])]
        ascon._perm(s, 12); s[3] ^= k0; s[4] ^= k1
        s[4] ^= 1
        s[1] ^= k0; s[2] ^= k1
        s[0] ^= 0x80 << 56
        ascon._perm(s, 12); s[3] ^= k0; s[4] ^= k1
        return (s[3] & M).to_bytes(8, "big") + (s[4] & M).to_bytes(8, "big")
    tag = v12_encrypt(bytes(range(16)), bytes(range(16)), b"", b"")
    assert tag.hex().upper() == "E355159F292911F794CB1432A0103A8A"


@pytest.mark.parametrize("n_ad,n_pt", [(0, 0), (0, 1), (5, 15), (16, 16), (17, 33), (40, 200)])
def test_ascon_roundtrip(n_ad, n_pt):
    k, n = os.urandom(16), os.urandom(16)
    ad, pt = os.urandom(n_ad), os.urandom(n_pt)
    c = ascon.encrypt(k, n, ad, pt)
    assert len(c) == n_pt + 16
    assert ascon.decrypt(k, n, ad, c) == pt


def test_ascon_rejects_any_modification():
    k, n = os.urandom(16), os.urandom(16)
    c = bytearray(ascon.encrypt(k, n, b"ad", b"heart rate 72"))
    for i in range(len(c)):
        bad = bytearray(c); bad[i] ^= 1
        with pytest.raises(ascon.InvalidTag):
            ascon.decrypt(k, n, b"ad", bytes(bad))
    with pytest.raises(ascon.InvalidTag):
        ascon.decrypt(k, n, b"AD", bytes(c))


def _read_kat(path):
    entries, cur = [], {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, val = (x.strip() for x in line.split("=", 1))
            cur[key] = val
        elif cur:
            entries.append(cur); cur = {}
    if cur:
        entries.append(cur)
    return entries


@pytest.mark.skipif(not KAT.exists(), reason="official KAT file not downloaded (README, section 5)")
def test_ascon_aead128_official_kat():
    entries = _read_kat(KAT)
    assert len(entries) > 1000
    for e in entries:
        k, n = bytes.fromhex(e["Key"]), bytes.fromhex(e["Nonce"])
        pt, ad, ct = bytes.fromhex(e["PT"]), bytes.fromhex(e["AD"]), bytes.fromhex(e["CT"])
        assert ascon.encrypt(k, n, ad, pt) == ct, f"Count = {e['Count']}"
        assert ascon.decrypt(k, n, ad, ct) == pt


def test_ascon_matches_pyascon():
    pyascon = pytest.importorskip("ascon", reason="reference package `ascon` not installed")
    for n_ad, n_pt in [(0, 0), (3, 7), (16, 32), (31, 65)]:
        k, n = os.urandom(16), os.urandom(16)
        ad, pt = os.urandom(n_ad), os.urandom(n_pt)
        ref = pyascon.ascon_encrypt(k, n, ad, pt, variant="Ascon-AEAD128")
        assert ascon.encrypt(k, n, ad, pt) == ref
