"""Functional and negative tests of P1-P4 (Chapter 5).

The negative tests are the executable counterpart of the ProVerif
queries (Appendix): any change of a message, a downgrade of the profile,
an unknown pseudonym or a replay must abort the session or be rejected.
"""
import os

import pytest

from hdtsim.crypto_backend import PROFILES, BackendError, Suite
from hdtsim.handshake import GatewayHandshake, HandshakeError, Meter, SensorHandshake, run_handshake
from hdtsim.record import OVERHEAD, RecordReceiver, RecordSender, ReplayError
from hdtsim.registration import RegistrationAuthority, derive_ksg
from hdtsim.transport import decode, encode


def available(profile):
    try:
        Suite.from_profile(profile)
        return True
    except BackendError:
        return False


ALL = [p for p in PROFILES]
PROFILES_OK = [pytest.param(p, marks=pytest.mark.skipif(not available(p),
               reason=f"{p}: liboqs missing")) for p in ALL]


def setup(profile):
    suite = Suite.from_profile(profile)
    ra = RegistrationAuthority()
    gw = ra.create_gateway(b"gw-test", profile)
    cred = ra.register_sensor(gw, "patient-x")
    return suite, ra, gw, cred


# ---------------------------------------------------------------- P1
def test_p1_pairwise_key():
    _, ra, gw, cred = setup("C0")
    assert gw.sensors[cred.pid][0] == cred.k_sg == derive_ksg(cred.k_dev, gw.gateway_id)
    assert derive_ksg(cred.k_dev, b"other-gw") != cred.k_sg       # bound to id_G
    assert len(cred.pid) == 16 and cred.pid in ra.platform_db


# ---------------------------------------------------------------- P2
@pytest.mark.parametrize("profile", PROFILES_OK)
def test_p2_keys_agree(profile):
    suite, _, gw, cred = setup(profile)
    sk, gk, meter = run_handshake(suite, cred, gw)
    assert sk.k_up == gk.k_up and sk.k_down == gk.k_down
    assert sk.k_up != sk.k_down
    assert len(sk.k_up) == suite.aead.key_len


@pytest.mark.parametrize("profile", PROFILES_OK)
def test_p2_sensor_never_does_heavy_operations(profile):
    """Design principle DP3: no KEM keygen/decaps and no signature on the sensor."""
    suite, _, gw, cred = setup(profile)
    _, _, meter = run_handshake(suite, cred, gw)
    for op in meter.ops("sensor"):
        assert not op.startswith(("kem_keygen", "kem_decaps", "sig_sign")), op


@pytest.mark.parametrize("profile", PROFILES_OK)
def test_p2_fresh_keys_each_run(profile):
    suite, _, gw, cred = setup(profile)
    a, _, _ = run_handshake(suite, cred, gw)
    b, _, _ = run_handshake(suite, cred, gw)
    assert a.k_up != b.k_up


def _tamper(msg: bytes, n_fields: int, index: int) -> bytes:
    f = decode(msg, n_fields)
    v = bytearray(f[index]); v[len(v) // 2] ^= 0x01; f[index] = bytes(v)
    return encode(f)


@pytest.mark.parametrize("profile", PROFILES_OK)
def test_p2_tampered_m2_rejected(profile):
    suite, _, gw, cred = setup(profile)
    n = 5 if suite.profile.variant == "A" else 4
    for i in range(n):
        if i == 3 and suite.profile.variant == "A":
            continue                                   # alg field: tested below
        s = SensorHandshake(suite, cred); g = GatewayHandshake(suite, gw)
        m2 = g.on_m1(s.start())
        if not decode(m2, n)[i]:
            continue                                   # empty field (no ECDH)
        with pytest.raises(Exception):
            s.on_m2(_tamper(m2, n, i))


@pytest.mark.parametrize("profile", PROFILES_OK)
def test_p2_tampered_m3_rejected(profile):
    suite, _, gw, cred = setup(profile)
    for i in range(2):
        s = SensorHandshake(suite, cred); g = GatewayHandshake(suite, gw)
        m3 = s.on_m2(g.on_m1(s.start()))
        if not decode(m3, 2)[i]:
            continue
        with pytest.raises(Exception):
            g.on_m3(_tamper(m3, 2, i))


def test_p2_downgrade_rejected():
    """The gateway announces another profile identifier in M2 (threat TH10)."""
    suite, _, gw, cred = setup("C0")
    s = SensorHandshake(suite, cred); g = GatewayHandshake(suite, gw)
    f = decode(g.on_m1(s.start()), 5)
    f[3] = PROFILES["C2"].alg_id
    with pytest.raises(HandshakeError, match="mismatch"):
        s.on_m2(encode(f))


def test_p2_m1_with_wrong_alg_rejected():
    suite, _, gw, cred = setup("C0")
    f = decode(SensorHandshake(suite, cred).start(), 4)
    f[3] = b"\x00\x01"
    with pytest.raises(HandshakeError, match="mismatch"):
        GatewayHandshake(suite, gw).on_m1(encode(f))


def test_p2_unknown_sensor_rejected():
    suite, ra, gw, cred = setup("C0")
    other = RegistrationAuthority().create_gateway(b"gw-other", "C0")
    stranger = RegistrationAuthority().register_sensor(other, "nobody")
    with pytest.raises(HandshakeError, match="unknown"):
        GatewayHandshake(suite, gw).on_m1(SensorHandshake(suite, stranger).start())


def test_p2_wrong_gateway_key_rejected():
    """A gateway that does not hold the registered signing key (impersonation)."""
    suite, ra, gw, cred = setup("C0")
    fake = ra.create_gateway(b"gw-test", "C0")       # same id, other key
    fake.sensors = gw.sensors
    s = SensorHandshake(suite, cred)
    with pytest.raises(HandshakeError, match="signature"):
        s.on_m2(GatewayHandshake(suite, fake).on_m1(s.start()))


# ---------------------------------------------------------------- P3 / P4
def _channel(aead, ratchet=0):
    from hdtsim.crypto_backend import AEAD
    a = AEAD(aead); k = os.urandom(a.key_len); pid = os.urandom(16)
    return RecordSender(a, k, pid, ratchet), RecordReceiver(a, k, pid, ratchet)


@pytest.mark.parametrize("aead", ["Ascon-AEAD128", "AES-128-GCM"])
def test_p3_overhead_and_roundtrip(aead):
    tx, rx = _channel(aead)
    for n in [0, 1, 64, 250]:
        m = os.urandom(n)
        f = tx.seal(m)
        assert len(f) == n + OVERHEAD
        assert rx.open(f) == m


def test_p3_replay_and_reorder_rejected():
    tx, rx = _channel("Ascon-AEAD128")
    f1, f2 = tx.seal(b"a"), tx.seal(b"b")
    rx.open(f2)
    with pytest.raises(ReplayError):
        rx.open(f2)
    with pytest.raises(ReplayError):
        rx.open(f1)


def test_p3_forgery_does_not_change_state():
    tx, rx = _channel("Ascon-AEAD128")
    f = bytearray(tx.seal(b"spo2=97"))
    f[-1] ^= 1
    with pytest.raises(Exception):
        rx.open(bytes(f))
    assert rx.ctr == 0                                  # nothing committed
    f[-1] ^= 1
    assert rx.open(bytes(f)) == b"spo2=97"


def test_p3_counter_bound_in_ad():
    """Changing the counter in clear changes the nonce and the AD: rejected."""
    tx, rx = _channel("Ascon-AEAD128")
    f = bytearray(tx.seal(b"x"))
    f[7] ^= 0x02
    with pytest.raises(Exception):
        rx.open(bytes(f))


def test_p4_ratchet_with_losses():
    tx, rx = _channel("Ascon-AEAD128", ratchet=4)
    k0 = tx.key
    frames = [tx.seal(bytes([i])) for i in range(1, 15)]
    assert tx.key != k0                                 # key updated
    for i in [0, 1, 6, 7, 13]:                          # lost messages in between
        assert rx.open(frames[i]) == bytes([i + 1])
    assert rx.key == tx.key
