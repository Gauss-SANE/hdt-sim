"""Cryptographic backend and security profiles (crypto-agility, goal R10).

Every protocol module calls the functions of this file only. A *profile*
(Low, Balanced, High) or a *configuration* (C0..C4 of Chapter 6) selects
the algorithms; changing it changes no protocol code.

Libraries
---------
* liboqs (Open Quantum Safe), Python module `oqs`:  ML-KEM-512/768/1024,
  ML-DSA-44/65/87, SLH-DSA.  This is the ONLY way to get ML-KEM-512.
* pyca/cryptography (`cryptography`): ECDH P-256/P-384, ECDSA, AES-GCM,
  and fallbacks for ML-KEM-768/1024 and ML-DSA when liboqs is missing.
* hdtsim.ascon / hdtsim.keccak: Ascon-AEAD128 and KMAC256.

Run  `python -m hdtsim.crypto_backend`  to print which backend is used.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

from . import ascon
from .keccak import kmac256

try:                                    # liboqs-python
    import oqs                          # type: ignore
    HAVE_OQS = True
except Exception:                       # ImportError or missing liboqs.so
    oqs = None
    HAVE_OQS = False

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _pyca_mlkem
    from cryptography.hazmat.primitives.asymmetric import mldsa as _pyca_mldsa
    HAVE_PYCA_PQ = True
except Exception:
    HAVE_PYCA_PQ = False


class BackendError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Hash, KDF, MAC
# ---------------------------------------------------------------------------
def H(data: bytes) -> bytes:
    """SHA3-256."""
    return hashlib.sha3_256(data).digest()


def kdf(salt: bytes, z: bytes, context: bytes, outlen: int, label: bytes = b"KDF") -> bytes:
    """One-step KDF with KMAC256 (SP 800-56C Rev. 2, Option 3):
    KMAC256(salt, counter || Z || FixedInfo, L, S)."""
    return kmac256(salt, b"\x00\x00\x00\x01" + z + context, outlen, label)


# ---------------------------------------------------------------------------
# ECDH (classical component of the hybrid)
# ---------------------------------------------------------------------------
_CURVES = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1}


class ECDH:
    def __init__(self, curve: str):
        self.name = curve
        self.curve = _CURVES[curve]()

    def keygen(self):
        sk = ec.generate_private_key(self.curve)
        pk = sk.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
        return pk, sk

    def shared(self, sk, peer_pk: bytes) -> bytes:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(self.curve, peer_pk)
        return sk.exchange(ec.ECDH(), peer)


# ---------------------------------------------------------------------------
# KEM (ML-KEM)
# ---------------------------------------------------------------------------
DEV_SUBSTITUTE = os.environ.get("HDTSIM_DEV_SUBSTITUTE") == "1"


class KEM:
    """Uniform interface: keygen() -> (pk, sk); encaps(pk) -> (ct, ss);
    decaps(sk, ct) -> ss.  Keys and ciphertexts are bytes."""

    substituted = False

    def __init__(self, name: str):
        self.name = name
        if HAVE_OQS and name in oqs.get_enabled_kem_mechanisms():
            self.backend = "liboqs"
        elif HAVE_PYCA_PQ and name in ("ML-KEM-768", "ML-KEM-1024"):
            self.backend = "pyca"
            self._cls = {"ML-KEM-768": _pyca_mlkem.MLKEM768PrivateKey,
                         "ML-KEM-1024": _pyca_mlkem.MLKEM1024PrivateKey}[name]
            self._pub = {"ML-KEM-768": _pyca_mlkem.MLKEM768PublicKey,
                         "ML-KEM-1024": _pyca_mlkem.MLKEM1024PublicKey}[name]
        elif (name == "ML-KEM-512" and DEV_SUBSTITUTE and HAVE_PYCA_PQ):
            # Development only: lets the protocol logic be tested without liboqs.
            # Sizes and timings are then those of ML-KEM-768, NOT of ML-KEM-512.
            import warnings
            warnings.warn("HDTSIM_DEV_SUBSTITUTE=1: ML-KEM-512 replaced by ML-KEM-768 "
                          "(development only, results are NOT valid)", stacklevel=2)
            self.backend = "pyca"
            self.substituted = True
            self._cls = _pyca_mlkem.MLKEM768PrivateKey
            self._pub = _pyca_mlkem.MLKEM768PublicKey
        else:
            raise BackendError(
                f"{name} is not available: install liboqs and liboqs-python "
                f"(see README, section 2). ML-KEM-512 requires liboqs.")

    def keygen(self):
        if self.backend == "liboqs":
            k = oqs.KeyEncapsulation(self.name)
            pk = k.generate_keypair()
            return pk, k.export_secret_key()
        sk = self._cls.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()

    def encaps(self, pk: bytes):
        if self.backend == "liboqs":
            with oqs.KeyEncapsulation(self.name) as k:
                ct, ss = k.encap_secret(pk)
            return ct, ss
        ss, ct = self._pub.from_public_bytes(pk).encapsulate()
        return ct, ss

    def decaps(self, sk: bytes, ct: bytes) -> bytes:
        if self.backend == "liboqs":
            with oqs.KeyEncapsulation(self.name, secret_key=sk) as k:
                return k.decap_secret(ct)
        return self._cls.from_seed_bytes(sk).decapsulate(ct)


# ---------------------------------------------------------------------------
# Signatures (ML-DSA, SLH-DSA, ECDSA for the classical baseline C0)
# ---------------------------------------------------------------------------
_SLH_NAMES = {
    # liboqs has used several names for SLH-DSA over its versions
    "SLH-DSA-SHAKE-128s": ["SLH_DSA_PURE_SHAKE_128S", "SLH-DSA-SHAKE-128s",
                           "SPHINCS+-SHAKE-128s-simple"],
    "SLH-DSA-SHAKE-256s": ["SLH_DSA_PURE_SHAKE_256S", "SLH-DSA-SHAKE-256s",
                           "SPHINCS+-SHAKE-256s-simple"],
}


class SIG:
    """keygen() -> (pk, sk); sign(sk, m) -> sig; verify(pk, m, sig) -> bool."""

    def __init__(self, name: str):
        self.name = name
        if name == "ECDSA-P-256":
            self.backend = "pyca-ecdsa"
            return
        candidates = _SLH_NAMES.get(name, [name])
        if HAVE_OQS:
            enabled = oqs.get_enabled_sig_mechanisms()
            for c in candidates:
                if c in enabled:
                    self.backend, self.oqs_name = "liboqs", c
                    return
        if HAVE_PYCA_PQ and name in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
            self.backend = "pyca"
            self._cls = {"ML-DSA-44": _pyca_mldsa.MLDSA44PrivateKey,
                         "ML-DSA-65": _pyca_mldsa.MLDSA65PrivateKey,
                         "ML-DSA-87": _pyca_mldsa.MLDSA87PrivateKey}[name]
            self._pub = {"ML-DSA-44": _pyca_mldsa.MLDSA44PublicKey,
                         "ML-DSA-65": _pyca_mldsa.MLDSA65PublicKey,
                         "ML-DSA-87": _pyca_mldsa.MLDSA87PublicKey}[name]
            return
        raise BackendError(f"{name} is not available: install liboqs-python (README, section 2).")

    def keygen(self):
        if self.backend == "pyca-ecdsa":
            sk = ec.generate_private_key(ec.SECP256R1())
            pk = sk.public_key().public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint)
            return pk, sk
        if self.backend == "liboqs":
            s = oqs.Signature(self.oqs_name)
            pk = s.generate_keypair()
            return pk, s.export_secret_key()
        sk = self._cls.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()

    def sign(self, sk, m: bytes) -> bytes:
        if self.backend == "pyca-ecdsa":
            return sk.sign(m, ec.ECDSA(hashes.SHA256()))
        if self.backend == "liboqs":
            with oqs.Signature(self.oqs_name, secret_key=sk) as s:
                return s.sign(m)
        return self._cls.from_seed_bytes(sk).sign(m)

    def verify(self, pk: bytes, m: bytes, sig: bytes) -> bool:
        try:
            if self.backend == "pyca-ecdsa":
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).verify(
                    sig, m, ec.ECDSA(hashes.SHA256()))
                return True
            if self.backend == "liboqs":
                with oqs.Signature(self.oqs_name) as s:
                    return bool(s.verify(m, sig, pk))
            self._pub.from_public_bytes(pk).verify(sig, m)
            return True
        except Exception:
            return False


# ---------------------------------------------------------------------------
# AEAD (Ascon-AEAD128 for the framework, AES-GCM for baselines and storage)
# ---------------------------------------------------------------------------
class AEAD:
    """encrypt(k, nonce16, ad, pt) -> ct||tag ; decrypt(...) raises on failure.
    The nonce is always given as 16 bytes; AES-GCM uses its last 12 bytes."""

    def __init__(self, name: str):
        if name not in ("Ascon-AEAD128", "AES-128-GCM", "AES-256-GCM"):
            raise BackendError(name)
        self.name = name
        self.key_len = 32 if name == "AES-256-GCM" else 16

    def encrypt(self, k, nonce, ad, pt):
        if self.name == "Ascon-AEAD128":
            return ascon.encrypt(k, nonce, ad, pt)
        return AESGCM(k).encrypt(nonce[-12:], pt, ad)

    def decrypt(self, k, nonce, ad, ct):
        if self.name == "Ascon-AEAD128":
            return ascon.decrypt(k, nonce, ad, ct)
        return AESGCM(k).decrypt(nonce[-12:], ct, ad)

    def mac(self, k, m: bytes) -> bytes:
        """Tag of the empty plaintext with associated data m (the MAC of Ch. 5).
        Each MAC key of the protocols is used for one tag only."""
        return self.encrypt(k, b"\x00" * 16, m, b"")


# ---------------------------------------------------------------------------
# Profiles and configurations
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Profile:
    name: str
    alg_id: bytes               # 2-byte identifier bound to every transcript
    ecdh: str | None            # classical component (None = no ECDH)
    kem: str | None             # post-quantum KEM (None = classical baseline)
    sig: str | None             # gateway signature (variant A); None for variant B
    aead: str                   # data protection
    variant: str                # "A" (signed) or "B" (KEM-authenticated)
    description: str = ""


PROFILES = {
    # --- profiles of the framework (Table "Security profiles", Chapter 5)
    "LOW": Profile("LOW", b"\x00\x01", None, "ML-KEM-512", None, "Ascon-AEAD128", "B",
                   "ML-KEM-512 only, variant B (target after 2035)"),
    "BALANCED-A": Profile("BALANCED-A", b"\x00\x02", "P-256", "ML-KEM-512", "ML-DSA-44",
                          "Ascon-AEAD128", "A", "default wearable profile, variant A"),
    "BALANCED-B": Profile("BALANCED-B", b"\x00\x03", "P-256", "ML-KEM-512", None,
                          "Ascon-AEAD128", "B", "default wearable profile, variant B"),
    "HIGH": Profile("HIGH", b"\x00\x04", "P-384", "ML-KEM-768", "ML-DSA-65",
                    "Ascon-AEAD128", "A", "bedside monitors, actuating devices"),
    # --- compared configurations (Table "Compared configurations", Chapter 6)
    "C0": Profile("C0", b"\x01\x00", "P-256", None, "ECDSA-P-256", "AES-128-GCM", "A",
                  "classical baseline"),
    "C1": Profile("C1", b"\x01\x01", None, "ML-KEM-512", "ML-DSA-44", "AES-128-GCM", "A",
                  "post-quantum only"),
    "C2": Profile("C2", b"\x01\x02", "P-256", "ML-KEM-512", "ML-DSA-44", "AES-128-GCM", "A",
                  "hybrid classical + PQC, AES-GCM data"),
}
PROFILES["C3"] = PROFILES["BALANCED-A"]
PROFILES["C4"] = PROFILES["BALANCED-B"]


@dataclass
class Suite:
    """The objects that implement one profile."""
    profile: Profile
    ecdh: ECDH | None = field(default=None)
    kem: KEM | None = field(default=None)
    sig: SIG | None = field(default=None)
    aead: AEAD | None = field(default=None)

    @classmethod
    def from_profile(cls, name: str) -> "Suite":
        p = PROFILES[name]
        return cls(p,
                   ECDH(p.ecdh) if p.ecdh else None,
                   KEM(p.kem) if p.kem else None,
                   SIG(p.sig) if p.sig else None,
                   AEAD(p.aead))


def suite_is_valid(suite: "Suite") -> bool:
    """False if a development substitution is in use (results not valid)."""
    return not (suite.kem is not None and suite.kem.substituted)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def report() -> str:
    lines = [f"liboqs available      : {HAVE_OQS}"]
    if HAVE_OQS:
        lines.append(f"liboqs version        : {oqs.oqs_version()}")
        lines.append(f"liboqs-python version : {oqs.oqs_python_version()}")
    lines.append(f"pyca PQ fallback      : {HAVE_PYCA_PQ}")
    for name in PROFILES:
        try:
            s = Suite.from_profile(name)
            be = [x.backend for x in (s.kem, s.sig) if x]
            lines.append(f"  profile {name:<11} OK   ({', '.join(be) or 'classical'})")
        except BackendError as e:
            lines.append(f"  profile {name:<11} MISSING: {e}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(report())
