"""hdtsim -- simulation of the hybrid lightweight / post-quantum framework
for Health Digital Twins (Master's thesis, AIMS Senegal).

Modules
-------
keccak          Keccak-f[1600], SHA3-256, SHAKE256, cSHAKE256, KMAC256 (SP 800-185)
ascon           Ascon-AEAD128 (SP 800-232)
crypto_backend  security profiles and cryptographic operations (crypto-agility, R10)
registration    Protocol P1 (registration, pairwise key K_SG)
handshake       Protocol P2, variants A (signed) and B (KEM-authenticated)
record          Protocols P3 (data protection) and P4 (key update)
transport       message encoding and BLE fragmentation
calibration     Cortex-M4 timing (calibrated delays) and energy model
netem           in-process network emulation (rate, delay, jitter, loss)
twin            digital twin service (state, clinical rules, archive)
"""
__version__ = "1.0.0"
