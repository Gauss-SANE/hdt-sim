"""Step 7: fill the non-pqm4 Cortex-M4 cycle counts of config/calibration.toml.

The values below come from published Cortex-M4 measurements. Each line
written to calibration.toml carries its source. Values marked ESTIMATE are
derived from a published measurement by a stated rule; they must be
reported as such in the thesis (Chapter 6, threats to validity).

Sources
-------
[P256]  Emill/P256-Cortex-M4 (README): nRF52840 (Cortex-M4F), GCC -O2,
        ICACHE on: keygen 327k, ECDH shared secret 906k, ECDSA verify 976k.
[KEC]   A. Adomnicai, "An update on Keccak performance on ARMv7-M",
        ePrint 2023/773 (TCHES 2024(2)): Keccak-p[1600,24] on STM32F407,
        XKCP 11 749 cycles (the reference used here, close to pqm4's code).
[ORYX]  Oryx Embedded, CycloneCRYPTO 2.5.0 benchmark, STM32G484 (Cortex-M4)
        at 170 MHz, ARMCC -O3: Ascon-AEAD128 2.183 MB/s, AES-128-GCM
        0.643 MB/s, ECDH P-256 91.7/91.4 ms, P-384 196.1/196 ms.

Rules for the estimates
-----------------------
* P-384 (profile HIGH only): [P256] cycles x the P-384/P-256 time ratio of
  [ORYX] (same library, same board): 2.139 (keygen), 2.144 (shared).
* SHA3-256: per_call = 1 permutation (final padded block),
  per_byte = 1 permutation / 136 (rate of SHA3-256).
* KMAC256 (kdf, ratchet): 4 permutations (bytepad(N,S), bytepad(K),
  data of at most 2 blocks), an upper bound for the inputs of P2/P4.
* AEAD per byte: f / throughput of [ORYX] (MB taken as 10^6 bytes).
  Both AEADs come from the same library on the same board, so that the
  comparison C0-C2 (AES-GCM) versus C3-C4 (Ascon) is fair.
* Ascon per call: one Ascon round costs r = 2 x per_byte (8 rounds per
  16-byte block). A P3 message costs, besides its payload, the
  initialization and finalization (2 x 12 rounds) and its 24-byte
  associated data PID||ctr (2 blocks, 16 rounds): per_call = 40 r.
  The handshake MAC (empty plaintext, 33-byte AD = 3 blocks): 48 r.
* AES-128-GCM per call: 3 x the cost of one block (AES + GHASH), for the
  hash key H, the counter block J0, the AD block and the length block.

Run:  python tools/calibration_step7.py
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
F = 168e6
ORYX_F = 170e6

PERM = 11_749                                    # Keccak-p[1600,24], [KEC]
ascon_pb = ORYX_F / 2.183e6                      # cycles / byte, [ORYX]
aes_pb = ORYX_F / 0.643e6
r = 2 * ascon_pb                                 # one Ascon round

CYCLES = {
    "ecdh_keygen:P-256": (327_000, "[P256] Emill/P256-Cortex-M4, nRF52840 Cortex-M4F, keygen"),
    "ecdh_shared:P-256": (906_000, "[P256] Emill/P256-Cortex-M4, nRF52840 Cortex-M4F, shared secret"),
    "sig_verify:ECDSA-P-256": (976_000, "[P256] Emill/P256-Cortex-M4, nRF52840 Cortex-M4F, verify"),
    "ecdh_keygen:P-384": (round(327_000 * 196.1 / 91.7),
                          "ESTIMATE: [P256] keygen x P-384/P-256 ratio 2.139 of [ORYX] STM32G484"),
    "ecdh_shared:P-384": (round(906_000 * 196.0 / 91.4),
                          "ESTIMATE: [P256] shared x P-384/P-256 ratio 2.144 of [ORYX] STM32G484"),
    "kdf": (4 * PERM, "ESTIMATE: KMAC256 = 4 x Keccak-p[1600,24] (11 749, [KEC] XKCP STM32F407)"),
    "mac": (round(48 * r), f"ESTIMATE: Ascon tag, 48 rounds x {r:.1f} cycles/round from [ORYX] STM32G484"),
}
PER = {   # (per_call, per_byte, source); hash is in [cycles], AEADs in [aead]
    "hash": (PERM, round(PERM / 136, 1),
             "ESTIMATE: SHA3-256 = (1 + n/136) x Keccak-p[1600,24] (11 749, [KEC] XKCP STM32F407)"),
    "Ascon-AEAD128": (round(40 * r), round(ascon_pb, 1),
                      "[ORYX] CycloneCRYPTO 2.5.0 STM32G484 170 MHz 2.183 MB/s; per_call ESTIMATE 40 rounds"),
    "AES-128-GCM": (round(3 * 16 * aes_pb), round(aes_pb, 1),
                    "[ORYX] CycloneCRYPTO 2.5.0 STM32G484 170 MHz 0.643 MB/s; per_call ESTIMATE 3 blocks"),
}


def main():
    p = ROOT / "config/calibration.toml"
    t = p.read_text()

    def put(name, body):
        nonlocal t
        pat = re.compile(r'^"' + re.escape(name) + r'"\s*=\s*\{[^}]*\}', re.M)
        if not pat.search(t):
            raise SystemExit(f"line for {name} not found in {p}")
        t = pat.sub(f'"{name}" = {{ {body} }}', t)

    for op, (c, src) in CYCLES.items():
        put(op, f'cycles = {c}, source = "{src}"')
        print(f"  {op:<24} {c:>10,} cycles  = {1e3 * c / F:7.3f} ms at 168 MHz")
    for op, (pc, pb, src) in PER.items():
        put(op, f'per_call = {pc}, per_byte = {pb}, source = "{src}"')
        print(f"  {op:<24} {pc:>10,} + {pb} x n cycles")
    p.write_text(t)
    print(f"written: {p.relative_to(ROOT)} (pqm4 lines unchanged)")


if __name__ == "__main__":
    main()
