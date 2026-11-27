"""E1 -- cost of each primitive (Chapter 6, Table "Experiments").

Three sources, kept separate in the output:

1. GATEWAY (host processor): every primitive is timed here, `iterations`
   times after `warmup` runs -> results/<mode>/e1_gateway.csv
2. SENSOR (Cortex-M4): cycles and time from config/calibration.toml, with
   the source of each number -> results/<mode>/e1_sensor.csv
3. LEVEL 1 (stack and code size measured with pqm4 on QEMU, see
   level1/README.md): copied from level1/results.csv if the file exists.

Sizes of public keys, ciphertexts and signatures are measured from the
real objects -> results/<mode>/e1_sizes.csv

Run:  python experiments/e1_primitives.py [--mode host] [--quick]
"""
from __future__ import annotations

import csv
import os
import statistics
import time

from common import (ROOT, CalibrationMissing, load_config, make_clock, manifest,
                    out_dir, parse_args, write_csv)

from hdtsim.crypto_backend import AEAD, ECDH, KEM, SIG, BackendError, H, kdf

KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ECDSA-P-256", "ML-DSA-44", "ML-DSA-65", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s"]
CURVES = ["P-256", "P-384"]
AEADS = ["Ascon-AEAD128", "AES-128-GCM", "AES-256-GCM"]
PAYLOADS = [16, 64, 256, 1024]


def bench(fn, iterations, warmup):
    for _ in range(warmup):
        fn()
    ts = []
    for _ in range(iterations):
        t0 = time.perf_counter_ns(); fn(); ts.append(time.perf_counter_ns() - t0)
    return {"iterations": iterations, "median_us": statistics.median(ts) / 1e3,
            "mean_us": statistics.mean(ts) / 1e3,
            "std_us": (statistics.stdev(ts) if len(ts) > 1 else 0) / 1e3,
            "min_us": min(ts) / 1e3}


def gateway_rows(it, wu):
    rows, sizes = [], []

    def add(alg, op, fn, n=it, w=wu, **extra):
        r = {"algorithm": alg, "operation": op, **extra, **bench(fn, n, w)}
        rows.append(r)
        print(f"  {alg:<20} {op:<10} {r['median_us']:>12.1f} us")

    for c in CURVES:
        e = ECDH(c); pk, sk = e.keygen(); pk2, _ = e.keygen()
        add(f"ECDH-{c}", "keygen", e.keygen)
        add(f"ECDH-{c}", "shared", lambda: e.shared(sk, pk2))
        sizes.append({"algorithm": f"ECDH-{c}", "public_key": len(pk), "ciphertext": "",
                      "signature": "", "shared_secret": len(e.shared(sk, pk2))})
    for k in KEMS:
        try:
            kem = KEM(k)
        except BackendError as ex:
            print(f"  {k}: SKIPPED ({ex})"); continue
        pk, sk = kem.keygen(); ct, ss = kem.encaps(pk)
        note = {"note": "SUBSTITUTED BY ML-KEM-768 (dev)"} if kem.substituted else {}
        add(k, "keygen", kem.keygen, **note)
        add(k, "encaps", lambda: kem.encaps(pk), **note)
        add(k, "decaps", lambda: kem.decaps(sk, ct), **note)
        sizes.append({"algorithm": k, "public_key": len(pk), "ciphertext": len(ct),
                      "signature": "", "shared_secret": len(ss), **note})
    msg = os.urandom(256)
    for s in SIGS:
        try:
            sig = SIG(s)
        except BackendError as ex:
            print(f"  {s}: SKIPPED ({ex})"); continue
        slow = s.startswith("SLH")                 # seconds per signature
        n, w = (max(3, it // 100), 1) if slow else (it, wu)
        pk, sk = sig.keygen(); sg = sig.sign(sk, msg)
        add(s, "keygen", sig.keygen, n, w)
        add(s, "sign", lambda: sig.sign(sk, msg), n, w)
        add(s, "verify", lambda: sig.verify(pk, msg, sg), n, w)
        sizes.append({"algorithm": s, "public_key": len(pk), "ciphertext": "",
                      "signature": len(sg), "shared_secret": ""})
    for a in AEADS:
        aead = AEAD(a); key = os.urandom(aead.key_len); nonce = os.urandom(16)
        n = max(10, it // 10) if a == "Ascon-AEAD128" else it   # pure Python: slower
        for L in PAYLOADS:
            pt = os.urandom(L)
            add(a, "encrypt", lambda: aead.encrypt(key, nonce, b"ad", pt), n, wu // 10,
                payload_bytes=L)
    add("KMAC256 (KDF)", "kdf", lambda: kdf(os.urandom(32), os.urandom(97), os.urandom(32), 48))
    add("SHA3-256", "hash", lambda: H(msg * 16), payload_bytes=len(msg) * 16)
    return rows, sizes


def sensor_rows(clock):
    """Cortex-M4 values from the calibration file (never measured here)."""
    if not clock.valid:
        return []
    cal, rows = clock.cal, []
    for op, e in cal.cycles.items():
        if "per_call" in e:                       # size-dependent (hash)
            for L in (136, 1024, 4096):
                c = e["per_call"] + e.get("per_byte", 0) * L if e["per_call"] else 0
                rows.append({"operation": f"{op}:{L}B", "cycles": int(c),
                             "time_ms": 1e3 * cal.seconds(c) if c else "",
                             "source": e.get("source", "")})
            continue
        rows.append({"operation": op, "cycles": e["cycles"],
                     "time_ms": 1e3 * cal.seconds(e["cycles"]) if e["cycles"] else "",
                     "source": e.get("source", "")})
    for a, e in cal.aead.items():
        for L in PAYLOADS:
            try:
                c = cal.aead_cycles(a, L)
                rows.append({"operation": f"aead:{a}:{L}B", "cycles": c,
                             "time_ms": 1e3 * cal.seconds(c), "source": e.get("source", "")})
            except CalibrationMissing:
                rows.append({"operation": f"aead:{a}:{L}B", "cycles": 0, "time_ms": "",
                             "source": "MISSING"})
    return rows


def level1_rows():
    p = ROOT / "level1/results.csv"
    if not p.exists():
        print("  level1/results.csv not found: stack and code size not included "
              "(see level1/README.md)")
        return []
    with p.open() as f:
        return list(csv.DictReader(f))


def main():
    args = parse_args(__doc__)
    cfg = load_config()
    clock = make_clock(args.mode)
    it, wu = cfg["e1"]["iterations"], cfg["e1"]["warmup"]
    if args.quick:
        it, wu = 20, 2
    d = out_dir(args.mode)
    print("E1 - gateway (host processor)")
    rows, sizes = gateway_rows(it, wu)
    write_csv(d / "e1_gateway.csv", rows)
    write_csv(d / "e1_sizes.csv", sizes)
    print("E1 - sensor (Cortex-M4 calibration)")
    srows = sensor_rows(clock)
    missing = [r["operation"] for r in srows if not r["cycles"]]
    if missing:
        print(f"  WARNING: {len(missing)} values missing in calibration.toml: {missing[:4]} ...")
    write_csv(d / "e1_sensor.csv", srows)
    write_csv(d / "e1_level1.csv", level1_rows())
    manifest(args.mode, "E1", {"iterations": it, "warmup": wu})


if __name__ == "__main__":
    main()
