"""E2 -- cost of each phase of P1-P5, and E3 -- variant A versus variant B.

For every configuration and every run (30 by default):
  P1  derivation of K_SG                                (sensor, gateway)
  P2  full handshake over the BLE link: sensor time (Cortex-M4),
      gateway time (host), bytes of M1/M2/M3, packets, total time
  P3  protection of one 64-byte measurement            (sensor, gateway)
  P4  one ratchet step KMAC256(K, "ratchet")            (sensor)
  P5  archive of a twin record (AES-256-GCM + SLH-DSA)  (platform, run 0)

E3 is computed from the same runs: variant A (C3 = BALANCED-A) against
variant B (C4 = BALANCED-B, and LOW), with the energy of the handshake
when config/energy.toml is filled.

Outputs: e2_runs.csv, e2_summary.csv, e3_variants.csv and figures.
"""
from __future__ import annotations

import os
import time

from common import (CalibrationMissing, bar_chart, exit_missing, load_config, make_clock,
                    manifest, out_dir, parse_args, profiles, summarize, write_csv)

from hdtsim.crypto_backend import suite_is_valid
from hdtsim.handshake import GatewayHandshake, Meter, SensorHandshake
from hdtsim.keccak import kmac256
from hdtsim.netem import Link
from hdtsim.record import OVERHEAD, RecordReceiver, RecordSender
from hdtsim.registration import derive_ksg
from hdtsim.twin import TwinService
from sim.system import _setup, timed_handshake

PAYLOAD = 64


def one_run(profile, cfg, clock, seed, run, archive):
    suite, gw, creds = _setup(profile, 1)
    cred = creds[0]
    ble = Link.from_config("ble", cfg["links"]["ble"], seed + run)
    row = {"profile": profile, "run": run, "variant": suite.profile.variant,
           "valid": clock.valid and suite_is_valid(suite)}

    # P1 ------------------------------------------------------------------
    t0 = time.perf_counter_ns(); derive_ksg(cred.k_dev, gw.gateway_id)
    p1_host = (time.perf_counter_ns() - t0) / 1e9
    row["p1_sensor_ms"] = 1e3 * (p1_host if not clock.valid
                                 else clock.cal.seconds(clock.cal.op_cycles("kdf")))
    row["p1_gateway_ms"] = 0.0          # G receives K_SG from the platform

    # P2: operations, then the timed exchange over BLE ----------------------
    s = SensorHandshake(suite, cred, Meter()); g = GatewayHandshake(suite, gw, Meter())
    m1 = s.start(); m2 = g.on_m1(m1); m3 = s.on_m2(m2); g.on_m3(m3)
    row["p2_sensor_ms"] = 1e3 * clock.handshake_seconds(s.m)
    row["p2_gateway_ms"] = g.m.host_ns("gateway") / 1e6
    row["m1_bytes"], row["m2_bytes"], row["m3_bytes"] = len(m1), len(m2), len(m3)
    row["p2_bytes"] = len(m1) + len(m2) + len(m3)
    row["sensor_ops"] = " ".join(o if not n else f"{o}({n}B)" for o, n in s.m.items("sensor"))
    h = timed_handshake(suite, cred, gw, clock, ble, 0.0, 0.0)
    row["p2_total_ms"] = 1e3 * h["duration"]
    row["p2_packets"] = h["packets"]

    # P3 ------------------------------------------------------------------
    tx = RecordSender(suite.aead, h["sensor_keys"].k_up, cred.pid, 0)
    rx = RecordReceiver(suite.aead, h["gw_keys"].k_up, cred.pid, 0)
    pt = os.urandom(PAYLOAD)
    t0 = time.perf_counter_ns(); frame = tx.seal(pt); seal_ns = time.perf_counter_ns() - t0
    t0 = time.perf_counter_ns(); assert rx.open(frame) == pt; open_ns = time.perf_counter_ns() - t0
    row["p3_sensor_ms"] = 1e3 * clock.aead_seconds(suite.aead.name, PAYLOAD, seal_ns)
    row["p3_gateway_ms"] = open_ns / 1e6
    row["p3_overhead_bytes"] = len(frame) - PAYLOAD
    assert row["p3_overhead_bytes"] == OVERHEAD

    # P4 ------------------------------------------------------------------
    t0 = time.perf_counter_ns(); kmac256(h["sensor_keys"].k_up, b"ratchet", 16)
    p4_host = (time.perf_counter_ns() - t0) / 1e9
    row["p4_sensor_ms"] = 1e3 * (p4_host if not clock.valid
                                 else clock.cal.seconds(clock.cal.op_cycles("kdf")))

    # P5 (platform side; slow with SLH-DSA, so only once) -------------------
    if archive:
        tw = TwinService(cfg["rpm"]["spo2_alarm_threshold"])
        tw.update(cred.pid, {"spo2": 97.0, "hr": 72}, 0.0)
        t0 = time.perf_counter_ns(); a = tw.archive(cred.pid)
        row["p5_archive_ms"] = (time.perf_counter_ns() - t0) / 1e6
        row["p5_signature"] = tw.sig.name if tw.sig else "none (liboqs missing)"
        row["p5_signature_bytes"] = len(a["sig"])

    # energy of the handshake (E3) ----------------------------------------
    if clock.valid:
        try:
            cyc = clock.cal.ops_cycles(s.m.items("sensor"))
            row["p2_energy_cpu_mj"] = 1e3 * clock.cal.cpu_joules(cyc)
            hdr = cfg["links"]["ble"]["header_bytes"]
            row["p2_energy_radio_mj"] = 1e3 * clock.cal.radio_joules(
                len(m1) + len(m3) + hdr * h["packets_tx"], len(m2) + hdr * h["packets_rx"])
            row["p2_energy_mj"] = row["p2_energy_cpu_mj"] + row["p2_energy_radio_mj"]
        except CalibrationMissing as e:
            row["energy_note"] = str(e)
    return row


FIELDS = ["p1_sensor_ms", "p2_sensor_ms", "p2_gateway_ms", "p2_total_ms", "p2_bytes",
          "m1_bytes", "m2_bytes", "m3_bytes", "p2_packets", "p3_sensor_ms", "p3_gateway_ms",
          "p3_overhead_bytes", "p4_sensor_ms", "p5_archive_ms", "p2_energy_mj",
          "p2_energy_cpu_mj", "p2_energy_radio_mj"]


def main():
    args = parse_args(__doc__)
    cfg = load_config()
    clock = make_clock(args.mode)
    runs = 3 if args.quick else cfg["e2"]["runs"]
    profs = profiles(cfg, args)
    rows = []
    try:
        for p in profs:
            print(f"E2 {p}: {runs} runs")
            for r in range(runs):
                rows.append(one_run(p, cfg, clock, cfg["seed"], r, archive=(r == 0)))
    except CalibrationMissing as e:
        exit_missing(e)
    d = out_dir(args.mode)
    write_csv(d / "e2_runs.csv", rows)
    summary = summarize(rows, ["profile", "variant"], FIELDS)
    write_csv(d / "e2_summary.csv", summary)

    # E3: variants -------------------------------------------------------
    e3 = [s for s in summary if s["profile"] in ("C3", "C4", "LOW", "BALANCED-A", "BALANCED-B")]
    write_csv(d / "e3_variants.csv", e3)

    labels = [s["profile"] for s in summary]
    bar_chart(d / "e2_handshake_bytes.png", labels, [s["p2_bytes_mean"] for s in summary],
              "bytes (M1 + M2 + M3)", "E2 - Handshake size per configuration", mode=args.mode)
    bar_chart(d / "e2_handshake_sensor_ms.png", labels,
              [s["p2_sensor_ms_mean"] for s in summary], "sensor time (ms)",
              "E2 - Sensor computation in P2", [s["p2_sensor_ms_ci95"] for s in summary],
              mode=args.mode)
    bar_chart(d / "e2_handshake_total_ms.png", labels,
              [s["p2_total_ms_mean"] for s in summary], "time (ms)",
              "E2 - Handshake completion over BLE", [s["p2_total_ms_ci95"] for s in summary],
              mode=args.mode)
    if all("p2_energy_mj_mean" in s for s in summary):
        bar_chart(d / "e3_handshake_energy_mj.png", labels,
                  [s["p2_energy_mj_mean"] for s in summary], "energy (mJ)",
                  "E3 - Sensor energy of one handshake", mode=args.mode)
    manifest(args.mode, "E2/E3", {"runs": runs, "profiles": profs, "payload": PAYLOAD})


if __name__ == "__main__":
    main()
