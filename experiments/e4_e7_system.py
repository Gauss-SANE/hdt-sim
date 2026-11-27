"""E4-E7 -- system-level experiments on the two prototypes.

E4  end-to-end alarm latency in remote patient monitoring (RPM)
E5  energy and bandwidth of the sensors over one day of telemetry
E6  scalability of the gateway in the smart hospital
    (devices in [10..200], mean event interval in {10, 60} s)
E7  behaviour of the two scenarios: summary table of all of the above

Each configuration is simulated `runs` times with seeds seed+0..seed+runs-1
(different radio jitter and losses, and different hospital arrivals).

Outputs: e4_e5_rpm_runs.csv, e4_e5_rpm_summary.csv, e6_hospital_runs.csv,
e6_hospital_summary.csv, e7_summary.csv and figures.
"""
from __future__ import annotations

from common import (CalibrationMissing, bar_chart, exit_missing, line_chart, load_config,
                    make_clock, manifest, out_dir, parse_args, profiles, summarize, write_csv)

from sim.system import run_hospital, run_rpm

RPM_FIELDS = ["handshake_s_mean", "handshake_bytes", "msg_latency_median_ms",
              "msg_latency_p95_ms", "alarm_latency_median_ms", "alarm_latency_p95_ms",
              "sensor_tx_bytes_per_day", "sensor_air_bytes_per_day", "ble_packets_per_day", "energy_cpu_j_per_day",
              "energy_radio_j_per_day"]
HOSP_FIELDS = ["handshake_median_s", "handshake_p95_s", "handshake_max_s",
               "gateway_utilization", "event_latency_median_ms", "event_latency_p95_ms"]


def main():
    args = parse_args(__doc__)
    cfg = load_config()
    clock = make_clock(args.mode)
    runs = cfg["e2"]["runs"]
    devices = cfg["hospital"]["devices"]
    intervals = cfg["hospital"]["mean_event_interval_s"]
    if args.quick:
        runs = 2
        cfg["rpm"]["duration_s"] = 300
        cfg["hospital"]["duration_s"] = 120
        devices = devices[:3]
        intervals = intervals[:1]
    profs = profiles(cfg, args)
    d = out_dir(args.mode)
    try:
        # E4 + E5 --------------------------------------------------------
        rpm = []
        for p in profs:
            print(f"E4/E5 RPM {p}: {runs} runs")
            for r in range(runs):
                row = run_rpm(cfg, p, clock, cfg["seed"] + r)
                row["run"] = r
                rpm.append(row)
        # E6 ----------------------------------------------------------------
        hosp = []
        for p in profs:
            for n in devices:
                for iv in intervals:
                    print(f"E6 hospital {p}: {n} devices, 1 event / {iv} s, {runs} runs")
                    for r in range(runs):
                        row = run_hospital(cfg, p, clock, cfg["seed"] + r, n, iv)
                        row["run"] = r
                        hosp.append(row)
    except CalibrationMissing as e:
        exit_missing(e)

    write_csv(d / "e4_e5_rpm_runs.csv", rpm)
    rs = summarize(rpm, ["profile"], RPM_FIELDS)
    write_csv(d / "e4_e5_rpm_summary.csv", rs)
    write_csv(d / "e6_hospital_runs.csv", hosp)
    hs = summarize(hosp, ["profile", "devices", "mean_event_interval_s"], HOSP_FIELDS)
    write_csv(d / "e6_hospital_summary.csv", hs)

    # E7: one row per configuration, both scenarios --------------------------
    e7 = []
    for s in rs:
        p = s["profile"]
        big = [h for h in hs if h["profile"] == p and h["devices"] == max(devices)
               and h["mean_event_interval_s"] == min(intervals)]
        e7.append({"profile": p,
                   "rpm_alarm_latency_p95_ms": s.get("alarm_latency_p95_ms_mean"),
                   "rpm_tx_kB_per_day": s["sensor_tx_bytes_per_day_mean"] / 1e3,
                   "rpm_energy_j_per_day": (s.get("energy_cpu_j_per_day_mean", 0)
                                            + s.get("energy_radio_j_per_day_mean", 0)) or None,
                   f"hospital_{max(devices)}dev_handshake_p95_s":
                       big[0]["handshake_p95_s_mean"] if big else None,
                   f"hospital_{max(devices)}dev_gateway_utilization":
                       big[0]["gateway_utilization_mean"] if big else None})
    write_csv(d / "e7_summary.csv", e7)

    # figures ------------------------------------------------------------
    labels = [s["profile"] for s in rs]
    if all("alarm_latency_p95_ms_mean" in s for s in rs):
        bar_chart(d / "e4_alarm_latency_p95.png", labels,
                  [s["alarm_latency_p95_ms_mean"] for s in rs], "p95 latency (ms)",
                  "E4 - Alarm latency, sensor to twin", [s["alarm_latency_p95_ms_ci95"] for s in rs],
                  mode=args.mode)
    bar_chart(d / "e5_bytes_per_day.png", labels,
              [s["sensor_tx_bytes_per_day_mean"] / 1e6 for s in rs], "MB / day (3 sensors)",
              "E5 - Data sent by the sensors per day", mode=args.mode)
    if all("energy_cpu_j_per_day_mean" in s for s in rs):
        bar_chart(d / "e5_energy_per_day.png", labels,
                  [s["energy_cpu_j_per_day_mean"] + s["energy_radio_j_per_day_mean"] for s in rs],
                  "J / day (3 sensors)", "E5 - Sensor energy per day", mode=args.mode)
    for iv in intervals:
        series = {p: [next(h["handshake_p95_s_mean"] for h in hs if h["profile"] == p
                           and h["devices"] == n and h["mean_event_interval_s"] == iv)
                      for n in devices] for p in profs}
        line_chart(d / f"e6_handshake_p95_iv{iv}.png", devices, series, "number of devices",
                   "handshake p95 (s)", f"E6 - Handshake completion, 1 event / {iv} s",
                   mode=args.mode)
        series = {p: [100 * next(h["gateway_utilization_mean"] for h in hs if h["profile"] == p
                                 and h["devices"] == n and h["mean_event_interval_s"] == iv)
                      for n in devices] for p in profs}
        line_chart(d / f"e6_gateway_cpu_iv{iv}.png", devices, series, "number of devices",
                   "gateway CPU (%)", f"E6 - Gateway utilization, 1 event / {iv} s",
                   mode=args.mode)
    manifest(args.mode, "E4-E7", {"runs": runs, "profiles": profs, "devices": devices,
                                  "intervals": intervals, "rpm": cfg["rpm"],
                                  "hospital": cfg["hospital"]})


if __name__ == "__main__":
    main()
