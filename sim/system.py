"""System-level discrete-event simulation of the Health Digital Twin.

What is real and what is simulated
----------------------------------
* REAL: every cryptographic operation (handshakes, encryption, decryption,
  tags) is executed with the real libraries, so message sizes and
  protocol behaviour are exact, and gateway times are measured.
* CALIBRATED: the time of each sensor operation is the Cortex-M4 time
  from config/calibration.toml (SensorClock).
* SIMULATED: the radio and IP links (hdtsim.netem) and the queue of the
  gateway (one CPU core, first come first served).

Two scenarios (Table "Parameters of the two prototypes", Chapter 6):
  run_rpm()       remote patient monitoring: 3 sensors, 1 gateway
  run_hospital()  smart hospital: N devices sharing 1 gateway
"""
from __future__ import annotations

import heapq
import random
import statistics
import time

from hdtsim.crypto_backend import Suite, suite_is_valid
from hdtsim.data import load_spo2_series
from hdtsim.handshake import GatewayHandshake, Meter, SensorHandshake
from hdtsim.netem import Link
from hdtsim.record import OVERHEAD, RecordReceiver, RecordSender
from hdtsim.registration import RegistrationAuthority
from hdtsim.twin import TwinService


# ---------------------------------------------------------------------------
# One handshake with per-phase timing
# ---------------------------------------------------------------------------
def timed_handshake(suite, cred, gw, clock, ble: Link, t0: float, gw_free_at: float):
    """Run P2 for real and compute its timeline. Returns a dict."""
    s = SensorHandshake(suite, cred, Meter())
    g = GatewayHandshake(suite, gw, Meter())
    m1 = s.start()
    t = t0 + clock.handshake_seconds(s.m)                      # sensor: before M1
    dt, p1 = ble.transfer(len(m1)); t += dt
    g.m = Meter(); m2 = g.on_m1(m1)
    start = max(t, gw_free_at); t = start + g.m.host_ns("gateway") / 1e9
    busy = g.m.host_ns("gateway") / 1e9
    dt, p2 = ble.transfer(len(m2)); t += dt
    s.m = Meter(); m3 = s.on_m2(m2)
    t += clock.handshake_seconds(s.m)                          # sensor: after M2
    dt, p3 = ble.transfer(len(m3)); t += dt
    g.m = Meter(); keys = g.on_m3(m3)
    start2 = max(t, start + busy); t = start2 + g.m.host_ns("gateway") / 1e9
    busy += g.m.host_ns("gateway") / 1e9
    assert keys.k_up == s.keys.k_up
    return {"t_done": t, "duration": t - t0, "gw_busy": busy, "gw_free_at": t,
            "bytes": len(m1) + len(m2) + len(m3), "tx": len(m1) + len(m3), "rx": len(m2),
            "packets": p1 + p2 + p3, "packets_tx": p1 + p3, "packets_rx": p2, "gw_cpu_end": start2 + g.m.host_ns("gateway") / 1e9, "sensor_keys": s.keys, "gw_keys": keys}


def _setup(profile: str, n_sensors: int):
    suite = Suite.from_profile(profile)
    ra = RegistrationAuthority()
    gw = ra.create_gateway(b"gw-01", profile)
    creds = [ra.register_sensor(gw, f"patient-{i}") for i in range(n_sensors)]
    return suite, gw, creds


# ---------------------------------------------------------------------------
# Scenario 1: remote patient monitoring
# ---------------------------------------------------------------------------
def run_rpm(cfg: dict, profile: str, clock, seed: int):
    """3 sensors: SpO2 (1 msg/s), ECG (125 Hz, 1 msg/s), temperature (1/min)."""
    rpm = cfg["rpm"]
    ble = Link.from_config("ble", cfg["links"]["ble"], seed)
    wifi = Link.from_config("wifi", cfg["links"]["wifi"], seed)
    suite, gw, creds = _setup(profile, 3)
    names = ["spo2", "ecg", "temp"]
    spo2, source = load_spo2_series(rpm["duration_s"], rpm.get("bidmc_patients"))
    duration = min(rpm["duration_s"], len(spo2))
    twin = TwinService(rpm["spo2_alarm_threshold"])

    # handshakes at t = 0
    gw_free_at, hs, chans = 0.0, [], {}
    for name, cred in zip(names, creds):
        h = timed_handshake(suite, cred, gw, clock, ble, 0.0, gw_free_at)
        gw_free_at = h["gw_cpu_end"]
        hs.append(h)
        chans[name] = (cred, RecordSender(suite.aead, h["sensor_keys"].k_up, cred.pid, rpm["ratchet_every"]),
                       RecordReceiver(suite.aead, h["gw_keys"].k_up, cred.pid, rpm["ratchet_every"]))
    start = max(h["t_done"] for h in hs)

    # messages, ordered by measurement time
    msgs = []
    ecg_len = rpm["ecg_rate_hz"] * rpm["ecg_bytes_per_sample"]
    for i in range(duration):
        msgs.append((start + i, "spo2", f"spo2={spo2[i]:.1f};t={i}".encode()))
        msgs.append((start + i, "ecg", bytes(ecg_len)))
        if i % rpm["temperature_period_s"] == 0:
            msgs.append((start + i, "temp", f"temp=36.8;t={i}".encode()))
    msgs.sort(key=lambda m: m[0])

    lat_all, lat_alarm, tx_bytes, packets = [], [], 0, 0
    hdr = cfg["links"]["ble"]["header_bytes"]
    sensor_cycles_aead = 0
    for t_meas, name, payload in msgs:
        cred, tx, rx = chans[name]
        t0 = time.perf_counter_ns(); frame = tx.seal(payload); seal_ns = time.perf_counter_ns() - t0
        t = t_meas + clock.aead_seconds(suite.aead.name, len(payload), seal_ns)
        if clock.valid:
            sensor_cycles_aead += clock.cal.aead_cycles(suite.aead.name, len(payload))
        dt, p = ble.transfer(len(frame)); t += dt
        tx_bytes += len(frame); packets += p
        t0 = time.perf_counter_ns(); pt = rx.open(frame); open_ns = time.perf_counter_ns() - t0
        start_gw = max(t, gw_free_at); t = start_gw + open_ns / 1e9; gw_free_at = t
        dt, _ = wifi.transfer(len(pt) + cfg["links"]["wifi"]["tls_record_overhead"]); t += dt
        record = {}
        if name == "spo2":
            record["spo2"] = float(pt.split(b";")[0].split(b"=")[1])
        alarm = twin.update(cred.pid, record, t)
        lat_all.append(t - t_meas)
        if alarm:
            lat_alarm.append(t - t_meas)

    day = 86400 / duration
    hs_per_day = 86400 / rpm["key_full_rerun_s"]
    hs_tx = sum(h["tx"] for h in hs); hs_rx = sum(h["rx"] for h in hs)
    # on-air bytes: payload + one header per packet sent (retransmissions included)
    hs_air_tx = hs_tx + hdr * sum(h["packets_tx"] for h in hs)
    hs_air_rx = hs_rx + hdr * sum(h["packets_rx"] for h in hs)
    air_tx = tx_bytes + hdr * packets
    res = {
        "profile": profile, "data_source": source, "duration_s": duration,
        "valid": clock.valid and suite_is_valid(suite),
        "handshake_s_mean": statistics.mean(h["duration"] for h in hs),
        "handshake_bytes": hs[0]["bytes"], "handshake_packets": hs[0]["packets"],
        "msg_latency_median_ms": 1e3 * statistics.median(lat_all),
        "msg_latency_p95_ms": 1e3 * _pct(lat_all, 95),
        "alarms": len(lat_alarm),
        "alarm_latency_median_ms": 1e3 * statistics.median(lat_alarm) if lat_alarm else None,
        "alarm_latency_p95_ms": 1e3 * _pct(lat_alarm, 95) if lat_alarm else None,
        "sensor_tx_bytes_per_day": tx_bytes * day + hs_tx * hs_per_day,
        "record_overhead_bytes": OVERHEAD,
        "sensor_air_bytes_per_day": air_tx * day + hs_air_tx * hs_per_day,
        "ble_packets_per_day": packets * day,
    }
    if clock.valid:
        try:
            hs_cyc = sum(clock.cal.ops_cycles(_sensor_ops(suite, c, gw)) for c in creds[:1]) * 3
            cyc_day = sensor_cycles_aead * day + hs_cyc * hs_per_day
            res["energy_cpu_j_per_day"] = clock.cal.cpu_joules(cyc_day)
            res["energy_radio_j_per_day"] = clock.cal.radio_joules(
                air_tx * day + hs_air_tx * hs_per_day, hs_air_rx * hs_per_day)
        except Exception as e:                       # energy parameters missing
            res["energy_note"] = str(e)
    return res


def _sensor_ops(suite, cred, gw):
    s = SensorHandshake(suite, cred, Meter()); g = GatewayHandshake(suite, gw, Meter())
    s.on_m2(g.on_m1(s.start()))
    return s.m.items("sensor")


# ---------------------------------------------------------------------------
# Scenario 2: smart hospital (scalability of the gateway)
# ---------------------------------------------------------------------------
class EventLoop:
    """Minimal discrete-event engine: a heap of (time, seq, callback)."""

    def __init__(self):
        self.q, self.seq, self.now = [], 0, 0.0

    def at(self, t, fn):
        heapq.heappush(self.q, (t, self.seq, fn)); self.seq += 1

    def run(self, until=float("inf")):
        while self.q and self.q[0][0] <= until:
            self.now, _, fn = heapq.heappop(self.q)
            fn()


class Gateway:
    """One CPU core, first come first served. submit() -> callback at end."""

    def __init__(self, loop):
        self.loop, self.free_at, self.busy = loop, 0.0, 0.0

    def submit(self, service_s, done):
        start = max(self.loop.now, self.free_at)
        self.free_at = start + service_s; self.busy += service_s
        self.loop.at(self.free_at, done)


def _precompute_handshake(suite, cred, gw, clock):
    """Run P2 for real once; return the times and sizes the DES needs."""
    s = SensorHandshake(suite, cred, Meter()); g = GatewayHandshake(suite, gw, Meter())
    m1 = s.start(); pre = clock.handshake_seconds(s.m)
    g.m = Meter(); m2 = g.on_m1(m1); svc1 = g.m.host_ns("gateway") / 1e9
    s.m = Meter(); m3 = s.on_m2(m2); post = clock.handshake_seconds(s.m)
    g.m = Meter(); keys = g.on_m3(m3); svc3 = g.m.host_ns("gateway") / 1e9
    assert keys.k_up == s.keys.k_up
    return dict(pre=pre, post=post, svc1=svc1, svc3=svc3,
                l1=len(m1), l2=len(m2), l3=len(m3), ks=s.keys, kg=keys)


def run_hospital(cfg: dict, profile: str, clock, seed: int, n_devices: int, mean_interval: float):
    h = cfg["hospital"]
    rng = random.Random(f"{seed}-hospital-{n_devices}-{mean_interval}")
    ble = Link.from_config("ble", cfg["links"]["ble"], seed)
    suite, gw_cred, creds = _setup(profile, n_devices)
    loop = EventLoop(); gw = Gateway(loop)
    hs_dur, ev_lat = [], []

    def device(cred):
        p = _precompute_handshake(suite, cred, gw_cred, clock)
        tx = RecordSender(suite.aead, p["ks"].k_up, cred.pid, 0)
        rx = RecordReceiver(suite.aead, p["kg"].k_up, cred.pid, 0)
        t_join = rng.uniform(0, h["join_window_s"])

        def send(nbytes, then):                      # radio transfer
            dt, _ = ble.transfer(nbytes); loop.at(loop.now + dt, then)

        def join():
            loop.at(loop.now + p["pre"], lambda: send(p["l1"], m1_at_gw))

        def m1_at_gw():
            gw.submit(p["svc1"], lambda: send(p["l2"], m2_at_sensor))

        def m2_at_sensor():
            loop.at(loop.now + p["post"], lambda: send(p["l3"], m3_at_gw))

        def m3_at_gw():
            gw.submit(p["svc3"], ready)

        def ready():
            hs_dur.append(loop.now - t_join)
            schedule_event()

        def schedule_event():
            loop.at(loop.now + rng.expovariate(1 / mean_interval), event)

        def event():
            t_ev = loop.now
            payload = bytes(h["event_bytes"])
            t0 = time.perf_counter_ns(); frame = tx.seal(payload); seal_ns = time.perf_counter_ns() - t0
            t0 = time.perf_counter_ns(); rx.open(frame); open_s = (time.perf_counter_ns() - t0) / 1e9
            done = lambda: ev_lat.append(loop.now - t_ev)
            at_gw = lambda: gw.submit(open_s, done)
            loop.at(t_ev + clock.aead_seconds(suite.aead.name, len(payload), seal_ns),
                    lambda: send(len(frame), at_gw))
            schedule_event()

        loop.at(t_join, join)

    for cred in creds:
        device(cred)
    loop.run(until=h["duration_s"])
    return {
        "profile": profile, "devices": n_devices, "mean_event_interval_s": mean_interval,
        "valid": clock.valid and suite_is_valid(suite),
        "handshakes_completed": len(hs_dur),
        "handshake_median_s": statistics.median(hs_dur),
        "handshake_p95_s": _pct(hs_dur, 95),
        "handshake_max_s": max(hs_dur),
        "gateway_busy_s": gw.busy,
        "gateway_utilization": gw.busy / h["duration_s"],
        "events": len(ev_lat),
        "event_latency_median_ms": 1e3 * statistics.median(ev_lat) if ev_lat else None,
        "event_latency_p95_ms": 1e3 * _pct(ev_lat, 95) if ev_lat else None,
    }


def _pct(values, p):
    v = sorted(values)
    if not v:
        return None
    k = (len(v) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)
