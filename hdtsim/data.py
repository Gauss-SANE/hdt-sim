"""Vital-sign data for the remote patient monitoring prototype.

Real data: BIDMC PPG and Respiration Dataset (PhysioNet). Put the files
`bidmc_XX_Numerics.csv` (1 Hz: HR, PULSE, RESP, SpO2) in data/bidmc/
(see README, section 5). If they are absent, a clearly labelled
synthetic signal is used instead, and the results are marked as such.
"""
from __future__ import annotations

import csv
import math
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_bidmc_spo2(patient: int = 1):
    """Return (list of SpO2 values at 1 Hz, source label)."""
    path = ROOT / "data" / "bidmc" / f"bidmc_{patient:02d}_Numerics.csv"
    if path.exists():
        with path.open() as f:
            rows = list(csv.reader(f))
        header = [h.strip() for h in rows[0]]
        col = header.index("SpO2")
        values = []
        for r in rows[1:]:
            try:
                values.append(float(r[col]))
            except (ValueError, IndexError):
                continue
        return values, f"BIDMC patient {patient:02d}"
    return synthetic_spo2(480, seed=patient), "SYNTHETIC (BIDMC files not found)"


def synthetic_spo2(n: int, seed: int = 1):
    """Baseline around 96 % with noise and two desaturation episodes."""
    rng = random.Random(seed)
    out = []
    for i in range(n):
        v = 96 + rng.gauss(0, 0.6)
        for c in (n // 3, 2 * n // 3):
            v -= 9 * math.exp(-((i - c) / 12) ** 2)
        out.append(round(v, 1))
    return out


def load_spo2_series(duration_s: int, patients=None):
    """At least `duration_s` SpO2 values at 1 Hz, from real BIDMC records.

    Each BIDMC record lasts 8 min (481 s), so the records of the patients in
    `patients` (config/experiments.toml, rpm.bidmc_patients) are concatenated
    in that order until the duration is covered. Only 3 of the 53 records
    (22, 32, 49) contain SpO2 < 90 %, so the list mixes them with normal
    records: the alarm rule then fires on real desaturations.
    Missing values (NaN) are skipped. Returns (values, source label)."""
    patients = list(patients or range(1, 54))
    values, used = [], []
    for patient in patients:
        v, src = load_bidmc_spo2(patient)
        if src.startswith("SYNTHETIC"):
            break
        values += [x for x in v if not math.isnan(x)]
        used.append(f"{patient:02d}")
        if len(values) >= duration_s:
            return values[:duration_s], "BIDMC patients " + ",".join(used)
    if values:
        return values, "BIDMC patients " + ",".join(used) + " (shorter than requested)"
    return synthetic_spo2(duration_s, seed=1), "SYNTHETIC (BIDMC files not found)"
