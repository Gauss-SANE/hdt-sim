"""Shared helpers for the experiment scripts (E1-E7).

Every script accepts:
  --mode calibrated   (default) sensor times from config/calibration.toml:
                      the ONLY mode whose results may go in the thesis
  --mode host         development: host times, results marked NOT VALID
  --quick             fewer runs / shorter durations, to test the scripts

Results are written to results/<mode>/ as CSV files (one row per run)
and PNG figures. A file results/<mode>/MANIFEST.txt records the versions
of the libraries, the backend status and the parameters used.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import platform
import statistics
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from hdtsim.calibration import Calibration, CalibrationMissing, SensorClock  # noqa: E402
from hdtsim.crypto_backend import report  # noqa: E402

# colour of each configuration: fixed by configuration, never by rank
PALETTE = {"C0": "#257de0", "C1": "#f47230", "C2": "#00b894", "C3": "#f2a600",
           "C4": "#ee7fac", "LOW": "#6b7280", "HIGH": "#374151"}
INK, GRID = "#1f2937", "#e5e7eb"


def parse_args(description: str):
    p = argparse.ArgumentParser(description=description)
    p.add_argument("--mode", choices=["calibrated", "host"], default="calibrated")
    p.add_argument("--quick", action="store_true", help="short run to test the script")
    p.add_argument("--profiles", nargs="*", help="override the list of configurations")
    return p.parse_args()


def load_config():
    return tomllib.loads((ROOT / "config/experiments.toml").read_text())


def make_clock(mode: str) -> SensorClock:
    if mode == "host":
        print("WARNING: --mode host -> sensor times are HOST times; results are NOT valid "
              "for the thesis (development only).")
        return SensorClock(None, "host")
    cal = Calibration.load()
    clock = SensorClock(cal, "calibrated")
    return clock


def profiles(cfg, args):
    return args.profiles or (cfg["configs"] + cfg.get("extra_profiles", []))


def out_dir(mode: str) -> Path:
    d = ROOT / "results" / mode
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_csv(path: Path, rows: list[dict]):
    if not rows:
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print(f"  -> {path.relative_to(ROOT)} ({len(rows)} rows)")


def summarize(rows: list[dict], by: list[str], fields: list[str]) -> list[dict]:
    """Mean, standard deviation and 95 % confidence interval per group."""
    groups: dict = {}
    for r in rows:
        groups.setdefault(tuple(r[b] for b in by), []).append(r)
    out = []
    for key, rs in groups.items():
        row = dict(zip(by, key)); row["n"] = len(rs)
        for f in fields:
            v = [r[f] for r in rs if isinstance(r.get(f), (int, float))]
            if not v:
                continue
            m = statistics.mean(v); s = statistics.stdev(v) if len(v) > 1 else 0.0
            row[f + "_mean"] = m
            row[f + "_std"] = s
            row[f + "_ci95"] = 1.96 * s / len(v) ** 0.5
        out.append(row)
    return out


def manifest(mode: str, name: str, extra: dict):
    d = out_dir(mode)
    with (d / "MANIFEST.txt").open("a") as f:
        f.write(f"\n=== {name}  {dt.datetime.now().isoformat(timespec='seconds')}\n")
        f.write(f"python {platform.python_version()} on {platform.platform()}\n")
        f.write(report() + "\n")
        for k, v in extra.items():
            f.write(f"{k} = {v}\n")
        if mode == "host":
            f.write("MODE HOST: NOT VALID FOR THE THESIS\n")


# ---------------------------------------------------------------------------
# Figures: one axis, configuration names on the axis, recessive grid
# ---------------------------------------------------------------------------
def bar_chart(path: Path, labels, values, ylabel, title, errors=None, mode="calibrated"):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(6.0, 3.4), dpi=200)
    colors = [PALETTE.get(l, "#6b7280") for l in labels]
    ax.bar(labels, values, color=colors, width=0.6, yerr=errors, capsize=3,
           error_kw={"elinewidth": 1, "ecolor": INK}, edgecolor="white", linewidth=2)
    for i, v in enumerate(values):
        ax.annotate(_fmt(v), (i, v), xytext=(0, 3), textcoords="offset points",
                    ha="center", va="bottom", fontsize=8, color=INK)
    _style(ax, ylabel, title, mode)
    fig.tight_layout(); fig.savefig(path); plt.close(fig)
    print(f"  -> {path.relative_to(ROOT)}")


def line_chart(path: Path, x, series: dict, xlabel, ylabel, title, mode="calibrated", logy=False):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(7.0, 3.4), dpi=200)
    for name, ys in series.items():
        ax.plot(x, ys, marker="o", markersize=4, linewidth=2,
                color=PALETTE.get(name, "#6b7280"), label=name)
    if logy:
        ax.set_yscale("log")
    ax.set_xlabel(xlabel, color=INK)
    if len(series) >= 2:
        ax.legend(frameon=False, fontsize=8, loc="upper left", bbox_to_anchor=(1.01, 1.0))
    _style(ax, ylabel, title, mode)
    fig.tight_layout(); fig.savefig(path); plt.close(fig)
    print(f"  -> {path.relative_to(ROOT)}")


def _style(ax, ylabel, title, mode):
    ax.set_ylabel(ylabel, color=INK)
    ax.set_title(title + ("   [HOST MODE - NOT VALID]" if mode == "host" else ""),
                 fontsize=10, color=INK, loc="left")
    ax.grid(axis="y", color=GRID, linewidth=0.8); ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#9ca3af")
    ax.tick_params(colors=INK, labelsize=8)


def _fmt(v):
    if v >= 1000:
        return f"{v:,.0f}"
    if v >= 10:
        return f"{v:.0f}"
    return f"{v:.2g}"


def exit_missing(e: CalibrationMissing):
    print(f"\nSTOP: {e}\nNo result is produced with an invented value. Fill the file, "
          f"or use --mode host for a development run.")
    sys.exit(2)
