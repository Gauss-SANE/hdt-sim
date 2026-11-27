"""Build the figures (PDF) and LaTeX tables of Chapter 7 from the CSV results.

Every number of Chapter 7 comes from this script, so that the text can be
regenerated if the campaign is run again.

Usage: python tools/make_ch7.py [output_dir]   (default results/thesis_figures)
"""
import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import sys
ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results/calibrated"
L1 = ROOT / "level1/results.csv"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results/thesis_figures"; OUT.mkdir(parents=True, exist_ok=True)
TAB = OUT / "ch7_tables.tex"

CONF = ["C0", "C1", "C2", "C3", "C4", "LOW", "HIGH"]
LABEL = {"LOW": "Low", "HIGH": "High"}
COL = {"C0": "#257de0", "C1": "#f47230", "C2": "#00b894", "C3": "#f2a600",
       "C4": "#ee7fac", "LOW": "#008a17", "HIGH": "#6a4ce2"}
MARK = {"C0": "o", "C1": "s", "C2": "^", "C3": "D", "C4": "v", "LOW": "P", "HIGH": "X"}
INK, MUTED, GRID = "#191919", "#666666", "#e5e5e5"
S1, S2, S3 = "#257de0", "#f47230", "#00b894"

plt.rcParams.update({"font.size": 8.5, "axes.edgecolor": "#9c9c9c", "axes.labelcolor": INK,
                     "xtick.color": INK, "ytick.color": INK, "font.family": "serif",
                     "pdf.fonttype": 42})


def rd(name):
    return list(csv.DictReader(open(R / name)))


def by(rows, key="profile"):
    return {r[key]: r for r in rows}


def f(r, k):
    return float(r[k])


e2 = by(rd("e2_summary.csv"))
rpm = by(rd("e4_e5_rpm_summary.csv"))
hosp = rd("e6_hospital_summary.csv")
e1g = rd("e1_gateway.csv")
e1s = by(rd("e1_sensor.csv"), "operation")
sizes = by(rd("e1_sizes.csv"), "algorithm")
lab = [LABEL.get(c, c) for c in CONF]


def style(ax, ylabel):
    ax.set_ylabel(ylabel)
    ax.grid(axis="y", color=GRID, linewidth=0.6); ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)


def stacked(path, parts, names, colors, ylabel, fmt, ylim_pad=1.15):
    fig, ax = plt.subplots(figsize=(6.0, 2.7))
    x = range(len(CONF)); bottom = [0] * len(CONF)
    for vals, n, c in zip(parts, names, colors):
        ax.bar(x, vals, 0.58, bottom=bottom, color=c, label=n, edgecolor="white", linewidth=1.5)
        bottom = [b + v for b, v in zip(bottom, vals)]
    for i, t in enumerate(bottom):
        ax.annotate(fmt(t), (i, t), xytext=(0, 2), textcoords="offset points",
                    ha="center", va="bottom", fontsize=7.5, color=INK)
    ax.set_xticks(list(x), lab); ax.set_ylim(0, max(bottom) * ylim_pad)
    style(ax, ylabel)
    ax.legend(frameon=False, fontsize=7.5, loc="upper left", ncol=len(names))
    fig.tight_layout(); fig.savefig(path); plt.close(fig)


# Figure 1: handshake size per message ---------------------------------------
stacked(OUT / "fig_handshake_bytes.pdf",
        [[f(e2[c], k) for c in CONF] for k in ("m1_bytes_mean", "m2_bytes_mean", "m3_bytes_mean")],
        ["$M_1$ (S$\\to$G)", "$M_2$ (G$\\to$S)", "$M_3$ (S$\\to$G)"], [S1, S2, S3],
        "bytes per handshake", lambda t: f"{t:,.0f}")

# Figure 2: sensor energy of one handshake -----------------------------------
stacked(OUT / "fig_handshake_energy.pdf",
        [[f(e2[c], "p2_energy_cpu_mj_mean") for c in CONF],
         [f(e2[c], "p2_energy_radio_mj_mean") for c in CONF]],
        ["computation", "radio (on air)"], [S1, S2],
        "sensor energy per handshake (mJ)", lambda t: f"{t:.2f}")

# Figure 3: energy per day ---------------------------------------------------
stacked(OUT / "fig_energy_day.pdf",
        [[f(rpm[c], "energy_cpu_j_per_day_mean") for c in CONF],
         [f(rpm[c], "energy_radio_j_per_day_mean") for c in CONF]],
        ["cryptographic computation", "radio (all traffic)"], [S1, S2],
        "energy per day, 3 sensors (J)", lambda t: f"{t:.2f}", 1.2)

# Figure 4: hospital handshake p95 vs devices ---------------------------------
devs = sorted({int(r["devices"]) for r in hosp})
fig, ax = plt.subplots(figsize=(6.0, 2.9))
for c in CONF:
    ys = [1e3 * f(next(r for r in hosp if r["profile"] == c and int(r["devices"]) == d
                         and r["mean_event_interval_s"] == "10"), "handshake_p95_s_mean") for d in devs]
    ax.plot(devs, ys, color=COL[c], marker=MARK[c], markersize=4.5, linewidth=1.6,
            markeredgecolor="white", markeredgewidth=0.6)
    if c == "C2":
        continue                      # identical to C3 (same handshake): one label
    txt = "C2, C3" if c == "C3" else LABEL.get(c, c)
    dy = {"C3": 5, "C1": -5, "C4": 4, "LOW": -4}.get(c, 0)
    ax.annotate(txt, (devs[-1], ys[-1]), xytext=(6, dy), textcoords="offset points",
                va="center", fontsize=7.5, color=INK)
ax.set_xscale("log"); ax.set_xticks(devs, [str(d) for d in devs]); ax.minorticks_off()
ax.set_xlim(8, 300); ax.set_ylim(0, None)
ax.set_xlabel("number of devices joining within 60 s")
style(ax, "handshake completion, p95 (ms)")
# legend for the >= 2 series rule (identity also given by the direct labels)
handles = [plt.Line2D([], [], color=COL[c], marker=MARK[c], linewidth=1.6, markersize=4.5) for c in CONF]
ax.legend(handles, lab, frameon=False, fontsize=7, ncol=7, loc="lower center",
          bbox_to_anchor=(0.5, 1.0), handlelength=1.6, columnspacing=1.0)
fig.tight_layout(); fig.savefig(OUT / "fig_hospital_p95.pdf"); plt.close(fig)

# ---------------------------------------------------------------------------
# LaTeX tables
# ---------------------------------------------------------------------------
T = []
def n0(v): return f"{v:,.0f}".replace(",", "\\,")
def n1(v): return f"{v:.1f}"
def n2(v): return f"{v:.2f}"

# Table A: Level-1 validation (published vs QEMU) ------------------------------
l1 = list(csv.DictReader(open(L1)))
def l1v(s, i, m, src):
    for r in l1:
        if r["scheme"] == s and r["implementation"] == i and r["metric"] == m and r["source"].startswith(src):
            return int(r["value"])
rowsA = []
for s, i, ops in [("ml-kem-512", "m4fspeed", ["key generation", "encapsulation", "decapsulation"]),
                  ("ml-kem-768", "m4fspeed", ["key generation", "encapsulation", "decapsulation"]),
                  ("ml-dsa-44", "m4f", ["key generation", "sign", "verify"]),
                  ("ml-dsa-65", "m4f", ["key generation", "sign", "verify"])]:
    st_p = [l1v(s, i, f"memory:{o} [bytes]", "pqm4") for o in ops]
    st_q = [l1v(s, i, f"memory:{o} [bytes]", "QEMU") for o in ops]
    tx_p = l1v(s, i, "size:.text [bytes]", "pqm4"); tx_q = l1v(s, i, "size:.text [bytes]", "QEMU")
    name = s.upper().replace("ML-KEM-", "ML-KEM-").replace("ML-DSA-", "ML-DSA-")
    rowsA.append(f"{name} & \\texttt{{{i}}} & " + " / ".join(n0(v) for v in st_p) + " & "
                 + " / ".join(n0(v) for v in st_q) + f" & {n0(tx_p)} & {n0(tx_q)} & "
                 + (f"{100*(tx_q-tx_p)/tx_p:+.1f}\\,\\%" if tx_q != tx_p else "0") + " \\\\")
T.append("% Table: level-1 validation\n" + "\n".join(rowsA))

# Table B: sensor cost of the primitives (cycles -> ms at 168 MHz) --------------
def sen(op): return int(e1s[op]["cycles"])
rowsB = [
    ("ECDH P-256 key generation", "ecdh_keygen:P-256", "[P256]"),
    ("ECDH P-256 shared secret", "ecdh_shared:P-256", "[P256]"),
    ("ECDSA P-256 verification (C0)", "sig_verify:ECDSA-P-256", "[P256]"),
    ("ML-KEM-512 encapsulation", "kem_encaps:ML-KEM-512", "pqm4"),
    ("ML-KEM-768 encapsulation (High)", "kem_encaps:ML-KEM-768", "pqm4"),
    ("ML-DSA-44 verification", "sig_verify:ML-DSA-44", "pqm4"),
    ("ML-DSA-65 verification (High)", "sig_verify:ML-DSA-65", "pqm4"),
    ("KMAC256 key derivation", "kdf", "est."),
    ("Ascon-AEAD128, 64-byte message", "aead:Ascon-AEAD128:64B", "Oryx"),
    ("AES-128-GCM, 64-byte message", "aead:AES-128-GCM:64B", "Oryx"),
]
T.append("% Table: sensor primitives\n" + "\n".join(
    f"{n} & {n0(sen(o))} & {sen(o)/168e3:.2f} \\\\" for n, o, _ in rowsB))

# Table C: handshake per configuration ---------------------------------------
T.append("% Table: handshake\n" + "\n".join(
    f"{LABEL.get(c,c)} & {n0(f(e2[c],'m1_bytes_mean'))} / {n0(f(e2[c],'m2_bytes_mean'))} / {n0(f(e2[c],'m3_bytes_mean'))}"
    f" & {n0(f(e2[c],'p2_bytes_mean'))} & {n1(f(e2[c],'p2_packets_mean'))}"
    f" & {n2(f(e2[c],'p2_sensor_ms_mean'))} & {n1(f(e2[c],'p2_gateway_ms_mean'))}"
    f" & {n1(f(e2[c],'p2_total_ms_mean'))}\\,$\\pm$\\,{n1(f(e2[c],'p2_total_ms_ci95'))}"
    f" & {n2(f(e2[c],'p2_energy_mj_mean'))} \\\\" for c in CONF))

# Table D: RPM over one day ---------------------------------------------------
T.append("% Table: rpm\n" + "\n".join(
    f"{LABEL.get(c,c)} & {n1(f(rpm[c],'alarm_latency_median_ms_mean'))} & {n1(f(rpm[c],'alarm_latency_p95_ms_mean'))}"
    f" & {f(rpm[c],'sensor_tx_bytes_per_day_mean')/1e6:.3f} & {f(rpm[c],'sensor_air_bytes_per_day_mean')/1e6:.2f}"
    f" & {n2(f(rpm[c],'energy_cpu_j_per_day_mean'))} & {n2(f(rpm[c],'energy_radio_j_per_day_mean'))}"
    f" & {f(rpm[c],'energy_cpu_j_per_day_mean')/f(rpm[c],'energy_radio_j_per_day_mean'):.2f} \\\\" for c in CONF))

# Table E: hospital at 200 devices --------------------------------------------
def h(c, d, iv, k): return f(next(r for r in hosp if r["profile"] == c and int(r["devices"]) == d
                                  and r["mean_event_interval_s"] == str(iv)), k)
T.append("% Table: hospital\n" + "\n".join(
    f"{LABEL.get(c,c)} & {1e3*h(c,10,10,'handshake_p95_s_mean'):.0f} & {1e3*h(c,200,10,'handshake_p95_s_mean'):.0f}"
    f" & {1e3*h(c,200,10,'handshake_max_s_mean'):.0f} & {100*h(c,200,10,'gateway_utilization_mean'):.2f}"
    f" & {h(c,200,10,'event_latency_p95_ms_mean'):.1f} \\\\" for c in CONF))

TAB.write_text("\n\n".join(T) + "\n")
print(TAB.read_text())

# A few numbers quoted in the text
g = {(r["algorithm"], r["operation"], r["payload_bytes"]): float(r["median_us"]) for r in e1g}
print("gateway kdf us", g[("KMAC256 (KDF)", "kdf", "")], "ascon64", g[("Ascon-AEAD128", "encrypt", "64")],
      "aes64", g[("AES-128-GCM", "encrypt", "64")], "slh256 sign", g[("SLH-DSA-SHAKE-256s", "sign", "")])
for c in CONF:
    print(c, "cpu/radio day", f(rpm[c], "energy_cpu_j_per_day_mean"), f(rpm[c], "energy_radio_j_per_day_mean"),
          "hs share of day cpu", 3 * f(e2[c], "p2_energy_cpu_mj_mean") / 1e3 / f(rpm[c], "energy_cpu_j_per_day_mean"))
