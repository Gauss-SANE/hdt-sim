"""Import Cortex-M4 values from a pqm4 `benchmarks.md` file.

pqm4 (https://github.com/mupq/pqm4) publishes, in benchmarks.md, tables
of the form

| scheme | implementation | key generation [cycles] | encapsulation [cycles] | decapsulation [cycles] |
| ml-kem-512 (1000 executions) | m4fspeed | AVG: 433,467 <br /> MIN: ... | AVG: ... | AVG: ... |

with the same layout for signatures (sign / verify), for memory
(stack in bytes) and for code size (.text in bytes). The same format is
produced by your own QEMU runs (level1/README.md), so this tool reads
both.

Usage
-----
  # 1) cycles of the sensor operations -> config/calibration.toml
  python tools/import_pqm4.py cycles path/to/pqm4/benchmarks.md

  # 2) stack and code size -> level1/results.csv (used by E1)
  python tools/import_pqm4.py level1 path/to/benchmarks.md --source "pqm4 published"
  python tools/import_pqm4.py level1 my_qemu_benchmarks.md --source "QEMU mps2-an386" --append

Only the values found are written; every value keeps its source
(file, scheme, implementation), so the thesis can cite it.
"""
from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# which pqm4 scheme / implementation / column gives which sensor operation
WANTED = {
    "kem_encaps:ML-KEM-512": ("ml-kem-512", ["m4fspeed", "m4f"], "encapsulation"),
    "kem_encaps:ML-KEM-768": ("ml-kem-768", ["m4fspeed", "m4f"], "encapsulation"),
    "sig_verify:ML-DSA-44": ("ml-dsa-44", ["m4f", "m4fstack"], "verify"),
    "sig_verify:ML-DSA-65": ("ml-dsa-65", ["m4f", "m4fstack"], "verify"),
}


def _num(cell: str):
    m = re.search(r"AVG:\s*([\d,]+)", cell) or re.search(r"^\s*([\d,]+)\s*$", cell)
    return int(m.group(1).replace(",", "")) if m else None


def parse_tables(text: str):
    """Yield (kind, header, rows); kind in {'speed', 'memory', 'size'}."""
    section = "speed"
    header = None
    for line in text.splitlines():
        low = line.lower()
        if line.startswith("#"):
            if "memory" in low or "stack" in low:
                section = "memory"
            elif "size" in low:
                section = "size"
            elif "speed" in low:
                section = "speed"
            header = None
            continue
        if not line.startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0].lower() == "scheme":
            header = [c.lower() for c in cells]
            continue
        if header is None or set(cells[0]) <= set("-: "):
            continue
        scheme = re.sub(r"\s*\(.*\)", "", cells[0]).strip().lower()
        yield section, header, scheme, cells[1].strip().lower(), cells


def find(text, scheme, impls, column, section="speed"):
    found = {}
    for sec, header, sch, impl, cells in parse_tables(text):
        if sec != section or sch != scheme:
            continue
        for i, h in enumerate(header):
            if h.startswith(column) and i < len(cells):
                v = _num(cells[i])
                if v is not None:
                    found[impl] = v
    for impl in impls:
        if impl in found:
            return found[impl], impl
    return None, None


def cmd_cycles(md: Path):
    text = md.read_text()
    cal = ROOT / "config/calibration.toml"
    toml = cal.read_text()
    for op, (scheme, impls, col) in WANTED.items():
        v, impl = find(text, scheme, impls, col)
        if v is None:
            print(f"  {op:<24} not found in {md.name}")
            continue
        src = f"pqm4 {md.name}: {scheme} {impl} {col} (AVG)"
        pattern = re.compile(r'^"' + re.escape(op) + r'"\s*=\s*\{[^}]*\}', re.M)
        new = f'"{op}" = {{ cycles = {v}, source = "{src}" }}'
        if not pattern.search(toml):
            print(f"  {op}: line not found in calibration.toml"); continue
        toml = pattern.sub(new, toml)
        print(f"  {op:<24} = {v:>12,} cycles   ({impl})")
    cal.write_text(toml)
    print(f"written: {cal.relative_to(ROOT)}  (the other lines are unchanged)")


def cmd_level1(md: Path, source: str, append: bool):
    text = md.read_text()
    rows = []
    for sec, header, scheme, impl, cells in parse_tables(text):
        if sec not in ("memory", "size"):
            continue
        for i, h in enumerate(header[2:], start=2):
            if i < len(cells):
                v = _num(cells[i])
                if v is not None:
                    rows.append({"scheme": scheme, "implementation": impl,
                                 "metric": f"{sec}:{h}", "value": v, "source": source})
    out = ROOT / "level1/results.csv"
    mode = "a" if append and out.exists() else "w"
    with out.open(mode, newline="") as f:
        w = csv.DictWriter(f, fieldnames=["scheme", "implementation", "metric", "value", "source"])
        if mode == "w":
            w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} values written to {out.relative_to(ROOT)}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("cycles"); a.add_argument("benchmarks_md", type=Path)
    b = sub.add_parser("level1"); b.add_argument("benchmarks_md", type=Path)
    b.add_argument("--source", required=True); b.add_argument("--append", action="store_true")
    args = p.parse_args()
    if args.cmd == "cycles":
        cmd_cycles(args.benchmarks_md)
    else:
        cmd_level1(args.benchmarks_md, args.source, args.append)


if __name__ == "__main__":
    main()
