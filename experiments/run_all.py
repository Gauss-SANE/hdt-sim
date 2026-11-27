"""Run the whole campaign: backend check, tests, then E1 to E7.

    python experiments/run_all.py                 # thesis results (calibrated)
    python experiments/run_all.py --mode host --quick   # quick development run

The campaign stops at the first error. In calibrated mode it refuses to
start if a profile is not available (liboqs missing) or if a development
substitution (HDTSIM_DEV_SUBSTITUTE=1) is active.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd):
    print("\n$ " + " ".join(cmd), flush=True)
    r = subprocess.run(cmd, cwd=ROOT)
    if r.returncode:
        sys.exit(r.returncode)


def main():
    extra = sys.argv[1:]
    calibrated = "host" not in extra
    if calibrated and os.environ.get("HDTSIM_DEV_SUBSTITUTE") == "1":
        sys.exit("STOP: HDTSIM_DEV_SUBSTITUTE=1 is set; unset it for the thesis results.")
    py = sys.executable
    run([py, "-m", "hdtsim.crypto_backend"])
    if calibrated:
        sys.path.insert(0, str(ROOT))
        from hdtsim.crypto_backend import PROFILES, BackendError, Suite
        for p in PROFILES:
            try:
                Suite.from_profile(p)
            except BackendError as e:
                sys.exit(f"STOP: profile {p} unavailable: {e}")
    run([py, "-m", "pytest", "-q", "tests"])
    for script in ["e1_primitives.py", "e2_e3_protocol.py", "e4_e7_system.py"]:
        run([py, f"experiments/{script}", *extra])
    print("\nDone. Results in results/" + ("calibrated" if calibrated else "host") + "/")


if __name__ == "__main__":
    main()
