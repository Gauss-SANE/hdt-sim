"""Cortex-M4 calibration (calibrated delays) and energy model -- Chapter 6.

The simulated sensor runs the real protocol code on the host processor.
Its *time* is then replaced by the time of the same operations on a
Cortex-M4, computed from published cycle counts:

        t = cycles / f                         (seconds)
        E_cpu = t * V * I_run                  (joules)
        E_radio = bytes * e_byte               (joules)

Missing values (0) raise CalibrationMissing, so that no result is ever
computed with an invented number. For development only, mode="host"
uses the host times instead (results then NOT valid for the thesis).
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class CalibrationMissing(RuntimeError):
    pass


@dataclass
class Calibration:
    f_hz: float
    cycles: dict
    aead: dict
    energy: dict

    @classmethod
    def load(cls, cal_path=None, energy_path=None) -> "Calibration":
        cal = tomllib.loads(Path(cal_path or ROOT / "config/calibration.toml").read_text())
        en = tomllib.loads(Path(energy_path or ROOT / "config/energy.toml").read_text())
        return cls(cal["sensor"]["frequency_hz"], cal["cycles"], cal["aead"], en)

    # --- time ---------------------------------------------------------
    def op_cycles(self, op: str, nbytes: int = 0) -> int:
        """Cycles of one operation. An entry is either
             { cycles = N }                       fixed cost, or
             { per_call = A, per_byte = B }       cost A + B * input length
        (the second form is used for SHA3-256, whose input length depends on
        the profile: about 4 KB in variant A, 1 KB in variant B)."""
        entry = self.cycles.get(op)
        if entry is None:
            raise CalibrationMissing(f"no Cortex-M4 cycle count for '{op}' in config/calibration.toml")
        if "per_call" in entry:
            if entry["per_call"] <= 0:
                raise CalibrationMissing(
                    f"no Cortex-M4 cycle count for '{op}': fill config/calibration.toml (README, section 4)")
            return int(entry["per_call"] + entry.get("per_byte", 0) * nbytes)
        if entry.get("cycles", 0) <= 0:
            raise CalibrationMissing(
                f"no Cortex-M4 cycle count for '{op}': fill config/calibration.toml "
                f"(see README, section 4)")
        return int(entry["cycles"])

    def ops_cycles(self, ops) -> int:
        """ops: list of operation names, or of (name, input length) pairs."""
        return sum(self.op_cycles(*o) if isinstance(o, tuple) else self.op_cycles(o) for o in ops)

    def aead_cycles(self, aead: str, nbytes: int) -> int:
        e = self.aead.get(aead)
        if e is None or e["per_call"] <= 0:
            raise CalibrationMissing(f"no Cortex-M4 cycle count for {aead} in [aead]")
        return int(e["per_call"] + e["per_byte"] * nbytes)

    def seconds(self, cycles: int) -> float:
        return cycles / self.f_hz

    # --- energy -------------------------------------------------------
    def _need(self, v, name):
        if not v:
            raise CalibrationMissing(f"energy parameter '{name}' is 0: fill config/energy.toml")
        return v

    def cpu_joules(self, cycles: int) -> float:
        v = self._need(self.energy["mcu"]["voltage_v"], "voltage_v")
        i = self._need(self.energy["mcu"]["i_run_a"], "i_run_a")
        return self.seconds(cycles) * v * i

    def radio_joules(self, tx_bytes: int, rx_bytes: int) -> float:
        etx = self._need(self.energy["radio"]["e_tx_j_per_byte"], "e_tx_j_per_byte")
        erx = self._need(self.energy["radio"]["e_rx_j_per_byte"], "e_rx_j_per_byte")
        return tx_bytes * etx + rx_bytes * erx


class SensorClock:
    """Converts the operations of a sensor into Cortex-M4 time.

    mode = "calibrated": published cycle counts (valid results)
    mode = "host"      : host time measured by the Meter (development only)
    """

    def __init__(self, cal: Calibration | None, mode: str = "calibrated"):
        if mode not in ("calibrated", "host"):
            raise ValueError(mode)
        self.cal, self.mode = cal, mode

    @property
    def valid(self) -> bool:
        return self.mode == "calibrated"

    def handshake_seconds(self, meter) -> float:
        if self.mode == "host":
            return meter.host_ns("sensor") / 1e9
        return self.cal.seconds(self.cal.ops_cycles(meter.items("sensor")))

    def aead_seconds(self, aead: str, nbytes: int, host_ns: int = 0) -> float:
        if self.mode == "host":
            return host_ns / 1e9
        return self.cal.seconds(self.cal.aead_cycles(aead, nbytes))
