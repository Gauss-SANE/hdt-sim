"""Network emulation of the links (Table "Network profiles", Chapter 6).

The system-level experiments are a discrete-event simulation: instead of
sleeping, each transfer returns the time it takes. This makes every run
exactly reproducible from the random seed.

Transfer time of a message of n bytes on a link:
  * it is cut into packets of at most `mtu` bytes (BLE: 244 bytes);
  * each packet takes (payload + header) * 8 / rate seconds on the medium;
  * the message arrives one propagation delay (+ jitter) after its last packet;
  * a lost packet is retransmitted after one round trip (link-layer ARQ).
"""
from __future__ import annotations

import random
from dataclasses import dataclass


@dataclass
class Link:
    name: str
    rate_bps: float
    delay_s: float
    jitter_s: float
    loss: float
    mtu: int
    header_bytes: int
    rng: random.Random

    @classmethod
    def from_config(cls, name: str, cfg: dict, seed: int) -> "Link":
        return cls(name, cfg["rate_bps"], cfg["delay_s"], cfg["jitter_s"], cfg["loss"],
                   cfg["mtu"], cfg["header_bytes"], random.Random(f"{seed}-{name}"))

    def packets(self, nbytes: int) -> int:
        return max(1, -(-nbytes // self.mtu))

    def transfer(self, nbytes: int) -> tuple[float, int]:
        """Return (seconds, number of packets sent, including retransmissions)."""
        t, sent = 0.0, 0
        remaining = nbytes
        for _ in range(self.packets(nbytes)):
            size = min(self.mtu, remaining) if remaining > 0 else 0
            remaining -= size
            tx = (size + self.header_bytes) * 8 / self.rate_bps
            t += tx
            sent += 1
            while self.rng.random() < self.loss:          # retransmission
                t += 2 * self.delay_s + tx
                sent += 1
        t += max(0.0, self.delay_s + self.rng.uniform(-self.jitter_s, self.jitter_s))
        return t, sent
