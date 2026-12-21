"""Replay flow source from data/demo/demo_flows.parquet."""
import ipaddress
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import numpy as np
import pandas as pd

DEMO_FLOWS_PARQUET = Path("data/demo/demo_flows.parquet")


@dataclass
class AttackBurst:
    attack_class: str
    src_ip: str
    simulated: bool
    started_at: float
    duration_seconds: float
    contained_at: Optional[float] = None
    index: int = 0


class ReplaySource:
    """Generates benign background (~8/s) and launched attack bursts (~15/s)."""

    def __init__(
        self,
        df: Optional[pd.DataFrame] = None,
        parquet_path: Path = DEMO_FLOWS_PARQUET,
        benign_rate_hz: float = 8.0,
        attack_rate_hz: float = 15.0,
        attack_duration_seconds: float = 40.0,
        post_contain_seconds: float = 5.0,
        seed: int = 42,
        clock: Callable[[], float] = time.monotonic,
    ):
        if df is None:
            if not Path(parquet_path).is_file():
                raise FileNotFoundError(
                    f"Missing {parquet_path}. Run scripts/build_demo_flows.py first."
                )
            df = pd.read_parquet(parquet_path)

        self.benign_rate_hz = float(benign_rate_hz)
        self.attack_rate_hz = float(attack_rate_hz)
        self.attack_duration_seconds = float(attack_duration_seconds)
        self.post_contain_seconds = float(post_contain_seconds)
        self.clock = clock
        self._rng = np.random.default_rng(seed)

        self._benign_records = df[df["Label"] == "BENIGN"].to_dict(orient="records")
        if not self._benign_records:
            raise ValueError("Demo flows dataset contains no BENIGN records")

        self._attack_records: Dict[str, List[Dict[str, Any]]] = {}
        for cls in sorted(df["Label"].unique()):
            if cls != "BENIGN":
                self._attack_records[str(cls)] = df[df["Label"] == cls].to_dict(orient="records")

        # Many distinct benign source addresses from 198.51.100.0/24
        net = ipaddress.ip_network("198.51.100.0/24")
        self._benign_ips = [str(ip) for ip in list(net.hosts())[9:209]]
        self._benign_idx = 0
        self._lock = threading.Lock()
        self._bursts: List[AttackBurst] = []
        self._next_benign_at = 0.0
        self._next_attack_at = 0.0

    @property
    def attack_classes(self) -> List[str]:
        return sorted(self._attack_records.keys())

    def launch_burst(self, attack_class: str, src_ip: str, simulated: bool) -> None:
        if attack_class not in self._attack_records:
            raise ValueError(f"Unknown attack class: {attack_class!r}")
        now = self.clock()
        with self._lock:
            self._bursts.append(
                AttackBurst(
                    attack_class=attack_class,
                    src_ip=src_ip,
                    simulated=simulated,
                    started_at=now,
                    duration_seconds=self.attack_duration_seconds,
                )
            )

    def mark_contained(self, src_ip: str) -> None:
        now = self.clock()
        with self._lock:
            for b in self._bursts:
                if b.src_ip == src_ip and b.contained_at is None:
                    b.contained_at = now

    def reset(self) -> None:
        with self._lock:
            self._bursts.clear()
            self._next_benign_at = 0.0
            self._next_attack_at = 0.0

    def active_burst_count(self) -> int:
        now = self.clock()
        with self._lock:
            self._prune_expired(now)
            return len(self._bursts)

    def _prune_expired(self, now: float) -> None:
        kept: List[AttackBurst] = []
        for b in self._bursts:
            if (now - b.started_at) >= b.duration_seconds:
                continue
            if b.contained_at is not None and (now - b.contained_at) >= self.post_contain_seconds:
                continue
            kept.append(b)
        self._bursts = kept

    def next_batch(self, max_items: int = 16) -> List[Dict[str, Any]]:
        """Return currently due benign and attack flow items up to max_items."""
        now = self.clock()
        items: List[Dict[str, Any]] = []
        with self._lock:
            self._prune_expired(now)
            if self._next_benign_at == 0.0:
                self._next_benign_at = now
            benign_interval = 1.0 / max(self.benign_rate_hz, 0.1)
            while now >= self._next_benign_at and len(items) < max_items:
                rec = self._benign_records[self._benign_idx % len(self._benign_records)]
                src_ip = self._benign_ips[int(self._rng.integers(0, len(self._benign_ips)))]
                self._benign_idx += 1
                self._next_benign_at += benign_interval
                items.append({
                    "record": rec,
                    "src_ip": src_ip,
                    "simulated": True,
                    "true_label": "BENIGN",
                    "dst_port": int(rec.get("Destination Port", 0) or 0),
                })

            if self._bursts:
                if self._next_attack_at == 0.0:
                    self._next_attack_at = now
                attack_interval = 1.0 / max(self.attack_rate_hz, 0.1)
                burst_cursor = 0
                while now >= self._next_attack_at and len(items) < max_items:
                    b = self._bursts[burst_cursor % len(self._bursts)]
                    pool = self._attack_records[b.attack_class]
                    rec = pool[b.index % len(pool)]
                    b.index += 1
                    burst_cursor += 1
                    self._next_attack_at += attack_interval
                    items.append({
                        "record": rec,
                        "src_ip": b.src_ip,
                        "simulated": b.simulated,
                        "true_label": b.attack_class,
                        "dst_port": int(rec.get("Destination Port", 0) or 0),
                    })
            else:
                self._next_attack_at = 0.0
        return items
