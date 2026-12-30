"""Sliding-window dual-track PortScan detector alongside per-flow ML."""
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple


class PortScanSlidingWindow:
    """Flags any source IP probing >= min_distinct_ports within window_seconds."""

    def __init__(
        self,
        min_distinct_ports: int = 5,
        window_seconds: float = 10.0,
        cooldown_seconds: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.min_distinct_ports = int(min_distinct_ports)
        self.window_seconds = float(window_seconds)
        self.cooldown_seconds = float(cooldown_seconds)
        self.clock = clock
        self._lock = threading.Lock()
        self._events: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self._last_alert: Dict[str, float] = {}

    def observe(self, src_ip: str, dst_port: int, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Record a (src_ip, dst_port) flow; return a PORTSCAN ALERT dict if threshold crossed."""
        if not src_ip or dst_port <= 0:
            return None
        ts = self.clock() if now is None else float(now)
        cutoff = ts - self.window_seconds
        with self._lock:
            dq = self._events[src_ip]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            dq.append((ts, int(dst_port)))
            distinct_ports: List[int] = sorted({p for _, p in dq})
            if len(distinct_ports) >= self.min_distinct_ports:
                last = self._last_alert.get(src_ip)
                if last is None or (ts - last) >= self.cooldown_seconds:
                    self._last_alert[src_ip] = ts
                    return {
                        "type": "PORTSCAN ALERT",
                        "src_ip": src_ip,
                        "distinct_ports": len(distinct_ports),
                        "ports": distinct_ports[:12],
                        "window_seconds": self.window_seconds,
                        "rule": f"portscan_window:>={self.min_distinct_ports}_ports/{self.window_seconds:.0f}s",
                    }
        return None

    def clear_ip(self, src_ip: str) -> None:
        with self._lock:
            self._events.pop(src_ip, None)
            self._last_alert.pop(src_ip, None)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._last_alert.clear()
