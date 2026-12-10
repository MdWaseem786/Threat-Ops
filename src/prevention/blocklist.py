"""In-memory simulated blocklist with simulated-time TTL and a size cap."""

from typing import Any, Dict, Optional

from .allowlist import _plain_ip


class SimulatedBlocklist:
    def __init__(self, config: Dict[str, Any]):
        values = config["prevention"]
        self.ttl_seconds = float(values["block_ttl_seconds"])
        self.max_blocks = int(values["max_simultaneous_blocks"])
        self._expires_at: Dict[str, float] = {}

    def _expire(self, now: float) -> None:
        for address, expiry in list(self._expires_at.items()):
            if expiry <= now:
                del self._expires_at[address]

    def contains(self, address: str, now: float) -> bool:
        self._expire(now)
        return _plain_ip(address) in self._expires_at

    def add(self, address: str, now: float) -> bool:
        self._expire(now)
        ip = _plain_ip(address)
        if ip in self._expires_at:
            self._expires_at[ip] = now + self.ttl_seconds
            return True
        if len(self._expires_at) >= self.max_blocks:
            return False
        self._expires_at[ip] = now + self.ttl_seconds
        return True

    def manual_unblock(self, address: str) -> bool:
        return self._expires_at.pop(_plain_ip(address), None) is not None

    def active_count(self, now: float) -> int:
        self._expire(now)
        return len(self._expires_at)

    def peak_size(self) -> int:
        return max(0, len(self._expires_at))
