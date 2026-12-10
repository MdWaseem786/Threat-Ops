"""Dry-run enforcement boundary; no machine changes are possible here."""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class EnforcerResult:
    action: str
    reason: str


class Enforcer(ABC):
    @abstractmethod
    def block(self, src_ip: str) -> EnforcerResult:
        """Describe an enforcement action without applying it."""


class DryRunEnforcer(Enforcer):
    def __init__(self):
        self.would_block: list[str] = []

    def block(self, src_ip: str) -> EnforcerResult:
        self.would_block.append(src_ip)
        return EnforcerResult("BLOCK", "would block (dry-run)")
