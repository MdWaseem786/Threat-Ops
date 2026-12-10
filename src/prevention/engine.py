"""Small policy coordinator for dry-run simulated decisions."""

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional

from .allowlist import Allowlist
from .audit import AuditLog
from .blocklist import SimulatedBlocklist
from .enforcer import Enforcer
from .events import Event
from .policy import PreventionPolicy


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str


class PreventionEngine:
    def __init__(self, policy: PreventionPolicy, allowlist: Allowlist,
                 blocklist: SimulatedBlocklist, audit: AuditLog,
                 enforcer: Enforcer):
        self.policy = policy
        self.allowlist = allowlist
        self.blocklist = blocklist
        self.audit = audit
        self.enforcer = enforcer
        self._recent_alerts: Dict[str, Deque[float]] = defaultdict(deque)
        self.peak_blocks = 0

    def _decision(self, event: Event, action: str, reason: str) -> Decision:
        self.audit.append(event, action, reason, self.policy.version)
        return Decision(action, reason)

    def handle(self, event: Event) -> Decision:
        if not event.simulated:
            raise ValueError("PreventionEngine accepts simulated events only")
        if self.allowlist.contains(event.src_ip):
            return self._decision(event, "SKIP_ALLOWLISTED", "source is allowlisted")

        if self.blocklist.contains(event.src_ip, event.timestamp):
            return self._decision(event, "BLOCK", "source already in simulated blocklist")

        if event.severity == "NONE" or event.severity == "LOW":
            reason = "low severity; log only" if event.severity == "LOW" else "below alert band"
            return self._decision(event, "LOG", reason)
        if event.severity == "MEDIUM":
            flag_reason = "medium severity; source flagged"
        elif event.severity == "HIGH":
            flag_reason = "high severity; block candidate"
        else:
            raise ValueError(f"Unsupported severity: {event.severity}")

        if event.input_quality == "degraded":
            return self._decision(event, "SKIP_DEGRADED", "degraded input alert; skipped block")

        address = event.src_ip.removeprefix("SIMULATED:")
        recent = self._recent_alerts[address]
        cutoff = event.timestamp - self.policy.alert_window_seconds
        while recent and recent[0] < cutoff:
            recent.popleft()
        recent.append(event.timestamp)
        shortcut = self.policy.meets_single_alert_shortcut(event.score, event.severity)
        threshold = len(recent) >= self.policy.alerts_to_block
        if shortcut or threshold:
            if not self.blocklist.add(event.src_ip, event.timestamp):
                return self._decision(event, "SKIP_CAP", "simultaneous block cap reached")
            result = self.enforcer.block(event.src_ip)
            self.peak_blocks = max(self.peak_blocks, self.blocklist.active_count(event.timestamp))
            reason = "single high-confidence alert" if shortcut else "alert count reached in window"
            return self._decision(event, result.action, reason)
        return self._decision(event, "FLAG", flag_reason)
