"""Wall-clock containment controller reusing src/prevention primitives."""
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional

from src.prevention.allowlist import Allowlist, _plain_ip
from src.prevention.audit import AuditLog
from src.prevention.blocklist import SimulatedBlocklist
from src.prevention.enforcer import DryRunEnforcer, Enforcer
from src.prevention.events import Event

RISK_MAP: Dict[str, str] = {
    "Bot": "CRITICAL",
    "Infiltration": "CRITICAL",
    "Heartbleed": "CRITICAL",
    "DDoS": "HIGH",
    "DoS Hulk": "HIGH",
    "DoS GoldenEye": "HIGH",
    "DoS Slowhttptest": "HIGH",
    "DoS slowloris": "HIGH",
    "PortScan": "MEDIUM",
    "FTP-Patator": "MEDIUM",
    "SSH-Patator": "MEDIUM",
    "Web Attack": "MEDIUM",
}

DOS_FAMILY = {
    "DDoS",
    "DoS Hulk",
    "DoS GoldenEye",
    "DoS Slowhttptest",
    "DoS slowloris",
}


class ContainmentController:
    """Risk-tiered alert -> rate-limit (DoS) -> wall-clock block ladder."""

    def __init__(
        self,
        config: Dict[str, Any],
        enforcer: Optional[Enforcer] = None,
        allowlist: Optional[Allowlist] = None,
        live_actions_path: str = "logs/live_actions.jsonl",
        audit_log: Optional[AuditLog] = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Optional[Callable[[], str]] = None,
    ):
        self.config = config
        live_cfg = config.get("live_demo", {})
        self.delays: Dict[str, float] = {
            "CRITICAL": float(live_cfg.get("delays_seconds", {}).get("CRITICAL", 3.0)),
            "HIGH": float(live_cfg.get("delays_seconds", {}).get("HIGH", 5.0)),
            "MEDIUM": float(live_cfg.get("delays_seconds", {}).get("MEDIUM", 8.0)),
        }
        self.alerts_to_block = int(live_cfg.get("alerts_to_block", 3))
        self.critical_alerts_to_block = int(live_cfg.get("critical_alerts_to_block", 1))
        self.max_simultaneous_blocks = int(live_cfg.get("max_simultaneous_blocks", 5))
        self.block_ttl_seconds = float(live_cfg.get("block_ttl_seconds", 60.0))

        # Reuse SimulatedBlocklist with live_demo TTL & cap
        bl_cfg = {
            "prevention": {
                "block_ttl_seconds": self.block_ttl_seconds,
                "max_simultaneous_blocks": self.max_simultaneous_blocks,
            }
        }
        self.blocklist = SimulatedBlocklist(bl_cfg)
        self.allowlist = allowlist if allowlist is not None else Allowlist(config)
        self.enforcer = enforcer if enforcer is not None else DryRunEnforcer()
        self.mode = "dry-run" if isinstance(self.enforcer, DryRunEnforcer) else "enforcing"
        self.audit_log = audit_log
        self.live_actions_path = Path(live_actions_path)
        self.clock = clock
        self.wall_clock = wall_clock or (lambda: datetime.now(timezone.utc).isoformat())

        self._lock = threading.Lock()
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._rate_limited: Dict[str, float] = {}
        self._alert_seq = 0
        self._event_seq = 0
        self._recent_alerts: Deque[Dict[str, Any]] = deque(maxlen=50)
        self._recent_actions: Deque[Dict[str, Any]] = deque(maxlen=50)

    def risk_for_attack(self, attack_type: str) -> str:
        return RISK_MAP.get(attack_type, "MEDIUM")

    def _log_decision(
        self,
        src_ip: str,
        attack_type: str,
        confidence: float,
        risk_level: str,
        action: str,
        rule: str,
        reason: str,
        simulated: bool,
    ) -> Dict[str, Any]:
        ts = self.wall_clock()
        entry = {
            "timestamp": ts,
            "source_ip": src_ip,
            "attack_type": attack_type,
            "confidence": round(float(confidence), 4),
            "risk_level": risk_level,
            "action": action,
            "mode": self.mode,
            "rule": rule,
        }
        self.live_actions_path.parent.mkdir(parents=True, exist_ok=True)
        with self.live_actions_path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        if self.audit_log is not None:
            self._event_seq += 1
            ev = Event(
                event_id=f"live-{self._event_seq:06d}",
                timestamp=self.clock(),
                row_id=self._event_seq,
                src_ip=f"SIMULATED:{src_ip}" if simulated else src_ip,
                predicted_class=attack_type,
                score=float(confidence),
                severity=risk_level,
                is_attack=True,
                input_quality="ok",
                simulated=True,
                actual_class=attack_type,
                source_pool="live_demo",
                run_id="live_demo",
            )
            self.audit_log.append(ev, action, reason, "live-demo-v1")

        return {
            "ts": ts,
            "src": src_ip,
            "action": action,
            "reason": reason,
            "risk": risk_level,
            "attack": attack_type,
            "score": round(float(confidence), 4),
            "mode": self.mode,
            "rule": rule,
        }

    def handle_detection(self, scored_item: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        """Process one scored flow; returns emitted SSE events grouped by type."""
        emitted: Dict[str, List[Dict[str, Any]]] = {
            "alert": [],
            "countdown": [],
            "action": [],
            "blocklist": [],
        }
        if not scored_item.get("ok") or not scored_item.get("is_attack"):
            return emitted

        src_ip = _plain_ip(str(scored_item["src_ip"]))
        attack_type = str(scored_item["label"])
        score = float(scored_item["score"])
        simulated = bool(scored_item.get("simulated", False))
        risk = self.risk_for_attack(attack_type)
        now = self.clock()

        with self._lock:
            self._expire_locked(now, emitted)

            if self.allowlist.contains(src_ip):
                act = self._log_decision(
                    src_ip, attack_type, score, risk, "SKIP_ALLOWLISTED",
                    "allowlist", "source is allowlisted", simulated,
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
                return emitted

            if self.blocklist.contains(src_ip, now):
                return emitted

            pend = self._pending.get(src_ip)
            if pend is None:
                delay = self.delays[risk]
                req_alerts = self.critical_alerts_to_block if risk == "CRITICAL" else self.alerts_to_block
                pend = {
                    "src": src_ip,
                    "attack": attack_type,
                    "risk": risk,
                    "score": score,
                    "simulated": simulated,
                    "first_seen": now,
                    "deadline": now + delay,
                    "delay": delay,
                    "alerts": 1,
                    "required_alerts": req_alerts,
                    "rate_limited": False,
                    "last_countdown_sec": None,
                }
                self._pending[src_ip] = pend
                self._alert_seq += 1
                ts = self.wall_clock()
                alert_ev = {
                    "id": self._alert_seq,
                    "ts": ts,
                    "src": src_ip,
                    "attack": attack_type,
                    "stage": "ALERT",
                    "score": round(score, 4),
                    "risk": risk,
                }
                self._recent_alerts.appendleft(alert_ev)
                emitted["alert"].append(alert_ev)

                act = self._log_decision(
                    src_ip, attack_type, score, risk, "ALERT",
                    f"risk:{risk}:delay={delay:.0f}s", "first attack alert; countdown started", simulated,
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
            else:
                pend["alerts"] += 1
                pend["score"] = max(pend["score"], score)
                if risk == "CRITICAL" and pend["risk"] != "CRITICAL":
                    pend["risk"] = "CRITICAL"
                    pend["delay"] = self.delays["CRITICAL"]
                    pend["deadline"] = min(pend["deadline"], pend["first_seen"] + pend["delay"])
                    pend["required_alerts"] = self.critical_alerts_to_block
                if attack_type != "Suspicious (unclassified)":
                    pend["attack"] = attack_type

            self._evaluate_source_locked(src_ip, now, emitted)
        return emitted

    def tick(self) -> Dict[str, List[Dict[str, Any]]]:
        """Advance countdowns, trigger elapsed blocks, and expire TTL entries."""
        emitted: Dict[str, List[Dict[str, Any]]] = {
            "alert": [],
            "countdown": [],
            "action": [],
            "blocklist": [],
        }
        now = self.clock()
        with self._lock:
            self._expire_locked(now, emitted)
            for src_ip in list(self._pending.keys()):
                self._evaluate_source_locked(src_ip, now, emitted)
        return emitted

    def _evaluate_source_locked(
        self,
        src_ip: str,
        now: float,
        emitted: Dict[str, List[Dict[str, Any]]],
    ) -> None:
        pend = self._pending.get(src_ip)
        if pend is None:
            return

        elapsed = now - pend["first_seen"]
        half_delay = pend["delay"] / 2.0

        # DoS family: RATE_LIMIT at half delay
        if (
            pend["attack"] in DOS_FAMILY
            and not pend["rate_limited"]
            and elapsed >= half_delay
            and now < pend["deadline"]
        ):
            pend["rate_limited"] = True
            rl_fn = getattr(self.enforcer, "rate_limit", None)
            rl_ok = True
            rl_rule = "hashlimit"
            rl_reason = f"rate limited at half delay ({half_delay:.1f}s)"
            if rl_fn is not None:
                res = rl_fn(src_ip)
                rl_ok = res.action == "RATE_LIMIT"
                rl_reason = res.reason
                if not rl_ok:
                    rl_rule = "hashlimit_missing"
            if rl_ok:
                self._rate_limited[src_ip] = now
                act = self._log_decision(
                    src_ip, pend["attack"], pend["score"], pend["risk"],
                    "RATE_LIMIT", rl_rule, rl_reason, pend["simulated"],
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
            else:
                # Hashlimit missing -> skip rate limit, go straight to BLOCK
                self._apply_block_locked(src_ip, pend, now, emitted, rule="block_no_hashlimit", reason=rl_reason)
                return

        if now >= pend["deadline"] and pend["alerts"] >= pend["required_alerts"]:
            self._apply_block_locked(
                src_ip, pend, now, emitted,
                rule=f"risk:{pend['risk']}:alerts>={pend['required_alerts']}",
                reason=f"delay {pend['delay']:.0f}s elapsed with {pend['alerts']} alerts",
            )
            return

        secs_left = max(0, int(round(max(0.0, pend["deadline"] - now))))
        if pend["last_countdown_sec"] != secs_left:
            pend["last_countdown_sec"] = secs_left
            emitted["countdown"].append({"src": src_ip, "seconds_left": secs_left})

    def _apply_block_locked(
        self,
        src_ip: str,
        pend: Dict[str, Any],
        now: float,
        emitted: Dict[str, List[Dict[str, Any]]],
        rule: str,
        reason: str,
    ) -> None:
        if not self.blocklist.add(src_ip, now):
            act = self._log_decision(
                src_ip, pend["attack"], pend["score"], pend["risk"],
                "SKIP_CAP", "max_simultaneous_blocks",
                f"block cap ({self.max_simultaneous_blocks}) reached", pend["simulated"],
            )
            self._recent_actions.appendleft(act)
            emitted["action"].append(act)
            self._pending.pop(src_ip, None)
            return

        res = self.enforcer.block(src_ip)
        self._pending.pop(src_ip, None)
        self._rate_limited.pop(src_ip, None)
        act = self._log_decision(
            src_ip, pend["attack"], pend["score"], pend["risk"],
            res.action, rule, f"{reason}; {res.reason}", pend["simulated"],
        )
        self._recent_actions.appendleft(act)
        emitted["action"].append(act)
        emitted["blocklist"].append({"entries": self._blocklist_entries_locked(now)})

    def _expire_locked(self, now: float, emitted: Dict[str, List[Dict[str, Any]]]) -> None:
        before = set(self.blocklist._expires_at.keys())
        self.blocklist._expire(now)
        after = set(self.blocklist._expires_at.keys())
        expired = sorted(before - after)
        for ip in expired:
            unblock_fn = getattr(self.enforcer, "unblock", None)
            if unblock_fn is not None:
                unblock_fn(ip)
            act = self._log_decision(
                ip, "TTL_EXPIRED", 0.0, "NONE", "EXPIRE", "ttl_expiry",
                "block TTL expired", simulated=False,
            )
            self._recent_actions.appendleft(act)
            emitted["action"].append(act)
        if expired:
            emitted["blocklist"].append({"entries": self._blocklist_entries_locked(now)})

    def unblock(self, ip: str) -> bool:
        clean = _plain_ip(ip)
        now = self.clock()
        with self._lock:
            removed = self.blocklist.manual_unblock(clean)
            self._pending.pop(clean, None)
            self._rate_limited.pop(clean, None)
            if removed:
                unblock_fn = getattr(self.enforcer, "unblock", None)
                if unblock_fn is not None:
                    unblock_fn(clean)
                act = self._log_decision(
                    clean, "MANUAL", 0.0, "NONE", "UNBLOCK", "manual_unblock",
                    f"Unblocked {clean}", simulated=False,
                )
                self._recent_actions.appendleft(act)
            return removed

    def reset(self) -> None:
        with self._lock:
            unblock_fn = getattr(self.enforcer, "unblock", None)
            if unblock_fn is not None:
                for ip in list(self.blocklist._expires_at.keys()):
                    unblock_fn(ip)
            self.blocklist._expires_at.clear()
            self._pending.clear()
            self._rate_limited.clear()
            self._recent_alerts.clear()
            self._recent_actions.clear()

    def _blocklist_entries_locked(self, now: float) -> List[Dict[str, Any]]:
        self.blocklist._expire(now)
        entries = []
        for ip, exp in sorted(self.blocklist._expires_at.items(), key=lambda kv: kv[1]):
            entries.append({
                "ip": ip,
                "expires_in": max(0.0, round(exp - now, 1)),
                "ttl": self.block_ttl_seconds,
            })
        return entries

    def blocklist_entries(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._blocklist_entries_locked(self.clock())

    def has_pending(self) -> bool:
        with self._lock:
            return bool(self._pending)

    def has_rate_limited(self) -> bool:
        with self._lock:
            return bool(self._rate_limited)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            now = self.clock()
            return {
                "alerts": list(self._recent_alerts),
                "actions": list(self._recent_actions),
                "blocklist": self._blocklist_entries_locked(now),
                "pending_count": len(self._pending),
            }
