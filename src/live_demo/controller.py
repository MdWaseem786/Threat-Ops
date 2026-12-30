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


def iso_now_ms() -> str:
    """Return current UTC ISO-8601 timestamp with millisecond precision."""
    dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def format_rule(kind: str, src_ip: str, dry_run: bool) -> str:
    """Return exact iptables rule text (prefixed with 'would run: ' in dry-run)."""
    safe_ip = _plain_ip(src_ip)
    if kind == "RATE_LIMIT":
        hl_name = f"to_{safe_ip.replace('.', '_')}"
        cmd = (
            f"iptables -A THREATOPS -s {safe_ip} -m hashlimit "
            f"--hashlimit-name {hl_name} --hashlimit-above 10/sec "
            f"--hashlimit-burst 20 --hashlimit-mode srcip -j DROP"
        )
    elif kind == "BLOCK":
        cmd = f"iptables -I THREATOPS 1 -s {safe_ip} -j DROP"
    elif kind in ("UNBLOCK", "EXPIRE"):
        cmd = f"iptables -D THREATOPS -s {safe_ip} -j DROP"
    else:
        cmd = kind
    return f"would run: {cmd}" if dry_run else cmd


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
        target_label: str = "ThreatOps monitor",
    ):
        self.config = config
        live_cfg = config.get("live_demo", {})
        self.delays: Dict[str, float] = {
            "CRITICAL": float(live_cfg.get("delays_seconds", {}).get("CRITICAL", 3.0)),
            "HIGH": float(live_cfg.get("delays_seconds", {}).get("HIGH", 5.0)),
            "MEDIUM": float(live_cfg.get("delays_seconds", {}).get("MEDIUM", 8.0)),
        }
        self.threshold = float(config.get("prototype", {}).get("operating_threshold", 0.7623))
        self.alerts_to_block = int(live_cfg.get("alerts_to_block", 3))
        self.critical_alerts_to_block = int(live_cfg.get("critical_alerts_to_block", 1))
        self.max_simultaneous_blocks = int(live_cfg.get("max_simultaneous_blocks", 5))
        self.block_ttl_seconds = float(live_cfg.get("block_ttl_seconds", 60.0))
        self.target_label = target_label

        bl_cfg = {
            "prevention": {
                "block_ttl_seconds": self.block_ttl_seconds,
                "max_simultaneous_blocks": self.max_simultaneous_blocks,
            }
        }
        self.blocklist = SimulatedBlocklist(bl_cfg)
        self.allowlist = allowlist if allowlist is not None else Allowlist(config)
        self.enforcer = enforcer if enforcer is not None else DryRunEnforcer()
        self.is_dry_run = isinstance(self.enforcer, DryRunEnforcer)
        self.mode = "dry-run" if self.is_dry_run else "enforcing"
        self.audit_log = audit_log
        self.live_actions_path = Path(live_actions_path)
        self.clock = clock
        self.wall_clock = wall_clock or iso_now_ms

        self._lock = threading.Lock()
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._rate_limited: Dict[str, float] = {}
        self._blocked_meta: Dict[str, Dict[str, Any]] = {}
        self._alert_seq = 0
        self._event_seq = 0
        self._recent_alerts: Deque[Dict[str, Any]] = deque(maxlen=50)
        self._recent_actions: Deque[Dict[str, Any]] = deque(maxlen=50)
        self._last_containment: Optional[Dict[str, Any]] = None

    def risk_for_attack(self, attack_type: str) -> str:
        return RISK_MAP.get(attack_type, "MEDIUM")

    def _empty_emitted(self) -> Dict[str, List[Dict[str, Any]]]:
        return {
            "alert": [],
            "countdown": [],
            "rate_limit": [],
            "block": [],
            "unblock": [],
            "expire": [],
            "action": [],
            "blocklist": [],
        }

    def _build_payload(
        self,
        ts: str,
        src_ip: str,
        meta: Dict[str, Any],
        attack_type: str,
        score: float,
        risk: str,
        action: str,
        rule: str,
        reason: str,
        enforcement: str,
        delay_s: Optional[float] = None,
        alerts: int = 0,
        required_alerts: int = 0,
        expires_in_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        return {
            "ts": ts,
            "src": src_ip,
            "src_ip": src_ip,
            "src_port": meta.get("src_port"),
            "dst_label": meta.get("dst_label", self.target_label),
            "dst_port": meta.get("dst_port"),
            "protocol": meta.get("protocol"),
            "launched_from": meta.get("launched_from", "browser"),
            "simulated": bool(meta.get("simulated", False)),
            "bin_score": round(float(meta.get("bin_score", score)), 4),
            "threshold": self.threshold,
            "rf_label": meta.get("rf_label"),
            "final_label": meta.get("final_label", attack_type),
            "input_quality": meta.get("input_quality", "ok"),
            "issues": list(meta.get("issues", [])),
            "risk": risk,
            "delay_s": delay_s,
            "alerts": alerts,
            "required_alerts": required_alerts,
            "enforcement": enforcement,
            "action": action,
            "reason": reason,
            "attack": attack_type,
            "score": round(float(score), 4),
            "mode": self.mode,
            "rule": rule,
            "ttl_s": self.block_ttl_seconds,
            "expires_in_s": expires_in_s,
        }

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
        meta: Optional[Dict[str, Any]] = None,
        enforcement: str = "PENDING",
        delay_s: Optional[float] = None,
        alerts: int = 0,
        required_alerts: int = 0,
        expires_in_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = self.wall_clock()
        entry = {
            "timestamp": ts,
            "source_ip": src_ip,
            "attack_type": attack_type,
            "confidence": round(float(confidence), 4),
            "risk_level": risk_level,
            "action": action,
            "enforcement": enforcement,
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
                input_quality=(meta or {}).get("input_quality", "ok"),
                simulated=True,
                actual_class=attack_type,
                source_pool="live_demo",
                run_id="live_demo",
            )
            self.audit_log.append(ev, action, reason, "live-demo-v1")

        return self._build_payload(
            ts=ts,
            src_ip=src_ip,
            meta=meta or {"simulated": simulated},
            attack_type=attack_type,
            score=confidence,
            risk=risk_level,
            action=action,
            rule=rule,
            reason=reason,
            enforcement=enforcement,
            delay_s=delay_s,
            alerts=alerts,
            required_alerts=required_alerts,
            expires_in_s=expires_in_s,
        )

    def handle_detection(self, scored_item: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
        """Process one scored flow; returns emitted SSE events grouped by type."""
        emitted = self._empty_emitted()

        if not scored_item.get("ok"):
            src_ip = _plain_ip(str(scored_item.get("src_ip", "0.0.0.0")))
            with self._lock:
                act = self._log_decision(
                    src_ip, "INVALID", 0.0, "NONE", "SKIP_INVALID",
                    "input_guard", str(scored_item.get("error", "invalid input")),
                    bool(scored_item.get("simulated", False)),
                    meta=scored_item, enforcement="PENDING",
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
            return emitted

        if scored_item.get("input_quality") == "degraded":
            src_ip = _plain_ip(str(scored_item.get("src_ip", "0.0.0.0")))
            reason = "; ".join(scored_item.get("issues", [])) or "degraded input (>50 std)"
            with self._lock:
                act = self._log_decision(
                    src_ip, str(scored_item.get("label", "DEGRADED")),
                    float(scored_item.get("score", 0.0)), "NONE", "SKIP_DEGRADED",
                    "input_guard_50std", reason, bool(scored_item.get("simulated", False)),
                    meta=scored_item, enforcement="PENDING",
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
            return emitted

        if not scored_item.get("is_attack"):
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
                    meta=scored_item, enforcement="PENDING",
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
                rule_txt = format_rule("BLOCK", src_ip, self.is_dry_run)
                pend = {
                    "src": src_ip,
                    "attack": attack_type,
                    "risk": risk,
                    "score": score,
                    "simulated": simulated,
                    "meta": dict(scored_item),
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

                alert_ev = self._build_payload(
                    ts=self.wall_clock(),
                    src_ip=src_ip,
                    meta=pend["meta"],
                    attack_type=attack_type,
                    score=score,
                    risk=risk,
                    action="ALERT",
                    rule=rule_txt,
                    reason="first attack alert; countdown started",
                    enforcement="PENDING",
                    delay_s=delay,
                    alerts=1,
                    required_alerts=req_alerts,
                    expires_in_s=None,
                )
                alert_ev["id"] = self._alert_seq
                alert_ev["stage"] = "ALERT"
                self._recent_alerts.appendleft(alert_ev)
                emitted["alert"].append(alert_ev)

                act = self._log_decision(
                    src_ip, attack_type, score, risk, "ALERT",
                    rule_txt, "first attack alert; countdown started", simulated,
                    meta=pend["meta"], enforcement="PENDING",
                    delay_s=delay, alerts=1, required_alerts=req_alerts,
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
                self._last_containment = {
                    **act,
                    "seconds_left": int(round(delay)),
                    "is_dos": attack_type in DOS_FAMILY,
                    "steps": {"alert": True, "rate_limit": False, "block": False},
                }
            else:
                pend["alerts"] += 1
                pend["score"] = max(pend["score"], score)
                pend["meta"] = dict(scored_item)
                if risk == "CRITICAL" and pend["risk"] != "CRITICAL":
                    pend["risk"] = "CRITICAL"
                    pend["delay"] = self.delays["CRITICAL"]
                    pend["deadline"] = min(pend["deadline"], pend["first_seen"] + pend["delay"])
                    pend["required_alerts"] = self.critical_alerts_to_block
                if attack_type != "Suspicious (unclassified)":
                    pend["attack"] = attack_type

            self._evaluate_source_locked(src_ip, now, emitted)
        return emitted

    def handle_portscan_alert(self, ps_alert: Dict[str, Any], simulated: bool = False) -> Dict[str, List[Dict[str, Any]]]:
        """Route a sliding-window PORTSCAN ALERT into the MEDIUM containment tier."""
        synthetic = {
            "ok": True,
            "input_quality": "ok",
            "is_attack": True,
            "src_ip": ps_alert["src_ip"],
            "label": "PortScan",
            "final_label": "PortScan",
            "rf_label": "PortScan",
            "bin_score": 1.0,
            "score": 1.0,
            "simulated": simulated,
            "dst_label": self.target_label,
        }
        return self.handle_detection(synthetic)

    def tick(self) -> Dict[str, List[Dict[str, Any]]]:
        """Advance countdowns, trigger elapsed blocks, and expire TTL entries."""
        emitted = self._empty_emitted()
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
            rl_rule = format_rule("RATE_LIMIT", src_ip, self.is_dry_run)
            rl_ok = True
            rl_reason = f"rate limited at half delay ({half_delay:.1f}s)"
            if not pend["simulated"]:
                rl_fn = getattr(self.enforcer, "rate_limit", None)
                if rl_fn is not None:
                    res = rl_fn(src_ip)
                    rl_ok = res.action == "RATE_LIMIT"
                    rl_reason = res.reason
            if rl_ok:
                self._rate_limited[src_ip] = now
                act = self._log_decision(
                    src_ip, pend["attack"], pend["score"], pend["risk"],
                    "RATE_LIMIT", rl_rule, rl_reason, pend["simulated"],
                    meta=pend["meta"], enforcement="RATE_LIMITED",
                    delay_s=pend["delay"], alerts=pend["alerts"],
                    required_alerts=pend["required_alerts"],
                )
                self._recent_actions.appendleft(act)
                emitted["action"].append(act)
                emitted["rate_limit"].append(act)
                self._last_containment = {
                    **act,
                    "seconds_left": max(0, int(round(max(0.0, pend["deadline"] - now)))),
                    "is_dos": True,
                    "steps": {"alert": True, "rate_limit": True, "block": False},
                }
            else:
                self._apply_block_locked(
                    src_ip, pend, now, emitted,
                    rule=format_rule("BLOCK", src_ip, self.is_dry_run),
                    reason=rl_reason,
                )
                return

        if now >= pend["deadline"] and pend["alerts"] >= pend["required_alerts"]:
            self._apply_block_locked(
                src_ip, pend, now, emitted,
                rule=format_rule("BLOCK", src_ip, self.is_dry_run),
                reason=f"delay {pend['delay']:.0f}s elapsed with {pend['alerts']} alerts",
            )
            return

        secs_left = max(0, int(round(max(0.0, pend["deadline"] - now))))
        if pend["last_countdown_sec"] != secs_left:
            pend["last_countdown_sec"] = secs_left
            cd_ev = self._build_payload(
                ts=self.wall_clock(),
                src_ip=src_ip,
                meta=pend["meta"],
                attack_type=pend["attack"],
                score=pend["score"],
                risk=pend["risk"],
                action="COUNTDOWN",
                rule=format_rule("RATE_LIMIT" if pend["rate_limited"] else "BLOCK", src_ip, self.is_dry_run),
                reason="countdown tick",
                enforcement="RATE_LIMITED" if pend["rate_limited"] else "PENDING",
                delay_s=pend["delay"],
                alerts=pend["alerts"],
                required_alerts=pend["required_alerts"],
            )
            cd_ev["seconds_left"] = secs_left
            emitted["countdown"].append(cd_ev)
            if self._last_containment and self._last_containment.get("src_ip") == src_ip:
                self._last_containment["seconds_left"] = secs_left
                self._last_containment["alerts"] = pend["alerts"]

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
                meta=pend["meta"], enforcement="PENDING",
                delay_s=pend["delay"], alerts=pend["alerts"],
                required_alerts=pend["required_alerts"],
            )
            self._recent_actions.appendleft(act)
            emitted["action"].append(act)
            self._pending.pop(src_ip, None)
            return

        if pend["simulated"]:
            enf_action = "BLOCK"
            enf_reason = "simulated source (dry-run; enforcer skipped)"
            enforcement = "DRY_RUN_BLOCKED"
        else:
            res = self.enforcer.block(src_ip)
            enf_action = res.action
            enf_reason = res.reason
            enforcement = "DRY_RUN_BLOCKED" if self.is_dry_run else "BLOCKED"

        self._blocked_meta[src_ip] = {
            "simulated": pend["simulated"],
            "meta": dict(pend["meta"]),
            "attack": pend["attack"],
            "risk": pend["risk"],
            "score": pend["score"],
            "delay_s": pend["delay"],
            "alerts": pend["alerts"],
            "required_alerts": pend["required_alerts"],
        }
        was_dos = pend["attack"] in DOS_FAMILY
        self._pending.pop(src_ip, None)
        self._rate_limited.pop(src_ip, None)

        act = self._log_decision(
            src_ip, pend["attack"], pend["score"], pend["risk"],
            enf_action, rule, f"{reason}; {enf_reason}", pend["simulated"],
            meta=pend["meta"], enforcement=enforcement,
            delay_s=pend["delay"], alerts=pend["alerts"],
            required_alerts=pend["required_alerts"],
            expires_in_s=self.block_ttl_seconds,
        )
        self._recent_actions.appendleft(act)
        emitted["action"].append(act)
        emitted["block"].append(act)
        emitted["blocklist"].append({"entries": self._blocklist_entries_locked(now)})
        self._last_containment = {
            **act,
            "seconds_left": 0,
            "is_dos": was_dos,
            "steps": {"alert": True, "rate_limit": was_dos, "block": True},
        }

    def _expire_locked(self, now: float, emitted: Dict[str, List[Dict[str, Any]]]) -> None:
        before = set(self.blocklist._expires_at.keys())
        self.blocklist._expire(now)
        after = set(self.blocklist._expires_at.keys())
        expired = sorted(before - after)
        for ip in expired:
            bmeta = self._blocked_meta.pop(ip, {})
            simulated = bool(bmeta.get("simulated", False))
            if not simulated:
                unblock_fn = getattr(self.enforcer, "unblock", None)
                if unblock_fn is not None:
                    unblock_fn(ip)
            exp_rule = format_rule("EXPIRE", ip, self.is_dry_run)
            act = self._log_decision(
                ip, bmeta.get("attack", "TTL_EXPIRED"), float(bmeta.get("score", 0.0)),
                bmeta.get("risk", "NONE"), "EXPIRE", exp_rule,
                "block TTL expired", simulated=simulated,
                meta=bmeta.get("meta"), enforcement="EXPIRED",
                delay_s=bmeta.get("delay_s"), alerts=int(bmeta.get("alerts", 0)),
                required_alerts=int(bmeta.get("required_alerts", 0)),
                expires_in_s=0.0,
            )
            self._recent_actions.appendleft(act)
            emitted["action"].append(act)
            emitted["expire"].append(act)
            if self._last_containment and self._last_containment.get("src_ip") == ip:
                self._last_containment["enforcement"] = "EXPIRED"
                self._last_containment["expires_in_s"] = 0.0
                self._last_containment["rule"] = exp_rule
        if expired:
            emitted["blocklist"].append({"entries": self._blocklist_entries_locked(now)})

    def unblock_with_event(self, ip: str) -> Dict[str, Any]:
        """Manually unblock a real or simulated source; calls enforcer only for non-simulated."""
        clean = _plain_ip(ip)
        with self._lock:
            removed = self.blocklist.manual_unblock(clean)
            self._pending.pop(clean, None)
            self._rate_limited.pop(clean, None)
            bmeta = self._blocked_meta.pop(clean, {})
            simulated = bool(bmeta.get("simulated", False))
            event: Optional[Dict[str, Any]] = None
            if removed:
                if not simulated:
                    unblock_fn = getattr(self.enforcer, "unblock", None)
                    if unblock_fn is not None:
                        unblock_fn(clean)
                ub_rule = format_rule("UNBLOCK", clean, self.is_dry_run)
                event = self._log_decision(
                    clean, bmeta.get("attack", "MANUAL"), float(bmeta.get("score", 0.0)),
                    bmeta.get("risk", "NONE"), "UNBLOCK", ub_rule,
                    f"Unblocked {clean}", simulated=simulated,
                    meta=bmeta.get("meta"), enforcement="UNBLOCKED",
                    delay_s=bmeta.get("delay_s"), alerts=int(bmeta.get("alerts", 0)),
                    required_alerts=int(bmeta.get("required_alerts", 0)),
                    expires_in_s=0.0,
                )
                self._recent_actions.appendleft(event)
                if self._last_containment and self._last_containment.get("src_ip") == clean:
                    self._last_containment["enforcement"] = "UNBLOCKED"
                    self._last_containment["expires_in_s"] = 0.0
                    self._last_containment["rule"] = ub_rule
            return {"removed": removed, "event": event}

    def unblock(self, ip: str) -> bool:
        """Manually unblock a source IP and return True if it was active."""
        return bool(self.unblock_with_event(ip)["removed"])

    def reset(self) -> None:
        with self._lock:
            unblock_fn = getattr(self.enforcer, "unblock", None)
            if unblock_fn is not None:
                for ip in list(self.blocklist._expires_at.keys()):
                    bmeta = self._blocked_meta.get(ip, {})
                    if not bmeta.get("simulated", False):
                        unblock_fn(ip)
            self.blocklist._expires_at.clear()
            self._blocked_meta.clear()
            self._pending.clear()
            self._rate_limited.clear()
            self._recent_alerts.clear()
            self._recent_actions.clear()
            self._last_containment = None

    def _blocklist_entries_locked(self, now: float) -> List[Dict[str, Any]]:
        self.blocklist._expire(now)
        entries = []
        for ip, exp in sorted(self.blocklist._expires_at.items(), key=lambda kv: kv[1]):
            bmeta = self._blocked_meta.get(ip, {})
            entries.append({
                "ip": ip,
                "expires_in": max(0.0, round(exp - now, 1)),
                "expires_in_s": max(0.0, round(exp - now, 1)),
                "ttl": self.block_ttl_seconds,
                "ttl_s": self.block_ttl_seconds,
                "simulated": bool(bmeta.get("simulated", False)),
                "risk": bmeta.get("risk", "MEDIUM"),
                "attack": bmeta.get("attack", ""),
                "enforcement": "DRY_RUN_BLOCKED" if (bmeta.get("simulated") or self.is_dry_run) else "BLOCKED",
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
            bl = self._blocklist_entries_locked(now)
            cont = dict(self._last_containment) if self._last_containment else None
            if cont is not None:
                match = next((e for e in bl if e["ip"] == cont.get("src_ip")), None)
                if match is not None:
                    cont["expires_in_s"] = match["expires_in_s"]
            return {
                "alerts": list(self._recent_alerts),
                "actions": list(self._recent_actions),
                "blocklist": bl,
                "pending_count": len(self._pending),
                "last_containment": cont,
            }
