"""Runtime coordinator linking replay source, scorer, controller, and SSE bus."""
import ipaddress
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from src.config import load_config
from src.live_demo.bus import EventBus
from src.live_demo.controller import ContainmentController, RISK_MAP, iso_now_ms
from src.live_demo.replay import ReplaySource
from src.live_demo.scorer import LiveScorer
from src.prevention.allowlist import Allowlist
from src.prevention.audit import AuditLog
from src.prevention.enforcer import DryRunEnforcer, Enforcer

ATTACK_DESCRIPTIONS: Dict[str, str] = {
    "DDoS": "Distributed flood saturating target bandwidth and connections",
    "DoS Hulk": "High-rate HTTP GET/POST flood exhausting web server threads",
    "DoS GoldenEye": "HTTP keep-alive and cache-control resource exhaustion flood",
    "DoS Slowhttptest": "Slow HTTP headers/body keeping sockets open indefinitely",
    "DoS slowloris": "Partial HTTP requests holding connections open with minimal traffic",
    "PortScan": "Rapid probing across TCP/UDP ports to map open services",
    "Bot": "Automated command-and-control beaconing from compromised hosts",
    "Web Attack": "Malicious HTTP payloads probing web applications (SQLi/XSS/brute force)",
    "FTP-Patator": "Repeated automated FTP login attempts guessing credentials",
    "SSH-Patator": "Repeated automated SSH login attempts guessing credentials",
    "Infiltration": "Internal lateral reconnaissance or payload exfiltration inside the network",
    "Heartbleed": "Exploit probing TLS heartbeat memory disclosure",
}


KNOWN_CLASSES: List[str] = [
    "BENIGN",
    "Bot",
    "Infiltration",
    "Heartbleed",
    "DDoS",
    "DoS Hulk",
    "DoS GoldenEye",
    "DoS Slowhttptest",
    "DoS slowloris",
    "PortScan",
    "FTP-Patator",
    "SSH-Patator",
    "Web Attack",
]


def _empty_class_stats(attack_class: str) -> Dict[str, Any]:
    return {
        "attack": attack_class,
        "launches": 0,
        "flows_scored": 0,
        "flagged": 0,
        "rf_correct": 0,
        "score_sum": 0.0,
        "score_min": None,
        "score_max": None,
        "histogram": [0] * 10,
        "first_alert_s": None,
        "time_to_block_s": None,
        "last_enforcement": None,
        "blocks": 0,
        "last_launch_ts": None,
    }


class SessionStats:
    """Thread-safe per-class session statistics computed from replayed flow events."""

    def __init__(self, classes: Optional[List[str]] = None, clock: Callable[[], float] = time.monotonic):
        self._classes = list(classes or KNOWN_CLASSES)
        self._clock = clock
        self._lock = threading.Lock()
        self._data: Dict[str, Dict[str, Any]] = {c: _empty_class_stats(c) for c in self._classes}
        self._launch_mono: Dict[str, float] = {}
        self._first_alert_mono: Dict[str, float] = {}
        self._last_emit: Dict[str, float] = {}

    def known_classes(self) -> List[str]:
        return list(self._classes)

    def has_class(self, name: str) -> bool:
        return name in self._data

    def record_launch(self, attack_class: str, ts_iso: str) -> Optional[Dict[str, Any]]:
        if attack_class not in self._data:
            return None
        now = self._clock()
        with self._lock:
            st = self._data[attack_class]
            st["launches"] += 1
            st["last_launch_ts"] = ts_iso
            self._launch_mono[attack_class] = now
            self._first_alert_mono.pop(attack_class, None)
            self._last_emit[attack_class] = now
            return self._copy_locked(attack_class)

    def record_flow(
        self,
        true_label: str,
        bin_score: float,
        flagged: bool,
        rf_label: Optional[str],
        force_emit: bool = False,
    ) -> Optional[Dict[str, Any]]:
        if true_label not in self._data:
            return None
        now = self._clock()
        s = max(0.0, min(1.0, float(bin_score)))
        bin_idx = min(9, int(s * 10))
        with self._lock:
            st = self._data[true_label]
            st["flows_scored"] += 1
            st["score_sum"] = round(st["score_sum"] + s, 6)
            st["score_min"] = s if st["score_min"] is None else min(st["score_min"], s)
            st["score_max"] = s if st["score_max"] is None else max(st["score_max"], s)
            st["histogram"][bin_idx] += 1
            if flagged:
                st["flagged"] += 1
                if rf_label is not None and str(rf_label) == true_label:
                    st["rf_correct"] += 1
            last = self._last_emit.get(true_label, -1e9)
            if force_emit or (now - last) >= 0.5:
                self._last_emit[true_label] = now
                return self._copy_locked(true_label)
            return None

    def record_alert(self, attack_class: str) -> Optional[Dict[str, Any]]:
        if attack_class not in self._data:
            return None
        now = self._clock()
        with self._lock:
            st = self._data[attack_class]
            if attack_class not in self._first_alert_mono:
                self._first_alert_mono[attack_class] = now
                launch_t = self._launch_mono.get(attack_class)
                if launch_t is not None and st["first_alert_s"] is None:
                    st["first_alert_s"] = round(max(0.0, now - launch_t), 2)
            st["last_enforcement"] = "PENDING"
            self._last_emit[attack_class] = now
            return self._copy_locked(attack_class)

    def record_enforcement(self, attack_class: str, enforcement: str, is_block: bool = False) -> Optional[Dict[str, Any]]:
        if attack_class not in self._data:
            return None
        now = self._clock()
        with self._lock:
            st = self._data[attack_class]
            st["last_enforcement"] = enforcement
            if is_block:
                st["blocks"] += 1
                fa_t = self._first_alert_mono.get(attack_class)
                if fa_t is not None and st["time_to_block_s"] is None:
                    st["time_to_block_s"] = round(max(0.0, now - fa_t), 2)
            self._last_emit[attack_class] = now
            return self._copy_locked(attack_class)

    def get(self, attack_class: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if attack_class not in self._data:
                return None
            return self._copy_locked(attack_class)

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {c: self._copy_locked(c) for c in self._classes}

    def reset(self) -> None:
        with self._lock:
            self._data = {c: _empty_class_stats(c) for c in self._classes}
            self._launch_mono.clear()
            self._first_alert_mono.clear()
            self._last_emit.clear()

    def _copy_locked(self, attack_class: str) -> Dict[str, Any]:
        d = dict(self._data[attack_class])
        d["histogram"] = list(d["histogram"])
        return d


class LiveDemoRuntime:
    """Coordinates live demo monitoring loop, attack launches, containment, and SSE events."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        enforcer: Optional[Enforcer] = None,
        source_mode: str = "replay",
        mgmt_net: str = "192.168.56.0/24",
        lab_net: str = "10.10.10.0/24",
        target_label: str = "ThreatOps monitor",
        self_ips: Optional[List[str]] = None,
        block_ttl_override: Optional[float] = None,
        live_actions_path: str = "logs/live_actions.jsonl",
        audit_path: Optional[str] = "logs/audit.jsonl",
    ):
        self.config = config or load_config()
        if block_ttl_override is not None:
            self.config.setdefault("live_demo", {})["block_ttl_seconds"] = float(block_ttl_override)

        self.lab_network = ipaddress.ip_network(lab_net, strict=False)
        self.target_label = target_label
        self.threshold = float(self.config["prototype"]["operating_threshold"])

        allow_cfg = {
            "prevention": {
                "allowlist": {
                    "ips": list(self.config.get("prevention", {}).get("allowlist", {}).get("ips", []))
                    + list(self_ips or []),
                    "cidrs": list(self.config.get("prevention", {}).get("allowlist", {}).get("cidrs", []))
                    + ["127.0.0.0/8", "::1/128", mgmt_net],
                }
            }
        }
        allowlist = Allowlist(allow_cfg)
        audit_log = AuditLog(audit_path) if audit_path else None

        self.bus = EventBus()
        self.enforcer = enforcer if enforcer is not None else DryRunEnforcer()
        self.enforcement_label = "Dry run" if isinstance(self.enforcer, DryRunEnforcer) else "Enforcing"
        self.source_mode = "replay"
        self.source_label = "Replay"

        live_cfg = self.config.get("live_demo", {})
        self.micro_batch_size = int(live_cfg.get("micro_batch_size", 16))
        self.source = ReplaySource(
            benign_rate_hz=float(live_cfg.get("benign_rate_hz", 8.0)),
            attack_rate_hz=float(live_cfg.get("attack_rate_hz", 15.0)),
            attack_duration_seconds=float(live_cfg.get("attack_duration_seconds", 40.0)),
            post_contain_seconds=float(live_cfg.get("post_contain_seconds", 5.0)),
            seed=int(self.config.get("seed", 42)),
        )
        self.scorer = LiveScorer(operating_threshold=self.threshold)
        self.controller = ContainmentController(
            config=self.config,
            enforcer=self.enforcer,
            allowlist=allowlist,
            live_actions_path=live_actions_path,
            audit_log=audit_log,
            target_label=target_label,
        )

        self._lock = threading.Lock()
        self._running = False
        self._state = "Idle"
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._sim_ip_counter = 10
        self._last_injected: Optional[Dict[str, Any]] = None
        self._last_detection: Optional[Dict[str, Any]] = None
        self.session_stats = SessionStats()
        self._ip_to_attack: Dict[str, str] = {}

    def _compute_state(self) -> str:
        if not self._running:
            return "Idle"
        if self.controller.blocklist_entries():
            if self.controller.has_pending():
                return "Containing"
            return "Contained"
        if self.controller.has_rate_limited():
            return "Containing"
        if self.controller.has_pending():
            return "Attack detected"
        return "Monitoring"

    def _publish_status(self) -> None:
        new_state = self._compute_state()
        self._state = new_state
        self.bus.publish(
            "status",
            {
                "state": new_state,
                "source_mode": self.source_label,
                "enforcement": self.enforcement_label,
                "target_label": self.target_label,
                "threshold": self.threshold,
            },
        )

    def _emit_controller_events(self, emitted: Dict[str, List[Dict[str, Any]]]) -> None:
        for ev_type in ("alert", "countdown", "rate_limit", "block", "unblock", "expire", "action", "blocklist"):
            for ev in emitted.get(ev_type, []):
                self.bus.publish(ev_type, ev)
                if ev_type == "action" and ev.get("action") == "BLOCK":
                    self.source.mark_contained(ev["src"])
                if ev_type in ("alert", "rate_limit", "block", "unblock", "expire"):
                    src = ev.get("src_ip") or ev.get("src")
                    cls = self._ip_to_attack.get(src) or ev.get("attack")
                    if cls and self.session_stats.has_class(cls):
                        if ev_type == "alert":
                            s = self.session_stats.record_alert(cls)
                        else:
                            s = self.session_stats.record_enforcement(
                                cls,
                                ev.get("enforcement") or "PENDING",
                                is_block=(ev_type == "block"),
                            )
                        if s is not None:
                            self.bus.publish("stats", s)
        if any(emitted.values()):
            self._publish_status()

    def start(self) -> Dict[str, Any]:
        with self._lock:
            if not self._running:
                self._running = True
                self._stop_event.clear()
                self._worker_thread = threading.Thread(
                    target=self._run_loop, name="ThreatOpsLiveLoop", daemon=True
                )
                self._worker_thread.start()
        self._publish_status()
        return self.get_state()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            self._running = False
            self._stop_event.set()
            th = self._worker_thread
            self._worker_thread = None
        if th is not None and th.is_alive():
            th.join(timeout=2.0)
        self._publish_status()
        return self.get_state()

    def _allocate_caller_ip(self, remote_ip: str) -> tuple[str, bool, str]:
        parsed = ipaddress.ip_address(remote_ip)
        if parsed in self.lab_network:
            return str(parsed), False, "attacker_vm"
        with self._lock:
            host_octet = 10 + ((self._sim_ip_counter - 10) % 240)
            self._sim_ip_counter += 1
        return f"203.0.113.{host_octet}", True, "browser"

    def launch(self, attack_name: str, remote_ip: str) -> Dict[str, Any]:
        if attack_name not in self.source.attack_classes:
            raise ValueError(f"Unknown attack class: {attack_name!r}")
        if not self._running:
            self.start()
        src_ip, simulated, launched_from = self._allocate_caller_ip(remote_ip)
        self.source.launch_burst(attack_name, src_ip=src_ip, simulated=simulated)
        risk = RISK_MAP.get(attack_name, "MEDIUM")
        with self._lock:
            self._ip_to_attack[src_ip] = attack_name
            self._last_injected = {
                "ts": iso_now_ms(),
                "attack": attack_name,
                "src_ip": src_ip,
                "src_port": None,
                "dst_label": self.target_label,
                "dst_port": None,
                "protocol": None,
                "launched_from": launched_from,
                "simulated": simulated,
                "risk": risk,
                "delay_s": self.controller.delays[risk],
                "mode": self.source_label,
            }
        self.bus.publish("inject", dict(self._last_injected))
        stat_ev = self.session_stats.record_launch(attack_name, self._last_injected["ts"])
        if stat_ev is not None:
            self.bus.publish("stats", stat_ev)
        return {
            "launched": attack_name,
            "src": src_ip,
            "simulated": simulated,
            "launched_from": launched_from,
        }

    def unblock(self, ip: str) -> Dict[str, Any]:
        result = self.controller.unblock_with_event(ip)
        removed = bool(result["removed"])
        ev = result["event"]
        entries = self.controller.blocklist_entries()
        self.bus.publish("blocklist", {"entries": entries})
        if removed and ev is not None:
            self.bus.publish("unblock", ev)
            self.bus.publish("action", ev)
            cls = self._ip_to_attack.get(ip) or ev.get("attack")
            if cls and self.session_stats.has_class(cls):
                stat_ev = self.session_stats.record_enforcement(cls, "UNBLOCKED", is_block=False)
                if stat_ev is not None:
                    self.bus.publish("stats", stat_ev)
        self._publish_status()
        return {
            "unblocked": ip,
            "removed": removed,
            "enforcement": ev["enforcement"] if ev else None,
            "entries": entries,
        }

    def reset(self) -> Dict[str, Any]:
        self.source.reset()
        self.controller.reset()
        self.session_stats.reset()
        with self._lock:
            self._last_injected = None
            self._last_detection = None
            self._ip_to_attack.clear()
        self.bus.publish("blocklist", {"entries": []})
        self._publish_status()
        return self.get_state()

    def get_attacks(self) -> List[Dict[str, Any]]:
        out = []
        for cls in self.source.attack_classes:
            risk = RISK_MAP.get(cls, "MEDIUM")
            out.append({
                "name": cls,
                "description": ATTACK_DESCRIPTIONS.get(cls, f"Simulated {cls} traffic pattern"),
                "risk": risk,
                "delay": self.controller.delays[risk],
            })
        return out

    def get_state(self) -> Dict[str, Any]:
        snap = self.controller.snapshot()
        with self._lock:
            last_inj = dict(self._last_injected) if self._last_injected else None
            last_det = dict(self._last_detection) if self._last_detection else None
        return {
            "state": self._compute_state(),
            "source_mode": self.source_label,
            "enforcement": self.enforcement_label,
            "target_label": self.target_label,
            "threshold": self.threshold,
            "last_injected": last_inj,
            "last_detection": last_det,
            "active_containment": snap["last_containment"],
            "alerts": snap["alerts"],
            "actions": snap["actions"],
            "blocklist": snap["blocklist"],
            "session_stats": self.session_stats.snapshot(),
        }

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            batch = self.source.next_batch(max_items=self.micro_batch_size)
            if batch:
                for it in batch:
                    it["dst_label"] = self.target_label
                    if "launched_from" not in it:
                        it["launched_from"] = "browser" if it.get("simulated", True) else "attacker_vm"
                scored = self.scorer.score_batch(batch)
                for item in scored:
                    ts = iso_now_ms()
                    src_ip = str(item["src_ip"])
                    dst_port = int(item.get("dst_port", 0) or 0)
                    is_blocked = self.controller.blocklist.contains(src_ip, self.controller.clock())
                    risk = RISK_MAP.get(str(item.get("label", "")), "MEDIUM") if item.get("is_attack") else None

                    with self._lock:
                        inj_src = self._last_injected["src_ip"] if self._last_injected else None
                        if inj_src == src_ip:
                            self._last_injected["dst_port"] = dst_port or self._last_injected.get("dst_port")
                            self._last_injected["src_port"] = item.get("src_port")
                            self._last_injected["protocol"] = item.get("protocol")
                            launched_from = self._last_injected["launched_from"]
                        else:
                            launched_from = str(item.get("launched_from", "browser"))

                    item["launched_from"] = launched_from
                    log_payload = {
                        "ts": ts,
                        "src": src_ip,
                        "src_ip": src_ip,
                        "src_port": item.get("src_port"),
                        "dst_label": item.get("dst_label", self.target_label),
                        "dst_port": dst_port,
                        "protocol": item.get("protocol"),
                        "launched_from": launched_from,
                        "simulated": bool(item.get("simulated", False)),
                        "bin_score": item.get("bin_score", item.get("score", 0.0)),
                        "threshold": item.get("threshold", self.threshold),
                        "rf_label": item.get("rf_label"),
                        "final_label": item.get("final_label", item.get("label")),
                        "input_quality": item.get("input_quality", "ok"),
                        "issues": list(item.get("issues", [])),
                        "risk": risk,
                        "verdict": item["verdict"],
                        "label": item["label"],
                        "true_label": item.get("true_label", ""),
                        "score": item["score"],
                        "blocked": is_blocked,
                    }
                    self.bus.publish("log", log_payload)

                    if not is_blocked and item.get("ok"):
                        stat_ev = self.session_stats.record_flow(
                            true_label=str(item.get("true_label", "")),
                            bin_score=float(item.get("bin_score", item.get("score", 0.0))),
                            flagged=bool(item.get("is_attack", False)),
                            rf_label=item.get("rf_label"),
                        )
                        if stat_ev is not None:
                            self.bus.publish("stats", stat_ev)

                    if not is_blocked and item.get("is_attack"):
                        with self._lock:
                            self._last_detection = dict(log_payload)
                    elif self._last_detection is None and item.get("ok"):
                        with self._lock:
                            self._last_detection = dict(log_payload)

                    emitted = self.controller.handle_detection(item)
                    self._emit_controller_events(emitted)
            emitted_tick = self.controller.tick()
            self._emit_controller_events(emitted_tick)
            self._stop_event.wait(timeout=0.05)
