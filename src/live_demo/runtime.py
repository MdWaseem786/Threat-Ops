"""Runtime coordinator linking replay/live source, scorer, controller, and SSE bus."""
import ipaddress
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.config import load_config
from src.live_demo.bus import EventBus
from src.live_demo.controller import ContainmentController, RISK_MAP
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


class LiveDemoRuntime:
    """Coordinates live demo monitoring loop, attack launches, containment, and SSE events."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        enforcer: Optional[Enforcer] = None,
        source_mode: str = "replay",
        mgmt_net: str = "192.168.56.0/24",
        self_ips: Optional[List[str]] = None,
        block_ttl_override: Optional[float] = None,
        live_actions_path: str = "logs/live_actions.jsonl",
        audit_path: Optional[str] = "logs/audit.jsonl",
    ):
        self.config = config or load_config()
        if block_ttl_override is not None:
            self.config.setdefault("live_demo", {})["block_ttl_seconds"] = float(block_ttl_override)

        # Build allowlist with loopback + mgmt net + self IPs + config allowlist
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
        self.source_mode = source_mode
        self.source_label = "Replay" if source_mode == "replay" else "Live capture"

        live_cfg = self.config.get("live_demo", {})
        self.micro_batch_size = int(live_cfg.get("micro_batch_size", 16))
        self.source = ReplaySource(
            benign_rate_hz=float(live_cfg.get("benign_rate_hz", 8.0)),
            attack_rate_hz=float(live_cfg.get("attack_rate_hz", 15.0)),
            attack_duration_seconds=float(live_cfg.get("attack_duration_seconds", 40.0)),
            post_contain_seconds=float(live_cfg.get("post_contain_seconds", 5.0)),
            seed=int(self.config.get("seed", 42)),
        )
        self.scorer = LiveScorer(
            operating_threshold=float(self.config["prototype"]["operating_threshold"])
        )
        self.controller = ContainmentController(
            config=self.config,
            enforcer=self.enforcer,
            allowlist=allowlist,
            live_actions_path=live_actions_path,
            audit_log=audit_log,
        )

        self._lock = threading.Lock()
        self._running = False
        self._state = "Idle"
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None
        self._sim_ip_counter = 10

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
            },
        )

    def _emit_controller_events(self, emitted: Dict[str, List[Dict[str, Any]]]) -> None:
        for ev in emitted["alert"]:
            self.bus.publish("alert", ev)
        for ev in emitted["countdown"]:
            self.bus.publish("countdown", ev)
        for ev in emitted["action"]:
            self.bus.publish("action", ev)
            if ev["action"] == "BLOCK":
                self.source.mark_contained(ev["src"])
        for ev in emitted["blocklist"]:
            self.bus.publish("blocklist", ev)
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

    def _allocate_caller_ip(self, remote_ip: str) -> tuple[str, bool]:
        parsed = ipaddress.ip_address(remote_ip)
        if parsed.is_loopback:
            with self._lock:
                host_octet = 10 + ((self._sim_ip_counter - 10) % 240)
                self._sim_ip_counter += 1
            return f"203.0.113.{host_octet}", True
        return str(parsed), False

    def launch(self, attack_name: str, remote_ip: str) -> Dict[str, Any]:
        if attack_name not in self.source.attack_classes:
            raise ValueError(f"Unknown attack class: {attack_name!r}")
        if not self._running:
            self.start()
        src_ip, simulated = self._allocate_caller_ip(remote_ip)
        self.source.launch_burst(attack_name, src_ip=src_ip, simulated=simulated)
        return {"launched": attack_name, "src": src_ip, "simulated": simulated}

    def unblock(self, ip: str) -> Dict[str, Any]:
        removed = self.controller.unblock(ip)
        entries = self.controller.blocklist_entries()
        self.bus.publish("blocklist", {"entries": entries})
        snap = self.controller.snapshot()
        if removed and snap["actions"]:
            self.bus.publish("action", snap["actions"][0])
        self._publish_status()
        return {"unblocked": ip, "removed": removed, "entries": entries}

    def reset(self) -> Dict[str, Any]:
        self.source.reset()
        self.controller.reset()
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
        return {
            "state": self._compute_state(),
            "source_mode": self.source_label,
            "enforcement": self.enforcement_label,
            "alerts": snap["alerts"],
            "actions": snap["actions"],
            "blocklist": snap["blocklist"],
        }

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            batch = self.source.next_batch(max_items=self.micro_batch_size)
            if batch:
                scored = self.scorer.score_batch(batch)
                for item in scored:
                    ts = datetime.now(timezone.utc).isoformat()
                    self.bus.publish(
                        "log",
                        {
                            "ts": ts,
                            "src": item["src_ip"],
                            "dst_port": item["dst_port"],
                            "verdict": item["verdict"],
                            "label": item["label"],
                            "score": item["score"],
                        },
                    )
                    emitted = self.controller.handle_detection(item)
                    self._emit_controller_events(emitted)
            emitted_tick = self.controller.tick()
            self._emit_controller_events(emitted_tick)
            self._stop_event.wait(timeout=0.05)
