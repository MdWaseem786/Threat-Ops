"""Tests for the three-stage dashboard backend, honesty fields, unblock, and /api/benchmarks."""
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app_live.server import AccessPolicy, LiveHTTPServer
from src.config import load_config
from src.live_demo.controller import ContainmentController
from src.live_demo.runtime import LiveDemoRuntime
from src.prevention.enforcer import DryRunEnforcer, Enforcer, EnforcerResult

REQUIRED_EVENT_FIELDS = {
    "ts", "src_ip", "src_port", "dst_label", "dst_port", "protocol",
    "launched_from", "simulated", "bin_score", "threshold", "rf_label",
    "final_label", "input_quality", "issues", "risk", "delay_s",
    "alerts", "required_alerts", "enforcement", "rule", "ttl_s", "expires_in_s",
}


class _FakeClock:
    def __init__(self, start: float = 100.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> float:
        self.t += dt
        return self.t


class _RecordingEnforcer(Enforcer):
    def __init__(self):
        self.calls = []

    def rate_limit(self, src_ip: str) -> EnforcerResult:
        self.calls.append(("rate_limit", src_ip))
        return EnforcerResult("RATE_LIMIT", f"rate limited {src_ip}")

    def block(self, src_ip: str) -> EnforcerResult:
        self.calls.append(("block", src_ip))
        return EnforcerResult("BLOCK", f"blocked {src_ip}")

    def unblock(self, src_ip: str) -> EnforcerResult:
        self.calls.append(("unblock", src_ip))
        return EnforcerResult("UNBLOCK", f"unblocked {src_ip}")


def test_event_fields_and_simulated_never_calls_enforcer(tmp_path):
    cfg = load_config()
    clock = _FakeClock(10.0)
    enf = _RecordingEnforcer()
    ctrl = ContainmentController(
        config=cfg,
        enforcer=enf,
        live_actions_path=str(tmp_path / "live_actions.jsonl"),
        audit_log=None,
        clock=clock,
        target_label="ThreatOps monitor",
    )

    sim_ev = {
        "ok": True,
        "is_attack": True,
        "src_ip": "203.0.113.10",
        "src_port": None,
        "dst_label": "ThreatOps monitor",
        "dst_port": 80,
        "protocol": None,
        "launched_from": "browser",
        "simulated": True,
        "bin_score": 0.9999,
        "score": 0.9999,
        "rf_label": "DDoS",
        "final_label": "DDoS",
        "label": "DDoS",
        "input_quality": "ok",
        "issues": [],
    }
    em1 = ctrl.handle_detection(sim_ev)
    assert len(em1["alert"]) == 1
    assert REQUIRED_EVENT_FIELDS.issubset(em1["alert"][0].keys())
    assert em1["alert"][0]["protocol"] is None
    assert em1["alert"][0]["launched_from"] == "browser"
    assert em1["alert"][0]["simulated"] is True

    # Two more alerts + half delay -> RATE_LIMIT, full delay -> BLOCK (simulated skips enforcer)
    ctrl.handle_detection(sim_ev)
    ctrl.handle_detection(sim_ev)
    clock.advance(2.6)
    em_rl = ctrl.tick()
    assert len(em_rl["rate_limit"]) == 1
    assert REQUIRED_EVENT_FIELDS.issubset(em_rl["rate_limit"][0].keys())
    assert em_rl["rate_limit"][0]["enforcement"] == "RATE_LIMITED"

    clock.advance(2.6)
    em_blk = ctrl.tick()
    assert len(em_blk["block"]) == 1
    assert REQUIRED_EVENT_FIELDS.issubset(em_blk["block"][0].keys())
    assert em_blk["block"][0]["enforcement"] == "DRY_RUN_BLOCKED"
    assert enf.calls == []

    # Manual unblock on simulated source emits UNBLOCKED and never calls enforcer
    ub = ctrl.unblock_with_event("203.0.113.10")
    assert ub["removed"] is True
    assert ub["event"]["enforcement"] == "UNBLOCKED"
    assert REQUIRED_EVENT_FIELDS.issubset(ub["event"].keys())
    assert enf.calls == []


def test_real_source_calls_enforcer_and_unblock_emits_unblocked(tmp_path):
    cfg = load_config()
    clock = _FakeClock(50.0)
    enf = _RecordingEnforcer()
    ctrl = ContainmentController(
        config=cfg,
        enforcer=enf,
        live_actions_path=str(tmp_path / "live_actions.jsonl"),
        audit_log=None,
        clock=clock,
    )

    real_ev = {
        "ok": True,
        "is_attack": True,
        "src_ip": "10.10.10.2",
        "dst_label": "ThreatOps monitor",
        "dst_port": 22,
        "protocol": None,
        "launched_from": "attacker_vm",
        "simulated": False,
        "bin_score": 0.99,
        "score": 0.99,
        "rf_label": "Bot",
        "final_label": "Bot",
        "label": "Bot",
        "input_quality": "ok",
        "issues": [],
    }
    ctrl.handle_detection(real_ev)
    clock.advance(3.1)
    em = ctrl.tick()
    assert em["block"][0]["enforcement"] == "BLOCKED"
    assert ("block", "10.10.10.2") in enf.calls

    ub = ctrl.unblock_with_event("10.10.10.2")
    assert ub["removed"] is True
    assert ub["event"]["enforcement"] == "UNBLOCKED"
    assert ("unblock", "10.10.10.2") in enf.calls


def test_dry_run_rule_prefix_and_expiry(tmp_path):
    cfg = load_config()
    clock = _FakeClock(0.0)
    ctrl = ContainmentController(
        config=cfg,
        enforcer=DryRunEnforcer(),
        live_actions_path=str(tmp_path / "live_actions.jsonl"),
        audit_log=None,
        clock=clock,
    )
    ctrl.handle_detection({
        "ok": True, "is_attack": True, "src_ip": "203.0.113.11",
        "label": "Bot", "final_label": "Bot", "rf_label": "Bot",
        "score": 0.98, "bin_score": 0.98, "simulated": True,
    })
    clock.advance(3.1)
    em = ctrl.tick()
    assert em["block"][0]["rule"].startswith("would run: ")
    clock.advance(60.1)
    exp = ctrl.tick()
    assert len(exp["expire"]) == 1
    assert exp["expire"][0]["enforcement"] == "EXPIRED"


def test_api_benchmarks_state_and_unblock_http(tmp_path):
    cfg = load_config()
    rt = LiveDemoRuntime(
        config=cfg,
        enforcer=DryRunEnforcer(),
        live_actions_path=str(tmp_path / "live_actions.jsonl"),
        audit_path=None,
    )
    srv = LiveHTTPServer(("127.0.0.1", 0), rt, AccessPolicy())
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/benchmarks", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        assert resp.status == 200
        assert "deployed" in data and len(data["deployed"]) == 2
        assert "per_class" in data and len(data["per_class"]) == 13
        assert "comparison" not in data
        assert "stress" in data

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        for k in ("last_injected", "last_detection", "active_containment", "blocklist"):
            assert k in st
    finally:
        rt.stop()
        srv.shutdown()
        srv.server_close()

    # Missing benchmarks.json returns 404 JSON
    empty_dir = tmp_path / "empty_static"
    empty_dir.mkdir()
    srv2 = LiveHTTPServer(("127.0.0.1", 0), rt, AccessPolicy(), static_dir=empty_dir)
    port2 = srv2.server_address[1]
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t2.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port2}/api/benchmarks", timeout=5)
        assert exc.value.code == 404
    finally:
        srv2.shutdown()
        srv2.server_close()


def test_session_stats_counters_unflagged_rf_reset_and_endpoint(tmp_path):
    from src.live_demo.runtime import SessionStats

    clock = _FakeClock(10.0)
    stats = SessionStats(clock=clock)

    # Known class with no flows yet -> zeros and nulls
    empty = stats.get("DDoS")
    assert empty["flows_scored"] == 0
    assert empty["score_min"] is None
    assert empty["first_alert_s"] is None
    assert empty["histogram"] == [0] * 10

    # Launch + unflagged flow (even if RF matches true_label, must NOT count toward rf_correct)
    stats.record_launch("Bot", "2026-12-30T10:00:00.000Z")
    stats.record_flow("Bot", bin_score=0.40, flagged=False, rf_label="Bot", force_emit=True)
    s = stats.get("Bot")
    assert s["launches"] == 1
    assert s["flows_scored"] == 1
    assert s["flagged"] == 0
    assert s["rf_correct"] == 0
    assert s["histogram"][4] == 1

    # Flagged flow with matching RF counts toward flagged and rf_correct
    clock.advance(0.6)
    stats.record_flow("Bot", bin_score=0.95, flagged=True, rf_label="Bot")
    stats.record_alert("Bot")
    clock.advance(3.0)
    stats.record_enforcement("Bot", "DRY_RUN_BLOCKED", is_block=True)
    s = stats.get("Bot")
    assert s["flows_scored"] == 2
    assert s["flagged"] == 1
    assert s["rf_correct"] == 1
    assert s["histogram"][9] == 1
    assert s["blocks"] == 1
    assert s["first_alert_s"] == 0.6
    assert s["time_to_block_s"] == 3.0
    assert s["last_enforcement"] == "DRY_RUN_BLOCKED"

    # Reset clears everything
    stats.reset()
    s_after = stats.get("Bot")
    assert s_after["launches"] == 0
    assert s_after["flows_scored"] == 0
    assert s_after["blocks"] == 0
    assert s_after["histogram"] == [0] * 10

    # HTTP /api/attack_stats returns 200 for known class and 404 for unknown
    cfg = load_config()
    rt = LiveDemoRuntime(
        config=cfg,
        enforcer=DryRunEnforcer(),
        live_actions_path=str(tmp_path / "live_actions.jsonl"),
        audit_path=None,
    )
    srv = LiveHTTPServer(("127.0.0.1", 0), rt, AccessPolicy())
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/attack_stats?attack=DDoS", timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        assert resp.status == 200
        assert body["attack"] == "DDoS"
        assert body["flows_scored"] == 0

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        assert "session_stats" in st and "DDoS" in st["session_stats"]

        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/attack_stats?attack=UNKNOWN_CLASS", timeout=5)
        assert exc.value.code == 404
    finally:
        rt.stop()
        srv.shutdown()
        srv.server_close()

