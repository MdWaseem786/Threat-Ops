"""Unit tests for M1-M3 live demo controller, iptables enforcer, and access control."""
import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import List

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app_live.server import AccessPolicy, LiveHTTPServer, _select_enforcer
from src.config import load_config
from src.enforcers.iptables_enforcer import IptablesEnforcer
from src.live_demo.controller import ContainmentController
from src.live_demo.runtime import LiveDemoRuntime
from src.prevention.enforcer import DryRunEnforcer


class FakeClock:
    def __init__(self, start: float = 100.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> float:
        self.t += dt
        return self.t


class FakeRunner:
    """Records all iptables/sudo argument lists without executing OS commands."""

    def __init__(self, fail_patterns=None):
        self.commands: List[List[str]] = []
        self.fail_patterns = list(fail_patterns or [])

    def __call__(self, cmd: List[str]) -> subprocess.CompletedProcess:
        self.commands.append(list(cmd))
        joined = " ".join(cmd)
        for pat in self.fail_patterns:
            if pat in joined:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"simulated failure: {pat}")
        return subprocess.CompletedProcess(cmd, 0, stdout="Chain INPUT\n", stderr="")


def _make_controller(tmp_path: Path, clock: FakeClock) -> ContainmentController:
    cfg = load_config()
    return ContainmentController(
        config=cfg,
        enforcer=DryRunEnforcer(),
        live_actions_path=str(tmp_path / "live_actions.jsonl"),
        audit_log=None,
        clock=clock,
    )


def test_controller_critical_high_medium_timing(tmp_path):
    clock = FakeClock(100.0)
    ctrl = _make_controller(tmp_path, clock)

    # 1. CRITICAL (Bot): 1 alert, blocks at +3.0s
    ev_bot = {"ok": True, "is_attack": True, "src_ip": "10.10.10.2", "label": "Bot", "score": 0.92, "simulated": False}
    em1 = ctrl.handle_detection(ev_bot)
    assert len(em1["alert"]) == 1
    assert em1["alert"][0]["risk"] == "CRITICAL"
    assert [a["action"] for a in em1["action"]] == ["ALERT"]

    clock.advance(2.5)
    assert ctrl.tick()["action"] == []
    clock.advance(0.6)  # 3.1s elapsed
    em_bot_blk = ctrl.tick()
    assert [a["action"] for a in em_bot_blk["action"]] == ["BLOCK"]
    assert ctrl.blocklist_entries()[0]["ip"] == "10.10.10.2"

    # 2. HIGH DoS (DDoS): RATE_LIMIT at half delay (2.5s), BLOCK at 5.0s with >=3 alerts
    ev_ddos = {"ok": True, "is_attack": True, "src_ip": "10.10.10.3", "label": "DDoS", "score": 0.99, "simulated": False}
    assert ctrl.handle_detection(ev_ddos)["alert"][0]["risk"] == "HIGH"
    clock.advance(2.6)
    em_rl = ctrl.tick()
    assert [a["action"] for a in em_rl["action"]] == ["RATE_LIMIT"]

    # Only 1 alert so far -> at 5.0s must NOT block until 3rd alert arrives
    clock.advance(2.5)
    assert ctrl.tick()["action"] == []
    ctrl.handle_detection(ev_ddos)  # 2nd alert
    assert ctrl.blocklist.contains("10.10.10.3", clock()) is False
    em_ddos_blk = ctrl.handle_detection(ev_ddos)  # 3rd alert after delay elapsed
    assert [a["action"] for a in em_ddos_blk["action"]] == ["BLOCK"]

    # 3. MEDIUM (PortScan): no rate-limit, blocks at 8.0s with >=3 alerts
    ev_ps = {"ok": True, "is_attack": True, "src_ip": "10.10.10.4", "label": "PortScan", "score": 0.95, "simulated": False}
    assert ctrl.handle_detection(ev_ps)["alert"][0]["risk"] == "MEDIUM"
    ctrl.handle_detection(ev_ps)
    ctrl.handle_detection(ev_ps)
    clock.advance(7.5)
    assert ctrl.tick()["action"] == []
    clock.advance(0.6)  # 8.1s elapsed
    em_ps_blk = ctrl.tick()
    assert [a["action"] for a in em_ps_blk["action"]] == ["BLOCK"]


def test_iptables_enforcer_forbidden_addresses_and_commands():
    # Fail checks on -S THREATOPS and -C so chain + jump creation commands run
    runner = FakeRunner(fail_patterns=["-S THREATOPS", "-C INPUT", "-C THREATOPS"])
    enf = IptablesEnforcer(
        lab_iface="enp0s8",
        lab_net="10.10.10.0/24",
        mgmt_net="192.168.56.0/24",
        self_ips=["10.10.10.1"],
        max_simultaneous=5,
        runner=runner,
        platform_name="linux",
        register_atexit=False,
    )
    assert ["sudo", "-n", "/usr/sbin/iptables", "-N", "THREATOPS"] in runner.commands
    assert ["sudo", "-n", "/usr/sbin/iptables", "-I", "INPUT", "1", "-i", "enp0s8", "-j", "THREATOPS"] in runner.commands

    # Refuses every forbidden address
    for bad_ip in [
        "127.0.0.1",      # loopback
        "192.168.56.10",  # mgmt net
        "10.10.10.1",     # self IP
        "8.8.8.8",        # outside lab net
        "10.10.10.0",     # network address
        "10.10.10.255",   # broadcast address
    ]:
        with pytest.raises(ValueError):
            enf.block(bad_ip)

    # Exact argument lists for rate_limit, block, unblock, and max-5 cap
    rl_res = enf.rate_limit("10.10.10.2")
    assert rl_res.action == "RATE_LIMIT"
    assert any(
        cmd[:6] == ["sudo", "-n", "/usr/sbin/iptables", "-A", "THREATOPS", "-s"]
        and "hashlimit" in cmd and "10.10.10.2" in cmd
        for cmd in runner.commands
    )

    for host in range(2, 7):
        res = enf.block(f"10.10.10.{host}")
        assert res.action == "BLOCK"
    assert ["sudo", "-n", "/usr/sbin/iptables", "-I", "THREATOPS", "1", "-s", "10.10.10.2", "-j", "DROP"] in runner.commands

    # 6th simultaneous block refused
    with pytest.raises(RuntimeError, match="simultaneous block limit"):
        enf.block("10.10.10.7")

    enf.unblock("10.10.10.2")
    assert ["sudo", "-n", "/usr/sbin/iptables", "-D", "THREATOPS", "-s", "10.10.10.2", "-j", "DROP"] in runner.commands

    enf.cleanup()
    assert ["sudo", "-n", "/usr/sbin/iptables", "-D", "INPUT", "-i", "enp0s8", "-j", "THREATOPS"] in runner.commands
    assert ["sudo", "-n", "/usr/sbin/iptables", "-F", "THREATOPS"] in runner.commands
    assert ["sudo", "-n", "/usr/sbin/iptables", "-X", "THREATOPS"] in runner.commands


def test_iptables_enforcer_hashlimit_missing_fallback():
    runner = FakeRunner(fail_patterns=["hashlimit"])
    enf = IptablesEnforcer(
        lab_iface="enp0s8",
        lab_net="10.10.10.0/24",
        mgmt_net="192.168.56.0/24",
        self_ips=["10.10.10.1"],
        runner=runner,
        platform_name="linux",
        register_atexit=False,
    )
    res = enf.rate_limit("10.10.10.2")
    assert res.action == "SKIP_RATE_LIMIT"


def test_access_policy_and_dry_run_false_refused_on_windows(tmp_path):
    policy = AccessPolicy(mgmt_net="192.168.56.0/24", lab_net="10.10.10.0/24")

    # Loopback & mgmt net allowed everywhere
    for ip in ("127.0.0.1", "192.168.56.101"):
        assert policy.is_lab_or_mgmt(ip) is True
        assert policy.is_loopback_or_mgmt(ip) is True

    # Lab net allowed for launch/stream/state, NOT unblock/reset
    assert policy.is_lab_or_mgmt("10.10.10.2") is True
    assert policy.is_loopback_or_mgmt("10.10.10.2") is False

    # External IP rejected everywhere
    assert policy.is_lab_or_mgmt("8.8.8.8") is False
    assert policy.is_loopback_or_mgmt("8.8.8.8") is False

    # Non-Linux platform refuses DRY_RUN=false
    if not sys.platform.startswith("linux"):
        with pytest.raises(RuntimeError, match="requires Linux"):
            _select_enforcer(False, "enp0s8", "10.10.10.0/24", "192.168.56.0/24", ["10.10.10.1"])

    # HTTP 403 enforcement on server for disallowed remote IP
    rt = LiveDemoRuntime(load_config(), DryRunEnforcer(), live_actions_path=str(tmp_path / "a.jsonl"), audit_path=None)
    # Tight policy that denies 127.0.0.1 for admin endpoints
    tight_policy = AccessPolicy(mgmt_net="192.168.56.0/24", lab_net="10.10.10.0/24")
    tight_policy.is_loopback_or_mgmt = lambda _ip: False  # simulate non-mgmt client calling /api/reset
    srv = LiveHTTPServer(("127.0.0.1", 0), rt, tight_policy)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.server_address[1]}/api/reset",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=5)
        assert exc.value.code == 403
    finally:
        rt.stop()
        srv.shutdown()
        srv.server_close()
