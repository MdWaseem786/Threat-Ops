"""Fast policy and safety tests using tiny synthetic events."""

import ast
import json
from pathlib import Path

import pytest

from src.config import load_config
from src.prevention.allowlist import Allowlist
from src.prevention.audit import AuditLog
from src.prevention.blocklist import SimulatedBlocklist
from src.prevention.engine import PreventionEngine
from src.prevention.enforcer import DryRunEnforcer
from src.prevention.events import Event
from src.prevention.policy import PreventionPolicy
from src.pipeline import source_assignments

TEST_HIGH_THRESHOLD = PreventionPolicy.from_config(load_config()).high_score_min


def make_config(**overrides):
    config = load_config()
    config["prevention"].update(overrides)
    return config


def make_engine(tmp_path, config=None):
    config = config or make_config()
    monkey_path = Path.cwd()
    import os as test_os
    test_os.chdir(tmp_path)
    engine = PreventionEngine(
        PreventionPolicy.from_config(config), Allowlist(config),
        SimulatedBlocklist(config), AuditLog(), DryRunEnforcer(),
    )
    return engine, test_os, monkey_path


def event(src="SIMULATED:198.51.100.10", timestamp=0, score=0.5,
          severity="MEDIUM", quality="ok", row_id=1, actual="DoS Hulk"):
    return Event(f"e-{row_id}", float(timestamp), row_id, src, actual, score,
                 severity, score >= TEST_HIGH_THRESHOLD, quality, True, actual, "attacker", "run")


@pytest.mark.parametrize("score,severity,action", [
    (0.0, "NONE", "LOG"), (0.02, "LOW", "LOG"),
    (0.4, "MEDIUM", "FLAG"), (0.8, "HIGH", "FLAG"),
])
def test_each_severity_maps_to_action(tmp_path, score, severity, action):
    engine, test_os, old = make_engine(tmp_path)
    try:
        assert engine.handle(event(score=score, severity=severity)).action == action
    finally:
        test_os.chdir(old)


def test_three_alerts_inside_window_block(tmp_path):
    engine, test_os, old = make_engine(tmp_path)
    try:
        assert [engine.handle(event(timestamp=t, row_id=i)).action for i, t in enumerate((1, 20, 60), 1)] == ["FLAG", "FLAG", "BLOCK"]
    finally:
        test_os.chdir(old)


def test_alerts_outside_window_do_not_block(tmp_path):
    engine, test_os, old = make_engine(tmp_path)
    try:
        assert [engine.handle(event(timestamp=t, row_id=i)).action for i, t in enumerate((0, 61, 122), 1)] == ["FLAG", "FLAG", "FLAG"]
    finally:
        test_os.chdir(old)


def test_single_very_confident_alert_blocks(tmp_path):
    engine, test_os, old = make_engine(tmp_path)
    try:
        assert engine.handle(event(score=0.995, severity="HIGH")).action == "BLOCK"
        assert engine.enforcer.would_block == ["SIMULATED:198.51.100.10"]
    finally:
        test_os.chdir(old)


def test_degraded_flow_never_triggers_block(tmp_path):
    engine, test_os, old = make_engine(tmp_path)
    try:
        assert engine.handle(event(score=0.999, severity="HIGH", quality="degraded")).action == "SKIP_DEGRADED"
        assert engine.enforcer.would_block == []
    finally:
        test_os.chdir(old)


def test_allowlisted_source_is_never_blocked(tmp_path):
    config = make_config(allowlist={"ips": [], "cidrs": ["198.51.100.0/24"]})
    engine, test_os, old = make_engine(tmp_path, config)
    try:
        for i in range(5):
            assert engine.handle(event(timestamp=i, row_id=i)).action == "SKIP_ALLOWLISTED"
        assert engine.enforcer.would_block == []
    finally:
        test_os.chdir(old)


def test_ttl_expiry_allows_new_alert_window(tmp_path):
    engine, test_os, old = make_engine(tmp_path)
    try:
        assert engine.handle(event(score=0.999, severity="HIGH", timestamp=0)).action == "BLOCK"
        assert engine.handle(event(score=0.5, severity="MEDIUM", timestamp=601, row_id=2)).action == "FLAG"
    finally:
        test_os.chdir(old)


def test_blocklist_cap(tmp_path):
    config = make_config(max_simultaneous_blocks=1)
    engine, test_os, old = make_engine(tmp_path, config)
    try:
        assert engine.handle(event(score=0.999, severity="HIGH", timestamp=0)).action == "BLOCK"
        second = event(src="SIMULATED:198.51.100.11", score=0.999, severity="HIGH", timestamp=1, row_id=2)
        assert engine.handle(second).action == "SKIP_CAP"
    finally:
        test_os.chdir(old)


def test_audit_is_valid_append_only_jsonl(tmp_path):
    engine, test_os, old = make_engine(tmp_path)
    try:
        engine.handle(event(row_id=1))
        engine.audit.append(event(row_id=2, timestamp=1), "LOG", "test decision", engine.policy.version)
        lines = (tmp_path / "logs" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        first, second = map(json.loads, lines)
        assert len(lines) == 2
        assert first["event_id"] == "e-1" and second["event_id"] == "e-2"
        required = {"timestamp", "event_id", "row_id", "src_ip", "simulated", "predicted_class", "score", "severity", "action", "reason", "mode", "policy_version"}
        assert required <= first.keys()
        assert first["mode"] == "dry-run" and first["simulated"] is True
        assert "features" not in first
    finally:
        test_os.chdir(old)


def test_same_seed_assigns_same_simulated_sources():
    labels = ["BENIGN", "DDoS", "BENIGN", "PortScan"] * 10
    config = load_config()
    assert source_assignments(labels, 42, config) == source_assignments(labels, 42, config)
    ips, _ = source_assignments(labels, 42, config)
    assert all(ip.startswith("SIMULATED:") for ip in ips)


def test_prevention_has_no_forbidden_imports_or_strings():
    root = Path("src/prevention")
    forbidden_imports = {"subprocess", "os", "socket", "ctypes", "shutil"}
    forbidden_text = ["net" + "sh", "ip" + "tables", "n" + "ft"]
    for path in root.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not forbidden_imports.intersection(alias.name.split(".")[0] for alias in node.names), path
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_imports, path
        lowered = source.casefold()
        assert all(item not in lowered for item in forbidden_text), path


def test_audit_path_is_restricted_to_logs():
    with pytest.raises(ValueError):
        AuditLog("reports/audit.jsonl")
