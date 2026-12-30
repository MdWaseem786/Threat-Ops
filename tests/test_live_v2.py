"""Tests for ThreatOps live_v2 features, IsoForest fallback, validation, and guardrails."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.app_helpers import read_b6_operating_point
from src.config import load_config
from src.guarded_detect import _get_detector, guarded_predict_many
from src.live_demo.controller import ContainmentController
from src.live_demo.scorer import LiveScorer
from src.live_v2.isoforest_stage import DEFAULT_ISO_MODEL_PATH, IsoForestFallback
from src.live_v2.log_formatter import extract_flow_meta, format_flow_line
from src.live_v2.pcap_flow_extractor import FlowAccumulator, PacketEvent
from src.live_v2.portscan_detector import PortScanSlidingWindow
from src.prevention.allowlist import Allowlist
from src.prevention.enforcer import DryRunEnforcer

BIN_MODEL = "models/cic_ids2017_binary_model.joblib"


class _FakeClock:
    def __init__(self, t: float = 100.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> float:
        self.t += dt
        return self.t


@pytest.fixture(scope="module")
def feature_cols():
    if not Path(BIN_MODEL).is_file():
        pytest.skip("Binary model missing")
    return list(_get_detector(BIN_MODEL).feature_cols)


def test_log_formatter_wireshark_style():
    ev = {
        "ts": "2026-12-30T11:20:05.123456+00:00",
        "proto": "TCP",
        "src": "203.0.113.10",
        "src_port": 54321,
        "dst_ip": "10.10.10.1",
        "dst_port": 80,
        "pkts": 12,
        "bytes": 1440,
        "dur_ms": 25.4,
        "flags": "SYN/ACK",
        "score": 0.9999,
        "label": "DDoS",
        "action": "ALERT",
    }
    line = format_flow_line(ev)
    assert "[2026-12-30 11:20:05.123] | TCP | 203.0.113.10:54321 -> 10.10.10.1:80" in line
    assert "12pkts | 1440B | 25.4ms | SYN/ACK | 0.9999 | DDoS | ALERT" in line


def test_extract_flow_meta_defaults():
    meta = extract_flow_meta(
        {"Destination Port": 53, "Flow Duration": 50000.0, "Flow Packets/s": 40.0, "Flow Bytes/s": 4000.0, "ACK Flag Count": 1},
        src_ip="198.51.100.20",
    )
    assert meta["proto"] == "UDP"
    assert meta["dur_ms"] == 50.0
    assert meta["pkts"] == 2
    assert meta["bytes"] == 200
    assert "ACK" in meta["flags"]


def test_portscan_sliding_window():
    clock = _FakeClock(10.0)
    ps = PortScanSlidingWindow(min_distinct_ports=5, window_seconds=10.0, cooldown_seconds=10.0, clock=clock)
    for port in (21, 22, 23, 80):
        assert ps.observe("10.10.10.2", port) is None
        clock.advance(1.0)
    alert = ps.observe("10.10.10.2", 443)
    assert alert is not None
    assert alert["type"] == "PORTSCAN ALERT"
    assert alert["distinct_ports"] == 5
    # Cooldown suppresses immediate duplicate
    assert ps.observe("10.10.10.2", 8080) is None
    # After window slides past, reset count works
    clock.advance(11.0)
    assert ps.observe("10.10.10.2", 25) is None
    ps.reset()


def test_pcap_flow_accumulator_produces_43_features(feature_cols):
    acc = FlowAccumulator(feature_cols=feature_cols)
    p1 = PacketEvent(ts=1.0, src_ip="10.10.10.2", dst_ip="10.10.10.1", src_port=45000, dst_port=80, proto="TCP", length=60, header_len=20, tcp_flags="S", tcp_window=8192)
    p2 = PacketEvent(ts=1.01, src_ip="10.10.10.1", dst_ip="10.10.10.2", src_port=80, dst_port=45000, proto="TCP", length=54, header_len=20, tcp_flags="RA", tcp_window=0)
    assert acc.add_packet(p1) == []
    flushed = acc.add_packet(p2)
    assert len(flushed) == 1
    rec = flushed[0]["record"]
    for col in feature_cols:
        assert col in rec
        assert np.isfinite(rec[col])
    assert flushed[0]["src_ip"] == "10.10.10.2"
    assert flushed[0]["dst_port"] == 80


def test_isoforest_stage_artifact_and_scorer_fallback(feature_cols):
    if not Path(DEFAULT_ISO_MODEL_PATH).is_file():
        pytest.skip("IsolationForest artifact not found")
    iso = IsoForestFallback(DEFAULT_ISO_MODEL_PATH)
    assert iso.is_loaded is True
    assert iso.feature_cols == feature_cols

    # Extreme outlier row triggers IsoForest directly
    outlier = {c: 0.0 for c in feature_cols}
    outlier["Flow Bytes/s"] = 1e9
    outlier["Packet Length Variance"] = 1e8
    flagged, scores = iso.score_records([outlier])
    assert len(flagged) == 1
    assert 0.0 <= float(scores[0]) <= 1.0


def test_guarded_predict_many_all_invalid_and_degraded(feature_cols):
    valid = {c: 0.0 for c in feature_cols}
    missing = dict(valid)
    del missing[feature_cols[0]]
    bool_rec = dict(valid)
    bool_rec[feature_cols[0]] = True
    str_rec = dict(valid)
    str_rec[feature_cols[0]] = "bad_value"
    nan_rec = dict(valid)
    nan_rec[feature_cols[0]] = float("nan")
    pinf_rec = dict(valid)
    pinf_rec[feature_cols[0]] = float("inf")
    ninf_rec = dict(valid)
    ninf_rec[feature_cols[0]] = float("-inf")
    degraded = dict(valid)
    degraded[feature_cols[0]] = 1e12

    batch = [{}, "not-a-dict", None, missing, bool_rec, str_rec, nan_rec, pinf_rec, ninf_rec, degraded]
    results = guarded_predict_many(batch, allow_missing=False, model_path=BIN_MODEL)
    assert len(results) == len(batch)

    for bad in results[:9]:
        assert bad["ok"] is False
        assert bad["input_quality"] == "invalid"

    assert results[9]["ok"] is True
    assert results[9]["input_quality"] == "degraded"
    assert any("extreme_value" in s for s in results[9]["issues"])


def test_controller_escalation_allowlist_cap_expiry_and_guards(tmp_path):
    cfg = load_config()
    cfg["live_demo"]["max_simultaneous_blocks"] = 2
    cfg["live_demo"]["block_ttl_seconds"] = 60.0
    allow = Allowlist({"prevention": {"allowlist": {"ips": ["10.10.10.99"], "cidrs": ["192.168.56.0/24"]}}})
    clock = _FakeClock(0.0)
    log_path = tmp_path / "live_actions.jsonl"
    ctrl = ContainmentController(cfg, enforcer=DryRunEnforcer(), allowlist=allow, live_actions_path=str(log_path), audit_log=None, clock=clock)

    # 1. Invalid & degraded payloads log SKIP_INVALID / SKIP_DEGRADED and do NOT block
    assert [a["action"] for a in ctrl.handle_detection({"ok": False, "src_ip": "10.10.10.5", "error": "nan"})["action"]] == ["SKIP_INVALID"]
    assert [a["action"] for a in ctrl.handle_detection({"ok": True, "input_quality": "degraded", "is_attack": True, "src_ip": "10.10.10.5", "label": "DDoS", "score": 0.99, "issues": ["extreme"]})["action"]] == ["SKIP_DEGRADED"]
    assert ctrl.blocklist_entries() == []

    # 2. Allowlist protection
    assert [a["action"] for a in ctrl.handle_detection({"ok": True, "input_quality": "ok", "is_attack": True, "src_ip": "10.10.10.99", "label": "Bot", "score": 0.99})["action"]] == ["SKIP_ALLOWLISTED"]

    # 3. Escalation: MEDIUM (8s/3 alerts) escalates immediately to CRITICAL (3s/1 alert)
    ctrl.handle_detection({"ok": True, "input_quality": "ok", "is_attack": True, "src_ip": "10.10.10.2", "label": "PortScan", "score": 0.95})
    ctrl.handle_detection({"ok": True, "input_quality": "ok", "is_attack": True, "src_ip": "10.10.10.2", "label": "Bot", "score": 0.99})
    clock.advance(3.1)
    assert [a["action"] for a in ctrl.tick()["action"]] == ["BLOCK"]

    # 4. Block cap (2 max): 2nd blocks, 3rd gets SKIP_CAP
    ctrl.handle_detection({"ok": True, "input_quality": "ok", "is_attack": True, "src_ip": "10.10.10.3", "label": "Bot", "score": 0.99})
    clock.advance(3.1)
    assert [a["action"] for a in ctrl.tick()["action"]] == ["BLOCK"]
    ctrl.handle_detection({"ok": True, "input_quality": "ok", "is_attack": True, "src_ip": "10.10.10.4", "label": "Bot", "score": 0.99})
    clock.advance(3.1)
    assert [a["action"] for a in ctrl.tick()["action"]] == ["SKIP_CAP"]

    # 5. Manual unblock
    assert ctrl.unblock("10.10.10.2") is True
    assert len(ctrl.blocklist_entries()) == 1

    # 6. TTL expiry (60s)
    clock.advance(60.1)
    exp = ctrl.tick()
    assert [a["action"] for a in exp["action"]] == ["EXPIRE"]
    assert ctrl.blocklist_entries() == []

    # 7. PortScan alert helper routes to MEDIUM (8s / 3 alerts)
    em_ps = ctrl.handle_portscan_alert({"src_ip": "10.10.10.8", "distinct_ports": 5})
    assert em_ps["alert"][0]["risk"] == "MEDIUM"

    # Confirm JSONL contains all action types
    logged_actions = {json.loads(line)["action"] for line in log_path.read_text(encoding="utf-8").splitlines()}
    assert {"SKIP_INVALID", "SKIP_DEGRADED", "SKIP_ALLOWLISTED", "ALERT", "BLOCK", "SKIP_CAP", "UNBLOCK", "EXPIRE"}.issubset(logged_actions)


def test_b6_severity_bands_no_raw_latex():
    b6 = read_b6_operating_point()
    assert b6["ok"] is True
    for band in b6["severity_bands"]:
        assert "$" not in band["rule"]
        assert "\\ge" not in band["rule"]
