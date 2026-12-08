"""Unit tests for src/app_helpers.py (no Streamlit dependency, small fixtures)."""
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.app_helpers import (
    build_replay_scenario,
    compute_running_metrics,
    evaluate_csv_flows,
    evaluate_single_flow,
    read_b3_summary,
    read_b5_summary,
    read_b6_operating_point,
    read_b10_comparison,
    read_prototype_report_section,
    read_t1_results,
    read_v1_results,
)
from src.detect import ThreatOpsDetector


def test_app_helpers_does_not_import_streamlit():
    src_text = Path("src/app_helpers.py").read_text(encoding="utf-8")
    assert "import streamlit" not in src_text


def test_build_replay_scenario_burst_position_and_counts():
    rows = []
    for i in range(60):
        rows.append({"f1": float(i), "f2": 1.0, "Label": "BENIGN"})
    for i in range(15):
        rows.append({"f1": 100.0 + i, "f2": 2.0, "Label": "DDoS"})
    df = pd.DataFrame(rows)

    # Benign only
    b_only = build_replay_scenario(df, "benign_only", stream_size=25, seed=42)
    assert len(b_only) == 25
    assert set(b_only["Label"]) == {"BENIGN"}

    # Burst at position 10 with burst_size=5 on 20 benign flows
    burst_df = build_replay_scenario(
        df,
        "burst",
        attack_class="DDoS",
        stream_size=20,
        burst_position=10,
        burst_size=5,
        seed=42,
    )
    assert len(burst_df) == 25
    assert list(burst_df["Label"].iloc[:10]) == ["BENIGN"] * 10
    assert list(burst_df["Label"].iloc[10:15]) == ["DDoS"] * 5
    assert list(burst_df["Label"].iloc[15:]) == ["BENIGN"] * 10

    # Mixed 99/1
    mixed = build_replay_scenario(df, "mixed_99_1", stream_size=50, mixed_attack_frac=0.10, seed=42)
    assert len(mixed) == 50
    assert (mixed["Label"] != "BENIGN").sum() == 5
    assert (mixed["Label"] == "BENIGN").sum() == 45


def test_compute_running_metrics():
    empty = compute_running_metrics(pd.DataFrame())
    assert empty["processed"] == 0
    assert empty["fa_per_10k_benign"] == 0.0

    scored = pd.DataFrame({
        "_is_alert": [False, True, True, False, False],
        "_is_true_attack": [False, False, True, True, False],
    })
    m = compute_running_metrics(scored)
    assert m["processed"] == 5
    assert m["alerts"] == 2
    assert m["false_alerts"] == 1
    assert m["missed_attacks"] == 1
    assert m["benign_seen"] == 3
    assert np.isclose(m["fa_per_10k_benign"], 1.0 / 3.0 * 10_000.0)


def test_result_readers_with_temp_fixtures(tmp_path):
    # v1 results
    res_md = tmp_path / "results.md"
    res_md.write_text(
        "| Binary Accuracy | >= 99.0% | **99.873%** | PASS |\n"
        "| Attack Recall | >= 98.0% | **99.944%** | PASS |\n"
        "| Benign False Positive Rate | <= 1.0% | **0.142%** | PASS |\n"
        "| Macro-F1 | >= 0.900 | **0.9122** | PASS |\n",
        encoding="utf-8",
    )
    v1 = read_v1_results(str(res_md))
    assert v1["ok"] is True
    assert v1["metrics"]["Binary Accuracy"] == "99.873%"
    assert v1["metrics"]["Multiclass Macro-F1"] == "0.9122"

    # B6 operating point + config
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("seed: 42\nprototype:\n  operating_threshold: 0.7623\n", encoding="utf-8")
    hard_md = tmp_path / "hardening.md"
    hard_md.write_text(
        "## Stage B6: Calibration\n"
        "| Operating Point | Threshold ($\\tau$) | Val Benign FPR | Test Benign FPR | Test Attack Recall | Test Precision | False Alerts / Million Benign Flows |\n"
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n"
        "| FPR <= 0.1% | **0.76230** | 0.095% | **0.097%** | **99.843%** | 99.53% | **965.0** |\n\n"
        "- **LOW Severity:** Score in [0.0098, 0.0315)\n"
        "- **MEDIUM Severity:** Score in [0.0315, 0.7623)\n"
        "- **HIGH Severity:** Score >= 0.7623\n",
        encoding="utf-8",
    )
    b6 = read_b6_operating_point(str(hard_md), str(cfg_file))
    assert b6["ok"] is True
    assert b6["row"]["Test Benign FPR"] == "0.097%"
    assert len(b6["severity_bands"]) == 3

    # B3 summary from temp CSV
    exp_csv = tmp_path / "experiments_v2.csv"
    pd.DataFrame([
        {"stage": "B3", "split": "time_block", "attack_recall": 0.9238, "benign_fpr": 0.0011, "attack_f1": 0.9520},
        {"stage": "B3", "split": "random_control", "attack_recall": 0.9995, "benign_fpr": 0.0014, "attack_f1": 0.9963},
    ]).to_csv(exp_csv, index=False)
    b3 = read_b3_summary(str(exp_csv), str(hard_md))
    assert b3["ok"] is True
    assert len(b3["table"]) == 2

    # B5 summary
    b05_csv = tmp_path / "b05.csv"
    pd.DataFrame([
        {"holdout": "Bot", "det@FPR<=0.1%": 0.0},
        {"holdout": "Web Attack", "det@FPR<=0.1%": 0.8},
        {"holdout": "FAMILY: DoS", "det@FPR<=0.1%": 0.129},
    ]).to_csv(b05_csv, index=False)
    b5 = read_b5_summary(str(b05_csv))
    assert b5["ok"] is True
    assert np.isclose(b5["single_mean_det"], 0.4)
    assert np.isclose(b5["family_det"], 0.129)

    # B10 comparison
    comp_md = tmp_path / "model_comparison.md"
    comp_md.write_text(
        "| Model | Multi Macro-F1 |\n| :--- | ---: |\n| `lightgbm` | **0.9529** |\n\n"
        "- **Selected Winner (by pre-specified rule):** **`lightgbm`**\n",
        encoding="utf-8",
    )
    b10 = read_b10_comparison(str(comp_md))
    assert b10["ok"] is True
    assert len(b10["table"]) == 1
    assert len(b10["winner_notes"]) == 1

    # T1 & prototype report section
    t1_csv = tmp_path / "t01.csv"
    pd.DataFrame([{"class": "Bot", "n_flows": 292, "verdict": "FAIL"}]).to_csv(t1_csv, index=False)
    t1 = read_t1_results(str(t1_csv))
    assert t1["ok"] is True
    assert t1["table"].iloc[0]["verdict"] == "FAIL"

    proto_md = tmp_path / "proto.md"
    proto_md.write_text("## Guard false-degraded rate (T6)\nRate: 0.10%\n", encoding="utf-8")
    sec = read_prototype_report_section("## Guard false-degraded rate (T6)", str(proto_md))
    assert sec["ok"] is True
    assert "0.10%" in sec["markdown"]

    # Missing file reports the script hint clearly
    missing = read_prototype_report_section("## Missing", str(tmp_path / "nope.md"), script_hint="scripts/t06_guard_false_degraded.py")
    assert missing["ok"] is False
    assert "t06_guard_false_degraded.py" in missing["error"]


def test_invalid_record_and_csv_handling(tmp_path):
    # Tiny synthetic bundle compatible with guarded_predict
    X = np.array([[1.0, 10.0, 5.0], [2.0, 20.0, 6.0], [100.0, 500.0, 50.0], [200.0, 800.0, 60.0]])
    y = np.array([0, 0, 1, 1])
    feature_cols = ["f1", "f2", "f3"]
    scaler = StandardScaler().fit(X)
    clf = DecisionTreeClassifier(random_state=42).fit(scaler.transform(X), y)

    bundle_path = tmp_path / "dummy_multi.joblib"
    joblib.dump({
        "model": clf,
        "scaler": scaler,
        "feature_cols": feature_cols,
        "class_names": ["BENIGN", "DDoS"],
        "metadata": {},
    }, bundle_path)
    det = ThreatOpsDetector(str(bundle_path))

    # Invalid inputs must return ok=False with readable error, never crash
    for bad in [
        {},
        {"f1": 1.0},  # missing f2, f3
        {"f1": float("nan"), "f2": 1.0, "f3": 2.0},
        None,
    ]:
        res = evaluate_single_flow(bad, detector=det, model_path=str(bundle_path))
        assert res["ok"] is False
        assert isinstance(res["error"], str) and len(res["error"]) > 0

    # Valid input returns ok=True and top scaled features
    good = evaluate_single_flow({"f1": 1.5, "f2": 15.0, "f3": 5.5}, detector=det, model_path=str(bundle_path))
    assert good["ok"] is True
    assert good["result"]["input_quality"] == "ok"
    assert len(good["top_scaled_features"]) == 3

    # CSV evaluation handles mixed valid/invalid rows & max_rows truncation
    csv_df = pd.DataFrame([
        {"f1": 1.5, "f2": 15.0, "f3": 5.5},
        {"f1": np.nan, "f2": 15.0, "f3": 5.5},
        {"f1": 150.0, "f2": 600.0, "f3": 55.0},
    ])
    out_df, truncated = evaluate_csv_flows(csv_df, detector=det, model_path=str(bundle_path), max_rows=2)
    assert truncated is True
    assert len(out_df) == 2
    assert list(out_df["status"]) == ["ok", "error"]
