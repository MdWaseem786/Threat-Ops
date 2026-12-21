"""T3b: Tests for src.guarded_detect.guarded_predict().

Covers:
  - All 12 edge cases from test_edge_cases.py against guarded_predict
  - allow_missing=True degraded-input path
  - Parity check on a clean real test record: predicted_class and confidence
    match src.detect.predict() exactly, with input_quality == "ok" and issues == []
  - Immutability check: caller's input dictionary is never mutated
"""
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src import detect
from src.guarded_detect import guarded_predict, guarded_predict_many

MULTI_MODEL = "models/cic_ids2017_best_model.joblib"
TEST_PARQUET = "data/processed/cic_test.parquet"


@pytest.fixture(scope="module")
def detector():
    p = Path(MULTI_MODEL)
    if not p.exists():
        pytest.skip(f"Model not found: {MULTI_MODEL}")
    return detect.ThreatOpsDetector(MULTI_MODEL)


@pytest.fixture(scope="module")
def valid_record(detector):
    return {col: 0.0 for col in detector.feature_cols}


# ---------------------------------------------------------------------------
# 12 edge cases
# ---------------------------------------------------------------------------

def test_missing_feature_raises(valid_record, detector):
    record = dict(valid_record)
    missing_col = detector.feature_cols[0]
    del record[missing_col]
    snapshot = dict(record)

    with pytest.raises(ValueError, match=missing_col):
        guarded_predict(record)
    assert record == snapshot


def test_extra_unknown_feature_ignored_and_listed(valid_record):
    record = dict(valid_record)
    record["UNKNOWN_EXTRA_FEATURE_XYZ"] = 999.0
    snapshot = dict(record)

    result = guarded_predict(record)
    assert record == snapshot
    assert result["input_quality"] == "ok"
    assert any("UNKNOWN_EXTRA_FEATURE_XYZ" in msg for msg in result["issues"])
    assert "predicted_class" in result
    assert "confidence" in result


def test_nan_value_raises(valid_record, detector):
    record = dict(valid_record)
    col = detector.feature_cols[0]
    record[col] = float("nan")

    with pytest.raises(ValueError, match=col):
        guarded_predict(record)


def test_positive_inf_raises(valid_record, detector):
    record = dict(valid_record)
    col = detector.feature_cols[0]
    record[col] = float("inf")

    with pytest.raises(ValueError, match=col):
        guarded_predict(record)


def test_negative_inf_raises(valid_record, detector):
    record = dict(valid_record)
    col = detector.feature_cols[0]
    record[col] = float("-inf")

    with pytest.raises(ValueError, match=col):
        guarded_predict(record)


def test_number_as_string_accepted(valid_record, detector):
    record = dict(valid_record)
    col = "Flow Duration" if "Flow Duration" in detector.feature_cols else detector.feature_cols[0]
    record[col] = "42.5"
    snapshot = dict(record)

    result = guarded_predict(record)
    assert record == snapshot
    assert result["input_quality"] == "ok"
    assert result["issues"] == []
    assert "predicted_class" in result


def test_negative_value_where_none_in_training(valid_record, detector):
    # Max Packet Length is strictly >= 0 in training (min=0, scale=2127.72)
    col = "Max Packet Length" if "Max Packet Length" in detector.feature_cols else detector.feature_cols[0]
    record = dict(valid_record)
    record[col] = -100.0

    result = guarded_predict(record)
    assert result["input_quality"] == "ok"
    assert result["issues"] == []
    assert "predicted_class" in result


def test_non_numeric_string_raises(valid_record, detector):
    record = dict(valid_record)
    col = detector.feature_cols[0]
    record[col] = "not_a_number"

    with pytest.raises(ValueError, match=col):
        guarded_predict(record)


def test_boolean_value_raises(valid_record, detector):
    record = dict(valid_record)
    col = detector.feature_cols[0]
    record[col] = True

    with pytest.raises(ValueError, match=col):
        guarded_predict(record)


def test_extreme_value_1e12_marks_degraded(valid_record, detector):
    record = dict(valid_record)
    col = detector.feature_cols[0]
    record[col] = 1e12
    snapshot = dict(record)

    result = guarded_predict(record)
    assert record == snapshot
    assert result["input_quality"] == "degraded"
    assert any(col in msg for msg in result["issues"])
    assert "predicted_class" in result
    assert "confidence" in result


def test_empty_dict_raises():
    with pytest.raises(ValueError, match="empty"):
        guarded_predict({})
    with pytest.raises(ValueError, match="empty"):
        guarded_predict({}, allow_missing=True)


def test_none_raises_type_error():
    with pytest.raises(TypeError, match="dict"):
        guarded_predict(None)


def test_list_raises_type_error():
    with pytest.raises(TypeError, match="dict"):
        guarded_predict([1, 2, 3])


def test_all_zeros_ok(valid_record):
    snapshot = dict(valid_record)
    result = guarded_predict(valid_record)
    assert valid_record == snapshot
    assert result["input_quality"] == "ok"
    assert result["issues"] == []
    assert result["confidence"] >= 0.0


# ---------------------------------------------------------------------------
# allow_missing=True and clean real-record parity
# ---------------------------------------------------------------------------

def test_allow_missing_true_marks_degraded_and_lists_feature(valid_record, detector):
    record = dict(valid_record)
    missing_col = detector.feature_cols[0]
    del record[missing_col]
    snapshot = dict(record)

    result = guarded_predict(record, allow_missing=True)
    assert record == snapshot
    assert result["input_quality"] == "degraded"
    assert any(missing_col in msg for msg in result["issues"])
    assert "predicted_class" in result
    assert "is_attack" in result
    assert "confidence" in result
    assert "severity" in result


def test_clean_real_record_matches_v1_detect_predict(detector):
    if not Path(TEST_PARQUET).exists():
        pytest.skip(f"Test dataset not found: {TEST_PARQUET}")

    df = pd.read_parquet(TEST_PARQUET, columns=detector.feature_cols + ["row_id"])
    row = df.iloc[0]
    record = {col: row[col] for col in detector.feature_cols}
    record["row_id"] = int(row["row_id"])
    snapshot = dict(record)

    v1_res = detect.predict(record, model_path=MULTI_MODEL)
    guarded_res = guarded_predict(record, model_path=MULTI_MODEL)

    assert record == snapshot
    for key, val in v1_res.items():
        assert guarded_res[key] == val
    assert guarded_res["input_quality"] == "ok"
    assert guarded_res["issues"] == []


def test_guarded_predict_many_handles_mixed_valid_and_invalid(valid_record, detector):
    missing = dict(valid_record)
    del missing[detector.feature_cols[0]]
    nan_rec = dict(valid_record)
    nan_rec[detector.feature_cols[0]] = float("nan")

    batch = [valid_record, missing, nan_rec, None, {}]
    results = guarded_predict_many(batch, model_path=MULTI_MODEL)
    assert len(results) == 5

    single = guarded_predict(valid_record, model_path=MULTI_MODEL)
    assert results[0]["ok"] is True
    assert results[0]["predicted_class"] == single["predicted_class"]
    assert abs(results[0]["confidence"] - single["confidence"]) < 1e-9

    for bad in results[1:]:
        assert bad["ok"] is False
        assert bad["input_quality"] == "invalid"
        assert isinstance(bad["error"], str) and len(bad["error"]) > 0
