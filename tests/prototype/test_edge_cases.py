"""
T3: Edge-case tests for src.detect.predict().

Expected behaviour WRITTEN BEFORE RUNNING:
  - Missing feature:    predict() fills the missing column with 0.0 (documented behaviour
                        in detect.py:  "fill missing with 0.0, ignore extra").  The result
                        must be marked as degraded: is_attack is 0 or 1 (we cannot know),
                        but no silent crash.  We assert the call does NOT raise.
  - Extra unknown feature: silently ignored; must not raise.
  - NaN value:          detect.py coerces to 0.0 via pd.to_numeric(..., errors='coerce').fillna(0.0).
                        The result must not raise.
  - +inf / -inf:        coerced to 0.0 by the same path.  Must not raise.
  - Number as string:   pd.to_numeric coerces correctly.  Must not raise.
  - Negative where none in training: valid numeric; predict() must not raise.
  - Extreme value 1e12: valid numeric; predict() must not raise.
  - Empty dict:         all features filled with 0.0; must not raise.
  - None:               predict() raises TypeError (unsupported type), not a silent crash.
  - List instead of dict: predict() raises TypeError.
  - All zeros:          valid input; must not raise.

If predict() does NOT meet these expectations, the case is recorded as FAIL with
pytest.mark.xfail(strict=False, reason=...) so the suite stays runnable.
"""
import sys
from pathlib import Path
import pytest
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.detect import ThreatOpsDetector

MULTI_MODEL = "models/cic_ids2017_best_model.joblib"


@pytest.fixture(scope="module")
def detector():
    p = Path(MULTI_MODEL)
    if not p.exists():
        pytest.skip(f"Model not found: {MULTI_MODEL}  (run scripts/04_train_model.py first)")
    return ThreatOpsDetector(MULTI_MODEL)


@pytest.fixture(scope="module")
def valid_record(detector):
    """A minimal valid record with all feature columns set to their mean (0 after scaling)."""
    return {col: 0.0 for col in detector.feature_cols}


# ---------------------------------------------------------------------------
# Cases that must NOT raise (degraded input, but no crash)
# ---------------------------------------------------------------------------

def test_missing_feature_does_not_crash(detector):
    """Missing feature is filled with 0.0; predict must return a result without raising."""
    record = {col: 0.0 for col in detector.feature_cols}
    first_col = detector.feature_cols[0]
    del record[first_col]
    result = detector.predict(record)
    assert isinstance(result, dict), "predict must return a dict for a single-dict input"
    assert "predicted_class" in result
    assert "is_attack" in result


def test_extra_unknown_feature_does_not_crash(detector, valid_record):
    """Extra/unknown features are silently ignored."""
    record = dict(valid_record)
    record["UNKNOWN_FEATURE_XYZ"] = 999.0
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result


def test_nan_value_does_not_crash(detector, valid_record):
    """NaN is coerced to 0.0; predict must not raise or return NaN confidence."""
    record = dict(valid_record)
    record[detector.feature_cols[0]] = float("nan")
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert not np.isnan(result["confidence"]), (
        "confidence must not be NaN when an input feature is NaN (should be coerced to 0.0)"
    )


def test_positive_inf_does_not_crash(detector, valid_record):
    """+inf is coerced to 0.0 via pd.to_numeric errors='coerce'."""
    record = dict(valid_record)
    record[detector.feature_cols[0]] = float("inf")
    result = detector.predict(record)
    assert isinstance(result, dict)


def test_negative_inf_does_not_crash(detector, valid_record):
    """-inf is coerced to 0.0."""
    record = dict(valid_record)
    record[detector.feature_cols[0]] = float("-inf")
    result = detector.predict(record)
    assert isinstance(result, dict)


def test_number_as_string(detector, valid_record):
    """A numeric value given as a string must be coerced correctly."""
    record = dict(valid_record)
    record[detector.feature_cols[0]] = "42.5"
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result


def test_negative_value_where_none_in_training(detector, valid_record):
    """Negative values are valid floats; predict must not raise."""
    record = dict(valid_record)
    record[detector.feature_cols[0]] = -1000.0
    result = detector.predict(record)
    assert isinstance(result, dict)


def test_extreme_value_1e12(detector, valid_record):
    """Extreme value 1e12 is a valid float; predict must not raise."""
    record = dict(valid_record)
    record[detector.feature_cols[0]] = 1e12
    result = detector.predict(record)
    assert isinstance(result, dict)


def test_empty_dict_does_not_crash(detector):
    """Empty dict: all features filled with 0.0; predict must return a result."""
    result = detector.predict({})
    assert isinstance(result, dict)
    assert "predicted_class" in result


def test_all_zeros(detector):
    """All-zeros is a valid input (all features at 0)."""
    record = {col: 0.0 for col in detector.feature_cols}
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert result["confidence"] >= 0.0


# ---------------------------------------------------------------------------
# Cases that must raise TypeError (not a silent wrong result)
# ---------------------------------------------------------------------------

def test_none_raises_type_error(detector):
    """None input must raise TypeError, not silently succeed."""
    with pytest.raises(TypeError):
        detector.predict(None)


def test_list_raises_type_error(detector):
    """A list input must raise TypeError."""
    with pytest.raises(TypeError):
        detector.predict([1, 2, 3])
