"""
T3: Edge-case tests for src.detect.predict().

Expected behaviour, decided BEFORE looking at results:
For each bad input, predict() must either:
  (a) raise a clear exception whose message a user can understand
      (names the problem: missing feature, non-finite value, wrong type, empty input), or
  (b) return a result explicitly marked as degraded input.

NOT acceptable: an unclear crash (a traceback that does not name the cause),
or a confident prediction built on a value that was silently replaced.

Therefore, a ValueError from the scaler about infinity or NaN is ACCEPTABLE behaviour
for inf, -inf, and NaN: assert that an exception is raised and that its message
mentions the non-finite/infinity/NaN problem; do not mark these as xfail and do not
expect coercion to 0.

Cases that violate expectation (silent replacement with a confident prediction)
are marked with @pytest.mark.xfail(strict=False, reason="observed: ...") so the suite
stays runnable and the finding is clearly visible.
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
        pytest.skip(f"Model not found: {MULTI_MODEL}")
    return ThreatOpsDetector(MULTI_MODEL)


@pytest.fixture(scope="module")
def valid_record(detector):
    """A minimal valid record with all feature columns set to 0.0."""
    return {col: 0.0 for col in detector.feature_cols}


# ---------------------------------------------------------------------------
# 1. Missing feature (violates expectation: silently filled with 0.0)
# ---------------------------------------------------------------------------
@pytest.mark.xfail(
    strict=False,
    reason="observed: missing feature is silently filled with 0.0 and returns confident prediction without degraded flag"
)
def test_missing_feature(detector):
    """Expected: raise clear exception or return degraded input.
    Observed: silently filled with 0.0, confident prediction returned.
    """
    record = {col: 0.0 for col in detector.feature_cols}
    del record[detector.feature_cols[0]]
    result = detector.predict(record)
    assert result.get("degraded", False) is True, "Expected degraded input flag for missing feature"


# ---------------------------------------------------------------------------
# 2. Extra unknown feature (meets expectation: ignored, predicts on full features)
# ---------------------------------------------------------------------------
def test_extra_unknown_feature(detector, valid_record):
    """Expected: extra unknown columns safely ignored when all required features present.
    Observed: returns valid prediction. Meets expectation.
    """
    record = dict(valid_record)
    record["UNKNOWN_EXTRA_FEATURE_XYZ"] = 999.0
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result
    assert "confidence" in result


# ---------------------------------------------------------------------------
# 3. NaN value (violates expectation: silently coerced to 0.0 by fillna)
# ---------------------------------------------------------------------------
@pytest.mark.xfail(
    strict=False,
    reason="observed: NaN is silently coerced to 0.0 by fillna(0.0) and returns confident prediction without error or degraded flag"
)
def test_nan_value(detector, valid_record):
    """Expected: raise clear exception naming NaN/non-finite or mark as degraded input.
    Observed: pd.to_numeric().fillna(0.0) silently replaces NaN with 0.0 and returns confident prediction.
    """
    record = dict(valid_record)
    record[detector.feature_cols[0]] = float("nan")
    result = detector.predict(record)
    assert result.get("degraded", False) is True, "Expected degraded input flag for NaN value"


# ---------------------------------------------------------------------------
# 4. Positive infinity (+inf) (meets expectation: ValueError raised)
# ---------------------------------------------------------------------------
def test_positive_inf_raises_value_error(detector, valid_record):
    """Expected: raise clear exception naming infinity/non-finite value.
    Observed: StandardScaler raises ValueError: Input X contains infinity or a value too large for dtype('float64').
    Meets expectation.
    """
    record = dict(valid_record)
    record[detector.feature_cols[0]] = float("inf")
    with pytest.raises(ValueError, match=r"infinity|too large"):
        detector.predict(record)


# ---------------------------------------------------------------------------
# 5. Negative infinity (-inf) (meets expectation: ValueError raised)
# ---------------------------------------------------------------------------
def test_negative_inf_raises_value_error(detector, valid_record):
    """Expected: raise clear exception naming infinity/non-finite value.
    Observed: StandardScaler raises ValueError: Input X contains infinity or a value too large for dtype('float64').
    Meets expectation.
    """
    record = dict(valid_record)
    record[detector.feature_cols[0]] = float("-inf")
    with pytest.raises(ValueError, match=r"infinity|too large"):
        detector.predict(record)


# ---------------------------------------------------------------------------
# 6. Number given as string (meets expectation: parsed to numeric correctly)
# ---------------------------------------------------------------------------
def test_number_as_string(detector, valid_record):
    """Expected: valid numerical string correctly parsed without silent corruption.
    Observed: coerced to float and predicted normally. Meets expectation.
    """
    record = dict(valid_record)
    record[detector.feature_cols[0]] = "42.5"
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result


# ---------------------------------------------------------------------------
# 7. Negative value where none in training (meets expectation: valid numeric)
# ---------------------------------------------------------------------------
def test_negative_value_where_none_in_training(detector, valid_record):
    """Expected: valid numeric float processed without crash.
    Observed: scaled and predicted normally. Meets expectation.
    """
    record = dict(valid_record)
    record[detector.feature_cols[0]] = -100.0
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result


# ---------------------------------------------------------------------------
# 8. Extreme value 1e12 (meets expectation: valid extreme numeric)
# ---------------------------------------------------------------------------
def test_extreme_value_1e12(detector, valid_record):
    """Expected: valid extreme float processed without crash.
    Observed: scaled and predicted normally. Meets expectation.
    """
    record = dict(valid_record)
    record[detector.feature_cols[0]] = 1e12
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result


# ---------------------------------------------------------------------------
# 9. Empty dict (violates expectation: silently filled with 0.0)
# ---------------------------------------------------------------------------
@pytest.mark.xfail(
    strict=False,
    reason="observed: empty dict silently filled with 0.0 for all features and returns confident prediction"
)
def test_empty_dict(detector):
    """Expected: raise clear exception (empty input) or mark as degraded input.
    Observed: all features silently filled with 0.0, confident prediction returned.
    """
    result = detector.predict({})
    assert result.get("degraded", False) is True, "Expected degraded input flag for empty dict"


# ---------------------------------------------------------------------------
# 10. None input (meets expectation: TypeError raised)
# ---------------------------------------------------------------------------
def test_none_raises_type_error(detector):
    """Expected: raise clear TypeError for unsupported type.
    Observed: raises TypeError: Unsupported record type: <class 'NoneType'>. Meets expectation.
    """
    with pytest.raises(TypeError, match=r"Unsupported record type"):
        detector.predict(None)


# ---------------------------------------------------------------------------
# 11. List instead of dict (meets expectation: TypeError raised)
# ---------------------------------------------------------------------------
def test_list_raises_type_error(detector):
    """Expected: raise clear TypeError for unsupported type.
    Observed: raises TypeError: Unsupported record type: <class 'list'>. Meets expectation.
    """
    with pytest.raises(TypeError, match=r"Unsupported record type"):
        detector.predict([1, 2, 3])


# ---------------------------------------------------------------------------
# 12. All zeros (meets expectation: valid input vector)
# ---------------------------------------------------------------------------
def test_all_zeros(detector):
    """Expected: valid feature vector with all zeros processed normally.
    Observed: scaled and predicted normally. Meets expectation.
    """
    record = {col: 0.0 for col in detector.feature_cols}
    result = detector.predict(record)
    assert isinstance(result, dict)
    assert "predicted_class" in result
    assert result["confidence"] >= 0.0
