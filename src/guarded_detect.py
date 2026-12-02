"""Guarded prediction wrapper around the frozen v1 detect.predict interface.

Validates input structure, required features, numeric/finite values, unknown
extra features, and extreme out-of-distribution values (>50 training standard
deviations) before delegating prediction to src.detect.predict without
modifying the frozen v1 detector or the caller's input dictionary.
"""
import math
from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from src import detect

DEFAULT_MODEL_PATH = "models/cic_ids2017_best_model.joblib"
EXTREME_STD_THRESHOLD = 50.0
_DETECTOR_CACHE: Dict[str, detect.ThreatOpsDetector] = {}


def _get_detector(model_path: str) -> detect.ThreatOpsDetector:
    """Return a cached ThreatOpsDetector for reading feature_cols and scaler."""
    norm_path = str(Path(model_path))
    detector = _DETECTOR_CACHE.get(norm_path)
    if detector is None:
        detector = detect.ThreatOpsDetector(norm_path)
        if not detector.is_loaded:
            raise RuntimeError(f"Detector model is not loaded from {norm_path}")
        _DETECTOR_CACHE[norm_path] = detector
    return detector


def guarded_predict(
    record: Any,
    allow_missing: bool = False,
    model_path: str = DEFAULT_MODEL_PATH,
) -> Dict[str, Any]:
    """Validate a single flow feature dict and delegate to src.detect.predict.

    Args:
        record: Input dictionary mapping feature names to numeric values.
        allow_missing: If False, raise ValueError when any required feature is
            missing. If True, fill missing features with 0.0, record them in
            ``issues``, and set ``input_quality`` to ``"degraded"``.
        model_path: Path to the detector joblib bundle.

    Returns:
        Dictionary containing all keys returned by ``src.detect.predict`` plus:
        - ``input_quality``: ``"ok"`` or ``"degraded"``
        - ``issues``: list of human-readable validation issue strings
    """
    if not isinstance(record, dict):
        raise TypeError(
            f"Invalid input type: expected dict, got {type(record).__name__}"
        )

    if len(record) == 0:
        raise ValueError(
            "Input record is empty: expected flow feature dictionary"
        )

    norm_path = str(Path(model_path))
    detector = _get_detector(norm_path)
    feature_cols: List[str] = list(detector.feature_cols)
    feature_set = set(feature_cols)
    scaler = detector.scaler
    means = np.asarray(scaler.mean_, dtype=np.float64)
    scales = np.asarray(scaler.scale_, dtype=np.float64)

    issues: List[str] = []
    degraded = False
    clean_record: Dict[str, Any] = {}

    if "row_id" in record:
        clean_record["row_id"] = record["row_id"]

    # Identify extra unknown features without mutating caller's dict
    extra_cols = sorted(
        k for k in record.keys() if k not in feature_set and k != "row_id"
    )
    for col in extra_cols:
        issues.append(f"extra_unknown_feature: {col}")

    # Check missing required features
    missing_cols = [col for col in feature_cols if col not in record]
    if missing_cols:
        if not allow_missing:
            raise ValueError(
                f"Missing {len(missing_cols)} required feature(s): "
                + ", ".join(missing_cols)
            )
        degraded = True
        for col in missing_cols:
            clean_record[col] = 0.0
            issues.append(f"missing_feature_filled: {col}")

    # Validate provided required features (numeric, finite, extreme scale)
    for idx, col in enumerate(feature_cols):
        if col not in record:
            continue

        raw_val = record[col]
        if isinstance(raw_val, bool):
            raise ValueError(
                f"Non-numeric boolean value for feature '{col}': {raw_val!r}"
            )

        try:
            num_val = float(raw_val)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Non-numeric value for feature '{col}': {raw_val!r}"
            ) from exc

        if not math.isfinite(num_val):
            raise ValueError(
                f"Non-finite value ({raw_val!r}) for feature '{col}'"
            )

        scale_val = float(scales[idx])
        mean_val = float(means[idx])
        if scale_val > 0.0:
            z_score = abs(num_val - mean_val) / scale_val
            if z_score > EXTREME_STD_THRESHOLD:
                degraded = True
                issues.append(
                    f"extreme_value (>{EXTREME_STD_THRESHOLD:.0f} std): "
                    f"{col} (z={z_score:.2f})"
                )

        # Preserve original numeric objects when already numeric so clean records
        # pass identically to detect.predict; parse numeric strings cleanly.
        if isinstance(raw_val, (int, float, np.number)):
            clean_record[col] = raw_val
        else:
            clean_record[col] = num_val

    result = detect.predict(clean_record, model_path=norm_path)
    out = dict(result)
    out["input_quality"] = "degraded" if degraded else "ok"
    out["issues"] = issues
    return out
