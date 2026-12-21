"""Guarded prediction wrapper around the frozen v1 detect.predict interface.

Validates input structure, required features, numeric/finite values, unknown
extra features, and extreme out-of-distribution values (>50 training standard
deviations) before delegating prediction to src.detect.predict without
modifying the frozen v1 detector or the caller's input dictionary.
"""
import math
import threading
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd

from src import detect

warnings.filterwarnings(
    "ignore",
    message=".*delayed.*should be used with Parallel.*",
    category=UserWarning,
)

DEFAULT_MODEL_PATH = "models/cic_ids2017_best_model.joblib"
EXTREME_STD_THRESHOLD = 50.0
_DETECTOR_CACHE: Dict[str, detect.ThreatOpsDetector] = {}
_CACHE_LOCK = threading.Lock()


def _get_detector(model_path: str) -> detect.ThreatOpsDetector:
    """Return a cached ThreatOpsDetector with in-memory n_jobs=1."""
    norm_path = str(Path(model_path))
    with _CACHE_LOCK:
        detector = _DETECTOR_CACHE.get(norm_path)
        if detector is None:
            detector = detect.ThreatOpsDetector(norm_path)
            if not detector.is_loaded:
                raise RuntimeError(f"Detector model is not loaded from {norm_path}")
            if hasattr(detector.model, "n_jobs"):
                try:
                    detector.model.set_params(n_jobs=1)
                except Exception:
                    detector.model.n_jobs = 1
            _DETECTOR_CACHE[norm_path] = detector
        return detector


def _validate_record(
    record: Any,
    feature_cols: List[str],
    feature_set: set,
    means: np.ndarray,
    scales: np.ndarray,
    allow_missing: bool,
) -> Tuple[Dict[str, Any], bool, List[str]]:
    """Validate one input dict without mutating it. Raises TypeError/ValueError on invalid input."""
    if not isinstance(record, dict):
        raise TypeError(
            f"Invalid input type: expected dict, got {type(record).__name__}"
        )

    if len(record) == 0:
        raise ValueError(
            "Input record is empty: expected flow feature dictionary"
        )

    issues: List[str] = []
    degraded = False
    clean_record: Dict[str, Any] = {}

    if "row_id" in record:
        clean_record["row_id"] = record["row_id"]

    extra_cols = sorted(
        k for k in record.keys() if k not in feature_set and k != "row_id"
    )
    for col in extra_cols:
        issues.append(f"extra_unknown_feature: {col}")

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

        if isinstance(raw_val, (int, float, np.number)):
            clean_record[col] = raw_val
        else:
            clean_record[col] = num_val

    return clean_record, degraded, issues


def guarded_predict(
    record: Any,
    allow_missing: bool = False,
    model_path: str = DEFAULT_MODEL_PATH,
) -> Dict[str, Any]:
    """Validate a single flow feature dict and delegate to src.detect.predict."""
    norm_path = str(Path(model_path))
    detector = _get_detector(norm_path)
    feature_cols: List[str] = list(detector.feature_cols)
    feature_set = set(feature_cols)
    scaler = detector.scaler
    means = np.asarray(scaler.mean_, dtype=np.float64)
    scales = np.asarray(scaler.scale_, dtype=np.float64)

    clean_record, degraded, issues = _validate_record(
        record, feature_cols, feature_set, means, scales, allow_missing
    )

    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=".*delayed.*should be used with Parallel.*",
            category=UserWarning,
        )
        result = detector.predict(clean_record)
    out = dict(result)
    out["input_quality"] = "degraded" if degraded else "ok"
    out["issues"] = issues
    return out


def guarded_predict_many(
    records: Sequence[Any],
    allow_missing: bool = False,
    model_path: str = DEFAULT_MODEL_PATH,
) -> List[Dict[str, Any]]:
    """Validate each record and score all valid records in one batch call.

    Invalid records return per-record error metadata (``ok=False``, ``error``)
    instead of raising. Valid records return ``ok=True`` plus all keys from
    ``guarded_predict``.
    """
    norm_path = str(Path(model_path))
    detector = _get_detector(norm_path)
    feature_cols: List[str] = list(detector.feature_cols)
    feature_set = set(feature_cols)
    scaler = detector.scaler
    means = np.asarray(scaler.mean_, dtype=np.float64)
    scales = np.asarray(scaler.scale_, dtype=np.float64)

    records_list = list(records)
    if not records_list:
        return []

    outputs: List[Optional[Dict[str, Any]]] = [None] * len(records_list)
    valid_indices: List[int] = []
    valid_rows: List[Dict[str, Any]] = []
    valid_meta: List[Tuple[bool, List[str]]] = []

    for i, rec in enumerate(records_list):
        try:
            clean_record, degraded, issues = _validate_record(
                rec, feature_cols, feature_set, means, scales, allow_missing
            )
            valid_indices.append(i)
            valid_rows.append(clean_record)
            valid_meta.append((degraded, issues))
        except (TypeError, ValueError) as exc:
            row_id = rec.get("row_id", i) if isinstance(rec, dict) else i
            outputs[i] = {
                "ok": False,
                "row_id": row_id,
                "predicted_class": None,
                "is_attack": 0,
                "confidence": 0.0,
                "severity": "NONE",
                "input_quality": "invalid",
                "issues": [f"{type(exc).__name__}: {exc}"],
                "error": f"{type(exc).__name__}: {exc}",
            }

    if valid_rows:
        df_batch = pd.DataFrame(valid_rows)
        with warnings.catch_warnings():
            warnings.filterwarnings(
                "ignore",
                message=".*delayed.*should be used with Parallel.*",
                category=UserWarning,
            )
            batch_results = detector.predict(df_batch)
        for pos, res in enumerate(batch_results):
            orig_idx = valid_indices[pos]
            degraded, issues = valid_meta[pos]
            out = dict(res)
            out["ok"] = True
            out["input_quality"] = "degraded" if degraded else "ok"
            out["issues"] = issues
            outputs[orig_idx] = out

    return outputs  # type: ignore[return-value]
