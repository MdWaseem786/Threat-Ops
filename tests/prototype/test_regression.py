"""
Regression snapshot test: checks that the current models produce the same
predictions as when the snapshot was created.  Confidence must match within 1e-4.
Any differing rows are named in the assertion message.
Run after any change that might affect model loading or feature pipeline.
"""
import hashlib
import os
import sys
import argparse
from typing import Optional
from pathlib import Path

import numpy as np
import pandas as pd
import joblib
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.detect import ThreatOpsDetector
from src.config import load_config

GOLDEN_CSV = Path(__file__).parent / "golden_flows.csv"
BINARY_MODEL = "models/cic_ids2017_binary_model.joblib"
MULTI_MODEL = "models/cic_ids2017_best_model.joblib"
CONF_TOL = 1e-4
THRESHOLD = 0.7623
EXPECTED_HASH_BINARY = "545c7e18249798d625f48f59f3cae61705f442e639cdc5824288e547db416100"
EXPECTED_HASH_MULTI = "f64bff8331c7347d6b576386d74ec6508f21b626bfbbeaa41fbfc90109a3d3fa"


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@pytest.fixture(scope="module")
def golden():
    if not GOLDEN_CSV.exists():
        pytest.skip("Golden flows CSV not found; run scripts/t04_make_snapshot.py first.")
    return pd.read_csv(GOLDEN_CSV)


@pytest.fixture(scope="module")
def detector():
    if not os.path.exists(MULTI_MODEL):
        pytest.skip("Multiclass model not found.")
    return ThreatOpsDetector(MULTI_MODEL)


@pytest.fixture(scope="module")
def bin_bundle():
    if not os.path.exists(BINARY_MODEL):
        pytest.skip("Binary model not found.")
    return joblib.load(BINARY_MODEL)


def test_model_hashes_unchanged():
    """Fail if the model files have changed since the snapshot was created."""
    if not os.path.exists(BINARY_MODEL) or not os.path.exists(MULTI_MODEL):
        pytest.skip("Model files not found.")
    actual_bin = _sha256(BINARY_MODEL)
    actual_multi = _sha256(MULTI_MODEL)
    assert actual_bin == EXPECTED_HASH_BINARY, (
        f"Binary model hash changed: {actual_bin} != {EXPECTED_HASH_BINARY}"
    )
    assert actual_multi == EXPECTED_HASH_MULTI, (
        f"Multiclass model hash changed: {actual_multi} != {EXPECTED_HASH_MULTI}"
    )


def test_regression_predictions(golden, detector, bin_bundle):
    """Re-run all golden flows and check predictions match within tolerance."""
    feature_cols = detector.feature_cols
    # Only keep feature cols present in golden
    present = [c for c in feature_cols if c in golden.columns]
    missing = [c for c in feature_cols if c not in golden.columns]

    test_rows = golden[present].copy()
    for col in missing:
        test_rows[col] = 0.0
    test_rows = test_rows[feature_cols]

    results = detector.predict(test_rows)

    # Binary scores for is_attack
    bm = bin_bundle["model"]
    bs = bin_bundle["scaler"]
    bf = bin_bundle["feature_cols"]
    X_bin = bs.transform(test_rows[[c for c in bf if c in test_rows.columns]].reindex(columns=bf, fill_value=0.0).values)
    if hasattr(bm, "predict_proba"):
        bin_scores = bm.predict_proba(X_bin)[:, 1]
    else:
        bin_scores = bm.predict(X_bin).astype(float)
    is_attack_actual = (bin_scores >= THRESHOLD).astype(int)

    changed = []
    for i, (r, ia) in enumerate(zip(results, is_attack_actual)):
        exp_cls = golden.iloc[i]["expected_predicted_class"]
        exp_ia = int(golden.iloc[i]["expected_is_attack"])
        exp_conf = float(golden.iloc[i]["expected_confidence"])
        rid = golden.iloc[i]["row_id"]

        if r["predicted_class"] != exp_cls or ia != exp_ia or abs(r["confidence"] - exp_conf) > CONF_TOL:
            changed.append(
                f"row_id={rid}: predicted_class={r['predicted_class']}/{exp_cls}, "
                f"is_attack={ia}/{exp_ia}, confidence={r['confidence']:.4f}/{exp_conf:.4f}"
            )

    assert not changed, "Regression failures in {} rows:\n{}".format(
        len(changed), "\n".join(changed)
    )
