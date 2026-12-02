"""
T4: Regression snapshot.

Selects ~200 fixed test flows (~10 per class, fewer where the class has fewer),
runs them through the current models, and saves:
  - tests/prototype/golden_flows.csv  : row_id, Label, plus all feature columns,
    plus expected predicted_class, is_attack, confidence (4 dp), model_hash_binary,
    model_hash_multi.
  - tests/prototype/test_regression.py : pytest file that re-runs the same flows
    and checks predictions match (confidence within 1e-4), listing any rows that differ.

Writes ## T4: Regression Snapshot into reports/prototype_test_report.md.
"""
import hashlib
import os
import sys
import argparse
from typing import Optional
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import joblib

from src.config import load_config
from src.detect import ThreatOpsDetector
from src.hardening.reporting import replace_report_section

REPORT = "reports/prototype_test_report.md"
GOLDEN_CSV = "tests/prototype/golden_flows.csv"
TEST_PY = "tests/prototype/test_regression.py"
BINARY_MODEL = "models/cic_ids2017_binary_model.joblib"
MULTI_MODEL = "models/cic_ids2017_best_model.joblib"
TEST_PARQUET = "data/processed/cic_test.parquet"
SEED = 42
PER_CLASS_TARGET = 10


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_t4(max_rows: Optional[int] = None):
    cfg = load_config()
    threshold = cfg["prototype"]["operating_threshold"]

    print("=" * 70)
    print("T4: REGRESSION SNAPSHOT")
    print("=" * 70)

    detector = ThreatOpsDetector(MULTI_MODEL)
    test_df = pd.read_parquet(TEST_PARQUET)

    if "row_id" not in test_df.columns:
        test_df = test_df.copy()
        test_df["row_id"] = np.arange(len(test_df))

    if max_rows is not None and len(test_df) > max_rows:
        print(f"Sampling {max_rows:,} rows (seed {SEED})...")
        test_df = test_df.sample(n=max_rows, random_state=SEED).sort_index().reset_index(drop=True)

    rng = np.random.default_rng(SEED)
    classes = sorted(test_df["Label"].unique())
    selected_rows = []
    for cls in classes:
        cls_df = test_df[test_df["Label"] == cls]
        n = min(PER_CLASS_TARGET, len(cls_df))
        idx = rng.choice(len(cls_df), size=n, replace=False)
        selected_rows.append(cls_df.iloc[idx])

    snapshot_df = pd.concat(selected_rows).reset_index(drop=True)
    print(f"Selected {len(snapshot_df)} flows across {len(classes)} classes.")

    # Run through multiclass model (which also gives is_attack and confidence)
    results = detector.predict(snapshot_df)

    # Binary score from binary model for the threshold-based is_attack
    bin_bundle = joblib.load(BINARY_MODEL)
    bin_model = bin_bundle["model"]
    bin_scaler = bin_bundle["scaler"]
    bin_features = bin_bundle["feature_cols"]
    X_bin = bin_scaler.transform(snapshot_df[bin_features].values)
    if hasattr(bin_model, "predict_proba"):
        bin_probs = bin_model.predict_proba(X_bin)
        bin_scores = bin_probs[:, 1]
    else:
        bin_scores = bin_model.predict(X_bin).astype(float)

    is_attack_thr = (bin_scores >= threshold).astype(int)

    model_hash_binary = sha256_file(BINARY_MODEL)
    model_hash_multi = sha256_file(MULTI_MODEL)

    # Build golden CSV
    feature_cols = detector.feature_cols
    golden = snapshot_df[["row_id", "Label"] + [c for c in feature_cols if c in snapshot_df.columns]].copy()
    golden["expected_predicted_class"] = [r["predicted_class"] for r in results]
    golden["expected_is_attack"] = is_attack_thr
    golden["expected_confidence"] = [round(r["confidence"], 4) for r in results]
    golden["model_hash_binary"] = model_hash_binary
    golden["model_hash_multi"] = model_hash_multi

    os.makedirs("tests/prototype", exist_ok=True)
    golden.to_csv(GOLDEN_CSV, index=False, encoding="utf-8")
    print(f"Saved golden flows to {GOLDEN_CSV} ({len(golden)} rows).")

    # Write test_regression.py
    _write_test_regression_py(model_hash_binary, model_hash_multi, threshold)
    print(f"Wrote {TEST_PY}")

    write_t4_report(len(golden), len(classes), model_hash_binary, model_hash_multi)
    print(f"Updated {REPORT}")


def _write_test_regression_py(hash_bin: str, hash_multi: str, threshold: float):
    code = f'''"""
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
THRESHOLD = {threshold}
EXPECTED_HASH_BINARY = "{hash_bin}"
EXPECTED_HASH_MULTI = "{hash_multi}"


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
        f"Binary model hash changed: {{actual_bin}} != {{EXPECTED_HASH_BINARY}}"
    )
    assert actual_multi == EXPECTED_HASH_MULTI, (
        f"Multiclass model hash changed: {{actual_multi}} != {{EXPECTED_HASH_MULTI}}"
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
                f"row_id={{rid}}: predicted_class={{r[\'predicted_class\']}}/{{exp_cls}}, "
                f"is_attack={{ia}}/{{exp_ia}}, confidence={{r[\'confidence\']:.4f}}/{{exp_conf:.4f}}"
            )

    assert not changed, "Regression failures in {{}} rows:\\n{{}}".format(
        len(changed), "\\n".join(changed)
    )
'''
    Path("tests/prototype").mkdir(parents=True, exist_ok=True)
    with open(TEST_PY, "w", encoding="utf-8") as f:
        f.write(code)


def write_t4_report(n_rows: int, n_classes: int, hash_bin: str, hash_multi: str):
    lines = [
        "## T4: Regression Snapshot",
        "",
        f"**Golden flows:** {n_rows} flows (~10 per class across {n_classes} classes), seed 42.",
        f"**Binary model SHA-256:** `{hash_bin[:16]}…`",
        f"**Multiclass model SHA-256:** `{hash_multi[:16]}…`",
        "",
        "The snapshot records `predicted_class`, `is_attack` (binary model at B6 threshold), "
        "and `confidence` (4 dp) for each golden flow.",
        "The regression test fails if any of these differ, naming the changed rows.",
        "Model hash checks fail fast if the `.joblib` files are replaced.",
        "",
        f"**Files written:**",
        f"- `{GOLDEN_CSV}`",
        f"- `{TEST_PY}`",
        "",
    ]
    section_text = "\n".join(lines)
    replace_report_section(REPORT, "## T4: Regression Snapshot", section_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="T4: Regression snapshot")
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Maximum test rows to sample (default: no limit)",
    )
    args = parser.parse_args()
    run_t4(max_rows=args.max_rows)
