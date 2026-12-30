"""Train a standalone benign-only IsolationForest artifact for Stage-3 zero-day fallback.

Does NOT modify any frozen v1 model or dataset. Reuses the exact 43 feature_cols
and StandardScaler from models/cic_ids2017_binary_model.joblib (read-only).
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

BINARY_MODEL_PATH = "models/cic_ids2017_binary_model.joblib"
OUT_MODEL_PATH = Path("models/cic_ids2017_isoforest_benign.joblib")
OUT_REPORT_PATH = Path("reports/isoforest_summary.md")
TRAIN_PARQUET = "data/processed/cic_train.parquet"
VAL_PARQUET = "data/processed/cic_val.parquet"
TEST_PARQUET = "data/processed/cic_test.parquet"

SEED = 42
MAX_BENIGN_TRAIN = 100_000
MAX_BENIGN_VAL = 100_000
TARGET_VAL_FPR = 0.005  # 0.5% benign outlier rate on validation benign flows
LGBM_THRESHOLD = 0.7623


def main() -> None:
    bin_bundle = joblib.load(BINARY_MODEL_PATH)
    feature_cols = list(bin_bundle["feature_cols"])
    scaler = bin_bundle["scaler"]
    bin_model = bin_bundle["model"]

    # 1. Load benign-only training sample
    train_df = pd.read_parquet(TRAIN_PARQUET, columns=feature_cols + ["Label"])
    benign_tr = train_df[train_df["Label"] == "BENIGN"]
    if len(benign_tr) > MAX_BENIGN_TRAIN:
        benign_tr = benign_tr.sample(n=MAX_BENIGN_TRAIN, random_state=SEED)
    X_tr = scaler.transform(benign_tr[feature_cols].to_numpy(dtype=np.float32))

    # 2. Fit IsolationForest strictly on benign flows
    iso = IsolationForest(
        n_estimators=100,
        max_samples=256,
        contamination="auto",
        random_state=SEED,
        n_jobs=-1,
    )
    iso.fit(X_tr)

    # 3. Calibrate outlier threshold strictly on validation benign decision scores
    val_df = pd.read_parquet(VAL_PARQUET, columns=feature_cols + ["Label"])
    benign_val = val_df[val_df["Label"] == "BENIGN"]
    if len(benign_val) > MAX_BENIGN_VAL:
        benign_val = benign_val.sample(n=MAX_BENIGN_VAL, random_state=SEED)
    X_val = scaler.transform(benign_val[feature_cols].to_numpy(dtype=np.float32))
    val_scores = iso.decision_function(X_val)  # lower = more anomalous
    threshold = float(np.quantile(val_scores, TARGET_VAL_FPR))
    val_fpr = float(np.mean(val_scores <= threshold))

    # 4. Evaluate on untouched test split (overall + subset missed by binary LightGBM)
    test_df = pd.read_parquet(TEST_PARQUET, columns=feature_cols + ["Label"])
    X_test = scaler.transform(test_df[feature_cols].to_numpy(dtype=np.float32))
    iso_scores = iso.decision_function(X_test)
    iso_flag = iso_scores <= threshold

    lgb_probs = bin_model.predict_proba(X_test)[:, 1]
    lgb_missed_mask = lgb_probs < LGBM_THRESHOLD
    labels = test_df["Label"].to_numpy()
    is_benign = labels == "BENIGN"
    is_attack = ~is_benign

    test_benign_fpr = float(np.mean(iso_flag[is_benign]))
    test_attack_recall = float(np.mean(iso_flag[is_attack]))

    missed_attack_mask = is_attack & lgb_missed_mask
    missed_attack_total = int(np.sum(missed_attack_mask))
    missed_attack_caught = int(np.sum(iso_flag[missed_attack_mask])) if missed_attack_total else 0

    benign_passed_mask = is_benign & lgb_missed_mask
    benign_passed_total = int(np.sum(benign_passed_mask))
    benign_passed_flagged = int(np.sum(iso_flag[benign_passed_mask])) if benign_passed_total else 0

    # Per-class breakdown for attacks and LightGBM-missed attacks
    class_rows = []
    for cls in sorted(np.unique(labels)):
        cmask = labels == cls
        n_cls = int(np.sum(cmask))
        n_if = int(np.sum(iso_flag[cmask]))
        mm = cmask & lgb_missed_mask
        n_missed = int(np.sum(mm))
        n_missed_caught = int(np.sum(iso_flag[mm])) if n_missed else 0
        class_rows.append((str(cls), n_cls, n_if, n_if / max(n_cls, 1), n_missed, n_missed_caught))

    # 5. Save standalone artifact (with n_jobs=1 for fast single/micro-batch inference)
    iso.set_params(n_jobs=1)
    bundle = {
        "model": iso,
        "scaler": scaler,
        "feature_cols": feature_cols,
        "threshold": threshold,
        "target_val_fpr": TARGET_VAL_FPR,
        "metadata": {
            "dataset": "CIC-IDS2017 (benign-only train)",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "n_benign_train": int(len(benign_tr)),
            "n_benign_val": int(len(benign_val)),
            "val_fpr": val_fpr,
            "seed": SEED,
            "lgbm_threshold_ref": LGBM_THRESHOLD,
        },
    }
    OUT_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, OUT_MODEL_PATH, compress=3)
    size_mb = OUT_MODEL_PATH.stat().st_size / (1024 * 1024)

    # 6. Write concise evaluation summary
    lines = [
        "# IsolationForest Benign-Only Anomaly Model (Stage-3 Zero-Day Fallback)",
        "",
        "## Overview & Training Configuration",
        f"- **Artifact:** `{OUT_MODEL_PATH.as_posix()}` (**{size_mb:.2f} MB**)",
        f"- **Features / Scaler:** Reused frozen v1 CIC **43 `feature_cols`** and `StandardScaler` (read-only from `{BINARY_MODEL_PATH}`).",
        f"- **Training Data:** **{len(benign_tr):,}** benign-only flows from `cic_train.parquet` (seed {SEED}).",
        "- **Hyperparameters:** `IsolationForest(n_estimators=100, max_samples=256, contamination='auto', random_state=42)`.",
        f"- **Threshold Calibration:** `decision_function <= {threshold:.6f}` (calibrated strictly on **{len(benign_val):,}** validation benign flows for target FPR **{TARGET_VAL_FPR*100:.1f}%**; measured val FPR **{val_fpr*100:.3f}%**).",
        "",
        "## Untouched Test Set Summary (374,728 flows)",
        "| Metric | Measured Value |",
        "| :--- | ---: |",
        f"| Overall Benign FPR (all test benign) | **{test_benign_fpr*100:.3f}%** ({int(np.sum(iso_flag[is_benign])):,} / {int(np.sum(is_benign)):,}) |",
        f"| Overall Attack Outlier Rate (all test attacks) | **{test_attack_recall*100:.2f}%** ({int(np.sum(iso_flag[is_attack])):,} / {int(np.sum(is_attack)):,}) |",
        f"| Stage-3 Benign False Anomalies (where LGBM < {LGBM_THRESHOLD}) | **{benign_passed_flagged:,} / {benign_passed_total:,}** ({benign_passed_flagged/max(benign_passed_total,1)*100:.3f}%) |",
        f"| Stage-3 Missed Known Attacks Caught (where LGBM < {LGBM_THRESHOLD}) | **{missed_attack_caught} / {missed_attack_total}** ({missed_attack_caught/max(missed_attack_total,1)*100:.2f}%) |",
        "",
        "## Per-Class Outlier Breakdown (Test Split)",
        "| Class | Test Support | IF Flagged | IF Rate | LGBM Missed (<0.7623) | Missed Caught by IF |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cls, n_cls, n_if, rate, n_missed, n_mc in class_rows:
        lines.append(f"| {cls} | {n_cls:,} | {n_if:,} | {rate*100:.2f}% | {n_missed:,} | {n_mc:,} |")

    lines.extend([
        "",
        "## Operational Notes",
        "- Runs **only** as a Stage-3 fallback when frozen binary LightGBM predicts `BENIGN` (`< 0.7623`).",
        "- Flagged rows emit `verdict='anomaly'` (`'Suspicious (zero-day anomaly)'`) and route to the `MEDIUM` containment tier (`8.0s` delay, `3` alerts to block) without modifying frozen v1 thresholds.",
        "- Unsupervised outlier detection catches statistically unusual flows, not stealthy attacks that closely mimic normal flow statistics.",
        "",
    ])
    OUT_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")

    print(f"Saved {OUT_MODEL_PATH} ({size_mb:.2f} MB), thr={threshold:.6f}, test_benign_fpr={test_benign_fpr*100:.3f}%, missed_caught={missed_attack_caught}/{missed_attack_total}")


if __name__ == "__main__":
    main()
