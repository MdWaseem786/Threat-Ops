"""
T1: Per-attack acceptance test.

For every class in the v1 test split:
  - ALL test flows (BENIGN capped at 100,000; seed 42)
  - share flagged as attack at the B6 operating point (threshold from config.yaml)
  - share given the correct class label by the multiclass model
  - top-3 wrong labels with counts
  - verdict (Tier 1 / 2 / 3 / NOT EVALUABLE / BENIGN FPR)
  - up to 3 detected and 3 missed flows (row_id, score, predicted_class, top-5 feature values)

Saves results to reports/t01_results.csv.
Writes ## T1: Per-Attack Acceptance into reports/prototype_test_report.md.

VERDICT THRESHOLDS (set before running, after seeing v1 results):
  Tier 1 (>=5,000 flows): flagged >=99% AND correct_class >=98% -> PASS else FAIL
  Tier 2 (500-4,999):     flagged >=95% AND correct_class >=90% -> PASS else FAIL
  Tier 3 (100-499):       same thresholds; 95% Wilson CI; PASS only if whole interval
                          above threshold, FAIL only if whole below, else INCONCLUSIVE
  <100 flows:             NOT EVALUABLE
  BENIGN:                 binary FPR <=0.1% at operating point -> PASS
"""
import os
import sys
import math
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
RESULTS_CSV = "reports/t01_results.csv"

BINARY_MODEL = "models/cic_ids2017_binary_model.joblib"
MULTI_MODEL = "models/cic_ids2017_best_model.joblib"
TEST_PARQUET = "data/processed/cic_test.parquet"
BENIGN_CAP = 100_000
SEED = 42

# Verdict thresholds (see module docstring)
T1_FLAGGED = 0.99
T1_CORRECT = 0.98
T2_FLAGGED = 0.95
T2_CORRECT = 0.90


def wilson_ci(k: int, n: int, z: float = 1.96):
    """95% Wilson confidence interval for a proportion k/n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def top_feature_values(row: pd.Series, feature_cols: list, scaler, top_k: int = 5):
    """Return top-k (feature, scaled_value) pairs by absolute scaled value."""
    vals = scaler.transform(row[feature_cols].values.reshape(1, -1))[0]
    pairs = sorted(zip(feature_cols, vals), key=lambda x: abs(x[1]), reverse=True)
    return pairs[:top_k]


def run_t1(max_rows: Optional[int] = None):
    cfg = load_config()
    threshold = cfg["prototype"]["operating_threshold"]

    print("=" * 70)
    print("T1: PER-ATTACK ACCEPTANCE TEST")
    print(f"Operating threshold (B6): {threshold}")
    print("=" * 70)

    # Load binary model for scoring
    bin_bundle = joblib.load(BINARY_MODEL)
    bin_model = bin_bundle["model"]
    bin_scaler = bin_bundle["scaler"]
    bin_features = bin_bundle["feature_cols"]

    # Load multiclass model for class prediction
    multi_bundle = joblib.load(MULTI_MODEL)
    multi_model = multi_bundle["model"]
    multi_scaler = multi_bundle["scaler"]
    multi_features = multi_bundle["feature_cols"]
    class_names = multi_bundle["class_names"]

    test_df = pd.read_parquet(TEST_PARQUET)

    if "row_id" not in test_df.columns:
        test_df["row_id"] = np.arange(len(test_df))

    if max_rows is not None and len(test_df) > max_rows:
        print(f"Sampling {max_rows:,} rows (seed {SEED})...")
        test_df = test_df.sample(n=max_rows, random_state=SEED).sort_index().reset_index(drop=True)

    row_ids = test_df["row_id"].values

    # Cap BENIGN
    rng = np.random.default_rng(SEED)
    benign_mask = test_df["Label"] == "BENIGN"
    benign_idx = np.where(benign_mask)[0]
    attack_idx = np.where(~benign_mask)[0]
    if len(benign_idx) > BENIGN_CAP:
        chosen_benign = rng.choice(benign_idx, size=BENIGN_CAP, replace=False)
        keep = np.concatenate([chosen_benign, attack_idx])
        keep.sort()
        test_df = test_df.iloc[keep].reset_index(drop=True)
        row_ids = test_df["row_id"].values

    labels = test_df["Label"].values
    classes_in_test = sorted(set(labels))

    # Binary scores (batch)
    X_bin = bin_scaler.transform(test_df[bin_features].values)
    if hasattr(bin_model, "predict_proba"):
        bin_probs = bin_model.predict_proba(X_bin)
        # column 1 = attack prob
        attack_col = list(bin_bundle["class_names"]).index("ATTACK") if "ATTACK" in bin_bundle["class_names"] else 1
        binary_scores = bin_probs[:, attack_col]
    else:
        binary_scores = bin_model.predict(X_bin).astype(float)

    # Multiclass predictions (batch)
    X_multi = multi_scaler.transform(test_df[multi_features].values)
    multi_preds_idx = multi_model.predict(X_multi)
    if isinstance(multi_preds_idx[0], str):
        multi_preds = np.array(multi_preds_idx)
    else:
        multi_preds = np.array([class_names[i] for i in multi_preds_idx])

    rows = []
    sample_rows = []  # for detected/missed flow samples

    for cls in classes_in_test:
        mask = labels == cls
        n = int(mask.sum())
        cls_scores = binary_scores[mask]
        cls_multi = multi_preds[mask]
        cls_row_ids = row_ids[mask]
        cls_df = test_df[mask]

        flagged = cls_scores >= threshold

        if cls == "BENIGN":
            # FPR = flagged / total benign
            fpr = float(flagged.mean())
            verdict = "PASS" if fpr <= 0.001 else "FAIL"
            row = {
                "class": cls,
                "n_flows": n,
                "flagged_share": round(fpr, 6),
                "correct_class_share": float("nan"),
                "top3_wrong": "",
                "tier": "BENIGN",
                "ci_lo": float("nan"),
                "ci_hi": float("nan"),
                "verdict": verdict,
            }
            rows.append(row)

            # Missed = flagged benign (false positives)
            fp_mask = flagged
            detected_indices = np.where(fp_mask)[0][:3]
            for di in detected_indices:
                top5 = top_feature_values(cls_df.iloc[di], multi_features, multi_scaler)
                sample_rows.append({
                    "class": cls,
                    "sample_type": "false_positive",
                    "row_id": cls_row_ids[di],
                    "binary_score": round(float(cls_scores[di]), 6),
                    "predicted_class": cls_multi[di],
                    "top5_features": str([(f, round(float(v), 4)) for f, v in top5]),
                })
            print(f"  BENIGN (n={n:,}): FPR={fpr*100:.3f}% -> {verdict}")
            continue

        # Attack classes
        n_flagged = int(flagged.sum())
        flag_share = float(n_flagged / n) if n > 0 else 0.0
        correct_mask = cls_multi == cls
        n_correct = int(correct_mask.sum())
        correct_share = float(n_correct / n) if n > 0 else 0.0

        # Top-3 wrong labels (excluding correct)
        wrong_preds = cls_multi[~correct_mask]
        if len(wrong_preds) > 0:
            uniq, cnts = np.unique(wrong_preds, return_counts=True)
            top3_wrong_pairs = sorted(zip(uniq, cnts), key=lambda x: x[1], reverse=True)[:3]
            top3_wrong = "; ".join([f"{lbl}:{cnt}" for lbl, cnt in top3_wrong_pairs])
        else:
            top3_wrong = ""

        # Determine tier & verdict
        if n < 100:
            tier = "NOT_EVALUABLE"
            verdict = "NOT EVALUABLE"
            ci_lo = ci_hi = float("nan")
        elif n < 500:
            tier = "Tier3"
            ci_lo_flag, ci_hi_flag = wilson_ci(n_flagged, n)
            ci_lo_corr, ci_hi_corr = wilson_ci(n_correct, n)
            # Use flagged CI for the primary verdict (flag >=95%, correct >=90%)
            # Both must pass; use the more conservative check
            flag_pass = ci_lo_flag >= T2_FLAGGED
            flag_fail = ci_hi_flag < T2_FLAGGED
            corr_pass = ci_lo_corr >= T2_CORRECT
            corr_fail = ci_hi_corr < T2_CORRECT
            if flag_pass and corr_pass:
                verdict = "PASS"
            elif flag_fail or corr_fail:
                verdict = "FAIL"
            else:
                verdict = "INCONCLUSIVE"
            ci_lo = round(ci_lo_flag, 4)
            ci_hi = round(ci_hi_flag, 4)
        elif n < 5000:
            tier = "Tier2"
            verdict = "PASS" if (flag_share >= T2_FLAGGED and correct_share >= T2_CORRECT) else "FAIL"
            ci_lo = ci_hi = float("nan")
        else:
            tier = "Tier1"
            verdict = "PASS" if (flag_share >= T1_FLAGGED and correct_share >= T1_CORRECT) else "FAIL"
            ci_lo = ci_hi = float("nan")

        rows.append({
            "class": cls,
            "n_flows": n,
            "flagged_share": round(flag_share, 6),
            "correct_class_share": round(correct_share, 6),
            "top3_wrong": top3_wrong,
            "tier": tier,
            "ci_lo": ci_lo,
            "ci_hi": ci_hi,
            "verdict": verdict,
        })

        # Detected flows (correctly flagged AND correct class)
        detected_mask = flagged & correct_mask
        detected_idx = np.where(detected_mask)[0][:3]
        for di in detected_idx:
            top5 = top_feature_values(cls_df.iloc[di], multi_features, multi_scaler)
            sample_rows.append({
                "class": cls,
                "sample_type": "detected",
                "row_id": cls_row_ids[di],
                "binary_score": round(float(cls_scores[di]), 6),
                "predicted_class": cls_multi[di],
                "top5_features": str([(f, round(float(v), 4)) for f, v in top5]),
            })

        # Missed flows (not flagged OR wrong class; show unflagged first)
        missed_mask = ~flagged
        missed_idx = np.where(missed_mask)[0][:3]
        for mi in missed_idx:
            top5 = top_feature_values(cls_df.iloc[mi], multi_features, multi_scaler)
            sample_rows.append({
                "class": cls,
                "sample_type": "missed",
                "row_id": cls_row_ids[mi],
                "binary_score": round(float(cls_scores[mi]), 6),
                "predicted_class": cls_multi[mi],
                "top5_features": str([(f, round(float(v), 4)) for f, v in top5]),
            })

        ci_str = f" CI=[{ci_lo:.4f},{ci_hi:.4f}]" if tier == "Tier3" else ""
        print(f"  {cls:<22} ({tier}, n={n:,}): flagged={flag_share*100:.1f}%"
              f", correct={correct_share*100:.1f}%{ci_str} -> {verdict}")

    # Save CSV
    os.makedirs("reports", exist_ok=True)
    results_df = pd.DataFrame(rows)
    results_df.to_csv(RESULTS_CSV, index=False, encoding="utf-8")
    print(f"\nSaved {RESULTS_CSV}")

    samples_df = pd.DataFrame(sample_rows)

    write_t1_report(results_df, samples_df, threshold)
    print(f"Updated {REPORT}")
    return results_df


def _verdict_cell(row):
    if row["verdict"] == "PASS":
        return "✅ PASS"
    if row["verdict"] == "FAIL":
        return "❌ FAIL"
    if row["verdict"] == "NOT EVALUABLE":
        return "— NOT EVALUABLE"
    if row["verdict"] == "INCONCLUSIVE":
        return "⚠ INCONCLUSIVE"
    return row["verdict"]


def write_t1_report(results_df: pd.DataFrame, samples_df: pd.DataFrame, threshold: float):
    lines = [
        "## T1: Per-Attack Acceptance Test",
        "",
        f"**Operating threshold (B6):** τ = {threshold}  "
        f"**BENIGN cap:** 100,000 flows (seed 42)  ",
        "**Verdict tiers** were fixed before running but after seeing v1 test-set results. "
        "The test split is the v1 random stratified split, so PASS means \"under random-split conditions\". "
        "B3 (time-block) and B5 (unseen attacks) show harder conditions that T1 does not test.",
        "",
        "| Tier | n flows | Flagged ≥ | Correct class ≥ |",
        "| :--- | :--- | :--- | :--- |",
        "| Tier 1 (≥5,000) | ≥5,000 | 99% | 98% |",
        "| Tier 2 (500–4,999) | 500–4,999 | 95% | 90% |",
        "| Tier 3 (100–499) | 100–499 | 95% (Wilson CI) | 90% (Wilson CI) |",
        "| NOT EVALUABLE | <100 | — | — |",
        "| BENIGN | any | FPR ≤ 0.1% | — |",
        "",
        "### Per-Class Results",
        "",
        "| Class | n flows | Tier | Flagged | Correct class | Top-3 wrong (label:count) | Verdict |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for _, row in results_df.iterrows():
        flag_pct = f"{row['flagged_share']*100:.2f}%"
        if row["tier"] == "Tier3" and not math.isnan(row.get("ci_lo", float("nan"))):
            flag_pct += f" CI=[{row['ci_lo']:.4f},{row['ci_hi']:.4f}]"
        corr_pct = f"{row['correct_class_share']*100:.2f}%" if not math.isnan(row["correct_class_share"]) else "—"
        lines.append(
            f"| {row['class']} | {row['n_flows']:,} | {row['tier']} | {flag_pct} | {corr_pct} | {row['top3_wrong']} | {_verdict_cell(row)} |"
        )

    lines.extend(["", "### Sample Flows (detected / missed / false-positive; up to 3 per class)", ""])
    if len(samples_df) > 0:
        lines.extend([
            "| Class | Type | row_id | Binary score | Predicted class | Top-5 scaled features |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for _, sr in samples_df.iterrows():
            lines.append(
                f"| {sr['class']} | {sr['sample_type']} | {sr['row_id']} | {sr['binary_score']:.4f} | {sr['predicted_class']} | {sr['top5_features']} |"
            )
    else:
        lines.append("*(no sample flows)*")

    lines.extend([
        "",
        f"**Results saved to:** `{RESULTS_CSV}`",
        "",
    ])

    section_text = "\n".join(lines)
    replace_report_section(REPORT, "## T1: Per-Attack Acceptance Test", section_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="T1: Per-attack acceptance test")
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Maximum test rows to sample (default: no limit)",
    )
    args = parser.parse_args()
    run_t1(max_rows=args.max_rows)
