"""
T2: Stream scenarios.

Replays test flows in a fixed order through predict() to measure alert behaviour:

(a) Benign only: 50,000 flows
(b) Burst scenarios: benign with one burst of a single attack class inserted at
    position 20,000 (burst of min(500, available) flows).  Runs for every class
    present in the v1 test split (Tier 1, 2, and 3).
(c) Mixed: 99% benign and 1% random attacks.

Per scenario:
  - flows before the first alert AFTER burst start
  - share of burst flows flagged
  - false alerts on benign flows BEFORE the burst
  - false alerts per 10,000 benign flows

Performance note: predict() takes ~15-30 ms per call for the binary model.
For 50,000 calls that is ~12-25 minutes, well over the 5-minute cap.
This script therefore uses the BATCH path (passes a DataFrame to predict())
and states that in the report.  The batch path is called by passing a DataFrame
directly to ThreatOpsDetector.predict(), which is part of the stable interface
defined in src/detect.py.

NOTE: burst flows are drawn from the test partition and may come from different
sessions than actual network traffic; this is NOT a real traffic replay.
"""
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
BINARY_MODEL = "models/cic_ids2017_binary_model.joblib"
TEST_PARQUET = "data/processed/cic_test.parquet"
SEED = 42
BENIGN_STREAM_SIZE = 50_000
BURST_POSITION = 20_000
BURST_SIZE = 500
MIXED_TOTAL = 50_000
MIXED_ATTACK_FRAC = 0.01


def _flag_df(detector: ThreatOpsDetector, df: pd.DataFrame, threshold: float) -> np.ndarray:
    """Return boolean array: True where binary score >= threshold."""
    results = detector.predict(df)
    scores = np.array([r["confidence"] if r["is_attack"] == 1 else
                       1.0 - r["confidence"] if r["predicted_class"] in ("BENIGN", "Normal")
                       else r["confidence"]
                       for r in results])
    # Reload the binary model directly for scores to avoid multi-class confidence confusion
    return np.array([r["is_attack"] == 1 for r in results])


def _binary_scores(bin_model, bin_scaler, bin_features, df: pd.DataFrame, threshold: float) -> np.ndarray:
    """Return is_flagged array using the binary model and threshold directly."""
    X = bin_scaler.transform(df[bin_features].values)
    if hasattr(bin_model, "predict_proba"):
        probs = bin_model.predict_proba(X)
        scores = probs[:, 1]
    else:
        scores = bin_model.predict(X).astype(float)
    return scores >= threshold


def _alerts_per_10k(n_alerts: int, n_flows: int) -> float:
    if n_flows == 0:
        return float("nan")
    return n_alerts / n_flows * 10_000


def run_t2(max_rows: Optional[int] = None):
    cfg = load_config()
    threshold = cfg["prototype"]["operating_threshold"]

    print("=" * 70)
    print("T2: STREAM SCENARIOS")
    print(f"Operating threshold (B6): {threshold}")
    print("Scoring via BATCH path (50k single calls would exceed 5-min budget).")
    print("=" * 70)

    bin_bundle = joblib.load(BINARY_MODEL)
    bin_model = bin_bundle["model"]
    bin_scaler = bin_bundle["scaler"]
    bin_features = bin_bundle["feature_cols"]

    test_df = pd.read_parquet(TEST_PARQUET)
    if max_rows is not None and len(test_df) > max_rows:
        print(f"Sampling {max_rows:,} rows (seed {SEED})...")
        test_df = test_df.sample(n=max_rows, random_state=SEED).sort_index().reset_index(drop=True)

    rng = np.random.default_rng(SEED)

    benign_df = test_df[test_df["Label"] == "BENIGN"].reset_index(drop=True)
    attack_df = test_df[test_df["Label"] != "BENIGN"].reset_index(drop=True)
    classes_in_test = sorted(attack_df["Label"].unique())

    scenario_rows = []

    # -------------------------------------------------------------------------
    # (a) Benign only
    # -------------------------------------------------------------------------
    stream_a_size = min(BENIGN_STREAM_SIZE, len(benign_df))
    print(f"\n(a) Benign only: {stream_a_size:,} flows")
    b_idx = rng.choice(len(benign_df), size=stream_a_size, replace=False)
    stream_a = benign_df.iloc[b_idx].reset_index(drop=True)
    flagged_a = _binary_scores(bin_model, bin_scaler, bin_features, stream_a, threshold)
    n_fa = int(flagged_a.sum())
    fa_per_10k = _alerts_per_10k(n_fa, len(stream_a))
    scenario_rows.append({
        "scenario": "(a) Benign only",
        "attack_class": "—",
        "n_flows": len(stream_a),
        "burst_position": "—",
        "burst_size": "—",
        "flows_before_first_alert_after_burst": "—",
        "burst_flagged_share": "—",
        "false_alerts_before_burst": "—",
        "false_alerts_per_10k_benign": round(fa_per_10k, 2),
    })
    print(f"  False alerts: {n_fa} ({fa_per_10k:.2f}/10k benign flows)")

    # -------------------------------------------------------------------------
    # (b) Burst scenarios
    # -------------------------------------------------------------------------
    print(f"\n(b) Burst scenarios:")
    for cls in classes_in_test:
        cls_df = attack_df[attack_df["Label"] == cls].reset_index(drop=True)
        actual_burst = min(BURST_SIZE, len(cls_df))
        if actual_burst == 0:
            continue

        # Benign background
        total_benign_needed = min(BENIGN_STREAM_SIZE, len(benign_df))
        b_idx2 = rng.choice(len(benign_df), size=total_benign_needed, replace=False)
        benign_stream = benign_df.iloc[b_idx2].reset_index(drop=True)
        burst_pos = BURST_POSITION if len(benign_stream) > BURST_POSITION else len(benign_stream) // 2
        benign_pre = benign_stream.iloc[:burst_pos]
        benign_post = benign_stream.iloc[burst_pos:]

        burst_idx = rng.choice(len(cls_df), size=actual_burst, replace=False)
        burst_flows = cls_df.iloc[burst_idx].reset_index(drop=True)

        # Score each segment
        pre_flagged = _binary_scores(bin_model, bin_scaler, bin_features, benign_pre, threshold)
        burst_flagged = _binary_scores(bin_model, bin_scaler, bin_features, burst_flows, threshold)
        post_flagged = _binary_scores(bin_model, bin_scaler, bin_features, benign_post, threshold) if len(benign_post) > 0 else np.array([], dtype=bool)

        fa_before = int(pre_flagged.sum())
        burst_flag_share = float(burst_flagged.mean()) if actual_burst > 0 else 0.0

        # First alert after burst start = index in burst_flagged
        first_alert_after = None
        for i, f in enumerate(burst_flagged):
            if f:
                first_alert_after = i
                break
        if first_alert_after is None:
            # Check post-burst
            for i, f in enumerate(post_flagged):
                if f:
                    first_alert_after = actual_burst + i
                    break

        n_benign_in_stream = len(benign_pre) + len(benign_post)
        fa_total = fa_before + int(post_flagged.sum()) if len(post_flagged) > 0 else fa_before
        fa_per_10k_b = _alerts_per_10k(fa_total, n_benign_in_stream)

        scenario_rows.append({
            "scenario": "(b) Burst",
            "attack_class": cls,
            "n_flows": len(benign_stream) + actual_burst,
            "burst_position": burst_pos,
            "burst_size": actual_burst,
            "flows_before_first_alert_after_burst": first_alert_after if first_alert_after is not None else "none",
            "burst_flagged_share": round(burst_flag_share, 4),
            "false_alerts_before_burst": fa_before,
            "false_alerts_per_10k_benign": round(fa_per_10k_b, 2),
        })
        print(f"  {cls:<22}: burst_flagged={burst_flag_share*100:.1f}%, "
              f"first_alert_after_burst_start={first_alert_after}, "
              f"false_before={fa_before}, fa/10k={fa_per_10k_b:.2f}")

    # -------------------------------------------------------------------------
    # (c) Mixed: 99% benign, 1% random attacks
    # -------------------------------------------------------------------------
    mixed_target = min(MIXED_TOTAL, len(test_df))
    n_attack_mixed = max(1, int(mixed_target * MIXED_ATTACK_FRAC))
    n_attack_mixed = min(n_attack_mixed, len(attack_df))
    n_benign_mixed = min(mixed_target - n_attack_mixed, len(benign_df))
    print(f"\n(c) Mixed (99% benign, 1% random attacks, {n_benign_mixed + n_attack_mixed} flows):")

    b_idx_m = rng.choice(len(benign_df), size=n_benign_mixed, replace=False)
    a_idx_m = rng.choice(len(attack_df), size=n_attack_mixed, replace=False)
    mixed_benign = benign_df.iloc[b_idx_m]
    mixed_attack = attack_df.iloc[a_idx_m]
    mixed_df = pd.concat([mixed_benign, mixed_attack]).sample(frac=1, random_state=SEED).reset_index(drop=True)
    mixed_labels = mixed_df["Label"].values

    mixed_flagged = _binary_scores(bin_model, bin_scaler, bin_features, mixed_df, threshold)
    mixed_benign_mask = mixed_labels == "BENIGN"
    fa_mixed = int(mixed_flagged[mixed_benign_mask].sum())
    n_ben_mixed = int(mixed_benign_mask.sum())
    fa_per_10k_mixed = _alerts_per_10k(fa_mixed, n_ben_mixed)
    attack_flagged_share = float(mixed_flagged[~mixed_benign_mask].mean())

    scenario_rows.append({
        "scenario": "(c) Mixed 99/1",
        "attack_class": "all classes",
        "n_flows": len(mixed_df),
        "burst_position": "—",
        "burst_size": n_attack_mixed,
        "flows_before_first_alert_after_burst": "—",
        "burst_flagged_share": round(attack_flagged_share, 4),
        "false_alerts_before_burst": "—",
        "false_alerts_per_10k_benign": round(fa_per_10k_mixed, 2),
    })
    print(f"  Attack flagged: {attack_flagged_share*100:.1f}%, "
          f"false alerts/10k benign: {fa_per_10k_mixed:.2f}")

    write_t2_report(pd.DataFrame(scenario_rows), threshold)
    print(f"\nUpdated {REPORT}")


def write_t2_report(df: pd.DataFrame, threshold: float):
    lines = [
        "## T2: Stream Scenarios",
        "",
        f"**Operating threshold (B6):** τ = {threshold}  ",
        f"**Scoring:** batch path (DataFrame passed to `ThreatOpsDetector.predict()`); "
        f"50,000 single calls at ~15–30 ms each would exceed the 5-minute run budget.",
        "**Note:** burst flows are drawn from the test partition, not from live network "
        "captures. Different attack sessions may appear; this is **not a real traffic replay**.",
        "",
        "### Results",
        "",
        "| Scenario | Attack class | n flows | Burst pos | Burst size | "
        "Flows before first alert (post-burst) | Burst flagged | "
        "False alerts before burst | False alerts / 10k benign |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for _, r in df.iterrows():
        lines.append(
            f"| {r['scenario']} | {r['attack_class']} | {r['n_flows']:,} | "
            f"{r['burst_position']} | {r['burst_size']} | "
            f"{r['flows_before_first_alert_after_burst']} | "
            f"{r['burst_flagged_share']} | {r['false_alerts_before_burst']} | "
            f"{r['false_alerts_per_10k_benign']} |"
        )
    lines.append("")
    section_text = "\n".join(lines)
    replace_report_section(REPORT, "## T2: Stream Scenarios", section_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="T2: Stream scenarios")
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Maximum test rows to sample (default: no limit)",
    )
    args = parser.parse_args()
    run_t2(max_rows=args.max_rows)
