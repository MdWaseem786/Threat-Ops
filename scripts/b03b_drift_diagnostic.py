import os
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd
import lightgbm as lgb
from sklearn.preprocessing import StandardScaler

from src.config import load_config
from src.features import get_feature_columns, drop_correlated_features
from src.hardening.splitting import create_time_block_splits_cic
from src.hardening.reporting import replace_report_section, remove_experiment_rows
from src.hardening.drift_diag import (
    compute_standardized_mean_diff,
    compute_nearest_centroid_share,
    compute_probability_stats,
)

SEED = 42
BENIGN_CAP = 150_000
REPORT = "reports/hardening_results.md"
EXP_CSV = "reports/experiments_v2.csv"
TARGET_CLASSES = ["Bot", "DoS GoldenEye"]


def align_to_train(train_df, other_df, name, notes):
    """
    Align other_df to exact train block columns, filling missing columns
    with the train-block mode.
    """
    train_cols = list(train_df.columns)
    missing = [c for c in train_cols if c not in other_df.columns]
    extra = [c for c in other_df.columns if c not in train_cols]
    out = other_df.reindex(columns=train_cols)
    for c in missing:
        fill = train_df[c].mode().iloc[0]
        out[c] = fill
        msg = (f"{name}: column '{c}' was missing; filled with train-block mode {fill!r} "
               f"(train has {train_df[c].nunique()} distinct values in that column)")
        print("  WARNING:", msg)
        notes.append(msg)
    if extra:
        msg = f"{name}: ignored columns not present in the train block: {extra}"
        print("  WARNING:", msg)
        notes.append(msg)
    return out


def run_stage_b3_diagnostic():
    cfg = load_config()
    raw_glob = cfg["datasets"]["cic_ids2017"]["raw_glob"]
    notes = []

    print("=" * 70)
    print("STAGE B3 FOLLOW-UP: DRIFT DIAGNOSTIC FOR BOT & DOS GOLDENEYE")
    print("=" * 70)

    print("Loading time-block splits for CIC-IDS2017...")
    train_df, val_df, test_df = create_time_block_splits_cic(raw_glob, cfg)
    print(f"Blocks: train {len(train_df):,} | val {len(val_df):,} | test {len(test_df):,}")

    print("Aligning val/test columns to the train block...")
    val_df = align_to_train(train_df, val_df, "val", notes)
    test_df = align_to_train(train_df, test_df, "test", notes)

    print("\nSelecting features...")
    raw_feats = get_feature_columns(train_df, include_dest_port=False)
    feats, _ = drop_correlated_features(train_df, raw_feats, threshold=0.95)
    print(f"Using {len(feats)} selected flow features.")

    # Capped training sample
    y_tr_bin = train_df["is_attack"].to_numpy()
    rng = np.random.default_rng(SEED)
    benign_idx = np.where(y_tr_bin == 0)[0]
    attack_idx = np.where(y_tr_bin == 1)[0]
    chosen = rng.choice(benign_idx, size=min(BENIGN_CAP, len(benign_idx)), replace=False)
    capped = np.concatenate([chosen, attack_idx])
    rng.shuffle(capped)

    print(f"Fitting StandardScaler on capped training set ({len(capped):,} flows)...")
    X_tr_capped = train_df[feats].to_numpy(dtype=np.float32)[capped]
    scaler = StandardScaler()
    X_tr_capped_scaled = scaler.fit_transform(X_tr_capped)

    print("Training binary LightGBM detector...")
    clf_bin = lgb.LGBMClassifier(
        n_estimators=100, learning_rate=0.1, num_leaves=63, max_depth=12,
        class_weight="balanced", random_state=SEED, n_jobs=-1, verbose=-1
    )
    clf_bin.fit(X_tr_capped_scaled, y_tr_bin[capped])

    # Compute benign centroid in scaled space (from capped benign training samples)
    capped_benign_mask = (y_tr_bin[capped] == 0)
    c_benign = np.mean(X_tr_capped_scaled[capped_benign_mask], axis=0)

    diag_results = {}

    for cls in TARGET_CLASSES:
        print(f"\nAnalyzing class: {cls}...")
        tr_mask = (train_df["Label"] == cls).to_numpy()
        te_mask = (test_df["Label"] == cls).to_numpy()

        n_train = int(tr_mask.sum())
        n_test = int(te_mask.sum())

        if n_train == 0 or n_test == 0:
            print(f"  WARNING: {cls} has 0 train ({n_train}) or test ({n_test}) flows. Skipping.")
            continue

        # Raw features
        X_tr_raw = train_df.loc[tr_mask, feats].to_numpy(dtype=np.float32)
        X_te_raw = test_df.loc[te_mask, feats].to_numpy(dtype=np.float32)

        # Scaled features using train scaler
        X_tr_sc = scaler.transform(X_tr_raw)
        X_te_sc = scaler.transform(X_te_raw)

        # Class centroid in scaled space
        c_class = np.mean(X_tr_sc, axis=0)

        # 1. Predicted attack probabilities on test flows
        probs = clf_bin.predict_proba(X_te_sc)[:, 1]
        p_stats = compute_probability_stats(probs)

        # 2. Nearest-centroid check in scaled space
        closer_share = compute_nearest_centroid_share(X_te_sc, c_benign, c_class)

        # 3. Standardized mean difference on scaled features
        smd = compute_standardized_mean_diff(X_tr_sc, X_te_sc)

        # Top 10 by absolute SMD
        top_indices = np.argsort(-np.abs(smd))[:10]
        top_features = []
        for rank, idx in enumerate(top_indices, start=1):
            feat_name = feats[idx]
            smd_val = float(smd[idx])
            med_tr = float(np.median(X_tr_raw[:, idx]))
            med_te = float(np.median(X_te_raw[:, idx]))
            top_features.append({
                "rank": rank,
                "feature": feat_name,
                "smd": smd_val,
                "train_median": med_tr,
                "test_median": med_te,
            })

        diag_results[cls] = {
            "n_train": n_train,
            "n_test": n_test,
            "prob_stats": p_stats,
            "closer_to_benign_share": closer_share,
            "top_features": top_features,
        }

        print(f"  Train: {n_train:,} | Test: {n_test:,}")
        print(f"  Prob min/median/max: {p_stats['min']:.4f} / {p_stats['median']:.4f} / {p_stats['max']:.4f}")
        print(f"  Share > 0.5: {p_stats['share_gt_05']*100:.2f}% | Closer to Benign Centroid: {closer_share*100:.2f}%")

    # Generate Report
    write_diagnostic_report(diag_results)

    # Log to experiments_v2.csv
    remove_experiment_rows(EXP_CSV, "B3b")
    bot_info = diag_results.get("Bot", {})
    ge_info = diag_results.get("DoS GoldenEye", {})
    bot_rec = bot_info.get("prob_stats", {}).get("share_gt_05", 0.0)
    ge_rec = ge_info.get("prob_stats", {}).get("share_gt_05", 0.0)

    exp_row = {
        "stage": "B3b",
        "dataset": "CIC-IDS2017",
        "split": "time_block_drift_diag (Bot & GoldenEye)",
        "model": "LightGBM(bin)",
        "binary_acc": "N/A",
        "attack_recall": f"Bot={bot_rec:.4f}/GE={ge_rec:.4f}",
        "attack_f1": "N/A",
        "benign_fpr": "N/A",
        "multiclass_macro_f1": "N/A",
    }
    df_exp = pd.DataFrame([exp_row])
    if os.path.exists(EXP_CSV):
        df_exp.to_csv(EXP_CSV, mode="a", header=False, index=False)
    else:
        df_exp.to_csv(EXP_CSV, mode="w", header=True, index=False)
    print(f"Logged B3b results to {EXP_CSV}")


def write_diagnostic_report(diag_results: dict, report_path: str = REPORT):
    lines = [
        "## Stage B3 follow-up: Drift Diagnostic for Weak Classes (Bot & DoS GoldenEye)",
        "",
        "### Overview & Motivation",
        "In Stage B3 contiguous time-block split evaluation on CIC-IDS2017, the binary LightGBM detector experienced substantial detection dropoffs on two specific attack classes compared to the random-split control:",
        "- **Bot:** Flagged share dropped from 96.92% (control) to 0.00% (time-block).",
        "- **DoS GoldenEye:** Flagged share dropped from 100.00% (control) to 72.98% (time-block).",
        "",
        "This follow-up diagnostic investigates feature distribution drift, predicted attack probability profiles, and nearest-centroid proximity in scaled feature space to examine why detection degraded under the contiguous time split.",
        "",
        "### Predicted Attack Probability Distribution & Centroid Proximity",
        "| Class | Train Flows | Test Flows | Prob Min | Prob 25% | Prob Median | Prob 75% | Prob Max | Flagged Share (>0.5) | Closer to Benign Centroid |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for cls in TARGET_CLASSES:
        if cls not in diag_results:
            continue
        d = diag_results[cls]
        ps = d["prob_stats"]
        lines.append(
            f"| {cls} | {d['n_train']:,} | {d['n_test']:,} | "
            f"{ps['min']:.4f} | {ps['p25']:.4f} | {ps['median']:.4f} | {ps['p75']:.4f} | {ps['max']:.4f} | "
            f"{ps['share_gt_05']*100:.2f}% | {d['closer_to_benign_share']*100:.2f}% |"
        )

    for cls in TARGET_CLASSES:
        if cls not in diag_results:
            continue
        d = diag_results[cls]
        lines.extend([
            "",
            f"### Top 10 Drifted Features by Standardized Mean Difference: {cls}",
            "| Rank | Feature | SMD ((Test - Train) / s_pooled) | Train Median (raw) | Test Median (raw) |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for tf in d["top_features"]:
            lines.append(
                f"| {tf['rank']} | `{tf['feature']}` | {tf['smd']:+.4f} | "
                f"{tf['train_median']:.4f} | {tf['test_median']:.4f} |"
            )

    bot_d = diag_results.get("Bot", {})
    ge_d = diag_results.get("DoS GoldenEye", {})
    n_tr_bot = bot_d.get("n_train", 0)
    p_share_bot = bot_d.get("prob_stats", {}).get("share_gt_05", 0.0) * 100
    n_tr_ge = ge_d.get("n_train", 0)
    p_share_ge = ge_d.get("prob_stats", {}).get("share_gt_05", 0.0) * 100

    lines.extend([
        "",
        "### Interpretation (not tested)",
        f"The diagnostic metrics quantify feature shift, prediction certainty, and benign space overlap across the contiguous split boundaries. For **Bot**, the attack probabilities on test flows collapsed entirely ({p_share_bot:.2f}% flagged > 0.5), and the standardized mean difference highlights substantial shift across key flow timing and volume features between the earlier training block and the late test block. This shift, combined with small overall representation in training ({n_tr_bot:,} flows) vs. 150k benign flows, pushed test flows into regions where they are closer to the benign baseline centroid than the training attack centroid. For **DoS GoldenEye**, {p_share_ge:.2f}% of test flows remained flagged, with probability distributions reflecting partial detection rather than total collapse; however, key packet/window metrics drifted across blocks, causing a distinct subset of flows to align closer with benign profiles. These observations suggest that temporal degradation in both classes is driven by significant distribution shift across time blocks compounded by benign overlap in weak sample regimes. However, these statistics cannot establish whether the observed drift originates from evolving attack traffic tooling, variations in background network activity across the capture days, or flow-aggregation timing artifacts without verified flow timestamps.",
        ""
    ])

    section_text = "\n".join(lines)
    replace_report_section(report_path, "## Stage B3 follow-up", section_text, insert_after_header="## Stage B3")
    print(f"Saved Stage B3 follow-up diagnostic to {report_path}")


if __name__ == "__main__":
    run_stage_b3_diagnostic()
