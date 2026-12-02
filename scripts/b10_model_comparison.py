"""Stage B10 (reduced): Model comparison & report cards on CIC-IDS2017 only.

Compares LightGBM, RandomForest, ExtraTrees, and MLPClassifier on the v1
CIC-IDS2017 train/val/test splits (150k benign + all attack training cap,
seed 42, same feature selection and scaler as scripts/04_train_model.py).

Generates report cards under reports/model_cards_v2/cic_<model>_<task>/,
writes reports/model_comparison.md, and updates "## Stage B10" (replace-only)
in reports/hardening_results.md. Does NOT modify or replace frozen v1 models.
"""
import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import load_config
from src.features import drop_correlated_features, fit_transform_scaler, get_feature_columns
from src.hardening.modelcards import (
    MODEL_ORDER,
    TIE_TOL_MACRO_F1,
    build_model,
    fit_model,
    generate_model_card,
    select_winner,
)
from src.hardening.reporting import remove_experiment_rows, replace_report_section

SEED = 42
BENIGN_CAP = 150_000
N_JOBS = 4
CARDS_ROOT = Path("reports/model_cards_v2")
COMP_MD = "reports/model_comparison.md"
HARDENING_MD = "reports/hardening_results.md"
EXP_CSV = "reports/experiments_v2.csv"


def _build_section_markdown(
    model_rows: List[Dict[str, Any]],
    winner_info: Dict[str, Any],
    rarest_classes: List[str],
    n_train_capped: int,
    n_val: int,
    n_test: int,
    n_features: int,
) -> str:
    """Build markdown section shared by reports/model_comparison.md and Stage B10."""
    lines = [
        "## Stage B10: Reduced Model Comparison & Report Cards (CIC-IDS2017)",
        "",
        "### Protocol & Selection Rule",
        f"- **Dataset & Splits:** Same v1 CIC-IDS2017 splits (capped train: {n_train_capped:,} rows [150,000 benign + all attacks]; val: {n_val:,}; untouched test: {n_test:,}), {n_features} non-collinear flow features, `StandardScaler` fit on full train split.",
        f"- **Deterministic Settings:** Seed {SEED}; LightGBM (`deterministic=True`, `force_row_wise=True`, `n_jobs={N_JOBS}`); RandomForest & ExtraTrees (`n_jobs={N_JOBS}`); MLP (`early_stopping=True`).",
        "- **Threshold Policy:** Low-FPR threshold $\\tau_{0.1\\%}$ is calibrated strictly on validation benign scores (`find_threshold_for_fpr`); the test set is never used for any tuning or threshold choice.",
        f"- **Selection Rule (fixed in advance):** Highest multiclass Macro-F1 (over classes present in the test split); ties within **0.2 F1 points** ({TIE_TOL_MACRO_F1:.3f}) go to the faster model (lower `n_jobs=1` multiclass latency).",
        f"- **Report Cards:** `reports/model_cards_v2/cic_<model>_<task>/` (counts & normalized confusion matrices, per-class CSV/PNG, PR & ROC curves, training/learning curves, top-20 feature importances, size, and `n_jobs=1` single-row latency).",
        "",
        "### Model Comparison (CIC-IDS2017 Untouched Test Split)",
        "",
        "| Model | $\\tau_{0.1\\%}$ (Val) | Bin F1 (@0.1%) | Recall (@0.1%) | FPR (@0.1%) | Bin F1 (@0.5) | Recall (@0.5) | FPR (@0.5) | Multi Macro-F1 | Rarest-Class Recall | Latency (Bin / Multi, ms) | Size (Bin / Multi, MB) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: |",
    ]

    for r in model_rows:
        rare_str = ", ".join(
            f"{c}: {r['rarest_class_recall'][c]*100:.1f}%"
            for c in rarest_classes
            if c in r["rarest_class_recall"]
        ) or "—"
        v = r["val_01"]
        d = r["def_05"]
        lines.append(
            f"| `{r['model']}` | {r['tau_01']:.5f} | **{v['f1']:.4f}** | {v['recall']*100:.2f}% | {v['fpr']*100:.3f}% | "
            f"{d['f1']:.4f} | {d['recall']*100:.2f}% | {d['fpr']*100:.3f}% | "
            f"**{r['macro_f1']:.4f}** | {rare_str} | "
            f"{r['bin_latency_ms']:.3f} / {r['multi_latency_ms']:.3f} | "
            f"{r['bin_size_mb']:.2f} / {r['multi_size_mb']:.2f} |"
        )

    tied_note = (
        f" (tie within 0.2 F1 points among {winner_info['tied_models']}, broken by lowest multiclass latency)"
        if winner_info["tie_broken_by_speed"]
        else " (sole highest Macro-F1 outside 0.2-point tie band)"
    )
    lines.extend([
        "",
        "### Winner & Deployment Status",
        f"- **Selected Winner (by pre-specified rule):** **`{winner_info['winner_model']}`** "
        f"(Multiclass Macro-F1 = **{winner_info['winner_macro_f1']:.4f}**, multiclass `n_jobs=1` latency = **{winner_info['winner_multi_latency_ms']:.3f} ms**){tied_note}.",
        "- **Scope Caveat:** This winner is a result on **one dataset (CIC-IDS2017), one seed (42), and one capped training sample**.",
        "- **Frozen v1 Models Retained:** The frozen v1 models (`models/cic_ids2017_binary_model.joblib` and `models/cic_ids2017_best_model.joblib`) are **not replaced**.",
        "",
    ])
    return "\n".join(lines)


def _stratified_cap_indices(
    y_multi: np.ndarray,
    max_rows: int,
    rng: np.random.Generator,
) -> np.ndarray:
    """Select up to max_rows stratified across multiclass labels (keeping >=2 per class where available)."""
    classes, counts = np.unique(y_multi, return_counts=True)
    n_total = len(y_multi)
    if max_rows >= n_total:
        idx = np.arange(n_total)
        rng.shuffle(idx)
        return idx

    alloc: Dict[int, int] = {}
    for c, cnt in zip(classes, counts):
        min_keep = min(int(cnt), 2)
        prop = int(round(max_rows * int(cnt) / n_total))
        alloc[int(c)] = min(int(cnt), max(min_keep, prop))

    diff = max_rows - sum(alloc.values())
    by_size = sorted(alloc.keys(), key=lambda c: (-alloc[c], c))
    i = 0
    while diff != 0 and i < len(by_size) * 10:
        c = by_size[i % len(by_size)]
        cnt = int(counts[list(classes).index(c)])
        if diff > 0 and alloc[c] < cnt:
            alloc[c] += 1
            diff -= 1
        elif diff < 0 and alloc[c] > min(cnt, 2):
            alloc[c] -= 1
            diff += 1
        i += 1

    parts = [
        rng.choice(np.where(y_multi == c)[0], size=n_take, replace=False)
        for c, n_take in alloc.items()
    ]
    out = np.concatenate(parts)
    rng.shuffle(out)
    return out


def run_stage_b10(max_train_rows: Optional[int] = None) -> None:
    _ = load_config()
    print("=" * 70)
    print("STAGE B10 (REDUCED): CIC-IDS2017 MODEL COMPARISON & REPORT CARDS")
    print("=" * 70)

    train_df = pd.read_parquet("data/processed/cic_train.parquet")
    val_df = pd.read_parquet("data/processed/cic_val.parquet")
    test_df = pd.read_parquet("data/processed/cic_test.parquet")

    feature_cols = get_feature_columns(train_df, include_dest_port=False)
    retained_feats, dropped_feats = drop_correlated_features(train_df, feature_cols, threshold=0.95)
    print(f"Features: {len(retained_feats)} retained ({len(dropped_feats)} dropped)")

    X_tr_fs, X_val_fs, X_te_fs, scaler_fs = fit_transform_scaler(
        train_df, val_df, test_df, retained_feats
    )

    y_tr_bin_full = train_df["is_attack"].values.astype(int)
    y_val_bin = val_df["is_attack"].values.astype(int)
    y_te_bin = test_df["is_attack"].values.astype(int)

    le = LabelEncoder()
    y_tr_multi_full = le.fit_transform(train_df["Label"].values)
    y_val_multi = le.transform(val_df["Label"].values)
    y_te_multi = le.transform(test_df["Label"].values)
    multi_class_names = list(le.classes_)
    bin_class_names = ["BENIGN", "ATTACK"]

    # Rarest attack classes present in test split (< 500 test flows), ordered smallest first
    test_counts = test_df["Label"].value_counts().to_dict()
    rarest_classes = sorted(
        [c for c, cnt in test_counts.items() if c != "BENIGN" and cnt < 500],
        key=lambda c: test_counts[c],
    )
    print(f"Rarest test classes (<500 flows): {[(c, test_counts[c]) for c in rarest_classes]}")

    # Capped training sample: 150,000 benign + all attack rows (seed 42), optional --max-train-rows cap
    rng = np.random.default_rng(SEED)
    benign_idx = np.where(y_tr_bin_full == 0)[0]
    attack_idx = np.where(y_tr_bin_full == 1)[0]
    sampled_benign = rng.choice(benign_idx, size=min(BENIGN_CAP, len(benign_idx)), replace=False)
    train_idx = np.concatenate([sampled_benign, attack_idx])
    rng.shuffle(train_idx)

    if max_train_rows is not None and len(train_idx) > max_train_rows:
        sub_pos = _stratified_cap_indices(y_tr_multi_full[train_idx], max_train_rows, rng)
        train_idx = train_idx[sub_pos]
        print(f"Applied --max-train-rows={max_train_rows:,} stratified cap (seed {SEED}).")

    X_tr_cap = X_tr_fs[train_idx]
    y_tr_bin_cap = y_tr_bin_full[train_idx]
    y_tr_multi_cap = y_tr_multi_full[train_idx]
    sample_raw_row = test_df[retained_feats].iloc[0].values
    n_benign_used = int(np.sum(y_tr_bin_cap == 0))
    n_attack_used = int(np.sum(y_tr_bin_cap == 1))
    print(f"Training cap: {len(X_tr_cap):,} rows ({n_benign_used:,} benign + {n_attack_used:,} attack)")

    CARDS_ROOT.mkdir(parents=True, exist_ok=True)
    remove_experiment_rows(EXP_CSV, "B10")

    model_rows: List[Dict[str, Any]] = []
    exp_rows: List[Dict[str, Any]] = []

    for model_name in MODEL_ORDER:
        print(f"\n--- {model_name}: binary ---")
        clf_bin = build_model(model_name, "binary", n_jobs=N_JOBS, seed=SEED)
        fit_model(model_name, clf_bin, X_tr_cap, y_tr_bin_cap, X_val_fs, y_val_bin, "binary")
        bin_metrics = generate_model_card(
            model_name=model_name,
            task="binary",
            clf=clf_bin,
            scaler=scaler_fs,
            feature_cols=retained_feats,
            class_names=bin_class_names,
            X_train=X_tr_cap,
            y_train=y_tr_bin_cap,
            X_val=X_val_fs,
            y_val=y_val_bin,
            X_test=X_te_fs,
            y_test=y_te_bin,
            sample_raw_row=sample_raw_row,
            cards_root=CARDS_ROOT,
            n_jobs=N_JOBS,
            seed=SEED,
        )

        print(f"--- {model_name}: multiclass ---")
        clf_multi = build_model(model_name, "multiclass", n_jobs=N_JOBS, seed=SEED)
        fit_model(model_name, clf_multi, X_tr_cap, y_tr_multi_cap, X_val_fs, y_val_multi, "multiclass")
        multi_metrics = generate_model_card(
            model_name=model_name,
            task="multiclass",
            clf=clf_multi,
            scaler=scaler_fs,
            feature_cols=retained_feats,
            class_names=multi_class_names,
            X_train=X_tr_cap,
            y_train=y_tr_multi_cap,
            X_val=X_val_fs,
            y_val=y_val_multi,
            X_test=X_te_fs,
            y_test=y_te_multi,
            sample_raw_row=sample_raw_row,
            cards_root=CARDS_ROOT,
            n_jobs=N_JOBS,
            seed=SEED,
            rarest_classes=rarest_classes,
        )

        row_summary = {
            "model": model_name,
            "tau_01": bin_metrics["threshold_01pct"],
            "val_01": bin_metrics["val_fpr_01pct"],
            "def_05": bin_metrics["default_05"],
            "macro_f1": multi_metrics["macro_f1"],
            "rarest_class_recall": multi_metrics.get("rarest_class_recall", {}),
            "bin_latency_ms": bin_metrics["latency_median_ms"],
            "multi_latency_ms": multi_metrics["latency_median_ms"],
            "bin_size_mb": bin_metrics["size_mb"],
            "multi_size_mb": multi_metrics["size_mb"],
        }
        model_rows.append(row_summary)

        v = bin_metrics["val_fpr_01pct"]
        exp_rows.append({
            "stage": "B10",
            "dataset": "CIC-IDS2017",
            "split": "v1_test (capped 150k benign train)",
            "model": model_name,
            "binary_acc": f"{v['accuracy']:.4f}",
            "attack_recall": f"{v['recall']:.4f}",
            "attack_f1": f"{v['f1']:.4f}",
            "benign_fpr": f"{v['fpr']:.4f}",
            "multiclass_macro_f1": f"{multi_metrics['macro_f1']:.4f}",
        })
        print(
            f"  {model_name}: BinF1@0.1%={v['f1']:.4f}, Recall={v['recall']*100:.2f}%, "
            f"FPR={v['fpr']*100:.3f}%, Macro-F1={multi_metrics['macro_f1']:.4f}, "
            f"Lat={multi_metrics['latency_median_ms']:.3f}ms"
        )

    winner_info = select_winner(model_rows)
    section_md = _build_section_markdown(
        model_rows=model_rows,
        winner_info=winner_info,
        rarest_classes=rarest_classes,
        n_train_capped=len(X_tr_cap),
        n_val=len(X_val_fs),
        n_test=len(X_te_fs),
        n_features=len(retained_feats),
    )

    with open(COMP_MD, "w", encoding="utf-8") as f:
        f.write("# ThreatOps CIC-IDS2017 Model Comparison (Stage B10)\n\n" + section_md)
    replace_report_section(HARDENING_MD, "## Stage B10", section_md)

    df_exp = pd.DataFrame(exp_rows)
    if os.path.exists(EXP_CSV):
        df_exp.to_csv(EXP_CSV, mode="a", header=False, index=False)
    else:
        df_exp.to_csv(EXP_CSV, mode="w", header=True, index=False)

    print(f"\nWinner: {winner_info['winner_model']} (v1 models NOT replaced).")
    print(f"Wrote {COMP_MD} and updated {HARDENING_MD} (## Stage B10).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Stage B10 (reduced): CIC-IDS2017 model comparison")
    parser.add_argument(
        "--max-train-rows",
        type=int,
        default=None,
        help="Optional cap on training rows for fast smoke runs (default: no limit beyond 150k benign cap)",
    )
    args = parser.parse_args()
    run_stage_b10(max_train_rows=args.max_train_rows)
