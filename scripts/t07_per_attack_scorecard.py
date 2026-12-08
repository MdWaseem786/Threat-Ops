"""T7 per-attack scorecard: existing results, v1 test measurement, and optional CV."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler

from src.hardening.scorecard import (
    PART_A_CLASSES,
    PART_C_CLASSES,
    _format_share,
    _parse_csv,
    read_part_a,
    threshold_from_validation,
    wilson_interval,
    write_scorecard_report,
)


MODEL_PATH = "models/cic_ids2017_binary_model.joblib"
TRAIN_PATH = "data/processed/cic_train.parquet"
VAL_PATH = "data/processed/cic_val.parquet"
TEST_PATH = "data/processed/cic_test.parquet"
CLEANED_PATH = "data/processed/cic_ids2017_cleaned.parquet"
RESULTS_PATH = "reports/t07_scorecard.csv"
REPORT_PATH = "reports/prototype_test_report.md"
SEED = 42
TARGET_FPRS = ((0.001, "0_1pct"), (0.005, "0_5pct"), (0.01, "1pct"))


def _attack_scores(bundle, frame: pd.DataFrame) -> np.ndarray:
    x = bundle["scaler"].transform(frame[bundle["feature_cols"]].to_numpy())
    model = bundle["model"]
    probabilities = model.predict_proba(x)
    class_names = list(bundle.get("class_names", model.classes_))
    attack_column = class_names.index("ATTACK") if "ATTACK" in class_names else 1
    return probabilities[:, attack_column]


def run_ab() -> pd.DataFrame:
    """Read Part A artifacts and measure Part B on the frozen v1 split/model."""
    part_a = read_part_a(
        "reports/results.md", "reports/t01_results.csv",
        "reports/b05_unseen_results.csv", "reports/hardening_results.md",
    )
    bundle = joblib.load(MODEL_PATH)
    val_df = pd.read_parquet(VAL_PATH)
    test_df = pd.read_parquet(TEST_PATH)

    val_scores = _attack_scores(bundle, val_df)
    val_benign_scores = val_scores[val_df["Label"].to_numpy() == "BENIGN"]
    thresholds = {
        label: threshold_from_validation(val_benign_scores, target)
        for target, label in TARGET_FPRS
    }
    test_scores = _attack_scores(bundle, test_df)
    test_labels = test_df["Label"].to_numpy()
    benign_mask = test_labels == "BENIGN"

    part_b = []
    for attack_class in sorted(set(test_labels) - {"BENIGN"}):
        mask = test_labels == attack_class
        n = int(mask.sum())
        if n < 100:
            continue
        y_true = np.concatenate([np.zeros(int(benign_mask.sum()), dtype=np.uint8), np.ones(n, dtype=np.uint8)])
        class_scores = np.concatenate([test_scores[benign_mask], test_scores[mask]])
        row = {
            "class": attack_class,
            "test_flows": n,
            "auroc_vs_benign": f"{roc_auc_score(y_true, class_scores):.6f}",
        }
        for target, label in TARGET_FPRS:
            threshold = thresholds[label]
            flagged = int(np.count_nonzero(test_scores[mask] >= threshold))
            row[f"threshold_{label}"] = f"{threshold:.8f}"
            row[f"flagged_{label}_wilson"] = _format_share(flagged, n)
        part_b.append(row)

    columns = [
        "class", "v1_precision", "v1_recall", "v1_f1", "v1_test_support",
        "t1_flagged_share", "t1_correct_class_share", "t1_verdict",
        "b5_detection_at_0_1pct", "b3_control_flagged", "b3_time_block_flagged",
        "test_flows", "auroc_vs_benign", "threshold_0_1pct", "flagged_0_1pct_wilson",
        "threshold_0_5pct", "flagged_0_5pct_wilson", "threshold_1pct", "flagged_1pct_wilson",
        "cv_fold_1", "cv_fold_2", "cv_fold_3", "cv_fold_4", "cv_fold_5", "cv_total", "cv_wilson_95",
    ]
    a_by_class = {row["class"]: row for row in part_a}
    b_by_class = {row["class"]: row for row in part_b}
    cv_existing = _parse_csv(RESULTS_PATH, "class")
    all_classes = list(PART_A_CLASSES)
    for class_name in b_by_class:
        if class_name not in all_classes:
            all_classes.append(class_name)
    rows = []
    for class_name in all_classes:
        row = {key: "" for key in columns}
        row.update(a_by_class.get(class_name, {"class": class_name}))
        row.update(b_by_class.get(class_name, {}))
        prior = cv_existing.get(class_name, {})
        for key in columns:
            if key.startswith("cv_") and prior.get(key):
                row[key] = prior[key]
        row["class"] = class_name
        rows.append(row)
    frame = pd.DataFrame(rows, columns=columns)
    Path("reports").mkdir(exist_ok=True)
    frame.to_csv(RESULTS_PATH, index=False, encoding="utf-8")

    cv_rows = _cv_rows_from_frame(frame)
    write_scorecard_report(REPORT_PATH, part_a, part_b, cv_rows)
    print(f"Saved {RESULTS_PATH}")
    print(f"Updated {REPORT_PATH} (T7 section only)")
    print(f"Measured Part B for {len(part_b)} attack classes with at least 100 test flows.")
    for target, label in TARGET_FPRS:
        print(f"Validation benign threshold at FPR <= {target:g}: {thresholds[label]:.8f}")
    return frame


def _cv_rows_from_frame(frame: pd.DataFrame) -> list[dict[str, str]]:
    keyed = {row["class"]: row for _, row in frame.iterrows()}
    output = []
    for attack_class in PART_C_CLASSES:
        row = keyed.get(attack_class)
        if row is None or not row.get("cv_total", ""):
            continue
        output.append({
            "class": attack_class,
            "fold_1": row["cv_fold_1"], "fold_2": row["cv_fold_2"],
            "fold_3": row["cv_fold_3"], "fold_4": row["cv_fold_4"],
            "fold_5": row["cv_fold_5"], "total": row["cv_total"],
            "wilson_95": row["cv_wilson_95"],
        })
    return output


def _validation_scores(scaler, model, bundle, frame: pd.DataFrame, indices: np.ndarray, batch_size: int = 100_000) -> tuple[np.ndarray, np.ndarray]:
    """Score fold rows in batches; return binary labels and attack probabilities."""
    features = bundle["feature_cols"]
    classes = list(model.classes_)
    attack_column = classes.index(1) if 1 in classes else classes.index("ATTACK")
    score_parts = []
    for start in range(0, len(indices), batch_size):
        batch_idx = indices[start:start + batch_size]
        batch = frame.iloc[batch_idx]
        x = scaler.transform(batch[features].to_numpy())
        score_parts.append(model.predict_proba(x)[:, attack_column])
    return frame.iloc[indices]["is_attack"].to_numpy(), np.concatenate(score_parts)


def run_cv() -> pd.DataFrame:
    """Run the user-requested five-fold tiny-class CV; do not invoke by default."""
    bundle = joblib.load(MODEL_PATH)
    features = bundle["feature_cols"]
    frame = pd.read_parquet(CLEANED_PATH, columns=features + ["Label", "is_attack"])
    labels = frame["Label"].to_numpy()
    y = frame["is_attack"].to_numpy(dtype=np.uint8)
    splitter = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    counts = {name: [] for name in PART_C_CLASSES}
    total_n = {name: 0 for name in PART_C_CLASSES}
    total_k = {name: 0 for name in PART_C_CLASSES}

    params = {
        "objective": "binary", "boosting_type": "gbdt", "n_estimators": 100,
        "learning_rate": 0.1, "num_leaves": 63, "max_depth": 12,
        "class_weight": "balanced", "subsample": 0.8, "colsample_bytree": 0.8,
        "random_state": SEED, "seed": SEED,
        "deterministic": True, "force_row_wise": True, "n_jobs": 4,
        "verbosity": -1,
    }
    for fold, (train_idx, val_idx) in enumerate(splitter.split(np.zeros(len(labels)), labels), start=1):
        benign_train = train_idx[y[train_idx] == 0]
        attack_train = train_idx[y[train_idx] == 1]
        if len(benign_train) > 150_000:
            rng = np.random.default_rng(SEED)
            benign_train = rng.choice(benign_train, size=150_000, replace=False)
        sampled_train = np.concatenate([benign_train, attack_train])
        fold_scaler = StandardScaler()
        x_train = fold_scaler.fit_transform(frame.iloc[sampled_train][features].to_numpy())
        model = LGBMClassifier(**params)
        model.fit(x_train, y[sampled_train])
        fold_labels, fold_scores = _validation_scores(fold_scaler, model, bundle, frame, val_idx)
        benign_scores = fold_scores[fold_labels == 0]
        threshold = threshold_from_validation(benign_scores, 0.001)
        fold_names = labels[val_idx]
        for attack_class in PART_C_CLASSES:
            mask = fold_names == attack_class
            n = int(mask.sum())
            k = int(np.count_nonzero(fold_scores[mask] >= threshold))
            counts[attack_class].append(f"{k}/{n}")
            total_n[attack_class] += n
            total_k[attack_class] += k
        print(f"Completed fold {fold}/5")

    existing = _parse_csv(RESULTS_PATH, "class")
    cv_rows = []
    for attack_class in PART_C_CLASSES:
        n = total_n[attack_class]
        k = total_k[attack_class]
        lo, hi = wilson_interval(k, n)
        cv_rows.append({
            "class": attack_class,
            "fold_1": counts[attack_class][0], "fold_2": counts[attack_class][1],
            "fold_3": counts[attack_class][2], "fold_4": counts[attack_class][3],
            "fold_5": counts[attack_class][4], "total": f"{k}/{n}",
            "wilson_95": f"[{100*lo:.2f}%, {100*hi:.2f}%]",
        })
        existing.setdefault(attack_class, {"class": attack_class})
        for fold in range(1, 6):
            existing[attack_class][f"cv_fold_{fold}"] = counts[attack_class][fold - 1]
        existing[attack_class]["cv_total"] = f"{k}/{n}"
        existing[attack_class]["cv_wilson_95"] = f"[{100*lo:.2f}%, {100*hi:.2f}%]"

    output_columns = [
        "class", "v1_precision", "v1_recall", "v1_f1", "v1_test_support",
        "t1_flagged_share", "t1_correct_class_share", "t1_verdict", "b5_detection_at_0_1pct",
        "b3_control_flagged", "b3_time_block_flagged", "test_flows", "auroc_vs_benign",
        "threshold_0_1pct", "flagged_0_1pct_wilson", "threshold_0_5pct", "flagged_0_5pct_wilson",
        "threshold_1pct", "flagged_1pct_wilson", "cv_fold_1", "cv_fold_2", "cv_fold_3",
        "cv_fold_4", "cv_fold_5", "cv_total", "cv_wilson_95",
    ]
    pd.DataFrame(list(existing.values())).reindex(columns=output_columns).to_csv(RESULTS_PATH, index=False, encoding="utf-8")
    part_a = read_part_a("reports/results.md", "reports/t01_results.csv", "reports/b05_unseen_results.csv", "reports/hardening_results.md")
    existing_frame = pd.read_csv(RESULTS_PATH, dtype=str, keep_default_na=False)
    part_b = existing_frame[existing_frame["auroc_vs_benign"].ne("")].to_dict("records")
    write_scorecard_report(REPORT_PATH, part_a, part_b, cv_rows)
    print(f"Saved Part C counts to {RESULTS_PATH}")
    print(f"Updated {REPORT_PATH} (T7 section only)")
    return pd.DataFrame(cv_rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--part", choices=("ab", "cv"), default="ab", help="ab: read A and measure B; cv: run Part C (long-running)")
    args = parser.parse_args()
    if args.part == "ab":
        run_ab()
    else:
        run_cv()
