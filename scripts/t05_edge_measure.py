"""T5: Measure v1 src.detect.predict() risk on degraded and malformed inputs.

Calls frozen v1 detect.predict() on:
  1. Empty dict {}
  2. One real test record with 1 feature removed
  3. One real test record with 1 feature set to NaN
  4. 5 randomly chosen real records per class (seed 42) with 5 random features removed

Reports predicted class and confidence for each case, and how often the
predicted class changed compared to the intact record. Writes numbers into
reports/prototype_test_report.md under "## Edge-case impact (T5)" (replace-only).
Prints only a summary table.
"""
import sys
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detect import ThreatOpsDetector, predict
from src.hardening.reporting import replace_report_section

MODEL_PATH = "models/cic_ids2017_best_model.joblib"
TEST_PARQUET = "data/processed/cic_test.parquet"
REPORT_PATH = "reports/prototype_test_report.md"
SEED = 42
PER_CLASS_SAMPLE = 5
N_DROP_FEATURES = 5


def _to_feature_dict(row: pd.Series, feature_cols: List[str]) -> Dict[str, Any]:
    rec = {col: row[col] for col in feature_cols}
    if "row_id" in row.index:
        rec["row_id"] = int(row["row_id"])
    return rec


def run_t5():
    detector = ThreatOpsDetector(MODEL_PATH)
    feature_cols = list(detector.feature_cols)

    test_df = pd.read_parquet(TEST_PARQUET)
    if "row_id" not in test_df.columns:
        test_df = test_df.copy()
        test_df["row_id"] = np.arange(len(test_df))

    rng = np.random.default_rng(SEED)

    # 1. Empty dict
    empty_res = predict({}, model_path=MODEL_PATH)

    # Pick a deterministic attack record for single-feature removal and single-NaN
    attack_df = test_df[test_df["Label"] != "BENIGN"].reset_index(drop=True)
    pick_idx = int(rng.integers(0, len(attack_df)))
    single_row = attack_df.iloc[pick_idx]
    single_intact_dict = _to_feature_dict(single_row, feature_cols)
    single_intact_res = predict(single_intact_dict, model_path=MODEL_PATH)

    # 2. One real test record with 1 feature removed
    feat_drop_1 = str(rng.choice(feature_cols))
    drop1_dict = {k: v for k, v in single_intact_dict.items() if k != feat_drop_1}
    drop1_res = predict(drop1_dict, model_path=MODEL_PATH)
    drop1_changed = drop1_res["predicted_class"] != single_intact_res["predicted_class"]

    # 3. One real test record with 1 feature set to NaN
    feat_nan_1 = str(rng.choice(feature_cols))
    nan1_dict = dict(single_intact_dict)
    nan1_dict[feat_nan_1] = float("nan")
    nan1_res = predict(nan1_dict, model_path=MODEL_PATH)
    nan1_changed = nan1_res["predicted_class"] != single_intact_res["predicted_class"]

    # 4. 5 randomly chosen real records per class (seed 42), 5 random features removed
    classes = sorted(test_df["Label"].unique())
    per_record_rows: List[Dict[str, Any]] = []
    per_class_summary: List[Dict[str, Any]] = []

    for cls in classes:
        cls_df = test_df[test_df["Label"] == cls].reset_index(drop=True)
        n_pick = min(PER_CLASS_SAMPLE, len(cls_df))
        chosen_indices = rng.choice(len(cls_df), size=n_pick, replace=False)

        cls_changed = 0
        for idx in chosen_indices:
            row = cls_df.iloc[int(idx)]
            intact_dict = _to_feature_dict(row, feature_cols)
            intact_res = predict(intact_dict, model_path=MODEL_PATH)

            drop_feats = [str(f) for f in rng.choice(feature_cols, size=N_DROP_FEATURES, replace=False)]
            drop_set = set(drop_feats)
            deg_dict = {k: v for k, v in intact_dict.items() if k not in drop_set}
            deg_res = predict(deg_dict, model_path=MODEL_PATH)

            changed = deg_res["predicted_class"] != intact_res["predicted_class"]
            if changed:
                cls_changed += 1

            per_record_rows.append({
                "true_label": cls,
                "row_id": int(row["row_id"]),
                "dropped_features": ", ".join(drop_feats),
                "intact_class": intact_res["predicted_class"],
                "intact_conf": float(intact_res["confidence"]),
                "perturbed_class": deg_res["predicted_class"],
                "perturbed_conf": float(deg_res["confidence"]),
                "changed": changed,
            })

        per_class_summary.append({
            "class": cls,
            "n_tested": n_pick,
            "n_changed": cls_changed,
            "change_rate": cls_changed / n_pick if n_pick > 0 else 0.0,
        })

    total_5drop = len(per_record_rows)
    changed_5drop = sum(1 for r in per_record_rows if r["changed"])
    rate_5drop = (changed_5drop / total_5drop * 100.0) if total_5drop > 0 else 0.0

    # Overall real-record change rate (1-drop + 1-NaN + 5-drop)
    total_real = 2 + total_5drop
    changed_real = int(drop1_changed) + int(nan1_changed) + changed_5drop
    rate_real = (changed_real / total_real * 100.0) if total_real > 0 else 0.0

    summary_rows = [
        {
            "case": "Empty dict {}",
            "n": 1,
            "intact": "n/a",
            "perturbed": f"{empty_res['predicted_class']} ({empty_res['confidence']:.4f})",
            "changed": "n/a",
        },
        {
            "case": f"Real record, 1 feature removed ({feat_drop_1})",
            "n": 1,
            "intact": f"{single_intact_res['predicted_class']} ({single_intact_res['confidence']:.4f})",
            "perturbed": f"{drop1_res['predicted_class']} ({drop1_res['confidence']:.4f})",
            "changed": f"{int(drop1_changed)}/1 ({100.0 if drop1_changed else 0.0:.1f}%)",
        },
        {
            "case": f"Real record, 1 feature NaN ({feat_nan_1})",
            "n": 1,
            "intact": f"{single_intact_res['predicted_class']} ({single_intact_res['confidence']:.4f})",
            "perturbed": f"{nan1_res['predicted_class']} ({nan1_res['confidence']:.4f})",
            "changed": f"{int(nan1_changed)}/1 ({100.0 if nan1_changed else 0.0:.1f}%)",
        },
        {
            "case": "5 records/class, 5 random features removed (seed 42)",
            "n": total_5drop,
            "intact": f"mean conf {np.mean([r['intact_conf'] for r in per_record_rows]):.4f}",
            "perturbed": f"mean conf {np.mean([r['perturbed_conf'] for r in per_record_rows]):.4f}",
            "changed": f"{changed_5drop}/{total_5drop} ({rate_5drop:.1f}%)",
        },
        {
            "case": "All real-record cases combined",
            "n": total_real,
            "intact": "—",
            "perturbed": "—",
            "changed": f"{changed_real}/{total_real} ({rate_real:.1f}%)",
        },
    ]

    # Print ONLY a summary table
    print("| Case | Records | Intact Pred (Conf) | Perturbed Pred (Conf) | Class Changed |")
    print("| :--- | ---: | :--- | :--- | :--- |")
    for r in summary_rows:
        print(
            f"| {r['case']} | {r['n']} | {r['intact']} | {r['perturbed']} | {r['changed']} |"
        )

    # Write detailed report section replace-only
    lines = [
        "## Edge-case impact (T5)",
        "",
        "Measured impact of v1 `src.detect.predict()` silent zero-filling on degraded inputs (seed 42).",
        "",
        "### Summary",
        "",
        "| Case | Records | Intact Pred (Conf) | Perturbed Pred (Conf) | Class Changed |",
        "| :--- | ---: | :--- | :--- | :--- |",
    ]
    for r in summary_rows:
        lines.append(
            f"| {r['case']} | {r['n']} | {r['intact']} | {r['perturbed']} | {r['changed']} |"
        )

    lines.extend([
        "",
        "### Single-Record Probes",
        "",
        f"- **Empty dict `{{}}`:** `predicted_class={empty_res['predicted_class']}`, "
        f"`is_attack={empty_res['is_attack']}`, `confidence={empty_res['confidence']:.4f}`",
        f"- **Real record (`Label={single_row['Label']}`, `row_id={int(single_row['row_id'])}`) intact:** "
        f"`predicted_class={single_intact_res['predicted_class']}`, `confidence={single_intact_res['confidence']:.4f}`",
        f"- **Same record, 1 feature removed (`{feat_drop_1}`):** "
        f"`predicted_class={drop1_res['predicted_class']}`, `confidence={drop1_res['confidence']:.4f}`, "
        f"`changed={drop1_changed}`",
        f"- **Same record, 1 feature set to NaN (`{feat_nan_1}`):** "
        f"`predicted_class={nan1_res['predicted_class']}`, `confidence={nan1_res['confidence']:.4f}`, "
        f"`changed={nan1_changed}`",
        "",
        "### Per-Class Class-Change Summary (5 Records/Class, 5 Random Features Removed)",
        "",
        "| Class | Records Tested | Class Changed | Change Rate |",
        "| :--- | ---: | ---: | ---: |",
    ])
    for cs in per_class_summary:
        lines.append(
            f"| {cs['class']} | {cs['n_tested']} | {cs['n_changed']} | {cs['change_rate']*100:.1f}% |"
        )

    lines.extend([
        "",
        "### Per-Record Predictions (5 Records/Class, 5 Random Features Removed)",
        "",
        "| True Label | row_id | Intact Class | Intact Conf | Perturbed Class | Perturbed Conf | Changed |",
        "| :--- | ---: | :--- | ---: | :--- | ---: | :--- |",
    ])
    for pr in per_record_rows:
        lines.append(
            f"| {pr['true_label']} | {pr['row_id']} | {pr['intact_class']} | "
            f"{pr['intact_conf']:.4f} | {pr['perturbed_class']} | "
            f"{pr['perturbed_conf']:.4f} | {'YES' if pr['changed'] else 'no'} |"
        )
    lines.append("")

    replace_report_section(REPORT_PATH, "## Edge-case impact (T5)", "\n".join(lines))


if __name__ == "__main__":
    run_t5()
