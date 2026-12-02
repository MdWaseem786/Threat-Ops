"""T6: Measure false-degraded rate of src.guarded_detect.guarded_predict().

Samples 5,000 clean records from the v1 test split (stratified by class,
seed 42, at most 500 per class), calls guarded_predict with ONLY the model's
own feature columns (no extra keys), and reports:
  - share returned with input_quality == "degraded" or non-empty issues,
    overall and per class
  - which issue types occurred
  - top 10 features triggering the >50 standard-deviation rule and their rates

Writes a replace-only "## Guard false-degraded rate (T6)" section into
reports/prototype_test_report.md.
"""
import argparse
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detect import ThreatOpsDetector
from src.guarded_detect import DEFAULT_MODEL_PATH, guarded_predict
from src.hardening.reporting import replace_report_section

TEST_PARQUET = "data/processed/cic_test.parquet"
REPORT_PATH = "reports/prototype_test_report.md"
SEED = 42
TARGET_TOTAL = 5000
MAX_PER_CLASS = 500
EXTREME_ISSUE_RE = re.compile(r"^extreme_value \([^)]+\): (.+?) \(z=([0-9.]+)\)$")


def _stratified_capped_sample(
    df: pd.DataFrame,
    total: int = TARGET_TOTAL,
    max_per_class: int = MAX_PER_CLASS,
    seed: int = SEED,
) -> pd.DataFrame:
    """Sample up to `total` rows stratified by Label with at most `max_per_class` each."""
    rng = np.random.default_rng(seed)
    counts = df["Label"].value_counts().to_dict()
    classes = sorted(counts.keys())

    # Cap each class at max_per_class first
    capped = {c: min(counts[c], max_per_class) for c in classes}
    total_capped = sum(capped.values())

    if total_capped <= total:
        alloc = capped
    else:
        # Preserve tiny classes (< 10 rows) and allocate remaining budget
        # proportionally to capped sizes, ensuring <= max_per_class per class.
        alloc = {}
        fixed = [c for c in classes if capped[c] < 10]
        flex = [c for c in classes if capped[c] >= 10]
        for c in fixed:
            alloc[c] = capped[c]
        rem_budget = total - sum(alloc.values())
        flex_sum = sum(capped[c] for c in flex)
        for c in flex:
            alloc[c] = max(1, int(rem_budget * capped[c] / flex_sum))
        # Adjust rounding remainder deterministically across largest flex classes
        diff = total - sum(alloc.values())
        flex_by_size = sorted(flex, key=lambda c: (-alloc[c], c))
        idx = 0
        while diff != 0:
            c = flex_by_size[idx % len(flex_by_size)]
            if diff > 0 and alloc[c] < capped[c]:
                alloc[c] += 1
                diff -= 1
            elif diff < 0 and alloc[c] > 1:
                alloc[c] -= 1
                diff += 1
            idx += 1

    parts = []
    for c in classes:
        cls_df = df[df["Label"] == c]
        n = alloc[c]
        chosen = rng.choice(len(cls_df), size=n, replace=False)
        parts.append(cls_df.iloc[chosen])

    return pd.concat(parts).reset_index(drop=True)


def run_t6(total: int = TARGET_TOTAL, max_per_class: int = MAX_PER_CLASS) -> None:
    detector = ThreatOpsDetector(DEFAULT_MODEL_PATH)
    feature_cols: List[str] = list(detector.feature_cols)

    test_df = pd.read_parquet(TEST_PARQUET)
    sample_df = _stratified_capped_sample(
        test_df, total=total, max_per_class=max_per_class, seed=SEED
    )

    n_total = len(sample_df)
    n_degraded = 0
    n_with_issues = 0
    n_flagged_either = 0
    issue_type_counts: Counter = Counter()
    extreme_feat_counts: Counter = Counter()

    per_class_stats: Dict[str, Dict[str, int]] = {}
    for cls in sorted(sample_df["Label"].unique()):
        per_class_stats[cls] = {"n": 0, "degraded": 0, "with_issues": 0, "either": 0}

    # Pre-extract raw numpy values for fast clean dict construction
    feat_matrix = sample_df[feature_cols].values
    labels = sample_df["Label"].values

    for i in range(n_total):
        cls = str(labels[i])
        row_vals = feat_matrix[i]
        record = {col: float(row_vals[j]) for j, col in enumerate(feature_cols)}

        res = guarded_predict(record, allow_missing=False, model_path=DEFAULT_MODEL_PATH)
        is_deg = res["input_quality"] == "degraded"
        issues = res["issues"]
        has_issues = len(issues) > 0
        either = is_deg or has_issues

        per_class_stats[cls]["n"] += 1
        if is_deg:
            n_degraded += 1
            per_class_stats[cls]["degraded"] += 1
        if has_issues:
            n_with_issues += 1
            per_class_stats[cls]["with_issues"] += 1
        if either:
            n_flagged_either += 1
            per_class_stats[cls]["either"] += 1

        seen_feats_this_row = set()
        for issue in issues:
            itype = issue.split(":", 1)[0].strip()
            issue_type_counts[itype] += 1
            m = EXTREME_ISSUE_RE.match(issue)
            if m:
                feat_name = m.group(1)
                if feat_name not in seen_feats_this_row:
                    extreme_feat_counts[feat_name] += 1
                    seen_feats_this_row.add(feat_name)

    deg_rate = n_degraded / n_total if n_total else 0.0
    issues_rate = n_with_issues / n_total if n_total else 0.0
    either_rate = n_flagged_either / n_total if n_total else 0.0

    print(f"T6 Guard False-Degraded Rate (n={n_total}, seed={SEED}, max_per_class={max_per_class})")
    print(f"  input_quality='degraded': {n_degraded}/{n_total} ({deg_rate*100:.2f}%)")
    print(f"  non-empty issues:         {n_with_issues}/{n_total} ({issues_rate*100:.2f}%)")
    print(f"  degraded OR issues:       {n_flagged_either}/{n_total} ({either_rate*100:.2f}%)")
    print(f"  issue types:              {dict(issue_type_counts)}")
    print(f"  top extreme features:     {extreme_feat_counts.most_common(10)}")

    # Write replace-only report section
    lines = [
        "## Guard false-degraded rate (T6)",
        "",
        f"Evaluated `src.guarded_detect.guarded_predict()` on **{n_total:,}** clean records "
        f"from `data/processed/cic_test.parquet` (stratified by class, seed {SEED}, at most "
        f"{max_per_class} per class) using only the model's {len(feature_cols)} feature columns.",
        "",
        "### Overall Summary",
        "",
        "| Metric | Count / Total | Rate |",
        "| :--- | ---: | ---: |",
        f"| `input_quality == \"degraded\"` | {n_degraded:,} / {n_total:,} | {deg_rate*100:.2f}% |",
        f"| Non-empty `issues` list | {n_with_issues:,} / {n_total:,} | {issues_rate*100:.2f}% |",
        f"| Degraded OR non-empty `issues` | {n_flagged_either:,} / {n_total:,} | {either_rate*100:.2f}% |",
        "",
        "### Issue Types Observed",
        "",
    ]

    if issue_type_counts:
        lines.extend([
            "| Issue Type | Trigger Count |",
            "| :--- | ---: |",
        ])
        for itype, cnt in issue_type_counts.most_common():
            lines.append(f"| `{itype}` | {cnt:,} |")
    else:
        lines.append("- None (0 issues triggered across all clean test records).")

    lines.extend([
        "",
        "### Per-Class Breakdown",
        "",
        "| Class | Tested | Degraded | Non-Empty Issues | Degraded or Issues Rate |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ])
    for cls in sorted(per_class_stats.keys()):
        st = per_class_stats[cls]
        rate = (st["either"] / st["n"] * 100.0) if st["n"] > 0 else 0.0
        lines.append(
            f"| {cls} | {st['n']:,} | {st['degraded']:,} | {st['with_issues']:,} | {rate:.2f}% |"
        )

    lines.extend([
        "",
        "### Top 10 Features Triggering the 50-Std Rule",
        "",
    ])
    if extreme_feat_counts:
        lines.extend([
            "| Rank | Feature | Records Triggered | Trigger Rate |",
            "| ---: | :--- | ---: | ---: |",
        ])
        for rank, (feat, cnt) in enumerate(extreme_feat_counts.most_common(10), start=1):
            lines.append(f"| {rank} | `{feat}` | {cnt:,} | {cnt / n_total * 100:.3f}% |")
    else:
        lines.append("- None (0 features exceeded 50 training standard deviations in this sample).")

    lines.append("")
    if deg_rate > 0.01:
        lines.extend([
            f"> [!WARNING]",
            f"> **False-degraded rate exceeds 1% ({deg_rate*100:.2f}%).** Clean traffic is being flagged "
            f"by the 50-std rule on heavy-tailed/sparse flow features. Consider raising "
            f"`EXTREME_STD_THRESHOLD` (e.g., to 100 or 200 training std, or using a training-quantile "
            f"bound such as 10x training max) — not applied here.",
            "",
        ])
    else:
        lines.extend([
            f"> [!NOTE]",
            f"> False-degraded rate on clean records is **{deg_rate*100:.2f}%** (<= 1.00%). "
            f"No threshold change needed.",
            "",
        ])

    replace_report_section(REPORT_PATH, "## Guard false-degraded rate (T6)", "\n".join(lines))
    print(f"Updated {REPORT_PATH} (## Guard false-degraded rate (T6))")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="T6: Measure guarded_predict false-degraded rate")
    parser.add_argument("--total", type=int, default=TARGET_TOTAL, help="Total clean records to sample")
    parser.add_argument("--max-per-class", type=int, default=MAX_PER_CLASS, help="Cap per class")
    args = parser.parse_args()
    run_t6(total=args.total, max_per_class=args.max_per_class)
