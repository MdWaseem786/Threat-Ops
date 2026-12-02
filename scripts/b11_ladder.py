"""Stage B11: Evaluation ladder summary table and figure (measurement aggregation only).

Reads already-measured metrics from:
  - reports/hardening_results.md
  - reports/experiments_v2.csv
  - reports/b05_unseen_results.csv

Does NOT retrain or run evaluation on any dataset. Generates
reports/figures/ladder.png and writes "## Stage B11" (replace-only) into
reports/hardening_results.md.
"""
import os
import re
import sys
from pathlib import Path
from typing import Dict, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.hardening.reporting import replace_report_section

HARDENING_MD = "reports/hardening_results.md"
EXP_V2_CSV = "reports/experiments_v2.csv"
B05_CSV = "reports/b05_unseen_results.csv"
CIC_CORRECTED_DIR = "data/raw/cic_corrected"
LADDER_FIG = "reports/figures/ladder.png"


def _parse_hardening_md(md_text: str) -> Dict[str, Optional[float]]:
    """Extract v1 and B2 metrics recorded in reports/hardening_results.md."""
    out: Dict[str, Optional[float]] = {
        "v1_recall": None,
        "v1_fpr": None,
        "v1_attack_f1": None,
        "v1_macro_f1": None,
        "b2_recall": None,
        "b2_fpr": None,
        "b2_attack_f1": None,
        "b2_macro_f1": None,
        "b3_ctrl_recall": None,
        "b3_ctrl_fpr": None,
        "b3_ctrl_attack_f1": None,
        "b3_ctrl_macro_f1": None,
        "b3_tb_recall": None,
        "b3_tb_fpr": None,
        "b3_tb_attack_f1": None,
        "b3_tb_macro_f1": None,
        "b4_present_in_md": "## Stage B4" in md_text,
    }

    # v1 Default (0.5) row in Stage B6 table:
    # | Default (0.5) | 0.50000 | 0.146% | 0.142% | 99.944% | 99.32% | 1,415.4 |
    m_def = re.search(
        r"\|\s*Default \(0\.5\)\s*\|\s*[^|]+\|\s*[^|]+\|\s*([0-9.]+)%\s*\|\s*([0-9.]+)%\s*\|",
        md_text,
    )
    if m_def:
        out["v1_fpr"] = float(m_def.group(1)) / 100.0
        out["v1_recall"] = float(m_def.group(2)) / 100.0

    # v1 reference note in Stage B3:
    # For reference only (v1 used larger models ...): attack F1 0.9963, macro-F1 0.9122.
    m_v1_ref = re.search(
        r"v1 used larger models[^:]*:\s*attack F1\s*([0-9]+(?:\.[0-9]+)?),\s*macro-F1\s*([0-9]+(?:\.[0-9]+)?)",
        md_text,
    )
    if m_v1_ref:
        out["v1_attack_f1"] = float(m_v1_ref.group(1))
        out["v1_macro_f1"] = float(m_v1_ref.group(2))

    # B2 5-fold CV Mean +/- Std row
    m_b2 = re.search(
        r"\|\s*\*\*Mean[^|]*\*\*\s*\|\s*\*\*([0-9.]+)[^|]*\*\*\s*\|\s*\*\*([0-9.]+)[^|]*\*\*\s*\|\s*\*\*([0-9.]+)[^|]*\*\*\s*\|\s*\*\*([0-9.]+)[^|]*\*\*\s*\|",
        md_text,
    )
    if m_b2:
        out["b2_attack_f1"] = float(m_b2.group(1))
        out["b2_recall"] = float(m_b2.group(2))
        out["b2_fpr"] = float(m_b2.group(3))
        out["b2_macro_f1"] = float(m_b2.group(4))

    # B3 table rows (Random-split control | Time-block)
    for label, key in [
        ("Attack recall", "recall"),
        ("Attack F1", "attack_f1"),
        ("Benign FPR", "fpr"),
        (r"Multiclass macro-F1 \(see note\)", "macro_f1"),
    ]:
        m = re.search(rf"\|\s*{label}\s*\|\s*([0-9.]+)(%?)\s*\|\s*([0-9.]+)(%?)\s*\|", md_text)
        if m:
            v_ctrl = float(m.group(1)) / (100.0 if m.group(2) == "%" else 1.0)
            v_tb = float(m.group(3)) / (100.0 if m.group(4) == "%" else 1.0)
            out[f"b3_ctrl_{key}"] = v_ctrl
            out[f"b3_tb_{key}"] = v_tb

    return out


def _fmt_pct(val: Optional[float], missing_note: str) -> str:
    if val is None:
        return f"not available ({missing_note})"
    return f"{val * 100:.2f}%"


def _fmt_f1(val: Optional[float], missing_note: str) -> str:
    if val is None:
        return f"not available ({missing_note})"
    return f"{val:.4f}"


def run_b11() -> None:
    md_path = Path(HARDENING_MD)
    exp_path = Path(EXP_V2_CSV)
    b05_path = Path(B05_CSV)

    md_text = md_path.read_text(encoding="utf-8") if md_path.is_file() else ""
    parsed_md = _parse_hardening_md(md_text)

    exp_df = pd.read_csv(exp_path) if exp_path.is_file() else pd.DataFrame()
    b05_df = pd.read_csv(b05_path) if b05_path.is_file() else pd.DataFrame()

    # Cross-check / fill B2 and B3 from experiments_v2.csv when present
    if not exp_df.empty:
        b2_rows = exp_df[exp_df["stage"] == "B2"]
        if not b2_rows.empty:
            r = b2_rows.iloc[0]
            parsed_md["b2_recall"] = parsed_md["b2_recall"] or float(r["attack_recall"])
            parsed_md["b2_attack_f1"] = parsed_md["b2_attack_f1"] or float(r["attack_f1"])
            parsed_md["b2_fpr"] = parsed_md["b2_fpr"] or float(r["benign_fpr"])
            parsed_md["b2_macro_f1"] = parsed_md["b2_macro_f1"] or float(r["multiclass_macro_f1"])

        b3_tb = exp_df[(exp_df["stage"] == "B3") & (exp_df["split"].str.contains("time_block", na=False))]
        if not b3_tb.empty:
            r = b3_tb.iloc[0]
            parsed_md["b3_tb_recall"] = parsed_md["b3_tb_recall"] or float(r["attack_recall"])
            parsed_md["b3_tb_attack_f1"] = parsed_md["b3_tb_attack_f1"] or float(r["attack_f1"])
            parsed_md["b3_tb_fpr"] = parsed_md["b3_tb_fpr"] or float(r["benign_fpr"])
            parsed_md["b3_tb_macro_f1"] = parsed_md["b3_tb_macro_f1"] or float(r["multiclass_macro_f1"])

        b3_ctrl = exp_df[(exp_df["stage"] == "B3") & (exp_df["split"].str.contains("random", na=False))]
        if not b3_ctrl.empty:
            r = b3_ctrl.iloc[0]
            parsed_md["b3_ctrl_recall"] = parsed_md["b3_ctrl_recall"] or float(r["attack_recall"])
            parsed_md["b3_ctrl_attack_f1"] = parsed_md["b3_ctrl_attack_f1"] or float(r["attack_f1"])
            parsed_md["b3_ctrl_fpr"] = parsed_md["b3_ctrl_fpr"] or float(r["benign_fpr"])
            parsed_md["b3_ctrl_macro_f1"] = parsed_md["b3_ctrl_macro_f1"] or float(r["multiclass_macro_f1"])

    # B4 check
    b4_in_csv = (not exp_df.empty) and ("B4" in set(exp_df["stage"].astype(str)))
    b4_has_run = Path(CIC_CORRECTED_DIR).is_dir() and (b4_in_csv or parsed_md["b4_present_in_md"])

    # B5 parsing from reports/b05_unseen_results.csv
    b5_single_mean_det = None
    b5_single_median_det = None
    b5_single_mean_fpr = None
    b5_family_det = None
    b5_family_fpr = None
    if not b05_df.empty:
        single_df = b05_df[~b05_df["holdout"].astype(str).str.startswith("FAMILY:")]
        family_df = b05_df[b05_df["holdout"].astype(str).str.startswith("FAMILY:")]
        if not single_df.empty:
            b5_single_mean_det = float(single_df["det@FPR<=0.1%"].mean())
            b5_single_median_det = float(single_df["det@FPR<=0.1%"].median())
            b5_single_mean_fpr = float(single_df["test_fpr@FPR<=0.1%"].mean())
        if not family_df.empty:
            b5_family_det = float(family_df.iloc[0]["det@FPR<=0.1%"])
            b5_family_fpr = float(family_df.iloc[0]["test_fpr@FPR<=0.1%"])

    b5_missing = "checked reports/b05_unseen_results.csv and reports/hardening_results.md Stage B5"

    # Build ladder rows
    rungs = [
        {
            "rung": "1. Random split v1 (CIC untouched test, 374,728 rows)",
            "recall": _fmt_pct(parsed_md["v1_recall"], "checked hardening_results.md Stage B6"),
            "fpr": _fmt_pct(parsed_md["v1_fpr"], "checked hardening_results.md Stage B6"),
            "attack_f1": _fmt_f1(parsed_md["v1_attack_f1"], "checked hardening_results.md Stage B3"),
            "macro_f1": _fmt_f1(parsed_md["v1_macro_f1"], "checked hardening_results.md Stage B3"),
            "recall_num": parsed_md["v1_recall"],
        },
        {
            "rung": "2. B2: 5-fold CV mean (CIC Train+Val capped 150k benign)",
            "recall": _fmt_pct(parsed_md["b2_recall"], "checked experiments_v2.csv & Stage B2"),
            "fpr": _fmt_pct(parsed_md["b2_fpr"], "checked experiments_v2.csv & Stage B2"),
            "attack_f1": _fmt_f1(parsed_md["b2_attack_f1"], "checked experiments_v2.csv & Stage B2"),
            "macro_f1": _fmt_f1(parsed_md["b2_macro_f1"], "checked experiments_v2.csv & Stage B2"),
            "recall_num": parsed_md["b2_recall"],
        },
        {
            "rung": "3a. B3 matched random control (CIC 70/15/15, 387,452 test rows)",
            "recall": _fmt_pct(parsed_md["b3_ctrl_recall"], "checked experiments_v2.csv & Stage B3"),
            "fpr": _fmt_pct(parsed_md["b3_ctrl_fpr"], "checked experiments_v2.csv & Stage B3"),
            "attack_f1": _fmt_f1(parsed_md["b3_ctrl_attack_f1"], "checked experiments_v2.csv & Stage B3"),
            "macro_f1": _fmt_f1(parsed_md["b3_ctrl_macro_f1"], "checked experiments_v2.csv & Stage B3"),
            "recall_num": parsed_md["b3_ctrl_recall"],
        },
        {
            "rung": "3b. B3 time-block contiguous split (CIC 70/15/15, 397,420 test rows)",
            "recall": _fmt_pct(parsed_md["b3_tb_recall"], "checked experiments_v2.csv & Stage B3"),
            "fpr": _fmt_pct(parsed_md["b3_tb_fpr"], "checked experiments_v2.csv & Stage B3"),
            "attack_f1": _fmt_f1(parsed_md["b3_tb_attack_f1"], "checked experiments_v2.csv & Stage B3"),
            "macro_f1": _fmt_f1(parsed_md["b3_tb_macro_f1"], "checked experiments_v2.csv & Stage B3"),
            "recall_num": parsed_md["b3_tb_recall"],
        },
        {
            "rung": "4. B4: Corrected labels (CIC-IDS2017)",
            "recall": "not run" if not b4_has_run else "see B4",
            "fpr": "not run" if not b4_has_run else "see B4",
            "attack_f1": "not run" if not b4_has_run else "see B4",
            "macro_f1": "not run" if not b4_has_run else "see B4",
            "recall_num": None,
        },
        {
            "rung": "5a. B5: Unseen single-class hold-outs (10 classes >=500 rows, @0.1% FPR)",
            "recall": (
                f"mean {b5_single_mean_det*100:.1f}% / median {b5_single_median_det*100:.1f}%"
                if b5_single_mean_det is not None
                else f"not available ({b5_missing})"
            ),
            "fpr": _fmt_pct(b5_single_mean_fpr, b5_missing),
            "attack_f1": f"not available ({b5_missing})",
            "macro_f1": f"not available ({b5_missing})",
            "recall_num": b5_single_mean_det,
        },
        {
            "rung": "5b. B5: Unseen DoS/DDoS family hold-out (5 variants held out, @0.1% FPR)",
            "recall": (
                f"{b5_family_det*100:.1f}%"
                if b5_family_det is not None
                else f"not available ({b5_missing})"
            ),
            "fpr": _fmt_pct(b5_family_fpr, b5_missing),
            "attack_f1": f"not available ({b5_missing})",
            "macro_f1": f"not available ({b5_missing})",
            "recall_num": b5_family_det,
        },
        {
            "rung": "6. Cross-dataset (CIC -> UNSW / external)",
            "recall": "Phase C",
            "fpr": "Phase C",
            "attack_f1": "Phase C",
            "macro_f1": "Phase C",
            "recall_num": None,
        },
    ]

    # Plot reports/figures/ladder.png
    os.makedirs(os.path.dirname(LADDER_FIG), exist_ok=True)
    chart_labels = [
        "1. Random split\n(v1)",
        "2. 5-fold CV\n(B2 mean)",
        "3a. Random ctrl\n(B3)",
        "3b. Time-block\n(B3)",
        "4. Corrected\nlabels (B4)",
        "5a. Unseen class\nmean (B5)",
        "5b. Unseen DoS\nfamily (B5)",
        "6. Cross-dataset",
    ]
    chart_vals = [
        (r["recall_num"] * 100.0) if r["recall_num"] is not None else 0.0
        for r in rungs
    ]
    colors = [
        "#2b6cb0", "#2b6cb0", "#4299e1", "#ed8936",
        "#cbd5e0", "#e53e3e", "#9b2c2c", "#cbd5e0",
    ]

    fig, ax = plt.subplots(figsize=(10.5, 5.2))
    bars = ax.bar(range(len(chart_labels)), chart_vals, color=colors, edgecolor="#2d3748", linewidth=0.7)
    ax.set_xticks(range(len(chart_labels)))
    ax.set_xticklabels(chart_labels, fontsize=8.5)
    ax.set_ylim(0, 112)
    ax.set_ylabel("Attack Recall / Unseen Detection Rate (%)")
    ax.set_title(
        "CIC-IDS2017 Binary Evaluation Ladder (Direction Across Regimes — Not One Comparable Series)",
        fontsize=11,
        fontweight="bold",
    )
    ax.grid(axis="y", linestyle="--", alpha=0.4)

    for idx, (bar, r) in enumerate(zip(bars, rungs)):
        if r["recall_num"] is not None:
            label_txt = f"{r['recall_num']*100:.1f}%"
            if idx == 5 and b5_single_median_det is not None:
                label_txt += f"\n(med {b5_single_median_det*100:.1f}%)"
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                bar.get_height() + 1.8,
                label_txt,
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )
        else:
            status_txt = "not run" if idx == 4 else "Phase C"
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                3.0,
                status_txt,
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
                color="#4a5568",
            )

    fig.tight_layout()
    fig.savefig(LADDER_FIG, dpi=150)
    plt.close(fig)

    # Write Stage B11 markdown section (replace-only)
    lines = [
        "## Stage B11: Evaluation Ladder Summary",
        "",
        "### CIC-IDS2017 Binary Evaluation Ladder",
        "",
        "| Rung | Attack Recall | Benign FPR | Attack F1 | Multiclass Macro-F1 (where defined) |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in rungs:
        lines.append(
            f"| {r['rung']} | {r['recall']} | {r['fpr']} | {r['attack_f1']} | {r['macro_f1']} |"
        )

    lines.extend([
        "",
        f"![Evaluation Ladder]({LADDER_FIG})",
        "",
        "### What These Numbers Show",
        "",
        f"Across the measured CIC-IDS2017 binary evaluations, attack recall is "
        f"{parsed_md['v1_recall']*100:.2f}% on the v1 random split, {parsed_md['b2_recall']*100:.2f}% "
        f"on 5-fold CV (B2), and {parsed_md['b3_ctrl_recall']*100:.2f}% on the B3 random-split control, "
        f"drops to {parsed_md['b3_tb_recall']*100:.2f}% under the contiguous time-block split (B3), "
        f"and drops further on unseen attacks at the 0.1% benign-FPR operating point (B5: mean "
        f"{b5_single_mean_det*100:.1f}%, median {b5_single_median_det*100:.1f}% across 10 single-class hold-outs; "
        f"{b5_family_det*100:.1f}% when the whole DoS/DDoS family is held out together). "
        "Each rung uses a different test set, sample cap, operating threshold, or retrained model "
        "(v1 uses full training data and threshold 0.5; B2/B3 cap benign training rows at 150,000; "
        "B5 deduplicates merged blocks and evaluates held-out classes at the validation 0.1%-FPR threshold), "
        "so the table and chart show direction across harder test conditions rather than one strictly comparable series.",
        "",
        "### Limitations and what remains (Phase B)",
        "",
        "- **Rungs are not identical baselines:** Model training sets, sample caps, deduplication rules, and decision thresholds differ across v1, B2/B3, and B5.",
        "- **B4 (corrected labels) not run:** `data/raw/cic_corrected` is absent from disk, so label-correction sensitivity on CIC-IDS2017 remains unmeasured.",
        "- **B10 (model comparison) not run:** Comparative evaluation across LightGBM, Random Forest, Extra Trees, and MLP (reduced B10) remains pending.",
        "- **Noise collapse mechanism (B7/B7b):** Additive Gaussian noise sensitivity is measured (recall drops to 14.47% at 1% std vs 97.64% under multiplicative noise), while exact sentinel-value sensitivity and multi-feature compounding remain untested.",
        "- **Cross-dataset evaluation deferred:** CIC-to-UNSW feature incompatibility (Stage 3) leaves cross-dataset generalization unimplemented until Phase C.",
        "- **Prototype guard & prevention gate:** Clean-traffic false-degraded measurement (`scripts/t06_guard_false_degraded.py`) is pending full execution; `src/prevention/` remains empty until Phase B closes.",
        "",
    ])

    replace_report_section(HARDENING_MD, "## Stage B11", "\n".join(lines))

    # Print concise summary
    print("Stage B11 Evaluation Ladder:")
    for r in rungs:
        print(f"  {r['rung']}: Recall={r['recall']}, FPR={r['fpr']}, F1={r['attack_f1']}, Macro-F1={r['macro_f1']}")
    print(f"Saved chart to {LADDER_FIG} and updated {HARDENING_MD}")


if __name__ == "__main__":
    run_b11()
