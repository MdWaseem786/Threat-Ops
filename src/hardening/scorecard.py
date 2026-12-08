"""Helpers for the T7 per-attack scorecard."""

import math
import re
from pathlib import Path

import numpy as np
import pandas as pd

from src.hardening.calibration import find_threshold_for_fpr
from src.hardening.reporting import replace_report_section


PART_A_CLASSES = [
    "Bot", "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest",
    "DoS slowloris", "FTP-Patator", "Heartbleed", "Infiltration",
    "PortScan", "SSH-Patator", "Web Attack",
]
PART_C_CLASSES = ["Infiltration", "Heartbleed", "Bot", "Web Attack"]
T7_HEADER = "## Per-attack scorecard (T7)"


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Return the two-sided 95% Wilson interval for k successes in n trials."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def threshold_from_validation(benign_scores: np.ndarray, target_fpr: float) -> float:
    """Choose a threshold from validation-benign scores only, with FPR <= target."""
    scores = np.asarray(benign_scores, dtype=float)
    if scores.size == 0:
        raise ValueError("Validation benign scores must not be empty")
    if not 0 <= target_fpr < 1:
        raise ValueError("target_fpr must be in [0, 1)")
    threshold = find_threshold_for_fpr(scores, target_fpr)
    if np.mean(scores >= threshold) > target_fpr:
        raise AssertionError("threshold helper exceeded the requested validation FPR")
    return float(threshold)


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _markdown_table(text: str, header_name: str) -> dict[str, dict[str, str]]:
    result = {}
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.startswith("|"):
            continue
        header = _cells(line)
        if header_name not in header:
            continue
        for row_line in lines[index + 2:]:
            if not row_line.startswith("|"):
                break
            row = _cells(row_line)
            if len(row) == len(header):
                yield_row = dict(zip(header, row))
                yield_row[header_name] = yield_row[header_name].strip("* ")
                # Returned as a one-row mapping to keep parsing independent of pandas.
                if "_rows" not in result:
                    result["_rows"] = {}
                result["_rows"][yield_row[header_name]] = yield_row
        return result.get("_rows", {})
    return {}


def _parse_csv(path: str, key: str) -> dict[str, dict[str, str]]:
    p = Path(path)
    if not p.is_file():
        return {}
    frame = pd.read_csv(p, dtype=str, keep_default_na=False)
    if key not in frame.columns:
        return {}
    return {str(row[key]): row.to_dict() for _, row in frame.iterrows()}


def _missing(source: str) -> str:
    return f"not available (source: {source})"


def _reported_or_missing(row: dict[str, str], key: str, source: str) -> str:
    value = row.get(key, "")
    if not value or value.strip().lower() in {"n/a", "na", "—", "-"}:
        return _missing(source)
    return value


def read_part_a(
    results_path: str,
    t1_path: str,
    b5_path: str,
    hardening_path: str,
) -> list[dict[str, str]]:
    """Combine existing report/CSV values without running any model."""
    results_text = Path(results_path).read_text(encoding="utf-8") if Path(results_path).is_file() else ""
    hardening_text = Path(hardening_path).read_text(encoding="utf-8") if Path(hardening_path).is_file() else ""
    results = _markdown_table(results_text, "Attack Class")
    t1 = _parse_csv(t1_path, "class")
    b5 = _parse_csv(b5_path, "holdout")
    b3_section_start = hardening_text.find("## Stage B3:")
    b3_section_end = hardening_text.find("\n## Stage B3 follow-up", b3_section_start + 1)
    if b3_section_start < 0:
        b3_text = ""
    else:
        b3_text = hardening_text[b3_section_start:b3_section_end if b3_section_end >= 0 else len(hardening_text)]
    b3 = _markdown_table(b3_text, "Class")

    rows = []
    for attack_class in PART_A_CLASSES:
        perf = results.get(attack_class, {})
        acceptance = t1.get(attack_class, {})
        unseen = b5.get(attack_class, {})
        block = b3.get(attack_class, {})
        rows.append({
            "class": attack_class,
            "v1_precision": _reported_or_missing(perf, "Precision", results_path),
            "v1_recall": _reported_or_missing(perf, "Recall", results_path),
            "v1_f1": _reported_or_missing(perf, "F1-Score", results_path),
            "v1_test_support": _reported_or_missing(perf, "Test Support", results_path),
            "t1_flagged_share": _reported_or_missing(acceptance, "flagged_share", t1_path),
            "t1_correct_class_share": _reported_or_missing(acceptance, "correct_class_share", t1_path),
            "t1_verdict": _reported_or_missing(acceptance, "verdict", t1_path),
            "b5_detection_at_0_1pct": _reported_or_missing(unseen, "det@FPR<=0.1%", b5_path),
            "b3_control_flagged": _reported_or_missing(block, "Control flagged", f"{hardening_path} § Stage B3 flagged table"),
            "b3_time_block_flagged": _reported_or_missing(block, "Time-block flagged", f"{hardening_path} § Stage B3 flagged table"),
        })
    return rows


def write_scorecard_report(report_path: str, part_a: list[dict], part_b: list[dict], part_c: list[dict] | None = None) -> None:
    """Replace only the T7 section in the prototype test report."""
    part_c = part_c or []
    lines = [
        T7_HEADER, "",
        "### Part A — Existing v1 and hardening results (read only)", "",
        "| Attack class | v1 precision | v1 recall | v1 F1 | test support | T1 flagged | T1 correct class | T1 verdict | B5 detection @0.1% FPR | B3 control flagged | B3 time-block flagged |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: | ---: |",
    ]
    for row in part_a:
        lines.append("| " + " | ".join(str(row[k]) for k in (
            "class", "v1_precision", "v1_recall", "v1_f1", "v1_test_support",
            "t1_flagged_share", "t1_correct_class_share", "t1_verdict",
            "b5_detection_at_0_1pct", "b3_control_flagged", "b3_time_block_flagged",
        )) + " |")
    lines.extend([
        "", "### Part B — v1 binary model on the untouched v1 test split", "",
        "For each attack class with at least 100 test flows, AUROC compares that class with test BENIGN flows. Thresholds use validation BENIGN scores only; each flagged share is test attack flows at or above that threshold, with a 95% Wilson interval.", "",
        "| Attack class | test flows | AUROC vs BENIGN | Val threshold (0.1%) | Flagged (0.1%) [95% Wilson] | Val threshold (0.5%) | Flagged (0.5%) [95% Wilson] | Val threshold (1%) | Flagged (1%) [95% Wilson] |",
        "| :--- | ---: | ---: | ---: | :--- | ---: | :--- | ---: | :--- |",
    ])
    for row in part_b:
        lines.append("| " + " | ".join(str(row[k]) for k in (
            "class", "test_flows", "auroc_vs_benign", "threshold_0_1pct", "flagged_0_1pct_wilson",
            "threshold_0_5pct", "flagged_0_5pct_wilson", "threshold_1pct", "flagged_1pct_wilson",
        )) + " |")
    lines.extend([
        "", "### Part C — Tiny-class five-fold stratified cross-validation", "",
        "Each flow is tested exactly once by a model that did not train on it. These classes are tiny, so their Wilson intervals are wide.", "",
        "| Attack class | fold 1 flagged/test | fold 2 flagged/test | fold 3 flagged/test | fold 4 flagged/test | fold 5 flagged/test | Total flagged/test | 95% Wilson interval |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ])
    if part_c:
        for row in part_c:
            lines.append("| " + " | ".join(str(row[k]) for k in (
                "class", "fold_1", "fold_2", "fold_3", "fold_4", "fold_5", "total", "wilson_95",
            )) + " |")
    else:
        for attack_class in PART_C_CLASSES:
            lines.append(f"| {attack_class} | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run |")
    lines.extend([
        "", "### What this does not show", "",
        "- One lab dataset (CIC-IDS2017).",
        "- One seed (42).",
        "- T1 verdict tiers were set after seeing v1 results.",
        "- No live traffic.", "",
    ])
    replace_report_section(report_path, T7_HEADER, "\n".join(lines))


def _format_share(k: int, n: int) -> str:
    lo, hi = wilson_interval(k, n)
    return f"{k}/{n} ({100*k/n:.2f}%) [{100*lo:.2f}%, {100*hi:.2f}%]" if n else "not available"


def tidy_markdown_cell(value: str) -> str:
    return re.sub(r"\s+", " ", str(value)).strip()
