"""Logic helpers for the ThreatOps detection-only Streamlit dashboard.

No Streamlit imports here so every reader, scenario builder, batch scorer,
running-metric calculator, and guarded single-flow helper can be unit-tested.
Never writes to models/, data/, or reports/.
"""
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd

from src.config import load_config
from src.detect import ThreatOpsDetector
from src.guarded_detect import DEFAULT_MODEL_PATH, guarded_predict
from scripts.t01_attack_acceptance import (
    BINARY_MODEL,
    MULTI_MODEL,
    RESULTS_CSV as T01_RESULTS_CSV,
    T1_CORRECT,
    T1_FLAGGED,
    T2_CORRECT,
    T2_FLAGGED,
    TEST_PARQUET,
)
from scripts.t02_stream_scenarios import (
    BENIGN_STREAM_SIZE,
    BURST_POSITION,
    BURST_SIZE,
    MIXED_ATTACK_FRAC,
    MIXED_TOTAL,
)
from scripts.t06_guard_false_degraded import (
    MAX_PER_CLASS as T06_MAX_PER_CLASS,
    TARGET_TOTAL as T06_TARGET_TOTAL,
)

RESULTS_MD = "reports/results.md"
HARDENING_MD = "reports/hardening_results.md"
MODEL_COMP_MD = "reports/model_comparison.md"
PROTO_REPORT_MD = "reports/prototype_test_report.md"
EXP_V2_CSV = "reports/experiments_v2.csv"
B05_CSV = "reports/b05_unseen_results.csv"
LADDER_PNG = "reports/figures/ladder.png"
FIGURES_DIR = "reports/figures"
MODEL_CARDS_DIR = "reports/model_cards_v2"


def get_app_config(config_path: str = "config.yaml") -> Dict[str, Any]:
    """Load config settings reused by the dashboard."""
    cfg = load_config(config_path)
    return {
        "operating_threshold": float(cfg["prototype"]["operating_threshold"]),
        "seed": int(cfg.get("seed", 42)),
        "binary_model_path": BINARY_MODEL,
        "multi_model_path": MULTI_MODEL,
        "test_parquet_path": TEST_PARQUET,
        "t01_tiers": {
            "T1_FLAGGED": T1_FLAGGED,
            "T1_CORRECT": T1_CORRECT,
            "T2_FLAGGED": T2_FLAGGED,
            "T2_CORRECT": T2_CORRECT,
        },
        "t02_defaults": {
            "benign_stream_size": BENIGN_STREAM_SIZE,
            "burst_position": BURST_POSITION,
            "burst_size": BURST_SIZE,
            "mixed_total": MIXED_TOTAL,
            "mixed_attack_frac": MIXED_ATTACK_FRAC,
        },
        "t06_defaults": {
            "total": T06_TARGET_TOTAL,
            "max_per_class": T06_MAX_PER_CLASS,
        },
    }


def missing_file_message(path: str, script_hint: str) -> str:
    """Return a consistent user-facing message when a required artifact is missing."""
    return f"Missing `{path}`. Run `.venv\\Scripts\\python.exe {script_hint}` to generate it."


def extract_markdown_section(md_text: str, section_header: str) -> Optional[str]:
    """Extract a '## ...' section body up to the next '## ' heading or EOF."""
    start = md_text.find(section_header)
    if start == -1:
        return None
    nxt = md_text.find("\n## ", start + len(section_header))
    if nxt != -1:
        return md_text[start:nxt].strip()
    return md_text[start:].strip()


def parse_markdown_table(text: str, header_prefix: str = "|") -> Optional[pd.DataFrame]:
    """Parse the first GitHub-style markdown table in `text` into a DataFrame."""
    lines = [ln.strip() for ln in text.splitlines()]
    start_idx = None
    for idx, ln in enumerate(lines):
        if ln.startswith(header_prefix) and idx + 1 < len(lines) and set(lines[idx + 1].replace("|", "").replace(":", "").replace("-", "").strip()) == set():
            if "---" in lines[idx + 1]:
                start_idx = idx
                break
    if start_idx is None:
        return None

    headers = [c.strip() for c in lines[start_idx].strip("|").split("|")]
    rows: List[List[str]] = []
    for ln in lines[start_idx + 2:]:
        if not ln.startswith("|"):
            break
        cells = [c.strip() for c in ln.strip("|").split("|")]
        if len(cells) == len(headers):
            rows.append(cells)
    if not rows:
        return None
    return pd.DataFrame(rows, columns=headers)


# ---------------------------------------------------------------------------
# Report / artifact readers (never hardcode report metrics)
# ---------------------------------------------------------------------------

def read_v1_results(results_md_path: str = RESULTS_MD) -> Dict[str, Any]:
    """Read v1 CIC-IDS2017 test gate metrics from reports/results.md."""
    p = Path(results_md_path)
    if not p.is_file():
        return {"ok": False, "error": missing_file_message(results_md_path, "scripts/05_evaluate_model.py")}
    text = p.read_text(encoding="utf-8")
    out: Dict[str, Any] = {
        "ok": True,
        "dataset": "CIC-IDS2017",
        "split": "v1 untouched test split (374,728 flows)",
        "metrics": {},
    }
    patterns = {
        "Binary Accuracy": r"\|\s*Binary Accuracy\s*\|\s*[^|]+\|\s*\*\*([0-9.]+%)\*\*",
        "Attack Recall": r"\|\s*Attack Recall\s*\|\s*[^|]+\|\s*\*\*([0-9.]+%)\*\*",
        "Benign FPR": r"\|\s*Benign False Positive Rate\s*\|\s*[^|]+\|\s*\*\*([0-9.]+%)\*\*",
        "Multiclass Macro-F1": r"\|\s*Macro-F1\s*\|\s*[^|]+\|\s*\*\*([0-9.]+)\*\*",
        "Multiclass Weighted-F1": r"\|\s*Weighted-F1\s*\|\s*[^|]+\|\s*\*\*([0-9.]+)\*\*",
    }
    for k, pat in patterns.items():
        m = re.search(pat, text)
        if m:
            out["metrics"][k] = m.group(1)
    return out


def read_b6_operating_point(
    hardening_md_path: str = HARDENING_MD,
    config_path: str = "config.yaml",
) -> Dict[str, Any]:
    """Read B6 calibrated operating point & severity bands from config + hardening_results.md."""
    cfg = get_app_config(config_path)
    threshold = cfg["operating_threshold"]
    p = Path(hardening_md_path)
    if not p.is_file():
        return {
            "ok": False,
            "threshold": threshold,
            "error": missing_file_message(hardening_md_path, "scripts/b06_calibration.py"),
        }
    text = p.read_text(encoding="utf-8")
    sec = extract_markdown_section(text, "## Stage B6")
    if sec is None:
        return {
            "ok": False,
            "threshold": threshold,
            "error": missing_file_message(hardening_md_path + " (## Stage B6)", "scripts/b06_calibration.py"),
        }

    op_table = parse_markdown_table(sec, header_prefix="| Operating Point")
    matched_row: Dict[str, str] = {}
    if op_table is not None:
        for _, r in op_table.iterrows():
            tau_txt = r.get("Threshold ($\\tau$)", "").replace("*", "").strip()
            try:
                if abs(float(tau_txt) - threshold) < 1e-3:
                    matched_row = {col: str(r[col]).replace("*", "").strip() for col in op_table.columns}
                    break
            except ValueError:
                continue

    severity_bands: List[Dict[str, str]] = []
    for level in ("LOW", "MEDIUM", "HIGH"):
        m = re.search(rf"-\s*\*\*{level} Severity:\*\*\s*(.+)", sec)
        if m:
            rule_clean = (
                m.group(1)
                .strip()
                .replace("\\ge", ">=")
                .replace("\\le", "<=")
                .replace("$", "")
            )
            severity_bands.append({"level": level, "rule": rule_clean})

    return {
        "ok": True,
        "dataset": "CIC-IDS2017",
        "split": "Val-calibrated threshold evaluated on v1 untouched test (374,728 flows)",
        "threshold": threshold,
        "row": matched_row,
        "severity_bands": severity_bands,
    }


def read_b3_summary(
    exp_v2_csv_path: str = EXP_V2_CSV,
    hardening_md_path: str = HARDENING_MD,
) -> Dict[str, Any]:
    """Read B3 time-block vs matched random control metrics."""
    csv_p = Path(exp_v2_csv_path)
    if csv_p.is_file():
        df = pd.read_csv(csv_p)
        b3 = df[df["stage"].astype(str) == "B3"].copy()
        if not b3.empty:
            return {
                "ok": True,
                "dataset": "CIC-IDS2017",
                "split": "Time-block contiguous 70/15/15 (397,420 test) vs matched random control (387,452 test)",
                "table": b3,
            }
    md_p = Path(hardening_md_path)
    if md_p.is_file():
        sec = extract_markdown_section(md_p.read_text(encoding="utf-8"), "## Stage B3:")
        if sec:
            tbl = parse_markdown_table(sec, header_prefix="| Metric")
            if tbl is not None:
                return {
                    "ok": True,
                    "dataset": "CIC-IDS2017",
                    "split": "Time-block contiguous 70/15/15 vs matched random control",
                    "table": tbl,
                }
    return {"ok": False, "error": missing_file_message(exp_v2_csv_path, "scripts/b03_time_block_cic.py")}


def read_b5_summary(b05_csv_path: str = B05_CSV) -> Dict[str, Any]:
    """Read B5 unseen-attack leave-one-class-out summary from reports/b05_unseen_results.csv."""
    p = Path(b05_csv_path)
    if not p.is_file():
        return {"ok": False, "error": missing_file_message(b05_csv_path, "scripts/b05_unseen_attack.py")}
    df = pd.read_csv(p)
    single_df = df[~df["holdout"].astype(str).str.startswith("FAMILY:")].copy()
    family_df = df[df["holdout"].astype(str).str.startswith("FAMILY:")].copy()

    col = "det@FPR<=0.1%"
    single_mean = float(single_df[col].mean()) if (not single_df.empty and col in single_df.columns) else None
    single_median = float(single_df[col].median()) if (not single_df.empty and col in single_df.columns) else None
    family_det = float(family_df.iloc[0][col]) if (not family_df.empty and col in family_df.columns) else None

    return {
        "ok": True,
        "dataset": "CIC-IDS2017",
        "split": "Deduplicated merged blocks, leave-one-class-out (>=500 rows) @ 0.1% benign FPR",
        "n_single_holdouts": len(single_df),
        "single_mean_det": single_mean,
        "single_median_det": single_median,
        "family_det": family_det,
        "table": df,
    }


def read_b10_comparison(model_comp_md_path: str = MODEL_COMP_MD) -> Dict[str, Any]:
    """Read B10 comparison table and winner lines from reports/model_comparison.md."""
    p = Path(model_comp_md_path)
    if not p.is_file():
        return {"ok": False, "error": missing_file_message(model_comp_md_path, "scripts/b10_model_comparison.py")}
    text = p.read_text(encoding="utf-8")
    table = parse_markdown_table(text, header_prefix="| Model")
    winner_lines = [
        ln.lstrip("- ").strip()
        for ln in text.splitlines()
        if ln.strip().startswith("- **Selected Winner") or ln.strip().startswith("- **Scope Caveat") or ln.strip().startswith("- **Frozen v1")
    ]
    return {
        "ok": table is not None,
        "dataset": "CIC-IDS2017",
        "split": "v1 test (374,728 flows), 150k benign + all attack training cap",
        "table": table,
        "winner_notes": winner_lines,
        "error": None if table is not None else f"Could not parse comparison table in `{model_comp_md_path}`.",
    }


def read_t1_results(t01_csv_path: str = T01_RESULTS_CSV) -> Dict[str, Any]:
    """Read per-attack acceptance results from reports/t01_results.csv."""
    p = Path(t01_csv_path)
    if not p.is_file():
        return {"ok": False, "error": missing_file_message(t01_csv_path, "scripts/t01_attack_acceptance.py")}
    df = pd.read_csv(p)
    return {"ok": True, "table": df}


def read_prototype_report_section(
    section_header: str,
    report_path: str = PROTO_REPORT_MD,
    script_hint: str = "scripts/t06_guard_false_degraded.py",
) -> Dict[str, Any]:
    """Read a named '## ...' section from reports/prototype_test_report.md."""
    p = Path(report_path)
    if not p.is_file():
        return {"ok": False, "error": missing_file_message(report_path, script_hint)}
    sec = extract_markdown_section(p.read_text(encoding="utf-8"), section_header)
    if sec is None:
        return {"ok": False, "error": missing_file_message(f"{report_path} ({section_header})", script_hint)}
    return {"ok": True, "markdown": sec}


def list_confusion_matrix_images(
    figures_dir: str = FIGURES_DIR,
    model_cards_dir: str = MODEL_CARDS_DIR,
) -> Dict[str, List[Tuple[str, str]]]:
    """Return available confusion-matrix PNG paths grouped by source."""
    fig_root = Path(figures_dir)
    cards_root = Path(model_cards_dir)

    fig_candidates = [
        ("v1 CIC Test Binary CM", "cic_test_binary_cm.png"),
        ("v1 CIC Test Multiclass CM", "cic_test_multiclass_cm.png"),
        ("B3 Time-Block Binary CM", "b03_time_block_binary_cm.png"),
        ("B3 Random Control Binary CM", "b03_random_control_binary_cm.png"),
        ("B1 UNSW Official Binary CM", "b01_unsw_official_binary_cm.png"),
    ]
    figures_list = [
        (label, str(fig_root / fname))
        for label, fname in fig_candidates
        if (fig_root / fname).is_file()
    ]

    lgb_cards_list: List[Tuple[str, str]] = []
    for task in ("binary", "multiclass"):
        card_dir = cards_root / f"cic_lightgbm_{task}"
        for kind, fname in (("Counts", "cm_counts.png"), ("Row-Normalized", "cm_normalized.png")):
            fpath = card_dir / fname
            if fpath.is_file():
                lgb_cards_list.append((f"B10 LightGBM {task.title()} CM ({kind})", str(fpath)))

    return {"reports_figures": figures_list, "b10_lightgbm_cards": lgb_cards_list}


# ---------------------------------------------------------------------------
# Page 2: Single-flow and CSV guarded detection helpers
# ---------------------------------------------------------------------------

def get_top_scaled_features(
    record: Dict[str, Any],
    detector: ThreatOpsDetector,
    top_k: int = 10,
) -> pd.DataFrame:
    """Compute top-k largest absolute scaled feature values for one valid record."""
    cols = list(detector.feature_cols)
    raw_vals = np.array([[float(record[c]) for c in cols]], dtype=np.float64)
    scaled_vals = detector.scaler.transform(raw_vals)[0]
    rows = [
        {
            "feature": col,
            "raw_value": float(raw_vals[0, i]),
            "scaled_value": float(scaled_vals[i]),
            "abs_scaled": float(abs(scaled_vals[i])),
        }
        for i, col in enumerate(cols)
    ]
    rows.sort(key=lambda r: r["abs_scaled"], reverse=True)
    return pd.DataFrame(rows[:top_k])[["feature", "raw_value", "scaled_value"]]


def evaluate_single_flow(
    record: Any,
    detector: ThreatOpsDetector,
    model_path: str = DEFAULT_MODEL_PATH,
    allow_missing: bool = False,
) -> Dict[str, Any]:
    """Run guarded_predict safely on one record and compute top-10 scaled features."""
    try:
        res = guarded_predict(record, allow_missing=allow_missing, model_path=model_path)
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    top_df: Optional[pd.DataFrame] = None
    try:
        # Fill missing with 0.0 only if allow_missing=True succeeded
        rec_for_scale = {
            c: float(record.get(c, 0.0)) for c in detector.feature_cols
        }
        top_df = get_top_scaled_features(rec_for_scale, detector, top_k=10)
    except Exception:
        top_df = None

    return {
        "ok": True,
        "result": res,
        "attack_or_normal": "ATTACK" if res["is_attack"] == 1 else "BENIGN",
        "top_scaled_features": top_df,
    }


def evaluate_csv_flows(
    df: pd.DataFrame,
    detector: ThreatOpsDetector,
    model_path: str = DEFAULT_MODEL_PATH,
    max_rows: int = 300,
    progress_callback: Optional[Any] = None,
) -> Tuple[pd.DataFrame, bool]:
    """Run guarded_predict row-by-row on up to max_rows from an uploaded DataFrame."""
    truncated = len(df) > max_rows
    work_df = df.iloc[:max_rows].copy()
    records = work_df.to_dict(orient="records")
    n_total = len(records)
    rows: List[Dict[str, Any]] = []

    for i, rec in enumerate(records):
        out = evaluate_single_flow(rec, detector=detector, model_path=model_path)
        if out["ok"]:
            r = out["result"]
            rows.append({
                "row": i,
                "status": "ok",
                "predicted_class": r["predicted_class"],
                "attack_or_normal": out["attack_or_normal"],
                "model_score_not_certainty": r["confidence"],
                "severity": r["severity"],
                "input_quality": r["input_quality"],
                "issues": "; ".join(r["issues"]) if r["issues"] else "none",
                "error": "",
            })
        else:
            rows.append({
                "row": i,
                "status": "error",
                "predicted_class": "ERROR",
                "attack_or_normal": "ERROR",
                "model_score_not_certainty": np.nan,
                "severity": "ERROR",
                "input_quality": "invalid",
                "issues": "",
                "error": out["error"],
            })
        if progress_callback is not None:
            progress_callback((i + 1) / n_total if n_total else 1.0)

    return pd.DataFrame(rows), truncated


# ---------------------------------------------------------------------------
# Page 3: Batch replay scenario builder, scorer & running metrics
# ---------------------------------------------------------------------------

def build_replay_scenario(
    test_df: pd.DataFrame,
    scenario_type: str,
    attack_class: Optional[str] = None,
    stream_size: int = 2000,
    burst_position: int = 800,
    burst_size: int = 200,
    mixed_attack_frac: float = 0.01,
    seed: int = 42,
) -> pd.DataFrame:
    """Build a replay DataFrame for 'benign_only', 'burst', or 'mixed_99_1'."""
    rng = np.random.default_rng(seed)
    benign_df = test_df[test_df["Label"] == "BENIGN"].reset_index(drop=True)
    attack_df = test_df[test_df["Label"] != "BENIGN"].reset_index(drop=True)

    if benign_df.empty:
        raise ValueError("No BENIGN rows available in test dataset.")

    if scenario_type == "benign_only":
        n_take = min(stream_size, len(benign_df))
        idx = rng.choice(len(benign_df), size=n_take, replace=False)
        return benign_df.iloc[idx].reset_index(drop=True)

    if scenario_type == "burst":
        if not attack_class:
            raise ValueError("attack_class is required for burst scenario.")
        cls_df = attack_df[attack_df["Label"] == attack_class].reset_index(drop=True)
        if cls_df.empty:
            raise ValueError(f"No rows found for attack class '{attack_class}'.")

        actual_burst = min(burst_size, len(cls_df))
        n_benign = min(stream_size, len(benign_df))
        b_idx = rng.choice(len(benign_df), size=n_benign, replace=False)
        b_stream = benign_df.iloc[b_idx].reset_index(drop=True)

        pos = min(max(0, burst_position), len(b_stream))
        a_idx = rng.choice(len(cls_df), size=actual_burst, replace=False)
        burst_df = cls_df.iloc[a_idx].reset_index(drop=True)

        return pd.concat(
            [b_stream.iloc[:pos], burst_df, b_stream.iloc[pos:]],
            ignore_index=True,
        )

    if scenario_type == "mixed_99_1":
        if attack_df.empty:
            raise ValueError("No attack rows available for mixed scenario.")
        n_att = min(max(1, int(round(stream_size * mixed_attack_frac))), len(attack_df))
        n_ben = min(max(0, stream_size - n_att), len(benign_df))
        b_idx = rng.choice(len(benign_df), size=n_ben, replace=False)
        a_idx = rng.choice(len(attack_df), size=n_att, replace=False)
        combined = pd.concat(
            [benign_df.iloc[b_idx], attack_df.iloc[a_idx]],
            ignore_index=True,
        )
        return combined.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    raise ValueError(f"Unsupported scenario_type: {scenario_type}")


def score_replay_batch(
    stream_df: pd.DataFrame,
    bin_bundle: Dict[str, Any],
    multi_detector: Optional[ThreatOpsDetector],
    threshold: float,
) -> pd.DataFrame:
    """Score an entire replay DataFrame via the batch path (never single guarded calls)."""
    bin_model = bin_bundle["model"]
    bin_scaler = bin_bundle["scaler"]
    bin_cols = list(bin_bundle["feature_cols"])

    X_bin = bin_scaler.transform(stream_df[bin_cols].values)
    if hasattr(bin_model, "predict_proba"):
        probs = bin_model.predict_proba(X_bin)
        class_list = list(bin_bundle.get("class_names", ["BENIGN", "ATTACK"]))
        att_col = class_list.index("ATTACK") if "ATTACK" in class_list else 1
        scores = probs[:, att_col].astype(float)
    else:
        scores = bin_model.predict(X_bin).astype(float)

    alerts = scores >= threshold
    if multi_detector is not None and multi_detector.is_loaded:
        multi_preds = [r["predicted_class"] for r in multi_detector.predict(stream_df)]
    else:
        multi_preds = ["ATTACK" if a else "BENIGN" for a in alerts]

    true_labels = stream_df["Label"].astype(str).tolist()
    return pd.DataFrame({
        "step": np.arange(len(stream_df)),
        "true_label": true_labels,
        "predicted": multi_preds,
        "score": np.round(scores, 4),
        "alert": ["YES" if a else "NO" for a in alerts],
        "_is_alert": alerts,
        "_is_true_attack": [lbl != "BENIGN" for lbl in true_labels],
    })


def compute_running_metrics(scored_slice: pd.DataFrame) -> Dict[str, Any]:
    """Compute running alert counts, missed attacks, false alerts, and FA per 10k benign."""
    if scored_slice.empty:
        return {
            "processed": 0,
            "alerts": 0,
            "missed_attacks": 0,
            "false_alerts": 0,
            "benign_seen": 0,
            "fa_per_10k_benign": 0.0,
        }

    is_alert = scored_slice["_is_alert"].to_numpy(dtype=bool)
    is_attack = scored_slice["_is_true_attack"].to_numpy(dtype=bool)

    alerts = int(np.sum(is_alert))
    missed = int(np.sum(is_attack & ~is_alert))
    false_alerts = int(np.sum(~is_attack & is_alert))
    benign_seen = int(np.sum(~is_attack))
    fa_per_10k = (false_alerts / benign_seen * 10_000.0) if benign_seen > 0 else 0.0

    return {
        "processed": len(scored_slice),
        "alerts": alerts,
        "missed_attacks": missed,
        "false_alerts": false_alerts,
        "benign_seen": benign_seen,
        "fa_per_10k_benign": float(fa_per_10k),
    }
