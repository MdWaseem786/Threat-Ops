import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support

from src.config import load_config
from src.hardening.unsw import load_and_clean_unsw_official, prepare_unsw_matrices
from src.hardening.reporting import replace_report_section, remove_experiment_rows

REPORT = "reports/hardening_results.md"
EXP_CSV = "reports/experiments_v2.csv"
UNSW_B1_MODEL_PATH = "models/unsw_nb15_b1_multiclass.joblib"
UNSW_B1_MODEL_PARAMS = {
    "objective": "multiclass", "n_estimators": 150, "learning_rate": 0.08,
    "num_leaves": 63, "random_state": 42, "n_jobs": -1, "verbose": -1,
    "deterministic": True, "force_row_wise": True,
}

def get_confusion_top3(y_true, y_pred, target_class_idx, class_names):
    """Returns top-3 predicted classes for samples with true label target_class_idx."""
    mask = (y_true == target_class_idx)
    target_preds = y_pred[mask]
    total_samples = len(target_preds)
    if total_samples == 0:
        return [], 0
    
    unique, counts = np.unique(target_preds, return_counts=True)
    sorted_pairs = sorted(zip(unique, counts), key=lambda x: x[1], reverse=True)
    
    # We want misclassifications or top predicted classes
    top3 = []
    for cls_idx, cnt in sorted_pairs[:3]:
        name = class_names[cls_idx] if cls_idx < len(class_names) else str(cls_idx)
        pct = (cnt / total_samples) * 100
        top3.append((name, cnt, pct))
    return top3, total_samples

def _join_class_names(names):
    if not names:
        return "other classes"
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    return ", ".join(names[:-1]) + f", and {names[-1]}"


def _format_unsw_interpretation(cname, sup, top3):
    """Derive UNSW interpretation mentioning only classes in this row's own top-3 confusion list."""
    top3_names = [name for name, _, _ in top3]
    confused_others = [name for name in top3_names if name != cname]
    others_str = _join_class_names(confused_others if confused_others else top3_names)
    if cname == "Worms":
        return (
            f"Data limit hypothesis: Extreme sample scarcity ({sup} test flows) and behavioral "
            f"overlap lead to frequent top-3 confusion with {others_str}."
        )
    if cname == "Backdoor":
        return (
            f"Behavioral overlap hypothesis: Remote access backdoors share flow duration and "
            f"payload volume statistics with {others_str} in their top-3 predictions."
        )
    if cname == "Analysis":
        return (
            f"Behavioral overlap hypothesis: Analysis probes share port-probing and payload "
            f"characteristics with {others_str} in their top-3 predictions."
        )
    if cname == "Shellcode":
        return (
            f"Feature limitation hypothesis: Small binary payload bursts are confused with "
            f"{others_str} in top-3 predictions; payload size and TCP round-trip statistics might better separate them."
        )
    return f"Data limit hypothesis: Minority representation with top-3 confusion involving {others_str}."


def run_stage_b8():
    print("=" * 70)
    print("STAGE B8: ERROR ANALYSIS & WEAK CLASS ATTRIBUTION")
    print("=" * 70)
    remove_experiment_rows(EXP_CSV, "B8")
    
    # -------------------------------------------------------------------------
    # 1. CIC-IDS2017 Error Analysis
    # -------------------------------------------------------------------------
    print("\n--- 1. CIC-IDS2017 Error Analysis (v1 Multiclass Model) ---")
    multi_bundle_path = "models/cic_ids2017_best_model.joblib"
    print(f"Loading v1 multiclass model from {multi_bundle_path}...")
    bundle_cic = joblib.load(multi_bundle_path)
    model_cic = bundle_cic["model"]
    scaler_cic = bundle_cic["scaler"]
    features_cic = bundle_cic["feature_cols"]
    classes_cic = bundle_cic["class_names"]
    
    test_df_cic = pd.read_parquet("data/processed/cic_test.parquet")
    X_test_cic = scaler_cic.transform(test_df_cic[features_cic].values)
    
    from sklearn.preprocessing import LabelEncoder
    le_cic = LabelEncoder()
    le_cic.classes_ = np.array(classes_cic)
    y_test_cic = le_cic.transform(test_df_cic["Label"].values)
    
    preds_cic = model_cic.predict(X_test_cic)
    # If preds are ints or strings
    if isinstance(preds_cic[0], str):
        preds_cic = le_cic.transform(preds_cic)
        
    prec_c, rec_c, f1_c, sup_c = precision_recall_fscore_support(
        y_test_cic, preds_cic, labels=list(range(len(classes_cic))), zero_division=0
    )
    
    # Global feature importances for CIC model
    importances_cic = getattr(model_cic, "feature_importances_", np.zeros(len(features_cic)))
    top5_cic_global = sorted(zip(features_cic, importances_cic), key=lambda x: x[1], reverse=True)[:5]
    top5_cic_str = ", ".join([f"`{name}` ({imp:.3f})" for name, imp in top5_cic_global])
    
    # Determine target classes to report for CIC:
    # Weakest classes with >=50 test rows, plus Bot, Infiltration, Heartbleed, Web Attack regardless of size
    mandatory_cic = {"Bot", "Infiltration", "Heartbleed", "Web Attack"}
    
    f1_list_cic = []
    for idx, name in enumerate(classes_cic):
        f1_list_cic.append((name, idx, f1_c[idx], sup_c[idx]))
        
    # Weakest with >=50 rows
    ge50 = [item for item in f1_list_cic if item[3] >= 50]
    ge50_sorted = sorted(ge50, key=lambda x: x[2]) # sorted by ascending F1
    weakest_ge50 = {item[0] for item in ge50_sorted[:3]}
    
    target_cic_names = mandatory_cic.union(weakest_ge50)
    print(f"Target classes selected for CIC-IDS2017: {sorted(target_cic_names)}")
    
    cic_analysis_results = []
    benign_idx = classes_cic.index("BENIGN")
    for cname in sorted(target_cic_names):
        idx = classes_cic.index(cname)
        top3, sup = get_confusion_top3(y_test_cic, preds_cic, idx, classes_cic)
        class_preds = preds_cic[y_test_cic == idx]
        flagged_cnt = int(np.sum(class_preds != benign_idx))
        flagged_pct = float(flagged_cnt / len(class_preds))
        
        # Interpretation synthesis
        if cname == "Heartbleed":
            interp = "Data limit hypothesis: With only 2 test samples (and 11 raw flows globally), sample scarcity may prevent statistical generalization."
        elif cname == "Infiltration":
            interp = "Data limit hypothesis: With only 5 test samples (36 raw flows), extreme representation deficit may restrict learning discriminative multi-hop infiltration patterns."
        elif cname == "Bot":
            interp = "Behavioral overlap hypothesis: Botnet background heartbeats and command-and-control beacons may closely resemble periodic benign HTTPS/DNS traffic patterns."
        elif cname == "Web Attack":
            interp = "Feature limitation hypothesis: Web attacks (XSS, SQLi, Brute Force) consist of few short flows whose statistical flow aggregates may overlap with HTTP web browsing; HTTP header feature extraction might improve detection."
        elif cname == "DoS Slowhttptest":
            interp = "Behavioral overlap hypothesis: Slowhttptest holds connections open with low packet rates, which may mimic congested or high-latency benign HTTP sessions."
        elif cname == "DoS slowloris":
            interp = "Behavioral overlap hypothesis: Slowloris may mimic sluggish benign TCP clients by slowly sending partial headers, overlapping with normal client lag."
        elif cname == "SSH-Patator":
            interp = "Feature limitation hypothesis: Small timing and failed handshake packet-length features might distinguish failed brute-force sequences from legitimate interactive sessions."
        else:
            interp = "Data limit hypothesis: Small minority representation and overlapping transport-layer feature distributions create classification ambiguity."
            
        cic_analysis_results.append({
            "class": cname,
            "f1": f1_c[idx],
            "recall": rec_c[idx],
            "precision": prec_c[idx],
            "support": sup_c[idx],
            "flagged_attack_cnt": flagged_cnt,
            "flagged_attack_pct": flagged_pct,
            "top3_confusion": top3,
            "top5_features": top5_cic_str,
            "interpretation": interp
        })
        print(f"  CIC {cname:<18} (F1: {f1_c[idx]:.4f}, Support: {sup_c[idx]}, Flagged: {flagged_pct*100:.1f}%): Top confusion -> {[(p[0], p[1]) for p in top3]}")

    # -------------------------------------------------------------------------
    # 2. UNSW-NB15 Error Analysis (Analysis, Backdoor, Shellcode, Worms)
    # -------------------------------------------------------------------------
    print("\n--- 2. UNSW-NB15 Error Analysis (Official Benchmark Split) ---")
    tr_df_unsw, val_df_unsw, te_df_unsw = load_and_clean_unsw_official()
    X_tr_u, _, X_te_u, feat_names_u, le_u = prepare_unsw_matrices(tr_df_unsw, val_df_unsw, te_df_unsw)
    classes_u = list(le_u.classes_)
    
    y_tr_u = le_u.transform(tr_df_unsw["attack_cat"].values)
    test_cats_u = te_df_unsw["attack_cat"].apply(lambda x: x if x in le_u.classes_ else "Normal")
    y_te_u = le_u.transform(test_cats_u.values)
    
    if not os.path.exists(UNSW_B1_MODEL_PATH):
        raise FileNotFoundError(
            f"Missing {UNSW_B1_MODEL_PATH}; run scripts/b01_unsw_official.py once to train and save the B1 model."
        )
    print(f"Loading saved B1 LightGBM model from {UNSW_B1_MODEL_PATH}...")
    saved_model = joblib.load(UNSW_B1_MODEL_PATH)
    if (
        saved_model.get("params") != UNSW_B1_MODEL_PARAMS
        or saved_model.get("seed") != 42
        or saved_model.get("feature_names") != feat_names_u
        or saved_model.get("class_names") != classes_u
        or saved_model.get("train_rows") != len(tr_df_unsw)
        or "model" not in saved_model
    ):
        raise ValueError("Saved UNSW model does not match the B1 settings and training data.")
    clf_u = saved_model["model"]
    preds_u = clf_u.predict(X_te_u)
    
    prec_u, rec_u, f1_u, sup_u = precision_recall_fscore_support(
        y_te_u, preds_u, labels=list(range(len(classes_u))), zero_division=0
    )
    
    importances_u = getattr(clf_u, "feature_importances_", np.zeros(len(feat_names_u)))
    top5_u_global = sorted(zip(feat_names_u, importances_u), key=lambda x: x[1], reverse=True)[:5]
    top5_u_str = ", ".join([f"`{name}` ({int(imp)})" for name, imp in top5_u_global])
    
    target_unsw = ["Analysis", "Backdoor", "Shellcode", "Worms"]
    unsw_analysis_results = []
    
    normal_idx = classes_u.index("Normal")
    for cname in target_unsw:
        idx = classes_u.index(cname)
        top3, sup = get_confusion_top3(y_te_u, preds_u, idx, classes_u)
        class_preds_u = preds_u[y_te_u == idx]
        flagged_cnt_u = int(np.sum(class_preds_u != normal_idx))
        flagged_pct_u = float(flagged_cnt_u / len(class_preds_u))
        
        interp = _format_unsw_interpretation(cname, sup, top3)
            
        unsw_analysis_results.append({
            "class": cname,
            "f1": f1_u[idx],
            "recall": rec_u[idx],
            "precision": prec_u[idx],
            "support": sup_u[idx],
            "flagged_attack_cnt": flagged_cnt_u,
            "flagged_attack_pct": flagged_pct_u,
            "top3_confusion": top3,
            "top5_features": top5_u_str,
            "interpretation": interp
        })
        print(f"  UNSW {cname:<12} (F1: {f1_u[idx]:.4f}, Support: {sup_u[idx]}, Flagged: {flagged_pct_u*100:.1f}%): Top confusion -> {[(p[0], p[1]) for p in top3]}")

    # Log to experiments_v2.csv
    exp_row = {
        "stage": "B8",
        "dataset": "CIC & UNSW",
        "split": "error_analysis_test_splits",
        "model": "CIC_RF_v1 / UNSW_LGBM_B1",
        "binary_acc": "N/A",
        "attack_recall": "N/A",
        "attack_f1": "N/A",
        "benign_fpr": "N/A",
        "multiclass_macro_f1": "N/A"
    }
    pd.DataFrame([exp_row]).to_csv(EXP_CSV, mode="a", header=False, index=False)
    
    write_stage_b8_report(cic_analysis_results, unsw_analysis_results, top5_cic_str, top5_u_str)
    print("Stage B8 execution complete.")

def write_stage_b8_report(cic_results, unsw_results, top5_cic, top5_unsw):
    lines = [
        "",
        "## Stage B8: Comprehensive Error Analysis & Root-Cause Attribution",
        "",
        "### Overview",
        "Error analysis was conducted on the weakest detection classes for both benchmark environments:",
        "- **CIC-IDS2017:** Analyzed on the v1 multiclass model evaluated on the untouched test partition. Includes classes with $\\ge 50$ test flows with lowest F1 scores, plus all rare/low-sample classes (`Bot`, `Infiltration`, `Heartbleed`, `Web Attack`).",
        "- **UNSW-NB15:** Analyzed on the official benchmark split evaluating the 4 chronic rare classes (`Analysis`, `Backdoor`, `Shellcode`, `Worms`).",
        "",
        "### 1. CIC-IDS2017 Weak Class Analysis",
        f"- **Global Top-5 Predictive Features:** {top5_cic}",
        "",
        "| Class | F1-Score | Recall | Test Support | Flagged as Attack at All | Top-3 Predicted Classes (Confusion) | Hypotheses (not tested) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    
    for r in cic_results:
        conf_str = "<br>".join([f"• **{name}**: {cnt:,d} ({pct:.1f}%)" for name, cnt, pct in r["top3_confusion"]])
        lines.append(
            f"| **{r['class']}** | {r['f1']:.4f} | {r['recall']*100:.1f}% | {r['support']:,d} | **{r['flagged_attack_pct']*100:.1f}%** ({r['flagged_attack_cnt']:,d}/{r['support']:,d}) | {conf_str} | {r['interpretation']} |"
        )
        
    lines.extend([
        "",
        "### 2. UNSW-NB15 Rare Class Analysis",
        f"- **Global Top-5 Predictive Features:** {top5_unsw}",
        "",
        "| Class | F1-Score | Recall | Test Support | Flagged as Attack at All | Top-3 Predicted Classes (Confusion) | Hypotheses (not tested) |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    
    for r in unsw_results:
        conf_str = "<br>".join([f"• **{name}**: {cnt:,d} ({pct:.1f}%)" for name, cnt, pct in r["top3_confusion"]])
        lines.append(
            f"| **{r['class']}** | {r['f1']:.4f} | {r['recall']*100:.1f}% | {r['support']:,d} | **{r['flagged_attack_pct']*100:.1f}%** ({r['flagged_attack_cnt']:,d}/{r['support']:,d}) | {conf_str} | {r['interpretation']} |"
        )
        
    lines.extend([
        "",
        "> [!NOTE]",
        "> ### Hypotheses (not tested)",
        "> 1. *Sample scarcity hypothesis:* Classes with fewer than 100 instances (`Heartbleed`, `Infiltration`, `Worms`) may lack the statistical density required to form isolated decision regions without severe overfitting.",
        "> 2. *Transport-layer overlap hypothesis:* Low-rate attacks (`Bot`, `DoS Slowhttptest`, `Backdoor`) may mimic normal HTTP/TCP handshake cadence, rendering pure flow-duration and packet-length statistics insufficient without payload introspection.",
        ""
    ])
    
    replace_report_section(REPORT, "## Stage B8", "\n".join(lines).strip())
    print(f"Updated Stage B8 section in {REPORT}")

if __name__ == "__main__":
    run_stage_b8()

