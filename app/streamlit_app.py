"""ThreatOps Detection-Only Streamlit Dashboard.

Run:
    .venv\\Scripts\\python.exe -m streamlit run app/streamlit_app.py

Displays detections and evaluation metrics only. Takes no blocking or
prevention action on any network or host. Never writes to models/, data/, or reports/.
"""
import sys
import time
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.app_helpers import (
    B05_CSV,
    HARDENING_MD,
    LADDER_PNG,
    MODEL_COMP_MD,
    PROTO_REPORT_MD,
    RESULTS_MD,
    build_replay_scenario,
    compute_running_metrics,
    evaluate_csv_flows,
    evaluate_single_flow,
    get_app_config,
    list_confusion_matrix_images,
    missing_file_message,
    read_b3_summary,
    read_b5_summary,
    read_b6_operating_point,
    read_b10_comparison,
    read_prototype_report_section,
    read_t1_results,
    read_v1_results,
    score_replay_batch,
)
from src.detect import ThreatOpsDetector


@st.cache_resource
def load_detectors(binary_path: str, multi_path: str):
    bin_bundle = joblib.load(binary_path) if Path(binary_path).is_file() else None
    multi_det = ThreatOpsDetector(multi_path) if Path(multi_path).is_file() else None
    return bin_bundle, multi_det


@st.cache_data
def load_test_data(parquet_path: str) -> pd.DataFrame:
    return pd.read_parquet(parquet_path)


def _page_header(title: str, subtitle: str) -> None:
    st.title(title)
    st.caption(subtitle)
    st.info("Detection-Only Prototype: displays detections and evaluation results only. Takes no blocking or prevention action on any system.")


def render_overview(cfg: dict) -> None:
    _page_header("Overview", "Detection-only NIDS prototype | v1 frozen models + B6 operating threshold | Read-only report metrics")

    v1 = read_v1_results()
    st.subheader("1. v1 Untouched Test Gate Metrics")
    if v1["ok"]:
        st.caption(f"Dataset: {v1['dataset']} | Split: {v1['split']}")
        cols = st.columns(len(v1["metrics"]))
        for c, (name, val) in zip(cols, v1["metrics"].items()):
            c.metric(name, val)
    else:
        st.warning(v1["error"])

    st.subheader("2. B6 Calibrated Operating Point & Severity Bands")
    b6 = read_b6_operating_point()
    if b6["ok"]:
        st.caption(f"Dataset: {b6['dataset']} | Split: {b6['split']}")
        r = b6["row"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Threshold (config)", f"{b6['threshold']:.4f}")
        c2.metric("Test Benign FPR", r.get("Test Benign FPR", "n/a"))
        c3.metric("Test Attack Recall", r.get("Test Attack Recall", "n/a"))
        c4.metric("False Alerts / 1M Benign", r.get("False Alerts / Million Benign Flows", "n/a"))
        if b6["severity_bands"]:
            st.dataframe(pd.DataFrame(b6["severity_bands"]), use_container_width=True, hide_index=True)
    else:
        st.warning(b6["error"])

    st.subheader("3. B3 Time-Block Split vs Random Control")
    b3 = read_b3_summary()
    if b3["ok"]:
        st.caption(f"Dataset: {b3['dataset']} | Split: {b3['split']}")
        st.dataframe(b3["table"], use_container_width=True, hide_index=True)
    else:
        st.warning(b3["error"])

    st.subheader("4. B5 Unseen-Attack Summary (@ 0.1% Benign FPR)")
    b5 = read_b5_summary()
    if b5["ok"]:
        st.caption(f"Dataset: {b5['dataset']} | Split: {b5['split']}")
        c1, c2, c3 = st.columns(3)
        c1.metric("Single-Class Mean Detection", f"{b5['single_mean_det']*100:.1f}%" if b5["single_mean_det"] is not None else "n/a")
        c2.metric("Single-Class Median Detection", f"{b5['single_median_det']*100:.1f}%" if b5["single_median_det"] is not None else "n/a")
        c3.metric("DoS/DDoS Family Hold-Out", f"{b5['family_det']*100:.1f}%" if b5["family_det"] is not None else "n/a")
        st.dataframe(b5["table"], use_container_width=True, hide_index=True)
    else:
        st.warning(b5["error"])

    st.subheader("5. B10 Model Comparison")
    b10 = read_b10_comparison()
    if b10["ok"]:
        st.caption(f"Dataset: {b10['dataset']} | Split: {b10['split']}")
        st.dataframe(b10["table"], use_container_width=True, hide_index=True)
        for note in b10["winner_notes"]:
            st.markdown(f"- {note}")
    else:
        st.warning(b10["error"])

    st.subheader("6. B11 Evaluation Ladder")
    if Path(LADDER_PNG).is_file():
        st.image(LADDER_PNG, caption="CIC-IDS2017 evaluation ladder (direction across regimes; see Stage B11).")
    else:
        st.warning(missing_file_message(LADDER_PNG, "scripts/b11_ladder.py"))


def render_detect_flow(cfg: dict, multi_det: ThreatOpsDetector) -> None:
    _page_header("Detect a Flow", "Single-flow & small-batch guarded inference | Calls guarded_predict() on frozen v1 models")

    if multi_det is None or not multi_det.is_loaded:
        st.error(missing_file_message(cfg["multi_model_path"], "scripts/04_train_model.py"))
        return

    mode = st.radio("Input source", ["Sample test flow", "Upload CSV (max 300 rows)"], horizontal=True)

    if mode == "Sample test flow":
        if not Path(cfg["test_parquet_path"]).is_file():
            st.error(missing_file_message(cfg["test_parquet_path"], "scripts/03_split_data.py"))
            return
        test_df = load_test_data(cfg["test_parquet_path"])
        classes = sorted(test_df["Label"].unique().tolist())
        c1, c2 = st.columns(2)
        chosen_cls = c1.selectbox("True class", classes)
        seed = int(c2.number_input("Random seed", min_value=0, max_value=999999, value=cfg["seed"], step=1))

        cls_df = test_df[test_df["Label"] == chosen_cls]
        sampled = cls_df.sample(n=1, random_state=seed).iloc[0]
        record = {col: sampled[col] for col in multi_det.feature_cols}
        if "row_id" in sampled.index:
            record["row_id"] = int(sampled["row_id"])

        out = evaluate_single_flow(record, detector=multi_det, model_path=cfg["multi_model_path"])
        if not out["ok"]:
            st.error(out["error"])
            return

        res = out["result"]
        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Predicted Class", res["predicted_class"])
        m2.metric("Attack or Normal", out["attack_or_normal"])
        m3.metric("Model Score (not certainty)", f"{res['confidence']:.4f}")
        m4.metric("Severity", res["severity"])
        m5.metric("Input Quality", res["input_quality"])
        st.write("**Issues:**", res["issues"] if res["issues"] else "None")

        if out["top_scaled_features"] is not None:
            st.subheader("10 Largest Scaled Feature Values")
            st.dataframe(out["top_scaled_features"], use_container_width=True, hide_index=True)
        return

    st.info("CSV upload processes up to 300 rows using guarded_predict (~0.1 s per row; ~30 s for 300 rows).")
    uploaded = st.file_uploader("Upload flow CSV (requires the 43 model feature columns)", type=["csv"])
    if uploaded is None:
        return
    try:
        up_df = pd.read_csv(uploaded)
    except Exception as exc:
        st.error(f"Could not read CSV: {exc}")
        return

    if len(up_df) > 300:
        st.warning(f"CSV has {len(up_df):,} rows; truncating to the first 300 rows.")
    prog = st.progress(0.0)
    results_df, _ = evaluate_csv_flows(
        up_df, detector=multi_det, model_path=cfg["multi_model_path"],
        max_rows=300, progress_callback=prog.progress,
    )
    st.dataframe(results_df, use_container_width=True, hide_index=True)

    pick_idx = int(st.number_input("Inspect row index (top 10 scaled features)", min_value=0, max_value=max(0, len(results_df) - 1), value=0, step=1))
    row_dict = up_df.iloc[pick_idx].to_dict()
    insp = evaluate_single_flow(row_dict, detector=multi_det, model_path=cfg["multi_model_path"])
    if insp["ok"] and insp["top_scaled_features"] is not None:
        st.subheader(f"Row {pick_idx}: 10 Largest Scaled Feature Values")
        st.dataframe(insp["top_scaled_features"], use_container_width=True, hide_index=True)
    elif not insp["ok"]:
        st.warning(f"Row {pick_idx} invalid: {insp['error']}")


def render_replay(cfg: dict, bin_bundle: dict, multi_det: ThreatOpsDetector) -> None:
    _page_header("Replay", "Batch-scored stream simulation | Uses B6 operating threshold | Not a live traffic replay")

    if bin_bundle is None:
        st.error(missing_file_message(cfg["binary_model_path"], "scripts/04_train_model.py"))
        return
    if not Path(cfg["test_parquet_path"]).is_file():
        st.error(missing_file_message(cfg["test_parquet_path"], "scripts/03_split_data.py"))
        return

    test_df = load_test_data(cfg["test_parquet_path"])
    attack_classes = sorted(c for c in test_df["Label"].unique() if c != "BENIGN")

    c1, c2, c3 = st.columns(3)
    scenario_label = c1.selectbox("Scenario", ["benign only", "benign + one attack burst", "mixed 99/1"])
    chosen_cls = c2.selectbox("Burst attack class", attack_classes, disabled=(scenario_label != "benign + one attack burst"))
    stream_size = int(c3.slider("Stream length (benign or total)", min_value=500, max_value=10000, value=2000, step=500))

    b1, b2 = st.columns(2)
    burst_pos = int(b1.number_input("Burst position", min_value=100, max_value=stream_size, value=min(800, stream_size // 2), step=100))
    burst_len = int(b2.number_input("Burst size", min_value=10, max_value=500, value=200, step=50))
    st.caption("Note: burst flows come from different attack sessions in the test split, so this is not a real traffic replay.")

    if not st.button("Run Replay (Batch Path)"):
        return

    scen_key = {"benign only": "benign_only", "benign + one attack burst": "burst", "mixed 99/1": "mixed_99_1"}[scenario_label]
    stream_df = build_replay_scenario(
        test_df, scenario_type=scen_key, attack_class=chosen_cls,
        stream_size=stream_size, burst_position=burst_pos, burst_size=burst_len,
        mixed_attack_frac=cfg["t02_defaults"]["mixed_attack_frac"], seed=cfg["seed"],
    )
    scored_df = score_replay_batch(stream_df, bin_bundle=bin_bundle, multi_detector=multi_det, threshold=cfg["operating_threshold"])

    metrics_ph = st.empty()
    table_ph = st.empty()
    chunk = max(100, len(scored_df) // 10)
    for end in range(chunk, len(scored_df) + chunk, chunk):
        end = min(end, len(scored_df))
        sl = scored_df.iloc[:end]
        m = compute_running_metrics(sl)
        with metrics_ph.container():
            k1, k2, k3, k4, k5 = st.columns(5)
            k1.metric("Processed", f"{m['processed']:,}")
            k2.metric("Alerts", f"{m['alerts']:,}")
            k3.metric("Missed Attacks", f"{m['missed_attacks']:,}")
            k4.metric("False Alerts", f"{m['false_alerts']:,}")
            k5.metric("False Alerts / 10k Benign", f"{m['fa_per_10k_benign']:.2f}")
        display_cols = ["step", "true_label", "predicted", "score", "alert"]
        table_ph.dataframe(sl[display_cols].tail(25), use_container_width=True, hide_index=True)
        time.sleep(0.05)


def render_results(cfg: dict) -> None:
    _page_header("Results", "Per-attack acceptance (T1), confusion matrices, edge cases (T3/T5), and guard false-degraded rate (T6)")

    st.subheader("1. Per-Attack Acceptance (T1)")
    t1 = read_t1_results()
    if t1["ok"]:
        tiers = cfg["t01_tiers"]
        st.caption(
            f"Tiers (set after seeing v1 results): Tier 1 (>=5,000 flows: flagged >={tiers['T1_FLAGGED']*100:.0f}%, correct >={tiers['T1_CORRECT']*100:.0f}%); "
            f"Tier 2 (500-4,999: >={tiers['T2_FLAGGED']*100:.0f}% / >={tiers['T2_CORRECT']*100:.0f}%); "
            f"Tier 3 (100-499: 95% Wilson CI vs Tier 2 thresholds); <100: NOT EVALUABLE; BENIGN: FPR <= 0.1%."
        )
        cols = [c for c in ("class", "n_flows", "tier", "flagged_share", "correct_class_share", "verdict") if c in t1["table"].columns]
        st.dataframe(t1["table"][cols], use_container_width=True, hide_index=True)
    else:
        st.warning(t1["error"])

    st.subheader("2. Confusion Matrices")
    imgs = list_confusion_matrix_images()
    if imgs["reports_figures"]:
        cols = st.columns(2)
        for idx, (label, path) in enumerate(imgs["reports_figures"]):
            cols[idx % 2].image(path, caption=label)
    else:
        st.warning(missing_file_message("reports/figures/*.png", "scripts/05_evaluate_model.py"))

    if imgs["b10_lightgbm_cards"]:
        cols2 = st.columns(2)
        for idx, (label, path) in enumerate(imgs["b10_lightgbm_cards"]):
            cols2[idx % 2].image(path, caption=label)
    else:
        st.warning(missing_file_message("reports/model_cards_v2/cic_lightgbm_*", "scripts/b10_model_comparison.py"))

    st.subheader("3. Edge-Case Findings (T3 & T5) and Guard False-Degraded Rate (T6)")
    for header, hint in [
        ("## Edge cases (T3)", "pytest tests/prototype/test_edge_cases.py"),
        ("## Edge-case impact (T5)", "scripts/t05_edge_measure.py"),
        ("## Guard false-degraded rate (T6)", "scripts/t06_guard_false_degraded.py"),
    ]:
        sec = read_prototype_report_section(header, script_hint=hint)
        if sec["ok"]:
            st.markdown(sec["markdown"])
        else:
            st.warning(sec["error"])


def render_limits() -> None:
    _page_header("Limits", "Scope boundaries and measured weaknesses across Phase B evaluations")

    v1 = read_v1_results()
    b3 = read_b3_summary()
    b5 = read_b5_summary()
    t1 = read_t1_results()

    v1_rec = v1["metrics"].get("Attack Recall", "n/a") if v1["ok"] else "not available"
    v1_fpr = v1["metrics"].get("Benign FPR", "n/a") if v1["ok"] else "not available"

    tb_recall_str = "not available"
    if b3["ok"]:
        tbl = b3["table"]
        if "split" in tbl.columns:
            tb_rows = tbl[tbl["split"].astype(str).str.contains("time_block", na=False)]
            if not tb_rows.empty:
                tb_recall_str = f"{float(tb_rows.iloc[0]['attack_recall']) * 100:.1f}%"

    b5_mean_str = f"{b5['single_mean_det']*100:.1f}%" if (b5["ok"] and b5["single_mean_det"] is not None) else "not available"
    b5_fam_str = f"{b5['family_det']*100:.1f}%" if (b5["ok"] and b5["family_det"] is not None) else "not available"

    bot_verdict = "not available"
    if t1["ok"]:
        bot_rows = t1["table"][t1["table"]["class"] == "Bot"]
        if not bot_rows.empty:
            bot_verdict = str(bot_rows.iloc[0]["verdict"])

    st.markdown(
        f"""
- **Lab dataset (`CIC-IDS2017`):** All prototype models and thresholds were trained and tested on lab-captured CIC-IDS2017 flow CSVs, not enterprise production traffic.
- **Random-split numbers:** v1 test metrics (Attack Recall **{v1_rec}**, Benign FPR **{v1_fpr}**) come from a random 70/15/15 stratified split.
- **Harder regimes score lower:** Under the contiguous time-block split (B3), attack recall dropped to **{tb_recall_str}**; against unseen attacks at the strict 0.1% FPR operating point (B5), mean single-class detection was **{b5_mean_str}** (**{b5_fam_str}** when the whole DoS/DDoS family was held out).
- **`Bot` fails its acceptance test:** In T1 per-attack acceptance, `Bot` verdict is **{bot_verdict}** (below Tier 3 thresholds).
- **Single-flow scoring:** The model scores one flow record at a time with no cross-flow session or host state.
- **No live traffic:** All inputs in this prototype come from offline parquet splits or uploaded flow CSVs.
- **Not production-ready:** This prototype is detection-only and requires live calibration, drift monitoring, and operational hardening before any prevention action.
"""
    )


def main() -> None:
    st.set_page_config(page_title="ThreatOps Detection Prototype", layout="wide")
    cfg = get_app_config()
    bin_bundle, multi_det = load_detectors(cfg["binary_model_path"], cfg["multi_model_path"])

    page = st.sidebar.radio("Navigation", ["Overview", "Detect a flow", "Replay", "Results", "Limits"])
    st.sidebar.caption("Detection-only prototype. No blocking or host actions.")

    if page == "Overview":
        render_overview(cfg)
    elif page == "Detect a flow":
        render_detect_flow(cfg, multi_det)
    elif page == "Replay":
        render_replay(cfg, bin_bundle, multi_det)
    elif page == "Results":
        render_results(cfg)
    else:
        render_limits()


if __name__ == "__main__":
    main()
