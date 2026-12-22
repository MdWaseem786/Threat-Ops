# ThreatOps Progress Tracker

## Status Overview
- Current Phase: Phase B (Detection Hardening & Evaluation Ladder)
- Gate Status: Phase A PASSED; Phase B in progress
- Frozen Assets: SHA-256 recorded in docs/hashes_v1.json

## Phase B Plan & Status
- [x] B1: UNSW correct split (175,341 train / 82,332 test) vs reversed split
  - Official split measured (reproducible): Binary Acc: 87.49%, Attack Recall: 98.48%, Attack F1: 0.8966, Benign FPR: 25.97%, Multiclass Accuracy: **72.40%**, Multiclass Macro-F1: **0.4217** (identical across three runs after `deterministic=True`, `force_row_wise=True`).
  - **Superseded values:** Earlier non-deterministic multiclass runs (Macro-F1 **0.4337** / 72.91% and **0.3802** / 67.52%) are **superseded** by **0.4217** (accuracy **72.40%**).
  - Side-by-side comparison with reversed split documented in `reports/hardening_results.md`.
  - Report writer fixed: `scripts/b01_unsw_official.py` idempotently replaces only `## Stage B1` via `replace_report_section` and cleans prior CSV rows without overwriting other report sections (verified via unit tests).
  - Reproducibility unit test: `tests/test_b01_b03b.py::test_unsw_b1_multiclass_reproducible` trains the multiclass model twice on a tiny synthetic dataset with final params and asserts identical predictions.
- [x] B2: Stability on CIC (5-fold stratified CV & 5 seeds)
  - 5-fold CV measured: Macro-F1 mean = 0.9695, std = 0.0048 (Target: mean >=0.90, std <=0.02 -> PASSED).
  - 5 seeds measured: Macro-F1 mean = 0.9363, std = 0.0067; Binary F1 = 0.9994 +/- 0.0000.
  - Untouched test confirmation: Attack Recall = 0.9995, FPR = 0.0016.
- [x] B3: Time-block split on CIC (contiguous blocks vs random split)
  - Time-block measured: Attack F1 = 0.9520, Attack Recall = 92.38%, FPR = 0.110% vs Control F1 = 0.9963, Recall = 99.95%, FPR = 0.143%.
  - Follow-up diagnostic: Script `scripts/b03b_drift_diagnostic.py` and helpers `src/hardening/drift_diag.py` implemented. Evaluates predicted probability distributions, standardized mean differences (top 10 drifted features with raw medians), and nearest-centroid distance to benign for Bot and DoS GoldenEye with idempotent section insertion.
- [ ] B4: Corrected labels check (data/raw/cic_corrected)
- [x] B5: Unseen-attack test on CIC (leave-one-class-out >=500 samples; run manually by user)
  - **Headline result (committed; do not rerun):** With a class removed from training, mean detection at benign FPR 0.1% was ~37.9% across single-class hold-outs (Bot 0%, SSH-Patator 0.8%, PortScan 9.1%, DoS Hulk 18.0%, DoS slowloris 89.6%). When the whole DoS/DDoS family was held out together: 12.9% detected at 0.1% FPR.
  - Results committed in `reports/b05_unseen_results.csv` and `reports/hardening_results.md § Stage B5`.
- [x] B6: Calibration, operating points (FPR at 0.1%, 0.5%, 1.0%), and base rate
  - ECE = 0.00131 across 10 quantile bins on test set. Target: none set; Gate status: n/a (measurement only).
  - Val-calibrated FPR <= 0.1% yields threshold 0.76230, test FPR = 0.097%, test attack recall = 99.843%, precision = 99.53%, false alerts = 965.0/million flows.
  - Text corrected: Reasoning reflects measured 99.84% recall; base-rate interpretations match precision numbers (50.88%, 91.27%, 99.14%); note added regarding lab-to-deployment FPR transfer assumption.
- [x] B7: Robustness test (Gaussian noise, zeroed columns, scale shifts)
  - Target: none set; Gate status: n/a (measurement only).
  - Findings note corrected: Gaussian noise at 1%, 5%, 10% collapsed recall (99.94% -> 14.47%, 5.36%, 4.49%) and raised benign FPR (0.156% -> ~3-4.5%); zeroing 10% features cost 2.4 F1 points on average and 6.4 at worst; scale shifts (+20%/-20%) cost 30.7 and 72.6 recall points.
  - Cause under investigation (see B7b); do not cite as model resilience.
- [x] B7b: Noise sensitivity & collapse diagnostic (`scripts/b07b_noise_diagnostic.py`)
  - Target: none set; Gate status: n/a (measurement only).
  - Sanity check: Raw-space empirical std ratio was 1.0036 for `ACK Flag Count` only.
  - Per-feature sensitivity: Identified most damaging features (`Init_Win_bytes_backward` drops recall to 66.50%; `Bwd Header Length` drops recall to 78.43%). Heavy-tailed discrete features have massive global std vs. small median step sizes (ratios up to 15,149x).
  - Alternative noise models: Multiplicative relative noise retains **97.64% recall** (F1: 0.9870) at 1% noise and **85.33% recall** (F1: 0.9197) at 5% noise. Additive noise with integer rounding/clipping behaves identically to standard additive noise (14.48% recall).
  - Diagnostic conclusion: The per-feature ratio does not rank damage; `Flow IAT Min` has the largest ratio among the top five but the least damage. Global std scaling is not established. Untested alternatives include exact zeros/sentinel values in window/header features and compounding across 43 features. Script now emits the 10 most common training values for the two cited features when rerun.
- [x] B8: Error analysis for weakest classes (CIC & UNSW)
  - Target: none set; Gate status: n/a (measurement only).
  - Column labeled "Hypotheses (not tested)".
  - "Flagged as attack at all" documented for CIC weak classes: 40.0% (Infiltration), 50.0% (Heartbleed), 85.6% (Bot), 91.3% (Web Attack), 99.6% (DoS Slowhttptest).
  - UNSW B8 updated using the reproducible B1 artifact: Analysis (F1: 0.0899, 94.4% flagged), Backdoor (F1: 0.0424, 94.5% flagged), Shellcode (F1: 0.3529, 97.9% flagged), Worms (F1: 0.0344, 100.0% flagged).
  - `scripts/b08_error_analysis.py` updated (2026-12-02) to derive UNSW rare-class interpretation sentences dynamically from each row's top-3 confusion list (`replace_report_section` in-place); two-run `fc.exe` confirmation pending user rerun.
- [x] B9: Speed and size benchmark (latency, throughput, model sizes)
  - Target: none set; Gate status: n/a (measurement only).
  - Binary model (`cic_ids2017_binary_model.joblib`): 0.31 MB; End-to-end dict latency = 15.49 ms (median) / 35.47 ms (p95); Model-only NumPy latency = 1.739 ms (median) / 2.959 ms (p95); Batch throughput = 214,807 flows/s (100k) and 50,621 flows/s (1k).
  - Multiclass model (`cic_ids2017_best_model.joblib`): 3.31 MB; End-to-end dict latency = 33.08 ms (median) / 63.48 ms (p95); Model-only NumPy latency = 20.872 ms (median) / 39.623 ms (p95); RF `n_jobs=1` copy = 4.352 ms; Batch throughput = 208,390 flows/s (100k) and 17,305 flows/s (1k).
  - `## Stage B9` restored in `reports/hardening_results.md`.

- [ ] B10: Model comparison and report cards (reduced B10: LGBM, RF, Extra Trees, MLP)
  - Code reviewed (`src/hardening/modelcards.py`, `scripts/b10_model_comparison.py`, `tests/test_b10_modelcards.py`); uses v1 CIC splits, 150k benign + all attack training cap, deterministic seed 42, validation 0.1%-FPR + default 0.5 thresholds, and pre-specified selection rule (highest macro-F1, 0.2-pt tie-breaker to faster model; v1 model not replaced).
  - 20,000-row smoke run (`--max-train-rows 20000`) passed end-to-end (8 model-card directories of 11 files each verified, then smoke outputs deleted). Full run pending user execution.
- [x] B11: Evaluation ladder summary table and `reports/figures/ladder.png` (`scripts/b11_ladder.py`)
  - Aggregates measured numbers from `reports/hardening_results.md`, `reports/experiments_v2.csv`, and `reports/b05_unseen_results.csv` without retraining.
  - Documents that rungs use different test sets, caps, and models (direction across regimes, not one comparable series) plus Phase B limitations.

### Next Steps
- User verification runs: `scripts/b10_model_comparison.py` (full reduced B10 comparison), `scripts/t06_guard_false_degraded.py` (5,000-record guard false-degraded check), `scripts/b08_error_analysis.py` twice with `fc.exe` comparison, and `scripts/b11_ladder.py` refresh.
- Remaining Phase B items: **B4** (`data/raw/cic_corrected` if downloaded) and **reduced B10** full run.
- Following Phase B closure: **Phase C** (cross-dataset generalization / standardized NetFlow schema).

### Prototype Test Harness & Guarded Predict
- [x] T1: Per-attack acceptance full run complete (`scripts/t01_attack_acceptance.py` → `reports/t01_results.csv`, `tests/prototype/test_attack_acceptance.py`); T1 report section notes random-split scope vs B3/B5.
- [x] T2: Stream scenarios full run complete (`scripts/t02_stream_scenarios.py` → `reports/prototype_test_report.md § T2`).
- [x] T3: Edge cases (`tests/prototype/test_edge_cases.py`: 9 passed, 3 xfailed on v1 `detect.predict` silent zero-fill).
- [x] T4: Regression snapshot full run complete (`scripts/t04_make_snapshot.py` → `tests/prototype/golden_flows.csv`, `tests/prototype/test_regression.py`).
- [x] T5: Edge-case impact measurement (`scripts/t05_edge_measure.py` → `reports/prototype_test_report.md § Edge-case impact (T5)`): empty dict predicted `BENIGN` (0.8918); 5 random features removed changed predicted class on 9/62 (14.5%) real records (9/64 = 14.1% across all real-record probes).
- [ ] T6: Guard false-degraded rate (`scripts/t06_guard_false_degraded.py`) — implemented, full 5,000-record run pending user execution.
- [x] T7 Parts A+B: `scripts/t07_per_attack_scorecard.py --part ab` reads existing v1/T1/B5/B3 results and measures the v1 binary model on the untouched test split using validation-benign thresholds; writes `reports/t07_scorecard.csv` and replaces only `## Per-attack scorecard (T7)` in the prototype report. Latest run completed in 7.5 seconds; 10 attack classes had at least 100 test flows.
- [ ] T7 Part C: Five-fold stratified tiny-class CV is implemented but intentionally not run here; run `.venv\Scripts\python.exe scripts\t07_per_attack_scorecard.py --part cv` to update the CV table and CSV columns. Each fold fits its scaler and model on that fold's training rows only; benign training rows are capped at 150,000.
- T7 verification: `pytest -q` completed with 78 passed, 3 skipped, and 4 xfailed; `check_frozen.py` passed.
- [x] Guarded prediction wrapper (`src/guarded_detect.py`, `tests/prototype/test_guarded_detect.py`): `guarded_predict(record, allow_missing=False)` validates dict type, non-empty input, missing features, NaN/`+/-inf`/non-numeric values, extra unknown features, and extreme values (>50 training std via scaler `mean_`/`scale_`), adding `input_quality` (`"ok"`/`"degraded"`) and `issues` without modifying the input dict.
- **Frozen v1 interface note:** `src/detect.py` is unchanged and frozen (`check_frozen.py` verified). Any future prevention/blocking module in `src/prevention/` MUST call `guarded_predict`, NOT `src.detect.predict`.
- [x] Live containment demo (`app_live/server.py`, `app_live/static/`, `src/live_demo/`, `src/enforcers/iptables_enforcer.py`, `scripts/build_demo_flows.py`, `scripts/run_live.py`, `scripts/live_smoke.py`, `scripts/attack.sh`, `tests/test_live_demo.py`):
  - `guarded_predict_many` added to `src/guarded_detect.py` (in-memory `n_jobs=1`, batch inference, 200-record parity verified).
  - `data/demo/demo_flows.parquet` built (29,585 flows across 13 classes).
  - `ContainmentController` implements risk-tiered wall-clock countdowns (`CRITICAL` 3s, `HIGH` 5s, `MEDIUM` 8s), half-delay DoS rate-limiting, TTL blocklist, allowlist protection, and `logs/live_actions.jsonl` logging.
  - Single-page dark UI served from `app_live/static/` over `ThreadingHTTPServer` + `/api/stream` SSE with remote-IP access control; polished popup positioning (centred below header, 4s auto-dismiss), dark-theme scrollbars, and muted strike-through `DROPPED (blocked)` log rows with alert suppression for blocked sources (verified via `pytest -q` and `scripts/live_smoke.py`).
  - `IptablesEnforcer` (`src/enforcers/iptables_enforcer.py`) enforces dedicated `THREATOPS` chain rules on Linux when `DRY_RUN=false` and refuses non-Linux or missing `sudo -n /usr/sbin/iptables -S`.
  - `scripts/attack.sh` triggers `/api/launch` and polls `/api/health` for 50s.
  - Optional `THREATOPS_SOURCE=live` CSV tailer not implemented (remains replay mode).
- Operating threshold stored in `config.yaml` under `prototype.operating_threshold: 0.7623` (B6 value).
- [x] Simulated prevention policy and replay (`src/prevention/`, `src/pipeline.py`, `scripts/p01_simulate_prevention.py`, `scripts/p02_prevention_report.py`): policy values live under `prevention:` in config; v1 test flows are batch-scored and sent through an in-memory blocklist with an append-only audit. Source addresses use documentation ranges and are marked simulated. `DryRunEnforcer` only records “would block”; real enforcement is NOT implemented. Verification: `pytest -q` reported 93 passed, 3 skipped, 4 xfailed; `check_frozen.py` passed. The 1,000-flow replay and report completed; measured outcomes are in `reports/prevention_results.md`.
  - Next step: real packets and a lab; keep real enforcement out of this simulated stage.
- [x] Streamlit dashboard (`app/streamlit_app.py`, helpers in `src/app_helpers.py`, unit tests in `tests/test_app_helpers.py`):
  - Six sidebar pages: **Overview** (v1, B6, B3, B5, B10, `ladder.png`), **Detect a flow** (`guarded_predict` per row on sampled test flows or uploaded CSV capped at 300 rows, top-10 scaled features), **Replay** (batch-scored `benign only`, `burst`, and `mixed 99/1` scenarios with running alert metrics), **Live Monitor** (full CIC test split pre-scored once with the batch binary and multiclass models, cached via `st.cache_data`; Start/Pause/Stop, 5–200 flows/s, benign-only or 99/1 background, test-class attack bursts, last-30-event feed, counters, and B6 severity bands), **Results** (T1 table + tiers, confusion matrices from `reports/figures/` and `reports/model_cards_v2/cic_lightgbm_*`, T3/T5/T6 sections from `reports/prototype_test_report.md`), and **Limits**.
  - Live Monitor documents that flows are recorded test data, uses batch scoring instead of the roughly 80 ms guarded single-flow path, reads the T6 degraded rate from the prototype report, and does not apply the guard to clean cached flows. It performs no writes to `models/`, `data/`, or `reports/` and takes no blocking action.
  - Detection-only: displays detections and metrics only, never writes to `models/`, `data/`, or `reports/`, and takes no blocking action.
  - Headless 10-second smoke test (`streamlit run app/streamlit_app.py --server.headless true`) verified `ALIVE_AFTER_10S: True` and `/_stcore/health -> (200, 'ok')`. Run command: `.venv\Scripts\python.exe -m streamlit run app/streamlit_app.py`.

### Stages B6-B9 Summary
| Stage / Evaluation Check | Headline Measured Result | Target | Gate Status |
| :--- | :--- | :--- | :--- |
| **B6: Probability Calibration** | ECE = **0.00131** (10 quantile bins on test) | none set | n/a (measurement only) |
| **B6: Low-FPR Operating Point** | Benign FPR = **0.097%** at Recall = **99.84%** ($\tau = 0.7623$) | none set | n/a (measurement only) |
| **B7: Robustness (Feature Zeroing)** | Mean Attack F1 = **0.9743** ($\Delta = -0.0242$ dropping 10% features) | none set | n/a (measurement only) |
| **B7: Robustness (Additive Noise)** | Attack Recall = **14.47%** (1% std); Recall = **4.49%** (10% std) | none set | n/a (measurement only) |
| **B7b: Noise Diagnostic (Multiplicative)** | Attack Recall = **97.64%** (1% noise); Recall = **85.33%** (5% noise) | none set | n/a (measurement only) |
| **B8: Error Analysis (CIC-IDS2017)** | Infiltration (F1: 0.5714, 40% flagged), Heartbleed (F1: 0.6667, 50% flagged), Bot (F1: 0.7764, 85.6% flagged) | none set | n/a (measurement only) |
| **B8: Error Analysis (UNSW-NB15)** | Analysis (F1: 0.0899, 94.4% flagged), Backdoor (F1: 0.0424, 94.5% flagged), Worms (F1: 0.0344, 100.0% flagged) | none set | n/a (measurement only) |
| **B9: Binary Batch Throughput** | **214,807 flows/s** (100k batch); 50,621 flows/s (1k batch) | none set | n/a (measurement only) |
| **B9: Model-Only Single Latency** | Binary: **1.739 ms** median; Multiclass: **20.872 ms** median | none set | n/a (measurement only) |

## Done (Phase A)
- [x] **Stage 0: Environment & Raw Data Verification**
  - Confirmed all 9 required packages functional with zero extra dependencies.
  - Inspected 2,830,743 CIC-IDS2017 rows (8 files). Verified no IP/timestamp identifiers; only `Destination Port` present.
  - Inspected UNSW-NB15: recorded inverted file naming (`unsw_train.csv`: 82,332, `unsw_test.csv`: 175,341) without swapping.
- [x] **Stage 1: CIC-IDS2017 Pipeline & Gate Verification**
  - Converted raw CSVs to interim Parquet once (`float32`).
  - Cleaned dataset: dropped 2,867 NaN/Inf rows, 329,691 duplicates, 8 constant columns.
  - Normalized unicode labels; merged Web Attack variants into "Web Attack".
  - Extracted identifier side table (`row_id`, `Destination Port`).
  - Created 70/15/15 stratified, deduplicated splits (Train: 1,748,729; Val: 374,728; Test: 374,728).
  - Feature selection: dropped 25 collinear features (>0.95), retaining 43 flow features.
  - Logged all baseline and progression models to `reports/experiments.csv`.
  - Trained final binary LightGBM and multiclass RandomForest.
  - **Gate Verification on Untouched Test Set (374,728 samples):**
    - Binary Accuracy: **99.873%** (Target: >=99.0%) -> **PASS**
    - Attack Recall: **99.944%** (Target: >=98.0%) -> **PASS**
    - Benign FPR: **0.142%** (Target: <=1.0%) -> **PASS**
    - Multiclass Macro-F1: **0.9122** (Target: >=0.900) -> **PASS**
    - Large Class F1: All large classes >= 0.99 (BENIGN: 0.9990, DDoS: 0.9994, GoldenEye: 0.9922, DoS Hulk: 0.9974, PortScan: 0.9943) -> **PASS**
  - Destination Port Ablation: +0.022% difference (negligible lift; flow statistics alone suffice).
  - Single-Feature Leakage Check: Max accuracy 93.51% (zero leakage).
- [x] **Stage 2: UNSW-NB15 Benchmark Evaluation**
  - Prepared 42 features (excluding `attack_cat` and `id`).
  - Evaluated on official test file (175,341 rows).
  - Measured Attack F1-Score: **0.9215** (Target: ~0.90+) with 89.98% Accuracy and 2.36% FPR.
  - Transparently reported rare classes (`Analysis`: 0.0522 F1, `Backdoor`: 0.0564 F1, `Shellcode`: 0.3148 F1, `Worms`: 0.0481 F1).
- [x] **Stage 3: Cross-Dataset Incompatibility Analysis**
  - Documented fundamental architectural differences between CICFlowMeter and Bro/Argus feature spaces in `reports/results.md`.
  - Recommended standardized NetFlow v9 / IPFIX pipeline for future cross-domain adaptation.
- [x] **Stage 4: Packaging & Interface Verification**
  - Exported complete bundles with scalers and metadata to `models/`.
  - Built stable `src/detect.py` prediction interface.
  - Validated simulation replay with `scripts/06_demo_detection.py`.
  - Fully verified unit and smoke test suite: 12 tests passed in 3.11s (`pytest -q`).

## Measured Results Summary Table
| Dataset | Evaluation Split | Task | Primary Metric | Measured Value | Gate Target | Gate Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| CIC-IDS2017 | Untouched Test (374,728) | Binary | Accuracy | **99.873%** | >= 99.0% | **PASSED** |
| CIC-IDS2017 | Untouched Test (374,728) | Binary | Attack Recall | **99.944%** | >= 98.0% | **PASSED** |
| CIC-IDS2017 | Untouched Test (374,728) | Binary | Benign FPR | **0.142%** | <= 1.0% | **PASSED** |
| CIC-IDS2017 | Untouched Test (374,728) | Multiclass | Macro-F1 | **0.9122** | >= 0.900 | **PASSED** |
| CIC-IDS2017 | Untouched Test (374,728) | Multiclass | Large Classes F1 | **>= 0.992** | >= 0.990 | **PASSED** |
| UNSW-NB15 | Official Test (175,341) | Binary | Attack F1-Score | **0.9215** | ~0.90+ | **MET** |

## Known Issues & Operating Notes
- `src/prevention/` intentionally maintained empty until future inline blocking phase.
- Destination Port and IDs are strictly preserved in side tables (`*_identifiers.parquet`) and decoupled from model features.
- `src/detect.py` is frozen and unchanged; future prevention/blocking components must call `src/guarded_detect.py:guarded_predict` instead of `src.detect.predict`.

- B10 (CIC only) full run DONE (commit 26aeb88): winner lightgbm by the macro-F1 rule (gap to random_forest 0.024, about one Heartbleed flow). Binary at the validation 0.1% threshold: LightGBM F1 0.9967, recall 99.87%, FPR 0.106%. UNSW part of B10 and B4 NOT done. v1 models unchanged.
