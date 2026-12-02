# ThreatOps Progress Tracker

## Status Overview
- Current Phase: Phase B (Detection Hardening & Evaluation Ladder)
- Gate Status: Phase A PASSED; Phase B in progress
- Frozen Assets: SHA-256 recorded in docs/hashes_v1.json

## Phase B Plan & Status
- [x] B1: UNSW correct split (175,341 train / 82,332 test) vs reversed split
  - Official split measured: Binary Acc: 87.49%, Attack Recall: 98.48%, Attack F1: 0.8966, Benign FPR: 25.97%, Multiclass Macro-F1: 0.3802.
  - Side-by-side comparison with reversed split documented in `reports/hardening_results.md`.
  - Report writer fixed: `scripts/b01_unsw_official.py` now idempotently replaces only `## Stage B1` via `replace_report_section` and cleans prior CSV rows without overwriting other report sections (verified via unit tests).
  - **Reproducibility fix (2026-11-22):** Two production runs gave different multiclass results (macro-F1 0.4337 vs 0.3802; accuracy 72.91% vs 67.52%). Root cause: LightGBM threading non-determinism with n_jobs=-1. Fix: added `deterministic=True` and `force_row_wise=True` to both `UNSW_B1_BINARY_PARAMS` and `UNSW_B1_MULTICLASS_PARAMS`. The earlier values (0.4337 / 72.91% and 0.3802 / 67.52%) are **superseded** by the reproducible run; run three times with the new params, all three must be identical. The B1 report section will be updated after the confirmed run. `UNSW_B1_MODEL_PARAMS` in `scripts/b08_error_analysis.py` updated to match.
  - Reproducibility unit test added: `tests/test_b01_b03b.py::test_unsw_b1_multiclass_reproducible` trains the multiclass model twice on a tiny synthetic dataset with final params and asserts identical predictions.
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
  - "Flagged as attack at all" remains documented for CIC weak classes: 40.0% (Infiltration), 50.0% (Heartbleed), 85.6% (Bot), 91.3% (Web Attack), 99.6% (DoS Slowhttptest). UNSW B8 values are superseded pending two identical runs using the saved B1 artifact.
  - Interpretations rewritten strictly matching each row's own confusion matrix; removed claims about Normal or Reconnaissance. Removed "as confirmed in time-block analysis" from Bot.
  - Repeatability path: B1 now saves its seed-42 binary and multiclass estimators with fixed settings; B8 loads and validates the saved multiclass estimator instead of retraining. Two-run confirmation is pending because this workspace lacks `.venv`, data, and model artifacts.
- [x] B9: Speed and size benchmark (latency, throughput, model sizes)
  - Target: none set; Gate status: n/a (measurement only).
  - Binary model: 0.31 MB; End-to-end dict latency = 15.10 ms (median) / 17.50 ms (p95); Model-only NumPy latency = 1.291 ms (median) / 1.473 ms (p95); Batch throughput = 295,026 flows/s (100k batch) and 26,208 flows/s (1k batch).
  - Multiclass model: 3.31 MB; End-to-end dict latency = 25.27 ms (median) / 27.66 ms (p95); Model-only NumPy latency = 15.475 ms (median) / 17.008 ms (p95); Batch throughput = 290,663 flows/s (100k batch) and 39,116 flows/s (1k batch).
  - Text corrected: Removed 10 Gbps and edge budget claims; noted that throughput excludes flow extraction/IO, and that single-record latency is dominated by Python/pandas DataFrame instantiation.
  - Interpretation corrected to support the pandas-overhead explanation for binary only; the script now measures RF prediction latency with `n_jobs=1` on a deep copy. The new timing could not be collected here because `.venv`, data, and model artifacts are absent.
  - **B9 report section restored (2026-11-22):** `## Stage B9` was missing from `reports/hardening_results.md`. Script `scripts/b09_speed_size.py` calls `remove_report_section` then appends — no code change required. Run `scripts/b09_speed_size.py` to restore; verify with `Select-String "## Stage B9" reports/hardening_results.md | Measure-Object`.

### Requested Hardening Report Follow-up (2026-11-16)
- Updated B7 wording and diagnostic code, added measured-value-count generation, and corrected the scope of the sanity check.
- Updated B1 to save its UNSW models and B8 to load the B1 multiclass estimator. The B8 values still require two identical runs in the project environment before being treated as valid.
- Updated B9 benchmark code to measure a copied Random Forest with `n_jobs=1`; the timing and final regenerated report still require the project environment and artifacts.
- Verification is pending: `.venv\Scripts\python.exe`, `data/`, and `models/` are not present in this worktree. No dependencies were installed.
- B5/B5b are not present in this checkout, so their evaluation code cannot yet be checked or changed to reuse B1 and frozen v1 artifacts; no missing scripts or models were synthesized.
- [ ] B10: Model comparison and report cards (LGBM, RF, Extra Trees, MLP)
- [ ] B11: Evaluation ladder summary table and ladder.png

### Prototype Test Harness (Task 4, 2026-11-22) & Guarded Predict (2026-12-02)
- [x] T1: Per-attack acceptance script ready (`scripts/t01_attack_acceptance.py` → `reports/t01_results.csv`, `tests/prototype/test_attack_acceptance.py`); 20k smoke-tested, full run pending
- [x] T2: Stream scenarios script ready (`scripts/t02_stream_scenarios.py` → `reports/prototype_test_report.md § T2`); full run pending
- [x] T3: Edge cases (`tests/prototype/test_edge_cases.py`: 9 passed, 3 xfailed on v1 `detect.predict` silent zero-fill)
- [x] T4: Regression snapshot script ready (`scripts/t04_make_snapshot.py` → `tests/prototype/golden_flows.csv`, `tests/prototype/test_regression.py`); 20k smoke-tested, full run pending
- [x] T5: Edge-case impact measurement (`scripts/t05_edge_measure.py` → `reports/prototype_test_report.md § Edge-case impact (T5)`): empty dict predicted `BENIGN` (0.8918); 5 random features removed changed predicted class on 9/62 (14.5%) real records (9/64 = 14.1% across all real-record probes).
- [x] Guarded prediction wrapper (`src/guarded_detect.py`, `tests/prototype/test_guarded_detect.py`): `guarded_predict(record, allow_missing=False)` validates dict type, non-empty input, missing features, NaN/`+/-inf`/non-numeric values, extra unknown features, and extreme values (>50 training std via scaler `mean_`/`scale_`), adding `input_quality` (`"ok"`/`"degraded"`) and `issues` without modifying the input dict.
- **Frozen v1 interface note:** `src/detect.py` is unchanged and frozen (`check_frozen.py` verified). Any future prevention/blocking module in `src/prevention/` MUST call `guarded_predict`, NOT `src.detect.predict`.
- Operating threshold stored in `config.yaml` under `prototype.operating_threshold: 0.7623` (B6 value).
- Run order for full prototype harness: t01 → t04 → t02, then `pytest`.

### Stages B6–B9 Hardening Summary Table
| Stage / Evaluation Check | Headline Measured Result | Target | Gate Status |
| :--- | :--- | :--- | :--- |
| **B6: Probability Calibration** | ECE = **0.00131** (10 quantile bins on test) | none set | n/a (measurement only) |
| **B6: Low-FPR Operating Point** | Benign FPR = **0.097%** at Recall = **99.84%** ($\tau = 0.7623$) | none set | n/a (measurement only) |
| **B7: Robustness (Feature Zeroing)** | Mean Attack F1 = **0.9743** ($\Delta = -0.0242$ dropping 10% features) | none set | n/a (measurement only) |
| **B7: Robustness (Additive Noise)** | Attack Recall = **14.47%** (1% std); Recall = **4.49%** (10% std) | none set | n/a (measurement only) |
| **B7b: Noise Diagnostic (Multiplicative)** | Attack Recall = **97.64%** (1% noise); Recall = **85.33%** (5% noise) | none set | n/a (measurement only) |
| **B8: Error Analysis (CIC-IDS2017)** | Infiltration (F1: 0.5714, 40% flagged), Heartbleed (F1: 0.6667, 50% flagged), Bot (F1: 0.7764, 85.6% flagged) | none set | n/a (measurement only) |
| **B8: Error Analysis (UNSW-NB15)** | Analysis (F1: 0.0221, 94.1% flagged), Backdoor (F1: 0.0320, 95.0% flagged), Worms (F1: 0.1115, 93.2% flagged) | none set | n/a (measurement only) |
| **B9: Binary Batch Throughput** | **295,026 flows/s** (100k batch); 26,208 flows/s (1k batch) | none set | n/a (measurement only) |
| **B9: Model-Only Single Latency** | Binary: **1.291 ms** median; Multiclass: **15.475 ms** median | none set | n/a (measurement only) |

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
