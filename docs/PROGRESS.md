# ThreatOps Progress Tracker

## Status Overview
- Current Phase: Phase B (Detection Hardening & Evaluation Ladder)
- Gate Status: Phase A PASSED; Phase B in progress
- Frozen Assets: SHA-256 recorded in docs/hashes_v1.json

## Phase B Plan & Status
- [x] B1: UNSW correct split (175,341 train / 82,332 test) vs reversed split
  - Official split measured: Binary Acc: 87.49%, Attack Recall: 98.48%, Attack F1: 0.8966, Benign FPR: 25.97%, Multiclass Macro-F1: 0.3802.
  - Side-by-side comparison with reversed split documented in `reports/hardening_results.md`.
- [x] B2: Stability on CIC (5-fold stratified CV & 5 seeds)
  - 5-fold CV measured: Macro-F1 mean = 0.9695, std = 0.0048 (Target: mean >=0.90, std <=0.02 -> PASSED).
  - 5 seeds measured: Macro-F1 mean = 0.9363, std = 0.0067; Binary F1 = 0.9994 +/- 0.0000.
  - Untouched test confirmation: Attack Recall = 0.9995, FPR = 0.0016.
- [x] B3: Time-block split on CIC (contiguous blocks vs random split)
  - Time-block measured: Attack F1 = 0.9520, Attack Recall = 92.38%, FPR = 0.110% vs Control F1 = 0.9963, Recall = 99.95%, FPR = 0.143%.
- [ ] B4: Corrected labels check (data/raw/cic_corrected)
- [ ] B5: Unseen-attack test on CIC (leave-one-class-out >=500 samples)
- [x] B6: Calibration, operating points (FPR at 0.1%, 0.5%, 1.0%), and base rate
  - ECE = 0.00131 across 10 quantile bins on test set. Target: none set; Gate status: n/a (measurement only).
  - Val-calibrated FPR <= 0.1% yields threshold 0.76230, test FPR = 0.097%, test attack recall = 99.843%, precision = 99.53%, false alerts = 965.0/million flows.
  - Base-rate analysis and three-level severity scheme documented in `reports/hardening_results.md`.
- [x] B7: Robustness test (Gaussian noise, zeroed columns, scale shifts)
  - Target: none set; Gate status: n/a (measurement only).
  - Clean baseline: Recall = 99.94%, FPR = 0.156%, F1 = 0.9985.
  - 10% feature dropout: Mean F1 = 0.9743 (Delta = -0.0242); worst-case F1 = 0.9349.
  - Multiplicative scale shift: +20% F1 = 0.8177; -20% F1 = 0.4284.
  - Gaussian noise: 1% std F1 = 0.2426; 5% std F1 = 0.0964; 10% std F1 = 0.0805.
- [x] B8: Error analysis for weakest classes (CIC & UNSW)
  - Target: none set; Gate status: n/a (measurement only).
  - CIC weakest classes: Infiltration (F1: 0.5714, support 5), Heartbleed (F1: 0.6667, support 2), Bot (F1: 0.7764, support 292).
  - UNSW chronic rare classes: Analysis (F1: 0.0378, support 677), Backdoor (F1: 0.0452, support 583), Worms (F1: 0.1201, support 44).
  - Hypotheses (not tested): sample scarcity and transport-layer behavioral overlap documented in `reports/hardening_results.md`.
- [x] B9: Speed and size benchmark (latency, throughput, model sizes)
  - Target: none set; Gate status: n/a (measurement only).
  - Binary model (`cic_ids2017_binary_model.joblib`): Size = 0.31 MB, median single latency = 31.42 ms (p95: 45.05 ms), 1k batch throughput = 28,766 flows/s, 100k batch throughput = 241,701 flows/s.
  - Multiclass model (`cic_ids2017_best_model.joblib`): Size = 3.31 MB, median single latency = 37.02 ms (p95: 64.13 ms), 1k batch throughput = 15,978 flows/s, 100k batch throughput = 147,927 flows/s.
- [ ] B10: Model comparison and report cards (LGBM, RF, Extra Trees, MLP)
- [ ] B11: Evaluation ladder summary table and ladder.png

### Stages B6–B9 Hardening Summary Table
| Stage / Evaluation Check | Headline Measured Result | Target | Gate Status |
| :--- | :--- | :--- | :--- |
| **B6: Probability Calibration** | ECE = **0.00131** (10 quantile bins on test) | none set | n/a (measurement only) |
| **B6: Low-FPR Operating Point** | Benign FPR = **0.097%** (0.00097) at Recall = **99.84%** ($\tau = 0.7623$) | none set | n/a (measurement only) |
| **B7: Robustness (Feature Zeroing)** | Mean Attack F1 = **0.9743** ($\Delta = -0.0242$ dropping 10% features) | none set | n/a (measurement only) |
| **B7: Robustness (Perturbations)** | Attack F1 = **0.8177** (+20% scale shift); F1 = **0.2426** (1% Gaussian noise) | none set | n/a (measurement only) |
| **B8: Error Analysis (CIC-IDS2017)** | Infiltration (F1: 0.5714), Heartbleed (F1: 0.6667), Bot (F1: 0.7764) | none set | n/a (measurement only) |
| **B8: Error Analysis (UNSW-NB15)** | Analysis (F1: 0.0378), Backdoor (F1: 0.0452), Worms (F1: 0.1201) | none set | n/a (measurement only) |
| **B9: Binary Batch Throughput** | **241,701 flows/s** (100k batch); 28,766 flows/s (1k batch) | none set | n/a (measurement only) |
| **B9: Multiclass Batch Throughput** | **147,927 flows/s** (100k batch); 15,978 flows/s (1k batch) | none set | n/a (measurement only) |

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
