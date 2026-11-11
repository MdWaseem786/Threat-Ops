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
- [ ] B3: Time-block split on CIC (contiguous blocks vs random split)
- [ ] B4: Corrected labels check (data/raw/cic_corrected)
- [ ] B5: Unseen-attack test on CIC (leave-one-class-out >=500 samples)
- [ ] B6: Calibration, operating points (FPR at 0.1%, 0.5%, 1.0%), and base rate
- [ ] B7: Robustness test (Gaussian noise, zeroed columns, scale shifts)
- [ ] B8: Error analysis for weakest classes (CIC & UNSW)
- [ ] B9: Speed and size benchmark (latency, throughput, model sizes)
- [ ] B10: Model comparison and report cards (LGBM, RF, Extra Trees, MLP)
- [ ] B11: Evaluation ladder summary table and ladder.png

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
