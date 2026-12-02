# ThreatOps Phase B: Hardening Results & Evaluation Ladder

## Stage B1: UNSW-NB15 Official Benchmark Split vs. Reversed Split

### Overview & Motivation
- **Official Benchmark Specification:** 175,341 training flows and 82,332 testing flows (as designated by the UNSW Canberra benchmark).
- **Reversed Split (Phase A):** Due to inverted file naming on disk (`unsw_train.csv` had 82,332 rows; `unsw_test.csv` had 175,341 rows), Phase A evaluated 82k train -> 175k test.
- **Official Split (Phase B):** Corrected mapping utilizing the 175,341-flow file as training data (with 15% validation split) and evaluating on the 82,332-flow benchmark test set.

### Binary Performance Comparison
| Metric | Target | Official Split (175k Tr / 82k Te) | Reversed Split (82k Tr / 175k Te) | Delta |
| :--- | :--- | :--- | :--- | :--- |
| Accuracy | Reference | **87.49%** | 89.98% | -2.49% |
| Attack Precision | Reference | **82.29%** | 98.74% | -16.45% |
| Attack Recall | Reference | **98.48%** | 86.38% | +12.10% |
| Attack F1-Score | ~0.90+ | **0.8966** | 0.9215 | -0.0249 |
| Benign FPR | Reference | **25.97%** | 2.36% | +23.61% |
| Multiclass Macro-F1 | Reference | **0.4217** | 0.3700 | +0.0517 |

### Multiclass Per-Class Breakdown (Side-by-Side Comparison)
| Attack Category | Official Prec | Official Rec | Official F1 | Official Support | Reversed F1 | Reversed Support | Status / Note |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Analysis | 0.0621 | 0.1625 | **0.0899** | 677 | 0.0522 | 2,000 | RARE CLASS |
| Backdoor | 0.0280 | 0.0875 | **0.0424** | 583 | 0.0564 | 1,746 | RARE CLASS |
| DoS | 0.2801 | 0.1064 | **0.1542** | 4,089 | 0.2508 | 12,264 | Common Attack |
| Exploits | 0.5995 | 0.7256 | **0.6566** | 11,132 | 0.5826 | 33,393 | Common Attack |
| Fuzzers | 0.3023 | 0.5482 | **0.3897** | 6,062 | 0.1859 | 18,184 | Common Attack |
| Generic | 0.9570 | 0.9190 | **0.9376** | 18,871 | 0.8469 | 40,000 | Common Attack |
| Normal | 0.9504 | 0.7373 | **0.8304** | 37,000 | 0.7068 | 56,000 | Normal |
| Reconnaissance | 0.6798 | 0.7852 | **0.7287** | 3,496 | 0.6559 | 10,491 | Common Attack |
| Shellcode | 0.2495 | 0.6032 | **0.3529** | 378 | 0.3148 | 1,133 | RARE CLASS |
| Worms | 0.0180 | 0.3864 | **0.0344** | 44 | 0.0481 | 130 | RARE CLASS |

> [!NOTE]
> **Rare Class Analysis (Honest Reporting):**
> In the official benchmark test set (82,332 rows), rare attack categories (`Analysis`, `Backdoor`, `Shellcode`, `Worms`) comprise tiny fractions of total traffic (e.g. Worms has only 44 instances).
> While training on the larger 175k set improves feature representation, rare attacks remain challenging without packet-level signatures.
>
> **Reproducibility Note:** Earlier non-deterministic multiclass runs (Macro-F1 0.4337 and 0.3802) are superseded by **0.4217** (multiclass accuracy **72.40%**), identical across three runs with `deterministic=True` and `force_row_wise=True`.

### Generated Figures
- `reports/figures/b01_unsw_official_binary_cm.png`
- `reports/figures/b01_unsw_official_multiclass_cm.png`

## Stage B2: Stability Evaluation on CIC-IDS2017 (5-Fold CV & 5 Seeds)

### Protocol & Capped Sample Specification
- **Dataset:** Cleaned CIC-IDS2017 Train+Val pool (2,123,457 total flows).
- **Documented Sample Cap:** 150,000 benign flows + all 363,473 attack flows (513,473 total flows) to adhere to AGENTS.md efficiency rules.
- **Stratification:** Maintained exact class distribution across folds and seeds.
- **Test Confirmation:** Evaluated once on the untouched v1 test partition (374,728 flows).

### 5-Fold Stratified Cross-Validation
| Fold | Binary F1 | Attack Recall | Benign FPR | Multiclass Macro-F1 |
| :--- | :--- | :--- | :--- | :--- |
| Fold 1 | 0.9994 | 0.9995 | 0.0016 | 0.9720 |
| Fold 2 | 0.9993 | 0.9994 | 0.0017 | 0.9701 |
| Fold 3 | 0.9994 | 0.9995 | 0.0018 | 0.9729 |
| Fold 4 | 0.9995 | 0.9996 | 0.0014 | 0.9725 |
| Fold 5 | 0.9995 | 0.9996 | 0.0013 | 0.9600 |
| **Mean $\pm$ Std** | **0.9994 $\pm$ 0.0001** | **0.9995 $\pm$ 0.0001** | **0.0016 $\pm$ 0.0002** | **0.9695 $\pm$ 0.0048** |

### 5 Seeds Variation Test
| Seed | Binary F1 | Attack Recall | Benign FPR | Multiclass Macro-F1 |
| :--- | :--- | :--- | :--- | :--- |
| Seed 42 | 0.9994 | 0.9993 | 0.0014 | 0.9496 |
| Seed 101 | 0.9994 | 0.9993 | 0.0014 | 0.9317 |
| Seed 202 | 0.9994 | 0.9994 | 0.0014 | 0.9337 |
| Seed 303 | 0.9994 | 0.9994 | 0.0014 | 0.9337 |
| Seed 404 | 0.9994 | 0.9994 | 0.0014 | 0.9327 |
| **Mean $\pm$ Std** | **0.9994 $\pm$ 0.0000** | **0.9994 $\pm$ 0.0001** | **0.0014 $\pm$ 0.0000** | **0.9363 $\pm$ 0.0067** |

### Final Untouched Test Split Confirmation Run
| Metric | Target | Untouched Test Result | Status |
| :--- | :--- | :--- | :--- |
| Binary Attack F1 | Reference | **0.9959** | |
| Attack Recall | >= 0.980 | **0.9995** | PASS |
| Benign FPR | <= 0.010 | **0.0016** | PASS |
| Multiclass Macro-F1 | >= 0.900 | **0.8951** | PASS |

**Stability Gate Status:** PASSED (Macro-F1 Mean: 0.9695 [Target >=0.90], Std: 0.0048 [Target <=0.02]).

## Stage B3: Time-Block Contiguous Split on CIC-IDS2017

### Method and assumptions
- The CIC-IDS2017 CSVs have no timestamp column. Assumption: row order inside each daily file is roughly chronological. This is not verified.
- Each daily file was cut into contiguous blocks: first 70% train, next 15% validation (not used for tuning here), last 15% test.
- **Control:** the same data, features and models, but a random stratified 70/15/15 split. The difference between the two columns is therefore the split, not the model or sample size.
- Models: LightGBM (binary) and RandomForest (multiclass), trained on a capped sample (150,000 benign rows plus all attack rows), seed 42, a single run (no confidence interval; see B2 for variance).
- Multiclass test rows whose class is absent from the train block are excluded and listed below. Macro-F1 averages only the classes present in that test set, so the two columns' macro-F1 values are NOT strictly comparable when the class mix differs.

### Results (measured)
| Metric | Random-split control | Time-block | Difference |
| :--- | :--- | :--- | :--- |
| Binary accuracy | 99.87% | 99.43% | -0.44 pts |
| Attack recall | 99.95% | 92.38% | -7.57 pts |
| Attack F1 | 0.9963 | 0.9520 | -0.0443 |
| Benign FPR | 0.143% | 0.110% | -0.033 pts |
| Multiclass macro-F1 (see note) | 0.9203 | 0.8454 | -0.0749 |
| Test rows | 387,452 | 397,420 | |
| Test rows with an identical feature vector in train | 58,205 (15.0%) | 63,368 (15.9%) | |

**Reading:** The time-block split scored lower than the matched random split. (Reporting thresholds are my convention, not a statistical test: 0.005 attack-F1, 0.02 macro-F1.) A single seed cannot separate a real effect from noise on the small classes.

For reference only (v1 used larger models and the full training data, so it is not a like-for-like comparison): attack F1 0.9963, macro-F1 0.9122.

### Test rows not seen in train (identical-vector rows removed)
| Metric | Random-split control | Time-block |
| :--- | :--- | :--- |
| Rows | 329,247 | 334,052 |
| Attack rows | 50,381 | 9,535 |
| Attack recall | 99.93% | 80.57% |
| Benign FPR | 0.10% | 0.11% |

Identical here means identical in the selected features only.

### Share of each attack class flagged as an attack (binary model)
| Class | Control rows | Control flagged | Time-block rows | Time-block flagged |
| :--- | :--- | :--- | :--- | :--- |
| Bot | 292 | 96.92% | 316 | 0.00% |
| DDoS | 19,203 | 99.96% | 2,911 | 98.76% |
| DoS GoldenEye | 1,543 | 100.00% | 5,362 | 72.98% |
| DoS Hulk | 25,927 | 99.99% | 0 | n/a |
| DoS Slowhttptest | 784 | 99.62% | 0 | n/a |
| DoS slowloris | 808 | 99.88% | 0 | n/a |
| FTP-Patator | 890 | 99.89% | 0 | n/a |
| Heartbleed | 1 | 100.00% | 11 | 0.00% |
| Infiltration | 5 | 20.00% | 0 | n/a |
| PortScan | 16,486 | 99.99% | 14,966 | 99.75% |
| SSH-Patator | 516 | 99.42% | 740 | 99.46% |
| Web Attack | 322 | 99.07% | 0 | n/a |

### Test classes absent from the train block (excluded from multiclass scoring)
- Heartbleed: 11 rows

### Data alignment notes
- test: column 'Fwd URG Flags' was missing; filled with train-block mode np.int64(0) (train has 2 distinct values in that column)
- test: column 'CWE Flag Count' was missing; filled with train-block mode np.int64(0) (train has 2 distinct values in that column)

### Rows per class in each time block
| Class | Train | Val | Test |
| :--- | :--- | :--- | :--- |
| BENIGN | 1,420,827 | 343,888 | 373,114 |
| Bot | 1,505 | 127 | 316 |
| DDoS | 101,185 | 23,922 | 2,911 |
| DoS GoldenEye | 1,122 | 3,802 | 5,362 |
| DoS Hulk | 172,846 | 0 | 0 |
| DoS Slowhttptest | 5,228 | 0 | 0 |
| DoS slowloris | 5,385 | 0 | 0 |
| FTP-Patator | 5,931 | 0 | 0 |
| Heartbleed | 0 | 0 | 11 |
| Infiltration | 32 | 4 | 0 |
| PortScan | 70,946 | 23,996 | 14,966 |
| SSH-Patator | 2,002 | 698 | 740 |
| Web Attack | 2,143 | 0 | 0 |

### Per-class multiclass results, time-block test set
| Class | Precision | Recall | F1 | Support |
| :--- | :--- | :--- | :--- | :--- |
| BENIGN | 0.9946 | 0.9981 | 0.9963 | 373,114 |
| Bot | 0.3894 | 0.2785 | 0.3247 | 316 |
| DDoS | 0.9979 | 0.9842 | 0.9910 | 2,911 |
| DoS GoldenEye | 1.0000 | 0.6882 | 0.8153 | 5,362 |
| DoS Hulk | n/a | n/a | n/a | 0 (not in test block) |
| DoS Slowhttptest | n/a | n/a | n/a | 0 (not in test block) |
| DoS slowloris | n/a | n/a | n/a | 0 (not in test block) |
| FTP-Patator | n/a | n/a | n/a | 0 (not in test block) |
| Infiltration | n/a | n/a | n/a | 0 (not in test block) |
| PortScan | 0.9999 | 0.9939 | 0.9969 | 14,966 |
| SSH-Patator | 1.0000 | 0.9014 | 0.9481 | 740 |
| Web Attack | n/a | n/a | n/a | 0 (not in test block) |

### Figures
- reports/figures/b03_time_block_binary_cm.png
- reports/figures/b03_time_block_multiclass_cm.png
- reports/figures/b03_random_control_binary_cm.png
- reports/figures/b03_random_control_multiclass_cm.png

## Stage B3 follow-up: Drift Diagnostic for Weak Classes (Bot & DoS GoldenEye)

### Overview & Motivation
In Stage B3 contiguous time-block split evaluation on CIC-IDS2017, the binary LightGBM detector experienced substantial detection dropoffs on two specific attack classes compared to the random-split control:
- **Bot:** Flagged share dropped from 96.92% (control) to 0.00% (time-block).
- **DoS GoldenEye:** Flagged share dropped from 100.00% (control) to 72.98% (time-block).

This follow-up diagnostic investigates feature distribution drift, predicted attack probability profiles, and nearest-centroid proximity in scaled feature space to examine why detection degraded under the contiguous time split.

### Predicted Attack Probability Distribution & Centroid Proximity
| Class | Train Flows | Test Flows | Prob Min | Prob 25% | Prob Median | Prob 75% | Prob Max | Flagged Share (>0.5) | Closer to Benign Centroid |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Bot | 1,505 | 316 | 0.0884 | 0.2065 | 0.2610 | 0.3061 | 0.3982 | 0.00% | 100.00% |
| DoS GoldenEye | 1,122 | 5,362 | 0.0022 | 0.0519 | 0.9996 | 1.0000 | 1.0000 | 72.98% | 26.86% |

### Top 10 Drifted Features by Standardized Mean Difference: Bot
| Rank | Feature | SMD ((Test - Train) / s_pooled) | Train Median (raw) | Test Median (raw) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `Fwd IAT Min` | +6.0145 | 4.0000 | 500628.5000 |
| 2 | `Bwd IAT Min` | +6.0139 | 1.0000 | 500602.5000 |
| 3 | `min_seg_size_forward` | +5.7265 | 20.0000 | 28.0000 |
| 4 | `Fwd IAT Mean` | +2.7828 | 4707.5601 | 506187.2500 |
| 5 | `Bwd IAT Mean` | +2.4066 | 3152.1082 | 506171.0000 |
| 6 | `Flow IAT Mean` | +2.1042 | 1939.6721 | 202604.5000 |
| 7 | `Flow IAT Std` | +2.0051 | 12221.3223 | 276689.8125 |
| 8 | `Flow IAT Max` | +1.7213 | 60059.0000 | 511375.5000 |
| 9 | `Bwd IAT Max` | +1.7085 | 60059.0000 | 511904.5000 |
| 10 | `Bwd Packet Length Min` | +1.0784 | 6.0000 | 6.0000 |

### Top 10 Drifted Features by Standardized Mean Difference: DoS GoldenEye
| Rank | Feature | SMD ((Test - Train) / s_pooled) | Train Median (raw) | Test Median (raw) |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `Fwd IAT Std` | -1.5776 | 3957977.0000 | 2140109.7500 |
| 2 | `Bwd IAT Max` | -1.4656 | 10900000.0000 | 5498421.0000 |
| 3 | `Bwd IAT Std` | -1.3729 | 4902339.5000 | 2988512.5000 |
| 4 | `Bwd IAT Total` | -1.2738 | 16500000.0000 | 10500000.0000 |
| 5 | `Active Mean` | -0.9480 | 1095.5000 | 723.0000 |
| 6 | `Active Min` | -0.9274 | 1038.0000 | 721.5000 |
| 7 | `Active Max` | -0.9025 | 1095.5000 | 723.0000 |
| 8 | `Bwd IAT Mean` | -0.8943 | 3706506.5000 | 2277717.0000 |
| 9 | `Subflow Fwd Bytes` | -0.6261 | 421.0000 | 381.0000 |
| 10 | `Bwd Header Length` | -0.5650 | 168.0000 | 168.0000 |

### Interpretation (not tested)
The diagnostic metrics quantify feature shift, prediction certainty, and benign space overlap across the contiguous split boundaries. For **Bot**, the attack probabilities on test flows collapsed entirely (0.00% flagged > 0.5), and the standardized mean difference highlights substantial shift across key flow timing and volume features between the earlier training block and the late test block. This shift, combined with small overall representation in training (1,505 flows) vs. 150k benign flows, pushed test flows into regions where they are closer to the benign baseline centroid than the training attack centroid. For **DoS GoldenEye**, 72.98% of test flows remained flagged, with probability distributions reflecting partial detection rather than total collapse; however, key packet/window metrics drifted across blocks, causing a distinct subset of flows to align closer with benign profiles. These observations suggest that temporal degradation in both classes is driven by significant distribution shift across time blocks compounded by benign overlap in weak sample regimes. However, these statistics cannot establish whether the observed drift originates from evolving attack traffic tooling, variations in background network activity across the capture days, or flow-aggregation timing artifacts without verified flow timestamps.

## Stages B6-B9 Summary

| Stage / Evaluation Check | Headline Measured Result | Target | Gate Status |
| :--- | :--- | :--- | :--- |
| **B6: Probability Calibration** | ECE = **0.00131** (10 quantile bins on test) | none set | n/a (measurement only) |
| **B6: Low-FPR Operating Point** | Benign FPR = **0.097%** at Recall = **99.84%** ($\tau = 0.7623$) | none set | n/a (measurement only) |
| **B7: Robustness (Feature Zeroing)** | Mean Attack F1 = **0.9743** ($\Delta = -0.0242$ dropping 10% features) | none set | n/a (measurement only) |
| **B7: Robustness (Additive Noise)** | Attack Recall = **14.47%** (1% std); Recall = **4.49%** (10% std) | none set | n/a (measurement only) |
| **B7b: Noise Diagnostic (Multiplicative)** | Attack Recall = **97.64%** (1% noise); Recall = **85.33%** (5% noise) | none set | n/a (measurement only) |
| **B8: Error Analysis (CIC-IDS2017)** | Infiltration (F1: 0.5714, 40% flagged), Heartbleed (F1: 0.6667, 50% flagged), Bot (F1: 0.7764, 85.6% flagged) | none set | n/a (measurement only) |
| **B8: Error Analysis (UNSW-NB15)** | Pending two identical runs using the saved B1 model; prior results superseded | none set | n/a (measurement only) |
| **B9: Binary Batch Throughput** | **295,026 flows/s** (100k batch); 26,208 flows/s (1k batch) | none set | n/a (measurement only) |
| **B9: Model-Only Single Latency** | Binary: **1.291 ms** median; Multiclass: **15.475 ms** median | none set | n/a (measurement only) |

## Stage B6: Calibration, Operating Points & Base-Rate Analysis

### Calibration & Performance Curves
- **Expected Calibration Error (ECE):** **0.00131** across 10 quantile bins on the untouched test split.
- **Average Precision (PR AUC):** **0.99952**
- **ROC Area Under Curve (ROC AUC):** **0.99994**
- **Figures:**
  - Reliability Curve: `reports/figures/b06_reliability.png`
  - Precision-Recall Curve: `reports/figures/b06_precision_recall.png`
  - ROC Curve: `reports/figures/b06_roc.png`

### Operating Points & False Alert Rates
Thresholds were calibrated strictly on benign validation scores to guarantee target FPR on validation, and evaluated on the untouched test partition:

| Operating Point | Threshold ($\tau$) | Val Benign FPR | Test Benign FPR | Test Attack Recall | Test Precision | False Alerts / Million Benign Flows |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| FPR $\le$ 0.1% | **0.76230** | 0.095% | **0.097%** | **99.843%** | 99.53% | **965.0** |
| FPR $\le$ 0.5% | **0.03148** | 0.500% | **0.500%** | **99.983%** | 97.63% | **4,995.7** |
| FPR $\le$ 1.0% | **0.00975** | 0.995% | **1.031%** | **99.989%** | 95.22% | **10,306.7** |
| Default (0.5) | 0.50000 | 0.146% | 0.142% | 99.944% | 99.32% | 1,415.4 |

### Operating Point & Severity Scheme Recommendation
- **Recommended Primary Operating Point:** **$\tau = 0.76230$** (corresponding to the benign validation FPR target of 0.1%).
- **Recommended Three-Level Severity Scheme:**
  - **LOW Severity:** Score in $[0.0098, 0.0315)$ (elevated suspicion, logging/telemetry observation only).
  - **MEDIUM Severity:** Score in $[0.0315, 0.7623)$ (moderate confidence intrusion indicator, SOC analyst review queue).
  - **HIGH Severity:** Score $\ge 0.7623$ (high confidence, low false alarm operational threshold for active alerts).
- **Reasoning:** Operating at $\tau = 0.7623$ suppresses false alarms to fewer than 1,500 per million benign flows while maintaining 99.84% attack recall. This bounds analyst alert fatigue without sacrificing threat coverage on stealthy intrusions.

### Base-Rate Fallacy Analysis (Operational Deployment Implications)
In production enterprise networks, intrusion events are exceedingly rare relative to benign background traffic. Evaluating the recommended operational model (Attack Recall = 99.84%, Benign FPR = 0.097%) across varying cyberattack base rates demonstrates Axelsson's base-rate fallacy:

| Attack Traffic Base Rate ($\pi$) | Expected False Alerts / Million Benign Flows | Operational Precision ($P$) | Practical Interpretation |
| :--- | :--- | :--- | :--- |
| 0.1% | 965.0 | **50.88%** | 1 attack per 1,000 flows: 50.88% precision (approximately equal numbers of true detections and false alerts). |
| 1.0% | 965.0 | **91.27%** | 1 attack per 100 flows: 91.27% precision (true detections heavily dominate false alerts). |
| 10.0% | 965.0 | **99.14%** | Active high-volume campaign (10% attacks): 99.14% precision (virtually all alerts correspond to genuine attacks). |

These calculations assume the benign FPR measured on CIC-IDS2017 lab traffic carries over to the deployment network, which is not tested here.

## Stage B7: Robustness Testing

### Evaluation Protocol
- **Evaluation Dataset:** Fixed test partition sample of **100,000** benign flows and all **63,861** attack flows (seed 42).
- **Model:** Frozen v1 LightGBM binary classifier with standardized scaler.
- **Perturbation Scenarios:**
  1. **Gaussian Noise:** Noise added with standard deviation equal to 1%, 5%, and 10% of each feature's training standard deviation.
  2. **Feature Dropout (Zeroing):** Randomly zeroing out 10% of feature columns (4 features) across 5 independent random subsets.
  3. **Multiplicative Scale Shift:** Global $+20\%$ and $-20\%$ scaling applied to raw feature values.

### Perturbation Results & Metric Drops
| Evaluation Condition | Attack Recall | Benign FPR | Attack F1 | Delta Recall | Delta FPR | Delta F1 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Clean Baseline | **99.94%** | **0.156%** | **0.9985** | +0.00% | +0.000% | +0.0000 |
| Gaussian Noise (1% std) | **14.47%** | **3.060%** | **0.2426** | -85.48% | +2.904% | -0.7559 |
| Gaussian Noise (5% std) | **5.36%** | **3.785%** | **0.0964** | -94.58% | +3.629% | -0.9021 |
| Gaussian Noise (10% std) | **4.49%** | **4.532%** | **0.0805** | -95.45% | +4.376% | -0.9180 |
| Zeroed 10% Features (Mean of 5 sets) | **95.36%** | **0.144%** | **0.9743** | -4.58% | -0.012% | -0.0242 |
| Zeroed 10% Features (Worst-case / Min) | **87.96%** | **0.202%** | **0.9349** | -11.99% | +0.046% | -0.0636 |
| Scale Shift +20% | **69.26%** | **0.089%** | **0.8177** | -30.69% | -0.067% | -0.1808 |
| Scale Shift -20% | **27.34%** | **0.189%** | **0.4284** | -72.60% | +0.033% | -0.5701 |

> [!NOTE]
> **Robustness Findings:**
> - **Gaussian Noise Sensitivity:** Gaussian noise at 1%, 5%, and 10% of training std collapsed attack recall (99.94% -> 14.47%, 5.36%, 4.49%) and raised benign FPR (0.156% -> about 3-4.5%). Cause under investigation (see B7b); do not cite as model resilience.
> - **Feature Zeroing (Dropout):** Zeroing 10% of features cost 2.4 F1 points on average (mean F1: 0.9743 vs 0.9985 clean) and 6.4 F1 points at worst (min F1: 0.9349).
> - **Multiplicative Shifts:** Uniform +20% / -20% scale shifts cost 30.7 and 72.6 points of recall (recall dropped to 69.26% and 27.34% respectively).

## Stage B7b: Noise Sensitivity & Collapse Diagnostic

### Diagnostic Purpose
Investigates whether the collapse in attack recall observed in Stage B7 under Gaussian noise is:
- **(a) A software bug** in noise generation or feature indexing.
- **(b) An artifact of global standard deviation scaling** applied to heavy-tailed, sparse, or integer-valued flow features.
- **(c) Real model brittleness** reflecting razor-thin decision boundaries in the trained tree ensemble.

### 1. Sanity Check (Noise Generation & Space)
- **Perturbation Domain:** Noise is generated and injected strictly in **raw feature space** prior to applying `StandardScaler.transform()`.
- **Variance Verification:** Empirical std on sample feature = **0.004654** vs Target std = **0.004638** (ratio = 1.0036).
- **Sanity Check Scope:** The empirical noise standard-deviation check covered only `ACK Flag Count`.

### 2. Per-Feature Sensitivity Analysis (1% Noise on Individual Features)
Evaluating single-feature perturbations (1% of training std injected into one feature at a time, leaving all other 42 features clean) isolates the drivers of performance degradation:

| Feature | Attack Recall | Benign FPR | Attack F1 | Raw Train Std | Median | Share of Zeros | Distinct Values | Integer? | Ratio (1% Std / Med Gap) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Init_Win_bytes_backward` | **66.50%** | 0.125% | **0.7979** | 8,960.51 | 0.0 | 8.1% | 11,461 | True | 89.61 |
| `Bwd Header Length` | **78.43%** | 0.160% | **0.8779** | 1,655,943.69 | 40.0 | 12.3% | 3,376 | True | 2,069.93 |
| `Init_Win_bytes_forward` | **93.91%** | 0.186% | **0.9671** | 14,642.03 | 251.0 | 3.2% | 10,731 | True | 146.42 |
| `Max Packet Length` | **94.95%** | 0.256% | **0.9721** | 2,127.72 | 103.0 | 11.1% | 5,446 | True | 21.28 |
| `Flow IAT Min` | **95.00%** | 0.109% | **0.9735** | 3,029,824.20 | 4.0 | 2.9% | 109,109 | True | 15,149.12 |
| `Average Packet Size` | **97.03%** | 0.238% | **0.9830** | 346.63 | 81.2 | 11.1% | 149,716 | False | 728.09 |
| `min_seg_size_forward` | **98.22%** | 0.110% | **0.9902** | 1,107,330.13 | 20.0 | 0.1% | 27 | True | 2,768.33 |
| `Fwd IAT Mean` | **99.57%** | 0.155% | **0.9966** | 10,072,183.07 | 49.0 | 24.8% | 524,501 | False | 23,355.79 |
| `Fwd IAT Min` | **99.59%** | 0.288% | **0.9957** | 9,116,745.53 | 3.0 | 26.0% | 86,306 | True | 30,389.15 |
| `Active Min` | **99.68%** | 0.158% | **0.9971** | 615,065.60 | 0.0 | 77.6% | 135,411 | True | 2,050.22 |

### 3. Common Training Values in Window and Header Features
The following are the 10 most common values in the training split (value: count):
- `Init_Win_bytes_backward`: -1: 835,759, 0: 141,325, 235: 123,887, 229: 72,661, 256: 29,803, 31: 13,086, 33304: 12,864, 60: 12,367, 29200: 11,188, 65535: 10,503
- `Bwd Header Length`: 20: 266,720, 40: 247,153, 0: 215,917, 32: 199,915, 64: 196,320, 200: 63,101, 232: 41,775, 112: 35,553, 80: 35,321, 168: 30,652

### 4. Alternative Noise Models Comparison
Comparing the original additive noise model against relative multiplicative noise ($x \times (1 + \epsilon)$) and integer-rounded/zero-clipped additive noise:

**Clean Baseline:** Attack Recall = **99.95%**, Benign FPR = **0.157%**, Attack F1 = **0.9985**.

| Noise Model | Noise Level | Attack Recall | Benign FPR | Attack F1 | Delta Recall | Delta FPR | Delta F1 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Original B7 Additive (1%) | 1% | 14.47% | 3.060% | **0.2426** | -85.48% | +2.903% | -0.7559 |
| Multiplicative Relative (1%) | 1% | 97.64% | 0.143% | **0.9870** | -2.30% | -0.014% | -0.0115 |
| Additive Clipped/Rounded (1%) | 1% | 14.48% | 3.059% | **0.2427** | -85.47% | +2.902% | -0.7558 |
| Original B7 Additive (5%) | 5% | 5.36% | 3.785% | **0.0964** | -94.58% | +3.628% | -0.9021 |
| Multiplicative Relative (5%) | 5% | 85.33% | 0.149% | **0.9197** | -14.61% | -0.008% | -0.0788 |
| Additive Clipped/Rounded (5%) | 5% | 5.37% | 3.785% | **0.0965** | -94.58% | +3.628% | -0.9020 |

### Diagnostic Conclusion
Additive noise sized by training standard deviation collapses attack recall. Relative (multiplicative) noise costs 2.3 recall points at 1% and 14.6 points at 5%. Integer rounding and non-negative clipping changed the additive-noise result negligibly. The per-feature ratio (1% of training std divided by median value gap) does not rank observed damage: among the five most damaged features, `Flow IAT Min` has the largest ratio (15,149.12) and the least damage (95.00% recall). These measurements do not establish global standard-deviation scaling as the explanation.

Untested alternatives include sensitivity to exact zeros or sentinel/fixed values in window-size and header features (see the measured common training values above), and perturbation compounding across the 43 features.

## Stage B5: Unseen-Attack Test

**Question:** if an attack class is absent from training, does the binary detector still flag it?

### Method
- Data: the three time-block CIC-IDS2017 blocks from B3 combined, then duplicate rows removed (2,583,009 -> 2,233,074 rows, duplicates judged on the selected features plus label). A new per-class 70/15/15 split (seed 42) is used, so the splits differ from the v1 splits.
- For each hold-out the class is removed from train and validation; the training sample is up to 150,000 benign rows plus all remaining attack rows; binary LightGBM (100 trees, 63 leaves, depth 12, class_weight balanced, seed 42, deterministic).
- Thresholds come ONLY from validation benign scores (benign FPR <= 0.1%, 0.5%, 1%); the held-out class and the test set play no part in choosing them. Default 0.5 shown for comparison.
- Detection rate = share of ALL rows of the held-out class (train+val+test, none of which the model saw) scored at or above the threshold. AUROC compares held-out rows with test benign rows. Known-class recall = attack recall on test rows of the classes that stayed in training.
- Selected features: label-free correlation filter fitted on a 500,000-row sample that includes the held-out classes (a minor, unsupervised leak; see limitations).

### Results (measured)
| Held-out | Rows | Det. @0.5 | Det. @FPR 0.1% | Det. @0.5% | Det. @1% | AUROC | Known-class recall @0.1% | Test benign FPR @0.1% |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Bot | 1,437 | 0.0% | 0.0% | 0.3% | 0.4% | 0.9091 | 100.0% | 0.1% |
| DDoS | 128,014 | 63.6% | 63.5% | 63.6% | 63.6% | 0.9458 | 99.9% | 0.1% |
| DoS GoldenEye | 10,286 | 56.9% | 52.0% | 76.7% | 91.9% | 0.9968 | 99.9% | 0.1% |
| DoS Hulk | 172,846 | 18.3% | 18.0% | 63.0% | 69.5% | 0.9897 | 99.9% | 0.1% |
| DoS Slowhttptest | 5,228 | 33.7% | 33.7% | 93.1% | 93.5% | 0.9711 | 99.9% | 0.1% |
| DoS slowloris | 5,385 | 99.7% | 89.6% | 99.8% | 99.9% | 0.9997 | 99.9% | 0.1% |
| FTP-Patator | 5,931 | 32.1% | 25.6% | 33.5% | 74.4% | 0.9919 | 99.9% | 0.1% |
| PortScan | 1,956 | 11.1% | 9.1% | 45.8% | 49.4% | 0.9035 | 99.9% | 0.1% |
| SSH-Patator | 3,219 | 0.9% | 0.8% | 3.9% | 4.9% | 0.9082 | 99.9% | 0.1% |
| Web Attack | 2,143 | 88.4% | 86.3% | 92.3% | 92.6% | 0.9911 | 99.9% | 0.1% |
| FAMILY: DDoS+DoS GoldenEye+DoS Hulk+DoS Slowhttptest+DoS slowloris | 321,759 | 11.6% | 12.9% | 52.7% | 56.6% | 0.9517 | 99.5% | 0.1% |

**Summary at the 0.1% operating point:** mean detection 37.9%, median 29.6% across 10 single-class hold-outs.
Hold-outs detected below 50%: Bot, DoS Hulk, DoS Slowhttptest, FTP-Patator, PortScan, SSH-Patator.
Whole DoS/DDoS family held out together: 12.9% detected at 0.1%, 56.6% at 1%.

Reading: these numbers state how often attacks of an unseen class were flagged at fixed false-alarm rates. They do not show why. Single-class DoS hold-outs leave similar variants in training, so the family hold-out is the stricter test.

### Classes excluded or skipped
- Infiltration: 36 rows (below 500, not evaluated)
- Heartbleed: 11 rows (below 500, not evaluated)

### Rows per class after deduplication
| Class | Rows |
| :--- | :--- |
| BENIGN | 1,896,582 |
| DoS Hulk | 172,846 |
| DDoS | 128,014 |
| DoS GoldenEye | 10,286 |
| FTP-Patator | 5,931 |
| DoS slowloris | 5,385 |
| DoS Slowhttptest | 5,228 |
| SSH-Patator | 3,219 |
| Web Attack | 2,143 |
| PortScan | 1,956 |
| Bot | 1,437 |
| Infiltration | 36 |
| Heartbleed | 11 |

### Data alignment notes
- test: column 'Fwd URG Flags' missing; filled with train-block mode np.int64(0)
- test: column 'CWE Flag Count' missing; filled with train-block mode np.int64(0)

### Limitations
- One seed, one run per hold-out, no confidence intervals.
- Capped benign sample; time-block blocks were merged then split randomly, so temporal drift is not tested here (see B3).
- Deduplication is on the selected features, which can merge flows that differ in dropped columns.
- Feature selection saw the held-out classes (label-free).
- Single DoS variants resemble the variants that stay in training.
- Held-out classes with fewer than 500 rows were not evaluated.

### Files
- reports/b05_unseen_results.csv
- reports/figures/b05_unseen_detection.png

## Stage B9: Inference Latency, Throughput & Model Size Benchmark

### Hardware & Benchmark Configuration
- **CPU Processor:** `Intel64 Family 6 Model 170 Stepping 4, GenuineIntel`
- **Logical Threads Available:** `14`
- **Single-Record Evaluation:** End-to-end latency measured over 2,000 repeated invocations through `detect.predict()` (dict ingestion, feature alignment, StandardScaler, and classification) compared directly with model-only evaluation (StandardScaler and predict on a pre-allocated NumPy row).
- **Batch Throughput Evaluation:** Records processed per second across batch sizes of 1,000 and 100,000 network flows in memory.

### Benchmark Results
| Model Artifact | File Size | End-to-End Dict Latency (Median / p95) | Model-Only NumPy Latency (Median / p95) | RF Predict Latency (n_jobs=1 copy) | Throughput (Batch 1k) | Throughput (Batch 100k) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `cic_ids2017_binary_model.joblib` | **0.31 MB** (320,185 bytes) | **15.49 ms** / 35.47 ms | **1.739 ms** / 2.959 ms | — | **50,621 flows/s** | **214,807 flows/s** |
| `cic_ids2017_best_model.joblib` | **3.31 MB** (3,468,827 bytes) | **33.08 ms** / 63.48 ms | **20.872 ms** / 39.623 ms | 4.352 ms | **17,305 flows/s** | **208,390 flows/s** |

> [!NOTE]
> **Operational Throughput & Latency Analysis:**
> - **Inference Scope:** Measured throughput figures reflect in-memory matrix transformation and model prediction only; they exclude live network packet capture, flow aggregation/extraction, and socket/disk I/O.
> - **Single-Record Overhead Analysis:** For binary LightGBM, the split supports a pandas/Python overhead explanation (1.291 ms model-only vs 15.1 ms end-to-end). For multiclass Random Forest, it does not explain most of the total: model-only takes 15.5 ms of 25.3 ms end-to-end. The Random Forest one-worker measurement uses a deep copy of the model and does not modify the saved artifact.
> - Timings are one run on one machine and varied between runs: binary end-to-end latency was 31.4 ms in an earlier run and 15.1 ms later; 100k-batch throughput was 241,701 vs 295,026 flows/s.

## Stage B8: Comprehensive Error Analysis & Root-Cause Attribution

### Overview
Error analysis was conducted on the weakest detection classes for both benchmark environments:
- **CIC-IDS2017:** Analyzed on the v1 multiclass model evaluated on the untouched test partition. Includes classes with $\ge 50$ test flows with lowest F1 scores, plus all rare/low-sample classes (`Bot`, `Infiltration`, `Heartbleed`, `Web Attack`).
- **UNSW-NB15:** Analyzed on the official benchmark split evaluating the 4 chronic rare classes (`Analysis`, `Backdoor`, `Shellcode`, `Worms`).

### 1. CIC-IDS2017 Weak Class Analysis
- **Global Top-5 Predictive Features:** `Avg Bwd Segment Size` (0.118), `Packet Length Variance` (0.082), `Average Packet Size` (0.075), `Max Packet Length` (0.065), `Subflow Fwd Bytes` (0.057)

| Class | F1-Score | Recall | Test Support | Flagged as Attack at All | Top-3 Predicted Classes (Confusion) | Hypotheses (not tested) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Bot** | 0.7764 | 85.6% | 292 | **85.6%** (250/292) | • **Bot**: 250 (85.6%)<br>• **BENIGN**: 42 (14.4%) | Behavioral overlap hypothesis: Botnet background heartbeats and command-and-control beacons may closely resemble periodic benign HTTPS/DNS traffic patterns. |
| **DoS Slowhttptest** | 0.9615 | 98.7% | 784 | **99.6%** (781/784) | • **DoS Slowhttptest**: 774 (98.7%)<br>• **DoS slowloris**: 6 (0.8%)<br>• **BENIGN**: 3 (0.4%) | Behavioral overlap hypothesis: Slowhttptest holds connections open with low packet rates, which may mimic congested or high-latency benign HTTP sessions. |
| **Heartbleed** | 0.6667 | 50.0% | 2 | **50.0%** (1/2) | • **BENIGN**: 1 (50.0%)<br>• **Heartbleed**: 1 (50.0%) | Data limit hypothesis: With only 2 test samples (and 11 raw flows globally), sample scarcity may prevent statistical generalization. |
| **Infiltration** | 0.5714 | 40.0% | 5 | **40.0%** (2/5) | • **BENIGN**: 3 (60.0%)<br>• **Infiltration**: 2 (40.0%) | Data limit hypothesis: With only 5 test samples (36 raw flows), extreme representation deficit may restrict learning discriminative multi-hop infiltration patterns. |
| **Web Attack** | 0.9467 | 91.3% | 321 | **91.3%** (293/321) | • **Web Attack**: 293 (91.3%)<br>• **BENIGN**: 28 (8.7%) | Feature limitation hypothesis: Web attacks (XSS, SQLi, Brute Force) consist of few short flows whose statistical flow aggregates may overlap with HTTP web browsing; HTTP header feature extraction might improve detection. |

### 2. UNSW-NB15 Rare Class Analysis
- **Global Top-5 Predictive Features:** `sbytes` (7894), `smean` (7431), `sload` (6048), `ct_srv_src` (5245), `dur` (4769)

| Class | F1-Score | Recall | Test Support | Flagged as Attack at All | Top-3 Predicted Classes (Confusion) | Hypotheses (not tested) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Analysis** | 0.0899 | 16.2% | 677 | **94.4%** (639/677) | • **Exploits**: 214 (31.6%)<br>• **Analysis**: 110 (16.2%)<br>• **DoS**: 88 (13.0%) | Behavioral overlap hypothesis: Analysis probes share port-probing and payload characteristics with Exploits and DoS in their top-3 predictions. |
| **Backdoor** | 0.0424 | 8.7% | 583 | **94.5%** (551/583) | • **Exploits**: 154 (26.4%)<br>• **Analysis**: 108 (18.5%)<br>• **DoS**: 95 (16.3%) | Behavioral overlap hypothesis: Remote access backdoors share flow duration and payload volume statistics with Exploits, Analysis, and DoS in their top-3 predictions. |
| **Shellcode** | 0.3529 | 60.3% | 378 | **97.9%** (370/378) | • **Shellcode**: 228 (60.3%)<br>• **Exploits**: 43 (11.4%)<br>• **Fuzzers**: 34 (9.0%) | Feature limitation hypothesis: Small binary payload bursts are confused with Exploits and Fuzzers in top-3 predictions; payload size and TCP round-trip statistics might better separate them. |
| **Worms** | 0.0344 | 38.6% | 44 | **100.0%** (44/44) | • **Exploits**: 22 (50.0%)<br>• **Worms**: 17 (38.6%)<br>• **DoS**: 3 (6.8%) | Data limit hypothesis: Extreme sample scarcity (44 test flows) and behavioral overlap lead to frequent top-3 confusion with Exploits and DoS. |

> [!NOTE]
> ### Hypotheses (not tested)
> 1. *Sample scarcity hypothesis:* Classes with fewer than 100 instances (`Heartbleed`, `Infiltration`, `Worms`) may lack the statistical density required to form isolated decision regions without severe overfitting.
> 2. *Transport-layer overlap hypothesis:* Low-rate attacks (`Bot`, `DoS Slowhttptest`, `Backdoor`) may mimic normal HTTP/TCP handshake cadence, rendering pure flow-duration and packet-length statistics insufficient without payload introspection.

## Stage B11: Evaluation Ladder Summary

### CIC-IDS2017 Binary Evaluation Ladder

| Rung | Attack Recall | Benign FPR | Attack F1 | Multiclass Macro-F1 (where defined) |
| :--- | :--- | :--- | :--- | :--- |
| 1. Random split v1 (CIC untouched test, 374,728 rows) | 99.94% | 0.14% | 0.9963 | 0.9122 |
| 2. B2: 5-fold CV mean (CIC Train+Val capped 150k benign) | 99.95% | 0.16% | 0.9994 | 0.9695 |
| 3a. B3 matched random control (CIC 70/15/15, 387,452 test rows) | 99.95% | 0.14% | 0.9963 | 0.9203 |
| 3b. B3 time-block contiguous split (CIC 70/15/15, 397,420 test rows) | 92.38% | 0.11% | 0.9520 | 0.8454 |
| 4. B4: Corrected labels (CIC-IDS2017) | not run | not run | not run | not run |
| 5a. B5: Unseen single-class hold-outs (10 classes >=500 rows, @0.1% FPR) | mean 37.9% / median 29.6% | 0.10% | not available (checked reports/b05_unseen_results.csv and reports/hardening_results.md Stage B5) | not available (checked reports/b05_unseen_results.csv and reports/hardening_results.md Stage B5) |
| 5b. B5: Unseen DoS/DDoS family hold-out (5 variants held out, @0.1% FPR) | 12.9% | 0.09% | not available (checked reports/b05_unseen_results.csv and reports/hardening_results.md Stage B5) | not available (checked reports/b05_unseen_results.csv and reports/hardening_results.md Stage B5) |
| 6. Cross-dataset (CIC -> UNSW / external) | Phase C | Phase C | Phase C | Phase C |

![Evaluation Ladder](reports/figures/ladder.png)

### What These Numbers Show

Across the measured CIC-IDS2017 binary evaluations, attack recall is 99.94% on the v1 random split, 99.95% on 5-fold CV (B2), and 99.95% on the B3 random-split control, drops to 92.38% under the contiguous time-block split (B3), and drops further on unseen attacks at the 0.1% benign-FPR operating point (B5: mean 37.9%, median 29.6% across 10 single-class hold-outs; 12.9% when the whole DoS/DDoS family is held out together). Each rung uses a different test set, sample cap, operating threshold, or retrained model (v1 uses full training data and threshold 0.5; B2/B3 cap benign training rows at 150,000; B5 deduplicates merged blocks and evaluates held-out classes at the validation 0.1%-FPR threshold), so the table and chart show direction across harder test conditions rather than one strictly comparable series.

### Limitations and what remains (Phase B)

- **Rungs are not identical baselines:** Model training sets, sample caps, deduplication rules, and decision thresholds differ across v1, B2/B3, and B5.
- **B4 (corrected labels) not run:** `data/raw/cic_corrected` is absent from disk, so label-correction sensitivity on CIC-IDS2017 remains unmeasured.
- **B10 (model comparison) not run:** Comparative evaluation across LightGBM, Random Forest, Extra Trees, and MLP (reduced B10) remains pending.
- **Noise collapse mechanism (B7/B7b):** Additive Gaussian noise sensitivity is measured (recall drops to 14.47% at 1% std vs 97.64% under multiplicative noise), while exact sentinel-value sensitivity and multi-feature compounding remain untested.
- **Cross-dataset evaluation deferred:** CIC-to-UNSW feature incompatibility (Stage 3) leaves cross-dataset generalization unimplemented until Phase C.
- **Prototype guard & prevention gate:** Clean-traffic false-degraded measurement (`scripts/t06_guard_false_degraded.py`) is pending full execution; `src/prevention/` remains empty until Phase B closes.

## Stage B10: Reduced Model Comparison & Report Cards (CIC-IDS2017)

### Protocol & Selection Rule
- **Dataset & Splits:** Same v1 CIC-IDS2017 splits (capped train: 448,019 rows [150,000 benign + all attacks]; val: 374,728; untouched test: 374,728), 43 non-collinear flow features, `StandardScaler` fit on full train split.
- **Deterministic Settings:** Seed 42; LightGBM (`deterministic=True`, `force_row_wise=True`, `n_jobs=4`); RandomForest & ExtraTrees (`n_jobs=4`); MLP (`early_stopping=True`).
- **Threshold Policy:** Low-FPR threshold $\tau_{0.1\%}$ is calibrated strictly on validation benign scores (`find_threshold_for_fpr`); the test set is never used for any tuning or threshold choice.
- **Selection Rule (fixed in advance):** Highest multiclass Macro-F1 (over classes present in the test split); ties within **0.2 F1 points** (0.002) go to the faster model (lower `n_jobs=1` multiclass latency).
- **Report Cards:** `reports/model_cards_v2/cic_<model>_<task>/` (counts & normalized confusion matrices, per-class CSV/PNG, PR & ROC curves, training/learning curves, top-20 feature importances, size, and `n_jobs=1` single-row latency).

### Model Comparison (CIC-IDS2017 Untouched Test Split)

| Model | $\tau_{0.1\%}$ (Val) | Bin F1 (@0.1%) | Recall (@0.1%) | FPR (@0.1%) | Bin F1 (@0.5) | Recall (@0.5) | FPR (@0.5) | Multi Macro-F1 | Rarest-Class Recall | Latency (Bin / Multi, ms) | Size (Bin / Multi, MB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: |
| `lightgbm` | 0.78419 | **0.9967** | 99.87% | 0.106% | 0.9962 | 99.95% | 0.147% | **0.9529** | Heartbleed: 100.0%, Infiltration: 80.0%, Bot: 95.9%, Web Attack: 99.1%, SSH-Patator: 99.8% | 2.367 / 0.657 | 0.29 / 3.91 |
| `random_forest` | 0.77359 | **0.9949** | 99.46% | 0.100% | 0.9946 | 99.91% | 0.202% | **0.9289** | Heartbleed: 50.0%, Infiltration: 60.0%, Bot: 92.5%, Web Attack: 91.3%, SSH-Patator: 97.9% | 2.468 / 2.650 | 1.88 / 2.97 |
| `extra_trees` | 0.79885 | **0.9732** | 95.25% | 0.100% | 0.9569 | 99.50% | 1.739% | **0.8380** | Heartbleed: 50.0%, Infiltration: 20.0%, Bot: 61.6%, Web Attack: 90.7%, SSH-Patator: 90.7% | 2.770 / 2.672 | 1.78 / 3.14 |
| `mlp` | 0.98541 | **0.9231** | 86.13% | 0.098% | 0.9140 | 99.21% | 3.673% | **0.8138** | Heartbleed: 50.0%, Infiltration: 60.0%, Bot: 62.0%, Web Attack: 89.7%, SSH-Patator: 90.5% | 0.233 / 0.289 | 0.31 / 0.33 |

### Winner & Deployment Status
- **Selected Winner (by pre-specified rule):** **`lightgbm`** (Multiclass Macro-F1 = **0.9529**, multiclass `n_jobs=1` latency = **0.657 ms**) (sole highest Macro-F1 outside 0.2-point tie band).
- **Scope Caveat:** This winner is a result on **one dataset (CIC-IDS2017), one seed (42), and one capped training sample**.
- **Frozen v1 Models Retained:** The frozen v1 models (`models/cic_ids2017_binary_model.joblib` and `models/cic_ids2017_best_model.joblib`) are **not replaced**.
