# IsolationForest Benign-Only Anomaly Model (Stage-3 Zero-Day Fallback)

## Overview & Training Configuration
- **Artifact:** `models/cic_ids2017_isoforest_benign.joblib` (**0.17 MB**)
- **Features / Scaler:** Reused frozen v1 CIC **43 `feature_cols`** and `StandardScaler` (read-only from `models/cic_ids2017_binary_model.joblib`).
- **Training Data:** **100,000** benign-only flows from `cic_train.parquet` (seed 42).
- **Hyperparameters:** `IsolationForest(n_estimators=100, max_samples=256, contamination='auto', random_state=42)`.
- **Threshold Calibration:** `decision_function <= -0.161493` (calibrated strictly on **100,000** validation benign flows for target FPR **0.5%**; measured val FPR **0.500%**).

## Untouched Test Set Summary (374,728 flows)
| Metric | Measured Value |
| :--- | ---: |
| Overall Benign FPR (all test benign) | **0.499%** (1,551 / 310,867) |
| Overall Attack Outlier Rate (all test attacks) | **0.87%** (556 / 63,861) |
| Stage-3 Benign False Anomalies (where LGBM < 0.7623) | **1,551 / 310,563** (0.499%) |
| Stage-3 Missed Known Attacks Caught (where LGBM < 0.7623) | **0 / 96** (0.00%) |

## Per-Class Outlier Breakdown (Test Split)
| Class | Test Support | IF Flagged | IF Rate | LGBM Missed (<0.7623) | Missed Caught by IF |
| :--- | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 310,867 | 1,551 | 0.50% | 310,563 | 1,551 |
| Bot | 292 | 0 | 0.00% | 53 | 0 |
| DDoS | 19,202 | 17 | 0.09% | 8 | 0 |
| DoS GoldenEye | 1,543 | 0 | 0.00% | 0 | 0 |
| DoS Hulk | 25,927 | 451 | 1.74% | 10 | 0 |
| DoS Slowhttptest | 784 | 35 | 4.46% | 0 | 0 |
| DoS slowloris | 808 | 52 | 6.44% | 2 | 0 |
| FTP-Patator | 890 | 0 | 0.00% | 6 | 0 |
| Heartbleed | 2 | 0 | 0.00% | 1 | 0 |
| Infiltration | 5 | 1 | 20.00% | 2 | 0 |
| PortScan | 13,604 | 0 | 0.00% | 2 | 0 |
| SSH-Patator | 483 | 0 | 0.00% | 5 | 0 |
| Web Attack | 321 | 0 | 0.00% | 7 | 0 |

## Operational Notes
- Runs **only** as a Stage-3 fallback when frozen binary LightGBM predicts `BENIGN` (`< 0.7623`).
- Flagged rows emit `verdict='anomaly'` (`'Suspicious (zero-day anomaly)'`) and route to the `MEDIUM` containment tier (`8.0s` delay, `3` alerts to block) without modifying frozen v1 thresholds.
- Unsupervised outlier detection catches statistically unusual flows, not stealthy attacks that closely mimic normal flow statistics.
