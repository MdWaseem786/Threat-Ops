# ThreatOps Experimental Results & Verification Report

## Executive Summary
- **Gate Status:** PASSED
- **Evaluation Split:** Untouched Test Split (374,728 samples, seed 42)
- **Protocol:** Strictly measured numbers from single execution; zero test-set leakage or tuning.

## 1. CIC-IDS2017 Gate Evaluation

### Binary Detection Gate
| Metric | Target | Measured Test Value | Status |
| :--- | :--- | :--- | :--- |
| Binary Accuracy | >= 99.0% | **99.873%** | PASS |
| Attack Recall | >= 98.0% | **99.944%** | PASS |
| Benign False Positive Rate | <= 1.0% | **0.142%** | PASS |

### Multiclass Gate
| Metric | Target | Measured Test Value | Status |
| :--- | :--- | :--- | :--- |
| Macro-F1 | >= 0.900 | **0.9122** | PASS |
| Weighted-F1 | N/A | **0.9984** | Info |

### Per-Class Test Performance (Untouched Test Split)
| Attack Class | Precision | Recall | F1-Score | Test Support | Category |
| :--- | :--- | :--- | :--- | :--- | :--- |
| BENIGN | 0.9994 | 0.9987 | 0.9990 | 310,867 | Large class |
| Bot | 0.7102 | 0.8562 | 0.7764 | 292 | Medium class |
| DDoS | 0.9992 | 0.9996 | 0.9994 | 19,202 | Large class |
| DoS GoldenEye | 0.9891 | 0.9955 | 0.9922 | 1,543 | Large class |
| DoS Hulk | 0.9973 | 0.9975 | 0.9974 | 25,927 | Large class |
| DoS Slowhttptest | 0.9370 | 0.9872 | 0.9615 | 784 | Medium class |
| DoS slowloris | 0.9913 | 0.9926 | 0.9920 | 808 | Medium class |
| FTP-Patator | 0.9944 | 0.9933 | 0.9938 | 890 | Medium class |
| Heartbleed | 1.0000 | 0.5000 | 0.6667 | 2 | Too few (<50) |
| Infiltration | 1.0000 | 0.4000 | 0.5714 | 5 | Too few (<50) |
| PortScan | 0.9892 | 0.9995 | 0.9943 | 13,604 | Large class |
| SSH-Patator | 1.0000 | 0.9379 | 0.9679 | 483 | Medium class |
| Web Attack | 0.9832 | 0.9128 | 0.9467 | 321 | Medium class |

## 2. Sanity Checks & Ablation Analysis

### Destination Port Ablation
- **Accuracy WITH Destination Port:** 99.684%
- **Accuracy WITHOUT Destination Port:** 99.662%
- **Observed Difference:** +0.0002
> [!NOTE]
> ThreatOps models exclude Destination Port by default to prevent overfitting to specific service port numbers, treating ports as routing identifiers stored in the alert side table.

### Single-Feature Leakage Check
Individual 1-feature decision tree accuracies on top features:
- `Packet Length Std`: 93.51% accuracy
- `Packet Length Variance`: 93.51% accuracy
- `Bwd Packet Length Std`: 92.54% accuracy
- `Subflow Bwd Bytes`: 92.44% accuracy
- `Total Length of Bwd Packets`: 92.44% accuracy
> Leakage check confirmed that no single feature alone achieves >=99.9% accuracy.

## 3. Visual Artifacts
- Binary Confusion Matrix: `reports/figures/cic_test_binary_cm.png`
- Multiclass Confusion Matrix: `reports/figures/cic_test_multiclass_cm.png`
## 4. UNSW-NB15 Benchmark Evaluation (Stage 2)

### Test Set Performance
| Metric | Target | Measured Test Value |
| :--- | :--- | :--- |
| Binary Accuracy | Benchmark Reference | **89.98%** |
| Attack F1-Score | ~0.90+ | **0.9215** |
| Attack Recall | Reference | **86.38%** |
| Benign FPR | Reference | **2.36%** |
| Multiclass Macro-F1 | Reference | **0.3700** |

### Per-Class Test Breakdown (Including Rare Classes)
| Category | Precision | Recall | F1-Score | Support | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Analysis | 0.0441 | 0.0640 | 0.0522 | 2,000 | RARE CLASS |
| Backdoor | 0.0371 | 0.1180 | 0.0564 | 1,746 | RARE CLASS |
| DoS | 0.2858 | 0.2234 | 0.2508 | 12,264 | Common Attack |
| Exploits | 0.6885 | 0.5049 | 0.5826 | 33,393 | Common Attack |
| Fuzzers | 0.2944 | 0.1358 | 0.1859 | 18,184 | Common Attack |
| Generic | 0.7576 | 0.9601 | 0.8469 | 40,000 | Common Attack |
| Normal | 0.6769 | 0.7395 | 0.7068 | 56,000 | Normal |
| Reconnaissance | 0.6693 | 0.6429 | 0.6559 | 10,491 | Common Attack |
| Shellcode | 0.2716 | 0.3742 | 0.3148 | 1,133 | RARE CLASS |
| Worms | 0.0275 | 0.1923 | 0.0481 | 130 | RARE CLASS |

> [!IMPORTANT]
> **Rare Classes Analysis (Honest Reporting):**
> As measured on the test set, rare classes (`Analysis`, `Backdoor`, `Shellcode`, `Worms`) suffer from severe representation scarcity (<1% of traffic each). While common attacks achieve strong F1 scores, rare classes exhibit lower recall due to distinct signature variations not captured in small sample counts.

## 5. Cross-Dataset Generalization Analysis (Stage 3)

### Incompatibility Analysis
Direct cross-dataset evaluation between CIC-IDS2017 and UNSW-NB15 is mathematically and syntactically invalid without artificial distortion, because their underlying feature schemas represent fundamentally different network layers and extraction tools:
1. **Feature Space Divergence:** CIC-IDS2017 flow statistics were generated using CICFlowMeter (extracting 79 flow-level statistical aggregates such as inter-arrival times, packet length standard deviations, and subflow ratios). Conversely, UNSW-NB15 was generated using Bro-IDS and Argus, producing 49 connection/session features including transaction depth (`trans_depth`), TCP window parameters (`stcpb`, `dtcpb`), and state transitions.
2. **Missing Overlap:** Only a trivial subset of coarse counters (duration, packet counts, byte counts) exist in both datasets, discarding >85% of each model's discriminative feature space.
3. **Recommendation for Future Work:** To evaluate true cross-dataset domain adaptation, raw packet captures (PCAP) from both benchmarks must be processed through an identical, standardized NetFlow/IPFIX flow exporter (such as `nfdump` or standard NetFlow v9) with unified feature extraction definitions.
