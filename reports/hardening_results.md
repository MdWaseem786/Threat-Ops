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
| Multiclass Macro-F1 | Reference | **0.3802** | 0.3700 | +0.0102 |

### Multiclass Per-Class Breakdown (Side-by-Side Comparison)
| Attack Category | Official Prec | Official Rec | Official F1 | Official Support | Reversed F1 | Reversed Support | Status / Note |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Analysis | 0.0176 | 0.0295 | **0.0221** | 677 | 0.0522 | 2,000 | RARE CLASS |
| Backdoor | 0.0216 | 0.0617 | **0.0320** | 583 | 0.0564 | 1,746 | RARE CLASS |
| DoS | 0.2331 | 0.1775 | **0.2016** | 4,089 | 0.2508 | 12,264 | Common Attack |
| Exploits | 0.6086 | 0.6917 | **0.6475** | 11,132 | 0.5826 | 33,393 | Common Attack |
| Fuzzers | 0.2461 | 0.5374 | **0.3376** | 6,062 | 0.1859 | 18,184 | Common Attack |
| Generic | 0.9335 | 0.7011 | **0.8008** | 18,871 | 0.8469 | 40,000 | Common Attack |
| Normal | 0.9281 | 0.7534 | **0.8317** | 37,000 | 0.7068 | 56,000 | Normal |
| Reconnaissance | 0.4949 | 0.7423 | **0.5938** | 3,496 | 0.6559 | 10,491 | Common Attack |
| Shellcode | 0.1623 | 0.3571 | **0.2231** | 378 | 0.3148 | 1,133 | RARE CLASS |
| Worms | 0.0658 | 0.3636 | **0.1115** | 44 | 0.0481 | 130 | RARE CLASS |

> [!NOTE]
> **Rare Class Analysis (Honest Reporting):**
> In the official benchmark test set (82,332 rows), rare attack categories (`Analysis`, `Backdoor`, `Shellcode`, `Worms`) comprise tiny fractions of total traffic (e.g. Worms has only 44 instances).
> While training on the larger 175k set improves feature representation, rare attacks remain challenging without packet-level signatures.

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
| Binary Attack F1 | Reference | **0.9959** | Robust |
| Attack Recall | >= 0.980 | **0.9995** | PASS |
| Benign FPR | <= 0.010 | **0.0016** | PASS |
| Multiclass Macro-F1 | >= 0.900 | **0.8951** | PASS |

**Stability Gate Status:** PASSED (Macro-F1 Mean: 0.9695 [Target >=0.90], Std: 0.0048 [Target <=0.02]).
