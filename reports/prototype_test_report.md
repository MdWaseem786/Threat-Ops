# ThreatOps Prototype Test Report

## Summary

| Test | What was run | PASS | FAIL | xfail | Skipped |
| :--- | :--- | :--- | :--- | :--- | :--- |
| T1 Per-attack acceptance | *(run scripts/t01_attack_acceptance.py then pytest)* | — | — | — | — |
| T2 Stream scenarios | *(run scripts/t02_stream_scenarios.py)* | n/a | n/a | n/a | n/a |
| T3 Edge cases | 12 input conditions evaluated | 9 | 0 | 3 | 0 |
| T4 Regression snapshot | *(run scripts/t04_make_snapshot.py then pytest)* | — | — | — | — |

> [!IMPORTANT]
> Run the scripts in the order: t01, t04, t02 (see Task 4 instructions).
> Then run pytest to populate PASS/FAIL/xfail/Skipped counts above.

## Edge cases (T3)

Expected behaviour decided beforehand: each bad input must either (a) raise a clear, understandable exception naming the issue, or (b) return a result explicitly marked as degraded input. Unclear crashes or confident predictions built on silently replaced values violate this requirement.

| Case | Observed Behaviour | Meets Expectation | Verdict |
| :--- | :--- | :--- | :--- |
| **Missing feature** | Missing column filled with 0.0; returns confident prediction without degraded flag | No (silent replacement) | xfail |
| **Extra unknown feature** | Unknown feature safely ignored; valid prediction on complete feature set | Yes | PASS |
| **NaN** | Coerced to 0.0 via pd.to_numeric().fillna(0.0); returns confident prediction | No (silent replacement) | xfail |
| **+inf** | Raises ValueError: Input X contains infinity or a value too large for dtype('float64') | Yes (clear exception) | PASS |
| **-inf** | Raises ValueError: Input X contains infinity or a value too large for dtype('float64') | Yes (clear exception) | PASS |
| **Number given as string** | Coerced to float by pd.to_numeric; predicts normally | Yes | PASS |
| **Negative value** | Scaled and predicted normally without crash | Yes | PASS |
| **Extreme value (1e12)** | Scaled and predicted normally without crash | Yes | PASS |
| **Empty dict** | All features silently filled with 0.0; returns confident prediction | No (silent replacement) | xfail |
| **None** | Raises TypeError: Unsupported record type: <class 'NoneType'> | Yes (clear exception) | PASS |
| **List instead of dict** | Raises TypeError: Unsupported record type: <class 'list'> | Yes (clear exception) | PASS |
| **All zeros** | Valid feature vector processed and predicted normally | Yes | PASS |

**Summary:** 9 passed, 3 xfailed (missing feature, NaN, empty dict), 0 failed.

## What these tests do NOT show

- **No live network traffic.** All flows come from the CIC-IDS2017 lab dataset; real traffic distributions will differ.
- **One dataset.** The prototype test harness covers only CIC-IDS2017 test flows; UNSW-NB15 is not exercised here.
- **Lab data.** CIC-IDS2017 was captured in a controlled environment; attack patterns may not match production.
- **Flows sampled, not streamed.** T2 replays pre-sampled rows from the parquet file, not live pcap/NetFlow.
- **Thresholds chosen after seeing v1 results.** Verdict tiers (Tier 1 ≥99%/98%, Tier 2 ≥95%/90%) were fixed before running T1 but after inspecting the v1 test-set results; they are not prospective.
- **Small classes with wide confidence intervals.** Tier 3 classes (100–499 flows) produce wide Wilson CIs; INCONCLUSIVE outcomes reflect insufficient data, not model failure.
- **No confidence intervals elsewhere.** Tier 1 and Tier 2 results are point estimates; no uncertainty quantification.
- **Burst scenarios use test-partition samples.** T2 burst flows come from different attack sessions (possibly different days) and are not a coherent replay of a real intrusion campaign.

## T1: Per-Attack Acceptance Test

**Operating threshold (B6):** τ = 0.7623  **BENIGN cap:** 100,000 flows (seed 42)  
**Verdict tiers** were fixed before running but after seeing v1 test-set results.

| Tier | n flows | Flagged ≥ | Correct class ≥ |
| :--- | :--- | :--- | :--- |
| Tier 1 (≥5,000) | ≥5,000 | 99% | 98% |
| Tier 2 (500–4,999) | 500–4,999 | 95% | 90% |
| Tier 3 (100–499) | 100–499 | 95% (Wilson CI) | 90% (Wilson CI) |
| NOT EVALUABLE | <100 | — | — |
| BENIGN | any | FPR ≤ 0.1% | — |

### Per-Class Results

| Class | n flows | Tier | Flagged | Correct class | Top-3 wrong (label:count) | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| BENIGN | 16,523 | BENIGN | 0.07% | — |  | ✅ PASS |
| Bot | 15 | NOT_EVALUABLE | 80.00% | 93.33% | BENIGN:1 | — NOT EVALUABLE |
| DDoS | 1,078 | Tier2 | 100.00% | 100.00% |  | ✅ PASS |
| DoS GoldenEye | 76 | NOT_EVALUABLE | 100.00% | 100.00% |  | — NOT EVALUABLE |
| DoS Hulk | 1,376 | Tier2 | 100.00% | 99.64% | BENIGN:5 | ✅ PASS |
| DoS Slowhttptest | 49 | NOT_EVALUABLE | 100.00% | 97.96% | DoS slowloris:1 | — NOT EVALUABLE |
| DoS slowloris | 38 | NOT_EVALUABLE | 100.00% | 100.00% |  | — NOT EVALUABLE |
| FTP-Patator | 47 | NOT_EVALUABLE | 100.00% | 100.00% |  | — NOT EVALUABLE |
| PortScan | 746 | Tier2 | 100.00% | 100.00% |  | ✅ PASS |
| SSH-Patator | 30 | NOT_EVALUABLE | 100.00% | 96.67% | BENIGN:1 | — NOT EVALUABLE |
| Web Attack | 22 | NOT_EVALUABLE | 100.00% | 86.36% | BENIGN:3 | — NOT EVALUABLE |

### Sample Flows (detected / missed / false-positive; up to 3 per class)

| Class | Type | row_id | Binary score | Predicted class | Top-5 scaled features |
| :--- | :--- | :--- | :--- | :--- | :--- |
| BENIGN | false_positive | 1155034 | 0.9859 | PortScan | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Average Packet Size', -0.6021), ('Min Packet Length', -0.5765), ('Avg Bwd Segment Size', -0.5309)] |
| BENIGN | false_positive | 1251806 | 0.9795 | DoS Slowhttptest | [('Active Min', 11.28), ('Active Mean', 10.0123), ('Active Max', 6.285), ('Idle Std', 2.3755), ('Flow IAT Mean', 1.9203)] |
| BENIGN | false_positive | 1217747 | 1.0000 | BENIGN | [('Active Min', 4.769), ('Active Mean', 4.211), ('Down/Up Ratio', 3.3341), ('Active Max', 2.6002), ('PSH Flag Count', 1.5267)] |
| Bot | detected | 536425 | 0.9983 | Bot | [('PSH Flag Count', 1.5267), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| Bot | detected | 613224 | 0.7792 | Bot | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078), ('Avg Bwd Segment Size', -0.5309)] |
| Bot | detected | 495305 | 0.9988 | Bot | [('PSH Flag Count', 1.5267), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| Bot | missed | 559027 | 0.7592 | Bot | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078), ('Avg Bwd Segment Size', -0.5309)] |
| Bot | missed | 519782 | 0.5322 | BENIGN | [('Bwd Packets/s', 2.1902), ('ACK Flag Count', 1.481), ('Flow Packets/s', 0.6628), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.5905)] |
| Bot | missed | 607495 | 0.7592 | Bot | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078), ('Avg Bwd Segment Size', -0.5309)] |
| DDoS | detected | 64865 | 0.9998 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604), ('Average Packet Size', -0.5957)] |
| DDoS | detected | 100501 | 1.0000 | DDoS | [('Packet Length Variance', 3.7185), ('Average Packet Size', 3.5786), ('Avg Bwd Segment Size', 3.1181), ('Max Packet Length', 2.8871), ('PSH Flag Count', 1.5267)] |
| DDoS | detected | 98257 | 0.9999 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604), ('Average Packet Size', -0.5948)] |
| DoS GoldenEye | detected | 2466199 | 0.9993 | DoS GoldenEye | [('Fwd IAT Min', 11.6105), ('Flow IAT Mean', 11.0986), ('Fwd IAT Mean', 10.3304), ('Flow IAT Std', 8.5586), ('Flow IAT Max', 3.7464)] |
| DoS GoldenEye | detected | 2380303 | 0.9979 | DoS GoldenEye | [('Flow IAT Min', 24.1689), ('Flow IAT Mean', 15.2841), ('Fwd IAT Min', 7.9249), ('Fwd IAT Mean', 6.9944), ('Flow IAT Max', 2.4433)] |
| DoS GoldenEye | detected | 2348705 | 0.9999 | DoS GoldenEye | [('Max Packet Length', 4.2825), ('Packet Length Variance', 3.902), ('Avg Bwd Segment Size', 3.126), ('Average Packet Size', 2.0969), ('PSH Flag Count', 1.5267)] |
| DoS Hulk | detected | 2119606 | 1.0000 | DoS Hulk | [('Flow IAT Max', 3.3159), ('Fwd IAT Std', 3.202), ('Flow IAT Std', 2.7421), ('Avg Bwd Segment Size', 2.5052), ('Flow Duration', 2.2403)] |
| DoS Hulk | detected | 2142173 | 1.0000 | DoS Hulk | [('Flow IAT Max', 3.4711), ('Fwd IAT Std', 2.8975), ('Flow IAT Std', 2.6362), ('Avg Bwd Segment Size', 2.5052), ('Flow Duration', 2.4364)] |
| DoS Hulk | detected | 2028070 | 0.9996 | DoS Hulk | [('FIN Flag Count', 5.4657), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604)] |
| DoS Slowhttptest | detected | 1979968 | 0.9937 | DoS Slowhttptest | [('Min Packet Length', 6.692), ('Fwd PSH Flags', 4.4096), ('URG Flag Count', 2.9672), ('Fwd Packet Length Min', 2.7622), ('ACK Flag Count', 1.481)] |
| DoS Slowhttptest | detected | 1977554 | 0.9994 | DoS Slowhttptest | [('Active Min', 11.2933), ('Bwd IAT Std', 10.4975), ('Active Mean', 10.0241), ('Active Max', 6.2925), ('Bwd IAT Max', 5.2642)] |
| DoS Slowhttptest | detected | 1977180 | 0.9995 | DoS Slowhttptest | [('Fwd PSH Flags', 4.4096), ('Fwd IAT Min', 2.1773), ('Flow IAT Mean', 1.9203), ('Fwd IAT Mean', 1.792), ('ACK Flag Count', 1.481)] |
| DoS slowloris | detected | 1951642 | 0.9978 | DoS slowloris | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551)] |
| DoS slowloris | detected | 1940454 | 0.9934 | DoS slowloris | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551)] |
| DoS slowloris | detected | 1945825 | 0.9999 | DoS slowloris | [('Bwd IAT Min', 12.0718), ('Fwd IAT Min', 11.7201), ('Bwd IAT Mean', 11.2113), ('Fwd IAT Mean', 10.4296), ('Flow IAT Mean', 7.3381)] |
| FTP-Patator | detected | 1526750 | 0.9997 | FTP-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| FTP-Patator | detected | 1525746 | 0.9998 | FTP-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| FTP-Patator | detected | 1549637 | 0.9994 | FTP-Patator | [('Fwd PSH Flags', 4.4096), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655)] |
| PortScan | detected | 342005 | 0.9974 | PortScan | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Average Packet Size', -0.6021), ('Min Packet Length', -0.5765), ('Avg Bwd Segment Size', -0.5309)] |
| PortScan | detected | 328830 | 0.9974 | PortScan | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Average Packet Size', -0.6021), ('Min Packet Length', -0.5765), ('Avg Bwd Segment Size', -0.5309)] |
| PortScan | detected | 381843 | 0.9999 | PortScan | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078)] |
| SSH-Patator | detected | 1679922 | 0.9998 | SSH-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| SSH-Patator | detected | 1796262 | 0.9998 | SSH-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| SSH-Patator | detected | 1831198 | 0.9998 | SSH-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| Web Attack | detected | 1421460 | 0.9984 | Web Attack | [('Init_Win_bytes_backward', 2.9808), ('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752)] |
| Web Attack | detected | 1371529 | 0.9981 | Web Attack | [('Init_Win_bytes_backward', 2.9808), ('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752)] |
| Web Attack | detected | 1392366 | 0.9984 | Web Attack | [('Init_Win_bytes_backward', 2.9808), ('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752)] |

**Results saved to:** `reports/t01_results.csv`

## T4: Regression Snapshot

**Golden flows:** 110 flows (~10 per class across 11 classes), seed 42.
**Binary model SHA-256:** `545c7e18249798d6…`
**Multiclass model SHA-256:** `f64bff8331c7347d…`

The snapshot records `predicted_class`, `is_attack` (binary model at B6 threshold), and `confidence` (4 dp) for each golden flow.
The regression test fails if any of these differ, naming the changed rows.
Model hash checks fail fast if the `.joblib` files are replaced.

**Files written:**
- `tests/prototype/golden_flows.csv`
- `tests/prototype/test_regression.py`

## Edge-case impact (T5)

Measured impact of v1 `src.detect.predict()` silent zero-filling on degraded inputs (seed 42).

### Summary

| Case | Records | Intact Pred (Conf) | Perturbed Pred (Conf) | Class Changed |
| :--- | ---: | :--- | :--- | :--- |
| Empty dict {} | 1 | n/a | BENIGN (0.8918) | n/a |
| Real record, 1 feature removed (Idle Std) | 1 | DoS Hulk (1.0000) | DoS Hulk (1.0000) | 0/1 (0.0%) |
| Real record, 1 feature NaN (Fwd IAT Min) | 1 | DoS Hulk (1.0000) | DoS Hulk (1.0000) | 0/1 (0.0%) |
| 5 records/class, 5 random features removed (seed 42) | 62 | mean conf 0.9378 | mean conf 0.6774 | 9/62 (14.5%) |
| All real-record cases combined | 64 | — | — | 9/64 (14.1%) |

### Single-Record Probes

- **Empty dict `{}`:** `predicted_class=BENIGN`, `is_attack=0`, `confidence=0.8918`
- **Real record (`Label=DoS Hulk`, `row_id=2098194`) intact:** `predicted_class=DoS Hulk`, `confidence=1.0000`
- **Same record, 1 feature removed (`Idle Std`):** `predicted_class=DoS Hulk`, `confidence=1.0000`, `changed=False`
- **Same record, 1 feature set to NaN (`Fwd IAT Min`):** `predicted_class=DoS Hulk`, `confidence=1.0000`, `changed=False`

### Per-Class Class-Change Summary (5 Records/Class, 5 Random Features Removed)

| Class | Records Tested | Class Changed | Change Rate |
| :--- | ---: | ---: | ---: |
| BENIGN | 5 | 0 | 0.0% |
| Bot | 5 | 1 | 20.0% |
| DDoS | 5 | 0 | 0.0% |
| DoS GoldenEye | 5 | 1 | 20.0% |
| DoS Hulk | 5 | 0 | 0.0% |
| DoS Slowhttptest | 5 | 0 | 0.0% |
| DoS slowloris | 5 | 0 | 0.0% |
| FTP-Patator | 5 | 0 | 0.0% |
| Heartbleed | 2 | 0 | 0.0% |
| Infiltration | 5 | 2 | 40.0% |
| PortScan | 5 | 2 | 40.0% |
| SSH-Patator | 5 | 1 | 20.0% |
| Web Attack | 5 | 2 | 40.0% |

### Per-Record Predictions (5 Records/Class, 5 Random Features Removed)

| True Label | row_id | Intact Class | Intact Conf | Perturbed Class | Perturbed Conf | Changed |
| :--- | ---: | :--- | ---: | :--- | ---: | :--- |
| BENIGN | 1650085 | BENIGN | 0.9999 | BENIGN | 0.9332 | no |
| BENIGN | 787646 | BENIGN | 0.9994 | BENIGN | 0.9011 | no |
| BENIGN | 2227239 | BENIGN | 1.0000 | BENIGN | 1.0000 | no |
| BENIGN | 1388593 | BENIGN | 1.0000 | BENIGN | 0.6256 | no |
| BENIGN | 401793 | BENIGN | 1.0000 | BENIGN | 0.9346 | no |
| Bot | 605162 | Bot | 0.8935 | Bot | 0.6375 | no |
| Bot | 540728 | Bot | 0.9995 | Bot | 0.7613 | no |
| Bot | 549295 | Bot | 0.5331 | Bot | 0.5093 | no |
| Bot | 496169 | Bot | 0.9995 | BENIGN | 0.6105 | YES |
| Bot | 588965 | Bot | 0.8128 | Bot | 0.6837 | no |
| DDoS | 34916 | DDoS | 1.0000 | DDoS | 0.6433 | no |
| DDoS | 47603 | DDoS | 1.0000 | DDoS | 0.8100 | no |
| DDoS | 88470 | DDoS | 1.0000 | DDoS | 0.6969 | no |
| DDoS | 33458 | DDoS | 1.0000 | DDoS | 0.8048 | no |
| DDoS | 130575 | DDoS | 0.9999 | DDoS | 0.7588 | no |
| DoS GoldenEye | 2466113 | DoS GoldenEye | 1.0000 | DoS GoldenEye | 0.5548 | no |
| DoS GoldenEye | 2455039 | DoS GoldenEye | 0.9956 | DoS GoldenEye | 0.7275 | no |
| DoS GoldenEye | 2370763 | DoS GoldenEye | 1.0000 | DoS GoldenEye | 0.5716 | no |
| DoS GoldenEye | 2401473 | DoS GoldenEye | 0.9938 | BENIGN | 0.4873 | YES |
| DoS GoldenEye | 2365194 | DoS GoldenEye | 0.9997 | DoS GoldenEye | 0.6229 | no |
| DoS Hulk | 2150273 | DoS Hulk | 1.0000 | DoS Hulk | 0.7333 | no |
| DoS Hulk | 2149119 | DoS Hulk | 1.0000 | DoS Hulk | 0.7542 | no |
| DoS Hulk | 2168359 | DoS Hulk | 0.9965 | DoS Hulk | 0.7557 | no |
| DoS Hulk | 2078462 | DoS Hulk | 1.0000 | DoS Hulk | 0.4485 | no |
| DoS Hulk | 2098399 | DoS Hulk | 1.0000 | DoS Hulk | 0.9167 | no |
| DoS Slowhttptest | 1978275 | DoS Slowhttptest | 0.9815 | DoS Slowhttptest | 0.9815 | no |
| DoS Slowhttptest | 1976472 | DoS Slowhttptest | 0.9329 | DoS Slowhttptest | 0.5740 | no |
| DoS Slowhttptest | 1980749 | DoS Slowhttptest | 0.9277 | DoS Slowhttptest | 0.5870 | no |
| DoS Slowhttptest | 1976738 | DoS Slowhttptest | 1.0000 | DoS Slowhttptest | 0.7481 | no |
| DoS Slowhttptest | 1977463 | DoS Slowhttptest | 1.0000 | DoS Slowhttptest | 0.6333 | no |
| DoS slowloris | 1975463 | DoS slowloris | 1.0000 | DoS slowloris | 0.5333 | no |
| DoS slowloris | 1945783 | DoS slowloris | 1.0000 | DoS slowloris | 0.4361 | no |
| DoS slowloris | 1961647 | DoS slowloris | 0.7767 | DoS slowloris | 0.6571 | no |
| DoS slowloris | 1965299 | DoS slowloris | 1.0000 | DoS slowloris | 0.7500 | no |
| DoS slowloris | 1948294 | DoS slowloris | 1.0000 | DoS slowloris | 0.5000 | no |
| FTP-Patator | 1526827 | FTP-Patator | 1.0000 | FTP-Patator | 0.6024 | no |
| FTP-Patator | 1552666 | FTP-Patator | 1.0000 | FTP-Patator | 0.5633 | no |
| FTP-Patator | 1522958 | FTP-Patator | 1.0000 | FTP-Patator | 0.5667 | no |
| FTP-Patator | 1566690 | FTP-Patator | 1.0000 | FTP-Patator | 0.7167 | no |
| FTP-Patator | 1565498 | FTP-Patator | 1.0000 | FTP-Patator | 1.0000 | no |
| Heartbleed | 2417008 | BENIGN | 0.5366 | BENIGN | 0.6358 | no |
| Heartbleed | 2417347 | Heartbleed | 0.8995 | Heartbleed | 0.6460 | no |
| Infiltration | 1184594 | Infiltration | 0.5625 | BENIGN | 0.4856 | YES |
| Infiltration | 1183320 | Infiltration | 0.4894 | BENIGN | 0.5637 | YES |
| Infiltration | 1179027 | BENIGN | 0.8174 | BENIGN | 0.8582 | no |
| Infiltration | 1188724 | BENIGN | 0.7443 | BENIGN | 0.6213 | no |
| Infiltration | 1217392 | BENIGN | 0.4913 | BENIGN | 0.5578 | no |
| PortScan | 318369 | PortScan | 0.9992 | PortScan | 0.5284 | no |
| PortScan | 333502 | PortScan | 0.9992 | BENIGN | 0.5670 | YES |
| PortScan | 387300 | PortScan | 1.0000 | PortScan | 0.9667 | no |
| PortScan | 409676 | PortScan | 0.9847 | PortScan | 0.8404 | no |
| PortScan | 380979 | PortScan | 1.0000 | BENIGN | 0.5987 | YES |
| SSH-Patator | 1813588 | SSH-Patator | 1.0000 | SSH-Patator | 0.8000 | no |
| SSH-Patator | 1696391 | SSH-Patator | 1.0000 | SSH-Patator | 0.9500 | no |
| SSH-Patator | 1669849 | SSH-Patator | 1.0000 | SSH-Patator | 0.6688 | no |
| SSH-Patator | 1901419 | SSH-Patator | 1.0000 | BENIGN | 0.4591 | YES |
| SSH-Patator | 1869332 | SSH-Patator | 1.0000 | SSH-Patator | 0.7000 | no |
| Web Attack | 1420239 | Web Attack | 0.9605 | Web Attack | 0.5028 | no |
| Web Attack | 1417193 | Web Attack | 0.9605 | BENIGN | 0.4515 | YES |
| Web Attack | 1377071 | Web Attack | 0.9595 | Web Attack | 0.6648 | no |
| Web Attack | 1424442 | Web Attack | 0.9580 | Web Attack | 0.5522 | no |
| Web Attack | 1426591 | Web Attack | 0.9412 | BENIGN | 0.6467 | YES |
