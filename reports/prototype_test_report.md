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
**Verdict tiers** were fixed before running but after seeing v1 test-set results. The test split is the v1 random stratified split, so PASS means "under random-split conditions". B3 (time-block) and B5 (unseen attacks) show harder conditions that T1 does not test.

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
| BENIGN | 100,000 | BENIGN | 0.09% | — |  | ✅ PASS |
| Bot | 292 | Tier3 | 81.85% CI=[0.7702,0.8585] | 85.62% | BENIGN:42 | ❌ FAIL |
| DDoS | 19,202 | Tier1 | 99.96% | 99.96% | BENIGN:7; DoS Hulk:1 | ✅ PASS |
| DoS GoldenEye | 1,543 | Tier2 | 100.00% | 99.55% | BENIGN:3; DoS Hulk:3; DoS Slowhttptest:1 | ✅ PASS |
| DoS Hulk | 25,927 | Tier1 | 99.95% | 99.75% | BENIGN:63; PortScan:1 | ✅ PASS |
| DoS Slowhttptest | 784 | Tier2 | 100.00% | 98.72% | DoS slowloris:6; BENIGN:3; Web Attack:1 | ✅ PASS |
| DoS slowloris | 808 | Tier2 | 99.75% | 99.26% | BENIGN:3; DoS Slowhttptest:2; Web Attack:1 | ✅ PASS |
| FTP-Patator | 890 | Tier2 | 99.33% | 99.33% | BENIGN:6 | ✅ PASS |
| Heartbleed | 2 | NOT_EVALUABLE | 50.00% | 50.00% | BENIGN:1 | — NOT EVALUABLE |
| Infiltration | 5 | NOT_EVALUABLE | 60.00% | 40.00% | BENIGN:3 | — NOT EVALUABLE |
| PortScan | 13,604 | Tier1 | 99.99% | 99.95% | DoS Hulk:3; BENIGN:2; Web Attack:2 | ✅ PASS |
| SSH-Patator | 483 | Tier3 | 98.96% CI=[0.9760,0.9956] | 93.79% | BENIGN:30 | ✅ PASS |
| Web Attack | 321 | Tier3 | 97.82% CI=[0.9557,0.9894] | 91.28% | BENIGN:28 | ⚠ INCONCLUSIVE |

### Sample Flows (detected / missed / false-positive; up to 3 per class)

| Class | Type | row_id | Binary score | Predicted class | Top-5 scaled features |
| :--- | :--- | :--- | :--- | :--- | :--- |
| BENIGN | false_positive | 2420160 | 0.9470 | BENIGN | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.5905), ('Avg Bwd Segment Size', -0.5309)] |
| BENIGN | false_positive | 1154757 | 0.9922 | PortScan | [('Bwd Packets/s', 8.4807), ('Flow Packets/s', 3.0527), ('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Average Packet Size', -0.6021)] |
| BENIGN | false_positive | 1154876 | 0.9962 | PortScan | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Average Packet Size', -0.6021), ('Min Packet Length', -0.5765), ('Avg Bwd Segment Size', -0.5309)] |
| Bot | detected | 536425 | 0.9983 | Bot | [('PSH Flag Count', 1.5267), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| Bot | detected | 515693 | 0.9780 | Bot | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.5905), ('Bwd Packets/s', 0.5726)] |
| Bot | detected | 541971 | 0.9982 | Bot | [('PSH Flag Count', 1.5267), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| Bot | missed | 584827 | 0.7317 | Bot | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078), ('Avg Bwd Segment Size', -0.5309)] |
| Bot | missed | 615209 | 0.7592 | Bot | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078), ('Avg Bwd Segment Size', -0.5309)] |
| Bot | missed | 606130 | 0.7592 | Bot | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078), ('Avg Bwd Segment Size', -0.5309)] |
| DDoS | detected | 82157 | 0.9998 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604), ('Average Packet Size', -0.5957)] |
| DDoS | detected | 90501 | 0.9999 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604), ('Average Packet Size', -0.5948)] |
| DDoS | detected | 186982 | 0.9998 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604), ('Average Packet Size', -0.5957)] |
| DDoS | missed | 99044 | 0.5242 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604)] |
| DDoS | missed | 160411 | 0.6443 | DDoS | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604)] |
| DDoS | missed | 81613 | 0.0792 | BENIGN | [('ACK Flag Count', 1.481), ('Flow IAT Min', 1.2144), ('Down/Up Ratio', -1.0124), ('PSH Flag Count', -0.655), ('Bwd Packet Length Min', -0.604)] |
| DoS GoldenEye | detected | 2427353 | 1.0000 | DoS GoldenEye | [('Max Packet Length', 4.2599), ('Packet Length Variance', 3.8706), ('Avg Bwd Segment Size', 3.126), ('Average Packet Size', 2.0585), ('PSH Flag Count', 1.5267)] |
| DoS GoldenEye | detected | 2424714 | 0.9992 | DoS GoldenEye | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| DoS GoldenEye | detected | 2437990 | 1.0000 | DoS GoldenEye | [('Avg Bwd Segment Size', 3.126), ('Max Packet Length', 2.9214), ('Packet Length Variance', 2.4143), ('Average Packet Size', 2.053), ('PSH Flag Count', 1.5267)] |
| DoS Hulk | detected | 2034588 | 1.0000 | DoS Hulk | [('Flow IAT Max', 2.8893), ('Fwd IAT Std', 2.7894), ('Avg Bwd Segment Size', 2.5052), ('Flow IAT Std', 2.3771), ('Max Packet Length', 2.2183)] |
| DoS Hulk | detected | 2109298 | 1.0000 | DoS Hulk | [('Flow IAT Max', 2.8777), ('Fwd IAT Std', 2.7796), ('Flow IAT Std', 2.2712), ('Max Packet Length', 2.2183), ('Avg Bwd Segment Size', 2.0702)] |
| DoS Hulk | detected | 2176818 | 0.9961 | DoS Hulk | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| DoS Hulk | missed | 2075478 | 0.6543 | DoS Hulk | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| DoS Hulk | missed | 1991329 | 0.7470 | BENIGN | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| DoS Hulk | missed | 2073096 | 0.7578 | BENIGN | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| DoS Slowhttptest | detected | 1978494 | 0.9982 | DoS Slowhttptest | [('Down/Up Ratio', 3.3341), ('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Average Packet Size', 0.8137), ('Min Packet Length', -0.6551)] |
| DoS Slowhttptest | detected | 1977264 | 0.9982 | DoS Slowhttptest | [('Fwd PSH Flags', 4.4096), ('Fwd IAT Min', 2.1773), ('Flow IAT Mean', 1.9203), ('Fwd IAT Mean', 1.792), ('ACK Flag Count', 1.481)] |
| DoS Slowhttptest | detected | 1977088 | 0.9994 | DoS Slowhttptest | [('Fwd PSH Flags', 4.4096), ('Fwd IAT Min', 2.1773), ('Flow IAT Mean', 1.9203), ('Fwd IAT Mean', 1.792), ('ACK Flag Count', 1.481)] |
| DoS slowloris | detected | 1963176 | 0.9999 | DoS slowloris | [('Bwd IAT Min', 11.7331), ('Fwd IAT Min', 11.3911), ('Bwd IAT Mean', 10.8938), ('Fwd IAT Mean', 10.1318), ('Flow IAT Mean', 7.1256)] |
| DoS slowloris | detected | 1942906 | 0.9978 | DoS slowloris | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551)] |
| DoS slowloris | detected | 1948652 | 0.9998 | DoS slowloris | [('Active Std', 15.8256), ('Active Max', 8.5066), ('Active Mean', 6.6881), ('Bwd IAT Mean', 5.2114), ('Bwd IAT Std', 3.972)] |
| DoS slowloris | missed | 1941424 | 0.6037 | BENIGN | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655)] |
| DoS slowloris | missed | 1941430 | 0.6037 | BENIGN | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655)] |
| FTP-Patator | detected | 1539366 | 0.9994 | FTP-Patator | [('Fwd PSH Flags', 4.4096), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655)] |
| FTP-Patator | detected | 1533526 | 0.9996 | FTP-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| FTP-Patator | detected | 1550346 | 0.9994 | FTP-Patator | [('Fwd PSH Flags', 4.4096), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655)] |
| FTP-Patator | missed | 1564131 | 0.3645 | BENIGN | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| FTP-Patator | missed | 1564124 | 0.3645 | BENIGN | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| FTP-Patator | missed | 1517669 | 0.3038 | BENIGN | [('Flow Packets/s', 9.6248), ('Fwd PSH Flags', 4.4096), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551)] |
| Heartbleed | detected | 2417347 | 0.9833 | Heartbleed | [('Max Packet Length', 6.9821), ('Avg Bwd Segment Size', 5.4616), ('Fwd Packet Length Max', 5.4125), ('Average Packet Size', 4.0611), ('Bwd IAT Total', 3.5531)] |
| Heartbleed | missed | 2417008 | 0.6471 | BENIGN | [('Max Packet Length', 7.6626), ('Avg Bwd Segment Size', 6.3477), ('Average Packet Size', 4.3281), ('Packet Length Variance', 3.7759), ('Bwd IAT Total', 3.5531)] |
| Infiltration | detected | 1183320 | 0.9905 | Infiltration | [('Subflow Fwd Bytes', 27.0584), ('Active Std', 20.6372), ('Active Max', 19.8066), ('Active Mean', 12.5307), ('Active Min', 5.9656)] |
| Infiltration | detected | 1184594 | 0.9910 | Infiltration | [('Active Min', 26.5559), ('Subflow Fwd Bytes', 26.0668), ('Active Mean', 23.6231), ('Active Max', 14.93), ('Fwd PSH Flags', 4.4096)] |
| Infiltration | missed | 1188724 | 0.0099 | BENIGN | [('Active Min', 15.0076), ('Active Mean', 13.3335), ('Active Max', 8.3945), ('Fwd PSH Flags', 4.4096), ('Avg Fwd Segment Size', 4.365)] |
| Infiltration | missed | 1179027 | 0.5249 | BENIGN | [('Active Std', 7.2925), ('Active Max', 6.7053), ('Active Mean', 2.799), ('Bwd IAT Total', 2.2082), ('Idle Std', 1.9669)] |
| PortScan | detected | 326130 | 0.9974 | PortScan | [('PSH Flag Count', 1.5267), ('ACK Flag Count', -0.6752), ('Average Packet Size', -0.6021), ('Min Packet Length', -0.5765), ('Avg Bwd Segment Size', -0.5309)] |
| PortScan | detected | 359261 | 0.9999 | PortScan | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078)] |
| PortScan | detected | 376639 | 0.9999 | PortScan | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Average Packet Size', -0.6078)] |
| PortScan | missed | 306968 | 0.1111 | BENIGN | [('Active Min', 3.1441), ('Active Mean', 2.7633), ('Bwd IAT Std', 2.4534), ('Active Max', 1.6807), ('Bwd IAT Max', 1.4793)] |
| PortScan | missed | 306992 | 0.2626 | BENIGN | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('Avg Bwd Segment Size', 0.9583), ('Average Packet Size', 0.9066)] |
| SSH-Patator | detected | 1695995 | 0.9997 | SSH-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| SSH-Patator | detected | 1814870 | 0.9997 | SSH-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| SSH-Patator | detected | 1772726 | 0.9998 | SSH-Patator | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('ACK Flag Count', -0.6752), ('Min Packet Length', -0.6551), ('Bwd Packet Length Min', -0.604)] |
| SSH-Patator | missed | 1800005 | 0.6637 | BENIGN | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| SSH-Patator | missed | 1659466 | 0.6279 | SSH-Patator | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655)] |
| SSH-Patator | missed | 1691678 | 0.2063 | BENIGN | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| Web Attack | detected | 1394898 | 0.9951 | Web Attack | [('Subflow Fwd Bytes', 3.6757), ('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('Avg Fwd Segment Size', 0.778)] |
| Web Attack | detected | 1421460 | 0.9984 | Web Attack | [('Init_Win_bytes_backward', 2.9808), ('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752)] |
| Web Attack | detected | 1395665 | 0.9981 | Web Attack | [('Init_Win_bytes_backward', 2.9808), ('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Down/Up Ratio', -1.0124), ('ACK Flag Count', -0.6752)] |
| Web Attack | missed | 1364182 | 0.0701 | BENIGN | [('PSH Flag Count', 1.5267), ('Init_Win_bytes_forward', 1.494), ('Avg Bwd Segment Size', 1.1096), ('Down/Up Ratio', -1.0124), ('Average Packet Size', 0.9683)] |
| Web Attack | missed | 1428386 | 0.4232 | BENIGN | [('ACK Flag Count', 1.481), ('Down/Up Ratio', -1.0124), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |
| Web Attack | missed | 1435833 | 0.0227 | BENIGN | [('URG Flag Count', 2.9672), ('ACK Flag Count', 1.481), ('Min Packet Length', -0.6551), ('PSH Flag Count', -0.655), ('Average Packet Size', -0.6165)] |

**Results saved to:** `reports/t01_results.csv`

## T4: Regression Snapshot

**Golden flows:** 117 flows (~10 per class across 13 classes), seed 42.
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

## T2: Stream Scenarios

**Operating threshold (B6):** τ = 0.7623  
**Scoring:** batch path (DataFrame passed to `ThreatOpsDetector.predict()`); 50,000 single calls at ~15–30 ms each would exceed the 5-minute run budget.
**Note:** burst flows are drawn from the test partition, not from live network captures. Different attack sessions may appear; this is **not a real traffic replay**.

### Results

| Scenario | Attack class | n flows | Burst pos | Burst size | Flows before first alert (post-burst) | Burst flagged | False alerts before burst | False alerts / 10k benign |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| (a) Benign only | — | 50,000 | — | — | — | — | — | 9.6 |
| (b) Burst | Bot | 50,292 | 20000 | 292 | 1 | 0.8185 | 20 | 10.2 |
| (b) Burst | DDoS | 50,500 | 20000 | 500 | 0 | 1.0 | 21 | 9.2 |
| (b) Burst | DoS GoldenEye | 50,500 | 20000 | 500 | 0 | 1.0 | 16 | 9.6 |
| (b) Burst | DoS Hulk | 50,500 | 20000 | 500 | 0 | 1.0 | 17 | 8.8 |
| (b) Burst | DoS Slowhttptest | 50,500 | 20000 | 500 | 0 | 1.0 | 27 | 11.0 |
| (b) Burst | DoS slowloris | 50,500 | 20000 | 500 | 0 | 0.998 | 19 | 11.6 |
| (b) Burst | FTP-Patator | 50,500 | 20000 | 500 | 0 | 0.992 | 30 | 11.2 |
| (b) Burst | Heartbleed | 50,002 | 20000 | 2 | 1 | 0.5 | 16 | 9.8 |
| (b) Burst | Infiltration | 50,005 | 20000 | 5 | 0 | 0.6 | 15 | 7.6 |
| (b) Burst | PortScan | 50,500 | 20000 | 500 | 0 | 1.0 | 21 | 10.4 |
| (b) Burst | SSH-Patator | 50,483 | 20000 | 483 | 0 | 0.9896 | 25 | 11.2 |
| (b) Burst | Web Attack | 50,321 | 20000 | 321 | 0 | 0.9782 | 21 | 9.4 |
| (c) Mixed 99/1 | all classes | 50,000 | — | 500 | — | 1.0 | — | 11.72 |

## Guard false-degraded rate (T6)

Evaluated `src.guarded_detect.guarded_predict()` on **5,000** clean records from `data/processed/cic_test.parquet` (stratified by class, seed 42, at most 500 per class) using only the model's 43 feature columns.

### Overall Summary

| Metric | Count / Total | Rate |
| :--- | ---: | ---: |
| `input_quality == "degraded"` | 1 / 5,000 | 0.02% |
| Non-empty `issues` list | 1 / 5,000 | 0.02% |
| Degraded OR non-empty `issues` | 1 / 5,000 | 0.02% |

### Issue Types Observed

| Issue Type | Trigger Count |
| :--- | ---: |
| `extreme_value (>50 std)` | 1 |

### Per-Class Breakdown

| Class | Tested | Degraded | Non-Empty Issues | Degraded or Issues Rate |
| :--- | ---: | ---: | ---: | ---: |
| BENIGN | 490 | 0 | 0 | 0.00% |
| Bot | 286 | 0 | 0 | 0.00% |
| DDoS | 490 | 0 | 0 | 0.00% |
| DoS GoldenEye | 490 | 0 | 0 | 0.00% |
| DoS Hulk | 490 | 0 | 0 | 0.00% |
| DoS Slowhttptest | 490 | 1 | 1 | 0.20% |
| DoS slowloris | 490 | 0 | 0 | 0.00% |
| FTP-Patator | 490 | 0 | 0 | 0.00% |
| Heartbleed | 2 | 0 | 0 | 0.00% |
| Infiltration | 5 | 0 | 0 | 0.00% |
| PortScan | 490 | 0 | 0 | 0.00% |
| SSH-Patator | 473 | 0 | 0 | 0.00% |
| Web Attack | 314 | 0 | 0 | 0.00% |

### Top 10 Features Triggering the 50-Std Rule

| Rank | Feature | Records Triggered | Trigger Rate |
| ---: | :--- | ---: | ---: |
| 1 | `Flow Bytes/s` | 1 | 0.020% |

> [!NOTE]
> False-degraded rate on clean records is **0.02%** (<= 1.00%). No threshold change needed.

## Per-attack scorecard (T7)

### Part A — Existing v1 and hardening results (read only)

| Attack class | v1 precision | v1 recall | v1 F1 | test support | T1 flagged | T1 correct class | T1 verdict | B5 detection @0.1% FPR | B3 control flagged | B3 time-block flagged |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: | ---: |
| Bot | 0.7102 | 0.8562 | 0.7764 | 292 | 0.818493 | 0.856164 | FAIL | 0.0 | 96.92% | 0.00% |
| DDoS | 0.9992 | 0.9996 | 0.9994 | 19,202 | 0.999583 | 0.999583 | PASS | 0.635352383333073 | 99.96% | 98.76% |
| DoS GoldenEye | 0.9891 | 0.9955 | 0.9922 | 1,543 | 1.0 | 0.995463 | PASS | 0.5204160995527902 | 100.00% | 72.98% |
| DoS Hulk | 0.9973 | 0.9975 | 0.9974 | 25,927 | 0.99946 | 0.997532 | PASS | 0.18007937701769205 | 99.99% | not available (source: reports/hardening_results.md § Stage B3 flagged table) |
| DoS Slowhttptest | 0.9370 | 0.9872 | 0.9615 | 784 | 1.0 | 0.987245 | PASS | 0.3366488140780413 | 99.62% | not available (source: reports/hardening_results.md § Stage B3 flagged table) |
| DoS slowloris | 0.9913 | 0.9926 | 0.9920 | 808 | 0.997525 | 0.992574 | PASS | 0.8961931290622098 | 99.88% | not available (source: reports/hardening_results.md § Stage B3 flagged table) |
| FTP-Patator | 0.9944 | 0.9933 | 0.9938 | 890 | 0.993258 | 0.993258 | PASS | 0.25611195413926824 | 99.89% | not available (source: reports/hardening_results.md § Stage B3 flagged table) |
| Heartbleed | 1.0000 | 0.5000 | 0.6667 | 2 | 0.5 | 0.5 | NOT EVALUABLE | not available (source: reports/b05_unseen_results.csv) | 100.00% | 0.00% |
| Infiltration | 1.0000 | 0.4000 | 0.5714 | 5 | 0.6 | 0.4 | NOT EVALUABLE | not available (source: reports/b05_unseen_results.csv) | 20.00% | not available (source: reports/hardening_results.md § Stage B3 flagged table) |
| PortScan | 0.9892 | 0.9995 | 0.9943 | 13,604 | 0.999853 | 0.999485 | PASS | 0.09100204498977506 | 99.99% | 99.75% |
| SSH-Patator | 1.0000 | 0.9379 | 0.9679 | 483 | 0.989648 | 0.937888 | PASS | 0.00807704255980118 | 99.42% | 99.46% |
| Web Attack | 0.9832 | 0.9128 | 0.9467 | 321 | 0.978193 | 0.912773 | INCONCLUSIVE | 0.863275781614559 | 99.07% | not available (source: reports/hardening_results.md § Stage B3 flagged table) |

### Part B — v1 binary model on the untouched v1 test split

For each attack class with at least 100 test flows, AUROC compares that class with test BENIGN flows. Thresholds use validation BENIGN scores only; each flagged share is test attack flows at or above that threshold, with a 95% Wilson interval.

| Attack class | test flows | AUROC vs BENIGN | Val threshold (0.1%) | Flagged (0.1%) [95% Wilson] | Val threshold (0.5%) | Flagged (0.5%) [95% Wilson] | Val threshold (1%) | Flagged (1%) [95% Wilson] |
| :--- | ---: | ---: | ---: | :--- | ---: | :--- | ---: | :--- |
| Bot | 292 | 0.998203 | 0.76229941 | 239/292 (81.85%) [77.02%, 85.85%] | 0.03148240 | 288/292 (98.63%) [96.53%, 99.47%] | 0.00975007 | 289/292 (98.97%) [97.02%, 99.65%] |
| DDoS | 19202 | 0.999972 | 0.76229941 | 19194/19202 (99.96%) [99.92%, 99.98%] | 0.03148240 | 19202/19202 (100.00%) [99.98%, 100.00%] | 0.00975007 | 19202/19202 (100.00%) [99.98%, 100.00%] |
| DoS GoldenEye | 1543 | 0.999935 | 0.76229941 | 1543/1543 (100.00%) [99.75%, 100.00%] | 0.03148240 | 1543/1543 (100.00%) [99.75%, 100.00%] | 0.00975007 | 1543/1543 (100.00%) [99.75%, 100.00%] |
| DoS Hulk | 25927 | 0.999960 | 0.76229941 | 25913/25927 (99.95%) [99.91%, 99.97%] | 0.03148240 | 25924/25927 (99.99%) [99.97%, 100.00%] | 0.00975007 | 25924/25927 (99.99%) [99.97%, 100.00%] |
| DoS Slowhttptest | 784 | 0.999664 | 0.76229941 | 784/784 (100.00%) [99.51%, 100.00%] | 0.03148240 | 784/784 (100.00%) [99.51%, 100.00%] | 0.00975007 | 784/784 (100.00%) [99.51%, 100.00%] |
| DoS slowloris | 808 | 0.999956 | 0.76229941 | 806/808 (99.75%) [99.10%, 99.93%] | 0.03148240 | 808/808 (100.00%) [99.53%, 100.00%] | 0.00975007 | 808/808 (100.00%) [99.53%, 100.00%] |
| FTP-Patator | 890 | 0.999954 | 0.76229941 | 884/890 (99.33%) [98.54%, 99.69%] | 0.03148240 | 890/890 (100.00%) [99.57%, 100.00%] | 0.00975007 | 890/890 (100.00%) [99.57%, 100.00%] |
| PortScan | 13604 | 0.999904 | 0.76229941 | 13602/13604 (99.99%) [99.95%, 100.00%] | 0.03148240 | 13604/13604 (100.00%) [99.97%, 100.00%] | 0.00975007 | 13604/13604 (100.00%) [99.97%, 100.00%] |
| SSH-Patator | 483 | 0.999782 | 0.76229941 | 478/483 (98.96%) [97.60%, 99.56%] | 0.03148240 | 482/483 (99.79%) [98.84%, 99.96%] | 0.00975007 | 482/483 (99.79%) [98.84%, 99.96%] |
| Web Attack | 321 | 0.999808 | 0.76229941 | 314/321 (97.82%) [95.57%, 98.94%] | 0.03148240 | 319/321 (99.38%) [97.76%, 99.83%] | 0.00975007 | 321/321 (100.00%) [98.82%, 100.00%] |

### Part C — Tiny-class five-fold stratified cross-validation

Each flow is tested exactly once by a model that did not train on it. These classes are tiny, so their Wilson intervals are wide.

| Attack class | fold 1 flagged/test | fold 2 flagged/test | fold 3 flagged/test | fold 4 flagged/test | fold 5 flagged/test | Total flagged/test | 95% Wilson interval |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Infiltration | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run |
| Heartbleed | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run |
| Bot | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run |
| Web Attack | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run | pending user run |

### What this does not show

- One lab dataset (CIC-IDS2017).
- One seed (42).
- T1 verdict tiers were set after seeing v1 results.
- No live traffic.
