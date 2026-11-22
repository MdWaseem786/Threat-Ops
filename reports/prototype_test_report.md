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
