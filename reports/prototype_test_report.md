# ThreatOps Prototype Test Report

## Summary

| Test | What was run | PASS | FAIL | xfail | Skipped |
| :--- | :--- | :--- | :--- | :--- | :--- |
| T1 Per-attack acceptance | *(run scripts/t01_attack_acceptance.py then pytest)* | — | — | — | — |
| T2 Stream scenarios | *(run scripts/t02_stream_scenarios.py)* | n/a | n/a | n/a | n/a |
| T3 Edge cases | *(run pytest tests/prototype/test_edge_cases.py)* | — | — | — | — |
| T4 Regression snapshot | *(run scripts/t04_make_snapshot.py then pytest)* | — | — | — | — |

> [!IMPORTANT]
> Run the scripts in the order: t01, t04, t02 (see Task 4 instructions).
> Then run pytest to populate PASS/FAIL/xfail/Skipped counts above.

## What these tests do NOT show

- **No live network traffic.** All flows come from the CIC-IDS2017 lab dataset; real traffic distributions will differ.
- **One dataset.** The prototype test harness covers only CIC-IDS2017 test flows; UNSW-NB15 is not exercised here.
- **Lab data.** CIC-IDS2017 was captured in a controlled environment; attack patterns may not match production.
- **Flows sampled, not streamed.** T2 replays pre-sampled rows from the parquet file, not live pcap/NetFlow.
- **Thresholds chosen after seeing v1 results.** Verdict tiers (Tier 1 ≥99%/98%, Tier 2 ≥95%/90%) were fixed before running T1 but after inspecting the v1 test-set results; they are not prospective.
- **Small classes with wide confidence intervals.** Tier 3 classes (100–499 flows) produce wide Wilson CIs; INCONCLUSIVE outcomes reflect insufficient data, not model failure.
- **No confidence intervals elsewhere.** Tier 1 and Tier 2 results are point estimates; no uncertainty quantification.
- **Burst scenarios use test-partition samples.** T2 burst flows come from different attack sessions (possibly different days) and are not a coherent replay of a real intrusion campaign.
