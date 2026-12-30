# Root-Cause Analysis: 144 / 164 False Blocks in Simulated Prevention Replay

## Measured Evidence (`logs/audit.jsonl`, `run_id = seed-42-n-50000-mixed`)
From [reports/prevention_results.md](../reports/prevention_results.md):
- **Events replayed:** `50,000` (mixed CIC-IDS2017 test sample)
- **Distinct sources blocked:** `164` (`20` attacker-pool IPs + `144` benign-pool IPs)
- **False blocks (blocked IPs whose recorded traffic was mostly benign):** `144 / 164` (**87.8%**)
- **Benign flows dropped from blocked sources:** `30,122`

Direct inspection of `logs/audit.jsonl` for `seed-42-n-50000-mixed` gives the exact breakdown of the **144** false blocks:
- **Source pool of all 144 false blocks:** `Counter({'benign': 144})` (all inside `192.0.2.0/24`, the 200-IP benign pool)
- **Block rule that fired on all 144 false blocks:** `Counter({'single high-confidence alert': 144})`
- **Actual class of the single flow that triggered each false block:**
  - `DDoS`: **65**
  - `DoS Hulk`: **36**
  - `PortScan`: **27**
  - `BENIGN` (true model false positive): **9**
  - `DoS Slowhttptest`: **3**
  - `FTP-Patator`: **3**
  - `DoS slowloris`: **1**

## Root Cause (Two Config Interactions in `src/pipeline.py` & `config.yaml`)
1. **Synthetic 3% pool misrouting (`benign_misroute_fraction: 0.03`):** In [src/pipeline.py](../src/pipeline.py) (`source_assignments`), 3% of **all** flows—including real attack flows—are randomly assigned to the opposite IP pool. Across ~8,500 attack flows in a 50k mixed replay, ~255 real attack flows were intentionally tagged with IPs from the `200`-address benign pool (`192.0.2.x`).
2. **Single-alert high-confidence shortcut (`high_confidence_shortcut: 0.99`):** In [src/prevention/policy.py](../src/prevention/policy.py) (`PreventionPolicy.meets_single_alert_shortcut`), **one single flow** scoring $\ge 0.99$ immediately blocks the source IP without waiting for `alerts_to_block: 3`.

**Result:** **135 / 144 (93.8%)** of the false blocks were caused by a single misrouted real attack flow landing on a benign-pool IP and triggering the `0.99` shortcut; only **9 / 144 (6.2%)** were actual benign model false positives scoring $\ge 0.99$.

## Takeaways for Live Deployment
- The **live containment demo** (`src/live_demo/controller.py`) does **not** use `benign_misroute_fraction` and requires `3` alerts + countdown delay for `HIGH`/`MEDIUM` tiers (`1` alert + `3s` delay for `CRITICAL`).
- Requiring multi-flow corroboration (instead of a single `>= 0.99` shortcut) prevents one spoofed or transient flow from blackholing a shared/NAT host.
