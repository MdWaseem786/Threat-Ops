# ThreatOps Architecture & Scope

## What Is Implemented and Live Today
- **Offline ML Pipeline (`src/`, `scripts/01`–`06`, `b01`–`b11`):** Parquet caching, deduplication, collinearity filtering (`43` CIC features), identifier separation (`Destination Port` in side table), frozen v1 binary LightGBM + multiclass Random Forest, and Stage B hardening benchmarks.
- **Guarded Inference (`src/guarded_detect.py`):** Validates input dict type, completeness (`allow_missing=False`), numeric/finite values, and `>50 std` anomalies before delegating to frozen `src/detect.py`.
- **Stage-3 Benign-Only Anomaly Fallback (`src/live_v2/isoforest_stage.py`):** Standalone `models/cic_ids2017_isoforest_benign.joblib` runs only when binary LightGBM scores `< 0.7623`. Outliers emit `verdict="anomaly"` (`"Suspicious (zero-day anomaly)"`) and route to the `MEDIUM` containment tier.
- **Dual-Track PortScan Detector (`src/live_v2/portscan_detector.py`):** Sliding window (`>= 5` distinct destination ports from one `src_ip` within `10s`) catches low-and-slow probes alongside per-flow ML.
- **Realistic Live Flow Logs (`src/live_v2/log_formatter.py`, `app_live/static/`):** Wireshark/Syslog-style log lines with color-coded badges (`BENIGN`, `RATE_LIMIT`, `ALERT`, `BLOCK`, `DROPPED (blocked)`, `ANOMALY (IF)`, `INVALID`/`DEGRADED`), Pause/Resume toggle, and Protocol/Verdict/IP filters.
- **Optional Scapy Live/PCAP Extractor (`src/live_v2/pcap_flow_extractor.py`):** Pure-Python `FlowAccumulator` + lazy Scapy wrapper (`extract_pcap_flows` / `sniff_live_flows`) mapping bidirectional packets to the exact 43 CIC features (replacing `cicflowmeter` CLI).
- **Live HTTP/SSE Server & Containment (`app_live/server.py`, `src/live_demo/`, `src/enforcers/iptables_enforcer.py`):**
  - Python standard-library `ThreadingHTTPServer` + SSE (`/api/stream`) with remote-IP `AccessPolicy`.
  - Risk-tiered `ContainmentController` (`CRITICAL` 3s/1 alert, `HIGH` 5s/3 alerts + DoS `RATE_LIMIT` at 2.5s, `MEDIUM` 8s/3 alerts), `60s` TTL blocklist, max `5` concurrent blocks, allowlist (`127.0.0.0/8`, `::1/128`, `192.168.56.0/24`, `self_ips`), and append-only `logs/live_actions.jsonl` logging (`ALERT`, `RATE_LIMIT`, `BLOCK`, `EXPIRE`, `UNBLOCK`, `SKIP_INVALID`, `SKIP_DEGRADED`).
  - `DRY_RUN=true` uses `DryRunEnforcer`; `DRY_RUN=false` on Linux enforces rules in dedicated `iptables` chain `THREATOPS` jumped from `INPUT -i enp0s8`.

## Future Work (Not Implemented Today)
- **Wazuh Active Response** integration
- **FastAPI / ASGI** migration (currently stdlib `ThreadingHTTPServer`)
- **Online Retraining / Automated Drift-Adaptation** loop
- **Payload-Level SQLi / DLP / Deep Packet Inspection**
- **Egress Filtering & Spoofed-Source-IP Defense**
- **Cross-Dataset Standardized NetFlow v9 / IPFIX Schema** (Phase C)

## Running on a New Machine
Because `models/`, `data/`, and `logs/` are git-ignored (see `.gitignore` and `AGENTS.md`), a fresh clone does **not** contain the `.joblib` model bundles or Parquet files. To run locally:
1. Copy `models/cic_ids2017_binary_model.joblib`, `models/cic_ids2017_best_model.joblib`, and `data/demo/demo_flows.parquet` (plus `data/processed/*.parquet` if retraining/testing) from your artifact store/backup.
2. Optionally regenerate `models/cic_ids2017_isoforest_benign.joblib` via `.venv\Scripts\python.exe scripts/train_isoforest_benign.py`.
3. Optionally rebuild `data/demo/demo_flows.parquet` from `data/processed/cic_test.parquet` via `.venv\Scripts\python.exe scripts/build_demo_flows.py`.
