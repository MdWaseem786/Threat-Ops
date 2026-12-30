# ThreatOps Architecture Overview

## 1. Purpose
ThreatOps performs network-level intrusion detection with automatic, time-limited, source-address containment. In the live demo, recorded CIC-IDS2017 flows are replayed in micro-batches and scored with the real frozen machine-learning models.

## 2. End-to-End Pipeline
```mermaid
flowchart LR
  A["CIC-IDS2017 flows"] --> B["Cleaning and split"]
  B --> C["Feature selection"]
  C --> D["Model building"]
  D --> E["Frozen v1 models"]
  E --> F["Input guard"]
  F --> G["LightGBM binary score"]
  G --> H["Threshold 0.7623"]
  H --> I["Random Forest label"]
  I --> J["Containment controller"]
  J --> K["Enforcer (dry run or iptables)"]
  K --> L["Blocklist"]
  J --> M["Live UI (SSE)"]
  J --> N["Audit log (logs/live_actions.jsonl)"]
```

## 3. Training Pipeline
| Step | What happens | Evidence |
| :--- | :--- | :--- |
| Load & Parquet conversion | Converts raw CIC-IDS2017 CSV files to `float32` Parquet once | `src/load_data.py`, `data/interim/cic_ids2017.parquet` |
| Clean | Strips column names, merges Web Attack variants into `Web Attack`, drops infinite and missing rows, drops 329,691 duplicates and 8 constant columns | `src/clean.py`, `scripts/02_clean_data.py`, `reports/data_report.md` |
| Separate identifiers | Moves `Destination Port` into a side table keyed by `row_id` (excluded from model features) | `data/processed/cic_ids2017_identifiers.parquet` |
| Stratified split | 70/15/15 stratified train/validation/test split with zero-overlap hash and ID check | `src/split.py`, `scripts/03_split_data.py` |
| Feature selection | Drops 25 collinear features above 0.95 correlation, leaving 43 flow features | `src/features.py` |
| Scaling | Fits `StandardScaler` on training rows only and transforms val/test | `src/features.py` |
| Binary model | Trains LightGBM binary classifier with balanced class weights | `src/train.py`, `scripts/04_train_model.py`, `models/cic_ids2017_binary_model.joblib` |
| Multiclass model | Trains Random Forest multiclass classifier (60 trees, max depth 18) | `src/train.py`, `scripts/04_train_model.py`, `models/cic_ids2017_best_model.joblib` |
| Freeze | Records SHA-256 hashes of v1 artifacts and verifies integrity before changes | `docs/hashes_v1.json`, `check_frozen.py` |

## 4. Detection Logic
| Component | Input | Output | Rule |
| :--- | :--- | :--- | :--- |
| Input guard | Raw flow feature dict | Validated dict + `input_quality` + `issues` | Rejects missing required features (`allow_missing=False`), non-numeric values, booleans, `NaN`, and infinite values; flags values beyond 50 training standard deviations as `degraded` |
| Binary score & threshold | 43 scaled flow features | `bin_score`, attack/normal verdict | LightGBM attack probability compared against threshold `0.7623` (chosen on validation benign flows for a 0.1% false-alarm target) |
| Multiclass forest label | 43 scaled flow features | `rf_label` (13 classes) | Random Forest predicts `BENIGN` or one of 12 attack classes |
| Final label fallback | `bin_score`, `rf_label` | `final_label` | When `bin_score >= 0.7623` and the Random Forest says `BENIGN`, label is `Suspicious (unclassified)`; otherwise `rf_label` when attack, or `BENIGN` when below threshold |

## 5. Containment
| Risk tier | Attacks | Countdown | Alerts required | Rate limit | Block |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CRITICAL` | Bot, Infiltration, Heartbleed | 3 s | 1 alert | None | Full source-IP block (60 s TTL) |
| `HIGH` | DDoS, DoS Hulk, DoS GoldenEye, DoS Slowhttptest, DoS slowloris | 5 s | 3 alerts | At 2.5 s to 10 packets/s (`hashlimit`) | Full source-IP block (60 s TTL) |
| `MEDIUM` | PortScan, FTP-Patator, SSH-Patator, Web Attack, Suspicious (unclassified) | 8 s | 3 alerts | None | Full source-IP block (60 s TTL) |

## 6. Safety Controls
- Dry run is enabled by default (`DRY_RUN=true`); simulated browser sources never call the OS enforcer.
- Allowlist protects loopback (`127.0.0.0/8`, `::1/128`), management network (`THREATOPS_MGMT_NET`), and configured self addresses (`THREATOPS_SELF_IPS`).
- `IptablesEnforcer` refuses to block any address outside `THREATOPS_LAB_NET` (and refuses network/broadcast addresses).
- Firewall rules live in a dedicated `THREATOPS` chain jumped from `INPUT -i <lab_iface>` and are removed on exit.
- Blocks expire automatically after 60 s (`THREATOPS_BLOCK_TTL`).
- At most 5 simultaneous blocks are permitted (`max_simultaneous_blocks: 5`).
- `POST /api/unblock` and `POST /api/reset` are restricted to loopback or management network callers (`403` for lab-net callers).
- Every containment action is appended to `logs/live_actions.jsonl`.

## 7. Interfaces
| Method | Endpoint | Returns |
| :--- | :--- | :--- |
| `GET` | `/api/health` | `{"status": "ok"}` (open health probe) |
| `GET` | `/api/attacks` | `{"attacks": [...]}` (attack catalog with description, risk tier, and delay) |
| `GET` | `/api/state` | Current state badge, source mode, enforcement mode, target label, threshold, `last_injected`, `last_detection`, `active_containment`, `alerts`, `actions`, and `blocklist` |
| `GET` | `/api/benchmarks` | Serves `app_live/static/benchmarks.json` (`404` JSON if missing) |
| `GET` | `/api/stream` | Server-Sent Events (`status`, `inject`, `log`, `alert`, `countdown`, `rate_limit`, `block`, `unblock`, `expire`, `action`, `blocklist`, `state`, plus 15 s heartbeat) |
| `POST` | `/api/start` | Starts monitoring loop and returns updated state |
| `POST` | `/api/stop` | Stops monitoring loop and returns updated state |
| `POST` | `/api/reset` | Resets replay bursts, blocklist, and stage snapshots (loopback/mgmt only) |
| `POST` | `/api/launch` | Launches an attack burst tagged with the caller's real lab IP or simulated browser IP |
| `POST` | `/api/unblock` | Unblocks the requested IP and returns `{"unblocked", "removed", "enforcement", "entries"}` (loopback/mgmt only) |

## 8. Components and Files
| Component | File(s) |
| :--- | :--- |
| Configuration | `config.yaml`, `src/config.py` |
| Data ingestion, cleaning, splitting | `src/load_data.py`, `src/clean.py`, `src/split.py`, `scripts/01_check_data.py`–`03_split_data.py` |
| Feature selection & scaling | `src/features.py` |
| Training & evaluation | `src/train.py`, `src/evaluate.py`, `scripts/04_train_model.py`, `scripts/05_evaluate_model.py` |
| Frozen detector & input guard | `src/detect.py`, `src/guarded_detect.py`, `docs/hashes_v1.json`, `check_frozen.py` |
| Replay source & micro-batch scorer | `src/live_demo/replay.py`, `src/live_demo/scorer.py`, `scripts/build_demo_flows.py` |
| Containment controller & event bus | `src/live_demo/controller.py`, `src/live_demo/bus.py`, `src/live_demo/runtime.py` |
| Prevention primitives & enforcers | `src/prevention/allowlist.py`, `src/prevention/blocklist.py`, `src/prevention/enforcer.py`, `src/enforcers/iptables_enforcer.py` |
| HTTP/SSE server & dashboard UI | `app_live/server.py`, `app_live/static/index.html`, `app_live/static/style.css`, `app_live/static/app.js`, `app_live/static/benchmarks.json`, `scripts/run_live.py` |
| Lab attacker helper & smoke test | `scripts/attack.sh`, `scripts/live_smoke.py` |

## 9. Not Built
- **Isolation Forest anomaly layer** — Planned, not built
- **Live packet capture and flow extraction** — Planned, not built
- **Automated retraining loop** — Planned, not built
- **Wazuh integration** — Planned, not built
- **Egress or data-theft controls** — Planned, not built
- **Real firewall verification in the VM lab** — Planned, not built
