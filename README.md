# ThreatOps: ML Network Intrusion Detector (Detection-Only Prototype)

ThreatOps is a machine learning-based network intrusion detection system (NIDS) designed to classify bidirectional network flows into benign activity or specific cyberattack vectors with high accuracy, high attack recall, and low false alarm rates.

> [!IMPORTANT]
> **Prototype Scope:** This is a DETECTION-ONLY prototype. Inline prevention, packet dropping, and firewall blocking features will be introduced in subsequent phases following detection validation.

---

## 1. Setup & Environment

### Prerequisites
- Windows 10/11
- Python 3.11
- Existing virtual environment at `.venv`

### Activating the Environment
In PowerShell:
```powershell
.\.venv\Scripts\Activate.ps1
```

Or directly using the virtual environment interpreter:
```powershell
.\.venv\Scripts\python.exe -V
```

### Allowed Dependencies
ThreatOps runs strictly on the following approved dependencies without external deep learning or AutoML frameworks:
- `pandas`, `numpy`, `scikit-learn`, `lightgbm`, `pyarrow`, `matplotlib`, `joblib`, `pyyaml`, `pytest`

Verify installed packages:
```powershell
.\.venv\Scripts\python.exe -c "import pandas, numpy, sklearn, lightgbm, pyarrow, matplotlib, joblib, yaml, pytest; print('All required packages verified successfully!')"
```

---

## 2. Pipeline Execution Order

ThreatOps provides sequential automation scripts in the `scripts/` directory:

### Step 0: Check Raw Datasets
Inspects raw CSV files, shapes, columns, class distributions, and validates split row counts:
```powershell
.\.venv\Scripts\python.exe scripts/01_check_data.py
```

### Step 1: Data Cleaning & Interim Parquet Caching
Converts raw CSVs to float32 Parquet once, handles nulls/infinities, normalizes corrupted labels, eliminates duplicates, drops zero-variance columns, separates identifier columns into a side table, and writes `reports/data_report.md`:
```powershell
.\.venv\Scripts\python.exe scripts/02_clean_data.py
```

### Step 2: Data Splitting
Creates stratified, deduplicated 70/15/15 train/val/test splits for CIC-IDS2017 with verified zero-overlap, and official benchmark train/val splits for UNSW-NB15:
```powershell
.\.venv\Scripts\python.exe scripts/03_split_data.py
```

### Step 3: Model Experiments & Final Training
Trains baseline decision trees, random forests, feature selection (dropping collinear features >0.95), and LightGBM models on a capped sample, verifies the validation gate, and trains the final model on the full training partition:
```powershell
.\.venv\Scripts\python.exe scripts/04_train_model.py
```

### Step 4: Test Gate Evaluation & Sanity Checks
Evaluates final models on the untouched test partition, runs single-feature leakage checks, performs Destination Port ablation, generates confusion matrices, and writes `reports/results.md`:
```powershell
.\.venv\Scripts\python.exe scripts/05_evaluate_model.py
```

### Step 5: Live Detection Simulation
Replays test flow records through the stable `detect.predict()` engine:
```powershell
.\.venv\Scripts\python.exe scripts/06_demo_detection.py
```

### Step 6: UNSW-NB15 Benchmark & Cross-Dataset Analysis
Trains and evaluates on the official UNSW-NB15 benchmark, documenting rare class behaviors and cross-dataset incompatibility:
```powershell
.\.venv\Scripts\python.exe scripts/train_eval_unsw.py
```

### Step 7: Detection-Only Streamlit Dashboard
Launches the interactive read-only detection dashboard (`app/streamlit_app.py`; displays detections and evaluation results only, takes no blocking actions):
```powershell
.\.venv\Scripts\python.exe -m streamlit run app/streamlit_app.py
```

---

## 3. Running Test Suite
Execute the fast, modular unit and smoke test suite:
```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

---

## 4. Architecture & Future Prevention Integration
- `src/detect.py` exposes a stable, decoupled prediction interface:
  ```python
  from src.detect import predict
  result = predict(flow_record)
  # Returns: {"row_id": int, "predicted_class": str, "is_attack": int, "confidence": float, "severity": str}
  ```
- Prevention components (`src/prevention/`) will integrate seamlessly by consuming this detection output without requiring changes to the core detection pipeline.
- Network identifiers (`Destination Port`, `id`) are preserved in `data/processed/*_identifiers.parquet` for retrospective forensic correlation and alert generation.

---

## Live demo

### Local start (Dry run replay)
Ensure `data/demo/demo_flows.parquet` exists (`python scripts/build_demo_flows.py`), then start the server and open `http://127.0.0.1:8080`:
```powershell
.\.venv\Scripts\python.exe scripts/run_live.py
```

### VM start (Linux iptables enforcing)
On the Linux monitor VM with passwordless `sudo -n /usr/sbin/iptables -S` configured:
```bash
export THREATOPS_HOST=0.0.0.0
export THREATOPS_PORT=8080
export DRY_RUN=false
export THREATOPS_LAB_IFACE=enp0s8
export THREATOPS_LAB_NET=10.10.10.0/24
export THREATOPS_MGMT_NET=192.168.56.0/24
export THREATOPS_SELF_IPS=10.10.10.1
export THREATOPS_BLOCK_TTL=60
export THREATOPS_SOURCE=replay
python3 scripts/run_live.py
```

### Attacker VM script
From the attacker VM (`10.10.10.2`), launch a burst and watch `/api/health` transition from `REACHABLE` to `BLOCKED`:
```bash
MONITOR=10.10.10.1:8080 ./scripts/attack.sh DDoS
```

### How it works
The live demo replays benign background flows (~8 flows/s from `198.51.100.0/24`) and launched attack bursts (~15 flows/s tagged with the caller's IP, or a simulated `203.0.113.0/24` IP when launched from loopback) in micro-batches of 16 through `guarded_predict_many` on the frozen v1 CIC binary (`LGBMClassifier`) and multiclass (`RandomForestClassifier`) models, plus an optional Stage-3 benign-only `IsolationForest` zero-day anomaly fallback (`models/cic_ids2017_isoforest_benign.joblib`) and a dual-track sliding-window PortScan detector (`>= 5` distinct destination ports in `10s`). Flows are formatted as Wireshark/Syslog-style log lines, trigger risk-tiered `ContainmentController` countdowns (`CRITICAL` 3 s / 1 alert, `HIGH` 5 s / 3 alerts + DoS `RATE_LIMIT` at 2.5 s, `MEDIUM` 8 s / 3 alerts), stream live events over SSE (`/api/stream`), and apply either dry-run records or dedicated `THREATOPS` chain `iptables` drops on Linux while logging every decision to `logs/live_actions.jsonl`.

### Running on a New Machine & Scope
Because `models/`, `data/`, and `logs/` are git-ignored, copy `models/*.joblib` and `data/demo/demo_flows.parquet` manually (or rebuild `demo_flows.parquet` via `scripts/build_demo_flows.py` and the Stage-3 anomaly model via `scripts/train_isoforest_benign.py`). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for what is live vs. future work (Wazuh active response, FastAPI migration, online retraining, payload inspection, egress/spoofed-IP defense) and [models/model_card_v2.md](models/model_card_v2.md) for the corrected v1 model card.

