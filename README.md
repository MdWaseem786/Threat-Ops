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

