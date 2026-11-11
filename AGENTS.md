# ThreatOps - Agent Operational Guide

## Project Purpose
ThreatOps is a machine learning network intrusion detection system (NIDS) prototype.
Current phase: DETECTION-ONLY. Prevention/blocking features will be added only after detection passes its validation gate.

## Folder Layout
- `AGENTS.md`, `README.md`, `requirements.txt`, `config.yaml`, `.gitignore`
- `data/`: `raw/` (immutable), `interim/` (parquet cache), `processed/` (cleaned/splits)
- `src/`: `config.py`, `load_data.py`, `clean.py`, `split.py`, `features.py`, `train.py`, `evaluate.py`, `detect.py`, `prevention/` (empty)
- `scripts/`: `01_check_data.py` through `06_demo_detection.py`
- `tests/`, `reports/` (+`figures/`), `models/`, `docs/`, `logs/`, `notebooks/`

## Strict Operating Rules
1. **Environment**: Always use `.venv\Scripts\python.exe` and allowed packages only (pandas, numpy, scikit-learn, lightgbm, pyarrow, matplotlib, joblib, pyyaml, pytest). Do not modify requirements.txt or pip install extra tools.
2. **Resumption**: Read `docs/PROGRESS.md` before starting any work. Update it after every stage.
3. **Sound Evaluation**: Never tune or evaluate intermediate ideas on the test set. Split once (70/15/15) or use official splits.
4. **Honest Reporting**: Report only measured numbers from code runs. Never report standalone accuracy—always report with confusion matrix and per-class Precision, Recall, and F1.
5. **Efficiency**: Write complete files in one pass. Convert raw CSVs to parquet (float32) once. Use capped benign samples during tuning; train final model on full train split once. Keep output concise (summaries/metrics only).
6. **Architecture**: Keep modules small and independent. `src/prevention/` stays empty until detection passes gate. All tunable settings live in `config.yaml`.
7. **Clean Separation**: Keep identifier columns in a side table keyed by `row_id`; never feed identifiers as model features.

## Git
- After each stage passes, run: git add -A, then git commit -m "<short message>".
- Messages: imperative, under 6 words (e.g. "Add prevention policy", "Fix dedupe bug").
- Never commit .venv, data/, or *.joblib files. Never push.
- Update docs/PROGRESS.md before committing.