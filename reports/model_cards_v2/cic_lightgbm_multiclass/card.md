# Model Card: lightgbm (multiclass, CIC-IDS2017)

- **Artifact size (compressed joblib):** 2.78 MB (2,912,250 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 1.126 ms median / 3.784 ms p95
- **Multiclass Macro-F1 (over 13 classes present in test):** 0.8164
- **Rarest class recall:** Heartbleed: 100.0%, Infiltration: 0.0%, Bot: 91.8%, Web Attack: 96.0%, SSH-Patator: 98.1%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
