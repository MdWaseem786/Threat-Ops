# Model Card: lightgbm (multiclass, CIC-IDS2017)

- **Artifact size (compressed joblib):** 3.91 MB (4,104,245 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 0.657 ms median / 2.102 ms p95
- **Multiclass Macro-F1 (over 13 classes present in test):** 0.9529
- **Rarest class recall:** Heartbleed: 100.0%, Infiltration: 80.0%, Bot: 95.9%, Web Attack: 99.1%, SSH-Patator: 99.8%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
