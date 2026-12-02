# Model Card: random_forest (multiclass, CIC-IDS2017)

- **Artifact size (compressed joblib):** 0.72 MB (754,077 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 3.414 ms median / 5.352 ms p95
- **Multiclass Macro-F1 (over 13 classes present in test):** 0.8441
- **Rarest class recall:** Heartbleed: 50.0%, Infiltration: 0.0%, Bot: 70.5%, Web Attack: 87.9%, SSH-Patator: 90.5%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
