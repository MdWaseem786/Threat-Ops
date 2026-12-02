# Model Card: random_forest (multiclass, CIC-IDS2017)

- **Artifact size (compressed joblib):** 2.97 MB (3,110,159 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 2.650 ms median / 4.990 ms p95
- **Multiclass Macro-F1 (over 13 classes present in test):** 0.9289
- **Rarest class recall:** Heartbleed: 50.0%, Infiltration: 60.0%, Bot: 92.5%, Web Attack: 91.3%, SSH-Patator: 97.9%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
