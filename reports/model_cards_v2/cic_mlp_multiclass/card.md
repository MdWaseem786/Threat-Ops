# Model Card: mlp (multiclass, CIC-IDS2017)

- **Artifact size (compressed joblib):** 0.33 MB (346,821 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 0.289 ms median / 0.372 ms p95
- **Multiclass Macro-F1 (over 13 classes present in test):** 0.8138
- **Rarest class recall:** Heartbleed: 50.0%, Infiltration: 60.0%, Bot: 62.0%, Web Attack: 89.7%, SSH-Patator: 90.5%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
