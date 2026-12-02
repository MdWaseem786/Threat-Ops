# Model Card: extra_trees (multiclass, CIC-IDS2017)

- **Artifact size (compressed joblib):** 3.14 MB (3,293,848 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 2.672 ms median / 6.949 ms p95
- **Multiclass Macro-F1 (over 13 classes present in test):** 0.8380
- **Rarest class recall:** Heartbleed: 50.0%, Infiltration: 20.0%, Bot: 61.6%, Web Attack: 90.7%, SSH-Patator: 90.7%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
