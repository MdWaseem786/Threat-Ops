# Model Card: lightgbm (binary, CIC-IDS2017)

- **Artifact size (compressed joblib):** 0.29 MB (300,357 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 0.531 ms median / 1.375 ms p95
- **Default threshold (0.5):** Attack F1=0.9897, Recall=99.77%, Benign FPR=0.380%
- **Val 0.1%-FPR threshold ($\tau=0.98410$):** Attack F1=0.9902, Recall=98.53%, Benign FPR=0.100%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
