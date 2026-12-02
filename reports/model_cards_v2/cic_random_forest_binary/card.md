# Model Card: random_forest (binary, CIC-IDS2017)

- **Artifact size (compressed joblib):** 0.43 MB (447,543 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 3.652 ms median / 6.262 ms p95
- **Default threshold (0.5):** Attack F1=0.9874, Recall=99.46%, Benign FPR=0.411%
- **Val 0.1%-FPR threshold ($\tau=0.80015$):** Attack F1=0.9905, Recall=98.59%, Benign FPR=0.099%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
