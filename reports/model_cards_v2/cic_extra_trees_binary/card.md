# Model Card: extra_trees (binary, CIC-IDS2017)

- **Artifact size (compressed joblib):** 1.78 MB (1,867,297 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 2.770 ms median / 5.500 ms p95
- **Default threshold (0.5):** Attack F1=0.9569, Recall=99.50%, Benign FPR=1.739%
- **Val 0.1%-FPR threshold ($\tau=0.79885$):** Attack F1=0.9732, Recall=95.25%, Benign FPR=0.100%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
