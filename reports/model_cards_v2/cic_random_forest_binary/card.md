# Model Card: random_forest (binary, CIC-IDS2017)

- **Artifact size (compressed joblib):** 1.88 MB (1,966,266 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 2.468 ms median / 3.292 ms p95
- **Default threshold (0.5):** Attack F1=0.9946, Recall=99.91%, Benign FPR=0.202%
- **Val 0.1%-FPR threshold ($\tau=0.77359$):** Attack F1=0.9949, Recall=99.46%, Benign FPR=0.100%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
