# Model Card: lightgbm (binary, CIC-IDS2017)

- **Artifact size (compressed joblib):** 0.29 MB (305,654 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 2.367 ms median / 3.081 ms p95
- **Default threshold (0.5):** Attack F1=0.9962, Recall=99.95%, Benign FPR=0.147%
- **Val 0.1%-FPR threshold ($\tau=0.78419$):** Attack F1=0.9967, Recall=99.87%, Benign FPR=0.106%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
