# Model Card: mlp (binary, CIC-IDS2017)

- **Artifact size (compressed joblib):** 0.31 MB (329,183 bytes)
- **Model-only single-row latency (`n_jobs=1`):** 0.233 ms median / 0.406 ms p95
- **Default threshold (0.5):** Attack F1=0.9140, Recall=99.21%, Benign FPR=3.673%
- **Val 0.1%-FPR threshold ($\tau=0.98541$):** Attack F1=0.9231, Recall=86.13%, Benign FPR=0.098%

## Artifacts
- `cm_counts.png`, `cm_normalized.png`
- `per_class_metrics.csv`, `per_class_metrics.png`
- `pr_curve.png`, `roc_curve.png`
- `training_curve.png`, `feature_importance.png`
- `metrics.json`
