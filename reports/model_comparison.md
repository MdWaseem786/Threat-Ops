# ThreatOps CIC-IDS2017 Model Comparison (Stage B10)

## Stage B10: Reduced Model Comparison & Report Cards (CIC-IDS2017)

### Protocol & Selection Rule
- **Dataset & Splits:** Same v1 CIC-IDS2017 splits (capped train: 448,019 rows [150,000 benign + all attacks]; val: 374,728; untouched test: 374,728), 43 non-collinear flow features, `StandardScaler` fit on full train split.
- **Deterministic Settings:** Seed 42; LightGBM (`deterministic=True`, `force_row_wise=True`, `n_jobs=4`); RandomForest & ExtraTrees (`n_jobs=4`); MLP (`early_stopping=True`).
- **Threshold Policy:** Low-FPR threshold $\tau_{0.1\%}$ is calibrated strictly on validation benign scores (`find_threshold_for_fpr`); the test set is never used for any tuning or threshold choice.
- **Selection Rule (fixed in advance):** Highest multiclass Macro-F1 (over classes present in the test split); ties within **0.2 F1 points** (0.002) go to the faster model (lower `n_jobs=1` multiclass latency).
- **Report Cards:** `reports/model_cards_v2/cic_<model>_<task>/` (counts & normalized confusion matrices, per-class CSV/PNG, PR & ROC curves, training/learning curves, top-20 feature importances, size, and `n_jobs=1` single-row latency).

### Model Comparison (CIC-IDS2017 Untouched Test Split)

| Model | $\tau_{0.1\%}$ (Val) | Bin F1 (@0.1%) | Recall (@0.1%) | FPR (@0.1%) | Bin F1 (@0.5) | Recall (@0.5) | FPR (@0.5) | Multi Macro-F1 | Rarest-Class Recall | Latency (Bin / Multi, ms) | Size (Bin / Multi, MB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: |
| `lightgbm` | 0.78419 | **0.9967** | 99.87% | 0.106% | 0.9962 | 99.95% | 0.147% | **0.9529** | Heartbleed: 100.0%, Infiltration: 80.0%, Bot: 95.9%, Web Attack: 99.1%, SSH-Patator: 99.8% | 2.367 / 0.657 | 0.29 / 3.91 |
| `random_forest` | 0.77359 | **0.9949** | 99.46% | 0.100% | 0.9946 | 99.91% | 0.202% | **0.9289** | Heartbleed: 50.0%, Infiltration: 60.0%, Bot: 92.5%, Web Attack: 91.3%, SSH-Patator: 97.9% | 2.468 / 2.650 | 1.88 / 2.97 |
| `extra_trees` | 0.79885 | **0.9732** | 95.25% | 0.100% | 0.9569 | 99.50% | 1.739% | **0.8380** | Heartbleed: 50.0%, Infiltration: 20.0%, Bot: 61.6%, Web Attack: 90.7%, SSH-Patator: 90.7% | 2.770 / 2.672 | 1.78 / 3.14 |
| `mlp` | 0.98541 | **0.9231** | 86.13% | 0.098% | 0.9140 | 99.21% | 3.673% | **0.8138** | Heartbleed: 50.0%, Infiltration: 60.0%, Bot: 62.0%, Web Attack: 89.7%, SSH-Patator: 90.5% | 0.233 / 0.289 | 0.31 / 0.33 |

### Winner & Deployment Status
- **Selected Winner (by pre-specified rule):** **`lightgbm`** (Multiclass Macro-F1 = **0.9529**, multiclass `n_jobs=1` latency = **0.657 ms**) (sole highest Macro-F1 outside 0.2-point tie band).
- **Scope Caveat:** This winner is a result on **one dataset (CIC-IDS2017), one seed (42), and one capped training sample**.
- **Frozen v1 Models Retained:** The frozen v1 models (`models/cic_ids2017_binary_model.joblib` and `models/cic_ids2017_best_model.joblib`) are **not replaced**.
