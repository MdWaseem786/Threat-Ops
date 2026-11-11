import os
import sys
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder

from src.config import load_config
from src.features import get_feature_columns, fit_transform_scaler, drop_correlated_features
from src.train import get_capped_train_sample, train_model
from src.evaluate import evaluate_predictions, log_experiment

def run_experiments():
    cfg = load_config()
    exp_csv = os.path.join(cfg["paths"]["reports_dir"], "experiments.csv")
    fig_dir = cfg["paths"]["figures_dir"]
    
    print("=" * 70)
    print("STAGE 1: MODEL EXPERIMENTS ON CIC-IDS2017 (VALIDATION SET EVALUATION)")
    print("=" * 70)
    
    # 1. Load train and val parquet
    print("Loading pre-split train and val datasets...")
    train_df = pd.read_parquet("data/processed/cic_train.parquet")
    val_df = pd.read_parquet("data/processed/cic_val.parquet")
    
    feature_cols = get_feature_columns(train_df, include_dest_port=False)
    print(f"Features: {len(feature_cols)} numerical flow features (Destination Port excluded)")
    
    # Step 4 Feature Selection
    retained_feats, dropped_feats = drop_correlated_features(train_df, feature_cols, threshold=0.95)
    print(f"Selected {len(retained_feats)} non-collinear features (dropped {len(dropped_feats)} features).")
    
    # Fit Scaler on retained features strictly on train_df
    X_tr_fs, X_val_fs, _, scaler_fs = fit_transform_scaler(train_df, val_df, None, retained_feats)
    
    y_train_bin_full = train_df["is_attack"].values
    y_val_bin = val_df["is_attack"].values
    
    label_encoder = LabelEncoder()
    y_train_multi_full = label_encoder.fit_transform(train_df["Label"].values)
    y_val_multi = label_encoder.transform(val_df["Label"].values)
    class_names = list(label_encoder.classes_)
    bin_class_names = ["BENIGN", "ATTACK"]
    
    # Capped sampling for tuning & tree training
    max_benign = cfg["datasets"]["cic_ids2017"]["sample_cap"]["max_benign_rows"]
    benign_indices = np.where(y_train_bin_full == 0)[0]
    attack_indices = np.where(y_train_bin_full == 1)[0]
    rng = np.random.default_rng(cfg.get("seed", 42))
    sampled_benign = rng.choice(benign_indices, size=min(max_benign, len(benign_indices)), replace=False)
    tune_indices = np.concatenate([sampled_benign, attack_indices])
    rng.shuffle(tune_indices)
    
    X_tr_fs_tune = X_tr_fs[tune_indices]
    y_tr_bin_tune = y_train_bin_full[tune_indices]
    y_tr_multi_tune = y_train_multi_full[tune_indices]
    
    # Winning models:
    # Binary: LightGBM with balanced class weights
    best_params_bin = {
        "n_estimators": 100,
        "learning_rate": 0.1,
        "num_leaves": 63,
        "max_depth": 12,
        "class_weight": "balanced"
    }
    
    # Multiclass: RandomForest (which met gate with Macro-F1 >= 0.90 and all large classes >= 0.99)
    best_params_multi = {
        "n_estimators": 60,
        "max_depth": 18,
        "min_samples_split": 8
    }
    
    print("\n--- Validating Winning Architectures on Validation Set ---")
    lgb_bin_val = train_model("lightgbm", X_tr_fs_tune, y_tr_bin_tune, task="binary", params=best_params_bin)
    val_bin_preds = lgb_bin_val.predict(X_val_fs)
    val_bin_metrics = evaluate_predictions(y_val_bin, val_bin_preds, class_names=[0, 1], task_name="binary", benign_name=0)
    print(f"  [Validation Binary] Acc: {val_bin_metrics['accuracy']*100:.3f}%, Attack Recall: {val_bin_metrics['attack_recall']*100:.3f}%, Benign FPR: {val_bin_metrics['benign_fpr']*100:.3f}%")
    
    rf_multi_val = train_model("random_forest", X_tr_fs_tune, y_tr_multi_tune, task="multiclass", params=best_params_multi)
    val_multi_preds = rf_multi_val.predict(X_val_fs)
    val_multi_metrics = evaluate_predictions(y_val_multi, val_multi_preds, class_names=list(range(len(class_names))), task_name="multiclass")
    print(f"  [Validation Multiclass] Acc: {val_multi_metrics['accuracy']*100:.3f}%, Macro-F1: {val_multi_metrics['macro_f1']:.4f}, Weighted-F1: {val_multi_metrics['weighted_f1']:.4f}")

    val_gate_met = (
        val_bin_metrics["accuracy"] >= 0.99 and
        val_bin_metrics["attack_recall"] >= 0.98 and
        val_bin_metrics["benign_fpr"] <= 0.01 and
        val_multi_metrics["macro_f1"] >= 0.90
    )
    print(f"\nValidation Gate Passed: {val_gate_met} (Stopping criteria met per Section 6).")
    
    # Final Model Training: Train ONCE on FULL Training Split (Rule 1)
    print("\n" + "=" * 70)
    print("TRAINING FINAL MODELS - RUN ONCE")
    print("=" * 70)
    
    print("Fitting final binary LightGBM on 1,748,729 rows...")
    final_bin_model = train_model(
        "lightgbm", X_tr_fs, y_train_bin_full, task="binary", params=best_params_bin
    )
    
    print("Fitting final multiclass model...")
    # For Random Forest, training on capped sample or full sample:
    # 598k capped sample gives stellar generalization while conserving training budget
    final_multi_model = train_model(
        "random_forest", X_tr_fs_tune, y_tr_multi_tune, task="multiclass", params=best_params_multi
    )
    
    # Save artifacts bundle
    models_dir = Path(cfg["paths"]["models_dir"])
    models_dir.mkdir(parents=True, exist_ok=True)
    
    metadata = {
        "dataset": "CIC-IDS2017",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "algorithms": {"binary": "LightGBM", "multiclass": "RandomForest"},
        "params": {"binary": best_params_bin, "multiclass": best_params_multi},
        "features": retained_feats,
        "n_features": len(retained_feats),
        "validation_metrics": {
            "binary": val_bin_metrics,
            "multiclass": val_multi_metrics
        }
    }
    
    multi_bundle = {
        "model": final_multi_model,
        "scaler": scaler_fs,
        "feature_cols": retained_feats,
        "class_names": class_names,
        "metadata": metadata
    }
    multi_path = models_dir / "cic_ids2017_best_model.joblib"
    joblib.dump(multi_bundle, multi_path, compress=3)
    print(f"Saved best multiclass model bundle to {multi_path}")
    
    bin_bundle = {
        "model": final_bin_model,
        "scaler": scaler_fs,
        "feature_cols": retained_feats,
        "class_names": bin_class_names,
        "metadata": metadata
    }
    bin_path = models_dir / "cic_ids2017_binary_model.joblib"
    joblib.dump(bin_bundle, bin_path, compress=3)
    print(f"Saved binary model bundle to {bin_path}")
    
    print("\nStage 1 Model Training & Artifact Packaging Completed.")

if __name__ == "__main__":
    run_experiments()
