import pytest
import numpy as np
import pandas as pd
from src.clean import clean_cic_dataset
from src.split import split_cic_dataset
from src.features import get_feature_columns, fit_transform_scaler
from src.train import train_model
from src.evaluate import evaluate_predictions
from src.detect import ThreatOpsDetector
import joblib

def test_end_to_end_smoke_1000_rows(tmp_path):
    # Create 1,000 synthetic rows mimicking CIC-IDS2017 structure
    np.random.seed(42)
    n = 1000
    df = pd.DataFrame({
        "Destination Port": np.random.choice([80, 443, 22, 8080], size=n),
        "Flow Duration": np.random.exponential(1000, size=n).astype(np.float32),
        "Total Fwd Packets": np.random.poisson(10, size=n).astype(np.int32),
        "Total Backward Packets": np.random.poisson(8, size=n).astype(np.int32),
        "Flow Bytes/s": np.random.uniform(10, 50000, size=n).astype(np.float32),
        "Constant Col": np.ones(n, dtype=np.float32),
        "Fwd Header Length.1": np.full(n, 20, dtype=np.int32),
        "Label": np.random.choice(["BENIGN", "DoS Hulk", "PortScan", "Web Attack - XSS"], size=n, p=[0.7, 0.15, 0.1, 0.05])
    })
    
    cfg = {
        "datasets": {
            "cic_ids2017": {
                "label_column": "Label",
                "binary_label_column": "is_attack",
                "identifier_columns": ["Destination Port"],
                "columns_to_drop": ["Fwd Header Length.1"],
                "label_groupings": {},
                "benign_label": "BENIGN"
            }
        }
    }
    
    # 1. Clean
    cleaned_df, side_table, stats = clean_cic_dataset(df, cfg)
    assert len(cleaned_df) <= n
    assert "row_id" in cleaned_df.columns
    assert "Constant Col" not in cleaned_df.columns
    
    # 2. Split
    train_df, val_df, test_df = split_cic_dataset(
        cleaned_df, target_col="Label", train_ratio=0.70, val_ratio=0.15, test_ratio=0.15, seed=42
    )
    assert len(train_df) + len(val_df) + len(test_df) == len(cleaned_df)
    
    # 3. Features
    feats = get_feature_columns(train_df, include_dest_port=False)
    X_tr, X_val, X_te, scaler = fit_transform_scaler(train_df, val_df, test_df, feats)
    
    # 4. Train
    model = train_model("decision_tree", X_tr, train_df["is_attack"].values, task="binary", seed=42)
    
    # 5. Evaluate
    preds = model.predict(X_te)
    eval_res = evaluate_predictions(test_df["is_attack"].values, preds, class_names=[0, 1], task_name="binary")
    assert "accuracy" in eval_res
    assert 0.0 <= eval_res["accuracy"] <= 1.0
    
    # 6. Package and Detect
    bundle = {
        "model": model,
        "scaler": scaler,
        "feature_cols": feats,
        "class_names": ["BENIGN", "ATTACK"],
        "metadata": {"smoke_test": True}
    }
    artifact_path = tmp_path / "smoke_model.joblib"
    joblib.dump(bundle, str(artifact_path))
    
    detector = ThreatOpsDetector(str(artifact_path))
    sample_record = test_df.iloc[0].to_dict()
    det_res = detector.predict(sample_record)
    assert det_res["is_attack"] in [0, 1]
    assert 0.0 <= det_res["confidence"] <= 1.0

