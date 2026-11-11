import pytest
import numpy as np
import pandas as pd
from src.features import fit_transform_scaler, get_feature_columns, drop_correlated_features

def test_scaler_fitted_on_train_only():
    train_df = pd.DataFrame({
        "feat1": [10.0, 20.0, 30.0],
        "feat2": [100.0, 200.0, 300.0]
    })
    val_df = pd.DataFrame({
        "feat1": [1000.0, 2000.0],
        "feat2": [10000.0, 20000.0]
    })
    test_df = pd.DataFrame({
        "feat1": [50.0],
        "feat2": [500.0]
    })
    
    feature_cols = ["feat1", "feat2"]
    X_train, X_val, X_test, scaler = fit_transform_scaler(train_df, val_df, test_df, feature_cols)
    
    # Train mean should be 20.0 and 200.0
    assert np.isclose(scaler.mean_[0], 20.0)
    assert np.isclose(scaler.mean_[1], 200.0)
    
    # Scaled train should have mean 0
    assert np.allclose(X_train.mean(axis=0), [0.0, 0.0])
    
    # Val should NOT affect scaler mean
    assert not np.isclose(X_val.mean(axis=0)[0], 0.0)

def test_get_feature_columns_excludes_identifiers():
    df = pd.DataFrame({
        "row_id": [1, 2],
        "Destination Port": [80, 443],
        "Flow Duration": [100, 200],
        "Total Packets": [5, 10],
        "Label": ["BENIGN", "DDoS"],
        "is_attack": [0, 1]
    })
    feats_no_port = get_feature_columns(df, include_dest_port=False)
    assert "Destination Port" not in feats_no_port
    assert "row_id" not in feats_no_port
    assert "Label" not in feats_no_port
    assert "Flow Duration" in feats_no_port

    feats_with_port = get_feature_columns(df, include_dest_port=True)
    assert "Destination Port" in feats_with_port

def test_drop_correlated_features():
    df = pd.DataFrame({
        "x1": np.arange(100),
        "x2": np.arange(100) * 2.0,  # Perfectly collinear with x1
        "x3": np.random.randn(100)
    })
    retained, dropped = drop_correlated_features(df, ["x1", "x2", "x3"], threshold=0.95)
    assert len(retained) == 2
    assert len(dropped) == 1
    assert "x2" in dropped

