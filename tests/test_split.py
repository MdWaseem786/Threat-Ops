import pytest
import numpy as np
import pandas as pd
from src.split import split_cic_dataset

def test_split_no_overlap_and_proportions():
    np.random.seed(42)
    n = 1000
    df = pd.DataFrame({
        "row_id": np.arange(n),
        "feat1": np.random.randn(n),
        "feat2": np.random.randn(n),
        "Label": ["BENIGN"] * 800 + ["DoS Hulk"] * 150 + ["DDoS"] * 50
    })
    
    train_df, val_df, test_df = split_cic_dataset(
        df, target_col="Label", train_ratio=0.70, val_ratio=0.15, test_ratio=0.15, seed=42
    )
    
    # 1. Row counts approximately match 70/15/15
    assert len(train_df) == 700
    assert len(val_df) == 150
    assert len(test_df) == 150
    
    # 2. No row_id overlap
    s_tr = set(train_df["row_id"])
    s_val = set(val_df["row_id"])
    s_te = set(test_df["row_id"])
    assert len(s_tr.intersection(s_val)) == 0
    assert len(s_tr.intersection(s_te)) == 0
    assert len(s_val.intersection(s_te)) == 0
    
    # 3. Class proportions preserved across splits
    for d in [train_df, val_df, test_df]:
        benign_prop = (d["Label"] == "BENIGN").mean()
        assert np.isclose(benign_prop, 0.80, atol=0.02)

def test_split_deterministic_with_same_seed():
    df = pd.DataFrame({
        "row_id": np.arange(100),
        "feat1": np.arange(100),
        "Label": ["BENIGN"] * 80 + ["Attack"] * 20
    })
    tr1, val1, te1 = split_cic_dataset(df, "Label", 0.7, 0.15, 0.15, seed=42)
    tr2, val2, te2 = split_cic_dataset(df, "Label", 0.7, 0.15, 0.15, seed=42)
    
    assert tr1["row_id"].tolist() == tr2["row_id"].tolist()
    assert val1["row_id"].tolist() == val2["row_id"].tolist()
    assert te1["row_id"].tolist() == te2["row_id"].tolist()

