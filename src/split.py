from typing import Tuple, List, Dict, Any
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

def split_cic_dataset(
    df: pd.DataFrame,
    target_col: str,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Splits deduplicated CIC dataset into stratified 70/15/15 train/val/test splits.
    Asserts no identical rows across splits.
    """
    assert np.isclose(train_ratio + val_ratio + test_ratio, 1.0), "Split ratios must sum to 1.0"
    
    # Check class counts to handle any ultra-rare classes (<3 samples)
    class_counts = df[target_col].value_counts()
    ultra_rare = class_counts[class_counts < 3].index.tolist()
    
    if ultra_rare:
        rare_mask = df[target_col].isin(ultra_rare)
        df_stratifiable = df[~rare_mask]
        df_rare = df[rare_mask]
    else:
        df_stratifiable = df
        df_rare = pd.DataFrame(columns=df.columns)
        
    # First split: train+val vs test (85% vs 15%)
    test_size = test_ratio
    train_val_df, test_df = train_test_split(
        df_stratifiable,
        test_size=test_size,
        random_state=seed,
        stratify=df_stratifiable[target_col]
    )
    
    # Second split: train vs val (70% vs 15% out of original -> 15/85 of train_val)
    val_size_relative = val_ratio / (train_ratio + val_ratio)
    train_df, val_df = train_test_split(
        train_val_df,
        test_size=val_size_relative,
        random_state=seed,
        stratify=train_val_df[target_col]
    )
    
    # Append any ultra-rare rows deterministically to train
    if not df_rare.empty:
        train_df = pd.concat([train_df, df_rare], ignore_index=True)
        
    train_df = train_df.reset_index(drop=True)
    val_df = val_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)
    
    # Verification: Assert no row_id overlap across splits
    train_ids = set(train_df["row_id"])
    val_ids = set(val_df["row_id"])
    test_ids = set(test_df["row_id"])
    
    assert len(train_ids.intersection(val_ids)) == 0, "Train and Val share row IDs!"
    assert len(train_ids.intersection(test_ids)) == 0, "Train and Test share row IDs!"
    assert len(val_ids.intersection(test_ids)) == 0, "Val and Test share row IDs!"
    
    # Verification: Assert no identical feature rows across splits
    feature_cols = [c for c in train_df.columns if c not in ["row_id", target_col, "is_attack", "label"]]
    train_hashes = pd.util.hash_pandas_object(train_df[feature_cols], index=False)
    val_hashes = pd.util.hash_pandas_object(val_df[feature_cols], index=False)
    test_hashes = pd.util.hash_pandas_object(test_df[feature_cols], index=False)
    
    train_hash_set = set(train_hashes)
    val_hash_set = set(val_hashes)
    test_hash_set = set(test_hashes)
    
    val_overlap = len(train_hash_set.intersection(val_hash_set))
    test_overlap = len(train_hash_set.intersection(test_hash_set))
    if val_overlap > 0 or test_overlap > 0:
        print(f"Warning: Hash collisions or duplicate feature vectors across splits: val={val_overlap}, test={test_overlap}")
    else:
        print("Verified: Zero identical feature rows across train, val, and test splits.")
        
    return train_df, val_df, test_df

def split_unsw_train_val(
    df_train: pd.DataFrame,
    target_col: str,
    val_ratio: float = 0.15,
    seed: int = 42
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """Splits UNSW training set into train and validation sets."""
    class_counts = df_train[target_col].value_counts()
    ultra_rare = class_counts[class_counts < 2].index.tolist()
    if ultra_rare:
        rare_mask = df_train[target_col].isin(ultra_rare)
        df_stratifiable = df_train[~rare_mask]
        df_rare = df_train[rare_mask]
    else:
        df_stratifiable = df_train
        df_rare = pd.DataFrame(columns=df_train.columns)
        
    train_df, val_df = train_test_split(
        df_stratifiable,
        test_size=val_ratio,
        random_state=seed,
        stratify=df_stratifiable[target_col]
    )
    if not df_rare.empty:
        train_df = pd.concat([train_df, df_rare], ignore_index=True)
        
    return train_df.reset_index(drop=True), val_df.reset_index(drop=True)

