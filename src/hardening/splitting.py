import glob
from pathlib import Path
from typing import Tuple, List, Dict, Any, Optional
import numpy as np
import pandas as pd
from src.clean import clean_cic_dataset

def create_time_block_splits_cic(
    raw_glob: str,
    cfg: Dict[str, Any],
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Splits each daily capture CSV file into contiguous blocks:
    First 70% -> Train, Next 15% -> Val, Last 15% -> Test.
    Preserves intra-day capture ordering to evaluate temporal degradation.
    """
    assert np.isclose(train_ratio + val_ratio + test_ratio, 1.0)
    files = sorted(glob.glob(raw_glob))
    if not files:
        raise FileNotFoundError(f"No files found matching {raw_glob}")
        
    train_chunks = []
    val_chunks = []
    test_chunks = []
    
    encoding = cfg["datasets"]["cic_ids2017"].get("encoding", "latin-1")
    
    for f in files:
        df_f = pd.read_csv(f, encoding=encoding, low_memory=False)
        df_f.columns = [c.strip() for c in df_f.columns]
        n = len(df_f)
        
        idx_train_end = int(n * train_ratio)
        idx_val_end = int(n * (train_ratio + val_ratio))
        
        train_chunks.append(df_f.iloc[:idx_train_end])
        val_chunks.append(df_f.iloc[idx_train_end:idx_val_end])
        test_chunks.append(df_f.iloc[idx_val_end:])
        
    raw_train = pd.concat(train_chunks, ignore_index=True)
    raw_val = pd.concat(val_chunks, ignore_index=True)
    raw_test = pd.concat(test_chunks, ignore_index=True)
    
    # Clean using standardized pipeline
    clean_tr, _, _ = clean_cic_dataset(raw_train, cfg)
    clean_val, _, _ = clean_cic_dataset(raw_val, cfg)
    clean_te, _, _ = clean_cic_dataset(raw_test, cfg)
    
    return clean_tr, clean_val, clean_te

def get_leave_one_class_out_subsample(
    df: pd.DataFrame,
    held_out_class: str,
    label_col: str = "Label",
    benign_label: str = "BENIGN",
    max_benign: int = 150000,
    seed: int = 42
) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Prepares training set EXCLUDING held_out_class and evaluation set of held_out_class.
    Used for Unseen-Attack Zero-Shot Detection testing (Stage B5).
    """
    # Training pool: all attacks EXCEPT held_out_class + capped benign
    attack_mask = (df[label_col] != benign_label) & (df[label_col] != held_out_class)
    benign_mask = (df[label_col] == benign_label)
    held_out_mask = (df[label_col] == held_out_class)
    
    df_attacks = df[attack_mask]
    df_benign = df[benign_mask]
    df_held_out = df[held_out_mask]
    
    if len(df_benign) > max_benign:
        df_benign = df_benign.sample(n=max_benign, random_state=seed)
        
    df_train = pd.concat([df_benign, df_attacks]).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df_train, df_held_out.reset_index(drop=True)

