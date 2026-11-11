import re
from pathlib import Path
from typing import Dict, Any, Tuple, List
import pandas as pd
import numpy as np

def fix_cic_labels(label_series: pd.Series, groupings: Dict[str, str]) -> pd.Series:
    """Normalizes corrupted characters in labels and groups Web Attacks."""
    def clean_val(v: Any) -> str:
        s = str(v).strip()
        # Replace replacement characters and normalize hyphens/spaces
        s = s.replace("ï¿½", "-").replace("\ufffd", "-")
        s = re.sub(r"\s+", " ", s)
        # Group all Web Attack variants into unified 'Web Attack'
        if "web attack" in s.lower():
            return "Web Attack"
        return groupings.get(s, s)
        
    return label_series.apply(clean_val)

def clean_cic_dataset(
    df: pd.DataFrame, 
    cfg: Dict[str, Any]
) -> Tuple[pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """
    Cleans raw/interim CIC-IDS2017 data:
    - Strips column names
    - Normalizes labels & groups Web Attacks
    - Replaces +/-inf with NaN and drops NaNs
    - Drops duplicates and constant columns
    - Drops configured redundant columns (e.g. Fwd Header Length.1)
    - Adds deterministic row_id
    - Separates identifiers into a side table
    """
    cic_cfg = cfg["datasets"]["cic_ids2017"]
    initial_shape = df.shape
    
    # 1. Clean column whitespace
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    
    # 2. Normalize labels
    label_col = cic_cfg.get("label_column", "Label")
    groupings = cic_cfg.get("label_groupings", {})
    df[label_col] = fix_cic_labels(df[label_col], groupings)
    initial_class_counts = df[label_col].value_counts().to_dict()
    
    # 3. Handle configured columns to drop
    cols_to_drop = [c for c in cic_cfg.get("columns_to_drop", []) if c in df.columns]
    if cols_to_drop:
        df = df.drop(columns=cols_to_drop)
        
    # 4. Handle +/- Inf and NaNs
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)
    nan_rows_count = int(df.isna().any(axis=1).sum())
    df = df.dropna()
    
    # 5. Drop duplicate rows
    dupes_count = int(df.duplicated().sum())
    df = df.drop_duplicates()
    
    # 6. Drop constant columns
    constant_cols = [c for c in df.columns if c != label_col and df[c].nunique() <= 1]
    if constant_cols:
        df = df.drop(columns=constant_cols)
        
    # 7. Add deterministic row_id
    df = df.reset_index(drop=True)
    df["row_id"] = np.arange(len(df), dtype=np.int32)
    
    # 8. Add binary label column
    benign_label = cic_cfg.get("benign_label", "BENIGN")
    binary_col = cic_cfg.get("binary_label_column", "is_attack")
    df[binary_col] = (df[label_col] != benign_label).astype(np.int32)
    
    # 9. Extract side table with identifiers
    id_cols = [c for c in cic_cfg.get("identifier_columns", []) if c in df.columns]
    side_table_cols = ["row_id"] + id_cols
    side_table = df[side_table_cols].copy()
    
    # Note: Keep side table separate. We do NOT drop Destination Port from df here 
    # if we want to run ablation; instead features.py will control feature exclusion.
    
    cleaned_class_counts = df[label_col].value_counts().to_dict()
    
    cleaning_stats = {
        "initial_shape": initial_shape,
        "final_shape": df.shape,
        "nan_rows_dropped": nan_rows_count,
        "duplicate_rows_dropped": dupes_count,
        "constant_cols_dropped": constant_cols,
        "explicit_cols_dropped": cols_to_drop,
        "initial_class_counts": initial_class_counts,
        "cleaned_class_counts": cleaned_class_counts,
        "identifier_cols": id_cols,
    }
    
    return df, side_table, cleaning_stats

def clean_unsw_dataset(
    df_train: pd.DataFrame, 
    df_test: pd.DataFrame, 
    cfg: Dict[str, Any]
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Cleans UNSW-NB15 train and test sets."""
    unsw_cfg = cfg["datasets"]["unsw_nb15"]
    
    df_tr = df_train.copy()
    df_te = df_test.copy()
    
    df_tr.columns = [c.strip() for c in df_tr.columns]
    df_te.columns = [c.strip() for c in df_te.columns]
    
    # Standardize attack_cat nulls to 'Normal'
    df_tr["attack_cat"] = df_tr["attack_cat"].fillna("Normal").astype(str).str.strip()
    df_te["attack_cat"] = df_te["attack_cat"].fillna("Normal").astype(str).str.strip()
    
    # Standardize label column to int
    df_tr["label"] = df_tr["label"].astype(np.int32)
    df_te["label"] = df_te["label"].astype(np.int32)
    
    # Extract identifier side tables (id column)
    side_cols = ["id"] if "id" in df_tr.columns else []
    side_table = pd.concat([df_tr[side_cols], df_te[side_cols]], ignore_index=True) if side_cols else pd.DataFrame()
    
    # Drop identifier id from modeling data
    if "id" in df_tr.columns:
        df_tr.drop(columns=["id"], inplace=True)
    if "id" in df_te.columns:
        df_te.drop(columns=["id"], inplace=True)
        
    stats = {
        "train_shape": df_tr.shape,
        "test_shape": df_te.shape,
        "train_attack_cat_counts": df_tr["attack_cat"].value_counts().to_dict(),
        "test_attack_cat_counts": df_te["attack_cat"].value_counts().to_dict(),
    }
    return df_tr, df_te, side_table, stats
