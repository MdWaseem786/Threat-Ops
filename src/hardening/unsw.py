import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder, StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix
import lightgbm as lgb
from typing import Dict, Any, Tuple, List

def load_and_clean_unsw_official(
    train_path: str = "data/raw/unsw/unsw_test.csv", # 175,341 rows
    test_path: str = "data/raw/unsw/unsw_train.csv",  # 82,332 rows
    val_ratio: float = 0.15,
    seed: int = 42
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Loads UNSW-NB15 official benchmark: 175,341 train, 82,332 test."""
    df_train_full = pd.read_csv(train_path)
    df_test = pd.read_csv(test_path)
    
    for df in [df_train_full, df_test]:
        df.columns = [c.strip() for c in df.columns]
        df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
        df["label"] = df["label"].astype(np.int32)
        if "id" in df.columns:
            df.drop(columns=["id"], inplace=True)
            
    # Stratified validation split from the 175,341 train set
    train_df, val_df = train_test_split(
        df_train_full,
        test_size=val_ratio,
        random_state=seed,
        stratify=df_train_full["attack_cat"]
    )
    return train_df.reset_index(drop=True), val_df.reset_index(drop=True), df_test.reset_index(drop=True)

def prepare_unsw_matrices(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, List[str], LabelEncoder]:
    """Encodes categoricals and scales numerics strictly on train."""
    cat_cols = ["proto", "service", "state"]
    exclude = {"label", "attack_cat"}
    num_cols = [c for c in train_df.columns if c not in exclude and c not in cat_cols]
    
    oe = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
    train_cat = oe.fit_transform(train_df[cat_cols].astype(str))
    val_cat = oe.transform(val_df[cat_cols].astype(str))
    test_cat = oe.transform(test_df[cat_cols].astype(str))
    
    scaler = StandardScaler()
    train_num = scaler.fit_transform(train_df[num_cols].values)
    val_num = scaler.transform(val_df[num_cols].values)
    test_num = scaler.transform(test_df[num_cols].values)
    
    X_train = np.hstack([train_num, train_cat])
    X_val = np.hstack([val_num, val_cat])
    X_test = np.hstack([test_num, test_cat])
    
    feature_names = num_cols + cat_cols
    
    le = LabelEncoder()
    le.fit(train_df["attack_cat"].values)
    
    return X_train, X_val, X_test, feature_names, le

