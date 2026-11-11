from typing import List, Tuple, Dict, Any, Optional
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score

def get_feature_columns(
    df: pd.DataFrame,
    include_dest_port: bool = False,
    extra_exclude: Optional[List[str]] = None
) -> List[str]:
    """
    Selects numerical feature columns, strictly excluding identifiers and labels.
    Destination Port is excluded by default (treated as identifier), unless include_dest_port=True.
    """
    exclude = {
        "row_id", "Label", "label", "is_attack", "attack_cat", "id", 
        "Fwd Header Length.1"
    }
    if not include_dest_port:
        exclude.add("Destination Port")
    if extra_exclude:
        exclude.update(extra_exclude)
        
    cols = [
        c for c in df.columns 
        if c not in exclude and np.issubdtype(df[c].dtype, np.number)
    ]
    return sorted(cols)

def fit_transform_scaler(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: Optional[pd.DataFrame],
    feature_cols: List[str]
) -> Tuple[np.ndarray, np.ndarray, Optional[np.ndarray], StandardScaler]:
    """
    Fits StandardScaler on train_df ONLY and transforms train, val, and test.
    """
    scaler = StandardScaler()
    X_train = scaler.fit_transform(train_df[feature_cols].values)
    X_val = scaler.transform(val_df[feature_cols].values)
    X_test = scaler.transform(test_df[feature_cols].values) if test_df is not None else None
    
    return X_train, X_val, X_test, scaler

def drop_correlated_features(
    train_df: pd.DataFrame,
    feature_cols: List[str],
    threshold: float = 0.95
) -> Tuple[List[str], List[str]]:
    """
    Identifies and drops highly correlated features based on train_df only.
    Returns (retained_features, dropped_features).
    """
    # Sample up to 100k rows if train is huge to compute correlation quickly
    sample_df = train_df[feature_cols]
    if len(sample_df) > 100000:
        sample_df = sample_df.sample(n=100000, random_state=42)
        
    corr_matrix = sample_df.corr().abs()
    upper = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
    
    to_drop = [column for column in upper.columns if any(upper[column] > threshold)]
    retained = [c for c in feature_cols if c not in to_drop]
    
    return retained, to_drop

def check_feature_leakage(
    train_df: pd.DataFrame,
    feature_cols: List[str],
    target_col: str,
    threshold: float = 0.999
) -> Dict[str, float]:
    """
    Tests each feature individually with a 1-feature Decision Tree to detect data leakage.
    Returns dictionary of features and their individual accuracy scores.
    """
    # Use a 50k subsample for fast leakage check
    if len(train_df) > 50000:
        sample = train_df.sample(n=50000, random_state=42)
    else:
        sample = train_df
        
    y = sample[target_col].values
    leakage_scores = {}
    
    for feat in feature_cols:
        X_feat = sample[[feat]].values
        clf = DecisionTreeClassifier(max_depth=3, random_state=42)
        clf.fit(X_feat, y)
        acc = accuracy_score(y, clf.predict(X_feat))
        leakage_scores[feat] = float(acc)
        
    suspicious = {k: v for k, v in leakage_scores.items() if v >= threshold}
    if suspicious:
        print(f"WARNING: Potential leakage features detected (accuracy >= {threshold}): {suspicious}")
    else:
        max_feat = max(leakage_scores.items(), key=lambda x: x[1])
        print(f"Leakage Check Passed: Max single-feature accuracy is {max_feat[1]:.4f} ('{max_feat[0]}')")
        
    return leakage_scores

