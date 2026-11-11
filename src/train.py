from typing import Dict, Any, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
import lightgbm as lgb

def get_capped_train_sample(
    X_train: np.ndarray,
    y_train: np.ndarray,
    benign_label: Any = "BENIGN",
    max_benign: int = 300000,
    seed: int = 42
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Downsamples benign samples to max_benign while retaining all attack samples.
    Used during tuning to adhere strictly to efficiency constraints.
    """
    benign_mask = (y_train == benign_label)
    attack_mask = ~benign_mask
    
    benign_indices = np.where(benign_mask)[0]
    attack_indices = np.where(attack_mask)[0]
    
    if len(benign_indices) > max_benign:
        rng = np.random.default_rng(seed)
        sampled_benign = rng.choice(benign_indices, size=max_benign, replace=False)
    else:
        sampled_benign = benign_indices
        
    chosen = np.concatenate([sampled_benign, attack_indices])
    np.random.default_rng(seed).shuffle(chosen)
    
    return X_train[chosen], y_train[chosen]

def train_model(
    model_type: str,
    X_train: np.ndarray,
    y_train: np.ndarray,
    task: str = "binary",
    params: Optional[Dict[str, Any]] = None,
    seed: int = 42
) -> Any:
    """
    Factory for model training:
    - 'decision_tree'
    - 'random_forest'
    - 'lightgbm'
    """
    p = params.copy() if params else {}
    
    if model_type == "decision_tree":
        clf = DecisionTreeClassifier(
            max_depth=p.get("max_depth", 15),
            min_samples_split=p.get("min_samples_split", 10),
            class_weight=p.get("class_weight", None),
            random_state=seed
        )
        clf.fit(X_train, y_train)
        return clf
        
    elif model_type == "random_forest":
        clf = RandomForestClassifier(
            n_estimators=p.get("n_estimators", 100),
            max_depth=p.get("max_depth", 15),
            min_samples_split=p.get("min_samples_split", 10),
            class_weight=p.get("class_weight", None),
            n_jobs=-1,
            random_state=seed
        )
        clf.fit(X_train, y_train)
        return clf
        
    elif model_type == "lightgbm":
        lgb_params = {
            "objective": "multiclass" if task == "multiclass" else "binary",
            "boosting_type": "gbdt",
            "n_estimators": p.get("n_estimators", 150),
            "learning_rate": p.get("learning_rate", 0.1),
            "num_leaves": p.get("num_leaves", 63),
            "max_depth": p.get("max_depth", -1),
            "class_weight": p.get("class_weight", "balanced"),
            "subsample": p.get("subsample", 0.8),
            "colsample_bytree": p.get("colsample_bytree", 0.8),
            "random_state": seed,
            "n_jobs": -1,
            "verbose": -1
        }
        if task == "multiclass" and "num_class" in p:
            lgb_params["num_class"] = p["num_class"]
            
        clf = lgb.LGBMClassifier(**lgb_params)
        clf.fit(X_train, y_train)
        return clf
        
    else:
        raise ValueError(f"Unsupported model_type: {model_type}")

