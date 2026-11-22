from typing import Dict, Any, Union
import numpy as np

def compute_standardized_mean_diff(
    x_train: np.ndarray,
    x_test: np.ndarray
) -> np.ndarray:
    """
    Computes standardized mean difference ((mean_test - mean_train) / s_pooled)
    for each feature.
    
    Formula:
      s_pooled = sqrt( ((n_train - 1) * s_train^2 + (n_test - 1) * s_test^2) / (n_train + n_test - 2) )
      d = (mean_test - mean_train) / s_pooled
      
    If s_pooled < 1e-12 or degrees of freedom <= 0, returns 0.0 for that feature.
    Supports both 1D (single feature) and 2D (samples, features) arrays.
    Returns a 1D array of SMD values.
    """
    tr = np.asarray(x_train, dtype=np.float64)
    te = np.asarray(x_test, dtype=np.float64)

    is_1d = (tr.ndim == 1)
    if is_1d:
        tr = tr.reshape(-1, 1)
        te = te.reshape(-1, 1)

    n_tr, n_feats = tr.shape
    n_te = te.shape[0]

    dof = n_tr + n_te - 2
    if dof <= 0:
        res = np.zeros(n_feats, dtype=np.float64)
        return res[0] if is_1d else res

    mean_tr = np.mean(tr, axis=0)
    mean_te = np.mean(te, axis=0)

    var_tr = np.var(tr, axis=0, ddof=1) if n_tr > 1 else np.zeros(n_feats, dtype=np.float64)
    var_te = np.var(te, axis=0, ddof=1) if n_te > 1 else np.zeros(n_feats, dtype=np.float64)

    s_pooled_sq = ((n_tr - 1) * var_tr + (n_te - 1) * var_te) / dof
    s_pooled = np.sqrt(np.maximum(s_pooled_sq, 0.0))

    diff = mean_te - mean_tr
    zero_mask = (s_pooled < 1e-12)

    with np.errstate(divide='ignore', invalid='ignore'):
        smd = np.where(zero_mask, 0.0, diff / s_pooled)

    return smd

def compute_nearest_centroid_share(
    x_test: np.ndarray,
    c_benign: np.ndarray,
    c_class: np.ndarray
) -> float:
    """
    Computes the fraction of test samples closer to the benign centroid
    than to their own class centroid in Euclidean space:
      dist(x, c_benign)^2 < dist(x, c_class)^2
    """
    x = np.asarray(x_test, dtype=np.float64)
    cb = np.asarray(c_benign, dtype=np.float64)
    cc = np.asarray(c_class, dtype=np.float64)

    if len(x) == 0:
        return 0.0

    # Squared Euclidean distances
    dist_benign_sq = np.sum((x - cb) ** 2, axis=-1)
    dist_class_sq = np.sum((x - cc) ** 2, axis=-1)

    closer_to_benign = (dist_benign_sq < dist_class_sq)
    return float(np.mean(closer_to_benign))

def compute_probability_stats(probs: np.ndarray) -> Dict[str, float]:
    """
    Calculates distribution metrics of predicted attack probabilities:
    min, 25%, median, 75%, max, and share above 0.5.
    """
    p = np.asarray(probs, dtype=np.float64)
    if len(p) == 0:
        return {
            "min": 0.0,
            "p25": 0.0,
            "median": 0.0,
            "p75": 0.0,
            "max": 0.0,
            "share_gt_05": 0.0
        }
    return {
        "min": float(np.min(p)),
        "p25": float(np.percentile(p, 25)),
        "median": float(np.median(p)),
        "p75": float(np.percentile(p, 75)),
        "max": float(np.max(p)),
        "share_gt_05": float(np.mean(p > 0.5))
    }
