import numpy as np
from typing import Tuple, List, Dict, Any

def find_threshold_for_fpr(benign_scores: np.ndarray, target_fpr: float) -> float:
    """
    Finds decision threshold tau on benign scores such that FPR <= target_fpr.
    benign_scores: array of predicted attack scores for true benign instances (y=0).
    target_fpr: maximum allowable false positive rate on benign instances (e.g. 0.001).
    """
    benign_scores = np.asarray(benign_scores)
    n = len(benign_scores)
    if n == 0:
        return 0.5
    
    scores_sorted = np.sort(benign_scores)
    max_fp = int(np.floor(target_fpr * n))
    if max_fp <= 0:
        return float(scores_sorted[-1] + 1e-6)
    
    idx = n - max_fp
    idx = min(max(idx, 0), n - 1)
    threshold = float(scores_sorted[idx])
    
    # Handle ties: if multiple samples have score == threshold, FPR could exceed target
    if np.mean(benign_scores >= threshold) > target_fpr:
        strictly_greater = scores_sorted[scores_sorted > threshold]
        if len(strictly_greater) > 0:
            for cand in strictly_greater:
                if np.mean(benign_scores >= cand) <= target_fpr:
                    return float(cand)
        return float(scores_sorted[-1] + 1e-6)
    return threshold

def compute_ece(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    n_bins: int = 10,
    strategy: str = "quantile"
) -> Tuple[float, List[float], List[float], List[int]]:
    """
    Computes Expected Calibration Error (ECE).
    Returns (ece, bin_confs, bin_accs, bin_counts).
    """
    y_true = np.asarray(y_true, dtype=float)
    y_prob = np.asarray(y_prob, dtype=float)
    n = len(y_true)
    if n == 0:
        return 0.0, [], [], []
    
    if strategy == "quantile":
        quantiles = np.linspace(0, 1, n_bins + 1)
        bin_edges = np.percentile(y_prob, quantiles * 100)
        bin_edges = np.unique(bin_edges)
        if len(bin_edges) < 2:
            bin_edges = np.array([0.0, 1.0])
    else:
        bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
        
    bin_indices = np.digitize(y_prob, bin_edges[1:-1])
    n_effective_bins = len(bin_edges) - 1
    
    ece = 0.0
    bin_confs: List[float] = []
    bin_accs: List[float] = []
    bin_counts: List[int] = []
    
    for b in range(n_effective_bins):
        mask = (bin_indices == b)
        count = int(np.sum(mask))
        bin_counts.append(count)
        if count > 0:
            conf = float(np.mean(y_prob[mask]))
            acc = float(np.mean(y_true[mask]))
            bin_confs.append(conf)
            bin_accs.append(acc)
            ece += (count / n) * abs(acc - conf)
        else:
            bin_confs.append(float(bin_edges[b]))
            bin_accs.append(0.0)
            
    return float(ece), bin_confs, bin_accs, bin_counts

def compute_base_rate_precision(
    recall: float,
    fpr: float,
    attack_prevalence: float
) -> float:
    """
    Computes expected precision given attack prevalence pi, recall R, and benign FPR p:
    P = (R * pi) / (R * pi + p * (1 - pi))
    """
    num = recall * attack_prevalence
    denom = num + fpr * (1.0 - attack_prevalence)
    if denom <= 0:
        return 0.0
    return float(num / denom)

