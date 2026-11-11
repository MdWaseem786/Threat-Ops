import os
from pathlib import Path
from typing import Dict, Any, List, Optional
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (
    confusion_matrix,
    classification_report,
    accuracy_score,
    precision_recall_fscore_support
)

def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: List[str],
    task_name: str = "binary",
    benign_name: str = "BENIGN",
    save_cm_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Computes rigorous metrics:
    - Confusion Matrix
    - Accuracy
    - Attack Recall & Benign FPR (for binary or collapsed binary)
    - Per-class Precision, Recall, F1, Support
    - Macro-F1 and Weighted-F1
    """
    cm = confusion_matrix(y_true, y_pred, labels=class_names)
    acc = float(accuracy_score(y_true, y_pred))
    
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=class_names, zero_division=0
    )
    
    per_class = {}
    for i, name in enumerate(class_names):
        per_class[name] = {
            "precision": float(prec[i]),
            "recall": float(rec[i]),
            "f1": float(f1[i]),
            "support": int(sup[i])
        }
        
    macro_f1 = float(np.mean(f1))
    weighted_f1 = float(np.sum(f1 * sup) / (np.sum(sup) + 1e-12))
    
    # Binary specific or collapsed binary metrics
    benign_fpr = None
    attack_recall = None
    
    if task_name == "binary" or len(class_names) == 2:
        # Assume first or specified is benign
        benign_idx = class_names.index(benign_name) if benign_name in class_names else 0
        attack_idx = 1 - benign_idx
        
        tn = cm[benign_idx, benign_idx]
        fp = cm[benign_idx, attack_idx]
        fn = cm[attack_idx, benign_idx]
        tp = cm[attack_idx, attack_idx]
        
        benign_fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        attack_recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        
    metrics = {
        "task": task_name,
        "accuracy": acc,
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "benign_fpr": benign_fpr,
        "attack_recall": attack_recall,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "class_names": class_names
    }
    
    if save_cm_path:
        plot_confusion_matrix(cm, class_names, save_cm_path, title=f"Confusion Matrix: {task_name}")
        
    return metrics

def plot_confusion_matrix(
    cm: np.ndarray,
    class_names: List[str],
    output_path: str,
    title: str = "Confusion Matrix"
):
    """Saves a styled confusion matrix plot to disk."""
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    
    fig, ax = plt.subplots(figsize=(max(8, len(class_names) * 0.9), max(6, len(class_names) * 0.7)))
    im = ax.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues)
    ax.figure.colorbar(im, ax=ax)
    
    ax.set(
        xticks=np.arange(cm.shape[1]),
        yticks=np.arange(cm.shape[0]),
        xticklabels=class_names,
        yticklabels=class_names,
        title=title,
        ylabel="True label",
        xlabel="Predicted label"
    )
    plt.setp(ax.get_xticklabels(), rotation=45, ha="right", rotation_mode="anchor")
    
    thresh = cm.max() / 2.0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(
                j, i, f"{cm[i, j]:,d}",
                ha="center", va="center",
                color="white" if cm[i, j] > thresh else "black",
                fontsize=8 if len(class_names) > 5 else 10
            )
    fig.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close(fig)

def log_experiment(
    csv_path: str,
    model_name: str,
    task: str,
    dataset: str,
    params: Dict[str, Any],
    metrics: Dict[str, Any]
):
    """Logs experiment results to reports/experiments.csv."""
    Path(csv_path).parent.mkdir(parents=True, exist_ok=True)
    row = {
        "dataset": dataset,
        "task": task,
        "model": model_name,
        "accuracy": f"{metrics['accuracy']:.5f}",
        "macro_f1": f"{metrics['macro_f1']:.5f}",
        "weighted_f1": f"{metrics['weighted_f1']:.5f}",
        "attack_recall": f"{metrics['attack_recall']:.5f}" if metrics['attack_recall'] is not None else "N/A",
        "benign_fpr": f"{metrics['benign_fpr']:.5f}" if metrics['benign_fpr'] is not None else "N/A",
        "params": str(params)
    }
    df_row = pd.DataFrame([row])
    if os.path.exists(csv_path):
        df_row.to_csv(csv_path, mode="a", header=False, index=False)
    else:
        df_row.to_csv(csv_path, mode="w", header=True, index=False)

