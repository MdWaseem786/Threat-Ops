"""Model comparison and report-card generation helpers for Stage B10."""
import copy
import json
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import lightgbm as lgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold, learning_curve
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import label_binarize

from src.hardening.calibration import find_threshold_for_fpr

MODEL_ORDER = ["lightgbm", "random_forest", "extra_trees", "mlp"]
TIE_TOL_MACRO_F1 = 0.002  # 0.2 F1 points (1 F1 point = 0.01)


def build_model(
    model_name: str,
    task: str,
    n_jobs: int = 4,
    seed: int = 42,
    lgbm_n_estimators: int = 100,
    rf_n_estimators: int = 60,
    mlp_max_iter: int = 30,
) -> Any:
    """Instantiate a deterministic classifier for binary or multiclass CIC evaluation."""
    if model_name == "lightgbm":
        return lgb.LGBMClassifier(
            objective="multiclass" if task == "multiclass" else "binary",
            n_estimators=lgbm_n_estimators,
            learning_rate=0.1,
            num_leaves=63,
            max_depth=12,
            class_weight="balanced",
            deterministic=True,
            force_row_wise=True,
            random_state=seed,
            n_jobs=n_jobs,
            verbose=-1,
        )
    if model_name == "random_forest":
        return RandomForestClassifier(
            n_estimators=rf_n_estimators,
            max_depth=18,
            min_samples_split=8,
            random_state=seed,
            n_jobs=n_jobs,
        )
    if model_name == "extra_trees":
        return ExtraTreesClassifier(
            n_estimators=rf_n_estimators,
            max_depth=18,
            min_samples_split=8,
            random_state=seed,
            n_jobs=n_jobs,
        )
    if model_name == "mlp":
        return MLPClassifier(
            hidden_layer_sizes=(128, 64),
            max_iter=mlp_max_iter,
            early_stopping=True,
            validation_fraction=0.1,
            n_iter_no_change=5,
            random_state=seed,
        )
    raise ValueError(f"Unsupported model_name: {model_name}")


def fit_model(
    model_name: str,
    clf: Any,
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    task: str,
) -> Any:
    """Fit classifier once; record LightGBM eval curve on train/val without early stopping."""
    if model_name == "lightgbm":
        eval_metric = "multi_logloss" if task == "multiclass" else "binary_logloss"
        clf.fit(
            X_train,
            y_train,
            eval_set=[(X_train, y_train), (X_val, y_val)],
            eval_names=["train", "val"],
            eval_metric=eval_metric,
        )
        return clf
    clf.fit(X_train, y_train)
    return clf


def measure_artifact_size(
    clf: Any,
    scaler: Any,
    feature_cols: List[str],
    class_names: List[str],
) -> Tuple[int, float]:
    """Serialize bundle to a temporary file (compress=3) to measure disk size."""
    bundle = {
        "model": clf,
        "scaler": scaler,
        "feature_cols": feature_cols,
        "class_names": class_names,
    }
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir) / "model.joblib"
        joblib.dump(bundle, tmp_path, compress=3)
        size_bytes = tmp_path.stat().st_size
    return int(size_bytes), float(size_bytes / (1024.0 * 1024.0))


def measure_model_only_latency(
    clf: Any,
    scaler: Any,
    sample_raw_row: np.ndarray,
    n_iters: int = 500,
) -> Tuple[float, float]:
    """Measure single-row scaler + model.predict latency in ms with n_jobs=1."""
    clf_single = copy.deepcopy(clf)
    if hasattr(clf_single, "n_jobs"):
        clf_single.set_params(n_jobs=1)

    row_2d = np.asarray(sample_raw_row, dtype=np.float32).reshape(1, -1)
    for _ in range(20):
        x_sc = scaler.transform(row_2d)
        clf_single.predict(x_sc)

    latencies_ms = []
    for _ in range(n_iters):
        t0 = time.perf_counter()
        x_sc = scaler.transform(row_2d)
        clf_single.predict(x_sc)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    return float(np.median(latencies_ms)), float(np.percentile(latencies_ms, 95))


def _plot_cm(
    cm: np.ndarray,
    class_names: List[str],
    output_path: Path,
    title: str,
    normalized: bool,
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    n_cls = len(class_names)
    fig, ax = plt.subplots(figsize=(max(7, n_cls * 0.8), max(5.5, n_cls * 0.65)))
    im = ax.imshow(cm, interpolation="nearest", cmap=plt.cm.Blues, vmin=0.0 if normalized else None, vmax=1.0 if normalized else None)
    ax.figure.colorbar(im, ax=ax)

    ax.set(
        xticks=np.arange(n_cls),
        yticks=np.arange(n_cls),
        xticklabels=class_names,
        yticklabels=class_names,
        title=title,
        ylabel="True label",
        xlabel="Predicted label",
    )
    plt.setp(ax.get_xticklabels(), rotation=45, ha="right", rotation_mode="anchor")

    thresh = cm.max() / 2.0 if cm.size else 0.0
    for i in range(n_cls):
        for j in range(n_cls):
            val = cm[i, j]
            txt = f"{val:.2f}" if normalized else f"{int(val):,d}"
            ax.text(
                j,
                i,
                txt,
                ha="center",
                va="center",
                color="white" if val > thresh else "black",
                fontsize=7.5 if n_cls > 6 else 9.5,
            )
    fig.tight_layout()
    fig.savefig(output_path, dpi=140)
    plt.close(fig)


def plot_confusion_matrices(
    cm_counts: np.ndarray,
    class_names: List[str],
    out_dir: Path,
    title_prefix: str,
) -> None:
    """Save counts and row-normalized confusion matrix PNGs."""
    _plot_cm(cm_counts, class_names, out_dir / "cm_counts.png", f"{title_prefix} (Counts)", normalized=False)
    row_sums = cm_counts.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm_counts.astype(float), row_sums, out=np.zeros_like(cm_counts, dtype=float), where=row_sums > 0)
    _plot_cm(cm_norm, class_names, out_dir / "cm_normalized.png", f"{title_prefix} (Row-Normalized)", normalized=True)


def save_per_class_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: List[str],
    out_dir: Path,
) -> pd.DataFrame:
    """Save per-class precision, recall, F1, support as CSV and PNG."""
    labels = list(range(len(class_names)))
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    df = pd.DataFrame(
        {
            "class": class_names,
            "precision": np.round(prec, 6),
            "recall": np.round(rec, 6),
            "f1": np.round(f1, 6),
            "support": sup.astype(int),
        }
    )
    df.to_csv(out_dir / "per_class_metrics.csv", index=False, encoding="utf-8")

    # Bar chart of Precision / Recall / F1 per class
    y_pos = np.arange(len(class_names))
    height = 0.25
    fig, ax = plt.subplots(figsize=(9, max(4.5, len(class_names) * 0.45)))
    ax.barh(y_pos - height, df["precision"], height=height, label="Precision", color="#3182ce")
    ax.barh(y_pos, df["recall"], height=height, label="Recall", color="#38a169")
    ax.barh(y_pos + height, df["f1"], height=height, label="F1", color="#dd6b20")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(df["class"], fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlim(0.0, 1.05)
    ax.set_xlabel("Score")
    ax.set_title("Per-Class Precision, Recall & F1")
    ax.legend(loc="lower right")
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_dir / "per_class_metrics.png", dpi=140)
    plt.close(fig)
    return df


def plot_pr_and_roc_curves(
    y_true: np.ndarray,
    probs: np.ndarray,
    class_names: List[str],
    task: str,
    out_dir: Path,
    title_prefix: str,
) -> None:
    """Plot PR and ROC curves (binary directly; multiclass one-vs-rest)."""
    if task == "binary":
        pos_probs = probs[:, 1] if probs.ndim == 2 and probs.shape[1] > 1 else probs.ravel()
        prec, rec, _ = precision_recall_curve(y_true, pos_probs)
        ap = average_precision_score(y_true, pos_probs) if len(np.unique(y_true)) > 1 else 0.0
        fig, ax = plt.subplots(figsize=(6.5, 5))
        ax.plot(rec, prec, color="#2b6cb0", lw=2, label=f"AP = {ap:.4f}")
        ax.set(xlabel="Recall", ylabel="Precision", title=f"{title_prefix}: Precision-Recall Curve", xlim=(0, 1.02), ylim=(0, 1.02))
        ax.legend(loc="lower left")
        ax.grid(alpha=0.35)
        fig.tight_layout()
        fig.savefig(out_dir / "pr_curve.png", dpi=140)
        plt.close(fig)

        fpr, tpr, _ = roc_curve(y_true, pos_probs)
        roc_auc = roc_auc_score(y_true, pos_probs) if len(np.unique(y_true)) > 1 else 0.0
        fig, ax = plt.subplots(figsize=(6.5, 5))
        ax.plot(fpr, tpr, color="#d69e2e", lw=2, label=f"ROC AUC = {roc_auc:.4f}")
        ax.plot([0, 1], [0, 1], linestyle="--", color="gray", lw=1)
        ax.set(xlabel="False Positive Rate", ylabel="True Positive Rate", title=f"{title_prefix}: ROC Curve", xlim=(0, 1.02), ylim=(0, 1.02))
        ax.legend(loc="lower right")
        ax.grid(alpha=0.35)
        fig.tight_layout()
        fig.savefig(out_dir / "roc_curve.png", dpi=140)
        plt.close(fig)
        return

    # Multiclass one-vs-rest over classes present in y_true
    n_classes = len(class_names)
    y_bin = label_binarize(y_true, classes=list(range(n_classes)))
    present = sorted(np.unique(y_true).tolist())

    fig_pr, ax_pr = plt.subplots(figsize=(8, 6))
    fig_roc, ax_roc = plt.subplots(figsize=(8, 6))

    for idx in present:
        y_col = y_bin[:, idx]
        if np.sum(y_col) == 0 or np.sum(y_col) == len(y_col):
            continue
        p_col = probs[:, idx]
        pr_p, pr_r, _ = precision_recall_curve(y_col, p_col)
        ap = average_precision_score(y_col, p_col)
        ax_pr.plot(pr_r, pr_p, lw=1.4, label=f"{class_names[idx]} (AP={ap:.3f})")

        fpr, tpr, _ = roc_curve(y_col, p_col)
        auc_v = roc_auc_score(y_col, p_col)
        ax_roc.plot(fpr, tpr, lw=1.4, label=f"{class_names[idx]} (AUC={auc_v:.3f})")

    ax_pr.set(xlabel="Recall", ylabel="Precision", title=f"{title_prefix}: One-vs-Rest PR Curves", xlim=(0, 1.02), ylim=(0, 1.02))
    ax_pr.legend(loc="lower left", fontsize=7.5, ncol=2)
    ax_pr.grid(alpha=0.35)
    fig_pr.tight_layout()
    fig_pr.savefig(out_dir / "pr_curve.png", dpi=140)
    plt.close(fig_pr)

    ax_roc.plot([0, 1], [0, 1], linestyle="--", color="gray", lw=1)
    ax_roc.set(xlabel="False Positive Rate", ylabel="True Positive Rate", title=f"{title_prefix}: One-vs-Rest ROC Curves", xlim=(0, 1.02), ylim=(0, 1.02))
    ax_roc.legend(loc="lower right", fontsize=7.5, ncol=2)
    ax_roc.grid(alpha=0.35)
    fig_roc.tight_layout()
    fig_roc.savefig(out_dir / "roc_curve.png", dpi=140)
    plt.close(fig_roc)


def plot_training_curve(
    model_name: str,
    clf: Any,
    X_train: np.ndarray,
    y_train: np.ndarray,
    task: str,
    out_dir: Path,
    n_jobs: int = 4,
    seed: int = 42,
    max_lc_samples: int = 40000,
) -> None:
    """Save training curve: LightGBM evals_result_, MLP loss_curve_, RF/ET learning_curve."""
    fig, ax = plt.subplots(figsize=(7, 4.8))

    if model_name == "lightgbm" and hasattr(clf, "evals_result_") and clf.evals_result_:
        res = clf.evals_result_
        for split_name, metrics_dict in res.items():
            for metric_name, vals in metrics_dict.items():
                ax.plot(range(1, len(vals) + 1), vals, lw=1.8, label=f"{split_name} ({metric_name})")
        ax.set(xlabel="Boosting Round", ylabel="Logloss", title=f"LightGBM ({task}) Training Curve")
        ax.legend()
        ax.grid(alpha=0.35)

    elif model_name == "mlp" and hasattr(clf, "loss_curve_"):
        epochs = range(1, len(clf.loss_curve_) + 1)
        ax.plot(epochs, clf.loss_curve_, lw=1.8, color="#2b6cb0", label="Training loss")
        ax.set(xlabel="Epoch", ylabel="Loss", title=f"MLP ({task}) Training Loss Curve")
        if hasattr(clf, "validation_scores_") and clf.validation_scores_:
            ax2 = ax.twinx()
            ax2.plot(epochs, clf.validation_scores_, lw=1.6, linestyle="--", color="#dd6b20", label="Val score")
            ax2.set_ylabel("Validation Score")
            lines1, labels1 = ax.get_legend_handles_labels()
            lines2, labels2 = ax2.get_legend_handles_labels()
            ax.legend(lines1 + lines2, labels1 + labels2, loc="best")
        else:
            ax.legend()
        ax.grid(alpha=0.35)

    else:
        # RandomForest / ExtraTrees learning curve on capped stratified sample
        if len(X_train) > max_lc_samples:
            rng = np.random.default_rng(seed)
            # Stratified proportional subsample, preserving rare classes
            chosen_parts = []
            for cls_val in np.unique(y_train):
                cls_idx = np.where(y_train == cls_val)[0]
                n_take = max(min(len(cls_idx), 5), int(round(max_lc_samples * len(cls_idx) / len(X_train))))
                n_take = min(n_take, len(cls_idx))
                chosen_parts.append(rng.choice(cls_idx, size=n_take, replace=False))
            idx = np.concatenate(chosen_parts)
            rng.shuffle(idx)
            X_lc, y_lc = X_train[idx], y_train[idx]
        else:
            X_lc, y_lc = X_train, y_train

        # Keep classes with >= 3 samples for 3-fold CV learning curve
        uniq_cls, counts = np.unique(y_lc, return_counts=True)
        valid_cls = uniq_cls[counts >= 3]
        if len(valid_cls) >= 2:
            mask = np.isin(y_lc, valid_cls)
            X_lc, y_lc = X_lc[mask], y_lc[mask]
            n_splits = 3
        else:
            n_splits = min(3, int(counts.min())) if counts.size else 0

        if n_splits < 2 or len(np.unique(y_lc)) < 2:
            ax.text(0.5, 0.5, "Insufficient class support for CV learning curve", ha="center", va="center")
        else:
            cv = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=seed)
            scoring = "f1_macro" if task == "multiclass" else "f1"
            est = clone(clf)
            if hasattr(est, "n_jobs"):
                est.set_params(n_jobs=n_jobs)
            train_sizes, train_scores, val_scores = learning_curve(
                est,
                X_lc,
                y_lc,
                train_sizes=np.linspace(0.2, 1.0, 4),
                cv=cv,
                scoring=scoring,
                n_jobs=1,
            )
            ax.plot(train_sizes, train_scores.mean(axis=1), "o-", lw=1.8, label="Train")
            ax.plot(train_sizes, val_scores.mean(axis=1), "o-", lw=1.8, label="CV Val")
            ax.set(
                xlabel="Training Sample Size",
                ylabel=scoring,
                title=f"{model_name} ({task}) Learning Curve (cap={len(X_lc):,})",
            )
            ax.legend(loc="best")
            ax.grid(alpha=0.35)

    fig.tight_layout()
    fig.savefig(out_dir / "training_curve.png", dpi=140)
    plt.close(fig)


def plot_top_feature_importances(
    model_name: str,
    clf: Any,
    feature_names: List[str],
    X_val: np.ndarray,
    y_val: np.ndarray,
    task: str,
    out_dir: Path,
    n_jobs: int = 4,
    seed: int = 42,
    max_perm_samples: int = 20000,
) -> pd.DataFrame:
    """Compute and plot top-20 feature importances (permutation on 20k val for MLP)."""
    if model_name == "mlp" or not hasattr(clf, "feature_importances_"):
        if len(X_val) > max_perm_samples:
            rng = np.random.default_rng(seed)
            idx = rng.choice(len(X_val), size=max_perm_samples, replace=False)
            X_perm, y_perm = X_val[idx], y_val[idx]
        else:
            X_perm, y_perm = X_val, y_val
        scoring = "f1_macro" if task == "multiclass" else "f1"
        perm = permutation_importance(
            clf,
            X_perm,
            y_perm,
            n_repeats=3,
            random_state=seed,
            scoring=scoring,
            n_jobs=n_jobs,
        )
        importances = perm.importances_mean
        method_label = f"Permutation Importance (val n={len(X_perm):,})"
    else:
        importances = np.asarray(clf.feature_importances_, dtype=float)
        method_label = "Model Feature Importance"

    imp_df = (
        pd.DataFrame({"feature": feature_names, "importance": importances})
        .sort_values("importance", ascending=False)
        .reset_index(drop=True)
    )
    top_df = imp_df.head(20)
    top_df.to_csv(out_dir / "feature_importance.csv", index=False, encoding="utf-8")

    fig, ax = plt.subplots(figsize=(8.5, max(4.5, len(top_df) * 0.3)))
    ax.barh(range(len(top_df)), top_df["importance"], color="#2b6cb0")
    ax.set_yticks(range(len(top_df)))
    ax.set_yticklabels(top_df["feature"], fontsize=8.5)
    ax.invert_yaxis()
    ax.set(xlabel="Importance", title=f"{model_name} ({task}): Top-20 Features ({method_label})")
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(out_dir / "feature_importance.png", dpi=140)
    plt.close(fig)
    return top_df


def _align_proba(clf: Any, probs_raw: np.ndarray, n_classes: int) -> np.ndarray:
    """Map model.predict_proba columns onto [0 .. n_classes-1] using clf.classes_."""
    if probs_raw.shape[1] == n_classes and np.array_equal(clf.classes_, np.arange(n_classes)):
        return probs_raw
    aligned = np.zeros((probs_raw.shape[0], n_classes), dtype=float)
    for col_i, cls_id in enumerate(clf.classes_):
        idx = int(cls_id)
        if 0 <= idx < n_classes:
            aligned[:, idx] = probs_raw[:, col_i]
    return aligned


def generate_model_card(
    model_name: str,
    task: str,
    clf: Any,
    scaler: Any,
    feature_cols: List[str],
    class_names: List[str],
    X_train: np.ndarray,
    y_train: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
    X_test: np.ndarray,
    y_test: np.ndarray,
    sample_raw_row: np.ndarray,
    cards_root: Path,
    n_jobs: int = 4,
    seed: int = 42,
    latency_iters: int = 500,
    max_lc_samples: int = 40000,
    max_perm_samples: int = 20000,
    rarest_classes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Evaluate one fitted model+task on test set and write its complete model card."""
    out_dir = Path(cards_root) / f"cic_{model_name}_{task}"
    out_dir.mkdir(parents=True, exist_ok=True)

    probs_raw = clf.predict_proba(X_test)
    probs_test = _align_proba(clf, probs_raw, len(class_names))
    preds_default = np.argmax(probs_test, axis=1)

    metrics: Dict[str, Any] = {
        "model": model_name,
        "task": task,
        "test_rows": int(len(y_test)),
    }

    if task == "binary":
        probs_val = clf.predict_proba(X_val)
        val_benign_scores = probs_val[y_val == 0, 1]
        tau_01 = find_threshold_for_fpr(val_benign_scores, 0.001)

        test_attack_scores = probs_test[:, 1]
        preds_01 = (test_attack_scores >= tau_01).astype(int)

        def _bin_stats(y_p: np.ndarray) -> Dict[str, float]:
            cm_b = confusion_matrix(y_test, y_p, labels=[0, 1])
            tn, fp, fn, tp = cm_b.ravel()
            p, r, f1_arr, _ = precision_recall_fscore_support(y_test, y_p, labels=[1], zero_division=0)
            return {
                "f1": float(f1_arr[0]),
                "precision": float(p[0]),
                "recall": float(r[0]),
                "fpr": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
                "accuracy": float(accuracy_score(y_test, y_p)),
            }

        stats_default = _bin_stats(preds_default)
        stats_01 = _bin_stats(preds_01)
        metrics["threshold_01pct"] = float(tau_01)
        metrics["default_05"] = stats_default
        metrics["val_fpr_01pct"] = stats_01
        cm_counts = confusion_matrix(y_test, preds_default, labels=[0, 1])
    else:
        present_labels = sorted(np.unique(y_test).tolist())
        _, rec_all, f1_all, sup_all = precision_recall_fscore_support(
            y_test, preds_default, labels=list(range(len(class_names))), zero_division=0
        )
        present_f1s = [float(f1_all[i]) for i in present_labels]
        metrics["macro_f1"] = float(np.mean(present_f1s)) if present_f1s else 0.0
        metrics["accuracy"] = float(accuracy_score(y_test, preds_default))
        metrics["n_classes_present_in_test"] = len(present_labels)

        rare_recalls = {}
        for cname in (rarest_classes or []):
            if cname in class_names:
                cidx = class_names.index(cname)
                if sup_all[cidx] > 0:
                    rare_recalls[cname] = float(rec_all[cidx])
        metrics["rarest_class_recall"] = rare_recalls
        cm_counts = confusion_matrix(y_test, preds_default, labels=list(range(len(class_names))))

    title_prefix = f"CIC-IDS2017 {model_name} ({task})"
    plot_confusion_matrices(cm_counts, class_names, out_dir, title_prefix)
    per_cls_df = save_per_class_metrics(y_test, preds_default, class_names, out_dir)
    plot_pr_and_roc_curves(y_test, probs_test, class_names, task, out_dir, title_prefix)
    plot_training_curve(
        model_name, clf, X_train, y_train, task, out_dir,
        n_jobs=n_jobs, seed=seed, max_lc_samples=max_lc_samples,
    )
    plot_top_feature_importances(
        model_name, clf, feature_cols, X_val, y_val, task, out_dir,
        n_jobs=n_jobs, seed=seed, max_perm_samples=max_perm_samples,
    )

    size_bytes, size_mb = measure_artifact_size(clf, scaler, feature_cols, class_names)
    lat_med_ms, lat_p95_ms = measure_model_only_latency(clf, scaler, sample_raw_row, n_iters=latency_iters)
    metrics["size_bytes"] = size_bytes
    metrics["size_mb"] = round(size_mb, 4)
    metrics["latency_median_ms"] = round(lat_med_ms, 4)
    metrics["latency_p95_ms"] = round(lat_p95_ms, 4)

    with open(out_dir / "metrics.json", "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    card_lines = [
        f"# Model Card: {model_name} ({task}, CIC-IDS2017)",
        "",
        f"- **Artifact size (compressed joblib):** {size_mb:.2f} MB ({size_bytes:,} bytes)",
        f"- **Model-only single-row latency (`n_jobs=1`):** {lat_med_ms:.3f} ms median / {lat_p95_ms:.3f} ms p95",
    ]
    if task == "binary":
        d = metrics["default_05"]
        v = metrics["val_fpr_01pct"]
        card_lines.extend([
            f"- **Default threshold (0.5):** Attack F1={d['f1']:.4f}, Recall={d['recall']*100:.2f}%, Benign FPR={d['fpr']*100:.3f}%",
            f"- **Val 0.1%-FPR threshold ($\\tau={metrics['threshold_01pct']:.5f}$):** Attack F1={v['f1']:.4f}, Recall={v['recall']*100:.2f}%, Benign FPR={v['fpr']*100:.3f}%",
        ])
    else:
        card_lines.append(
            f"- **Multiclass Macro-F1 (over {metrics['n_classes_present_in_test']} classes present in test):** {metrics['macro_f1']:.4f}"
        )
        if metrics["rarest_class_recall"]:
            rare_str = ", ".join(f"{k}: {v*100:.1f}%" for k, v in metrics["rarest_class_recall"].items())
            card_lines.append(f"- **Rarest class recall:** {rare_str}")

    card_lines.extend([
        "",
        "## Artifacts",
        "- `cm_counts.png`, `cm_normalized.png`",
        "- `per_class_metrics.csv`, `per_class_metrics.png`",
        "- `pr_curve.png`, `roc_curve.png`",
        "- `training_curve.png`, `feature_importance.png`",
        "- `metrics.json`",
        "",
    ])
    with open(out_dir / "card.md", "w", encoding="utf-8") as f:
        f.write("\n".join(card_lines))

    return metrics


def select_winner(
    model_rows: List[Dict[str, Any]],
    tie_tol: float = TIE_TOL_MACRO_F1,
) -> Dict[str, Any]:
    """Select winner: highest multiclass macro-F1; ties within 0.2 F1 pts (0.002) go to faster model."""
    best_f1 = max(r["macro_f1"] for r in model_rows)
    tied = [r for r in model_rows if (best_f1 - r["macro_f1"]) <= tie_tol]
    winner = min(tied, key=lambda r: r["multi_latency_ms"])
    return {
        "winner_model": winner["model"],
        "best_macro_f1": best_f1,
        "tied_models": [r["model"] for r in tied],
        "tie_broken_by_speed": len(tied) > 1,
        "winner_macro_f1": winner["macro_f1"],
        "winner_multi_latency_ms": winner["multi_latency_ms"],
    }
