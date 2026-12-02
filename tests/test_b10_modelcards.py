"""Unit tests for Stage B10 report-card generator and winner selection."""
from pathlib import Path
import numpy as np
import pytest
from sklearn.datasets import make_classification
from sklearn.preprocessing import StandardScaler

from src.hardening.modelcards import (
    MODEL_ORDER,
    build_model,
    fit_model,
    generate_model_card,
    select_winner,
)

EXPECTED_CARD_FILES = [
    "cm_counts.png",
    "cm_normalized.png",
    "per_class_metrics.csv",
    "per_class_metrics.png",
    "pr_curve.png",
    "roc_curve.png",
    "training_curve.png",
    "feature_importance.png",
    "feature_importance.csv",
    "metrics.json",
    "card.md",
]


@pytest.mark.parametrize("model_name", MODEL_ORDER)
@pytest.mark.parametrize("task", ["binary", "multiclass"])
def test_generate_model_card_creates_all_files_synthetic(tmp_path, model_name, task):
    n_classes = 2 if task == "binary" else 3
    X, y = make_classification(
        n_samples=120,
        n_features=8,
        n_informative=6,
        n_redundant=1,
        n_classes=n_classes,
        n_clusters_per_class=1,
        random_state=42,
    )
    X_tr, y_tr = X[:72], y[:72]
    X_va, y_va = X[72:96], y[72:96]
    X_te, y_te = X[96:], y[96:]

    scaler = StandardScaler().fit(X_tr)
    X_tr_s = scaler.transform(X_tr)
    X_va_s = scaler.transform(X_va)
    X_te_s = scaler.transform(X_te)

    feature_cols = [f"feat_{i}" for i in range(X.shape[1])]
    class_names = ["BENIGN", "ATTACK"] if task == "binary" else ["BENIGN", "AttackA", "AttackB"]

    clf = build_model(
        model_name,
        task,
        n_jobs=1,
        seed=42,
        lgbm_n_estimators=10,
        rf_n_estimators=10,
        mlp_max_iter=15,
    )
    fit_model(model_name, clf, X_tr_s, y_tr, X_va_s, y_va, task)

    metrics = generate_model_card(
        model_name=model_name,
        task=task,
        clf=clf,
        scaler=scaler,
        feature_cols=feature_cols,
        class_names=class_names,
        X_train=X_tr_s,
        y_train=y_tr,
        X_val=X_va_s,
        y_val=y_va,
        X_test=X_te_s,
        y_test=y_te,
        sample_raw_row=X_te[0],
        cards_root=tmp_path,
        n_jobs=1,
        seed=42,
        latency_iters=10,
        max_lc_samples=72,
        max_perm_samples=24,
        rarest_classes=["AttackB"] if task == "multiclass" else None,
    )

    card_dir = tmp_path / f"cic_{model_name}_{task}"
    assert card_dir.is_dir()
    for fname in EXPECTED_CARD_FILES:
        fpath = card_dir / fname
        assert fpath.is_file(), f"Missing {fpath}"
        assert fpath.stat().st_size > 0, f"Empty {fpath}"

    assert metrics["size_bytes"] > 0
    assert metrics["latency_median_ms"] >= 0.0
    if task == "binary":
        assert "val_fpr_01pct" in metrics
        assert "default_05" in metrics
    else:
        assert 0.0 <= metrics["macro_f1"] <= 1.0
        assert "AttackB" in metrics["rarest_class_recall"]


def test_select_winner_tie_broken_by_speed():
    rows = [
        {"model": "random_forest", "macro_f1": 0.9120, "multi_latency_ms": 15.0},
        {"model": "extra_trees", "macro_f1": 0.9110, "multi_latency_ms": 8.0},
        {"model": "mlp", "macro_f1": 0.8500, "multi_latency_ms": 1.0},
    ]
    winner = select_winner(rows, tie_tol=0.002)
    assert winner["winner_model"] == "extra_trees"
    assert winner["tie_broken_by_speed"] is True

    rows_clear = [
        {"model": "random_forest", "macro_f1": 0.9200, "multi_latency_ms": 15.0},
        {"model": "extra_trees", "macro_f1": 0.9100, "multi_latency_ms": 8.0},
    ]
    winner_clear = select_winner(rows_clear, tie_tol=0.002)
    assert winner_clear["winner_model"] == "random_forest"
    assert winner_clear["tie_broken_by_speed"] is False
