import numpy as np
import pytest
from pathlib import Path

import lightgbm as lgb
from sklearn.datasets import make_classification

from scripts.b01_unsw_official import write_stage_b1_report, UNSW_B1_MULTICLASS_PARAMS
from scripts.b03b_drift_diagnostic import write_diagnostic_report
from src.hardening.drift_diag import (
    compute_standardized_mean_diff,
    compute_nearest_centroid_share,
    compute_probability_stats,
)


def test_b1_report_writer_idempotent(tmp_path):
    """
    Checks that running the B1 report writer twice on a report containing
    sections B1, B2 and B3 leaves B2 and B3 untouched and B1 appears once.
    """
    report_file = tmp_path / "hardening_results.md"
    initial_content = (
        "# ThreatOps Phase B: Hardening Results & Evaluation Ladder\n\n"
        "## Stage B1: UNSW-NB15 Official Benchmark Split vs. Reversed Split\n"
        "Old B1 content that should be replaced.\n\n"
        "## Stage B2: Stability Evaluation on CIC-IDS2017 (5-Fold CV & 5 Seeds)\n"
        "B2 content must remain completely untouched.\n\n"
        "## Stage B3: Time-Block Contiguous Split on CIC-IDS2017\n"
        "B3 content must remain completely untouched.\n"
    )
    report_file.write_text(initial_content, encoding="utf-8")

    args = {
        "bin_acc": 0.8749,
        "prec": 0.8229,
        "rec": 0.9848,
        "f1": 0.8966,
        "fpr": 0.2597,
        "macro_f1": 0.3802,
        "class_names": ["Normal", "Analysis"],
        "prec_m": [0.9281, 0.0176],
        "rec_m": [0.7534, 0.0295],
        "f1_m": [0.8317, 0.0221],
        "sup_m": [37000, 677],
        "report_path": str(report_file),
    }

    # Run once
    write_stage_b1_report(**args)
    text_after_run1 = report_file.read_text(encoding="utf-8")

    assert text_after_run1.count("## Stage B1") == 1
    assert "Old B1 content that should be replaced." not in text_after_run1
    assert "## Stage B2: Stability Evaluation on CIC-IDS2017 (5-Fold CV & 5 Seeds)" in text_after_run1
    assert "B2 content must remain completely untouched." in text_after_run1
    assert "## Stage B3: Time-Block Contiguous Split on CIC-IDS2017" in text_after_run1
    assert "B3 content must remain completely untouched." in text_after_run1
    assert "# ThreatOps Phase B: Hardening Results & Evaluation Ladder" in text_after_run1

    # Run second time
    write_stage_b1_report(**args)
    text_after_run2 = report_file.read_text(encoding="utf-8")

    assert text_after_run2.count("## Stage B1") == 1
    assert "Old B1 content that should be replaced." not in text_after_run2
    assert "## Stage B2: Stability Evaluation on CIC-IDS2017 (5-Fold CV & 5 Seeds)" in text_after_run2
    assert "B2 content must remain completely untouched." in text_after_run2
    assert "## Stage B3: Time-Block Contiguous Split on CIC-IDS2017" in text_after_run2
    assert "B3 content must remain completely untouched." in text_after_run2
    assert text_after_run2 == text_after_run1


def test_standardized_mean_diff_toy():
    """
    Checks standardized mean difference on known analytical toy examples.
    """
    # 1D example
    x_tr = np.array([1.0, 3.0])  # mean=2, var=2, n=2
    x_te = np.array([4.0, 6.0])  # mean=5, var=2, n=2
    # s_pooled^2 = (1*2 + 1*2) / 2 = 2 => s_pooled = sqrt(2)
    # diff = 5 - 2 = 3 => smd = 3 / sqrt(2)
    smd_1d = compute_standardized_mean_diff(x_tr, x_te)
    expected_1d = 3.0 / np.sqrt(2.0)
    assert np.isclose(smd_1d[0], expected_1d, atol=1e-6)

    # 2D example (2 features: feature 0 matches above; feature 1 is constant zeros)
    x_tr_2d = np.array([[1.0, 5.0], [3.0, 5.0]])
    x_te_2d = np.array([[4.0, 5.0], [6.0, 5.0]])
    smd_2d = compute_standardized_mean_diff(x_tr_2d, x_te_2d)
    assert len(smd_2d) == 2
    assert np.isclose(smd_2d[0], expected_1d, atol=1e-6)
    assert np.isclose(smd_2d[1], 0.0, atol=1e-6)  # zero variance / constant feature


def test_nearest_centroid_toy():
    """
    Checks nearest centroid fraction on known 2D points.
    """
    c_benign = np.array([0.0, 0.0])
    c_class = np.array([10.0, 10.0])

    # 4 points: 2 closer to benign, 2 closer to class
    test_points = np.array([
        [1.0, 1.0],   # dist benign: 2, dist class: 162 => benign
        [2.0, 2.0],   # dist benign: 8, dist class: 128 => benign
        [9.0, 9.0],   # dist benign: 162, dist class: 2 => class
        [8.0, 8.0],   # dist benign: 128, dist class: 8 => class
    ])

    share = compute_nearest_centroid_share(test_points, c_benign, c_class)
    assert share == 0.5

    # All closer to benign
    test_points_benign = np.array([[0.0, 1.0], [1.0, 0.0]])
    assert compute_nearest_centroid_share(test_points_benign, c_benign, c_class) == 1.0

    # All closer to class
    test_points_class = np.array([[10.0, 9.0], [9.0, 10.0]])
    assert compute_nearest_centroid_share(test_points_class, c_benign, c_class) == 0.0


def test_probability_stats_toy():
    """
    Checks probability summary statistics computation.
    """
    probs = np.array([0.1, 0.2, 0.5, 0.7, 0.9])
    stats = compute_probability_stats(probs)
    assert np.isclose(stats["min"], 0.1)
    assert np.isclose(stats["max"], 0.9)
    assert np.isclose(stats["median"], 0.5)
    assert np.isclose(stats["share_gt_05"], 0.4)  # 0.7 and 0.9 are > 0.5 (2 out of 5)


def test_b3b_report_writer_idempotent(tmp_path):
    """
    Checks that write_diagnostic_report inserts after B3 and updates idempotently.
    """
    report_file = tmp_path / "hardening_results.md"
    initial_content = (
        "# ThreatOps Phase B: Hardening Results & Evaluation Ladder\n\n"
        "## Stage B3: Time-Block Contiguous Split on CIC-IDS2017\n"
        "B3 original content.\n\n"
        "## Stage B6: Probability Calibration\n"
        "B6 content.\n"
    )
    report_file.write_text(initial_content, encoding="utf-8")

    diag_mock = {
        "Bot": {
            "n_train": 1505,
            "n_test": 316,
            "prob_stats": {"min": 0.0, "p25": 0.0, "median": 0.0, "p75": 0.0, "max": 0.1, "share_gt_05": 0.0},
            "closer_to_benign_share": 0.95,
            "top_features": [
                {"rank": 1, "feature": "Flow IAT Min", "smd": 2.5, "train_median": 3.0, "test_median": 10.0}
            ],
        },
        "DoS GoldenEye": {
            "n_train": 1122,
            "n_test": 5362,
            "prob_stats": {"min": 0.0, "p25": 0.4, "median": 0.8, "p75": 0.9, "max": 1.0, "share_gt_05": 0.7298},
            "closer_to_benign_share": 0.25,
            "top_features": [
                {"rank": 1, "feature": "Bwd Packet Length Std", "smd": -1.8, "train_median": 50.0, "test_median": 10.0}
            ],
        }
    }

    # Run once
    write_diagnostic_report(diag_mock, report_path=str(report_file))
    text1 = report_file.read_text(encoding="utf-8")

    assert text1.count("## Stage B3 follow-up") == 1
    assert "B3 original content." in text1
    assert "B6 content." in text1
    # Check positioning: B3 -> B3 follow-up -> B6
    pos_b3 = text1.find("## Stage B3:")
    pos_b3b = text1.find("## Stage B3 follow-up")
    pos_b6 = text1.find("## Stage B6")
    assert pos_b3 < pos_b3b < pos_b6

    # Run second time
    write_diagnostic_report(diag_mock, report_path=str(report_file))
    text2 = report_file.read_text(encoding="utf-8")

    assert text2.count("## Stage B3 follow-up") == 1
    assert text2 == text1


def test_unsw_b1_multiclass_reproducible():
    """
    Trains UNSW B1 multiclass LightGBM twice on a tiny synthetic dataset with the
    final UNSW_B1_MULTICLASS_PARAMS and checks that both runs produce identical
    predictions on each data point.  This validates that deterministic=True and
    force_row_wise=True eliminate the threading-induced randomness that caused
    macro-F1 to differ (0.4337 vs 0.3802) between two production runs.
    """
    rng = np.random.default_rng(42)
    # 200 samples, 42 features (matches UNSW feature count), 10 classes
    X, y = make_classification(
        n_samples=200,
        n_features=42,
        n_informative=20,
        n_redundant=10,
        n_classes=10,
        n_clusters_per_class=1,
        random_state=42,
    )

    params = dict(UNSW_B1_MULTICLASS_PARAMS)

    clf1 = lgb.LGBMClassifier(**params)
    clf1.fit(X, y)
    preds1 = clf1.predict(X)

    clf2 = lgb.LGBMClassifier(**params)
    clf2.fit(X, y)
    preds2 = clf2.predict(X)

    assert np.array_equal(preds1, preds2), (
        "UNSW B1 multiclass predictions differ between two identical training runs. "
        "Check that deterministic=True and force_row_wise=True are set in "
        "UNSW_B1_MULTICLASS_PARAMS."
    )
