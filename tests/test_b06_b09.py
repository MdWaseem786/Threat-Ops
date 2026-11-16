import pytest
import numpy as np
from src.hardening.calibration import find_threshold_for_fpr, compute_ece
from src.hardening.robustness import (
    zero_out_columns,
    add_gaussian_noise,
    add_multiplicative_noise,
    add_clipped_integer_noise,
)
from src.hardening.reporting import remove_report_section, remove_experiment_rows

def test_threshold_from_validation_fpr_bounded():
    # 1,000 synthetic benign scores
    rng = np.random.default_rng(42)
    scores = rng.beta(a=0.5, b=5.0, size=1000) # Right-skewed benign scores
    
    for target in [0.001, 0.005, 0.010, 0.050]:
        tau = find_threshold_for_fpr(scores, target)
        actual_fpr = float(np.mean(scores >= tau))
        assert actual_fpr <= target, f"FPR {actual_fpr} exceeded target {target} for tau={tau}"
        
    # Edge case: Scores with heavy ties
    tied_scores = np.array([0.1] * 500 + [0.2] * 300 + [0.3] * 200)
    tau_tied = find_threshold_for_fpr(tied_scores, 0.05)
    actual_tied_fpr = float(np.mean(tied_scores >= tau_tied))
    assert actual_tied_fpr <= 0.05

def test_ece_perfectly_calibrated_and_miscalibrated():
    # Perfectly calibrated toy scores: ECE == 0
    y_true_perf = np.array([0, 0, 1, 1])
    y_prob_perf = np.array([0.0, 0.0, 1.0, 1.0])
    ece_perf, _, _, _ = compute_ece(y_true_perf, y_prob_perf, n_bins=2, strategy="uniform")
    assert np.isclose(ece_perf, 0.0), f"Expected ECE=0, got {ece_perf}"
    
    # Another perfectly calibrated case: 10 samples with 50% positive and 0.5 probability
    y_true_half = np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1])
    y_prob_half = np.full(10, 0.5)
    ece_half, _, _, _ = compute_ece(y_true_half, y_prob_half, n_bins=1, strategy="uniform")
    assert np.isclose(ece_half, 0.0)
    
    # Miscalibrated toy scores: ECE > 0
    y_true_mis = np.array([0, 0, 0, 0])
    y_prob_mis = np.array([0.9, 0.95, 0.88, 0.92])
    ece_mis, _, _, _ = compute_ece(y_true_mis, y_prob_mis, n_bins=2, strategy="uniform")
    assert ece_mis > 0.0, f"Expected ECE > 0, got {ece_mis}"

def test_noise_and_zero_helpers_change_only_intended_columns():
    X = np.ones((10, 5))
    
    # Test column zeroing
    zero_cols = np.array([1, 3])
    X_zeroed = zero_out_columns(X, zero_cols)
    
    # Intended columns must be 0
    assert np.all(X_zeroed[:, zero_cols] == 0.0)
    # Unintended columns must remain strictly untouched (value 1.0)
    unaffected = [0, 2, 4]
    assert np.all(X_zeroed[:, unaffected] == 1.0)
    
    # Test noise helper with selective zero variance
    scale_vec = np.array([0.0, 10.0, 0.0, 5.0, 0.0]) # Columns 0, 2, 4 have 0 std
    X_noisy = add_gaussian_noise(X, scale_vec, fraction=0.1, seed=42)
    # Columns 0, 2, 4 must remain strictly identical
    assert np.all(X_noisy[:, [0, 2, 4]] == 1.0)
    # Columns 1, 3 must be perturbed
    assert not np.all(X_noisy[:, [1, 3]] == 1.0)

def test_report_writer_is_idempotent(tmp_path):
    report_file = tmp_path / "test_report.md"
    initial_text = (
        "# Title\n\n"
        "## Stage B5\nContent B5\n\n"
        "## Stage B6\nOld Content B6\n\n"
        "## Stage B7\nContent B7\n"
    )
    report_file.write_text(initial_text, encoding="utf-8")
    
    # Remove Section B6
    remove_report_section(str(report_file), "## Stage B6")
    content_after_1 = report_file.read_text(encoding="utf-8")
    
    assert "## Stage B6" not in content_after_1
    assert "Old Content B6" not in content_after_1
    assert "## Stage B5" in content_after_1
    assert "## Stage B7" in content_after_1
    
    # Second removal must be a no-op (idempotent)
    remove_report_section(str(report_file), "## Stage B6")
    content_after_2 = report_file.read_text(encoding="utf-8")
    assert content_after_1 == content_after_2

def test_multiplicative_noise_preserves_zeros():
    X = np.array([
        [0.0, 10.0, 0.0],
        [0.0, 50.0, 100.0],
        [0.0, 0.0, 200.0]
    ])
    X_noisy = add_multiplicative_noise(X, std=0.05, seed=42)
    # Zeros must remain strictly zero
    assert np.all(X_noisy[X == 0.0] == 0.0)
    # Non-zeros must be perturbed
    assert not np.all(X_noisy[X != 0.0] == X[X != 0.0])

def test_clipped_integer_noise_clips_and_rounds():
    # 5 rows, 4 columns:
    # col 0: non-negative and integer
    # col 1: non-negative only (continuous)
    # col 2: integer only (can be negative)
    # col 3: unconstrained
    X = np.array([
        [0.0, 0.1, 5.0, 1.25],
        [1.0, 0.5, -2.0, -0.75],
        [2.0, 0.0, 0.0, 0.5],
        [10.0, 2.5, 8.0, 3.14]
    ])
    scale_vec = np.array([5.0, 5.0, 5.0, 5.0])
    int_mask = np.array([True, False, True, False])
    non_neg_mask = np.array([True, True, False, False])

    # Add large noise to provoke negative values and fractional values
    X_noisy = add_clipped_integer_noise(
        X, scale_vec, fraction=1.0,
        integer_col_mask=int_mask,
        non_negative_col_mask=non_neg_mask,
        seed=42
    )

    # Col 0: non-negative AND integer
    assert np.all(X_noisy[:, 0] >= 0.0)
    assert np.all(X_noisy[:, 0] == np.round(X_noisy[:, 0]))

    # Col 1: non-negative only
    assert np.all(X_noisy[:, 1] >= 0.0)

    # Col 2: integer only
    assert np.all(X_noisy[:, 2] == np.round(X_noisy[:, 2]))


