import numpy as np

def add_gaussian_noise(
    X: np.ndarray,
    scale_vector: np.ndarray,
    fraction: float,
    seed: int = 42
) -> np.ndarray:
    """
    Adds zero-mean Gaussian noise to feature matrix X scaled by fraction of feature std.
    X_noisy = X + N(0, (fraction * scale_vector)^2)
    """
    rng = np.random.default_rng(seed)
    noise_std = fraction * np.asarray(scale_vector, dtype=float)
    noise = rng.normal(loc=0.0, scale=noise_std, size=X.shape)
    return X + noise

def zero_out_columns(
    X: np.ndarray,
    col_indices: np.ndarray
) -> np.ndarray:
    """
    Zeroes out specified columns in a copy of feature matrix X.
    Leaves other columns strictly untouched.
    """
    X_mod = np.array(X, copy=True)
    X_mod[:, col_indices] = 0.0
    return X_mod

def apply_scale_shift(
    X: np.ndarray,
    factor: float
) -> np.ndarray:
    """
    Applies a multiplicative scale shift across all features in X.
    """
    return X * factor

