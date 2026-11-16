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

def add_multiplicative_noise(
    X: np.ndarray,
    std: float,
    seed: int = 42
) -> np.ndarray:
    """
    Adds multiplicative relative noise: X_noisy = X * (1 + eps), eps ~ N(0, std^2).
    Leaves zero-valued entries exactly at 0.
    """
    rng = np.random.default_rng(seed)
    eps = rng.normal(loc=0.0, scale=std, size=X.shape)
    return X * (1.0 + eps)

def add_clipped_integer_noise(
    X: np.ndarray,
    scale_vector: np.ndarray,
    fraction: float,
    integer_col_mask: np.ndarray,
    non_negative_col_mask: np.ndarray,
    seed: int = 42
) -> np.ndarray:
    """
    Adds additive Gaussian noise scaled by fraction * scale_vector,
    clips non-negative features at 0, and rounds integer-valued features to integers.
    """
    rng = np.random.default_rng(seed)
    noise_std = fraction * np.asarray(scale_vector, dtype=float)
    noise = rng.normal(loc=0.0, scale=noise_std, size=X.shape)
    X_noisy = X + noise
    
    if np.any(non_negative_col_mask):
        X_noisy[:, non_negative_col_mask] = np.maximum(X_noisy[:, non_negative_col_mask], 0.0)
    if np.any(integer_col_mask):
        X_noisy[:, integer_col_mask] = np.round(X_noisy[:, integer_col_mask])
        
    return X_noisy

