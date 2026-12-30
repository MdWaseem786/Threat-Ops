"""Stage-3 benign-only IsolationForest zero-day anomaly fallback."""
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd

DEFAULT_ISO_MODEL_PATH = "models/cic_ids2017_isoforest_benign.joblib"


class IsoForestFallback:
    """Runs benign-only IsolationForest strictly when binary LightGBM says BENIGN."""

    def __init__(self, model_path: str = DEFAULT_ISO_MODEL_PATH):
        self.model_path = Path(model_path)
        self.is_loaded = False
        self.model = None
        self.scaler = None
        self.feature_cols: List[str] = []
        self.threshold: float = 0.0
        if self.model_path.is_file():
            bundle = joblib.load(self.model_path)
            self.model = bundle["model"]
            self.scaler = bundle["scaler"]
            self.feature_cols = list(bundle["feature_cols"])
            self.threshold = float(bundle["threshold"])
            self.is_loaded = True

    def score_records(self, records: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray]:
        """Return (is_anomaly_bool_array, anomaly_score_0_to_1_array).

        Higher returned anomaly_score means more unusual.
        """
        n = len(records)
        if n == 0 or not self.is_loaded:
            return np.zeros(n, dtype=bool), np.zeros(n, dtype=np.float64)

        rows = []
        for rec in records:
            rows.append([float(rec.get(col, 0.0) or 0.0) for col in self.feature_cols])
        X = np.asarray(rows, dtype=np.float32)
        X_scaled = self.scaler.transform(X)
        raw_scores = self.model.decision_function(X_scaled)  # lower = more anomalous
        flagged = raw_scores <= self.threshold
        # Map decision score smoothly into [0, 1] display confidence (higher = more anomalous)
        norm_scores = np.clip(0.5 - raw_scores, 0.0, 1.0)
        return flagged, np.round(norm_scores, 4)
