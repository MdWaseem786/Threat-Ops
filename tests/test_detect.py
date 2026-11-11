import pytest
import os
import tempfile
import numpy as np
import pandas as pd
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import StandardScaler
from src.detect import ThreatOpsDetector

@pytest.fixture
def dummy_detector_bundle(tmp_path):
    X = np.array([[1.0, 10.0], [2.0, 20.0], [100.0, 500.0], [200.0, 800.0]])
    y = np.array([0, 0, 1, 1])
    class_names = ["BENIGN", "DDoS"]
    feature_cols = ["fwd_pkts", "bwd_pkts"]
    
    scaler = StandardScaler().fit(X)
    clf = DecisionTreeClassifier(random_state=42).fit(scaler.transform(X), y)
    
    bundle = {
        "model": clf,
        "scaler": scaler,
        "feature_cols": feature_cols,
        "class_names": class_names,
        "metadata": {"test": True}
    }
    path = tmp_path / "dummy_model.joblib"
    joblib.dump(bundle, str(path))
    return str(path)

def test_detect_output_format_and_confidence(dummy_detector_bundle):
    detector = ThreatOpsDetector(dummy_detector_bundle)
    
    record = {"row_id": 42, "fwd_pkts": 1.5, "bwd_pkts": 15.0}
    res = detector.predict(record)
    
    assert isinstance(res, dict)
    assert set(res.keys()) == {"row_id", "predicted_class", "is_attack", "confidence", "severity"}
    assert res["row_id"] == 42
    assert res["is_attack"] in [0, 1]
    assert 0.0 <= res["confidence"] <= 1.0
    assert res["severity"] in ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

def test_detect_graceful_missing_and_extra_columns(dummy_detector_bundle):
    detector = ThreatOpsDetector(dummy_detector_bundle)
    
    # Missing 'bwd_pkts', has extra unknown column 'random_extra_col'
    record = {"fwd_pkts": 150.0, "random_extra_col": "some_value"}
    res = detector.predict(record)
    
    assert res["is_attack"] in [0, 1]
    assert 0.0 <= res["confidence"] <= 1.0
    assert res["predicted_class"] in ["BENIGN", "DDoS"]

def test_detect_batch_dataframe(dummy_detector_bundle):
    detector = ThreatOpsDetector(dummy_detector_bundle)
    
    df = pd.DataFrame([
        {"row_id": 1, "fwd_pkts": 1.0, "bwd_pkts": 10.0},
        {"row_id": 2, "fwd_pkts": 200.0, "bwd_pkts": 900.0}
    ])
    results = detector.predict(df)
    
    assert len(results) == 2
    assert results[0]["row_id"] == 1
    assert results[1]["row_id"] == 2

