import pytest
import numpy as np
from src.train import train_model
from src.evaluate import evaluate_predictions

def test_reproducibility_seed_42():
    rng = np.random.default_rng(42)
    X = rng.standard_normal((300, 10))
    y = rng.integers(0, 2, size=300)
    
    # Run 1
    m1 = train_model("decision_tree", X, y, task="binary", params={"max_depth": 5}, seed=42)
    p1 = m1.predict(X)
    eval1 = evaluate_predictions(y, p1, class_names=[0, 1], task_name="binary")
    
    # Run 2
    m2 = train_model("decision_tree", X, y, task="binary", params={"max_depth": 5}, seed=42)
    p2 = m2.predict(X)
    eval2 = evaluate_predictions(y, p2, class_names=[0, 1], task_name="binary")
    
    assert np.array_equal(p1, p2), "Predictions differ between runs with seed 42!"
    assert eval1["accuracy"] == eval2["accuracy"]
    assert eval1["macro_f1"] == eval2["macro_f1"]

