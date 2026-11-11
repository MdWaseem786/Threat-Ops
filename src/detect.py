import os
from pathlib import Path
from typing import Dict, Any, Union, List, Optional
import numpy as np
import pandas as pd
import joblib

SEVERITY_MAP = {
    "BENIGN": "NONE",
    "Normal": "NONE",
    "Heartbleed": "CRITICAL",
    "Infiltration": "CRITICAL",
    "Bot": "HIGH",
    "Web Attack": "HIGH",
    "DDoS": "HIGH",
    "DoS Hulk": "HIGH",
    "DoS GoldenEye": "HIGH",
    "PortScan": "MEDIUM",
    "FTP-Patator": "MEDIUM",
    "SSH-Patator": "MEDIUM",
    "DoS slowloris": "MEDIUM",
    "DoS Slowhttptest": "MEDIUM",
    # UNSW classes
    "Exploits": "CRITICAL",
    "Backdoor": "CRITICAL",
    "Worms": "CRITICAL",
    "Shellcode": "CRITICAL",
    "Analysis": "HIGH",
    "Generic": "HIGH",
    "Fuzzers": "MEDIUM",
    "Reconnaissance": "MEDIUM",
    "DoS": "HIGH"
}

class ThreatOpsDetector:
    """Production-ready detection interface with versioned artifact loading."""
    
    def __init__(self, artifact_path: str = "models/cic_ids2017_best_model.joblib"):
        self.artifact_path = Path(artifact_path)
        self.is_loaded = False
        self.model = None
        self.scaler = None
        self.feature_cols = []
        self.class_names = []
        self.metadata = {}
        if self.artifact_path.is_file():
            self.load(str(self.artifact_path))
            
    def load(self, path: str):
        bundle = joblib.load(path)
        self.model = bundle["model"]
        self.scaler = bundle["scaler"]
        self.feature_cols = bundle["feature_cols"]
        self.class_names = bundle["class_names"]
        self.metadata = bundle.get("metadata", {})
        self.is_loaded = True
        
    def _calculate_severity(self, predicted_class: str, is_attack: int, confidence: float) -> str:
        if is_attack == 0 or predicted_class in ["BENIGN", "Normal"]:
            return "NONE"
        base_sev = SEVERITY_MAP.get(predicted_class, "MEDIUM")
        if confidence < 0.60:
            return "LOW"
        return base_sev

    def predict(self, record: Union[Dict[str, Any], pd.DataFrame, pd.Series]) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        """
        Stable prediction interface:
        predict(record) -> {predicted_class, is_attack, confidence, severity}
        Gracefully handles missing or extra columns.
        """
        if not self.is_loaded:
            raise RuntimeError(f"Detector model is not loaded from {self.artifact_path}")
            
        single_input = False
        if isinstance(record, dict):
            single_input = True
            df = pd.DataFrame([record])
        elif isinstance(record, pd.Series):
            single_input = True
            df = pd.DataFrame([record.to_dict()])
        elif isinstance(record, pd.DataFrame):
            df = record.copy()
        else:
            raise TypeError(f"Unsupported record type: {type(record)}")
            
        row_ids = df["row_id"].tolist() if "row_id" in df.columns else list(range(len(df)))
        
        # Align features: fill missing with 0.0, ignore extra
        aligned_df = pd.DataFrame(index=df.index)
        for col in self.feature_cols:
            if col in df.columns:
                aligned_df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)
            else:
                aligned_df[col] = 0.0
                
        # Scale features
        X = self.scaler.transform(aligned_df[self.feature_cols].values)
        
        # Predict
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(X)
            pred_indices = np.argmax(probs, axis=1)
            confidences = np.max(probs, axis=1)
        else:
            preds = self.model.predict(X)
            pred_indices = preds
            confidences = np.ones(len(preds), dtype=float)
            
        results = []
        for i in range(len(df)):
            idx = pred_indices[i]
            # Handle binary vs multiclass label mapping
            if isinstance(idx, (int, np.integer)) and idx < len(self.class_names):
                pred_label = self.class_names[idx]
            else:
                pred_label = str(idx)
                
            is_attack = 0 if pred_label in ["BENIGN", "Normal", "0"] else 1
            conf = float(confidences[i])
            sev = self._calculate_severity(pred_label, is_attack, conf)
            
            res = {
                "row_id": row_ids[i],
                "predicted_class": pred_label,
                "is_attack": int(is_attack),
                "confidence": round(conf, 4),
                "severity": sev
            }
            results.append(res)
            
        return results[0] if single_input else results

_DEFAULT_DETECTOR = None

def predict(record: Union[Dict[str, Any], pd.DataFrame, pd.Series], model_path: str = "models/cic_ids2017_best_model.joblib") -> Union[Dict[str, Any], List[Dict[str, Any]]]:
    """Module-level stable predict function."""
    global _DEFAULT_DETECTOR
    if _DEFAULT_DETECTOR is None or str(_DEFAULT_DETECTOR.artifact_path) != model_path:
        _DEFAULT_DETECTOR = ThreatOpsDetector(model_path)
    return _DEFAULT_DETECTOR.predict(record)

