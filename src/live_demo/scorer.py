"""Micro-batch scorer using guarded_predict_many on the frozen v1 CIC models."""
from typing import Any, Dict, List

from src.detect import ThreatOpsDetector
from src.guarded_detect import guarded_predict_many

BINARY_MODEL_PATH = "models/cic_ids2017_binary_model.joblib"
MULTICLASS_MODEL_PATH = "models/cic_ids2017_best_model.joblib"


class LiveScorer:
    """Scores flow micro-batches via guarded_predict_many on v1 binary + multiclass models."""

    def __init__(
        self,
        operating_threshold: float,
        binary_model_path: str = BINARY_MODEL_PATH,
        multiclass_model_path: str = MULTICLASS_MODEL_PATH,
    ):
        self.operating_threshold = float(operating_threshold)
        self.binary_model_path = binary_model_path
        self.multiclass_model_path = multiclass_model_path
        self._det = ThreatOpsDetector(multiclass_model_path)
        if not self._det.is_loaded:
            raise RuntimeError(f"Failed to load multiclass model from {multiclass_model_path}")
        self.feature_cols = list(self._det.feature_cols)

    def score_batch(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not items:
            return []

        model_records = [
            {col: it["record"][col] for col in self.feature_cols if col in it["record"]}
            for it in items
        ]
        bin_results = guarded_predict_many(
            model_records, allow_missing=False, model_path=self.binary_model_path
        )
        multi_results = guarded_predict_many(
            model_records, allow_missing=False, model_path=self.multiclass_model_path
        )

        scored: List[Dict[str, Any]] = []
        for item, b_res, m_res in zip(items, bin_results, multi_results):
            if not b_res.get("ok", False) or not m_res.get("ok", False):
                err = b_res.get("error") or m_res.get("error") or "invalid record"
                scored.append({
                    **item,
                    "ok": False,
                    "error": err,
                    "score": 0.0,
                    "is_attack": False,
                    "label": "INVALID",
                    "verdict": "invalid",
                })
                continue

            if b_res["predicted_class"] == "ATTACK":
                bin_score = float(b_res["confidence"])
            else:
                bin_score = round(max(0.0, 1.0 - float(b_res["confidence"])), 4)

            is_attack = bin_score >= self.operating_threshold
            multi_cls = str(m_res["predicted_class"])
            if is_attack:
                label = "Suspicious (unclassified)" if multi_cls == "BENIGN" else multi_cls
                verdict = "attack"
            else:
                label = "BENIGN"
                verdict = "normal"

            scored.append({
                "src_ip": item["src_ip"],
                "simulated": item.get("simulated", False),
                "true_label": item.get("true_label", ""),
                "dst_port": item.get("dst_port", 0),
                "ok": True,
                "score": bin_score,
                "is_attack": is_attack,
                "label": label,
                "verdict": verdict,
            })
        return scored
