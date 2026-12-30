"""Micro-batch scorer using guarded_predict_many on the frozen v1 CIC models."""
from typing import Any, Dict, List

from src.detect import ThreatOpsDetector
from src.guarded_detect import guarded_predict_many

BINARY_MODEL_PATH = "models/cic_ids2017_binary_model.joblib"
MULTICLASS_MODEL_PATH = "models/cic_ids2017_best_model.joblib"


class LiveScorer:
    """Scores flow micro-batches via guarded_predict_many on v1 binary + multiclass models.

    Isolation Forest is intentionally NOT enabled in this runtime.
    """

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
            rec = item["record"]
            raw_proto = rec.get("Protocol")
            protocol = str(raw_proto) if raw_proto not in (None, "") else None
            raw_sport = rec.get("Source Port")
            src_port = int(raw_sport) if raw_sport not in (None, "") else None
            dst_port = int(rec.get("Destination Port", item.get("dst_port", 0)) or 0)
            dst_label = str(item.get("dst_label", "ThreatOps monitor"))
            launched_from = str(item.get("launched_from", "browser"))
            simulated = bool(item.get("simulated", False))

            if not b_res.get("ok", False) or not m_res.get("ok", False):
                err = b_res.get("error") or m_res.get("error") or "invalid record"
                issues = list(b_res.get("issues", [])) or [err]
                scored.append({
                    "src_ip": item["src_ip"],
                    "src_port": src_port,
                    "dst_label": dst_label,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "launched_from": launched_from,
                    "simulated": simulated,
                    "true_label": item.get("true_label", ""),
                    "ok": False,
                    "error": err,
                    "bin_score": 0.0,
                    "threshold": self.operating_threshold,
                    "rf_label": None,
                    "final_label": "INVALID",
                    "score": 0.0,
                    "is_attack": False,
                    "label": "INVALID",
                    "verdict": "invalid",
                    "input_quality": "invalid",
                    "issues": issues,
                })
                continue

            if b_res["predicted_class"] == "ATTACK":
                bin_score = float(b_res["confidence"])
            else:
                bin_score = round(max(0.0, 1.0 - float(b_res["confidence"])), 4)

            is_degraded = (
                b_res.get("input_quality") == "degraded"
                or m_res.get("input_quality") == "degraded"
            )
            issues = list(dict.fromkeys(list(b_res.get("issues", [])) + list(m_res.get("issues", []))))
            input_quality = "degraded" if is_degraded else "ok"

            is_attack = bin_score >= self.operating_threshold
            rf_label = str(m_res["predicted_class"])
            if is_attack:
                final_label = "Suspicious (unclassified)" if rf_label == "BENIGN" else rf_label
                verdict = "attack"
            else:
                final_label = "BENIGN"
                verdict = "normal"

            scored.append({
                "src_ip": item["src_ip"],
                "src_port": src_port,
                "dst_label": dst_label,
                "dst_port": dst_port,
                "protocol": protocol,
                "launched_from": launched_from,
                "simulated": simulated,
                "true_label": item.get("true_label", ""),
                "ok": True,
                "bin_score": bin_score,
                "threshold": self.operating_threshold,
                "rf_label": rf_label,
                "final_label": final_label,
                "score": bin_score,
                "is_attack": is_attack,
                "label": final_label,
                "verdict": verdict,
                "input_quality": input_quality,
                "issues": issues,
            })
        return scored
