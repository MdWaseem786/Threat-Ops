"""Config-backed severity bands and block eligibility."""

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class PreventionPolicy:
    alert_score_min: float
    medium_score_min: float
    high_score_min: float
    alert_window_seconds: float
    alerts_to_block: int
    high_confidence_shortcut: float
    version: str

    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> "PreventionPolicy":
        values = config["prevention"]
        return cls(
            alert_score_min=float(values["alert_score_min"]),
            medium_score_min=float(values["medium_score_min"]),
            high_score_min=float(config["prototype"]["operating_threshold"]),
            alert_window_seconds=float(values["alert_window_seconds"]),
            alerts_to_block=int(values["alerts_to_block"]),
            high_confidence_shortcut=float(values["high_confidence_shortcut"]),
            version=str(values["policy_version"]),
        )

    def severity_for_score(self, score: float) -> str:
        if score >= self.high_score_min:
            return "HIGH"
        if score >= self.medium_score_min:
            return "MEDIUM"
        if score >= self.alert_score_min:
            return "LOW"
        return "NONE"

    def is_alert(self, score: float) -> bool:
        return score >= self.alert_score_min

    def is_block_eligible(self, score: float, severity: str) -> bool:
        return severity in ("MEDIUM", "HIGH")

    def meets_single_alert_shortcut(self, score: float, severity: str) -> bool:
        return severity == "HIGH" and score >= self.high_confidence_shortcut
