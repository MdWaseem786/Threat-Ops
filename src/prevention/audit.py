"""Append-only JSONL decisions; the sole file output of the prevention package."""

import json
from pathlib import Path
from typing import Any, Dict

from .events import Event


class AuditLog:
    def __init__(self, path: str = "logs/audit.jsonl"):
        if Path(path).as_posix() != "logs/audit.jsonl":
            raise ValueError("Audit output is restricted to logs/audit.jsonl")
        self.path = Path(path)

    def append(self, event: Event, action: str, reason: str, policy_version: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        record: Dict[str, Any] = {
            "timestamp": event.timestamp,
            "event_id": event.event_id,
            "row_id": event.row_id,
            "src_ip": event.src_ip,
            "simulated": True,
            "predicted_class": event.predicted_class,
            "score": event.score,
            "severity": event.severity,
            "is_attack": event.is_attack,
            "input_quality": event.input_quality,
            "action": action,
            "reason": reason,
            "mode": "dry-run",
            "policy_version": policy_version,
            "actual_class": event.actual_class,
            "source_pool": event.source_pool,
            "run_id": event.run_id,
        }
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n")
