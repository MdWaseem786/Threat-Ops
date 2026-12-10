"""Immutable event model passed to the simulated policy engine."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: float
    row_id: int
    src_ip: str
    predicted_class: str
    score: float
    severity: str
    is_attack: bool
    input_quality: str
    simulated: bool = True
    actual_class: str = ""
    source_pool: str = ""
    run_id: str = ""
