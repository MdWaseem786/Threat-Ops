"""Pure logic for replaying pre-scored CIC test flows as a stream.

This module has no Streamlit dependency and never writes to project artifacts.
"""
import re
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd

from src.app_helpers import score_replay_batch


def _band_lower_bound(severity_bands: List[Dict[str, str]], level: str) -> float:
    """Read a severity band's lower score boundary from the B6 report text."""
    for band in severity_bands:
        if band.get("level") == level:
            values = re.findall(r"\d+(?:\.\d+)?", band.get("rule", ""))
            if values:
                return float(values[0])
    raise ValueError(f"B6 {level} severity band is unavailable or unreadable.")


def score_test_split(
    test_df: pd.DataFrame,
    binary_bundle: Dict[str, Any],
    multiclass_detector: Any,
    threshold: float,
    severity_bands: List[Dict[str, str]],
) -> pd.DataFrame:
    """Score the full test split in batch and attach B6 severity labels."""
    if not severity_bands:
        raise ValueError("B6 severity bands are unavailable.")
    scored = score_replay_batch(
        test_df,
        bin_bundle=binary_bundle,
        multi_detector=multiclass_detector,
        threshold=threshold,
    )
    scores = scored["score"].to_numpy(dtype=float)
    low_floor = _band_lower_bound(severity_bands, "LOW")
    medium_floor = _band_lower_bound(severity_bands, "MEDIUM")
    scored["severity"] = np.select(
        [scores >= threshold, scores >= medium_floor, scores >= low_floor],
        ["HIGH", "MEDIUM", "LOW"],
        default="NONE",
    )
    return scored


def create_monitor_state(
    scored_df: pd.DataFrame,
    background_mode: str,
    seed: int,
) -> Dict[str, Any]:
    """Create a fresh stream order and counters from cached test predictions."""
    labels = scored_df["true_label"].astype(str).to_numpy()
    benign_idx = np.flatnonzero(labels == "BENIGN")
    attack_idx = np.flatnonzero(labels != "BENIGN")
    if not len(benign_idx):
        raise ValueError("The test split has no BENIGN flows.")

    rng = np.random.default_rng(seed)
    if background_mode == "benign only":
        background_idx = rng.permutation(benign_idx)
    elif background_mode == "99/1 mixed":
        n_attack = min(len(attack_idx), len(benign_idx) // 99)
        if n_attack < 1:
            raise ValueError("The test split is too small to build a 99/1 background.")
        n_benign = n_attack * 99
        selected_benign = rng.choice(benign_idx, size=n_benign, replace=False)
        selected_attack = rng.choice(attack_idx, size=n_attack, replace=False)
        background_idx = rng.permutation(np.concatenate((selected_benign, selected_attack)))
    else:
        raise ValueError(f"Unsupported background mode: {background_mode}")

    return {
        "status": "running",
        "background_mode": background_mode,
        "seed": int(seed),
        "background_indices": background_idx.astype(np.int32).tolist(),
        "background_cursor": 0,
        "attack_queue": [],
        "attack_cursor": 0,
        "attacks": [],
        "next_attack_id": 1,
        "flows_processed": 0,
        "alerts": 0,
        "attacks_launched": 0,
        "attacks_caught": 0,
        "attacks_missed": 0,
        "false_alerts": 0,
        "benign_processed": 0,
        "simulated_seconds": 0.0,
        "flow_budget": 0.0,
        "feed": [],
    }


def queue_attack(
    state: Dict[str, Any],
    scored_df: pd.DataFrame,
    attack_class: str,
    burst_length: int,
) -> Dict[str, Any]:
    """Queue a seeded attack burst so it is consumed at the next stream step."""
    if state.get("status") != "running":
        raise ValueError("The monitor must be running to launch an attack.")
    available = np.flatnonzero(scored_df["true_label"].astype(str).to_numpy() == attack_class)
    if not len(available):
        raise ValueError(f"No test flows are available for {attack_class}.")
    count = min(max(1, int(burst_length)), len(available))
    launch_num = len(state["attacks"])
    rng = np.random.default_rng(int(state["seed"]) + launch_num + 1)
    indices = rng.choice(available, size=count, replace=False).astype(int).tolist()
    attack_id = int(state["next_attack_id"])
    state["next_attack_id"] = attack_id + 1
    attack = {
        "attack_id": attack_id,
        "attack_class": str(attack_class),
        "flows_launched": count,
        "flows_processed": 0,
        "flows_until_first_alert": None,
        "status": "queued",
    }
    state["attacks"].append(attack)
    state["attacks_launched"] += count

    # New launches take priority over any remaining burst rows and start next.
    remaining = state["attack_queue"][state["attack_cursor"] :]
    state["attack_queue"] = [
        {"attack_id": attack_id, "row_index": row_index}
        for row_index in indices
    ] + remaining
    state["attack_cursor"] = 0
    return attack


def _format_simulated_time(seconds: float) -> str:
    whole_seconds = int(seconds)
    tenths = int((seconds - whole_seconds) * 10)
    hours, remainder = divmod(whole_seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}.{tenths}"


def advance_monitor(
    state: Dict[str, Any],
    scored_df: pd.DataFrame,
    speed: int,
    interval_seconds: float = 0.25,
) -> Dict[str, Any]:
    """Advance by one UI timer interval, consuming cached scored rows only."""
    if state.get("status") != "running":
        return state
    safe_speed = min(200, max(5, int(speed)))
    state["flow_budget"] += safe_speed * float(interval_seconds)
    due = int(state["flow_budget"])
    state["flow_budget"] -= due

    for _ in range(due):
        attack_item: Optional[Dict[str, int]] = None
        if state["attack_cursor"] < len(state["attack_queue"]):
            attack_item = state["attack_queue"][state["attack_cursor"]]
            state["attack_cursor"] += 1
            row_index = int(attack_item["row_index"])
        elif state["background_cursor"] < len(state["background_indices"]):
            row_index = int(state["background_indices"][state["background_cursor"]])
            state["background_cursor"] += 1
        else:
            state["status"] = "completed"
            break

        row = scored_df.iloc[row_index]
        alert = bool(row["_is_alert"])
        is_attack = str(row["true_label"]) != "BENIGN"
        state["flows_processed"] += 1
        state["simulated_seconds"] += 1.0 / safe_speed
        if alert:
            state["alerts"] += 1
        if is_attack:
            if attack_item is None:
                # In mixed mode, attack rows are part of the selected background
                # stream rather than a button-launched burst.
                state["attacks_launched"] += 1
            if alert:
                state["attacks_caught"] += 1
            else:
                state["attacks_missed"] += 1
        else:
            state["benign_processed"] += 1
            if alert:
                state["false_alerts"] += 1

        if attack_item is not None:
            attack = next(
                item for item in state["attacks"]
                if item["attack_id"] == attack_item["attack_id"]
            )
            attack["status"] = "running"
            attack["flows_processed"] += 1
            if alert and attack["flows_until_first_alert"] is None:
                attack["flows_until_first_alert"] = attack["flows_processed"]
            if attack["flows_processed"] >= attack["flows_launched"]:
                attack["status"] = "alerted" if attack["flows_until_first_alert"] is not None else "no alert"

        event = {
            "simulated_time": _format_simulated_time(state["simulated_seconds"]),
            "true_label": str(row["true_label"]),
            "predicted_class": str(row["predicted"]),
            "score": float(row["score"]),
            "severity": str(row["severity"]),
            "alert": "Yes" if alert else "No",
        }
        if attack_item is not None:
            event["attack_id"] = attack_item["attack_id"]
        state["feed"].append(event)

    if (
        state["background_cursor"] >= len(state["background_indices"])
        and state["attack_cursor"] >= len(state["attack_queue"])
    ):
        state["status"] = "completed"
    state["feed"] = state["feed"][-30:]
    return state


def monitor_counters(state: Dict[str, Any]) -> Dict[str, float]:
    """Return display counters from the current in-memory monitor state."""
    benign = int(state.get("benign_processed", 0))
    false_alerts = int(state.get("false_alerts", 0))
    false_per_10k = false_alerts / benign * 10_000.0 if benign else 0.0
    return {
        "flows_processed": int(state.get("flows_processed", 0)),
        "alerts": int(state.get("alerts", 0)),
        "attacks_launched": int(state.get("attacks_launched", 0)),
        "attacks_caught": int(state.get("attacks_caught", 0)),
        "attacks_missed": int(state.get("attacks_missed", 0)),
        "false_alerts": false_alerts,
        "false_alerts_per_10k_benign": float(false_per_10k),
    }
