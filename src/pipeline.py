"""Batch scoring and simulated prevention replay pipeline."""

from ipaddress import ip_address, ip_network
from typing import Any, Dict, Iterable, List, Tuple

import joblib
import numpy as np
import pandas as pd

from src.config import load_config
from src.prevention.allowlist import Allowlist
from src.prevention.audit import AuditLog
from src.prevention.blocklist import SimulatedBlocklist
from src.prevention.engine import PreventionEngine
from src.prevention.enforcer import DryRunEnforcer
from src.prevention.events import Event
from src.prevention.policy import PreventionPolicy


BINARY_MODEL = "models/cic_ids2017_binary_model.joblib"
MULTICLASS_MODEL = "models/cic_ids2017_best_model.joblib"
TEST_PARQUET = "data/processed/cic_test.parquet"


def create_engine(config: Dict[str, Any], audit_path: str = "logs/audit.jsonl") -> PreventionEngine:
    return PreventionEngine(
        PreventionPolicy.from_config(config), Allowlist(config),
        SimulatedBlocklist(config), AuditLog(audit_path), DryRunEnforcer(),
    )


def _pool(cidr: str, size: int) -> List[str]:
    network = ip_network(cidr)
    allowed = [ip_network(value) for value in (
        "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
    )]
    if network.version != 4 or not any(network.subnet_of(item) for item in allowed):
        raise ValueError("Simulated source pools must use documentation ranges")
    return [f"SIMULATED:{ip}" for ip in list(network.hosts())[:size]]


def _source_pools(config: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    values = config["prevention"]
    benign = _pool(values["benign_source_cidr"], int(values["benign_source_count"]))
    attacker_networks = values["attacker_source_cidrs"]
    attackers: List[str] = []
    for cidr in attacker_networks:
        remaining = int(values["attacker_source_count"]) - len(attackers)
        if remaining <= 0:
            break
        attackers.extend(_pool(cidr, remaining))
    if not benign or not attackers:
        raise ValueError("Configured simulated source pools must be non-empty")
    return benign, attackers


def select_replay_rows(test_df: pd.DataFrame, n: int, seed: int, scenario: str,
                       config: Dict[str, Any]) -> pd.DataFrame:
    if n <= 0:
        raise ValueError("--n must be positive")
    if scenario == "mixed":
        selected = test_df.sample(n=min(n, len(test_df)), random_state=seed)
        return selected.sort_values("row_id", kind="stable").reset_index(drop=True)
    if not scenario.startswith("burst:") or not scenario.split(":", 1)[1]:
        raise ValueError("scenario must be 'mixed' or 'burst:<class>'")
    attack_class = scenario.split(":", 1)[1]
    target = test_df[test_df["Label"] == attack_class]
    if target.empty:
        raise ValueError(f"No test flows for burst class {attack_class!r}")
    values = config["prevention"]
    burst_n = min(int(values["burst_size"]), n, len(target))
    chosen = target.sample(n=burst_n, random_state=seed)
    background = test_df.drop(index=chosen.index)
    background_n = min(max(0, n - burst_n), len(background))
    if background_n:
        background = background.sample(n=background_n, random_state=seed + 1)
        background = background.sort_values("row_id", kind="stable")
    position = min(len(background) // 2, len(background))
    parts = [background.iloc[:position], chosen.sort_values("row_id", kind="stable"),
             background.iloc[position:]]
    return pd.concat(parts, ignore_index=True)


def _score_batch(frame: pd.DataFrame, config: Dict[str, Any]) -> Tuple[np.ndarray, List[str]]:
    binary = joblib.load(BINARY_MODEL)
    multiclass = joblib.load(MULTICLASS_MODEL)
    binary_features = binary["feature_cols"]
    multiclass_features = multiclass["feature_cols"]
    binary_x = binary["scaler"].transform(frame[binary_features].to_numpy())
    multiclass_x = multiclass["scaler"].transform(frame[multiclass_features].to_numpy())
    binary_classes = list(binary["model"].classes_)
    if 1 not in binary_classes:
        raise ValueError("Binary model has no positive class")
    scores = binary["model"].predict_proba(binary_x)[:, binary_classes.index(1)]
    class_names = multiclass["class_names"]
    class_indices = multiclass["model"].predict_proba(multiclass_x).argmax(axis=1)
    model_classes = list(multiclass["model"].classes_)
    predicted = [str(class_names[int(model_classes[i])]) for i in class_indices]
    return np.asarray(scores, dtype=float), predicted


def source_assignments(labels: Iterable[str], seed: int, config: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    values = config["prevention"]
    benign_pool, attacker_pool = _source_pools(config)
    rng = np.random.default_rng(seed)
    misroute = float(values["benign_misroute_fraction"])
    ips: List[str] = []
    groups: List[str] = []
    for label in labels:
        actual_attack = label != "BENIGN"
        correct_pool = "attacker" if actual_attack else "benign"
        use_other = bool(rng.random() < misroute)
        group = ("benign" if correct_pool == "attacker" else "attacker") if use_other else correct_pool
        pool = attacker_pool if group == "attacker" else benign_pool
        ips.append(pool[int(rng.integers(0, len(pool)))])
        groups.append(group)
    documented = tuple(ip_network(value) for value in (
        "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
    ))
    if any(not any(ip_address(value.removeprefix("SIMULATED:")) in net for net in documented) for value in ips):
        raise ValueError("Generated source address escaped documentation ranges")
    return ips, groups


def replay_frame(frame: pd.DataFrame, seed: int, scenario: str = "mixed",
                 config: Dict[str, Any] = None, audit_path: str = "logs/audit.jsonl") -> Dict[str, Any]:
    config = config or load_config()
    scores, predicted_classes = _score_batch(frame, config)
    ips, source_groups = source_assignments(frame["Label"].tolist(), seed, config)
    policy = PreventionPolicy.from_config(config)
    engine = create_engine(config, audit_path)
    run_id = f"seed-{seed}-n-{len(frame)}-{scenario}"
    decisions = []
    for index, (_, row) in enumerate(frame.iterrows()):
        score = float(scores[index])
        severity = policy.severity_for_score(score)
        event = Event(
            event_id=f"{run_id}-{index:06d}", timestamp=float(index),
            row_id=int(row["row_id"]), src_ip=ips[index],
            predicted_class=predicted_classes[index], score=score,
            severity=severity, is_attack=score >= policy.high_score_min,
            input_quality="ok", simulated=True, actual_class=str(row["Label"]),
            source_pool=source_groups[index], run_id=run_id,
        )
        decisions.append(engine.handle(event))
    return {"events": len(frame), "decisions": decisions,
            "peak_blocks": engine.peak_blocks, "enforcer": engine.enforcer}


def run_replay(n: int, seed: int, scenario: str = "mixed",
               config_path: str = "config.yaml", audit_path: str = "logs/audit.jsonl") -> Dict[str, Any]:
    config = load_config(config_path)
    test_df = pd.read_parquet(TEST_PARQUET)
    frame = select_replay_rows(test_df, n, seed, scenario, config)
    return replay_frame(frame, seed, scenario, config, audit_path)
