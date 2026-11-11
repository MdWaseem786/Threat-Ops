import os
import yaml
from pathlib import Path
from typing import Any, Dict

def load_config(config_path: str = "config.yaml") -> Dict[str, Any]:
    """Loads configuration from YAML file."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found at: {config_path}")
    with open(path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)
    return config

def get_dataset_config(dataset_name: str, config_path: str = "config.yaml") -> Dict[str, Any]:
    """Retrieves dataset-specific configuration block."""
    cfg = load_config(config_path)
    datasets = cfg.get("datasets", {})
    if dataset_name not in datasets:
        raise KeyError(f"Dataset '{dataset_name}' not found in configuration. Available: {list(datasets.keys())}")
    return datasets[dataset_name]

