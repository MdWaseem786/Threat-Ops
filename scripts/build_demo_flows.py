"""Build data/demo/demo_flows.parquet from data/processed/cic_test.parquet."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detect import ThreatOpsDetector

TEST_PARQUET = Path("data/processed/cic_test.parquet")
OUT_PARQUET = Path("data/demo/demo_flows.parquet")
MULTI_MODEL = "models/cic_ids2017_best_model.joblib"
SEED = 42
BENIGN_CAP = 20_000
ATTACK_PER_CLASS_CAP = 1_500


def build_demo_flows() -> Path:
    detector = ThreatOpsDetector(MULTI_MODEL)
    feature_cols = list(detector.feature_cols)

    df = pd.read_parquet(TEST_PARQUET)
    rng = np.random.default_rng(SEED)

    parts = []
    for cls in sorted(df["Label"].unique()):
        cls_df = df[df["Label"] == cls]
        cap = BENIGN_CAP if cls == "BENIGN" else ATTACK_PER_CLASS_CAP
        if len(cls_df) > cap:
            idx = rng.choice(len(cls_df), size=cap, replace=False)
            idx.sort()
            cls_df = cls_df.iloc[idx]
        parts.append(cls_df)

    demo_df = pd.concat(parts, ignore_index=True)
    # Shuffle deterministically
    perm = rng.permutation(len(demo_df))
    demo_df = demo_df.iloc[perm].reset_index(drop=True)

    keep_cols = list(feature_cols) + ["Label"]
    if "Destination Port" in demo_df.columns:
        keep_cols.append("Destination Port")
    demo_df = demo_df[keep_cols]

    OUT_PARQUET.parent.mkdir(parents=True, exist_ok=True)
    demo_df.to_parquet(OUT_PARQUET, index=False)
    print(f"Wrote {len(demo_df):,} demo flows across {demo_df['Label'].nunique()} classes to {OUT_PARQUET}")
    return OUT_PARQUET


if __name__ == "__main__":
    build_demo_flows()
