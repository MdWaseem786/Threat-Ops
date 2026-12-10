"""Replay cached v1 test scores through simulated prevention decisions."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.config import load_config
from src.pipeline import run_replay


def main() -> None:
    config = load_config()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--n", type=int, default=50000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--scenario", default="mixed")
    parser.add_argument("--mode", default="dry-run")
    args = parser.parse_args()
    if args.mode != "dry-run":
        parser.error("only --mode dry-run is supported")
    if args.scenario != "mixed" and not args.scenario.startswith("burst:"):
        parser.error("--scenario must be mixed or burst:<class>")
    if args.n <= 0:
        parser.error("--n must be positive")
    result = run_replay(args.n, args.seed, args.scenario, config_path="config.yaml")
    print(f"Simulated events: {result['events']:,}")
    print(f"Would-block actions recorded: {len(result['enforcer'].would_block):,}")
    print(f"Peak simulated blocklist size: {result['peak_blocks']:,}")
    print("Audit: logs/audit.jsonl (append-only)")


if __name__ == "__main__":
    main()
