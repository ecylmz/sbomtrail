"""Materialize deterministic discovery tables from complete checkpoints."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.discovery_outputs import write_discovery_outputs


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config", type=Path, default=Path("configs/revision_v1/discovery_queries.yaml")
    )
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path("data/cache/github/revision-v1-discovery"),
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--output", type=Path, default=Path("data/processed/revision_v1/discovery")
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = load_discovery_config(args.config)
    hashes = write_discovery_outputs(
        destination=args.output,
        config=config,
        cache_root=args.cache,
        run_id=args.run_id,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
