"""Materialize credential-free diagnostics through the shared strict validator."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.discovery_run_diagnostics import (
    inspect_discovery_cache,
    write_discovery_run_diagnostics,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("configs/revision_v1/discovery_queries.yaml"),
    )
    parser.add_argument(
        "--cache",
        type=Path,
        default=Path("data/cache/github/revision-v1-discovery"),
    )
    parser.add_argument("--run-id")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/revision_v1/discovery-diagnostics"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = load_discovery_config(args.config)
    diagnostics = inspect_discovery_cache(config=config, cache_root=args.cache, run_id=args.run_id)
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    hashes = write_discovery_run_diagnostics(
        destination=args.output,
        diagnostics=diagnostics,
        code_commit=code_commit,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0 if diagnostics.complete else 2


if __name__ == "__main__":
    raise SystemExit(main())
