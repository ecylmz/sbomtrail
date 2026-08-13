"""Materialize deterministic discovery tables from complete checkpoints."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from sbomtrail.revision.discovery import load_discovery_config, membership_diagnostics
from sbomtrail.revision.discovery_outputs import load_complete_checkpoints, write_discovery_outputs
from sbomtrail.revision.github_discovery import DiscoveryCheckpointStore


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config", type=Path, default=Path("configs/revision_v1/discovery_queries.yaml")
    )
    parser.add_argument(
        "--checkpoints",
        type=Path,
        default=Path("data/cache/github/revision-v1-discovery/checkpoints"),
    )
    parser.add_argument(
        "--output", type=Path, default=Path("data/processed/revision_v1/discovery")
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = load_discovery_config(args.config)
    store = DiscoveryCheckpointStore(args.checkpoints, config.sha256)
    queries = load_complete_checkpoints(config, store)
    memberships = [row for query in queries for row in query.memberships]
    diagnostics = membership_diagnostics(
        memberships,
        query_order=tuple(query.query_id for query in config.queries),
        channel_order=tuple(dict.fromkeys(query.channel for query in config.queries)),
    )
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    hashes = write_discovery_outputs(
        destination=args.output,
        config=config,
        queries=queries,
        diagnostics=diagnostics,
        code_commit=code_commit,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
