"""Materialize tables only after strict schema-v4 run and receipt replay."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.discovery_outputs import (
    write_discovery_outputs,
    write_static_discovery_intermediate,
)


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
    parser.add_argument("--composite-manifest", type=Path)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument(
        "--static-intermediate",
        action="store_true",
        help="write only authenticated static memberships; never final results",
    )
    parser.add_argument("--output", type=Path, default=Path("data/processed/revision_v1/discovery"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = load_discovery_config(args.config)
    if args.static_intermediate:
        if args.composite_manifest or args.evidence_root:
            raise SystemExit("static intermediate and composite arguments are exclusive")
        hashes = write_static_discovery_intermediate(
            destination=args.output,
            config=config,
            cache_root=args.cache,
            run_id=args.run_id,
        )
    else:
        if args.composite_manifest is None or args.evidence_root is None:
            raise SystemExit("final outputs require --composite-manifest and --evidence-root")
        hashes = write_discovery_outputs(
            destination=args.output,
            config=config,
            cache_root=args.cache,
            run_id=args.run_id,
            composite_manifest=args.composite_manifest,
            evidence_root=args.evidence_root,
        )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
