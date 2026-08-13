"""Materialize a complete Git acquisition run as sanitized public evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sbomtrail.revision.acquisition_evidence import materialize_acquisition_evidence


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--repository-snapshot",
        type=Path,
        default=Path("data/processed/revision_v1/repositories/repository_snapshot.parquet"),
    )
    parser.add_argument(
        "--methodology",
        type=Path,
        default=Path("configs/revision_v1/methodology.yaml"),
    )
    parser.add_argument(
        "--cache-root",
        type=Path,
        default=Path("data/cache/git/revision-v1"),
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/revision_v1/git-acquisition-evidence"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary_path = args.cache_root / "runs" / args.run_id / "summary.json"
    hashes = materialize_acquisition_evidence(
        repository_snapshot_path=args.repository_snapshot,
        methodology_path=args.methodology,
        cache_root=args.cache_root,
        summary_path=summary_path,
        output_directory=args.output,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
