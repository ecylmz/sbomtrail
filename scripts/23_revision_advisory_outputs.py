"""Build deterministic advisory evidence tables from frozen local archives."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from sbomtrail.revision.advisory import load_advisory_policy
from sbomtrail.revision.advisory_outputs import (
    build_advisory_output_bundle,
    load_frozen_advisory_archives,
    write_advisory_outputs,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-sources", type=Path, default=Path("data_sources.yaml"))
    parser.add_argument(
        "--methodology",
        type=Path,
        default=Path("configs/revision_v1/methodology.yaml"),
    )
    parser.add_argument(
        "--ledger-contract",
        type=Path,
        default=Path("configs/revision_v1/evidence_ledger.yaml"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/revision_v1/advisory"),
    )
    parser.add_argument("--run-id", default="revision-v1-frozen-advisory")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    archives = load_frozen_advisory_archives(args.data_sources)
    bundle = build_advisory_output_bundle(
        archives,
        policy=load_advisory_policy(args.methodology),
    )
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    hashes = write_advisory_outputs(
        destination=args.output,
        bundle=bundle,
        run_id=args.run_id,
        code_commit=code_commit,
        data_sources_config=args.data_sources,
        methodology_config=args.methodology,
        ledger_config=args.ledger_contract,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
