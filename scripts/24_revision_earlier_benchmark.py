#!/usr/bin/env python3
"""Replay frozen case-level workflow and temporal validation evidence."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from sbomtrail.config import find_repository_root
from sbomtrail.revision.earlier_benchmark_replay import (
    replay_frozen_earlier_stages,
    write_earlier_stage_outputs,
)
from sbomtrail.revision.human_benchmark_replay import load_and_verify_benchmark_contract


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--config", type=Path, default=Path("configs/revision_v1/human_benchmarks.yaml")
    )
    parser.add_argument(
        "--registry", type=Path, default=Path("configs/revision_v1/generator_registry.yaml")
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/revision_v1/validation/earlier_stages"),
    )
    args = parser.parse_args()
    root = find_repository_root()
    config = args.config if args.config.is_absolute() else root / args.config
    registry = args.registry if args.registry.is_absolute() else root / args.registry
    output = args.output if args.output.is_absolute() else root / args.output
    contract = load_and_verify_benchmark_contract(root, config)
    workflow, temporal = replay_frozen_earlier_stages(contract, registry)
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    hashes = write_earlier_stage_outputs(
        output,
        workflow,
        temporal,
        contract=contract,
        registry_path=registry,
        code_commit=code_commit,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
