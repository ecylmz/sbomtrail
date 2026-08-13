"""Build outcome-free population ledgers from pinned local-Git acquisitions."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from sbomtrail.revision.population_measurement import measure_population


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Measure complete pinned histories without retrieval, outcome analysis, "
            "or a feasibility decision."
        )
    )
    parser.add_argument(
        "--repository-snapshot",
        type=Path,
        default=Path("data/processed/revision_v1/repositories/repository_snapshot.parquet"),
    )
    parser.add_argument("--acquisition-summary", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, default=Path("data/cache/git/revision-v1"))
    parser.add_argument(
        "--methodology",
        type=Path,
        default=Path("configs/revision_v1/methodology.yaml"),
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=Path("configs/revision_v1/generator_registry.yaml"),
    )
    parser.add_argument(
        "--output-directory",
        type=Path,
        default=Path("data/processed/revision_v1/population-measurement"),
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--acquisition-code-commit",
        required=True,
        help="Exact code revision recorded by the approved acquisition run.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    outputs = measure_population(
        repository_snapshot=args.repository_snapshot,
        acquisition_summary=args.acquisition_summary,
        cache_root=args.cache_root,
        methodology_path=args.methodology,
        registry_path=args.registry,
        output_directory=args.output_directory,
        run_id=args.run_id,
        code_commit=code_commit,
        acquisition_code_commit=args.acquisition_code_commit,
    )
    print(
        json.dumps(
            {
                "mode": "OUTCOME_FREE_POPULATION_MEASUREMENT",
                "feasibility_decision_computed": False,
                "workflow_ledger": str(outputs.workflow_ledger),
                "pair_ledger": str(outputs.pair_ledger),
                "stage_counts": str(outputs.stage_counts),
                "manifest": str(outputs.manifest),
                "output_sha256": outputs.output_sha256,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
