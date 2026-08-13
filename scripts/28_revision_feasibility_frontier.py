"""Enumerate the frozen outcome-free revised feasibility grid."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from sbomtrail.revision.feasibility_frontier import build_feasibility_frontier


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Aggregate revised measurement availability across every frozen frontier "
            "specification without treatment, remediation, or outcome data."
        )
    )
    parser.add_argument(
        "--frontier-config",
        type=Path,
        default=Path("configs/revision_v1/feasibility_frontier.yaml"),
    )
    parser.add_argument(
        "--population-ledger",
        type=Path,
        default=Path(
            "data/processed/revision_v1/population-measurement/"
            "repository_ecosystem_ledger.parquet"
        ),
    )
    parser.add_argument(
        "--population-manifest",
        type=Path,
        default=Path(
            "data/processed/revision_v1/population-measurement/measurement_manifest.json"
        ),
    )
    parser.add_argument(
        "--advisory-entries",
        type=Path,
        default=Path("data/processed/revision_v1/advisory/advisory_entries.parquet"),
    )
    parser.add_argument(
        "--advisory-summary",
        type=Path,
        default=Path("data/processed/revision_v1/advisory/advisory_source_summary.parquet"),
    )
    parser.add_argument(
        "--advisory-manifest",
        type=Path,
        default=Path("data/processed/revision_v1/advisory/manifest.json"),
    )
    parser.add_argument(
        "--discovery-diagnostic",
        type=Path,
        default=Path(
            "data/processed/revision_v1/discovery-diagnostics/"
            "discovery_diagnostic_summary.json"
        ),
    )
    parser.add_argument(
        "--discovery-manifest",
        type=Path,
        default=Path(
            "data/processed/revision_v1/discovery-diagnostics/diagnostic_manifest.json"
        ),
    )
    parser.add_argument(
        "--nominal-pool",
        type=Path,
        help=(
            "Optional exact GitHub-100k repository/ecosystem pair table. If omitted, "
            "pool screens remain INDETERMINATE_MEASUREMENT."
        ),
    )
    parser.add_argument(
        "--nominal-pool-manifest",
        type=Path,
        help="Required hash manifest whenever --nominal-pool is supplied.",
    )
    parser.add_argument(
        "--output-directory",
        type=Path,
        default=Path("data/processed/revision_v1/feasibility-frontier"),
    )
    parser.add_argument("--run-id", required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    outputs = build_feasibility_frontier(
        frontier_config=args.frontier_config,
        population_ledger=args.population_ledger,
        population_manifest=args.population_manifest,
        advisory_entries=args.advisory_entries,
        advisory_summary=args.advisory_summary,
        advisory_manifest=args.advisory_manifest,
        discovery_diagnostic=args.discovery_diagnostic,
        discovery_manifest=args.discovery_manifest,
        nominal_pool=args.nominal_pool,
        nominal_pool_manifest=args.nominal_pool_manifest,
        output_directory=args.output_directory,
        run_id=args.run_id,
        code_commit=code_commit,
    )
    print(
        json.dumps(
            {
                "mode": "OUTCOME_FREE_FEASIBILITY_FRONTIER",
                "outcome_data_used": False,
                "frontier_points": str(outputs.frontier_points),
                "stage_metrics": str(outputs.stage_metrics),
                "state_counts": str(outputs.state_counts),
                "dimension_transitions": str(outputs.dimension_transitions),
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
