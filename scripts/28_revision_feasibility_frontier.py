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
            "data/processed/revision_v1/population-measurement/repository_ecosystem_ledger.parquet"
        ),
    )
    parser.add_argument(
        "--population-manifest",
        type=Path,
        default=Path("data/processed/revision_v1/population-measurement/measurement_manifest.json"),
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
            "data/processed/revision_v1/discovery-diagnostics/discovery_diagnostic_summary.json"
        ),
    )
    parser.add_argument(
        "--discovery-manifest",
        type=Path,
        default=Path("data/processed/revision_v1/discovery-diagnostics/diagnostic_manifest.json"),
    )
    parser.add_argument(
        "--nominal-pool",
        type=Path,
        help=(
            "Optional GitHub-100k normalized-source-label/ecosystem pair table after "
            "authenticated exact candidate-label exclusion. If omitted, pool screens "
            "remain INDETERMINATE_MEASUREMENT."
        ),
    )
    parser.add_argument(
        "--nominal-pool-manifest",
        type=Path,
        help="Required hash manifest whenever --nominal-pool is supplied.",
    )
    parser.add_argument(
        "--nominal-pool-source-evidence",
        type=Path,
        help="Required source-document evidence table whenever --nominal-pool is supplied.",
    )
    parser.add_argument(
        "--nominal-pool-exclusions",
        type=Path,
        help="Required exact candidate-label exclusion ledger whenever --nominal-pool is supplied.",
    )
    parser.add_argument(
        "--nominal-candidate-labels",
        type=Path,
        help=(
            "Required authenticated candidate-label Parquet ledger whenever "
            "--nominal-pool is supplied."
        ),
    )
    parser.add_argument(
        "--nominal-candidate-manifest",
        type=Path,
        help=(
            "Required manifest authenticating --nominal-candidate-labels whenever "
            "--nominal-pool is supplied."
        ),
    )
    parser.add_argument(
        "--nominal-terminal-discovery-composite",
        type=Path,
        help="Required terminal AMENDMENT-015 composite for candidate-ledger authentication.",
    )
    parser.add_argument(
        "--nominal-final-candidate-output-manifest",
        type=Path,
        help="Required final fixed-point discovery output manifest for candidate authentication.",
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
        nominal_pool_source_evidence=args.nominal_pool_source_evidence,
        nominal_pool_exclusions=args.nominal_pool_exclusions,
        nominal_candidate_labels=args.nominal_candidate_labels,
        nominal_candidate_manifest=args.nominal_candidate_manifest,
        nominal_terminal_discovery_composite=args.nominal_terminal_discovery_composite,
        nominal_final_candidate_output_manifest=(args.nominal_final_candidate_output_manifest),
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
