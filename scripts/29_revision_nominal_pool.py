"""Materialize GitHub-100k normalized-source-label/ecosystem abundance."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from sbomtrail.config import find_repository_root
from sbomtrail.revision.nominal_pool import (
    NOMINAL_POOL_SOURCE_CLOSURE_PATHS,
    load_frozen_nominal_pool_source,
    materialize_nominal_pool,
    output_manifest_sha256,
)
from sbomtrail.revision.repository_acquisition import (
    PRIVATE_RESEARCH_WORKSPACE_ROLE,
    capture_code_provenance,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify the frozen GitHub-100k SBOM archive and materialize bounded, "
            "outcome-free normalized-source-label/ecosystem abundance pairs."
        )
    )
    parser.add_argument("--data-sources", type=Path, default=Path("data_sources.yaml"))
    parser.add_argument(
        "--methodology",
        type=Path,
        default=Path("configs/revision_v1/methodology.yaml"),
    )
    parser.add_argument("--candidate-label-ledger", type=Path, required=True)
    parser.add_argument("--candidate-label-manifest", type=Path, required=True)
    parser.add_argument("--terminal-discovery-composite", type=Path, required=True)
    parser.add_argument("--final-candidate-output-manifest", type=Path, required=True)
    parser.add_argument(
        "--output-directory",
        type=Path,
        default=Path("data/processed/revision_v1/nominal-pool"),
    )
    parser.add_argument("--run-id", required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    repository_root = find_repository_root()
    expected_data_sources = repository_root / "data_sources.yaml"
    expected_methodology = repository_root / "configs/revision_v1/methodology.yaml"
    data_sources = (
        args.data_sources
        if args.data_sources.is_absolute()
        else repository_root / args.data_sources
    )
    methodology = (
        args.methodology if args.methodology.is_absolute() else repository_root / args.methodology
    )
    if data_sources.resolve() != expected_data_sources.resolve():
        raise SystemExit("--data-sources must identify the frozen repository data_sources.yaml")
    if methodology.resolve() != expected_methodology.resolve():
        raise SystemExit("--methodology must identify the frozen revision-v1 methodology")
    provenance = capture_code_provenance(
        repository_root,
        NOMINAL_POOL_SOURCE_CLOSURE_PATHS,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
    )
    source = load_frozen_nominal_pool_source(data_sources)
    outputs = materialize_nominal_pool(
        source=source,
        candidate_label_ledger=args.candidate_label_ledger,
        candidate_label_manifest=args.candidate_label_manifest,
        terminal_discovery_composite=args.terminal_discovery_composite,
        final_candidate_output_manifest=args.final_candidate_output_manifest,
        output_directory=args.output_directory,
        run_id=args.run_id,
        code_provenance=provenance,
        dependency_lock_sha256=hashlib.sha256(
            (repository_root / "uv.lock").read_bytes()
        ).hexdigest(),
        methodology_sha256=hashlib.sha256(methodology.read_bytes()).hexdigest(),
    )
    print(
        json.dumps(
            {
                "mode": "OUTCOME_FREE_RAW_NOMINAL_POOL",
                "outcome_data_used": False,
                "pairs": str(outputs.pairs),
                "source_evidence": str(outputs.source_evidence),
                "candidate_exclusions": str(outputs.exclusions),
                "manifest": str(outputs.manifest),
                "pair_sha256": outputs.pair_sha256,
                "manifest_sha256": output_manifest_sha256(outputs.manifest),
                "unique_unmatched_pair_count": outputs.unique_unmatched_pair_count,
                "interpretation": (
                    "Bounded normalized-source-label abundance after exact candidate-label "
                    "exclusion; no untreated status, eligibility, overlap, common support, "
                    "balance, or historical comparability."
                ),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
