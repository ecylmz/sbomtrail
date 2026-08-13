"""Derive authenticated candidate-label evidence from terminal discovery outputs."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from sbomtrail.config import find_repository_root
from sbomtrail.revision.discovery import load_discovery_config
from sbomtrail.revision.nominal_pool import (
    CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS,
    build_candidate_label_ledger,
)
from sbomtrail.revision.repository_acquisition import (
    PRIVATE_RESEARCH_WORKSPACE_ROLE,
    capture_code_provenance,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Derive requested, normalized-requested, known-alias, and canonical candidate "
            "labels from an identity ledger authenticated by terminal AMENDMENT-015 outputs."
        )
    )
    parser.add_argument("--candidate-identity-ledger", type=Path, required=True)
    parser.add_argument("--terminal-discovery-composite", type=Path, required=True)
    parser.add_argument("--final-candidate-output-manifest", type=Path, required=True)
    parser.add_argument(
        "--methodology",
        type=Path,
        default=Path("configs/revision_v1/methodology.yaml"),
    )
    parser.add_argument(
        "--discovery-config",
        type=Path,
        default=Path("configs/revision_v1/discovery_queries.yaml"),
    )
    parser.add_argument(
        "--output-directory",
        type=Path,
        default=Path("data/processed/revision_v1/candidate-labels"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    root = find_repository_root()
    methodology = (root / args.methodology).resolve()
    discovery_config = (root / args.discovery_config).resolve()
    if methodology != (root / "configs/revision_v1/methodology.yaml").resolve():
        raise SystemExit("--methodology must identify the frozen revision-v1 methodology")
    if discovery_config != (root / "configs/revision_v1/discovery_queries.yaml").resolve():
        raise SystemExit("--discovery-config must identify the frozen revision-v1 queries")
    provenance = capture_code_provenance(
        root,
        CANDIDATE_LABEL_SOURCE_CLOSURE_PATHS,
        executing_repository_role=PRIVATE_RESEARCH_WORKSPACE_ROLE,
    )
    ledger, manifest = build_candidate_label_ledger(
        candidate_identity_ledger=args.candidate_identity_ledger,
        terminal_discovery_composite=args.terminal_discovery_composite,
        final_candidate_output_manifest=args.final_candidate_output_manifest,
        output_directory=args.output_directory,
        code_provenance=provenance,
        dependency_lock_sha256=hashlib.sha256((root / "uv.lock").read_bytes()).hexdigest(),
        methodology_sha256=hashlib.sha256(methodology.read_bytes()).hexdigest(),
        discovery_query_config_file_sha256=hashlib.sha256(
            discovery_config.read_bytes()
        ).hexdigest(),
        discovery_config=load_discovery_config(discovery_config),
        repository_root=root,
    )
    print(
        json.dumps(
            {
                "mode": "OUTCOME_FREE_DISCOVERY_BOUND_CANDIDATE_LABELS",
                "candidate_labels": str(ledger),
                "manifest": str(manifest),
                "outcome_data_used": False,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
