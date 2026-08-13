"""Materialize a complete Git acquisition run as sanitized public evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sbomtrail.revision.acquisition_evidence import materialize_acquisition_evidence
from sbomtrail.revision.repository_acquisition import (
    PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS,
    PUBLIC_MIRROR_REPOSITORY_ROLE,
    capture_code_provenance,
    contained_evidence_path,
    validate_run_id,
)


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
        "--public-mirror-commit",
        help=(
            "Existing public commit whose acquisition bundle equals an external private run; "
            "required only for cross-repository bridging."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/revision_v1/git-acquisition-evidence"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    validate_run_id(args.run_id)
    repository_root = Path(__file__).absolute().parent.parent
    expected_methodology = repository_root / "configs/revision_v1/methodology.yaml"
    methodology_candidate = (
        args.methodology if args.methodology.is_absolute() else repository_root / args.methodology
    )
    methodology = contained_evidence_path(repository_root, methodology_candidate, expected="file")
    if methodology != expected_methodology:
        raise SystemExit("--methodology must be the frozen repository config path")
    materializer_provenance = capture_code_provenance(
        repository_root,
        PUBLIC_MATERIALIZER_SOURCE_BUNDLE_PATHS,
        executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
    )
    summary_path = args.cache_root / "runs" / args.run_id / "summary.json"
    hashes = materialize_acquisition_evidence(
        repository_snapshot_path=args.repository_snapshot,
        methodology_path=methodology,
        cache_root=args.cache_root,
        summary_path=summary_path,
        output_directory=args.output,
        public_repository_root=repository_root,
        public_materializer_code_provenance=materializer_provenance,
        public_mirror_commit=args.public_mirror_commit,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
