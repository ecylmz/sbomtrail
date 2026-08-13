"""Plan or resume pinned local-Git acquisition from repository_snapshot.parquet."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import polars as pl

from sbomtrail.io import sha256_file
from sbomtrail.revision.repository_acquisition import (
    ACQUISITION_SOURCE_BUNDLE_PATHS,
    PUBLIC_MIRROR_REPOSITORY_ROLE,
    RepositoryAcquisitionRequest,
    acquire_repository,
    capture_code_provenance,
    contained_evidence_path,
    load_local_git_contract,
    request_from_snapshot,
    validate_run_id,
    write_acquisition_run_summary,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Acquire exact pinned default-tip ancestry into node-ID-keyed bare partial clones. "
            "The default is a read-only plan; --execute enables Git network retrieval."
        )
    )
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
        "--private-origin-commit",
        help="Optional external private-workspace origin; never verified in this public checkout.",
    )
    parser.add_argument("--execute", action="store_true")
    return parser.parse_args()


def _load_requests(path: Path) -> tuple[RepositoryAcquisitionRequest, ...]:
    frame = pl.read_parquet(path)
    required_columns = {
        "state",
        "github_node_id",
        "canonical_repository",
        "default_branch",
        "pinned_default_tip_sha",
    }
    absent = sorted(required_columns - set(frame.columns))
    if absent:
        raise ValueError(f"repository snapshot lacks required columns: {absent}")
    eligible = frame.filter(pl.col("state") == "ELIGIBLE").sort(
        ["github_node_id", "pinned_default_tip_sha", "canonical_repository"]
    )
    requests_by_key: dict[tuple[str, str], RepositoryAcquisitionRequest] = {}
    for row in eligible.iter_rows(named=True):
        request = request_from_snapshot(row)
        key = (request.github_node_id, request.pinned_default_tip_sha)
        previous = requests_by_key.get(key)
        if previous is not None and previous != request:
            raise ValueError(f"conflicting canonical snapshots for node/tip {key}")
        requests_by_key[key] = request
    return tuple(requests_by_key[key] for key in sorted(requests_by_key))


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
    contract = load_local_git_contract(methodology)
    code_provenance = capture_code_provenance(
        repository_root,
        ACQUISITION_SOURCE_BUNDLE_PATHS,
        executing_repository_role=PUBLIC_MIRROR_REPOSITORY_ROLE,
        private_origin_commit=args.private_origin_commit,
    )
    requests = _load_requests(args.repository_snapshot)
    source_sha = sha256_file(args.repository_snapshot)
    if not args.execute:
        print(
            json.dumps(
                {
                    "mode": "DRY_RUN",
                    "run_id": args.run_id,
                    "methodology_sha256": contract.methodology_sha256,
                    "source_snapshot_sha256": source_sha,
                    "code_provenance": code_provenance.payload(),
                    "eligible_node_tip_count": len(requests),
                    "fetch_contract": {
                        "access_profile": contract.access_profile,
                        "bare": contract.bare,
                        "shallow": contract.shallow,
                        "single_branch": contract.single_branch,
                        "partial_filter": contract.partial_filter,
                        "fetch_exact_pinned_tip": contract.fetch_exact_pinned_tip,
                    },
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    results = [
        acquire_repository(
            request,
            cache_root=args.cache_root,
            run_id=args.run_id,
            contract=contract,
            source_snapshot_sha256=source_sha,
            code_provenance=code_provenance,
            token=None,
        )
        for request in requests
    ]
    summary_path = args.cache_root / "runs" / args.run_id / "summary.json"
    summary_sha = write_acquisition_run_summary(
        summary_path,
        cache_root=args.cache_root,
        run_id=args.run_id,
        contract=contract,
        source_snapshot_path=args.repository_snapshot,
        code_provenance=code_provenance,
        results=results,
    )
    state_counts = Counter(result.state.value for result in results)
    print(
        json.dumps(
            {
                "mode": "EXECUTE",
                "run_id": args.run_id,
                "repository_count": len(results),
                "state_counts": dict(sorted(state_counts.items())),
                "summary_path": str(summary_path),
                "summary_sha256": summary_sha,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
