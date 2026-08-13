"""Retrieve canonical repository identities and pinned default-branch tips."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

import polars as pl

from sbomtrail.revision.github_discovery import ImmutableResponseCache
from sbomtrail.revision.repository_retrieval import (
    GitHubRepositorySnapshotClient,
    RepositorySnapshotCheckpointStore,
    RepositorySourceMembership,
    retrieve_repository_snapshots,
    write_repository_snapshot_output,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--identity-map", type=Path, default=Path("data/processed/repository_identity_map.parquet")
    )
    parser.add_argument(
        "--source-id", action="append", default=["nocera-adoption", "novikov-policy"]
    )
    parser.add_argument(
        "--methodology", type=Path, default=Path("configs/revision_v1/methodology.yaml")
    )
    parser.add_argument(
        "--cache", type=Path, default=Path("data/cache/github/revision-v1-repositories")
    )
    parser.add_argument(
        "--output", type=Path, default=Path("data/processed/revision_v1/repositories")
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN is required")
    methodology_hash = hashlib.sha256(args.methodology.read_bytes()).hexdigest()
    source_ids = sorted(set(args.source_id))
    source_frame = (
        pl.read_parquet(args.identity_map)
        .filter(
            pl.col("source_id").is_in(source_ids)
            & pl.col("canonical_repository").is_not_null()
        )
        .select("source_id", "source_record_id", "canonical_repository")
        .unique()
        .sort(["canonical_repository", "source_id", "source_record_id"])
    )
    memberships = tuple(
        RepositorySourceMembership(
            row["source_id"],
            row["source_record_id"],
            row["canonical_repository"],
            row["canonical_repository"].lower(),
        )
        for row in source_frame.iter_rows(named=True)
    )
    identities = tuple(sorted({row.normalized_requested_identity for row in memberships}))
    checkpoints = RepositorySnapshotCheckpointStore(
        args.cache / "checkpoints", methodology_hash
    )
    with GitHubRepositorySnapshotClient(
        token=token,
        api_version="2026-03-10",
        cache=ImmutableResponseCache(args.cache),
    ) as client:
        rows = retrieve_repository_snapshots(identities, client, checkpoints)
    code_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    hashes = write_repository_snapshot_output(
        rows,
        args.output,
        contract_sha256=methodology_hash,
        code_commit=code_commit,
        source_memberships=memberships,
    )
    print(json.dumps(hashes, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
