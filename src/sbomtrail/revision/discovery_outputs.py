"""Deterministic scientific outputs from complete discovery checkpoints."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import polars as pl

from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.discovery import DiscoveryConfig, MembershipDiagnostics
from sbomtrail.revision.discovery_run_diagnostics import (
    ValidatedDiscoveryRun,
    validate_discovery_run,
)
from sbomtrail.revision.github_discovery import QueryRetrieval


class IncompleteDiscoveryError(RuntimeError):
    """Raised when a scientific output is requested without every checkpoint."""


def load_complete_checkpoints(
    config: DiscoveryConfig, cache_root: Path, run_id: str
) -> ValidatedDiscoveryRun:
    """Use the same strict receipt-replay gate as discovery diagnostics."""
    try:
        return validate_discovery_run(config=config, cache_root=cache_root, run_id=run_id)
    except RuntimeError as error:
        raise IncompleteDiscoveryError(str(error)) from error


def _write_parquet(frame: pl.DataFrame, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with NamedTemporaryFile(dir=destination.parent, suffix=".parquet", delete=False) as file:
            temporary_path = Path(file.name)
        frame.write_parquet(temporary_path, compression="zstd", statistics=True)
        os.replace(temporary_path, destination)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _frame(rows: Sequence[Mapping[str, Any]], schema: Mapping[str, Any]) -> pl.DataFrame:
    return pl.DataFrame(rows, schema=schema, orient="row").sort(list(schema))


def build_discovery_frames(
    queries: Sequence[QueryRetrieval], diagnostics: MembershipDiagnostics
) -> dict[str, pl.DataFrame]:
    """Build stable normalized discovery tables without runtime metadata."""

    query_rows = []
    for query in queries:
        start_total = sum(row.total_count for row in query.start_boundaries)
        end_total = sum(row.total_count for row in query.end_boundaries)
        query_rows.append(
            {
                "query_id": query.query_id,
                "complete": query.complete,
                "stable": query.drift.stable,
                "partition_count": len(query.start_boundaries),
                "start_blob_count": start_total,
                "end_blob_count": end_total,
                "membership_count": len(query.memberships),
                "unique_repository_count": len(
                    {row.repository_node_id for row in query.memberships}
                ),
            }
        )
    membership_rows = [asdict(row) for row in diagnostics.memberships]
    yield_rows = [
        {"level": "query", **asdict(row)} for row in diagnostics.query_yield
    ] + [{"level": "channel", **asdict(row)} for row in diagnostics.channel_yield]
    overlap_rows = [
        {"level": "query", **asdict(row)} for row in diagnostics.query_overlap
    ] + [{"level": "channel", **asdict(row)} for row in diagnostics.channel_overlap]
    return {
        "recall_membership": _frame(
            membership_rows,
            {
                "query_id": pl.String,
                "channel": pl.String,
                "partition_id": pl.String,
                "repository_node_id": pl.String,
                "path": pl.String,
                "blob_sha": pl.String,
                "repository_full_name": pl.String,
                "repository_database_id": pl.Int64,
            },
        ),
        "query_completeness": _frame(
            query_rows,
            {
                "query_id": pl.String,
                "complete": pl.Boolean,
                "stable": pl.Boolean,
                "partition_count": pl.Int64,
                "start_blob_count": pl.Int64,
                "end_blob_count": pl.Int64,
                "membership_count": pl.Int64,
                "unique_repository_count": pl.Int64,
            },
        ),
        "discovery_yield": _frame(
            yield_rows,
            {
                "level": pl.String,
                "label": pl.String,
                "observed_repositories": pl.Int64,
                "marginal_unique_repositories": pl.Int64,
                "cumulative_unique_repositories": pl.Int64,
            },
        ),
        "discovery_overlap": _frame(
            overlap_rows,
            {
                "level": pl.String,
                "left": pl.String,
                "right": pl.String,
                "shared_unique_repositories": pl.Int64,
            },
        ),
    }


def write_discovery_outputs(
    *,
    destination: Path,
    config: DiscoveryConfig,
    cache_root: Path,
    run_id: str,
) -> dict[str, str]:
    """Strictly validate one run, then write scientific Parquets and provenance."""

    validated_run = load_complete_checkpoints(config, cache_root, run_id)
    queries = validated_run.queries
    diagnostics = validated_run.diagnostics
    if (
        len(queries) != len(config.queries)
        or any(not row.complete for row in queries)
        or validated_run.identity.config_sha256 != config.sha256
    ):
        raise IncompleteDiscoveryError("strict validated run does not match frozen config")
    frames = build_discovery_frames(queries, diagnostics)
    hashes: dict[str, str] = {}
    for name, frame in sorted(frames.items()):
        path = destination / f"{name}.parquet"
        _write_parquet(frame, path)
        hashes[path.name] = sha256_file(path)
    manifest = {
        "schema_version": 1,
        "status": "COMPLETE",
        "run_id": validated_run.identity.run_id,
        "run_manifest_sha256": validated_run.run_manifest_sha256,
        "code_commit": validated_run.identity.code_commit,
        "source_tree_sha256": validated_run.identity.source_tree_sha256,
        "discovery_config_sha256": config.sha256,
        "query_count": len(config.queries),
        "unique_repository_count": diagnostics.unique_repository_count,
        "unique_blob_count": diagnostics.unique_blob_count,
        "outputs": hashes,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    atomic_write_text(destination / "manifest.json", manifest_text)
    hashes["manifest.json"] = hashlib.sha256(manifest_text.encode()).hexdigest()
    return hashes
