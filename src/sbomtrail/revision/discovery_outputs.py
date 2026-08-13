"""Deterministic scientific outputs from complete discovery checkpoints."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

import polars as pl
import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from sbomtrail.io import sha256_file
from sbomtrail.revision.candidate_identity import (
    CANDIDATE_IDENTITY_SCHEMA as _CANDIDATE_IDENTITY_SCHEMA,
)
from sbomtrail.revision.candidate_identity import (
    candidate_identity_table,
)
from sbomtrail.revision.discovery import (
    DiscoveryConfig,
    MembershipDiagnostics,
    membership_diagnostics,
)
from sbomtrail.revision.discovery_run_diagnostics import (
    ValidatedDiscoveryRun,
    validate_discovery_run,
)
from sbomtrail.revision.github_discovery import QueryRetrieval
from sbomtrail.revision.reverse_composite import validate_fixed_point_composite


class IncompleteDiscoveryError(RuntimeError):
    """Raised when a scientific output is requested without every checkpoint."""


CANDIDATE_IDENTITY_SCHEMA = _CANDIDATE_IDENTITY_SCHEMA


def load_complete_checkpoints(
    config: DiscoveryConfig, cache_root: Path, run_id: str
) -> ValidatedDiscoveryRun:
    """Use the same strict receipt-replay gate as discovery diagnostics."""
    try:
        return validate_discovery_run(config=config, cache_root=cache_root, run_id=run_id)
    except RuntimeError as error:
        raise IncompleteDiscoveryError(str(error)) from error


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
    yield_rows = [{"level": "query", **asdict(row)} for row in diagnostics.query_yield] + [
        {"level": "channel", **asdict(row)} for row in diagnostics.channel_yield
    ]
    overlap_rows = [{"level": "query", **asdict(row)} for row in diagnostics.query_overlap] + [
        {"level": "channel", **asdict(row)} for row in diagnostics.channel_overlap
    ]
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


def _candidate_identity_frame(
    *,
    queries: Sequence[QueryRetrieval],
    repositories: Sequence[Mapping[str, Any]],
    ready_repositories: Sequence[Mapping[str, Any]] = (),
    dynamic_query_iterations: Mapping[str, int] | None = None,
) -> pa.Table:
    try:
        return candidate_identity_table(
            queries=queries,
            repositories=repositories,
            ready_repositories=ready_repositories,
            dynamic_query_iterations=dynamic_query_iterations,
        )
    except ValueError as error:
        raise IncompleteDiscoveryError(str(error)) from error


def write_discovery_outputs(
    *,
    destination: Path,
    config: DiscoveryConfig,
    cache_root: Path,
    run_id: str,
    composite_manifest: Path | None = None,
    evidence_root: Path | None = None,
) -> dict[str, str]:
    """Write final outputs only from a terminal fixed-point composite."""

    validated_run = load_complete_checkpoints(config, cache_root, run_id)
    if composite_manifest is None or evidence_root is None:
        raise IncompleteDiscoveryError("STATIC_ONLY_OUTPUT_FORBIDDEN")
    try:
        composite = validate_fixed_point_composite(
            composite_manifest=composite_manifest,
            evidence_root=evidence_root,
            static_run_manifest_sha256=validated_run.run_manifest_sha256,
            base_config=config,
        )
    except RuntimeError as error:
        raise IncompleteDiscoveryError(str(error)) from error
    queries = (*validated_run.queries, *composite.dynamic_queries)
    memberships = [row for query in queries for row in query.memberships]
    diagnostics = membership_diagnostics(
        memberships,
        query_order=tuple(query.query_id for query in queries),
        channel_order=tuple(
            dict.fromkeys(
                config.query_by_id[query.query_id].channel
                if query.query_id in config.query_by_id
                else "reverse_external_coordinate"
                for query in queries
            )
        ),
    )
    if (
        any(not row.complete for row in queries)
        or validated_run.identity.config_sha256 != config.sha256
    ):
        raise IncompleteDiscoveryError("strict validated run does not match frozen config")
    frames: dict[str, pl.DataFrame | pa.Table | Path] = {
        **build_discovery_frames(queries, diagnostics)
    }
    expected_candidate_table = _candidate_identity_frame(
        queries=queries,
        repositories=composite.repositories,
        ready_repositories=composite.ready_repositories,
        dynamic_query_iterations=dict(composite.dynamic_query_iterations),
    )
    candidate_identity_ledger = composite.candidate_identity_ledger
    if candidate_identity_ledger is None or pq.read_table(
        candidate_identity_ledger
    ).to_pylist() != expected_candidate_table.to_pylist():
        raise IncompleteDiscoveryError("CANDIDATE_IDENTITY_RECONCILIATION_FAILED")
    frames["candidate_identities"] = candidate_identity_ledger
    return _publish_frames(
        destination=destination,
        frames=frames,
        manifest={
            "schema_version": 2,
            "status": "DISCOVERY_FIXED_POINT",
            "run_id": validated_run.identity.run_id,
            "run_manifest_sha256": validated_run.run_manifest_sha256,
            "composite_manifest_sha256": composite.manifest_sha256,
            "source_tree_sha256": validated_run.identity.source_tree_sha256,
            "source_manifest": [
                {"path": path, "sha256": digest}
                for path, digest in validated_run.identity.source_manifest
            ],
            "discovery_config_sha256": config.sha256,
            "static_query_count": len(config.queries),
            "dynamic_query_count": len(composite.dynamic_queries),
            "iteration_count": composite.iteration_count,
            "unique_repository_count": diagnostics.unique_repository_count,
            "unique_blob_count": diagnostics.unique_blob_count,
        },
    )


def write_static_discovery_intermediate(
    *,
    destination: Path,
    config: DiscoveryConfig,
    cache_root: Path,
    run_id: str,
) -> dict[str, str]:
    """Publish authenticated static memberships without final-yield claims."""
    validated = load_complete_checkpoints(config, cache_root, run_id)
    frames = build_discovery_frames(validated.queries, validated.diagnostics)
    static_frames = {
        "static_recall_membership": frames["recall_membership"],
        "static_query_completeness": frames["query_completeness"],
    }
    return _publish_frames(
        destination=destination,
        frames=static_frames,
        manifest={
            "schema_version": 1,
            "status": "STATIC_SEARCH_COMPLETE",
            "final_candidate_outputs_authorized": False,
            "run_id": validated.identity.run_id,
            "run_manifest_sha256": validated.run_manifest_sha256,
            "discovery_config_sha256": config.sha256,
        },
    )


def _publish_frames(
    *,
    destination: Path,
    frames: Mapping[str, pl.DataFrame | pa.Table | Path],
    manifest: dict[str, Any],
) -> dict[str, str]:
    if destination.exists():
        raise RuntimeError(f"output destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
    hashes: dict[str, str] = {}
    try:
        for name, frame in sorted(frames.items()):
            path = staging / f"{name}.parquet"
            if isinstance(frame, Path):
                path.write_bytes(frame.read_bytes())
            elif isinstance(frame, pa.Table):
                pq.write_table(
                    frame,
                    path,
                    compression="zstd",
                    write_statistics=True,
                    version="2.6",
                )
            else:
                frame.write_parquet(path, compression="zstd", statistics=True)
            hashes[path.name] = sha256_file(path)
        manifest["outputs"] = dict(hashes)
        manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        (staging / "manifest.json").write_text(manifest_text, encoding="utf-8")
        hashes["manifest.json"] = hashlib.sha256(manifest_text.encode()).hexdigest()
        os.rename(staging, destination)
        return hashes
    finally:
        if staging.exists():
            for path in sorted(staging.iterdir()):
                path.unlink()
            staging.rmdir()
