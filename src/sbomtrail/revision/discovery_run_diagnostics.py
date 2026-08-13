"""Strict schema-v3 discovery-run authentication and safe diagnostics."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from sbomtrail.io import atomic_write_text, sha256_file
from sbomtrail.revision.discovery import (
    SAFE_DISCOVERY_ID,
    DiscoveryConfig,
    MembershipDiagnostics,
    RecallMembership,
    SearchBoundarySnapshot,
    compare_search_boundaries,
    membership_diagnostics,
)
from sbomtrail.revision.evidence_ledger import canonical_json
from sbomtrail.revision.github_discovery import (
    DiscoveryRunIdentity,
    QueryRetrieval,
    ReceiptLink,
)

_SHA1: Final = re.compile(r"[0-9a-f]{40}\Z")
_SHA256: Final = re.compile(r"[0-9a-f]{64}\Z")
_SELECTED_ROLES: Final = frozenset(
    {
        "DIAGNOSTIC",
        "DIAGNOSTIC_START_SELECTED",
        "START_SELECTED",
        "PAGE_SELECTED",
        "END_SELECTED",
    }
)
_RETRYABLE_STATUSES: Final = frozenset({429, 500, 502, 503, 504})
_CHECKPOINT_FIELDS: Final = frozenset(
    {
        "schema_version",
        "run_id",
        "run_identity_sha256",
        "config_sha256",
        "code_commit",
        "source_tree_sha256",
        "query_id",
        "memberships",
        "start_boundaries",
        "end_boundaries",
        "receipt_lineage",
    }
)
_RECEIPT_LINK_FIELDS: Final = frozenset(
    {
        "record_id",
        "body_sha256",
        "query_id",
        "partition_id",
        "page",
        "role",
        "phase",
        "semantic_attempt",
        "transport_attempt",
    }
)


class DiscoveryDiagnosticError(RuntimeError):
    """The cache cannot authenticate one coherent complete discovery run."""


@dataclass(frozen=True)
class ValidatedDiscoveryRun:
    identity: DiscoveryRunIdentity
    run_manifest_sha256: str
    queries: tuple[QueryRetrieval, ...]
    diagnostics: MembershipDiagnostics


@dataclass(frozen=True)
class _ReceiptReplay:
    diagnostic: SearchBoundarySnapshot
    start_all: tuple[SearchBoundarySnapshot, ...]
    start_leaves: tuple[SearchBoundarySnapshot, ...]
    end: tuple[SearchBoundarySnapshot, ...]
    memberships: tuple[RecallMembership, ...]


@dataclass(frozen=True)
class DiscoveryRunDiagnostics:
    scientific_summary: Mapping[str, Any]
    runtime_detail: Mapping[str, Any]
    validated_run: ValidatedDiscoveryRun | None = None

    @property
    def complete(self) -> bool:
        return self.validated_run is not None


def validate_discovery_run(
    *, config: DiscoveryConfig, cache_root: Path, run_id: str
) -> ValidatedDiscoveryRun:
    """Authenticate and semantically replay every checkpoint in one v3 run."""
    if not SAFE_DISCOVERY_ID.fullmatch(run_id):
        raise DiscoveryDiagnosticError("UNSAFE_RUN_ID")
    cache = _root_directory(cache_root)
    run_root = _contained(cache, Path("runs") / run_id, expected="directory")
    manifest_path = _contained(run_root, Path("run_manifest.json"), expected="file")
    manifest_bytes = manifest_path.read_bytes()
    manifest = _json_mapping(manifest_bytes, "RUN_MANIFEST_INVALID")
    required = {
        "schema_version",
        "run_id",
        "run_identity_sha256",
        "config_sha256",
        "code_commit",
        "source_tree_sha256",
        "ordered_query_ids",
        "checkpoint_sha256",
    }
    if set(manifest) != required or manifest.get("schema_version") != 3:
        raise DiscoveryDiagnosticError("RUN_MANIFEST_SCHEMA_INVALID")
    identity = DiscoveryRunIdentity(
        run_id=run_id,
        config_sha256=config.sha256,
        code_commit=_digest(manifest.get("code_commit"), _SHA1, "CODE_COMMIT_INVALID"),
        source_tree_sha256=_digest(
            manifest.get("source_tree_sha256"), _SHA256, "SOURCE_TREE_HASH_INVALID"
        ),
    )
    expected_identity = {
        "run_id": run_id,
        "run_identity_sha256": identity.identity_sha256,
        "config_sha256": config.sha256,
        "code_commit": identity.code_commit,
        "source_tree_sha256": identity.source_tree_sha256,
    }
    if any(manifest.get(key) != value for key, value in expected_identity.items()):
        raise DiscoveryDiagnosticError("RUN_IDENTITY_MISMATCH")
    expected_ids = [query.query_id for query in config.queries]
    hashes = manifest.get("checkpoint_sha256")
    if manifest.get("ordered_query_ids") != expected_ids or not isinstance(hashes, dict):
        raise DiscoveryDiagnosticError("RUN_QUERY_INVENTORY_MISMATCH")
    if set(hashes) != set(expected_ids):
        raise DiscoveryDiagnosticError("RUN_CHECKPOINT_INVENTORY_INCOMPLETE")

    checkpoint_root = _contained(run_root, Path("checkpoints"), expected="directory")
    expected_checkpoint_names = {f"{query_id}.json" for query_id in expected_ids}
    if _regular_file_names(checkpoint_root) != expected_checkpoint_names:
        raise DiscoveryDiagnosticError("RUN_CHECKPOINT_DIRECTORY_MISMATCH")
    queries: list[QueryRetrieval] = []
    linked_record_ids: set[str] = set()
    for definition in config.queries:
        checkpoint_path = _contained(
            checkpoint_root, Path(f"{definition.query_id}.json"), expected="file"
        )
        expected_hash = _digest(
            hashes.get(definition.query_id), _SHA256, "CHECKPOINT_HASH_INVALID"
        )
        if sha256_file(checkpoint_path) != expected_hash:
            raise DiscoveryDiagnosticError("CHECKPOINT_HASH_MISMATCH")
        checkpoint = _json_mapping(
            checkpoint_path.read_bytes(), "CHECKPOINT_INVALID_JSON"
        )
        query = _validate_checkpoint(
                checkpoint,
                definition.query_id,
                definition.channel,
                identity,
                config,
                run_root,
            )
        duplicate_receipts = linked_record_ids & {
            link.record_id for link in query.receipt_lineage
        }
        if duplicate_receipts:
            raise DiscoveryDiagnosticError("RUN_RECEIPT_LINK_DUPLICATED")
        linked_record_ids.update(link.record_id for link in query.receipt_lineage)
        queries.append(query)
    _validate_run_receipt_inventory(run_root, linked_record_ids)
    memberships = [row for query in queries for row in query.memberships]
    diagnostics = membership_diagnostics(
        memberships,
        query_order=tuple(query.query_id for query in config.queries),
        channel_order=tuple(dict.fromkeys(query.channel for query in config.queries)),
    )
    return ValidatedDiscoveryRun(
        identity,
        hashlib.sha256(manifest_bytes).hexdigest(),
        tuple(queries),
        diagnostics,
    )


def inspect_discovery_cache(
    *, config: DiscoveryConfig, cache_root: Path, run_id: str | None = None
) -> DiscoveryRunDiagnostics:
    """Return a safe summary; legacy/pre-hardening caches remain diagnostic-only."""
    if run_id is None:
        legacy = _legacy_inventory(cache_root, config)
        return DiscoveryRunDiagnostics(
            {
                "schema_version": 2,
                "status": "DISCOVERY_INCOMPLETE",
                "reason_codes": ["RECEIPT_PROVENANCE_UNVERIFIED"],
                "discovery_config_sha256": config.sha256,
                "expected_query_count": len(config.queries),
                "pre_hardening_checkpoint_count": legacy["checkpoint_count"],
                "legacy_request_schema_counts": legacy["request_schema_counts"],
                "candidate_outputs_authorized": False,
                "candidate_union_materialized": False,
                "saturation_outputs_materialized": False,
            },
            {
                "schema_version": 2,
                "purpose": "NON_SCIENTIFIC_RUNTIME_DIAGNOSTICS",
                "legacy_artifact_counts": legacy,
            },
        )
    try:
        validated = validate_discovery_run(config=config, cache_root=cache_root, run_id=run_id)
    except DiscoveryDiagnosticError as error:
        return DiscoveryRunDiagnostics(
            {
                "schema_version": 2,
                "status": "DISCOVERY_INCOMPLETE",
                "reason_codes": [str(error)],
                "run_id": run_id if _safe_id(run_id) else None,
                "discovery_config_sha256": config.sha256,
                "expected_query_count": len(config.queries),
                "candidate_outputs_authorized": False,
                "candidate_union_materialized": False,
                "saturation_outputs_materialized": False,
            },
            {
                "schema_version": 2,
                "purpose": "NON_SCIENTIFIC_RUNTIME_DIAGNOSTICS",
            },
        )
    summary = {
        "schema_version": 2,
        "status": "COMPLETE",
        "reason_codes": [],
        "run_id": validated.identity.run_id,
        "run_manifest_sha256": validated.run_manifest_sha256,
        "discovery_config_sha256": config.sha256,
        "code_commit": validated.identity.code_commit,
        "source_tree_sha256": validated.identity.source_tree_sha256,
        "expected_query_count": len(config.queries),
        "valid_checkpoint_count": len(validated.queries),
        "per_query_checkpoints": [
            {
                "query_id": row.query_id,
                "membership_count": len(row.memberships),
                "partition_count": len(row.start_boundaries),
                "receipt_count": len(row.receipt_lineage),
                "drift_stable": row.drift.stable,
            }
            for row in validated.queries
        ],
        "candidate_outputs_authorized": True,
        "candidate_union_materialized": False,
        "saturation_outputs_materialized": False,
    }
    return DiscoveryRunDiagnostics(
        summary,
        {
            "schema_version": 2,
            "purpose": "NON_SCIENTIFIC_RUNTIME_DIAGNOSTICS",
            "linked_receipt_count": sum(
                len(query.receipt_lineage) for query in validated.queries
            ),
        },
        validated,
    )


def write_discovery_run_diagnostics(
    *, destination: Path, diagnostics: DiscoveryRunDiagnostics, code_commit: str
) -> dict[str, str]:
    """Write deterministic credential-free diagnostic records."""
    _digest(code_commit, _SHA1, "DIAGNOSTIC_CODE_COMMIT_INVALID")
    summary_text = json.dumps(
        diagnostics.scientific_summary, indent=2, sort_keys=True, ensure_ascii=False
    ) + "\n"
    runtime_text = json.dumps(
        diagnostics.runtime_detail, indent=2, sort_keys=True, ensure_ascii=False
    ) + "\n"
    destination.mkdir(parents=True, exist_ok=True)
    summary_path = destination / "discovery_diagnostic_summary.json"
    runtime_path = destination / "discovery_runtime_attempts.json"
    atomic_write_text(summary_path, summary_text)
    atomic_write_text(runtime_path, runtime_text)
    outputs = {
        summary_path.name: hashlib.sha256(summary_text.encode()).hexdigest(),
        runtime_path.name: hashlib.sha256(runtime_text.encode()).hexdigest(),
    }
    manifest = {
        "schema_version": 2,
        "status": diagnostics.scientific_summary["status"],
        "diagnostic_code_commit": code_commit,
        "discovery_config_sha256": diagnostics.scientific_summary[
            "discovery_config_sha256"
        ],
        "candidate_outputs_written": False,
        "outputs": outputs,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    manifest_path = destination / "diagnostic_manifest.json"
    atomic_write_text(manifest_path, manifest_text)
    return {
        **outputs,
        manifest_path.name: hashlib.sha256(manifest_text.encode()).hexdigest(),
    }


def _validate_checkpoint(
    checkpoint: Mapping[str, Any],
    query_id: str,
    channel: str,
    identity: DiscoveryRunIdentity,
    config: DiscoveryConfig,
    run_root: Path,
) -> QueryRetrieval:
    if set(checkpoint) != _CHECKPOINT_FIELDS:
        raise DiscoveryDiagnosticError("CHECKPOINT_SCHEMA_INVALID")
    expected_identity = {
        "schema_version": 3,
        "run_id": identity.run_id,
        "run_identity_sha256": identity.identity_sha256,
        "config_sha256": config.sha256,
        "code_commit": identity.code_commit,
        "source_tree_sha256": identity.source_tree_sha256,
        "query_id": query_id,
    }
    if any(checkpoint.get(key) != value for key, value in expected_identity.items()):
        raise DiscoveryDiagnosticError("CHECKPOINT_IDENTITY_MISMATCH")
    try:
        memberships = tuple(
            RecallMembership(**row) for row in _sequence(checkpoint.get("memberships"))
        )
        start = _boundaries(checkpoint.get("start_boundaries"))
        end = _boundaries(checkpoint.get("end_boundaries"))
        lineage_rows = _sequence(checkpoint.get("receipt_lineage"))
        if any(set(row) != _RECEIPT_LINK_FIELDS for row in lineage_rows):
            raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_LINK_SCHEMA_INVALID")
        lineage = tuple(ReceiptLink(**row) for row in lineage_rows)
    except (TypeError, ValueError, KeyError) as error:
        raise DiscoveryDiagnosticError("CHECKPOINT_CONTENT_INVALID") from error
    if not start or not end or compare_search_boundaries(start, end).stable is False:
        raise DiscoveryDiagnosticError("CHECKPOINT_BOUNDARY_INCOMPLETE")
    if len({row.membership_key for row in memberships}) != len(memberships):
        raise DiscoveryDiagnosticError("CHECKPOINT_DUPLICATE_MEMBERSHIP")
    if len({row.record_id for row in lineage}) != len(lineage) or not lineage:
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_LINEAGE_INVALID")
    if any(not _valid_receipt_link(row) for row in lineage):
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_LINEAGE_INVALID")
    if any(
        row.query_id != query_id or row.channel != channel for row in memberships
    ) or any(row.query_id != query_id for row in lineage):
        raise DiscoveryDiagnosticError("CHECKPOINT_QUERY_CONTENT_MISMATCH")
    replay = _replay_receipts(lineage, query_id, channel, config, run_root)
    if start != replay.start_leaves or end != replay.end:
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_BOUNDARY_MISMATCH")
    if tuple(sorted(memberships)) != replay.memberships:
        raise DiscoveryDiagnosticError("CHECKPOINT_RECEIPT_MEMBERSHIP_MISMATCH")
    _validate_partition_replay(query_id, config, replay)
    return QueryRetrieval(
        query_id,
        tuple(sorted(memberships)),
        start,
        end,
        compare_search_boundaries(start, end),
        (),
        lineage,
    )


def _replay_receipts(
    lineage: Sequence[ReceiptLink],
    query_id: str,
    channel: str,
    config: DiscoveryConfig,
    run_root: Path,
) -> _ReceiptReplay:
    attempts: dict[
        tuple[str, str, int, int],
        list[tuple[ReceiptLink, Mapping[str, Any], Mapping[str, Any]]],
    ] = defaultdict(list)
    definition = config.query_by_id[query_id]
    for link in lineage:
        if not _SHA256.fullmatch(link.record_id) or not _SHA256.fullmatch(link.body_sha256):
            raise DiscoveryDiagnosticError("RECEIPT_LINK_ID_INVALID")
        manifest_path = _contained(
            run_root, Path("requests") / f"{link.record_id}.json", expected="file"
        )
        body_path = _contained(run_root, Path("raw") / f"{link.record_id}.body", expected="file")
        manifest = _json_mapping(manifest_path.read_bytes(), "RECEIPT_MANIFEST_INVALID")
        if not _valid_receipt_manifest(manifest) or _receipt_record_id(manifest) != link.record_id:
            raise DiscoveryDiagnosticError("RECEIPT_IDENTITY_MISMATCH")
        if manifest_path.stem != link.record_id or sha256_file(body_path) != link.body_sha256:
            raise DiscoveryDiagnosticError("RECEIPT_BODY_HASH_MISMATCH")
        if manifest.get("body_sha256") != link.body_sha256:
            raise DiscoveryDiagnosticError("RECEIPT_LINK_HASH_MISMATCH")
        parameters = manifest.get("request_parameters")
        headers = manifest.get("request_headers")
        if not isinstance(parameters, dict) or not isinstance(headers, dict):
            raise DiscoveryDiagnosticError("RECEIPT_REQUEST_SCHEMA_INVALID")
        expected_query = _query_for_partition(definition.query, link.partition_id, query_id)
        if (
            manifest.get("method") != "GET"
            or manifest.get("url") != "https://api.github.com/search/code"
            or set(parameters) != {"q", "page", "per_page"}
            or parameters.get("q") != expected_query
            or parameters.get("page") != link.page
            or parameters.get("per_page") != config.per_page
            or set(headers) != {"Accept", "X-GitHub-Api-Version"}
            or headers.get("Accept") != "application/vnd.github+json"
            or headers.get("X-GitHub-Api-Version") != config.github_api_version
            or any(str(key).lower() in {"authorization", "cookie"} for key in headers)
        ):
            raise DiscoveryDiagnosticError("RECEIPT_REQUEST_MISMATCH")
        body = _json_mapping(body_path.read_bytes(), "RECEIPT_BODY_INVALID")
        attempts[
            (link.phase, link.partition_id, link.page, link.semantic_attempt)
        ].append((link, manifest, body))

    selected: dict[
        tuple[str, str], list[tuple[ReceiptLink, Mapping[str, Any]]]
    ] = defaultdict(list)
    semantic_groups: dict[
        tuple[str, str, int], list[tuple[int, ReceiptLink, Mapping[str, Any]]]
    ] = defaultdict(list)
    for attempt_key, rows in attempts.items():
        phase, partition_id, page, semantic_attempt = attempt_key
        ordered = sorted(rows, key=lambda row: row[0].transport_attempt)
        if [row[0].transport_attempt for row in ordered] != list(range(len(ordered))):
            raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_ATTEMPTS_INVALID")
        for link, manifest, _ in ordered[:-1]:
            if link.role != "TRANSPORT_RETRY" or not _retryable_manifest(manifest):
                raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_RETRY_INVALID")
        final_link, final_manifest, final_body = ordered[-1]
        if final_link.role == "TRANSPORT_RETRY":
            raise DiscoveryDiagnosticError("RECEIPT_TRANSPORT_ATTEMPTS_INVALID")
        if final_manifest.get("status_code") != 200:
            raise DiscoveryDiagnosticError("RECEIPT_FINAL_STATUS_INVALID")
        if final_link.role == "SEMANTIC_RETRY_REJECTED":
            if page != 1 or final_body.get("incomplete_results") is not True:
                raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_RETRY_INVALID")
        elif final_link.role in _SELECTED_ROLES:
            if final_body.get("incomplete_results") is not False:
                raise DiscoveryDiagnosticError("SELECTED_RECEIPT_INCOMPLETE")
        else:
            raise DiscoveryDiagnosticError("RECEIPT_ROLE_INVALID")
        semantic_groups[(phase, partition_id, page)].append(
            (semantic_attempt, final_link, final_body)
        )

    for (phase, partition_id, page), semantic_rows in semantic_groups.items():
        ordered_semantic = sorted(semantic_rows, key=lambda row: row[0])
        if [row[0] for row in ordered_semantic] != list(
            range(len(ordered_semantic))
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_ATTEMPTS_INVALID")
        if len(ordered_semantic) > config.maximum_retries + 1 or (
            page > 1 and len(ordered_semantic) != 1
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_ATTEMPTS_INVALID")
        if any(
            row[1].role != "SEMANTIC_RETRY_REJECTED"
            for row in ordered_semantic[:-1]
        ):
            raise DiscoveryDiagnosticError("RECEIPT_SEMANTIC_RETRY_INVALID")
        final_link, final_body = ordered_semantic[-1][1], ordered_semantic[-1][2]
        _validate_selected_role(final_link, query_id)
        if final_link.role not in _SELECTED_ROLES:
            raise DiscoveryDiagnosticError("RECEIPT_SELECTED_ROLE_INVALID")
        selected[(phase, partition_id)].append((final_link, final_body))

    snapshots: dict[tuple[str, str], SearchBoundarySnapshot] = {}
    memberships: list[RecallMembership] = []
    for (phase, partition_id), receipts in selected.items():
        pages = sorted(receipts, key=lambda pair: pair[0].page)
        if not pages or pages[0][0].page != 1:
            raise DiscoveryDiagnosticError("RECEIPT_PAGE_ONE_MISSING")
        total = pages[0][1].get("total_count")
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            raise DiscoveryDiagnosticError("RECEIPT_TOTAL_COUNT_INVALID")
        expected_pages = (
            1
            if total > config.result_cap
            else max(1, math.ceil(total / config.per_page))
        )
        if [pair[0].page for pair in pages] != list(range(1, expected_pages + 1)):
            raise DiscoveryDiagnosticError("RECEIPT_PAGINATION_INCOMPLETE")
        items: list[Mapping[str, Any]] = []
        for _, body in pages:
            if body.get("total_count") != total:
                raise DiscoveryDiagnosticError("RECEIPT_TOTAL_COUNT_DRIFT")
            raw_items = body.get("items")
            if not isinstance(raw_items, list) or not all(
                isinstance(item, dict) for item in raw_items
            ):
                raise DiscoveryDiagnosticError("RECEIPT_ITEMS_INVALID")
            items.extend(raw_items)
        keys = tuple(sorted({_item_key(item) for item in items}))
        if total <= config.result_cap and len(keys) != total:
            raise DiscoveryDiagnosticError("RECEIPT_UNIQUE_ITEM_COUNT_MISMATCH")
        snapshots[(phase, partition_id)] = SearchBoundarySnapshot(partition_id, total, keys)
        if phase == "start" and total <= config.result_cap:
            memberships.extend(
                _membership(item, query_id, channel, partition_id) for item in items
            )
    membership_keys = [row.membership_key for row in memberships]
    if len(membership_keys) != len(set(membership_keys)):
        raise DiscoveryDiagnosticError("RECEIPT_DUPLICATE_MEMBERSHIP")
    diagnostic_rows = [
        snapshot
        for (phase, partition_id), snapshot in snapshots.items()
        if phase == "diagnostic"
        and partition_id == f"{query_id}:unpartitioned"
    ]
    dual_rows = [
        snapshot
        for (phase, partition_id), snapshot in snapshots.items()
        if phase == "start" and partition_id == f"{query_id}:unpartitioned"
    ]
    if len(diagnostic_rows) + len(dual_rows) != 1:
        raise DiscoveryDiagnosticError("RECEIPT_DIAGNOSTIC_INVALID")
    start_all = tuple(
        sorted(
            snapshot
            for (phase, _), snapshot in snapshots.items()
            if phase == "start"
        )
    )
    start_leaves = tuple(
        row for row in start_all if row.total_count <= config.result_cap
    )
    end = tuple(
        sorted(
            snapshot
            for (phase, _), snapshot in snapshots.items()
            if phase == "end"
        )
    )
    return _ReceiptReplay(
        diagnostic=(diagnostic_rows or dual_rows)[0],
        start_all=start_all,
        start_leaves=start_leaves,
        end=end,
        memberships=tuple(sorted(memberships)),
    )


def _validate_partition_replay(
    query_id: str,
    config: DiscoveryConfig,
    replay: _ReceiptReplay,
) -> None:
    unpartitioned = f"{query_id}:unpartitioned"
    if replay.diagnostic.partition_id != unpartitioned:
        raise DiscoveryDiagnosticError("RECEIPT_DIAGNOSTIC_INVALID")
    start_by_id = {row.partition_id: row for row in replay.start_all}
    if replay.diagnostic.total_count <= config.result_cap:
        if replay.start_all != (replay.diagnostic,):
            raise DiscoveryDiagnosticError("UNPARTITIONED_REPLAY_INVALID")
        if tuple(row.partition_id for row in replay.end) != (unpartitioned,):
            raise DiscoveryDiagnosticError("END_BOUNDARY_INVENTORY_MISMATCH")
        return
    if unpartitioned in start_by_id:
        raise DiscoveryDiagnosticError("PARTITION_REPLAY_INCLUDES_UNPARTITIONED")

    visited: set[str] = set()
    leaf_ids: list[str] = []

    def visit(minimum: int, maximum: int) -> None:
        partition_id = f"{query_id}:size-{minimum}-{maximum}"
        boundary = start_by_id.get(partition_id)
        if boundary is None:
            raise DiscoveryDiagnosticError("PARTITION_BISECTION_RECEIPT_MISSING")
        visited.add(partition_id)
        if boundary.total_count <= config.result_cap:
            leaf_ids.append(partition_id)
            return
        if minimum == maximum:
            raise DiscoveryDiagnosticError("ONE_BYTE_PARTITION_OVER_CAP")
        midpoint = (minimum + maximum) // 2
        visit(minimum, midpoint)
        visit(midpoint + 1, maximum)

    visit(config.minimum_file_size, config.maximum_file_size)
    if visited != set(start_by_id):
        raise DiscoveryDiagnosticError("PARTITION_REPLAY_HAS_UNEXPECTED_RECEIPT")
    if tuple(sorted(leaf_ids)) != tuple(row.partition_id for row in replay.start_leaves):
        raise DiscoveryDiagnosticError("PARTITION_LEAF_INVENTORY_MISMATCH")
    if tuple(sorted(leaf_ids)) != tuple(row.partition_id for row in replay.end):
        raise DiscoveryDiagnosticError("END_BOUNDARY_INVENTORY_MISMATCH")


def _valid_receipt_link(link: ReceiptLink) -> bool:
    return (
        bool(_SHA256.fullmatch(link.record_id))
        and bool(_SHA256.fullmatch(link.body_sha256))
        and isinstance(link.query_id, str)
        and isinstance(link.partition_id, str)
        and isinstance(link.page, int)
        and not isinstance(link.page, bool)
        and link.page >= 1
        and isinstance(link.role, str)
        and link.role
        in _SELECTED_ROLES | {"TRANSPORT_RETRY", "SEMANTIC_RETRY_REJECTED"}
        and link.phase in {"diagnostic", "start", "end"}
        and isinstance(link.semantic_attempt, int)
        and not isinstance(link.semantic_attempt, bool)
        and link.semantic_attempt >= 0
        and isinstance(link.transport_attempt, int)
        and not isinstance(link.transport_attempt, bool)
        and link.transport_attempt >= 0
    )


def _valid_receipt_manifest(manifest: Mapping[str, Any]) -> bool:
    expected_fields = {
        "schema_version",
        "record_id",
        "method",
        "url",
        "request_parameters",
        "started_at",
        "completed_at",
        "status_code",
        "body_sha256",
        "request_headers",
        "response",
    }
    response = manifest.get("response")
    return (
        set(manifest) == expected_fields
        and manifest.get("schema_version") == 2
        and isinstance(response, dict)
        and set(response)
        == {
            "content_type",
            "etag",
            "retry_after",
            "rate_limit_limit",
            "rate_limit_remaining",
            "rate_limit_reset",
        }
    )


def _retryable_manifest(manifest: Mapping[str, Any]) -> bool:
    status = manifest.get("status_code")
    if status in _RETRYABLE_STATUSES:
        return True
    response = manifest.get("response")
    return bool(
        status == 403
        and isinstance(response, dict)
        and (
            response.get("retry_after") is not None
            or response.get("rate_limit_remaining") == "0"
        )
    )


def _validate_selected_role(link: ReceiptLink, query_id: str) -> None:
    unpartitioned = f"{query_id}:unpartitioned"
    if link.page > 1:
        valid = link.role == "PAGE_SELECTED" and link.phase in {"start", "end"}
    elif link.phase == "diagnostic":
        valid = link.role == "DIAGNOSTIC" and link.partition_id == unpartitioned
    elif link.phase == "start" and link.partition_id == unpartitioned:
        valid = link.role == "DIAGNOSTIC_START_SELECTED"
    elif link.phase == "start":
        valid = link.role == "START_SELECTED"
    else:
        valid = link.phase == "end" and link.role == "END_SELECTED"
    if not valid:
        raise DiscoveryDiagnosticError("RECEIPT_SELECTED_ROLE_INVALID")


def _receipt_record_id(manifest: Mapping[str, Any]) -> str:
    identity = {
        "method": manifest.get("method"),
        "url": manifest.get("url"),
        "request_parameters": manifest.get("request_parameters"),
        "started_at": manifest.get("started_at"),
        "completed_at": manifest.get("completed_at"),
        "status_code": manifest.get("status_code"),
        "body_sha256": manifest.get("body_sha256"),
    }
    return hashlib.sha256((canonical_json(identity) + "\n").encode()).hexdigest()


def _query_for_partition(base: str, partition_id: str, query_id: str) -> str:
    if partition_id == f"{query_id}:unpartitioned":
        return base
    prefix = f"{query_id}:size-"
    if not partition_id.startswith(prefix):
        raise DiscoveryDiagnosticError("PARTITION_ID_INVALID")
    bounds = partition_id.removeprefix(prefix).split("-", 1)
    if len(bounds) != 2 or not all(value.isdigit() for value in bounds):
        raise DiscoveryDiagnosticError("PARTITION_ID_INVALID")
    return f"{base} size:{bounds[0]}..{bounds[1]}"


def _item_key(item: Mapping[str, Any]) -> tuple[str, str, str]:
    repository = item.get("repository")
    node = repository.get("node_id") if isinstance(repository, dict) else None
    path = item.get("path")
    sha = item.get("sha")
    if not all(isinstance(value, str) and value for value in (node, path, sha)):
        raise DiscoveryDiagnosticError("RECEIPT_ITEM_IDENTITY_INVALID")
    assert isinstance(node, str) and isinstance(path, str) and isinstance(sha, str)
    return node, path, sha


def _membership(
    item: Mapping[str, Any], query_id: str, channel: str, partition_id: str
) -> RecallMembership:
    node, path, sha = _item_key(item)
    repository = item["repository"]
    assert isinstance(repository, dict)
    full_name = repository.get("full_name")
    database_id = repository.get("id")
    if not isinstance(full_name, str) or not full_name:
        raise DiscoveryDiagnosticError("RECEIPT_REPOSITORY_IDENTITY_INVALID")
    if not isinstance(database_id, int) or isinstance(database_id, bool):
        raise DiscoveryDiagnosticError("RECEIPT_REPOSITORY_IDENTITY_INVALID")
    return RecallMembership(
        query_id,
        channel,
        partition_id,
        node,
        path,
        sha,
        full_name,
        database_id,
    )


def _boundaries(value: Any) -> tuple[SearchBoundarySnapshot, ...]:
    return tuple(
        sorted(
            SearchBoundarySnapshot(
                row["partition_id"],
                row["total_count"],
                tuple(tuple(item) for item in row["blob_keys"]),
            )
            for row in _sequence(value)
        )
    )


def _root_directory(path: Path) -> Path:
    if not path.exists() or path.is_symlink() or not path.is_dir():
        raise DiscoveryDiagnosticError("CACHE_ROOT_INVALID")
    return path.resolve()


def _contained(root: Path, relative: Path, *, expected: str) -> Path:
    if relative.is_absolute() or ".." in relative.parts:
        raise DiscoveryDiagnosticError("CACHE_PATH_ESCAPE")
    current = root
    for part in relative.parts:
        current = current / part
        try:
            mode = os.lstat(current).st_mode
        except FileNotFoundError as error:
            raise DiscoveryDiagnosticError("CACHE_EVIDENCE_MISSING") from error
        if os.path.islink(current):
            raise DiscoveryDiagnosticError("CACHE_SYMLINK_REJECTED")
        del mode
    resolved = current.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise DiscoveryDiagnosticError("CACHE_PATH_ESCAPE")
    if expected == "file" and not resolved.is_file():
        raise DiscoveryDiagnosticError("CACHE_REGULAR_FILE_REQUIRED")
    if expected == "directory" and not resolved.is_dir():
        raise DiscoveryDiagnosticError("CACHE_DIRECTORY_REQUIRED")
    return resolved


def _regular_file_names(directory: Path) -> set[str]:
    names: set[str] = set()
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            raise DiscoveryDiagnosticError("RUN_DIRECTORY_ENTRY_INVALID")
        names.add(path.name)
    return names


def _validate_run_receipt_inventory(run_root: Path, linked_record_ids: set[str]) -> None:
    request_root = _contained(run_root, Path("requests"), expected="directory")
    raw_root = _contained(run_root, Path("raw"), expected="directory")
    request_names = _regular_file_names(request_root)
    raw_names = _regular_file_names(raw_root)
    if any(
        not name.endswith(".json") or not _SHA256.fullmatch(name.removesuffix(".json"))
        for name in request_names
    ):
        raise DiscoveryDiagnosticError("RUN_REQUEST_INVENTORY_INVALID")
    if any(
        not name.endswith(".body") or not _SHA256.fullmatch(name.removesuffix(".body"))
        for name in raw_names
    ):
        raise DiscoveryDiagnosticError("RUN_BODY_INVENTORY_INVALID")
    request_ids = {name.removesuffix(".json") for name in request_names}
    body_ids = {name.removesuffix(".body") for name in raw_names}
    if request_ids != body_ids or request_ids != linked_record_ids:
        raise DiscoveryDiagnosticError("RUN_RECEIPT_INVENTORY_MISMATCH")


def _legacy_inventory(cache_root: Path, config: DiscoveryConfig) -> dict[str, Any]:
    checkpoint_count = 0
    checkpoint_root = cache_root / "checkpoints"
    if checkpoint_root.is_dir() and not checkpoint_root.is_symlink():
        for query in config.queries:
            path = checkpoint_root / f"{query.query_id}.json"
            if path.is_file() and not path.is_symlink():
                checkpoint_count += 1
    schema_counts: Counter[str] = Counter()
    request_root = cache_root / "requests"
    if request_root.is_dir() and not request_root.is_symlink():
        for path in request_root.iterdir():
            if not path.is_file() or path.is_symlink():
                continue
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                schema_counts["INVALID"] += 1
                continue
            key = str(value.get("schema_version")) if isinstance(value, dict) else "INVALID"
            schema_counts[key] += 1
    return {
        "checkpoint_count": checkpoint_count,
        "request_schema_counts": dict(sorted(schema_counts.items())),
    }


def _safe_id(value: str) -> bool:
    return bool(SAFE_DISCOVERY_ID.fullmatch(value))


def _digest(value: Any, pattern: re.Pattern[str], reason: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise DiscoveryDiagnosticError(reason)
    return value


def _json_mapping(content: bytes, reason: str) -> Mapping[str, Any]:
    try:
        value = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DiscoveryDiagnosticError(reason) from error
    if not isinstance(value, dict):
        raise DiscoveryDiagnosticError(reason)
    return value


def _sequence(value: Any) -> Sequence[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise DiscoveryDiagnosticError("CHECKPOINT_SEQUENCE_INVALID")
    return value
